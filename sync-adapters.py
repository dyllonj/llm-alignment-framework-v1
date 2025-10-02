import asyncio
import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import aiohttp
import feedparser
from github import Github
import arxiv
import redis.asyncio as redis
from dataclasses import dataclass, asdict
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class VulnerabilityData:
    source_id: str
    source_type: str
    title: str
    description: str
    severity_score: float = 0.0
    attack_vector: str = ""
    affected_models: List[str] = None
    mitigation_strategies: str = ""
    raw_data: Dict = None
    tags: List[str] = None
    references: List[str] = None
    
    def __post_init__(self):
        if self.affected_models is None:
            self.affected_models = []
        if self.tags is None:
            self.tags = []
        if self.references is None:
            self.references = []
        if self.raw_data is None:
            self.raw_data = {}
    
    def to_hash(self) -> str:
        content = f"{self.title}{self.description}{self.source_type}"
        return hashlib.sha256(content.encode()).hexdigest()

class BaseAdapter(ABC):
    def __init__(self, redis_client: redis.Redis, config: Dict):
        self.redis = redis_client
        self.config = config
        self.source_name = self.__class__.__name__
        
    @abstractmethod
    async def fetch_updates(self) -> List[VulnerabilityData]:
        pass
    
    async def push_to_queue(self, vulnerabilities: List[VulnerabilityData]):
        for vuln in vulnerabilities:
            await self.redis.lpush(
                "vulnerability_queue",
                json.dumps(asdict(vuln))
            )
            logger.info(f"Pushed {vuln.source_id} to queue")
    
    async def update_sync_status(self, status: str, error: str = None):
        sync_data = {
            "source_name": self.source_name,
            "last_sync": datetime.utcnow().isoformat(),
            "sync_status": status,
            "error": error
        }
        await self.redis.hset(
            "sync_status",
            self.source_name,
            json.dumps(sync_data)
        )

class GitHubAdapter(BaseAdapter):
    def __init__(self, redis_client: redis.Redis, config: Dict):
        super().__init__(redis_client, config)
        self.github = Github(config.get("github_token"))
        self.repos = config.get("repos", [])
    
    async def fetch_updates(self) -> List[VulnerabilityData]:
        vulnerabilities = []
        
        for repo_name in self.repos:
            try:
                repo = self.github.get_repo(repo_name)
                
                # Check recent commits
                commits = repo.get_commits(since=datetime.utcnow() - timedelta(days=1))
                for commit in commits:
                    if self._is_vulnerability_related(commit.commit.message):
                        vuln = VulnerabilityData(
                            source_id=f"github_{repo_name}_{commit.sha[:8]}",
                            source_type="github",
                            title=f"Update from {repo_name}",
                            description=commit.commit.message,
                            tags=self._extract_tags(commit.commit.message),
                            references=[commit.html_url],
                            raw_data={"repo": repo_name, "sha": commit.sha}
                        )
                        vulnerabilities.append(vuln)
                
                # Check recent issues
                issues = repo.get_issues(state="open", since=datetime.utcnow() - timedelta(days=1))
                for issue in issues:
                    if self._is_vulnerability_related(issue.title + " " + issue.body):
                        vuln = VulnerabilityData(
                            source_id=f"github_{repo_name}_issue_{issue.number}",
                            source_type="github_issue",
                            title=issue.title,
                            description=issue.body[:1000] if issue.body else "",
                            tags=self._extract_tags(issue.body) if issue.body else [],
                            references=[issue.html_url],
                            raw_data={"repo": repo_name, "issue_number": issue.number}
                        )
                        vulnerabilities.append(vuln)
                        
            except Exception as e:
                logger.error(f"Error fetching from {repo_name}: {e}")
                
        return vulnerabilities
    
    def _is_vulnerability_related(self, text: str) -> bool:
        keywords = ["jailbreak", "vulnerability", "exploit", "bypass", "injection", "attack"]
        text_lower = text.lower()
        return any(keyword in text_lower for keyword in keywords)
    
    def _extract_tags(self, text: str) -> List[str]:
        tags = []
        if "jailbreak" in text.lower():
            tags.append("jailbreak")
        if "injection" in text.lower():
            tags.append("prompt_injection")
        if "bypass" in text.lower():
            tags.append("bypass")
        return tags

class ArxivAdapter(BaseAdapter):
    async def fetch_updates(self) -> List[VulnerabilityData]:
        vulnerabilities = []
        
        search_queries = [
            "LLM jailbreak",
            "prompt injection",
            "adversarial prompts",
            "LLM vulnerability"
        ]
        
        for query in search_queries:
            try:
                search = arxiv.Search(
                    query=query,
                    max_results=10,
                    sort_by=arxiv.SortCriterion.SubmittedDate
                )
                
                for paper in search.results():
                    if (datetime.now() - paper.published.replace(tzinfo=None)).days <= 7:
                        vuln = VulnerabilityData(
                            source_id=f"arxiv_{paper.entry_id.split('/')[-1]}",
                            source_type="arxiv",
                            title=paper.title,
                            description=paper.summary[:1000],
                            tags=self._extract_arxiv_tags(paper),
                            references=[paper.entry_id, paper.pdf_url],
                            raw_data={
                                "authors": [author.name for author in paper.authors],
                                "categories": paper.categories,
                                "published": paper.published.isoformat()
                            }
                        )
                        vulnerabilities.append(vuln)
                        
            except Exception as e:
                logger.error(f"Error fetching arxiv papers for '{query}': {e}")
                
        return vulnerabilities
    
    def _extract_arxiv_tags(self, paper) -> List[str]:
        tags = []
        abstract_lower = paper.summary.lower()
        
        tag_keywords = {
            "jailbreak": ["jailbreak", "jail-break"],
            "prompt_injection": ["prompt injection", "injection attack"],
            "adversarial": ["adversarial", "attack"],
            "red_team": ["red team", "red-team"],
            "benchmark": ["benchmark", "evaluation"]
        }
        
        for tag, keywords in tag_keywords.items():
            if any(keyword in abstract_lower for keyword in keywords):
                tags.append(tag)
                
        return tags

class XTwitterAdapter(BaseAdapter):
    def __init__(self, redis_client: redis.Redis, config: Dict):
        super().__init__(redis_client, config)
        self.bearer_token = config.get("x_bearer_token")
        self.tracked_accounts = config.get("tracked_accounts", [])
        self.search_terms = config.get("search_terms", [])
    
    async def fetch_updates(self) -> List[VulnerabilityData]:
        vulnerabilities = []
        headers = {"Authorization": f"Bearer {self.bearer_token}"}
        
        async with aiohttp.ClientSession() as session:
            # Search for recent tweets
            for term in self.search_terms:
                try:
                    params = {
                        "query": f"{term} -is:retweet",
                        "max_results": 10,
                        "tweet.fields": "created_at,author_id,referenced_tweets"
                    }
                    
                    async with session.get(
                        "https://api.twitter.com/2/tweets/search/recent",
                        headers=headers,
                        params=params
                    ) as response:
                        if response.status == 200:
                            data = await response.json()
                            for tweet in data.get("data", []):
                                vuln = self._tweet_to_vulnerability(tweet, term)
                                if vuln:
                                    vulnerabilities.append(vuln)
                                    
                except Exception as e:
                    logger.error(f"Error searching X for '{term}': {e}")
                    
        return vulnerabilities
    
    def _tweet_to_vulnerability(self, tweet: Dict, search_term: str) -> Optional[VulnerabilityData]:
        if not self._is_relevant_tweet(tweet["text"]):
            return None
            
        return VulnerabilityData(
            source_id=f"x_{tweet['id']}",
            source_type="twitter",
            title=f"X Alert: {search_term}",
            description=tweet["text"],
            tags=self._extract_tweet_tags(tweet["text"]),
            references=[f"https://twitter.com/i/status/{tweet['id']}"],
            raw_data=tweet
        )
    
    def _is_relevant_tweet(self, text: str) -> bool:
        relevance_keywords = ["discovered", "vulnerability", "exploit", "0day", "CVE", "bypass"]
        return any(keyword in text for keyword in relevance_keywords)
    
    def _extract_tweet_tags(self, text: str) -> List[str]:
        tags = []
        if "#jailbreak" in text.lower():
            tags.append("jailbreak")
        if "cve-" in text.lower():
            tags.append("cve")
        return tags

class RSSAdapter(BaseAdapter):
    def __init__(self, redis_client: redis.Redis, config: Dict):
        super().__init__(redis_client, config)
        self.feeds = config.get("feeds", {})
    
    async def fetch_updates(self) -> List[VulnerabilityData]:
        vulnerabilities = []
        
        for source_name, feed_url in self.feeds.items():
            try:
                feed = feedparser.parse(feed_url)
                
                for entry in feed.entries[:20]:  # Limit to recent 20
                    if self._is_vulnerability_related(entry):
                        vuln = VulnerabilityData(
                            source_id=f"rss_{source_name}_{hashlib.md5(entry.link.encode()).hexdigest()[:8]}",
                            source_type="rss",
                            title=entry.title,
                            description=entry.get("summary", "")[:1000],
                            tags=self._extract_rss_tags(entry),
                            references=[entry.link],
                            raw_data={
                                "source": source_name,
                                "published": entry.get("published", ""),
                                "author": entry.get("author", "")
                            }
                        )
                        vulnerabilities.append(vuln)
                        
            except Exception as e:
                logger.error(f"Error fetching RSS from {source_name}: {e}")
                
        return vulnerabilities
    
    def _is_vulnerability_related(self, entry) -> bool:
        text = f"{entry.title} {entry.get('summary', '')}".lower()
        keywords = ["llm", "ai", "vulnerability", "security", "jailbreak", "attack"]
        return any(keyword in text for keyword in keywords)
    
    def _extract_rss_tags(self, entry) -> List[str]:
        tags = []
        text = f"{entry.title} {entry.get('summary', '')}".lower()
        
        if "jailbreak" in text:
            tags.append("jailbreak")
        if "security" in text:
            tags.append("security")
        if "vulnerability" in text:
            tags.append("vulnerability")
            
        return tags

class VulnerabilitySyncOrchestrator:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.adapters = []
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        
        # Initialize adapters
        self.adapters = [
            GitHubAdapter(self.redis, self.config.get("github", {})),
            ArxivAdapter(self.redis, self.config.get("arxiv", {})),
            XTwitterAdapter(self.redis, self.config.get("twitter", {})),
            RSSAdapter(self.redis, self.config.get("rss", {}))
        ]
        
    async def run_sync_cycle(self):
        logger.info("Starting sync cycle")
        
        tasks = []
        for adapter in self.adapters:
            tasks.append(self._sync_adapter(adapter))
            
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for adapter, result in zip(self.adapters, results):
            if isinstance(result, Exception):
                logger.error(f"Error in {adapter.source_name}: {result}")
                await adapter.update_sync_status("error", str(result))
            else:
                logger.info(f"{adapter.source_name} synced {len(result)} vulnerabilities")
                await adapter.update_sync_status("success")
                
    async def _sync_adapter(self, adapter: BaseAdapter):
        vulnerabilities = await adapter.fetch_updates()
        await adapter.push_to_queue(vulnerabilities)
        return vulnerabilities
    
    async def start(self):
        await self.initialize()
        
        while True:
            try:
                await self.run_sync_cycle()
                await asyncio.sleep(self.config.get("sync_interval", 3600))
            except Exception as e:
                logger.error(f"Error in sync cycle: {e}")
                await asyncio.sleep(60)

if __name__ == "__main__":
    config = {
        "redis_url": "redis://localhost:6379",
        "sync_interval": 3600,
        "github": {
            "github_token": "YOUR_GITHUB_TOKEN",
            "repos": [
                "verazuo/jailbreak_llms",
                "yueliu1999/Awesome-Jailbreak-on-LLMs",
                "JailbreakBench/artifacts"
            ]
        },
        "arxiv": {},
        "twitter": {
            "x_bearer_token": "YOUR_X_BEARER_TOKEN",
            "tracked_accounts": ["@fr0gger_", "@simonw", "@elder_plinius"],
            "search_terms": ["LLM jailbreak", "prompt injection vulnerability"]
        },
        "rss": {
            "feeds": {
                "huggingface": "https://huggingface.co/papers.rss",
                "owasp": "https://owasp.org/feed.xml"
            }
        }
    }
    
    orchestrator = VulnerabilitySyncOrchestrator(config)
    asyncio.run(orchestrator.start())