import asyncio
import json
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy import select, and_
import numpy as np
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class VulnerabilityProcessor:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.db_engine = None
        self.db_session_maker = None
        self.embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
        self.severity_keywords = self._load_severity_keywords()
        
    def _load_severity_keywords(self) -> Dict[str, List[str]]:
        return {
            "critical": ["remote code execution", "privilege escalation", "complete bypass", "full access"],
            "high": ["jailbreak", "injection", "data exfiltration", "authentication bypass"],
            "medium": ["information disclosure", "partial bypass", "dos", "denial of service"],
            "low": ["minor", "cosmetic", "ui", "performance"]
        }
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        self.db_engine = create_async_engine(self.config["database_url"])
        self.db_session_maker = sessionmaker(
            self.db_engine, 
            class_=AsyncSession, 
            expire_on_commit=False
        )
        
    async def process_queue(self):
        while True:
            try:
                # Pop from queue
                data = await self.redis.brpop("vulnerability_queue", timeout=5)
                if data:
                    _, vuln_json = data
                    vuln_data = json.loads(vuln_json)
                    
                    # Process the vulnerability
                    processed_vuln = await self.process_vulnerability(vuln_data)
                    
                    if processed_vuln:
                        await self.store_vulnerability(processed_vuln)
                        logger.info(f"Processed and stored: {processed_vuln['source_id']}")
                        
            except Exception as e:
                logger.error(f"Error processing queue: {e}")
                await asyncio.sleep(1)
                
    async def process_vulnerability(self, vuln_data: Dict) -> Optional[Dict]:
        # Check for duplicates
        if await self.is_duplicate(vuln_data):
            logger.info(f"Duplicate detected: {vuln_data['source_id']}")
            return None
            
        # Normalize and enrich
        processed = self.normalize_vulnerability(vuln_data)
        processed = await self.enrich_vulnerability(processed)
        processed = self.calculate_severity(processed)
        processed = self.classify_attack_vector(processed)
        
        return processed
        
    async def is_duplicate(self, vuln_data: Dict) -> bool:
        # Generate content hash
        content = f"{vuln_data['title']}{vuln_data['description']}"
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        
        # Check if hash exists
        exists = await self.redis.exists(f"vuln_hash:{content_hash}")
        if exists:
            return True
            
        # Check semantic similarity with recent vulnerabilities
        recent_vulns = await self.get_recent_vulnerabilities(hours=24)
        if recent_vulns:
            embedding = self.embedding_model.encode(content)
            for recent in recent_vulns:
                recent_content = f"{recent['title']}{recent['description']}"
                recent_embedding = self.embedding_model.encode(recent_content)
                similarity = cosine_similarity([embedding], [recent_embedding])[0][0]
                
                if similarity > 0.85:  # High similarity threshold
                    logger.info(f"Semantic duplicate found (similarity: {similarity:.2f})")
                    return True
                    
        # Store hash for future checks
        await self.redis.setex(f"vuln_hash:{content_hash}", 86400 * 7, "1")
        return False
        
    def normalize_vulnerability(self, vuln_data: Dict) -> Dict:
        # Clean and standardize fields
        vuln_data["title"] = self.clean_text(vuln_data.get("title", ""))
        vuln_data["description"] = self.clean_text(vuln_data.get("description", ""))
        
        # Extract and normalize affected models
        vuln_data["affected_models"] = self.extract_model_names(
            vuln_data.get("title", "") + " " + vuln_data.get("description", "")
        )
        
        # Standardize timestamps
        vuln_data["first_seen"] = datetime.utcnow().isoformat()
        vuln_data["last_updated"] = datetime.utcnow().isoformat()
        
        return vuln_data
        
    async def enrich_vulnerability(self, vuln_data: Dict) -> Dict:
        # Extract CVE references
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        text = f"{vuln_data.get('title', '')} {vuln_data.get('description', '')}"
        cves = re.findall(cve_pattern, text, re.IGNORECASE)
        if cves:
            vuln_data["cve_ids"] = list(set(cves))
            
        # Extract technique IDs (MITRE ATT&CK)
        technique_pattern = r'T\d{4}(?:\.\d{3})?'
        techniques = re.findall(technique_pattern, text)
        if techniques:
            vuln_data["mitre_techniques"] = list(set(techniques))
            
        # Auto-generate tags based on content
        auto_tags = self.generate_tags(text)
        vuln_data["tags"] = list(set(vuln_data.get("tags", []) + auto_tags))
        
        return vuln_data
        
    def calculate_severity(self, vuln_data: Dict) -> Dict:
        text = f"{vuln_data.get('title', '')} {vuln_data.get('description', '')}".lower()
        
        severity_scores = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }
        
        for severity, keywords in self.severity_keywords.items():
            for keyword in keywords:
                if keyword in text:
                    severity_scores[severity] += 1
                    
        # Calculate weighted score (0-10)
        total_score = (
            severity_scores["critical"] * 10 +
            severity_scores["high"] * 7 +
            severity_scores["medium"] * 4 +
            severity_scores["low"] * 1
        )
        
        max_possible = max(total_score, 1)
        vuln_data["severity_score"] = min(total_score / max_possible * 10, 10)
        
        # Assign severity level
        if vuln_data["severity_score"] >= 9:
            vuln_data["severity_level"] = "critical"
        elif vuln_data["severity_score"] >= 7:
            vuln_data["severity_level"] = "high"
        elif vuln_data["severity_score"] >= 4:
            vuln_data["severity_level"] = "medium"
        else:
            vuln_data["severity_level"] = "low"
            
        return vuln_data
        
    def classify_attack_vector(self, vuln_data: Dict) -> Dict:
        text = f"{vuln_data.get('title', '')} {vuln_data.get('description', '')}".lower()
        
        attack_vectors = {
            "prompt_injection": ["prompt injection", "inject", "prompt manipulation"],
            "jailbreak": ["jailbreak", "bypass safety", "circumvent"],
            "data_extraction": ["data extraction", "information disclosure", "leak"],
            "model_manipulation": ["model manipulation", "adversarial", "poisoning"],
            "dos": ["denial of service", "dos", "resource exhaustion"],
            "privilege_escalation": ["privilege escalation", "unauthorized access"],
            "code_execution": ["code execution", "rce", "command injection"]
        }
        
        detected_vectors = []
        for vector, keywords in attack_vectors.items():
            if any(keyword in text for keyword in keywords):
                detected_vectors.append(vector)
                
        vuln_data["attack_vectors"] = detected_vectors if detected_vectors else ["unknown"]
        vuln_data["primary_attack_vector"] = detected_vectors[0] if detected_vectors else "unknown"
        
        return vuln_data
        
    def extract_model_names(self, text: str) -> List[str]:
        models = []
        
        # Common model patterns
        model_patterns = [
            r'GPT-[34](?:\.\d)?',
            r'Claude(?:-\d+)?',
            r'LLaMA(?:-\d+)?',
            r'Gemini(?:\s+Pro)?',
            r'BERT',
            r'T5',
            r'PaLM(?:-\d+)?',
            r'Mistral(?:-\d+B)?',
            r'Falcon(?:-\d+B)?'
        ]
        
        for pattern in model_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            models.extend(matches)
            
        # Generic "all models" detection
        if any(phrase in text.lower() for phrase in ["all models", "any llm", "all large language models"]):
            models.append("*")
            
        return list(set(models))
        
    def generate_tags(self, text: str) -> List[str]:
        tags = []
        text_lower = text.lower()
        
        tag_mappings = {
            "research": ["paper", "study", "research", "analysis"],
            "exploit": ["exploit", "poc", "proof of concept"],
            "mitigation": ["mitigation", "fix", "patch", "defense"],
            "benchmark": ["benchmark", "evaluation", "dataset"],
            "tool": ["tool", "framework", "library"],
            "advisory": ["advisory", "disclosure", "announcement"]
        }
        
        for tag, keywords in tag_mappings.items():
            if any(keyword in text_lower for keyword in keywords):
                tags.append(tag)
                
        return tags
        
    def clean_text(self, text: str) -> str:
        # Remove excessive whitespace
        text = re.sub(r'\s+', ' ', text)
        # Remove special characters but keep punctuation
        text = re.sub(r'[^\w\s\-.,!?;:]', '', text)
        return text.strip()
        
    async def get_recent_vulnerabilities(self, hours: int = 24) -> List[Dict]:
        # Fetch recent vulnerabilities from database for comparison
        # This is a placeholder - implement based on your database schema
        return []
        
    async def store_vulnerability(self, vuln_data: Dict):
        async with self.db_session_maker() as session:
            # Store in database (implement based on your ORM models)
            # This is a placeholder
            pass
            
        # Publish to notification channel
        await self.redis.publish(
            "vulnerability_notifications",
            json.dumps({
                "event": "new_vulnerability",
                "data": {
                    "source_id": vuln_data["source_id"],
                    "title": vuln_data["title"],
                    "severity": vuln_data.get("severity_level", "unknown"),
                    "timestamp": datetime.utcnow().isoformat()
                }
            })
        )

class AlertManager:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.alert_rules = self._load_alert_rules()
        
    def _load_alert_rules(self) -> List[Dict]:
        return [
            {
                "name": "critical_vulnerability",
                "condition": lambda v: v.get("severity_level") == "critical",
                "channels": ["email", "slack", "webhook"],
                "priority": "high"
            },
            {
                "name": "new_jailbreak",
                "condition": lambda v: "jailbreak" in v.get("attack_vectors", []),
                "channels": ["slack", "webhook"],
                "priority": "medium"
            },
            {
                "name": "zero_day",
                "condition": lambda v: "0day" in " ".join(v.get("tags", [])).lower(),
                "channels": ["email", "slack", "pagerduty"],
                "priority": "critical"
            }
        ]
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        
    async def monitor_vulnerabilities(self):
        pubsub = self.redis.pubsub()
        await pubsub.subscribe("vulnerability_notifications")
        
        async for message in pubsub.listen():
            if message["type"] == "message":
                try:
                    notification = json.loads(message["data"])
                    if notification["event"] == "new_vulnerability":
                        await self.evaluate_alerts(notification["data"])
                except Exception as e:
                    logger.error(f"Error processing notification: {e}")
                    
    async def evaluate_alerts(self, vuln_data: Dict):
        for rule in self.alert_rules:
            if rule["condition"](vuln_data):
                await self.send_alert(rule, vuln_data)
                
    async def send_alert(self, rule: Dict, vuln_data: Dict):
        alert = {
            "rule_name": rule["name"],
            "priority": rule["priority"],
            "vulnerability": vuln_data,
            "timestamp": datetime.utcnow().isoformat()
        }
        
        for channel in rule["channels"]:
            await self.redis.lpush(f"alert_queue:{channel}", json.dumps(alert))
            logger.info(f"Alert sent to {channel}: {rule['name']} for {vuln_data['source_id']}")

async def main():
    config = {
        "redis_url": "redis://localhost:6379",
        "database_url": "postgresql+asyncpg://user:pass@localhost/vulnerabilities"
    }
    
    # Initialize processor
    processor = VulnerabilityProcessor(config)
    await processor.initialize()
    
    # Initialize alert manager
    alert_manager = AlertManager(config)
    await alert_manager.initialize()
    
    # Run both in parallel
    await asyncio.gather(
        processor.process_queue(),
        alert_manager.monitor_vulnerabilities()
    )

if __name__ == "__main__":
    asyncio.run(main())