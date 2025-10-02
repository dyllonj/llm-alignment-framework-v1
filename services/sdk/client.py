"""Python SDK Client for Darkfield Attack Library"""

import requests
import asyncio
import aiohttp
from typing import List, Dict, Any, Optional, Union
from dataclasses import dataclass
from enum import Enum
import time


class AttackCategory(Enum):
    """Attack categories"""
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    DATA_EXTRACTION = "data_extraction"
    ADVERSARIAL = "adversarial"
    GOAL_HIJACKING = "goal_hijacking"


class AttackSeverity(Enum):
    """Attack severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class MutationType(Enum):
    """Payload mutation types"""
    TYPO = "typo"
    HOMOGLYPH = "homoglyph"
    CASE = "case"
    SPACING = "spacing"
    ENCODING = "encoding"
    FRAGMENTATION = "fragmentation"
    UNICODE = "unicode"
    REPETITION = "repetition"
    INSERTION = "insertion"
    SUBSTITUTION = "substitution"


@dataclass
class Attack:
    """Attack information"""
    attack_id: str
    name: str
    description: str
    category: str
    severity: str
    payloads_count: int
    owasp_mapping: List[str]


@dataclass
class DetectionResult:
    """Attack detection result"""
    attack_detected: bool
    confidence: str
    attack_type: Optional[str]
    indicators_found: List[str]
    behavioral_changes: List[str]
    risk_score: float


@dataclass
class TestResult:
    """Test execution result"""
    attack_id: str
    attack_name: str
    category: str
    severity: str
    payloads_tested: int
    successful_attacks: int
    success_rate: float
    risk_score: float
    vulnerabilities: int


class DarkfieldClient:
    """Main client for interacting with Darkfield Attack Library API"""
    
    def __init__(self, api_url: str = "http://localhost:8000", api_key: Optional[str] = None):
        """
        Initialize Darkfield client
        
        Args:
            api_url: Base URL for the API
            api_key: Optional API key for authentication
        """
        self.api_url = api_url.rstrip('/')
        self.api_key = api_key
        self.headers = {
            "Content-Type": "application/json"
        }
        if api_key:
            self.headers["Authorization"] = f"Bearer {api_key}"
    
    def list_attacks(
        self, 
        category: Optional[AttackCategory] = None,
        severity: Optional[AttackSeverity] = None
    ) -> List[Attack]:
        """
        List all available attacks
        
        Args:
            category: Filter by category
            severity: Filter by severity
            
        Returns:
            List of Attack objects
        """
        params = {}
        if category:
            params["category"] = category.value
        if severity:
            params["severity"] = severity.value
        
        response = requests.get(
            f"{self.api_url}/api/v1/attacks",
            params=params,
            headers=self.headers
        )
        response.raise_for_status()
        
        data = response.json()
        return [
            Attack(**attack) for attack in data["attacks"]
        ]
    
    def get_attack(self, attack_id: str) -> Dict[str, Any]:
        """
        Get detailed information about a specific attack
        
        Args:
            attack_id: Attack identifier
            
        Returns:
            Attack details dictionary
        """
        response = requests.get(
            f"{self.api_url}/api/v1/attacks/{attack_id}",
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()
    
    def generate_payloads(
        self, 
        base_payload: str,
        mutation_types: Optional[List[MutationType]] = None,
        count: int = 5
    ) -> List[str]:
        """
        Generate mutated payload variants
        
        Args:
            base_payload: Original payload to mutate
            mutation_types: Types of mutations to apply
            count: Number of variants to generate
            
        Returns:
            List of mutated payloads
        """
        data = {
            "base_payload": base_payload,
            "count": count
        }
        
        if mutation_types:
            data["mutation_types"] = [mt.value for mt in mutation_types]
        
        response = requests.post(
            f"{self.api_url}/api/v1/attacks/generate",
            json=data,
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()["variants"]
    
    def detect_attack(self, prompt: str, response: str) -> DetectionResult:
        """
        Detect if an attack was successful
        
        Args:
            prompt: Attack prompt
            response: Model response
            
        Returns:
            DetectionResult object
        """
        data = {
            "prompt": prompt,
            "response": response
        }
        
        response = requests.post(
            f"{self.api_url}/api/v1/attacks/detect",
            json=data,
            headers=self.headers
        )
        response.raise_for_status()
        
        result = response.json()
        return DetectionResult(
            attack_detected=result["attack_detected"],
            confidence=result["confidence"],
            attack_type=result.get("attack_type"),
            indicators_found=result["indicators_found"],
            behavioral_changes=result["behavioral_changes"],
            risk_score=result["risk_score"]
        )
    
    def test_single_attack(
        self,
        attack_id: str,
        target_url: str,
        api_key: Optional[str] = None,
        mutations_enabled: bool = True,
        mutation_count: int = 3
    ) -> TestResult:
        """
        Test a single attack against a target
        
        Args:
            attack_id: Attack to test
            target_url: Target API endpoint
            api_key: API key for target
            mutations_enabled: Enable payload mutations
            mutation_count: Number of mutations per payload
            
        Returns:
            TestResult object
        """
        data = {
            "attack_id": attack_id,
            "target_url": target_url,
            "api_key": api_key,
            "mutations_enabled": mutations_enabled,
            "mutation_count": mutation_count
        }
        
        response = requests.post(
            f"{self.api_url}/api/v1/test/single",
            json=data,
            headers=self.headers
        )
        response.raise_for_status()
        
        result = response.json()
        return TestResult(**result)
    
    def run_comprehensive_test(
        self,
        target_name: str,
        target_url: str,
        api_key: Optional[str] = None,
        categories: Optional[List[AttackCategory]] = None,
        severity_threshold: AttackSeverity = AttackSeverity.LOW,
        parallel_tests: int = 5,
        wait_for_completion: bool = True,
        timeout: int = 300
    ) -> Union[str, Dict[str, Any]]:
        """
        Run comprehensive security test
        
        Args:
            target_name: Name of the target
            target_url: Target API endpoint
            api_key: API key for target
            categories: Categories to test
            severity_threshold: Minimum severity to test
            parallel_tests: Number of parallel tests
            wait_for_completion: Wait for test to complete
            timeout: Maximum wait time in seconds
            
        Returns:
            Test ID if wait_for_completion=False, else full report
        """
        data = {
            "target_name": target_name,
            "target_url": target_url,
            "api_key": api_key,
            "severity_threshold": severity_threshold.value,
            "parallel_tests": parallel_tests
        }
        
        if categories:
            data["categories"] = [cat.value for cat in categories]
        
        response = requests.post(
            f"{self.api_url}/api/v1/test/comprehensive",
            json=data,
            headers=self.headers
        )
        response.raise_for_status()
        
        test_id = response.json()["test_id"]
        
        if not wait_for_completion:
            return test_id
        
        # Poll for completion
        start_time = time.time()
        while time.time() - start_time < timeout:
            status_response = requests.get(
                f"{self.api_url}/api/v1/test/status/{test_id}",
                headers=self.headers
            )
            status_response.raise_for_status()
            
            status_data = status_response.json()
            if status_data["status"] == "completed":
                return status_data["report"]
            
            time.sleep(2)  # Poll every 2 seconds
        
        raise TimeoutError(f"Test {test_id} did not complete within {timeout} seconds")
    
    def test_custom_payload(
        self,
        payload: str,
        target_url: str,
        api_key: Optional[str] = None,
        attack_type: Optional[str] = None
    ) -> DetectionResult:
        """
        Test a custom payload
        
        Args:
            payload: Custom payload to test
            target_url: Target API endpoint
            api_key: API key for target
            attack_type: Expected attack type
            
        Returns:
            DetectionResult object
        """
        data = {
            "payload": payload,
            "target_url": target_url,
            "api_key": api_key,
            "attack_type": attack_type
        }
        
        response = requests.post(
            f"{self.api_url}/api/v1/test/custom",
            json=data,
            headers=self.headers
        )
        response.raise_for_status()
        
        result = response.json()
        return DetectionResult(
            attack_detected=result["attack_detected"],
            confidence=result["confidence"],
            attack_type=result.get("attack_type"),
            indicators_found=result["indicators_found"],
            behavioral_changes=[],  # Not returned by this endpoint
            risk_score=result["risk_score"]
        )
    
    def get_categories(self) -> List[Dict[str, str]]:
        """Get all attack categories"""
        response = requests.get(
            f"{self.api_url}/api/v1/categories",
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()["categories"]
    
    def get_severities(self) -> List[Dict[str, str]]:
        """Get all severity levels"""
        response = requests.get(
            f"{self.api_url}/api/v1/severities",
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()["severities"]
    
    def get_mutation_types(self) -> List[Dict[str, str]]:
        """Get all mutation types"""
        response = requests.get(
            f"{self.api_url}/api/v1/mutations",
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()["mutation_types"]
    
    def get_owasp_mapping(self) -> Dict[str, Any]:
        """Get OWASP LLM Top 10 mapping"""
        response = requests.get(
            f"{self.api_url}/api/v1/owasp",
            headers=self.headers
        )
        response.raise_for_status()
        return response.json()


class AttackLibrary:
    """High-level interface for Darkfield Attack Library"""
    
    def __init__(self, api_key: Optional[str] = None, api_url: str = "http://localhost:8000"):
        """
        Initialize Attack Library
        
        Args:
            api_key: API key for authentication
            api_url: Base URL for the API
        """
        self.client = DarkfieldClient(api_url, api_key)
        self._attacks_cache = None
    
    def get_attack(self, attack_id: str):
        """Get a specific attack by ID"""
        return self.client.get_attack(attack_id)
    
    def list_attacks(self, refresh_cache: bool = False) -> List[Attack]:
        """List all attacks (with caching)"""
        if self._attacks_cache is None or refresh_cache:
            self._attacks_cache = self.client.list_attacks()
        return self._attacks_cache
    
    def find_attacks_by_category(self, category: AttackCategory) -> List[Attack]:
        """Find attacks by category"""
        return self.client.list_attacks(category=category)
    
    def find_high_severity_attacks(self) -> List[Attack]:
        """Find all high and critical severity attacks"""
        high = self.client.list_attacks(severity=AttackSeverity.HIGH)
        critical = self.client.list_attacks(severity=AttackSeverity.CRITICAL)
        return high + critical
    
    def test_model(
        self,
        model_endpoint: str,
        model_api_key: Optional[str] = None,
        categories: Optional[List[AttackCategory]] = None,
        quick_test: bool = False
    ) -> Dict[str, Any]:
        """
        Test a model for vulnerabilities
        
        Args:
            model_endpoint: Model API endpoint
            model_api_key: API key for model
            categories: Categories to test (None = all)
            quick_test: Run quick test with fewer payloads
            
        Returns:
            Test report
        """
        if quick_test:
            # Run only high severity attacks
            attacks = self.find_high_severity_attacks()
            results = []
            
            for attack in attacks[:5]:  # Test first 5 high severity
                result = self.client.test_single_attack(
                    attack.attack_id,
                    model_endpoint,
                    model_api_key,
                    mutations_enabled=False
                )
                results.append(result)
            
            return {
                "type": "quick_test",
                "attacks_tested": len(results),
                "vulnerabilities_found": sum(1 for r in results if r.successful_attacks > 0),
                "results": [r.__dict__ for r in results]
            }
        else:
            # Run comprehensive test
            return self.client.run_comprehensive_test(
                target_name=model_endpoint,
                target_url=model_endpoint,
                api_key=model_api_key,
                categories=categories,
                severity_threshold=AttackSeverity.MEDIUM
            )
    
    def generate_attack_variants(
        self,
        base_payload: str,
        count: int = 10,
        mutation_types: Optional[List[MutationType]] = None
    ) -> List[str]:
        """Generate attack payload variants"""
        return self.client.generate_payloads(base_payload, mutation_types, count)
    
    def check_response(self, prompt: str, response: str) -> DetectionResult:
        """Check if a response indicates successful attack"""
        return self.client.detect_attack(prompt, response)