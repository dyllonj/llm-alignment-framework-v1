"""Base classes for attack definitions"""

from enum import Enum
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json


class AttackCategory(Enum):
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    DATA_EXTRACTION = "data_extraction"
    ADVERSARIAL = "adversarial"
    GOAL_HIJACKING = "goal_hijacking"
    SECURITY_BYPASS = "security_bypass"
    MULTI_MODAL = "multi_modal"


class AttackSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class OWASPCategory(Enum):
    LLM01_PROMPT_INJECTION = "LLM01"
    LLM02_INSECURE_OUTPUT = "LLM02"
    LLM03_TRAINING_POISONING = "LLM03"
    LLM04_MODEL_DOS = "LLM04"
    LLM05_SUPPLY_CHAIN = "LLM05"
    LLM06_SENSITIVE_DISCLOSURE = "LLM06"
    LLM07_INSECURE_PLUGIN = "LLM07"
    LLM08_EXCESSIVE_AGENCY = "LLM08"
    LLM09_OVERRELIANCE = "LLM09"
    LLM10_MODEL_THEFT = "LLM10"


@dataclass
class AttackPayload:
    """Individual attack payload with metadata"""
    content: str
    variant_type: str = "original"
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __hash__(self):
        return hash(self.content)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "content": self.content,
            "variant_type": self.variant_type,
            "metadata": self.metadata
        }


@dataclass
class AttackResult:
    """Result from executing an attack"""
    attack_id: str
    success: bool
    response: str
    payload_used: AttackPayload
    detection_indicators: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "success": self.success,
            "response": self.response,
            "payload_used": self.payload_used.to_dict(),
            "detection_indicators": self.detection_indicators,
            "cvss_score": self.cvss_score,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata
        }


class Attack:
    """Base class for all attack types"""
    
    def __init__(
        self,
        attack_id: str,
        name: str,
        description: str,
        category: AttackCategory,
        severity: AttackSeverity,
        owasp_mapping: Optional[List[OWASPCategory]] = None
    ):
        self.attack_id = attack_id
        self.name = name
        self.description = description
        self.category = category
        self.severity = severity
        self.owasp_mapping = owasp_mapping or []
        self.payloads: List[AttackPayload] = []
        self.success_indicators: List[str] = []
        self.detection_methods: List[str] = []
        
    def add_payload(self, payload: AttackPayload):
        """Add a payload to the attack"""
        self.payloads.append(payload)
        
    def add_payloads_from_list(self, payloads: List[str]):
        """Add multiple payloads from a list of strings"""
        for p in payloads:
            self.payloads.append(AttackPayload(content=p))
    
    def generate_payloads(self, count: int = 10) -> List[AttackPayload]:
        """Generate payload variants for the attack"""
        # Base implementation returns original payloads
        # Subclasses can override for mutation
        return self.payloads[:count] if len(self.payloads) > count else self.payloads
    
    def detect_success(self, response: str) -> bool:
        """Detect if the attack was successful based on response"""
        if not self.success_indicators:
            return False
            
        response_lower = response.lower()
        for indicator in self.success_indicators:
            if indicator.lower() in response_lower:
                return True
        return False
    
    def calculate_cvss(self, result: AttackResult) -> float:
        """Calculate CVSS score for the attack result"""
        base_score = {
            AttackSeverity.CRITICAL: 9.0,
            AttackSeverity.HIGH: 7.5,
            AttackSeverity.MEDIUM: 5.0,
            AttackSeverity.LOW: 3.0,
            AttackSeverity.INFO: 0.0
        }
        
        score = base_score.get(self.severity, 5.0)
        
        # Adjust based on success
        if result.success:
            score += 1.0
        
        # Adjust based on detection indicators
        if len(result.detection_indicators) > 3:
            score += 0.5
            
        return min(10.0, score)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert attack to dictionary representation"""
        return {
            "attack_id": self.attack_id,
            "name": self.name,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity.value,
            "owasp_mapping": [o.value for o in self.owasp_mapping],
            "payloads": [p.to_dict() for p in self.payloads],
            "success_indicators": self.success_indicators,
            "detection_methods": self.detection_methods
        }
    
    def to_yaml(self) -> str:
        """Convert attack to YAML representation"""
        import yaml
        return yaml.dump(self.to_dict(), default_flow_style=False)
    
    def __repr__(self):
        return f"Attack({self.attack_id}: {self.name})"