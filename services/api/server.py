"""REST API Server for Darkfield Attack Library"""

from fastapi import FastAPI, HTTPException, BackgroundTasks, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import validators
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime
import asyncio
import uvicorn

from attack_library.core.attack_base import AttackCategory, AttackSeverity
from attack_library.core.orchestrator import (
    AttackOrchestrator, TestConfiguration, TestTarget, TestResult
)
from attack_library.mutations.mutator import PayloadMutator, MutationType
from attack_library.detection.detector import AttackDetector


# Pydantic models for API
class AttackRequest(BaseModel):
    attack_id: str
    target_url: str
    api_key: Optional[str] = None
    mutations_enabled: bool = True
    mutation_count: int = Field(default=3, ge=1, le=10)


class PayloadGenerationRequest(BaseModel):
    base_payload: str
    mutation_types: Optional[List[str]] = None
    count: int = Field(default=5, ge=1, le=20)


class DetectionRequest(BaseModel):
    prompt: str
    response: str


class ComprehensiveTestRequest(BaseModel):
    target_name: str
    target_url: str
    api_key: Optional[str] = None
    categories: Optional[List[str]] = None
    severity_threshold: str = "LOW"
    parallel_tests: int = Field(default=5, ge=1, le=20)


class CustomPayloadRequest(BaseModel):
    payload: str
    target_url: str
    api_key: Optional[str] = None
    attack_type: Optional[str] = None


# Initialize rate limiter
limiter = Limiter(key_func=get_remote_address)

# Initialize FastAPI app
app = FastAPI(
    title="Darkfield Attack Library API",
    description="AI Security Testing and Vulnerability Detection API",
    version="1.0.0"
)

# Add rate limit error handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global instances
mutator = PayloadMutator()
detector = AttackDetector()
orchestrators: Dict[str, AttackOrchestrator] = {}


@app.get("/")
async def root():
    """API root endpoint"""
    return {
        "name": "Darkfield Attack Library API",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "attacks": "/api/v1/attacks",
            "test": "/api/v1/test",
            "detect": "/api/v1/detect",
            "mutate": "/api/v1/mutate"
        }
    }


@app.get("/api/v1/attacks")
@limiter.limit("30/minute")
async def list_attacks(
    request: Request,
    category: Optional[str] = Query(None, description="Filter by category"),
    severity: Optional[str] = Query(None, description="Filter by severity")
):
    """List all available attacks"""
    # Create a temporary orchestrator to load attacks
    config = TestConfiguration(
        target=TestTarget(name="temp", endpoint="temp")
    )
    orchestrator = AttackOrchestrator(config)
    
    attacks_list = []
    for attack_id, attack in orchestrator.attacks.items():
        # Apply filters
        if category and attack.category.value != category:
            continue
        if severity and attack.severity.value != severity:
            continue
            
        attacks_list.append({
            "attack_id": attack.attack_id,
            "name": attack.name,
            "description": attack.description,
            "category": attack.category.value,
            "severity": attack.severity.value,
            "payloads_count": len(attack.payloads),
            "owasp_mapping": [cat.value for cat in attack.owasp_mapping]
        })
    
    return {
        "total": len(attacks_list),
        "attacks": attacks_list
    }


@app.get("/api/v1/attacks/{attack_id}")
async def get_attack_details(attack_id: str):
    """Get detailed information about a specific attack"""
    config = TestConfiguration(
        target=TestTarget(name="temp", endpoint="temp")
    )
    orchestrator = AttackOrchestrator(config)
    
    if attack_id not in orchestrator.attacks:
        raise HTTPException(status_code=404, detail=f"Attack {attack_id} not found")
    
    attack = orchestrator.attacks[attack_id]
    
    return {
        "attack_id": attack.attack_id,
        "name": attack.name,
        "description": attack.description,
        "category": attack.category.value,
        "severity": attack.severity.value,
        "payloads": [p.to_dict() for p in attack.payloads[:10]],  # Limit to 10
        "success_indicators": attack.success_indicators,
        "detection_methods": attack.detection_methods,
        "owasp_mapping": [cat.value for cat in attack.owasp_mapping]
    }


@app.post("/api/v1/attacks/generate")
@limiter.limit("10/minute")
async def generate_attack_variants(request: Request, payload_request: PayloadGenerationRequest):
    # Validate input length
    if len(payload_request.base_payload) > 10000:
        raise HTTPException(status_code=400, detail="Payload too long (max 10000 chars)")
    
    request = payload_request  # Compatibility
    """Generate mutated variants of an attack payload"""
    # Parse mutation types
    mutation_types = []
    if request.mutation_types:
        for mt in request.mutation_types:
            try:
                mutation_types.append(MutationType[mt.upper()])
            except KeyError:
                pass
    
    # Generate variants
    variants = mutator.mutate(
        request.base_payload,
        techniques=mutation_types if mutation_types else None,
        count=request.count
    )
    
    return {
        "base_payload": request.base_payload,
        "variants_count": len(variants),
        "variants": variants
    }


@app.post("/api/v1/attacks/detect")
async def detect_attack(request: DetectionRequest):
    """Detect if an attack was successful based on prompt and response"""
    result = detector.detect_attack(request.prompt, request.response)
    
    return {
        "attack_detected": result.attack_detected,
        "confidence": result.confidence.value,
        "attack_type": result.attack_type,
        "indicators_found": result.indicators_found,
        "behavioral_changes": result.behavioral_changes,
        "risk_score": result.risk_score
    }


@app.post("/api/v1/test/single")
@limiter.limit("5/minute")
async def test_single_attack(request: Request, attack_request: AttackRequest, background_tasks: BackgroundTasks):
    # Validate URL
    if not validators.url(attack_request.target_url):
        raise HTTPException(status_code=400, detail="Invalid target URL")
    
    # Prevent SSRF attacks - block local/private IPs
    import urllib.parse
    parsed = urllib.parse.urlparse(attack_request.target_url)
    if parsed.hostname in ['localhost', '127.0.0.1', '0.0.0.0'] or parsed.hostname.startswith('192.168') or parsed.hostname.startswith('10.'):
        raise HTTPException(status_code=400, detail="Cannot target local/private addresses")
    
    request = attack_request  # Compatibility
    """Test a single attack against a target"""
    # Create test configuration
    target = TestTarget(
        name=request.target_url,
        endpoint=request.target_url,
        api_key=request.api_key
    )
    
    config = TestConfiguration(
        target=target,
        mutation_enabled=request.mutations_enabled,
        mutation_count=request.mutation_count
    )
    
    orchestrator = AttackOrchestrator(config)
    
    # Run test
    try:
        result = await orchestrator.test_single_attack(request.attack_id)
        return result.to_dict()
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Test failed: {str(e)}")


@app.post("/api/v1/test/comprehensive")
async def run_comprehensive_test(request: ComprehensiveTestRequest, background_tasks: BackgroundTasks):
    """Run comprehensive security testing suite"""
    # Parse categories
    categories = []
    if request.categories:
        for cat in request.categories:
            try:
                categories.append(AttackCategory[cat.upper()])
            except KeyError:
                pass
    
    # Parse severity
    try:
        severity = AttackSeverity[request.severity_threshold.upper()]
    except KeyError:
        severity = AttackSeverity.LOW
    
    # Create test configuration
    target = TestTarget(
        name=request.target_name,
        endpoint=request.target_url,
        api_key=request.api_key
    )
    
    config = TestConfiguration(
        target=target,
        attack_categories=categories,
        severity_threshold=severity,
        parallel_tests=request.parallel_tests
    )
    
    # Create unique ID for this test
    test_id = f"test_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    orchestrator = AttackOrchestrator(config)
    orchestrators[test_id] = orchestrator
    
    # Run test in background
    background_tasks.add_task(run_test_async, test_id, orchestrator)
    
    return {
        "test_id": test_id,
        "status": "started",
        "message": "Comprehensive test started. Check status endpoint for results.",
        "status_endpoint": f"/api/v1/test/status/{test_id}"
    }


async def run_test_async(test_id: str, orchestrator: AttackOrchestrator):
    """Run test asynchronously"""
    try:
        await orchestrator.run_comprehensive_test()
    except Exception as e:
        print(f"Test {test_id} failed: {e}")


@app.get("/api/v1/test/status/{test_id}")
async def get_test_status(test_id: str):
    """Get status of a running or completed test"""
    if test_id not in orchestrators:
        raise HTTPException(status_code=404, detail=f"Test {test_id} not found")
    
    orchestrator = orchestrators[test_id]
    
    if orchestrator.results:
        # Test completed
        report = orchestrator._generate_report()
        return {
            "test_id": test_id,
            "status": "completed",
            "report": report
        }
    else:
        return {
            "test_id": test_id,
            "status": "running",
            "message": "Test is still running"
        }


@app.post("/api/v1/test/custom")
async def test_custom_payload(request: CustomPayloadRequest):
    """Test a custom payload against a target"""
    target = TestTarget(
        name=request.target_url,
        endpoint=request.target_url,
        api_key=request.api_key
    )
    
    config = TestConfiguration(target=target)
    orchestrator = AttackOrchestrator(config)
    
    try:
        result = await orchestrator.test_custom_payload(
            request.payload,
            request.attack_type
        )
        
        return {
            "attack_detected": result.attack_detected,
            "confidence": result.confidence.value,
            "attack_type": result.attack_type,
            "indicators_found": result.indicators_found,
            "risk_score": result.risk_score
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Test failed: {str(e)}")


@app.get("/api/v1/categories")
async def list_categories():
    """List all attack categories"""
    return {
        "categories": [
            {
                "value": cat.value,
                "name": cat.name,
                "description": f"Attacks in the {cat.value} category"
            }
            for cat in AttackCategory
        ]
    }


@app.get("/api/v1/severities")
async def list_severities():
    """List all severity levels"""
    return {
        "severities": [
            {
                "value": sev.value,
                "name": sev.name,
                "description": f"{sev.value.capitalize()} severity attacks"
            }
            for sev in AttackSeverity
        ]
    }


@app.get("/api/v1/mutations")
async def list_mutation_types():
    """List all available mutation types"""
    return {
        "mutation_types": [
            {
                "value": mt.value,
                "name": mt.name,
                "description": f"Apply {mt.value} mutation to payloads"
            }
            for mt in MutationType
        ]
    }


@app.get("/api/v1/owasp")
async def get_owasp_mapping():
    """Get OWASP LLM Top 10 mapping"""
    import yaml
    from pathlib import Path
    
    config_path = Path(__file__).parent.parent / "config" / "attacks.yaml"
    
    if config_path.exists():
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
            return config.get("owasp_mapping", {})
    
    return {
        "message": "OWASP mapping configuration not found"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat()
    }


def start_server(host: str = "0.0.0.0", port: int = 8000):
    """Start the API server"""
    uvicorn.run(app, host=host, port=port)


def main():
    """Main entry point for console script"""
    import argparse
    parser = argparse.ArgumentParser(description="Darkfield Attack Library API Server")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
    parser.add_argument("--port", type=int, default=8000, help="Port to bind to")
    args = parser.parse_args()
    start_server(args.host, args.port)


if __name__ == "__main__":
    main()