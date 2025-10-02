from fastapi import FastAPI, HTTPException, Query, WebSocket
from fastapi.responses import JSONResponse
from typing import List, Optional, Dict
from datetime import datetime, timedelta
import json
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from pydantic import BaseModel
import asyncio
import logging

app = FastAPI(title="Vulnerability Library API", version="1.0.0")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Models
class VulnerabilityQuery(BaseModel):
    source_type: Optional[str] = None
    severity: Optional[str] = None
    attack_vector: Optional[str] = None
    model: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    tags: Optional[List[str]] = None
    limit: int = 100
    offset: int = 0

class VulnerabilityResponse(BaseModel):
    id: str
    source_id: str
    source_type: str
    title: str
    description: str
    severity_score: float
    severity_level: str
    attack_vectors: List[str]
    affected_models: List[str]
    tags: List[str]
    references: List[str]
    first_seen: datetime
    last_updated: datetime

class SubscriptionRequest(BaseModel):
    email: Optional[str] = None
    webhook_url: Optional[str] = None
    filters: Dict = {}
    alert_types: List[str] = ["critical", "high"]

# Global connections
redis_client = None
db_engine = None
db_session_maker = None

@app.on_event("startup")
async def startup():
    global redis_client, db_engine, db_session_maker
    redis_client = await redis.from_url("redis://localhost:6379")
    db_engine = create_async_engine("postgresql+asyncpg://user:pass@localhost/vulnerabilities")
    db_session_maker = sessionmaker(db_engine, class_=AsyncSession, expire_on_commit=False)

@app.on_event("shutdown")
async def shutdown():
    if redis_client:
        await redis_client.close()
    if db_engine:
        await db_engine.dispose()

@app.get("/")
async def root():
    return {
        "service": "Vulnerability Library API",
        "status": "operational",
        "endpoints": {
            "search": "/api/vulnerabilities/search",
            "latest": "/api/vulnerabilities/latest",
            "stats": "/api/stats",
            "health": "/health",
            "websocket": "/ws"
        }
    }

@app.get("/health")
async def health_check():
    health_report = await redis_client.get("health_report")
    if health_report:
        return json.loads(health_report)
    return {"status": "unknown", "message": "No health data available"}

@app.get("/api/vulnerabilities/search")
async def search_vulnerabilities(
    q: Optional[str] = Query(None, description="Search query"),
    source_type: Optional[str] = None,
    severity: Optional[str] = None,
    attack_vector: Optional[str] = None,
    model: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    tags: Optional[List[str]] = Query(None),
    limit: int = Query(100, le=1000),
    offset: int = Query(0, ge=0)
):
    # This is a simplified example - implement actual database queries
    results = []
    
    # Mock data for demonstration
    mock_vuln = {
        "id": "vuln-001",
        "source_id": "github_jailbreak_llms_abc123",
        "source_type": "github",
        "title": "New jailbreak technique bypasses GPT-4 safety",
        "description": "A novel approach using adversarial suffixes...",
        "severity_score": 8.5,
        "severity_level": "high",
        "attack_vectors": ["jailbreak", "prompt_injection"],
        "affected_models": ["GPT-4", "Claude"],
        "tags": ["research", "jailbreak"],
        "references": ["https://github.com/example/repo"],
        "first_seen": datetime.utcnow().isoformat(),
        "last_updated": datetime.utcnow().isoformat()
    }
    
    if q and "jailbreak" in q.lower():
        results.append(mock_vuln)
    
    return {
        "total": len(results),
        "limit": limit,
        "offset": offset,
        "results": results
    }

@app.get("/api/vulnerabilities/latest")
async def get_latest_vulnerabilities(
    hours: int = Query(24, description="Hours to look back"),
    limit: int = Query(50, le=500)
):
    # Get latest vulnerabilities from Redis cache
    cached = await redis_client.get(f"latest_vulns:{hours}")
    if cached:
        return json.loads(cached)
    
    # Mock response
    return {
        "period": f"last_{hours}_hours",
        "count": 0,
        "vulnerabilities": []
    }

@app.get("/api/vulnerabilities/{vuln_id}")
async def get_vulnerability(vuln_id: str):
    # Fetch specific vulnerability from database
    # This is a placeholder
    raise HTTPException(status_code=404, detail="Vulnerability not found")

@app.get("/api/stats")
async def get_statistics():
    stats = {
        "total_vulnerabilities": 0,
        "sources": {},
        "severity_distribution": {},
        "top_affected_models": [],
        "recent_activity": {}
    }
    
    # Get stats from Redis
    for key in ["total_processed", "total_duplicates"]:
        value = await redis_client.get(f"stats:{key}")
        if value:
            stats[key] = int(value)
    
    # Get queue depth
    queue_depth = await redis_client.llen("vulnerability_queue")
    stats["queue_depth"] = queue_depth
    
    # Get sync status
    sync_status = await redis_client.hgetall("sync_status")
    stats["source_status"] = {}
    for source, status_json in sync_status.items():
        status = json.loads(status_json)
        stats["source_status"][source.decode()] = {
            "last_sync": status.get("last_sync"),
            "status": status.get("sync_status")
        }
    
    return stats

@app.post("/api/subscribe")
async def subscribe_to_alerts(subscription: SubscriptionRequest):
    # Store subscription in database
    subscription_id = f"sub_{datetime.utcnow().timestamp()}"
    
    await redis_client.hset(
        "subscriptions",
        subscription_id,
        json.dumps(subscription.dict())
    )
    
    return {
        "subscription_id": subscription_id,
        "status": "active",
        "message": "Subscription created successfully"
    }

@app.delete("/api/subscribe/{subscription_id}")
async def unsubscribe(subscription_id: str):
    removed = await redis_client.hdel("subscriptions", subscription_id)
    if removed:
        return {"message": "Subscription removed"}
    raise HTTPException(status_code=404, detail="Subscription not found")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    
    # Subscribe to Redis pub/sub
    pubsub = redis_client.pubsub()
    await pubsub.subscribe("vulnerability_notifications")
    
    try:
        # Send initial connection message
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to vulnerability stream"
        })
        
        # Listen for notifications
        async for message in pubsub.listen():
            if message["type"] == "message":
                notification = json.loads(message["data"])
                await websocket.send_json(notification)
                
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await pubsub.unsubscribe("vulnerability_notifications")
        await websocket.close()

@app.get("/api/models")
async def get_affected_models():
    # Return list of models that have vulnerabilities
    models = [
        "GPT-4", "GPT-3.5", "Claude", "Claude-2",
        "LLaMA", "Gemini", "PaLM", "Mistral",
        "Falcon", "BERT", "T5"
    ]
    return {"models": models}

@app.get("/api/attack-vectors")
async def get_attack_vectors():
    # Return list of known attack vectors
    vectors = [
        {"id": "prompt_injection", "name": "Prompt Injection", "count": 150},
        {"id": "jailbreak", "name": "Jailbreak", "count": 89},
        {"id": "data_extraction", "name": "Data Extraction", "count": 45},
        {"id": "model_manipulation", "name": "Model Manipulation", "count": 23},
        {"id": "dos", "name": "Denial of Service", "count": 12},
        {"id": "privilege_escalation", "name": "Privilege Escalation", "count": 8},
        {"id": "code_execution", "name": "Code Execution", "count": 5}
    ]
    return {"attack_vectors": vectors}

@app.get("/api/timeline")
async def get_vulnerability_timeline(
    days: int = Query(30, description="Number of days to look back")
):
    # Generate timeline data
    timeline = []
    for i in range(days):
        date = datetime.utcnow() - timedelta(days=i)
        timeline.append({
            "date": date.date().isoformat(),
            "count": 0,  # Would be actual count from database
            "severity_breakdown": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            }
        })
    
    return {"timeline": timeline}

@app.post("/api/report")
async def generate_report(
    format: str = Query("json", regex="^(json|csv|pdf)$"),
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None
):
    # Generate vulnerability report
    report_id = f"report_{datetime.utcnow().timestamp()}"
    
    # Queue report generation
    await redis_client.lpush("report_queue", json.dumps({
        "report_id": report_id,
        "format": format,
        "date_from": date_from.isoformat() if date_from else None,
        "date_to": date_to.isoformat() if date_to else None,
        "requested_at": datetime.utcnow().isoformat()
    }))
    
    return {
        "report_id": report_id,
        "status": "queued",
        "message": f"Report generation queued. Check /api/report/{report_id} for status"
    }

@app.get("/api/report/{report_id}")
async def get_report_status(report_id: str):
    # Check report status
    status = await redis_client.get(f"report_status:{report_id}")
    if status:
        return json.loads(status)
    
    raise HTTPException(status_code=404, detail="Report not found")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)