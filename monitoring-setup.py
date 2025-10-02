import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List
import redis.asyncio as redis
from prometheus_client import Counter, Gauge, Histogram, start_http_server
import aiohttp
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Prometheus metrics
vuln_processed_counter = Counter('vulnerabilities_processed_total', 'Total vulnerabilities processed', ['source', 'severity'])
vuln_queue_depth = Gauge('vulnerability_queue_depth', 'Current depth of vulnerability queue')
sync_success_rate = Gauge('sync_success_rate', 'Success rate of source syncs', ['source'])
processing_duration = Histogram('vulnerability_processing_duration_seconds', 'Time to process vulnerability')
alert_sent_counter = Counter('alerts_sent_total', 'Total alerts sent', ['channel', 'priority'])
dedup_rate = Gauge('deduplication_rate', 'Rate of duplicate vulnerabilities detected')

class MonitoringService:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.metrics_history = {}
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        start_http_server(8080)  # Prometheus metrics endpoint
        logger.info("Monitoring service initialized on port 8080")
        
    async def collect_metrics(self):
        while True:
            try:
                # Queue metrics
                queue_length = await self.redis.llen("vulnerability_queue")
                vuln_queue_depth.set(queue_length)
                
                # Sync status metrics
                sync_status = await self.redis.hgetall("sync_status")
                for source, status_json in sync_status.items():
                    status = json.loads(status_json)
                    if status.get("sync_status") == "success":
                        sync_success_rate.labels(source=source.decode()).set(1.0)
                    else:
                        sync_success_rate.labels(source=source.decode()).set(0.0)
                        
                # Calculate deduplication rate
                await self.calculate_dedup_rate()
                
                # Check thresholds and create alerts
                await self.check_alert_thresholds()
                
                await asyncio.sleep(30)  # Collect metrics every 30 seconds
                
            except Exception as e:
                logger.error(f"Error collecting metrics: {e}")
                await asyncio.sleep(10)
                
    async def calculate_dedup_rate(self):
        # Get recent processing stats
        total_processed = await self.redis.get("stats:total_processed") or 0
        total_duplicates = await self.redis.get("stats:total_duplicates") or 0
        
        if int(total_processed) > 0:
            rate = int(total_duplicates) / int(total_processed)
            dedup_rate.set(rate)
            
    async def check_alert_thresholds(self):
        alerts = []
        
        # Check queue depth
        queue_length = await self.redis.llen("vulnerability_queue")
        if queue_length > 1000:
            alerts.append({
                "type": "queue_overflow",
                "message": f"Queue depth critical: {queue_length} items",
                "severity": "high"
            })
            
        # Check sync failures
        sync_status = await self.redis.hgetall("sync_status")
        for source, status_json in sync_status.items():
            status = json.loads(status_json)
            if status.get("error_count", 0) > 3:
                alerts.append({
                    "type": "sync_failure",
                    "message": f"Source {source.decode()} failing repeatedly",
                    "severity": "medium"
                })
                
        # Send alerts
        for alert in alerts:
            await self.send_monitoring_alert(alert)
            
    async def send_monitoring_alert(self, alert: Dict):
        # Send to monitoring alert queue
        await self.redis.lpush("monitoring_alerts", json.dumps(alert))
        logger.warning(f"Monitoring alert: {alert}")

class HealthChecker:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.health_status = {}
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        
    async def run_health_checks(self):
        while True:
            try:
                health_report = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "services": {}
                }
                
                # Check Redis
                redis_health = await self.check_redis()
                health_report["services"]["redis"] = redis_health
                
                # Check database
                db_health = await self.check_database()
                health_report["services"]["database"] = db_health
                
                # Check adapters
                adapter_health = await self.check_adapters()
                health_report["services"]["adapters"] = adapter_health
                
                # Check processing pipeline
                pipeline_health = await self.check_pipeline()
                health_report["services"]["pipeline"] = pipeline_health
                
                # Store health report
                await self.redis.setex(
                    "health_report",
                    60,
                    json.dumps(health_report)
                )
                
                # Log summary
                overall_health = all(
                    service.get("status") == "healthy"
                    for service in health_report["services"].values()
                )
                
                if not overall_health:
                    logger.warning(f"Health check issues: {health_report}")
                else:
                    logger.info("All services healthy")
                    
                await asyncio.sleep(60)  # Check every minute
                
            except Exception as e:
                logger.error(f"Error in health check: {e}")
                await asyncio.sleep(30)
                
    async def check_redis(self) -> Dict:
        try:
            await self.redis.ping()
            return {"status": "healthy", "message": "Redis responding"}
        except Exception as e:
            return {"status": "unhealthy", "message": str(e)}
            
    async def check_database(self) -> Dict:
        # Implement database health check
        # This would connect to PostgreSQL and run a simple query
        return {"status": "healthy", "message": "Database accessible"}
        
    async def check_adapters(self) -> Dict:
        unhealthy_adapters = []
        sync_status = await self.redis.hgetall("sync_status")
        
        for source, status_json in sync_status.items():
            status = json.loads(status_json)
            last_sync = datetime.fromisoformat(status.get("last_sync", "2000-01-01T00:00:00"))
            
            # If no sync in last 2 hours, consider unhealthy
            if datetime.utcnow() - last_sync > timedelta(hours=2):
                unhealthy_adapters.append(source.decode())
                
        if unhealthy_adapters:
            return {
                "status": "degraded",
                "message": f"Adapters not syncing: {unhealthy_adapters}"
            }
        return {"status": "healthy", "message": "All adapters syncing"}
        
    async def check_pipeline(self) -> Dict:
        # Check if processor is consuming queue
        queue_length_before = await self.redis.llen("vulnerability_queue")
        await asyncio.sleep(5)
        queue_length_after = await self.redis.llen("vulnerability_queue")
        
        if queue_length_before > 100 and queue_length_before == queue_length_after:
            return {
                "status": "unhealthy",
                "message": "Queue not being processed"
            }
        return {"status": "healthy", "message": "Pipeline processing normally"}

class AlertDispatcher:
    def __init__(self, config: Dict):
        self.config = config
        self.redis = None
        self.webhook_urls = config.get("webhook_urls", {})
        
    async def initialize(self):
        self.redis = await redis.from_url(self.config["redis_url"])
        
    async def dispatch_alerts(self):
        channels = ["email", "slack", "webhook", "pagerduty"]
        
        tasks = []
        for channel in channels:
            tasks.append(self.process_channel_alerts(channel))
            
        await asyncio.gather(*tasks)
        
    async def process_channel_alerts(self, channel: str):
        while True:
            try:
                data = await self.redis.brpop(f"alert_queue:{channel}", timeout=5)
                if data:
                    _, alert_json = data
                    alert = json.loads(alert_json)
                    
                    await self.send_to_channel(channel, alert)
                    alert_sent_counter.labels(
                        channel=channel,
                        priority=alert.get("priority", "unknown")
                    ).inc()
                    
            except Exception as e:
                logger.error(f"Error processing {channel} alerts: {e}")
                await asyncio.sleep(1)
                
    async def send_to_channel(self, channel: str, alert: Dict):
        if channel == "slack":
            await self.send_slack_alert(alert)
        elif channel == "webhook":
            await self.send_webhook_alert(alert)
        elif channel == "email":
            await self.send_email_alert(alert)
        elif channel == "pagerduty":
            await self.send_pagerduty_alert(alert)
            
    async def send_slack_alert(self, alert: Dict):
        if not self.config.get("slack_webhook"):
            return
            
        vuln = alert.get("vulnerability", {})
        
        payload = {
            "text": f"🚨 Security Alert: {alert['rule_name']}",
            "attachments": [{
                "color": "danger" if alert["priority"] == "critical" else "warning",
                "fields": [
                    {"title": "Title", "value": vuln.get("title", "Unknown")},
                    {"title": "Severity", "value": vuln.get("severity", "Unknown")},
                    {"title": "Source", "value": vuln.get("source_id", "Unknown")},
                    {"title": "Time", "value": alert["timestamp"]}
                ]
            }]
        }
        
        async with aiohttp.ClientSession() as session:
            await session.post(self.config["slack_webhook"], json=payload)
            
    async def send_webhook_alert(self, alert: Dict):
        for name, url in self.webhook_urls.items():
            async with aiohttp.ClientSession() as session:
                await session.post(url, json=alert)
                
    async def send_email_alert(self, alert: Dict):
        # Implement email sending (using SendGrid, AWS SES, etc.)
        logger.info(f"Email alert would be sent: {alert['rule_name']}")
        
    async def send_pagerduty_alert(self, alert: Dict):
        if not self.config.get("pagerduty_key"):
            return
            
        payload = {
            "routing_key": self.config["pagerduty_key"],
            "event_action": "trigger",
            "payload": {
                "summary": f"Security Alert: {alert['rule_name']}",
                "severity": alert["priority"],
                "source": "vulnerability-monitor",
                "custom_details": alert["vulnerability"]
            }
        }
        
        async with aiohttp.ClientSession() as session:
            await session.post(
                "https://events.pagerduty.com/v2/enqueue",
                json=payload
            )

async def main():
    config = {
        "redis_url": "redis://localhost:6379",
        "slack_webhook": "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK",
        "pagerduty_key": "YOUR_PAGERDUTY_KEY",
        "webhook_urls": {
            "internal": "https://your-internal-webhook.com/alerts",
            "external": "https://your-external-webhook.com/security"
        }
    }
    
    # Initialize services
    monitoring = MonitoringService(config)
    await monitoring.initialize()
    
    health_checker = HealthChecker(config)
    await health_checker.initialize()
    
    alert_dispatcher = AlertDispatcher(config)
    await alert_dispatcher.initialize()
    
    # Run all services concurrently
    await asyncio.gather(
        monitoring.collect_metrics(),
        health_checker.run_health_checks(),
        alert_dispatcher.dispatch_alerts()
    )

if __name__ == "__main__":
    asyncio.run(main())