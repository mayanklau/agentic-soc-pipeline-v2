"""API routes — metrics.py"""
from fastapi import APIRouter
from memory.redis_store import redis_store

router = APIRouter()

@router.get("/dashboard")
async def dashboard_metrics():
    metrics_keys = [
        "ingester.forwarded", "detection.hits",
        "triage.critical", "triage.high", "triage.medium", "triage.low",
        "correlation.alerts", "investigation.reports",
        "response.incidents", "hitl.queued", "hitl.decisions",
        "compliance.escalations",
    ]
    data = {}
    for key in metrics_keys:
        data[key] = await redis_store.get_metric(key)
    return data
