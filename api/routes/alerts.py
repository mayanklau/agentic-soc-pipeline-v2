"""API routes — alerts.py"""
from fastapi import APIRouter
from config.models import NormalizedEvent
from memory.redis_store import redis_store

router = APIRouter()

@router.get("/watchlist")
async def get_watchlist():
    keys = await redis_store.get_watchlist_keys()
    return {"watchlist_count": len(keys), "event_ids": keys[:50]}

@router.get("/stats")
async def alert_stats():
    return {
        "detections": await redis_store.get_metric("detection.hits"),
        "triage_critical": await redis_store.get_metric("triage.critical"),
        "triage_high": await redis_store.get_metric("triage.high"),
        "triage_medium": await redis_store.get_metric("triage.medium"),
        "triage_low": await redis_store.get_metric("triage.low"),
    }
