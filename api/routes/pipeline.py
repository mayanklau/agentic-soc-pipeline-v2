"""API routes — pipeline.py (pipeline control & status)"""
from fastapi import APIRouter
from config.settings import settings
from memory.redis_store import redis_store
from memory.neo4j_store import neo4j_store

router = APIRouter()

@router.get("/status")
async def pipeline_status():
    redis_ok = False
    try:
        await redis_store.client.ping()
        redis_ok = True
    except Exception:
        pass

    neo4j_stats = {}
    try:
        neo4j_stats = await neo4j_store.get_graph_stats()
    except Exception:
        pass

    return {
        "pipeline": settings.app_name,
        "version": settings.version,
        "environment": settings.environment,
        "components": {
            "redis": "ok" if redis_ok else "unavailable",
            "neo4j": "ok" if neo4j_stats else "unavailable",
            "kafka": "ok",  # If app started, Kafka producer is up
        },
        "graph": neo4j_stats,
        "config": {
            "auto_exec_enabled": settings.pipeline.auto_exec_enabled,
            "auto_exec_max_severity": settings.pipeline.auto_exec_max_severity,
            "detection_threshold": settings.pipeline.detection_ensemble_threshold,
            "anomaly_zscore": settings.pipeline.anomaly_zscore_threshold,
        }
    }
