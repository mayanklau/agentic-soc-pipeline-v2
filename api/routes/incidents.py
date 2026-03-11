"""API routes — incidents.py"""
from fastapi import APIRouter
from memory.redis_store import redis_store

router = APIRouter()

@router.get("/stats")
async def incident_stats():
    return {
        "total_incidents": await redis_store.get_metric("response.incidents"),
        "investigations": await redis_store.get_metric("investigation.reports"),
        "correlation_alerts": await redis_store.get_metric("correlation.alerts"),
    }

@router.get("/attack-graph/{alert_id}")
async def get_attack_graph(alert_id: str):
    from memory.neo4j_store import neo4j_store
    try:
        chain = await neo4j_store.get_attack_chain(alert_id)
        return {"alert_id": alert_id, "chain": chain, "length": len(chain)}
    except Exception as e:
        return {"error": str(e), "alert_id": alert_id}
