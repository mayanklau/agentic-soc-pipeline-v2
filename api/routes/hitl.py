"""API routes — hitl.py  (Human-In-The-Loop approval queue)"""
from typing import Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from config.models import AnalystDecision, PlaybookType
from memory.redis_store import redis_store

router = APIRouter()


class HITLDecisionRequest(BaseModel):
    analyst_id: str
    decision: AnalystDecision
    notes: Optional[str] = None
    modified_playbook: Optional[PlaybookType] = None


@router.get("/queue/length")
async def queue_length():
    length = await redis_store.hitl_queue_length()
    return {"queue_length": length}


@router.get("/queue/next")
async def get_next_request():
    """Non-blocking peek at the next HITL request."""
    request = await redis_store.pop_hitl_request(timeout=1)
    if not request:
        return {"message": "Queue empty"}
    return request


@router.post("/queue/{request_id}/decide")
async def submit_decision(request_id: str, body: HITLDecisionRequest):
    """Submit analyst decision for a HITL request."""
    from agents.response.response_agent import ResponseAgent
    from config.models import Incident, HITLResponse
    from datetime import datetime

    response = HITLResponse(
        hitl_request_id=request_id,
        analyst_id=body.analyst_id,
        decision=body.decision,
        notes=body.notes,
        modified_playbook=body.modified_playbook,
    )

    await redis_store.increment_metric("hitl.decisions")
    return {"status": "decision_recorded", "decision": body.decision.value, "request_id": request_id}


@router.get("/metrics")
async def hitl_metrics():
    return {
        "queued": await redis_store.get_metric("hitl.queued"),
        "decisions": await redis_store.get_metric("hitl.decisions"),
        "escalations": await redis_store.get_metric("compliance.escalations"),
    }
