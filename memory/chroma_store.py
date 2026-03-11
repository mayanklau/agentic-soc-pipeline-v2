"""
ChromaDB store — vector memory for events and feedback.
Used for semantic similarity search and retraining queue.
"""

import json
from typing import Any, Dict, List, Optional

import chromadb
from chromadb.config import Settings as ChromaSettings

from config.logger import get_logger
from config.models import FeedbackRecord, NormalizedEvent
from config.settings import settings

logger = get_logger(__name__)


def _event_to_text(event: NormalizedEvent) -> str:
    """Convert a normalized event to a text embedding input."""
    parts = []
    if event.event_category:
        parts.append(f"category:{event.event_category}")
    if event.event_type:
        parts.append(f"type:{event.event_type}")
    if event.event_action:
        parts.append(f"action:{event.event_action}")
    if event.source_ip:
        parts.append(f"src:{event.source_ip}")
    if event.dest_ip:
        parts.append(f"dst:{event.dest_ip}")
    if event.user:
        parts.append(f"user:{event.user}")
    if event.process_name:
        parts.append(f"proc:{event.process_name}")
    if event.file_path:
        parts.append(f"file:{event.file_path}")
    for ti in event.threat_intel:
        parts.append(f"ti:{ti.ioc_value}")
        parts.extend(ti.mitre_techniques)
    return " ".join(parts)


class ChromaStore:
    def __init__(self):
        self._client: Optional[chromadb.AsyncHttpClient] = None
        self._events_col = None
        self._feedback_col = None

    async def connect(self) -> None:
        cfg = settings.chroma
        try:
            self._client = await chromadb.AsyncHttpClient(
                host=cfg.host, port=cfg.port,
                settings=ChromaSettings(anonymized_telemetry=False),
            )
            self._events_col = await self._client.get_or_create_collection(
                cfg.collection_events,
                metadata={"hnsw:space": "cosine"},
            )
            self._feedback_col = await self._client.get_or_create_collection(
                cfg.collection_feedback,
            )
            logger.info("chroma.connected", host=cfg.host)
        except Exception as e:
            logger.warning("chroma.connection_failed", error=str(e), msg="Running without ChromaDB")

    async def disconnect(self) -> None:
        pass  # HTTP client, no explicit close needed

    # ── Event Storage ──────────────────────────────────────────────────────────

    async def upsert_event(self, event: NormalizedEvent) -> None:
        if not self._events_col:
            return
        try:
            doc = _event_to_text(event)
            meta = {
                "source_ip": event.source_ip or "",
                "host": event.host or "",
                "user": event.user or "",
                "timestamp": event.timestamp.isoformat(),
            }
            await self._events_col.upsert(
                ids=[event.id],
                documents=[doc],
                metadatas=[meta],
            )
        except Exception as e:
            logger.warning("chroma.upsert_failed", error=str(e))

    async def find_similar_events(
        self, event: NormalizedEvent, n_results: int = 5
    ) -> List[Dict[str, Any]]:
        if not self._events_col:
            return []
        try:
            doc = _event_to_text(event)
            results = await self._events_col.query(
                query_texts=[doc],
                n_results=n_results,
            )
            similar = []
            for i, doc_id in enumerate(results["ids"][0]):
                similar.append({
                    "id": doc_id,
                    "distance": results["distances"][0][i],
                    "metadata": results["metadatas"][0][i],
                })
            return similar
        except Exception as e:
            logger.warning("chroma.query_failed", error=str(e))
            return []

    # ── Feedback Storage ───────────────────────────────────────────────────────

    async def store_feedback(self, feedback: FeedbackRecord) -> None:
        if not self._feedback_col:
            return
        try:
            await self._feedback_col.upsert(
                ids=[feedback.id],
                documents=[json.dumps(feedback.features)],
                metadatas=[{
                    "event_id": feedback.event_id,
                    "label": feedback.label,
                    "agent": feedback.agent,
                    "created_at": feedback.created_at.isoformat(),
                }],
            )
            logger.debug("chroma.feedback_stored", feedback_id=feedback.id)
        except Exception as e:
            logger.warning("chroma.feedback_store_failed", error=str(e))

    async def get_feedback_batch(
        self, agent: str, limit: int = 500
    ) -> List[Dict[str, Any]]:
        if not self._feedback_col:
            return []
        try:
            results = await self._feedback_col.get(
                where={"agent": agent},
                limit=limit,
            )
            records = []
            for i, doc_id in enumerate(results["ids"]):
                records.append({
                    "id": doc_id,
                    "features": json.loads(results["documents"][i]),
                    "metadata": results["metadatas"][i],
                })
            return records
        except Exception as e:
            logger.warning("chroma.feedback_get_failed", error=str(e))
            return []


# Singleton
chroma_store = ChromaStore()
