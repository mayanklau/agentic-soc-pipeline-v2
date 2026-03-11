"""
Redis store — short-term cache, watchlists, stream buffers, HITL queues.
"""

import json
from datetime import timedelta
from typing import Any, Dict, List, Optional

import redis.asyncio as aioredis

from config.logger import get_logger
from config.settings import settings

logger = get_logger(__name__)


class RedisStore:
    def __init__(self):
        self._client: Optional[aioredis.Redis] = None

    async def connect(self) -> None:
        cfg = settings.redis
        self._client = aioredis.Redis(
            host=cfg.host,
            port=cfg.port,
            password=cfg.password or None,
            db=cfg.db,
            decode_responses=True,
        )
        await self._client.ping()
        logger.info("redis.connected", host=cfg.host, port=cfg.port)

    async def disconnect(self) -> None:
        if self._client:
            await self._client.aclose()

    @property
    def client(self) -> aioredis.Redis:
        if not self._client:
            raise RuntimeError("RedisStore not connected. Call connect() first.")
        return self._client

    # ── Watchlist ─────────────────────────────────────────────────────────────

    async def add_to_watchlist(self, event_id: str, event_data: Dict[str, Any]) -> None:
        key = f"watchlist:{event_id}"
        await self.client.setex(
            key,
            timedelta(seconds=settings.redis.watchlist_ttl),
            json.dumps(event_data),
        )
        logger.debug("watchlist.added", event_id=event_id)

    async def get_from_watchlist(self, event_id: str) -> Optional[Dict]:
        key = f"watchlist:{event_id}"
        data = await self.client.get(key)
        return json.loads(data) if data else None

    async def get_watchlist_keys(self) -> List[str]:
        keys = await self.client.keys("watchlist:*")
        return [k.replace("watchlist:", "") for k in keys]

    # ── Stream Buffer (raw log buffer) ────────────────────────────────────────

    async def xadd_raw(self, log_data: Dict[str, Any]) -> str:
        msg_id = await self.client.xadd(
            "stream:raw-logs",
            {"payload": json.dumps(log_data)},
            maxlen=settings.redis.stream_maxlen,
        )
        return msg_id

    async def xread_raw(self, last_id: str = "0", count: int = 100) -> List[Dict]:
        results = await self.client.xread(
            {"stream:raw-logs": last_id}, count=count, block=1000
        )
        records = []
        for _stream, messages in results or []:
            for msg_id, fields in messages:
                records.append({"id": msg_id, "data": json.loads(fields["payload"])})
        return records

    # ── Rate Limiter (sliding window) ─────────────────────────────────────────

    async def check_rate_limit(self, source: str, window_seconds: int = 60, max_events: int = 1000) -> bool:
        key = f"ratelimit:{source}"
        pipe = self.client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_seconds)
        results = await pipe.execute()
        count = results[0]
        return count <= max_events

    # ── Dedup ─────────────────────────────────────────────────────────────────

    async def is_duplicate(self, dedup_key: str, ttl_seconds: int = 300) -> bool:
        key = f"dedup:{dedup_key}"
        result = await self.client.set(key, "1", ex=ttl_seconds, nx=True)
        return result is None  # None means key already existed → duplicate

    # ── HITL Queue ────────────────────────────────────────────────────────────

    async def push_hitl_request(self, request_data: Dict[str, Any]) -> None:
        await self.client.lpush("hitl:queue", json.dumps(request_data))

    async def pop_hitl_request(self, timeout: int = 5) -> Optional[Dict]:
        result = await self.client.brpop("hitl:queue", timeout=timeout)
        if result:
            _, data = result
            return json.loads(data)
        return None

    async def hitl_queue_length(self) -> int:
        return await self.client.llen("hitl:queue")

    # ── Metrics ───────────────────────────────────────────────────────────────

    async def increment_metric(self, metric: str, value: float = 1.0) -> None:
        await self.client.incrbyfloat(f"metrics:{metric}", value)

    async def get_metric(self, metric: str) -> float:
        val = await self.client.get(f"metrics:{metric}")
        return float(val) if val else 0.0

    # ── Generic Cache ─────────────────────────────────────────────────────────

    async def cache_set(self, key: str, value: Any, ttl: int = 3600) -> None:
        await self.client.setex(key, ttl, json.dumps(value))

    async def cache_get(self, key: str) -> Optional[Any]:
        data = await self.client.get(key)
        return json.loads(data) if data else None


# Singleton
redis_store = RedisStore()
