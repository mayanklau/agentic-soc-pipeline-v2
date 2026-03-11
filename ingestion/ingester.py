"""
Log Ingester — Layer 1
Reads from SIEM connectors, deduplicates, rate-limits,
buffers to Redis stream, and forwards to Kafka raw-logs topic.
"""

import asyncio
import hashlib
from typing import List

from config.logger import get_logger
from config.models import RawLog, SIEMSource
from config.settings import settings
from ingestion.kafka_client import kafka_producer
from ingestion.siem_connectors.connectors import BaseSIEMConnector, get_all_connectors
from memory.redis_store import redis_store

logger = get_logger(__name__)


class LogIngester:
    """
    Orchestrates all SIEM connectors, applies rate limiting and dedup,
    then publishes to the Kafka raw-logs topic.
    """

    def __init__(self, connectors: List[BaseSIEMConnector] = None):
        self.connectors = connectors or get_all_connectors()
        self._running = False
        self._stats = {
            "received": 0,
            "deduplicated": 0,
            "rate_limited": 0,
            "forwarded": 0,
        }

    def _dedup_key(self, log: RawLog) -> str:
        content = f"{log.source.value}:{log.raw_message[:256]}"
        return hashlib.md5(content.encode()).hexdigest()

    async def _process_log(self, log: RawLog) -> None:
        self._stats["received"] += 1

        # Rate limit per source
        allowed = await redis_store.check_rate_limit(
            source=log.source.value,
            window_seconds=60,
            max_events=10_000,
        )
        if not allowed:
            self._stats["rate_limited"] += 1
            logger.warning("ingester.rate_limited", source=log.source.value)
            return

        # Deduplication
        dedup_key = self._dedup_key(log)
        if await redis_store.is_duplicate(dedup_key, ttl_seconds=300):
            self._stats["deduplicated"] += 1
            return

        # Buffer to Redis stream (for replay capability)
        await redis_store.xadd_raw(log.model_dump(mode="json"))

        # Forward to Kafka
        await kafka_producer.send_model(
            topic=settings.kafka.raw_logs_topic,
            model=log,
            key=log.source.value,
        )

        self._stats["forwarded"] += 1
        await redis_store.increment_metric("ingester.forwarded")

        logger.debug(
            "ingester.forwarded",
            log_id=log.id,
            source=log.source.value,
        )

    async def _run_connector(self, connector: BaseSIEMConnector) -> None:
        logger.info("connector.started", source=connector.source.value)
        while self._running:
            try:
                async for log in connector.stream_logs():
                    if not self._running:
                        break
                    await self._process_log(log)
            except Exception as e:
                logger.error(
                    "connector.error",
                    source=connector.source.value,
                    error=str(e),
                )
                await asyncio.sleep(10)  # backoff before retry

    async def start(self) -> None:
        self._running = True
        logger.info("ingester.starting", connector_count=len(self.connectors))

        tasks = [
            asyncio.create_task(self._run_connector(c))
            for c in self.connectors
        ]

        # Stats reporter
        async def report_stats():
            while self._running:
                await asyncio.sleep(60)
                logger.info("ingester.stats", **self._stats)

        tasks.append(asyncio.create_task(report_stats()))
        await asyncio.gather(*tasks)

    async def stop(self) -> None:
        self._running = False
        logger.info("ingester.stopped", **self._stats)

    def get_stats(self) -> dict:
        return self._stats.copy()


# ─────────────────────────────────────────
# Mock log generator (for testing without real SIEMs)
# ─────────────────────────────────────────

import random
import json
from datetime import datetime


class MockLogGenerator(BaseSIEMConnector):
    """Generates realistic synthetic log events for testing."""
    source = SIEMSource.GENERIC

    TEMPLATES = [
        # Brute force
        {"event": "failed_login", "user": "admin", "src_ip": "192.168.1.{}", "count": 50},
        # Privilege escalation
        {"event": "privilege_escalation", "user": "webapp", "process": "sudo", "cmd": "su root"},
        # Lateral movement
        {"event": "smb_connection", "src_ip": "10.0.0.{}", "dst_ip": "10.0.0.{}", "share": "C$"},
        # Data exfil
        {"event": "large_outbound", "src_ip": "10.0.0.{}", "dst_ip": "185.220.{}.{}", "bytes": 50000000},
        # C2 beacon
        {"event": "dns_query", "domain": "xn--e28h.xn--p1ai", "src_ip": "10.0.0.{}", "ttl": 60},
        # Normal traffic (majority)
        {"event": "http_request", "method": "GET", "url": "/api/health", "status": 200},
        {"event": "auth_success", "user": "user{}", "src_ip": "10.0.0.{}"},
        {"event": "file_access", "path": "/var/log/syslog", "user": "root"},
    ]

    async def stream_logs(self):
        while True:
            template = random.choice(self.TEMPLATES)
            raw = {k: (v.format(random.randint(1, 254)) if isinstance(v, str) and "{}" in v else v)
                   for k, v in template.items()}
            raw["timestamp"] = datetime.utcnow().isoformat()
            raw["host"] = f"server-{random.randint(1, 20):02d}"
            yield RawLog(
                source=self.source,
                raw_message=json.dumps(raw),
                source_ip=raw.get("src_ip"),
                host=raw.get("host"),
            )
            await asyncio.sleep(random.uniform(0.01, 0.1))
