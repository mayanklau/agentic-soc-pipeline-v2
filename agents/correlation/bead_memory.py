"""
Bead Memory Correlation Engine — Layer 5
Links triaged events into attack chains using sliding time windows.
Detects multi-stage campaigns; builds BeadChains in Neo4j.
"""

import asyncio
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from config.logger import get_logger
from config.models import (
    BeadNode,
    CorrelatedAlert,
    Severity,
    TriageEvent,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.neo4j_store import neo4j_store
from memory.redis_store import redis_store

logger = get_logger(__name__)

# Kafka topic for correlated alerts (consumed by Investigation agent)
CORRELATED_ALERT_TOPIC = "correlated-alerts"


# ─────────────────────────────────────────
# TIME-WINDOW CORRELATOR
# ─────────────────────────────────────────

class TimeWindowCorrelator:
    """
    Maintains three sliding windows (15m / 1h / 24h) per pivot dimension.
    A pivot is: host, user, source_ip, or campaign_id.
    """

    def __init__(self):
        cfg = settings.pipeline
        self.windows = {
            "short": timedelta(minutes=cfg.bead_window_short_min),
            "medium": timedelta(minutes=cfg.bead_window_medium_min),
            "long": timedelta(minutes=cfg.bead_window_long_min),
        }
        # { pivot_key: [ (timestamp, triage_event_id, bead_node) ] }
        self._buckets: Dict[str, List[Tuple]] = defaultdict(list)

    def _evict_stale(self, pivot: str) -> None:
        now = datetime.utcnow()
        cutoff = now - self.windows["long"]
        self._buckets[pivot] = [
            entry for entry in self._buckets[pivot] if entry[0] > cutoff
        ]

    def add(self, triage: TriageEvent) -> None:
        event = triage.detection_event.normalized_event
        bead = BeadNode(
            event_id=event.id,
            timestamp=event.timestamp,
            tactic=triage.detection_event.mitre_tactics[0]
            if triage.detection_event.mitre_tactics
            else None,
            technique=triage.detection_event.mitre_techniques[0]
            if triage.detection_event.mitre_techniques
            else None,
            host=event.host,
            user=event.user,
            source_ip=event.source_ip,
        )

        # Pivot on multiple dimensions
        pivots = set()
        if event.host:
            pivots.add(f"host:{event.host}")
        if event.user and event.user not in ("", "anonymous"):
            pivots.add(f"user:{event.user}")
        if event.source_ip:
            pivots.add(f"ip:{event.source_ip}")

        for pivot in pivots:
            self._evict_stale(pivot)
            self._buckets[pivot].append((datetime.utcnow(), triage.id, bead))

    def get_window(self, pivot: str, window: str = "medium") -> List[BeadNode]:
        now = datetime.utcnow()
        cutoff = now - self.windows[window]
        return [bead for ts, _, bead in self._buckets.get(pivot, []) if ts > cutoff]

    def get_all_pivots_for_event(self, triage: TriageEvent) -> List[str]:
        event = triage.detection_event.normalized_event
        pivots = []
        if event.host:
            pivots.append(f"host:{event.host}")
        if event.user:
            pivots.append(f"user:{event.user}")
        if event.source_ip:
            pivots.append(f"ip:{event.source_ip}")
        return pivots


# ─────────────────────────────────────────
# BEAD MEMORY ENGINE
# ─────────────────────────────────────────

MULTI_STAGE_PATTERNS = [
    # Recon → Credential Access → Lateral Movement
    ["TA0043", "TA0006", "TA0008"],
    # Initial Access → Execution → Privilege Escalation
    ["TA0001", "TA0002", "TA0004"],
    # C2 → Exfiltration
    ["TA0011", "TA0010"],
    # Discovery → Collection → Exfiltration
    ["TA0007", "TA0009", "TA0010"],
]


def _match_campaign_pattern(tactics: List[str]) -> bool:
    for pattern in MULTI_STAGE_PATTERNS:
        if all(t in tactics for t in pattern):
            return True
    return False


class BeadMemoryEngine:
    def __init__(self):
        self.correlator = TimeWindowCorrelator()
        self._stats = {
            "events_processed": 0,
            "isolated": 0,
            "campaigns": 0,
        }

    async def correlate(self, triage: TriageEvent) -> CorrelatedAlert:
        self.correlator.add(triage)
        pivots = self.correlator.get_all_pivots_for_event(triage)

        # Collect all bead chains for this event's pivots
        all_beads: List[BeadNode] = []
        seen_ids = set()
        for pivot in pivots:
            for bead in self.correlator.get_window(pivot, "medium"):
                if bead.event_id not in seen_ids:
                    all_beads.append(bead)
                    seen_ids.add(bead.event_id)

        # Sort by timestamp
        all_beads.sort(key=lambda b: b.timestamp)

        # Determine if this is a campaign
        observed_tactics = [b.tactic for b in all_beads if b.tactic]
        is_campaign = len(all_beads) > 2 and _match_campaign_pattern(observed_tactics)

        # Build attack stages summary
        stages = list(dict.fromkeys(t for t in observed_tactics if t))  # dedup, ordered

        # Collect affected assets
        hosts = list({b.host for b in all_beads if b.host})
        users = list({b.user for b in all_beads if b.user})
        iocs = []
        for ti in triage.detection_event.normalized_event.threat_intel:
            iocs.append(ti.ioc_value)

        # Check for pre-existing related alerts (cross-window campaign detection)
        campaign_id = None
        if is_campaign:
            event = triage.detection_event.normalized_event
            related = await neo4j_store.find_related_alerts(
                host=event.host, user=event.user
            )
            if related:
                campaign_id = related[0]

        alert = CorrelatedAlert(
            triage_event_ids=[triage.id],
            is_campaign=is_campaign,
            campaign_id=campaign_id,
            bead_chain=all_beads,
            attack_stages=stages,
            affected_hosts=hosts,
            affected_users=users,
            iocs=iocs,
            severity=triage.severity,
        )

        self._stats["events_processed"] += 1
        if is_campaign:
            self._stats["campaigns"] += 1
            logger.warning(
                "correlation.campaign_detected",
                alert_id=alert.id,
                stages=stages,
                hosts=hosts,
                beads=len(all_beads),
            )
        else:
            self._stats["isolated"] += 1

        # Store in Neo4j
        await neo4j_store.store_bead_chain(alert)

        return alert

    async def run(self) -> None:
        consumer = KafkaConsumer(
            topics=[settings.kafka.triage_topic],
            group_id=f"{settings.kafka.consumer_group}-correlation",
        )
        await consumer.start()
        logger.info("correlation_engine.running")

        try:
            async for triage in consumer.consume(schema=TriageEvent):
                # Skip LOW_Q events that don't need deep correlation
                # (still process for bead chain, but with lower priority)
                alert = await self.correlate(triage)

                await kafka_producer.send(
                    topic=CORRELATED_ALERT_TOPIC,
                    value=alert.model_dump(mode="json"),
                    key=alert.severity.value,
                )
                await redis_store.increment_metric("correlation.alerts")

                if self._stats["events_processed"] % 100 == 0:
                    logger.info("correlation.stats", **self._stats)
        finally:
            await consumer.stop()
