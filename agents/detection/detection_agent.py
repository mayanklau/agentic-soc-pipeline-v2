"""
Detection Agent — Layer 3
Three parallel branches (Signature / Anomaly / UEBA) with ensemble voting.
Runs on ALL normalized events — outputs only confirmed detections.
"""

import asyncio
import math
import statistics
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from config.logger import get_logger
from config.models import (
    DetectionBranch,
    DetectionEvent,
    DetectionSignal,
    NormalizedEvent,
    Severity,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.redis_store import redis_store

logger = get_logger(__name__)


# ─────────────────────────────────────────
# BRANCH 1: SIGNATURE (Known TTP matching)
# ─────────────────────────────────────────

class SignatureBranch:
    """
    Rule-based detection against known attack patterns.
    In production: load rules from a YAML/DB rule engine.
    """

    RULES = [
        {
            "id": "SIG-001",
            "name": "Brute Force Login",
            "tactic": "TA0006",
            "technique": "T1110",
            "condition": lambda e: (
                e.event_type == "failed_login"
                and e.user in ("admin", "root", "administrator")
            ),
            "confidence": 0.85,
        },
        {
            "id": "SIG-002",
            "name": "Privilege Escalation via sudo",
            "tactic": "TA0004",
            "technique": "T1548",
            "condition": lambda e: (
                e.event_type == "privilege_escalation"
                or (e.process_name in ("sudo", "su") and e.event_action in ("exec", "run"))
            ),
            "confidence": 0.90,
        },
        {
            "id": "SIG-003",
            "name": "SMB Lateral Movement",
            "tactic": "TA0008",
            "technique": "T1021.002",
            "condition": lambda e: (
                e.event_type == "smb_connection"
                or (e.dest_port in (445, 139) and e.protocol == "tcp")
            ),
            "confidence": 0.75,
        },
        {
            "id": "SIG-004",
            "name": "Large Data Exfiltration",
            "tactic": "TA0010",
            "technique": "T1041",
            "condition": lambda e: (
                e.event_type == "large_outbound"
                or (e.raw_fields.get("bytes", 0) > 10_000_000)
            ),
            "confidence": 0.80,
        },
        {
            "id": "SIG-005",
            "name": "Suspicious DNS (C2 Beacon)",
            "tactic": "TA0011",
            "technique": "T1071.004",
            "condition": lambda e: (
                e.event_type == "dns_query"
                and e.raw_fields.get("ttl", 300) < 120
            ),
            "confidence": 0.70,
        },
        {
            "id": "SIG-006",
            "name": "Known Malicious IOC",
            "tactic": "TA0001",
            "technique": "T1190",
            "condition": lambda e: any(ti.malicious for ti in e.threat_intel),
            "confidence": 0.95,
        },
    ]

    def analyze(self, event: NormalizedEvent) -> DetectionSignal:
        for rule in self.RULES:
            try:
                if rule["condition"](event):
                    return DetectionSignal(
                        branch=DetectionBranch.SIGNATURE,
                        triggered=True,
                        confidence=rule["confidence"],
                        rule_id=rule["id"],
                        rule_name=rule["name"],
                        mitre_tactic=rule["tactic"],
                        mitre_technique=rule["technique"],
                        evidence={"matched_rule": rule["id"]},
                    )
            except Exception:
                continue

        return DetectionSignal(branch=DetectionBranch.SIGNATURE, triggered=False, confidence=0.0)


# ─────────────────────────────────────────
# BRANCH 2: ANOMALY (Statistical deviation)
# ─────────────────────────────────────────

class AnomalyBranch:
    """
    Sliding window z-score anomaly detection.
    Maintains per-host / per-user baselines in memory.
    """

    def __init__(self):
        # { dimension_key: deque of (timestamp, value) }
        self._baselines: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._z_threshold = settings.pipeline.anomaly_zscore_threshold

    def _update_baseline(self, key: str, value: float) -> None:
        self._baselines[key].append((datetime.utcnow(), value))

    def _zscore(self, key: str, value: float) -> Optional[float]:
        window = self._baselines[key]
        if len(window) < 10:
            return None
        values = [v for _, v in window]
        mean = statistics.mean(values)
        try:
            std = statistics.stdev(values)
        except statistics.StatisticsError:
            return None
        if std == 0:
            return None
        return abs(value - mean) / std

    def analyze(self, event: NormalizedEvent) -> DetectionSignal:
        triggered = False
        max_z = 0.0
        evidence: Dict[str, Any] = {}

        # Bytes anomaly
        bytes_val = float(event.raw_fields.get("bytes", 0))
        host_key = f"bytes:{event.host or 'unknown'}"
        self._update_baseline(host_key, bytes_val)
        z = self._zscore(host_key, bytes_val)
        if z and z > self._z_threshold:
            triggered = True
            max_z = max(max_z, z)
            evidence["bytes_zscore"] = round(z, 2)

        # Connection frequency anomaly
        conn_key = f"conn_freq:{event.source_ip or 'unknown'}"
        self._update_baseline(conn_key, 1.0)
        window = self._baselines[conn_key]
        recent_count = sum(
            1 for ts, _ in window if (datetime.utcnow() - ts).seconds < 60
        )
        freq_z = self._zscore(f"freq:{event.source_ip}", float(recent_count))
        if freq_z and freq_z > self._z_threshold:
            triggered = True
            max_z = max(max_z, freq_z)
            evidence["conn_freq_zscore"] = round(freq_z, 2)

        confidence = min(1.0, max_z / (self._z_threshold * 2)) if triggered else 0.0

        return DetectionSignal(
            branch=DetectionBranch.ANOMALY,
            triggered=triggered,
            confidence=confidence,
            mitre_tactic="TA0043" if triggered else None,
            mitre_technique="T1595" if triggered else None,
            evidence=evidence,
        )


# ─────────────────────────────────────────
# BRANCH 3: UEBA (User/Entity Behaviour Analytics)
# ─────────────────────────────────────────

class UEBABranch:
    """
    Detects behavioural anomalies: off-hours logins, new geo-locations,
    impossible travel, unusual process execution patterns.
    """

    def __init__(self):
        self._user_profiles: Dict[str, Dict] = defaultdict(lambda: {
            "known_ips": set(),
            "known_hosts": set(),
            "typical_hours": set(range(8, 20)),  # 8am-8pm
            "login_count": 0,
            "countries": set(),
        })

    def _update_profile(self, event: NormalizedEvent) -> None:
        if not event.user:
            return
        profile = self._user_profiles[event.user]
        if event.source_ip:
            profile["known_ips"].add(event.source_ip)
        if event.host:
            profile["known_hosts"].add(event.host)
        if event.geo and event.geo.country:
            profile["countries"].add(event.geo.country)
        profile["login_count"] = profile.get("login_count", 0) + 1

    def analyze(self, event: NormalizedEvent) -> DetectionSignal:
        if not event.user:
            return DetectionSignal(branch=DetectionBranch.UEBA, triggered=False, confidence=0.0)

        profile = self._user_profiles[event.user]
        flags = []
        confidence = 0.0

        # New IP for established user
        if (event.source_ip
                and event.source_ip not in profile.get("known_ips", set())
                and profile.get("login_count", 0) > 5):
            flags.append("new_source_ip")
            confidence += 0.3

        # Off-hours access
        hour = event.timestamp.hour
        if hour not in profile.get("typical_hours", set(range(8, 20))):
            flags.append("off_hours_access")
            confidence += 0.3

        # New country (impossible travel signal)
        if (event.geo and event.geo.country
                and event.geo.country not in profile.get("countries", set())
                and len(profile.get("countries", set())) > 0):
            flags.append("new_country")
            confidence += 0.5

        # Root/admin user activity
        if event.user in ("root", "admin", "administrator") and event.event_type not in ("auth_success",):
            flags.append("privileged_user_activity")
            confidence += 0.4

        self._update_profile(event)

        triggered = len(flags) > 0
        confidence = min(1.0, confidence)

        return DetectionSignal(
            branch=DetectionBranch.UEBA,
            triggered=triggered,
            confidence=confidence,
            mitre_tactic="TA0001" if triggered else None,
            mitre_technique="T1078" if triggered else None,
            evidence={"flags": flags},
        )


# ─────────────────────────────────────────
# DETECTION AGENT ORCHESTRATOR
# ─────────────────────────────────────────

class DetectionAgent:
    def __init__(self):
        self.signature = SignatureBranch()
        self.anomaly = AnomalyBranch()
        self.ueba = UEBABranch()
        self.threshold = settings.pipeline.detection_ensemble_threshold
        self._stats = {
            "analyzed": 0,
            "benign": 0,
            "watchlist": 0,
            "detections": 0,
        }

    async def analyze(self, event: NormalizedEvent) -> DetectionEvent:
        # Run all three branches
        sig = self.signature.analyze(event)
        anom = self.anomaly.analyze(event)
        ueba = self.ueba.analyze(event)

        signals = [sig, anom, ueba]
        votes_for = sum(1 for s in signals if s.triggered)
        ensemble_vote = votes_for >= self.threshold

        # Aggregate confidence
        triggered_confidences = [s.confidence for s in signals if s.triggered]
        overall_confidence = (
            sum(triggered_confidences) / len(triggered_confidences)
            if triggered_confidences else 0.0
        )

        # Collect MITRE tags from triggered signals
        tactics = list({s.mitre_tactic for s in signals if s.triggered and s.mitre_tactic})
        techniques = list({s.mitre_technique for s in signals if s.triggered and s.mitre_technique})

        det_event = DetectionEvent(
            normalized_event_id=event.id,
            normalized_event=event,
            signals=signals,
            ensemble_vote=ensemble_vote,
            votes_for=votes_for,
            overall_confidence=overall_confidence,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
        )

        self._stats["analyzed"] += 1
        return det_event

    async def run(self) -> None:
        consumer = KafkaConsumer(
            topics=[settings.kafka.normalized_topic],
            group_id=f"{settings.kafka.consumer_group}-detection",
        )
        await consumer.start()
        logger.info("detection_agent.running")

        try:
            async for event in consumer.consume(schema=NormalizedEvent):
                det = await self.analyze(event)

                if not det.ensemble_vote:
                    if det.votes_for == 1:
                        # Weak signal — add to watchlist
                        await redis_store.add_to_watchlist(
                            event.id,
                            {"event_id": event.id, "confidence": det.overall_confidence},
                        )
                        self._stats["watchlist"] += 1
                    else:
                        self._stats["benign"] += 1
                        # Archive benign to Elasticsearch via Kafka (separate sink)
                    continue

                # Publish detection
                await kafka_producer.send_model(
                    topic=settings.kafka.detection_topic,
                    model=det,
                    key=event.host or "unknown",
                )
                self._stats["detections"] += 1
                await redis_store.increment_metric("detection.hits")

                logger.info(
                    "detection.hit",
                    event_id=event.id,
                    votes=det.votes_for,
                    confidence=round(det.overall_confidence, 3),
                    tactics=det.mitre_tactics,
                )

                if self._stats["analyzed"] % 1000 == 0:
                    logger.info("detection.stats", **self._stats)
        finally:
            await consumer.stop()
