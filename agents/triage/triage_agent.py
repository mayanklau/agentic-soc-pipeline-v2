"""
Triage Agent — Layer 4
Runs ONLY on confirmed detection events.
Scores severity using CVSS + asset criticality + threat context.
Routes to appropriate downstream pipeline stages.
"""

import asyncio
from datetime import datetime
from typing import Optional

import httpx

from config.logger import get_logger
from config.models import (
    DetectionEvent,
    Severity,
    TriageEvent,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.redis_store import redis_store

logger = get_logger(__name__)


ASSET_CRITICALITY_WEIGHTS = {
    "HIGH": 1.5,
    "MEDIUM": 1.0,
    "LOW": 0.6,
    None: 1.0,
}

THREAT_CONTEXT_WEIGHTS = {
    # Tactics associated with late-stage/high-impact activity
    "TA0010": 1.5,  # Exfiltration
    "TA0011": 1.4,  # C2
    "TA0040": 1.4,  # Impact
    "TA0004": 1.3,  # Privilege Escalation
    "TA0008": 1.2,  # Lateral Movement
    "TA0001": 1.0,  # Initial Access
    "TA0006": 1.0,  # Credential Access
    "TA0043": 0.8,  # Reconnaissance
}


def _base_cvss_estimate(detection: DetectionEvent) -> float:
    """
    Estimate a CVSS-like base score from detection signals.
    In production: map CVEs from the event to real CVSS scores.
    """
    base = detection.overall_confidence * 10.0  # scale 0-10

    # Adjust by number of MITRE techniques (breadth of attack)
    technique_bonus = min(1.0, len(detection.mitre_techniques) * 0.2)
    base = min(10.0, base + technique_bonus)

    return round(base, 1)


def _asset_weight(detection: DetectionEvent) -> float:
    asset = detection.normalized_event.asset
    if not asset:
        return 1.0
    return ASSET_CRITICALITY_WEIGHTS.get(asset.criticality, 1.0)


def _threat_context_weight(detection: DetectionEvent) -> float:
    if not detection.mitre_tactics:
        return 1.0
    weights = [THREAT_CONTEXT_WEIGHTS.get(t, 1.0) for t in detection.mitre_tactics]
    return max(weights)


def _composite_score(cvss: float, asset_w: float, threat_w: float) -> float:
    return round(cvss * asset_w * threat_w, 2)


def _classify_severity(score: float) -> Severity:
    cfg = settings.pipeline
    if score >= cfg.cvss_critical_threshold * 1.5:  # ~13.5 on weighted scale
        return Severity.CRITICAL
    elif score >= cfg.cvss_critical_threshold:
        return Severity.HIGH
    elif score >= cfg.cvss_high_threshold:
        return Severity.MEDIUM
    elif score >= cfg.cvss_medium_threshold:
        return Severity.LOW
    else:
        return Severity.INFO


def _determine_routing(severity: Severity) -> str:
    routing_map = {
        Severity.INFO: "AUTO_CLOSE",
        Severity.LOW: "LOW_Q",
        Severity.MEDIUM: "CORR_GATE",
        Severity.HIGH: "HITL_FAST",
        Severity.CRITICAL: "WAR_ROOM",
    }
    return routing_map[severity]


class TriageAgent:
    def __init__(self):
        self._stats = {
            "triaged": 0,
            "by_severity": {s.value: 0 for s in Severity},
        }

    async def _fire_pagerduty(self, triage: TriageEvent) -> None:
        if not settings.alerts.pagerduty_integration_key:
            return
        payload = {
            "routing_key": settings.alerts.pagerduty_integration_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"[{triage.severity.value}] Agentic SOC Alert — {triage.detection_event.mitre_tactics}",
                "severity": triage.severity.value.lower(),
                "source": "Agentic SOC Pipeline",
                "custom_details": {
                    "triage_id": triage.id,
                    "cvss": triage.cvss_score,
                    "composite_score": triage.composite_risk_score,
                },
            },
        }
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(
                    "https://events.pagerduty.com/v2/enqueue",
                    json=payload,
                )
        except Exception as e:
            logger.error("pagerduty.failed", error=str(e))

    async def _fire_slack(self, triage: TriageEvent) -> None:
        if not settings.alerts.slack_webhook_url:
            return
        event = triage.detection_event.normalized_event
        text = (
            f":rotating_light: *{triage.severity.value} Alert*\n"
            f">Host: `{event.host}`  User: `{event.user}`\n"
            f">Tactics: {', '.join(triage.detection_event.mitre_tactics)}\n"
            f">Score: {triage.composite_risk_score}"
        )
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(settings.alerts.slack_webhook_url, json={"text": text})
        except Exception as e:
            logger.error("slack.failed", error=str(e))

    async def triage(self, detection: DetectionEvent) -> TriageEvent:
        cvss = _base_cvss_estimate(detection)
        asset_w = _asset_weight(detection)
        threat_w = _threat_context_weight(detection)
        composite = _composite_score(cvss, asset_w, threat_w)
        severity = _classify_severity(composite)
        routing = _determine_routing(severity)
        war_room = severity == Severity.CRITICAL

        triage = TriageEvent(
            detection_event_id=detection.id,
            detection_event=detection,
            severity=severity,
            cvss_score=cvss,
            asset_criticality_weight=asset_w,
            threat_context_weight=threat_w,
            composite_risk_score=composite,
            routing=routing,
            war_room=war_room,
        )

        # Fire alerts for HIGH/CRITICAL
        if severity in (Severity.HIGH, Severity.CRITICAL):
            await asyncio.gather(
                self._fire_pagerduty(triage),
                self._fire_slack(triage),
            )
            triage.pagerduty_fired = True

        self._stats["triaged"] += 1
        self._stats["by_severity"][severity.value] += 1
        await redis_store.increment_metric(f"triage.{severity.value.lower()}")

        logger.info(
            "triage.result",
            triage_id=triage.id,
            severity=severity.value,
            cvss=cvss,
            composite=composite,
            routing=routing,
        )

        return triage

    async def run(self) -> None:
        consumer = KafkaConsumer(
            topics=[settings.kafka.detection_topic],
            group_id=f"{settings.kafka.consumer_group}-triage",
        )
        await consumer.start()
        logger.info("triage_agent.running")

        try:
            async for detection in consumer.consume(schema=DetectionEvent):
                triage = await self.triage(detection)
                await kafka_producer.send_model(
                    topic=settings.kafka.triage_topic,
                    model=triage,
                    key=triage.severity.value,
                )

                if self._stats["triaged"] % 100 == 0:
                    logger.info("triage.stats", **self._stats)
        finally:
            await consumer.stop()
