"""
Compliance Engine
Handles CERT-In (6h notification), DPDP Act, and ISO 27001 obligations.
Triggered on ESCALATED incidents.
"""

import asyncio
from datetime import datetime, timedelta
from typing import Any, Dict

import httpx

from config.logger import get_logger
from config.models import Incident, IncidentStatus, Severity
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer
from memory.redis_store import redis_store

logger = get_logger(__name__)


CERT_IN_REPORTABLE_SEVERITIES = {Severity.HIGH, Severity.CRITICAL}
DPDP_TRIGGER_KEYWORDS = ["pii", "personal", "user_data", "aadhaar", "passport", "email", "phone"]


def _needs_cert_in(incident: Incident) -> bool:
    return incident.severity in CERT_IN_REPORTABLE_SEVERITIES


def _needs_dpdp(incident: Incident) -> bool:
    summary_lower = incident.summary.lower()
    return any(kw in summary_lower for kw in DPDP_TRIGGER_KEYWORDS)


class ComplianceEngine:
    async def process_incident(self, incident: Incident) -> Incident:
        tasks = []

        if _needs_cert_in(incident):
            tasks.append(self._notify_cert_in(incident))

        if _needs_dpdp(incident):
            tasks.append(self._notify_dpdp(incident))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        incident.notification_sent_at = datetime.utcnow()
        return incident

    async def _notify_cert_in(self, incident: Incident) -> None:
        """
        CERT-In mandates notification within 6 hours of detection.
        In production: POST to CERT-In portal or email using SMTP.
        """
        notification = {
            "incident_id": incident.id,
            "severity": incident.severity.value,
            "summary": incident.summary,
            "affected_systems": incident.mitre_tactics[:5],
            "detection_time": incident.created_at.isoformat(),
            "reporting_entity": "EY Agentic SOC",
            "regulation": "CERT-In Directions 2022",
            "deadline": (incident.created_at + timedelta(hours=6)).isoformat(),
        }
        incident.cert_in_notified = True
        await redis_store.increment_metric("compliance.cert_in_notifications")
        logger.warning(
            "compliance.cert_in_notification",
            incident_id=incident.id,
            deadline=notification["deadline"],
        )

    async def _notify_dpdp(self, incident: Incident) -> None:
        """
        DPDP Act 2023 — personal data breach notification to Data Protection Board.
        """
        notification = {
            "incident_id": incident.id,
            "breach_type": "potential_personal_data_breach",
            "summary": incident.summary,
            "detection_time": incident.created_at.isoformat(),
            "regulation": "DPDP Act 2023",
        }
        incident.dpdp_notified = True
        await redis_store.increment_metric("compliance.dpdp_notifications")
        logger.warning(
            "compliance.dpdp_notification",
            incident_id=incident.id,
        )

    async def run(self) -> None:
        from agents.response.response_agent import INCIDENT_TOPIC

        consumer = KafkaConsumer(
            topics=[INCIDENT_TOPIC],
            group_id=f"{settings.kafka.consumer_group}-compliance",
        )
        await consumer.start()
        logger.info("compliance_engine.running")

        try:
            async for incident_data in consumer.consume():
                incident = Incident.model_validate(incident_data)
                if incident.status == IncidentStatus.ESCALATED:
                    await self.process_incident(incident)
        finally:
            await consumer.stop()
