"""
Response Agent — Layer 7
Selects and executes response playbooks.
Auto-executes low-risk actions; routes high-risk to HITL.
"""

import asyncio
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

import httpx

from config.logger import get_logger
from config.models import (
    AnalystDecision,
    HITLRequest,
    Incident,
    IncidentStatus,
    InvestigationReport,
    PlaybookType,
    Severity,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.redis_store import redis_store

logger = get_logger(__name__)

INCIDENT_TOPIC = "incidents"


# ─────────────────────────────────────────
# PLAYBOOKS
# ─────────────────────────────────────────

class ContainmentPlaybook:
    """Isolate compromised host via EDR API (CrowdStrike / SentinelOne)."""

    async def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        hosts = context.get("affected_systems", [])
        results = {}
        for host in hosts:
            logger.info("playbook.containment.isolating", host=host)
            # In production: call EDR API
            # await edr_client.isolate_host(host)
            results[host] = {"action": "isolated", "timestamp": datetime.utcnow().isoformat()}
        return {"playbook": "CONTAINMENT", "actions": results, "success": True}


class IAMPlaybook:
    """Revoke credentials and reset accounts via IAM/AD."""

    async def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        users = context.get("affected_users", [])
        results = {}
        for user in users:
            logger.info("playbook.iam.revoking", user=user)
            # In production: call AD / Azure AD / Okta API
            # await iam_client.disable_user(user)
            # await iam_client.revoke_sessions(user)
            results[user] = {
                "action": "credentials_revoked",
                "mfa_reset": True,
                "sessions_terminated": True,
                "timestamp": datetime.utcnow().isoformat(),
            }
        return {"playbook": "IAM", "actions": results, "success": True}


class FirewallPlaybook:
    """Block malicious IPs at the perimeter firewall."""

    async def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        iocs = context.get("iocs", [])
        blocked = []
        for ioc in iocs:
            if ioc.get("type") == "ip" and ioc.get("malicious"):
                ip = ioc["value"]
                logger.info("playbook.firewall.blocking", ip=ip)
                # In production: push ACL rule to Palo Alto / Fortinet / AWS SG
                blocked.append({"ip": ip, "action": "blocked", "direction": "both"})
        return {"playbook": "FIREWALL", "blocked": blocked, "success": True}


class DLPPlaybook:
    """Quarantine sensitive data transfers via DLP policy."""

    async def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        hosts = context.get("affected_systems", [])
        logger.info("playbook.dlp.quarantine", hosts=hosts)
        # In production: call DLP engine (Forcepoint / Symantec DLP)
        return {
            "playbook": "DLP",
            "actions": {h: {"quarantined": True, "egress_blocked": True} for h in hosts},
            "success": True,
        }


PLAYBOOK_MAP = {
    PlaybookType.CONTAINMENT: ContainmentPlaybook(),
    PlaybookType.IAM: IAMPlaybook(),
    PlaybookType.FIREWALL: FirewallPlaybook(),
    PlaybookType.DLP: DLPPlaybook(),
}


# ─────────────────────────────────────────
# RESPONSE AGENT
# ─────────────────────────────────────────

HIGH_RISK_SEVERITIES = {Severity.HIGH, Severity.CRITICAL}
AUTO_EXEC_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _auto_exec_allowed(severity: Severity) -> bool:
    if not settings.pipeline.auto_exec_enabled:
        return False
    max_sev = Severity(settings.pipeline.auto_exec_max_severity)
    return AUTO_EXEC_SEVERITY_ORDER.index(severity) <= AUTO_EXEC_SEVERITY_ORDER.index(max_sev)


class ResponseAgent:
    def __init__(self):
        self._stats = {
            "responded": 0,
            "auto_executed": 0,
            "hitl_queued": 0,
        }

    async def _queue_hitl(self, incident: Incident, report: InvestigationReport) -> None:
        request = HITLRequest(
            incident_id=incident.id,
            reason=f"High-risk action requires analyst approval (severity: {incident.severity.value})",
            context_bundle={
                "incident": incident.model_dump(mode="json"),
                "blast_radius": report.blast_radius,
                "iocs": [ioc.model_dump() for ioc in report.iocs],
                "timeline": [t.model_dump(mode="json") for t in report.timeline],
                "recommended_playbook": report.recommended_playbook.value,
            },
            priority=incident.severity,
            expires_at=datetime.utcnow() + timedelta(hours=4),
        )
        await redis_store.push_hitl_request(request.model_dump(mode="json"))
        await redis_store.increment_metric("hitl.queued")
        self._stats["hitl_queued"] += 1

        logger.info(
            "response.hitl_queued",
            incident_id=incident.id,
            severity=incident.severity.value,
        )

    async def respond(self, report: InvestigationReport) -> Incident:
        from agents.investigation.investigation_agent import INVESTIGATION_TOPIC

        playbook_type = report.recommended_playbook
        severity_val = report.blast_radius.get("impact_tier", "LOW")
        severity = Severity.HIGH  # derive from blast radius
        if "CRITICAL" in severity_val:
            severity = Severity.CRITICAL
        elif "LOW" in severity_val:
            severity = Severity.LOW
        elif "MEDIUM" in severity_val:
            severity = Severity.MEDIUM

        incident = Incident(
            alert_id=report.alert_id,
            investigation_id=report.id,
            status=IncidentStatus.RESPONDING,
            severity=severity,
            title=f"[{severity.value}] Incident — {playbook_type.value} Response Required",
            summary=report.estimated_impact,
            playbook_type=playbook_type,
            mitre_tactics=[t.tactic for t in report.timeline if t.tactic],
            mitre_techniques=[t.technique for t in report.timeline if t.technique],
        )

        auto_allowed = _auto_exec_allowed(severity)

        if auto_allowed:
            playbook = PLAYBOOK_MAP[playbook_type]
            context = {
                "affected_systems": report.affected_systems,
                "affected_users": report.affected_users,
                "iocs": [ioc.model_dump() for ioc in report.iocs],
            }
            result = await playbook.execute(context)

            incident.playbook_executed = True
            incident.auto_executed = True
            incident.status = IncidentStatus.RESOLVED
            incident.resolved_at = datetime.utcnow()

            self._stats["auto_executed"] += 1
            logger.info(
                "response.auto_executed",
                incident_id=incident.id,
                playbook=playbook_type.value,
                result=result,
            )
        else:
            # Route to HITL
            await self._queue_hitl(incident, report)
            incident.status = IncidentStatus.NEW

        self._stats["responded"] += 1
        await redis_store.increment_metric("response.incidents")

        return incident

    async def execute_hitl_approved(
        self,
        incident: Incident,
        decision: AnalystDecision,
        modified_playbook: Optional[PlaybookType] = None,
    ) -> Incident:
        """Called by the HITL API when an analyst approves/modifies a response."""
        if decision == AnalystDecision.FALSE_POSITIVE:
            incident.status = IncidentStatus.FALSE_POSITIVE
            # Publish to feedback topic
            await kafka_producer.send(
                topic=settings.kafka.feedback_topic,
                value={"incident_id": incident.id, "label": "false_positive"},
            )
            return incident

        if decision == AnalystDecision.ESCALATE:
            incident.status = IncidentStatus.ESCALATED
            await redis_store.increment_metric("compliance.escalations")
            return incident

        # Execute chosen playbook
        playbook_type = modified_playbook or incident.playbook_type
        if not playbook_type:
            return incident

        playbook = PLAYBOOK_MAP[playbook_type]
        context = {"affected_systems": incident.mitre_tactics}  # simplified
        await playbook.execute(context)

        incident.playbook_executed = True
        incident.status = IncidentStatus.RESOLVED
        incident.resolved_at = datetime.utcnow()
        incident.analyst_decision = decision

        logger.info(
            "response.hitl_executed",
            incident_id=incident.id,
            decision=decision.value,
            playbook=playbook_type.value,
        )
        return incident

    async def run(self) -> None:
        from agents.investigation.investigation_agent import INVESTIGATION_TOPIC

        consumer = KafkaConsumer(
            topics=[INVESTIGATION_TOPIC],
            group_id=f"{settings.kafka.consumer_group}-response",
        )
        await consumer.start()
        logger.info("response_agent.running")

        try:
            async for report in consumer.consume(schema=InvestigationReport):
                incident = await self.respond(report)
                await kafka_producer.send(
                    topic=INCIDENT_TOPIC,
                    value=incident.model_dump(mode="json"),
                    key=incident.severity.value,
                )
        finally:
            await consumer.stop()
