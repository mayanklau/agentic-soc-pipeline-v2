"""
Investigation Agent — Layer 6
Blast radius estimation, IOC extraction, external TI lookups,
timeline reconstruction, attack chain finalisation.
"""

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx

from config.logger import get_logger
from config.models import (
    CorrelatedAlert,
    IOC,
    InvestigationReport,
    PlaybookType,
    TimelineEntry,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.neo4j_store import neo4j_store
from memory.redis_store import redis_store

logger = get_logger(__name__)

INVESTIGATION_TOPIC = "investigation-reports"


# ─────────────────────────────────────────
# IOC EXTRACTOR
# ─────────────────────────────────────────

class IOCExtractor:
    async def extract(self, alert: CorrelatedAlert) -> List[IOC]:
        raw_iocs = set()

        for bead in alert.bead_chain:
            if bead.source_ip:
                raw_iocs.add(("ip", bead.source_ip))

        for ioc_val in alert.iocs:
            if "." in ioc_val and not ioc_val.replace(".", "").isdigit():
                raw_iocs.add(("domain", ioc_val))
            elif ioc_val.replace(".", "").isdigit():
                raw_iocs.add(("ip", ioc_val))
            elif len(ioc_val) in (32, 40, 64):
                raw_iocs.add(("hash", ioc_val))

        ioc_objects = []
        tasks = [self._enrich_ioc(ioc_type, val) for ioc_type, val in raw_iocs]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, IOC):
                ioc_objects.append(result)

        return ioc_objects

    async def _enrich_ioc(self, ioc_type: str, value: str) -> IOC:
        ioc = IOC(value=value, type=ioc_type, context="extracted from alert")

        # VirusTotal
        if settings.threat_intel.virustotal_api_key and ioc_type in ("ip", "hash", "domain"):
            url_map = {
                "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{value}",
                "domain": f"https://www.virustotal.com/api/v3/domains/{value}",
                "hash": f"https://www.virustotal.com/api/v3/files/{value}",
            }
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    resp = await client.get(
                        url_map[ioc_type],
                        headers={"x-apikey": settings.threat_intel.virustotal_api_key},
                    )
                    if resp.status_code == 200:
                        data = resp.json().get("data", {}).get("attributes", {})
                        stats = data.get("last_analysis_stats", {})
                        ioc.vt_malicious_count = stats.get("malicious", 0)
                        ioc.vt_total_count = sum(stats.values())
                        ioc.malicious = ioc.vt_malicious_count > 0
            except Exception as e:
                logger.debug("vt.failed", error=str(e))

        # Shodan (IP only)
        if settings.threat_intel.shodan_api_key and ioc_type == "ip":
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    resp = await client.get(
                        f"https://api.shodan.io/shodan/host/{value}",
                        params={"key": settings.threat_intel.shodan_api_key},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        ioc.shodan_open_ports = data.get("ports", [])
                        ioc.shodan_vulns = list(data.get("vulns", {}).keys())
                        if ioc.shodan_vulns:
                            ioc.malicious = True
            except Exception as e:
                logger.debug("shodan.failed", error=str(e))

        return ioc


# ─────────────────────────────────────────
# BLAST RADIUS ESTIMATOR
# ─────────────────────────────────────────

class BlastRadiusEstimator:
    async def estimate(self, alert: CorrelatedAlert) -> Dict[str, Any]:
        hosts = alert.affected_hosts
        users = alert.affected_users

        # Pull attack chain from Neo4j for full host/user graph
        chain = await neo4j_store.get_attack_chain(alert.id)
        chain_hosts = list({n.get("host", "") for n in chain if n.get("host")})
        chain_users = list({n.get("user", "") for n in chain if n.get("user")})

        all_hosts = list(set(hosts + chain_hosts))
        all_users = list(set(users + chain_users))

        # Simple impact tier based on host count + attack stages
        stage_count = len(alert.attack_stages)
        host_count = len(all_hosts)
        user_count = len(all_users)

        if host_count >= 5 or stage_count >= 4:
            impact_tier = "CRITICAL — Enterprise-wide compromise likely"
        elif host_count >= 3 or stage_count >= 3:
            impact_tier = "HIGH — Multiple systems affected, lateral movement confirmed"
        elif host_count >= 2 or stage_count >= 2:
            impact_tier = "MEDIUM — Limited spread, contained to a subnet"
        else:
            impact_tier = "LOW — Single system, early-stage activity"

        return {
            "affected_hosts": all_hosts,
            "affected_users": all_users,
            "host_count": host_count,
            "user_count": user_count,
            "attack_stages": alert.attack_stages,
            "stage_count": stage_count,
            "is_campaign": alert.is_campaign,
            "impact_tier": impact_tier,
        }


# ─────────────────────────────────────────
# TIMELINE RECONSTRUCTOR
# ─────────────────────────────────────────

class TimelineReconstructor:
    TACTIC_DESCRIPTIONS = {
        "TA0001": "Initial Access",
        "TA0002": "Execution",
        "TA0003": "Persistence",
        "TA0004": "Privilege Escalation",
        "TA0005": "Defense Evasion",
        "TA0006": "Credential Access",
        "TA0007": "Discovery",
        "TA0008": "Lateral Movement",
        "TA0009": "Collection",
        "TA0010": "Exfiltration",
        "TA0011": "Command and Control",
        "TA0040": "Impact",
        "TA0043": "Reconnaissance",
    }

    def build(self, alert: CorrelatedAlert) -> List[TimelineEntry]:
        entries = []
        for bead in sorted(alert.bead_chain, key=lambda b: b.timestamp):
            tactic_name = self.TACTIC_DESCRIPTIONS.get(bead.tactic or "", "Unknown")
            description = (
                f"{tactic_name} activity on {bead.host or 'unknown host'}"
                f"{' by ' + bead.user if bead.user else ''}"
                f"{' from ' + bead.source_ip if bead.source_ip else ''}"
            )
            entries.append(TimelineEntry(
                timestamp=bead.timestamp,
                event_id=bead.event_id,
                description=description,
                tactic=bead.tactic,
                technique=bead.technique,
                host=bead.host,
            ))
        return entries


# ─────────────────────────────────────────
# PLAYBOOK SELECTOR
# ─────────────────────────────────────────

PLAYBOOK_PRIORITY_MAP = {
    "TA0010": PlaybookType.DLP,          # Exfiltration → DLP first
    "TA0008": PlaybookType.FIREWALL,     # Lateral Movement → block FW
    "TA0004": PlaybookType.IAM,          # Privilege Escalation → revoke creds
    "TA0006": PlaybookType.IAM,          # Credential Access → IAM
    "TA0011": PlaybookType.FIREWALL,     # C2 → block C2 IPs
    "TA0001": PlaybookType.CONTAINMENT,  # Initial Access → isolate
}


def select_playbook(alert: CorrelatedAlert) -> PlaybookType:
    for tactic in alert.attack_stages:
        if tactic in PLAYBOOK_PRIORITY_MAP:
            return PLAYBOOK_PRIORITY_MAP[tactic]
    return PlaybookType.CONTAINMENT


# ─────────────────────────────────────────
# INVESTIGATION AGENT ORCHESTRATOR
# ─────────────────────────────────────────

class InvestigationAgent:
    def __init__(self):
        self.ioc_extractor = IOCExtractor()
        self.blast_radius = BlastRadiusEstimator()
        self.timeline = TimelineReconstructor()
        self._stats = {"investigated": 0}

    async def investigate(self, alert: CorrelatedAlert) -> InvestigationReport:
        # Run extraction + blast radius in parallel
        iocs, blast = await asyncio.gather(
            self.ioc_extractor.extract(alert),
            self.blast_radius.estimate(alert),
        )

        timeline = self.timeline.build(alert)
        playbook = select_playbook(alert)

        report = InvestigationReport(
            alert_id=alert.id,
            blast_radius=blast,
            affected_systems=blast["affected_hosts"],
            affected_users=blast["affected_users"],
            estimated_impact=blast["impact_tier"],
            iocs=iocs,
            timeline=timeline,
            attack_chain_neo4j_id=alert.id,
            recommended_playbook=playbook,
        )

        self._stats["investigated"] += 1
        logger.info(
            "investigation.complete",
            report_id=report.id,
            alert_id=alert.id,
            ioc_count=len(iocs),
            timeline_length=len(timeline),
            playbook=playbook.value,
        )

        return report

    async def run(self) -> None:
        from agents.correlation.bead_memory import CORRELATED_ALERT_TOPIC

        consumer = KafkaConsumer(
            topics=[CORRELATED_ALERT_TOPIC],
            group_id=f"{settings.kafka.consumer_group}-investigation",
        )
        await consumer.start()
        logger.info("investigation_agent.running")

        try:
            async for alert in consumer.consume(schema=CorrelatedAlert):
                report = await self.investigate(alert)
                await kafka_producer.send(
                    topic=INVESTIGATION_TOPIC,
                    value=report.model_dump(mode="json"),
                    key=alert.severity.value,
                )
                await redis_store.increment_metric("investigation.reports")
        finally:
            await consumer.stop()
