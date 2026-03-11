"""
Normalization Engine — Layer 2
Consumes RawLog from Kafka, maps to ECS/OCSF schema,
enriches with GeoIP / CMDB / Threat Intel, publishes NormalizedEvent.
"""

import asyncio
import ipaddress
import json
import re
from datetime import datetime
from typing import Any, Dict, Optional

import httpx

from config.logger import get_logger
from config.models import (
    AssetInfo,
    GeoInfo,
    NormalizedEvent,
    RawLog,
    SIEMSource,
    ThreatIntelHit,
)
from config.settings import settings
from ingestion.kafka_client import KafkaConsumer, kafka_producer
from memory.chroma_store import chroma_store
from memory.redis_store import redis_store

logger = get_logger(__name__)


# ─────────────────────────────────────────
# ECS MAPPER
# ─────────────────────────────────────────

class ECSMapper:
    """Maps parsed log fields to Elastic Common Schema 8.x."""

    EVENT_CATEGORY_MAP = {
        "failed_login": "authentication",
        "auth_success": "authentication",
        "privilege_escalation": "process",
        "smb_connection": "network",
        "large_outbound": "network",
        "dns_query": "network",
        "http_request": "web",
        "file_access": "file",
    }

    EVENT_OUTCOME_MAP = {
        "failed_login": "failure",
        "auth_success": "success",
        "http_request": "success",
    }

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        event_type = raw.get("event", "")
        return {
            "event_category": self.EVENT_CATEGORY_MAP.get(event_type, "process"),
            "event_type": event_type,
            "event_action": raw.get("cmd") or raw.get("method") or event_type,
            "event_outcome": self.EVENT_OUTCOME_MAP.get(event_type),
            "source_ip": raw.get("src_ip") or raw.get("sourceip"),
            "dest_ip": raw.get("dst_ip") or raw.get("destinationip"),
            "source_port": raw.get("src_port"),
            "dest_port": raw.get("dst_port") or raw.get("destinationport"),
            "protocol": raw.get("proto") or raw.get("protocol"),
            "user": raw.get("user") or raw.get("username") or raw.get("Account"),
            "process_name": raw.get("process"),
            "file_path": raw.get("path"),
            "host": raw.get("host") or raw.get("Computer"),
        }


# ─────────────────────────────────────────
# OCSF MAPPER
# ─────────────────────────────────────────

class OCSFMapper:
    """Maps to Open Cybersecurity Schema Framework 1.x."""

    CLASS_MAP = {
        "authentication": 3002,
        "network": 4001,
        "process": 1007,
        "file": 1001,
        "web": 4002,
    }

    def map(self, raw: Dict[str, Any], ecs_fields: Dict[str, Any]) -> Dict[str, Any]:
        category = ecs_fields.get("event_category", "process")
        return {
            "class_uid": self.CLASS_MAP.get(category, 0),
            "activity_id": 1,
            "category_uid": list(self.CLASS_MAP.values()).index(
                self.CLASS_MAP.get(category, 0)
            ) + 1
            if category in self.CLASS_MAP
            else 0,
            "ocsf_metadata": {
                "version": "1.0.0",
                "product": {"name": "Agentic SOC", "vendor_name": "EY"},
            },
        }


# ─────────────────────────────────────────
# ENRICHMENT: GEOIP
# ─────────────────────────────────────────

class GeoIPEnricher:
    _cache: Dict[str, GeoInfo] = {}

    def _is_private(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    async def enrich(self, ip: Optional[str]) -> Optional[GeoInfo]:
        if not ip or self._is_private(ip):
            return None
        if ip in self._cache:
            return self._cache[ip]
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(f"https://ipapi.co/{ip}/json/")
                if resp.status_code == 200:
                    data = resp.json()
                    geo = GeoInfo(
                        country=data.get("country_name"),
                        city=data.get("city"),
                        latitude=data.get("latitude"),
                        longitude=data.get("longitude"),
                        asn=str(data.get("asn", "")),
                        org=data.get("org"),
                    )
                    self._cache[ip] = geo
                    return geo
        except Exception:
            pass
        return None


# ─────────────────────────────────────────
# ENRICHMENT: CMDB / ASSET REGISTRY
# ─────────────────────────────────────────

class CMDBEnricher:
    """
    In production: query your CMDB (ServiceNow, Lansweeper, etc.).
    Here we use a local mock registry for demo purposes.
    """

    MOCK_REGISTRY: Dict[str, AssetInfo] = {
        "server-01": AssetInfo(hostname="server-01", owner="ops-team", department="Engineering",
                               criticality="HIGH", environment="PROD", tags=["db", "backend"]),
        "server-02": AssetInfo(hostname="server-02", owner="dev-team", department="Engineering",
                               criticality="MEDIUM", environment="STAGING"),
    }

    async def enrich(self, hostname: Optional[str]) -> Optional[AssetInfo]:
        if not hostname:
            return None
        cached = await redis_store.cache_get(f"cmdb:{hostname}")
        if cached:
            return AssetInfo(**cached)
        asset = self.MOCK_REGISTRY.get(hostname)
        if asset:
            await redis_store.cache_set(f"cmdb:{hostname}", asset.model_dump(), ttl=3600)
        return asset


# ─────────────────────────────────────────
# ENRICHMENT: THREAT INTEL
# ─────────────────────────────────────────

class ThreatIntelEnricher:
    MITRE_TACTICS = {
        "failed_login": ("TA0006", "T1110"),       # Credential Access / Brute Force
        "privilege_escalation": ("TA0004", "T1548"), # Privilege Escalation / Abuse Elevation
        "smb_connection": ("TA0008", "T1021.002"),   # Lateral Movement / SMB
        "large_outbound": ("TA0010", "T1041"),       # Exfiltration / Exfil Over C2
        "dns_query": ("TA0011", "T1071.004"),        # C2 / DNS
    }

    async def enrich(
        self, raw: Dict[str, Any], ecs_fields: Dict[str, Any]
    ) -> list[ThreatIntelHit]:
        hits = []
        event_type = raw.get("event", "")

        if event_type in self.MITRE_TACTICS:
            tactic, technique = self.MITRE_TACTICS[event_type]
            # Check IPs against simple blocklist
            src_ip = ecs_fields.get("source_ip")
            if src_ip:
                hits.append(ThreatIntelHit(
                    ioc_value=src_ip,
                    ioc_type="ip",
                    confidence=0.7,
                    source="MITRE-heuristic",
                    mitre_tactics=[tactic],
                    mitre_techniques=[technique],
                ))

        # VirusTotal lookup for hashes/domains (rate-limited)
        file_hash = raw.get("file_hash") or ecs_fields.get("file_hash")
        if file_hash and settings.threat_intel.virustotal_api_key:
            vt_result = await self._vt_lookup(file_hash, "file")
            if vt_result:
                hits.append(vt_result)

        return hits

    async def _vt_lookup(self, ioc: str, ioc_type: str) -> Optional[ThreatIntelHit]:
        url_map = {
            "file": f"https://www.virustotal.com/api/v3/files/{ioc}",
            "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
            "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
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
                    malicious = stats.get("malicious", 0)
                    total = sum(stats.values()) or 1
                    if malicious > 0:
                        return ThreatIntelHit(
                            ioc_value=ioc,
                            ioc_type=ioc_type,
                            confidence=malicious / total,
                            source="VirusTotal",
                            mitre_tactics=[],
                            mitre_techniques=[],
                        )
        except Exception as e:
            logger.debug("vt.lookup_failed", error=str(e))
        return None


# ─────────────────────────────────────────
# NORMALIZATION ENGINE
# ─────────────────────────────────────────

class NormalizationEngine:
    def __init__(self):
        self.ecs = ECSMapper()
        self.ocsf = OCSFMapper()
        self.geoip = GeoIPEnricher()
        self.cmdb = CMDBEnricher()
        self.ti = ThreatIntelEnricher()
        self._stats = {"processed": 0, "errors": 0}

    async def normalize(self, raw_log: RawLog) -> Optional[NormalizedEvent]:
        try:
            # Parse raw message
            try:
                raw = json.loads(raw_log.raw_message)
            except json.JSONDecodeError:
                raw = {"raw_text": raw_log.raw_message}

            # ECS mapping
            ecs_fields = self.ecs.map(raw)

            # OCSF mapping (stored in raw_fields for now)
            ocsf_fields = self.ocsf.map(raw, ecs_fields)

            # Timestamp resolution
            ts_str = raw.get("timestamp") or raw.get("TimeGenerated") or raw.get("devicetime")
            try:
                timestamp = datetime.fromisoformat(ts_str) if ts_str else datetime.utcnow()
            except (ValueError, TypeError):
                timestamp = datetime.utcnow()

            # Parallel enrichment
            geo, asset, threat_intel = await asyncio.gather(
                self.geoip.enrich(ecs_fields.get("source_ip")),
                self.cmdb.enrich(ecs_fields.get("host")),
                self.ti.enrich(raw, ecs_fields),
            )

            event = NormalizedEvent(
                raw_log_id=raw_log.id,
                timestamp=timestamp,
                **ecs_fields,
                geo=geo,
                asset=asset,
                threat_intel=threat_intel,
                raw_fields={**raw, **ocsf_fields},
            )

            self._stats["processed"] += 1
            return event

        except Exception as e:
            self._stats["errors"] += 1
            logger.error("normalizer.error", error=str(e), raw_id=raw_log.id)
            return None

    async def run(self) -> None:
        consumer = KafkaConsumer(
            topics=[settings.kafka.raw_logs_topic],
            group_id=f"{settings.kafka.consumer_group}-normalizer",
        )
        await consumer.start()
        logger.info("normalizer.running")

        try:
            async for raw_log in consumer.consume(schema=RawLog):
                event = await self.normalize(raw_log)
                if event:
                    await kafka_producer.send_model(
                        topic=settings.kafka.normalized_topic,
                        model=event,
                        key=event.host or "unknown",
                    )
                    # Store in ChromaDB for vector memory
                    await chroma_store.upsert_event(event)

                if self._stats["processed"] % 1000 == 0:
                    logger.info("normalizer.stats", **self._stats)
        finally:
            await consumer.stop()
