"""
SIEM Connectors — Splunk HEC, Microsoft Sentinel, IBM QRadar.
Each connector normalises its source format into RawLog objects.
"""

import asyncio
import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import AsyncIterator, Dict, List, Optional

import httpx

from config.logger import get_logger
from config.models import RawLog, SIEMSource
from config.settings import settings

logger = get_logger(__name__)


# ─────────────────────────────────────────
# BASE
# ─────────────────────────────────────────

class BaseSIEMConnector(ABC):
    source: SIEMSource

    @abstractmethod
    async def stream_logs(self) -> AsyncIterator[RawLog]:
        """Yield RawLog objects continuously."""
        ...

    def _make_dedup_key(self, content: str) -> str:
        return hashlib.md5(content.encode()).hexdigest()


# ─────────────────────────────────────────
# SPLUNK HEC
# ─────────────────────────────────────────

class SplunkConnector(BaseSIEMConnector):
    source = SIEMSource.SPLUNK

    def __init__(self):
        self.cfg = settings.siem
        self._base_url = f"https://{self.cfg.splunk_host}:{self.cfg.splunk_port}"
        self._headers = {
            "Authorization": f"Splunk {self.cfg.splunk_hec_token}",
            "Content-Type": "application/json",
        }

    async def stream_logs(self) -> AsyncIterator[RawLog]:
        """
        Pull from Splunk search API using a sliding 60s window.
        In production, configure Splunk to forward via HEC or use the
        Splunk SDK for real-time streaming.
        """
        search_query = f"search index={self.cfg.splunk_index} | head 100"
        params = {
            "search": search_query,
            "output_mode": "json",
            "exec_mode": "oneshot",
        }
        async with httpx.AsyncClient(verify=False, timeout=30) as client:
            while True:
                try:
                    resp = await client.post(
                        f"{self._base_url}/services/search/jobs/export",
                        headers=self._headers,
                        data=params,
                    )
                    resp.raise_for_status()
                    for line in resp.text.splitlines():
                        if not line.strip():
                            continue
                        try:
                            event = json.loads(line)
                            raw = event.get("result", event)
                            yield RawLog(
                                source=self.source,
                                raw_message=json.dumps(raw),
                                metadata={"splunk_index": self.cfg.splunk_index},
                                source_ip=raw.get("src_ip") or raw.get("src"),
                                host=raw.get("host"),
                            )
                        except json.JSONDecodeError:
                            continue
                except Exception as e:
                    logger.error("splunk.error", error=str(e))
                await asyncio.sleep(60)

    async def forward_alert(self, alert_data: Dict) -> bool:
        """Push an alert back to Splunk for correlation."""
        payload = {
            "event": alert_data,
            "sourcetype": "agentic_soc:alert",
            "index": self.cfg.splunk_index,
        }
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            try:
                resp = await client.post(
                    f"{self._base_url}/services/collector/event",
                    headers=self._headers,
                    json=payload,
                )
                return resp.status_code == 200
            except Exception as e:
                logger.error("splunk.forward_failed", error=str(e))
                return False


# ─────────────────────────────────────────
# MICROSOFT SENTINEL
# ─────────────────────────────────────────

class SentinelConnector(BaseSIEMConnector):
    source = SIEMSource.SENTINEL
    _token_cache: Optional[str] = None
    _token_expiry: float = 0

    def __init__(self):
        self.cfg = settings.siem
        self._token_url = (
            f"https://login.microsoftonline.com/{self.cfg.sentinel_tenant_id}/oauth2/token"
        )

    async def _get_token(self) -> str:
        import time
        if self._token_cache and time.time() < self._token_expiry - 60:
            return self._token_cache
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                self._token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.cfg.sentinel_client_id,
                    "client_secret": self.cfg.sentinel_client_secret,
                    "resource": "https://api.loganalytics.io",
                },
            )
            resp.raise_for_status()
            data = resp.json()
            self._token_cache = data["access_token"]
            import time as t
            self._token_expiry = t.time() + int(data.get("expires_in", 3600))
            return self._token_cache

    async def stream_logs(self) -> AsyncIterator[RawLog]:
        query = """
        SecurityEvent
        | where TimeGenerated > ago(5m)
        | project TimeGenerated, Computer, Account, EventID, Activity, IpAddress
        | limit 500
        """
        url = (
            f"https://api.loganalytics.io/v1/workspaces/"
            f"{self.cfg.sentinel_workspace_id}/query"
        )
        while True:
            try:
                token = await self._get_token()
                async with httpx.AsyncClient(timeout=30) as client:
                    resp = await client.post(
                        url,
                        headers={"Authorization": f"Bearer {token}"},
                        json={"query": query},
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    tables = data.get("tables", [])
                    for table in tables:
                        cols = [c["name"] for c in table.get("columns", [])]
                        for row in table.get("rows", []):
                            record = dict(zip(cols, row))
                            yield RawLog(
                                source=self.source,
                                raw_message=json.dumps(record),
                                metadata={"workspace": self.cfg.sentinel_workspace_id},
                                source_ip=record.get("IpAddress"),
                                host=record.get("Computer"),
                            )
            except Exception as e:
                logger.error("sentinel.error", error=str(e))
            await asyncio.sleep(300)  # 5-min polling


# ─────────────────────────────────────────
# IBM QRADAR
# ─────────────────────────────────────────

class QRadarConnector(BaseSIEMConnector):
    source = SIEMSource.QRADAR

    def __init__(self):
        self.cfg = settings.siem
        self._headers = {
            "SEC": self.cfg.qradar_token,
            "Content-Type": "application/json",
            "Version": "15.0",
        }
        self._base = f"https://{self.cfg.qradar_host}/api"

    async def stream_logs(self) -> AsyncIterator[RawLog]:
        aql = (
            "SELECT sourceip, destinationip, eventid, category, "
            "username, devicetime FROM events LAST 5 MINUTES LIMIT 1000"
        )
        while True:
            try:
                async with httpx.AsyncClient(
                    verify=self.cfg.qradar_verify_ssl, timeout=60
                ) as client:
                    # Start AQL search
                    resp = await client.post(
                        f"{self._base}/ariel/searches",
                        headers=self._headers,
                        params={"query_expression": aql},
                    )
                    resp.raise_for_status()
                    search_id = resp.json()["search_id"]

                    # Poll until complete
                    for _ in range(30):
                        status_resp = await client.get(
                            f"{self._base}/ariel/searches/{search_id}",
                            headers=self._headers,
                        )
                        status = status_resp.json().get("status")
                        if status == "COMPLETED":
                            break
                        await asyncio.sleep(2)

                    # Fetch results
                    results_resp = await client.get(
                        f"{self._base}/ariel/searches/{search_id}/results",
                        headers=self._headers,
                    )
                    results_resp.raise_for_status()
                    events = results_resp.json().get("events", [])
                    for event in events:
                        yield RawLog(
                            source=self.source,
                            raw_message=json.dumps(event),
                            metadata={"search_id": search_id},
                            source_ip=event.get("sourceip"),
                            host=event.get("sourceip"),
                        )
            except Exception as e:
                logger.error("qradar.error", error=str(e))
            await asyncio.sleep(300)


# ─────────────────────────────────────────
# SYSLOG CONNECTOR (generic)
# ─────────────────────────────────────────

class SyslogConnector(BaseSIEMConnector):
    source = SIEMSource.SYSLOG

    def __init__(self, host: str = "0.0.0.0", port: int = 5514):
        self.host = host
        self.port = port

    async def stream_logs(self) -> AsyncIterator[RawLog]:
        import asyncio

        loop = asyncio.get_event_loop()
        queue: asyncio.Queue = asyncio.Queue()

        class SyslogProtocol(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr):
                loop.call_soon_threadsafe(queue.put_nowait, (data, addr))

        transport, _ = await loop.create_datagram_endpoint(
            SyslogProtocol,
            local_addr=(self.host, self.port),
        )
        logger.info("syslog.listening", host=self.host, port=self.port)

        try:
            while True:
                data, addr = await queue.get()
                yield RawLog(
                    source=self.source,
                    raw_message=data.decode("utf-8", errors="replace"),
                    metadata={"remote_addr": str(addr)},
                    source_ip=addr[0],
                )
        finally:
            transport.close()


def get_all_connectors() -> List[BaseSIEMConnector]:
    """Return connectors that are configured (non-empty credentials)."""
    connectors = []
    if settings.siem.splunk_host:
        connectors.append(SplunkConnector())
    if settings.siem.sentinel_workspace_id:
        connectors.append(SentinelConnector())
    if settings.siem.qradar_host:
        connectors.append(QRadarConnector())
    if not connectors:
        logger.warning("siem.no_connectors_configured", msg="Using mock log generator")
    return connectors
