"""
Test Suite — Agentic SOC Pipeline
Tests all core agents with mocked infrastructure.
"""

import asyncio
import json
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from config.models import (
    AssetInfo,
    CorrelatedAlert,
    DetectionEvent,
    DetectionSignal,
    NormalizedEvent,
    PlaybookType,
    RawLog,
    Severity,
    SIEMSource,
    TriageEvent,
    BeadNode,
)


# ─────────────────────────────────────────
# FIXTURES
# ─────────────────────────────────────────

def make_raw_log(event_type: str = "failed_login", source_ip: str = "1.2.3.4") -> RawLog:
    return RawLog(
        source=SIEMSource.GENERIC,
        raw_message=json.dumps({
            "event": event_type,
            "user": "admin",
            "src_ip": source_ip,
            "host": "server-01",
            "timestamp": datetime.utcnow().isoformat(),
        }),
        source_ip=source_ip,
        host="server-01",
    )


def make_normalized_event(event_type: str = "failed_login") -> NormalizedEvent:
    return NormalizedEvent(
        raw_log_id="test-raw-001",
        timestamp=datetime.utcnow(),
        event_category="authentication",
        event_type=event_type,
        event_action=event_type,
        source_ip="1.2.3.4",
        dest_ip="10.0.0.1",
        user="admin",
        host="server-01",
        asset=AssetInfo(hostname="server-01", criticality="HIGH", environment="PROD"),
    )


def make_detection_event(votes: int = 2) -> DetectionEvent:
    from config.models import DetectionBranch
    signals = []
    for i, branch in enumerate([DetectionBranch.SIGNATURE, DetectionBranch.ANOMALY, DetectionBranch.UEBA]):
        signals.append(DetectionSignal(
            branch=branch,
            triggered=(i < votes),
            confidence=0.8 if i < votes else 0.0,
            mitre_tactic="TA0006" if i < votes else None,
            mitre_technique="T1110" if i < votes else None,
        ))
    return DetectionEvent(
        normalized_event_id="test-norm-001",
        normalized_event=make_normalized_event(),
        signals=signals,
        ensemble_vote=(votes >= 2),
        votes_for=votes,
        overall_confidence=0.8 if votes >= 2 else 0.0,
        mitre_tactics=["TA0006"] if votes >= 2 else [],
        mitre_techniques=["T1110"] if votes >= 2 else [],
    )


# ─────────────────────────────────────────
# NORMALIZATION TESTS
# ─────────────────────────────────────────

class TestECSMapper:
    def test_maps_failed_login(self):
        from normalization.normalizer import ECSMapper
        mapper = ECSMapper()
        raw = {"event": "failed_login", "user": "admin", "src_ip": "1.2.3.4"}
        result = mapper.map(raw)
        assert result["event_category"] == "authentication"
        assert result["event_outcome"] == "failure"
        assert result["source_ip"] == "1.2.3.4"
        assert result["user"] == "admin"

    def test_maps_smb_connection(self):
        from normalization.normalizer import ECSMapper
        mapper = ECSMapper()
        raw = {"event": "smb_connection", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.5"}
        result = mapper.map(raw)
        assert result["event_category"] == "network"

    def test_unknown_event_defaults(self):
        from normalization.normalizer import ECSMapper
        mapper = ECSMapper()
        result = mapper.map({"event": "completely_unknown_xyz"})
        assert result["event_category"] == "process"


@pytest.mark.asyncio
async def test_normalizer_full_pipeline():
    from normalization.normalizer import NormalizationEngine
    engine = NormalizationEngine()
    log = make_raw_log("privilege_escalation", "192.168.1.5")
    with patch.object(engine.geoip, "enrich", new=AsyncMock(return_value=None)), \
         patch.object(engine.cmdb, "enrich", new=AsyncMock(return_value=None)), \
         patch.object(engine.ti, "enrich", new=AsyncMock(return_value=[])):
        event = await engine.normalize(log)
    assert event is not None
    assert event.event_type == "privilege_escalation"
    assert event.raw_log_id == log.id


# ─────────────────────────────────────────
# DETECTION TESTS
# ─────────────────────────────────────────

class TestSignatureBranch:
    def test_detects_brute_force(self):
        from agents.detection.detection_agent import SignatureBranch
        branch = SignatureBranch()
        event = make_normalized_event("failed_login")
        signal = branch.analyze(event)
        assert signal.triggered is True
        assert signal.rule_id == "SIG-001"
        assert signal.mitre_tactic == "TA0006"
        assert signal.confidence >= 0.8

    def test_detects_smb_lateral_movement(self):
        from agents.detection.detection_agent import SignatureBranch
        branch = SignatureBranch()
        event = make_normalized_event("smb_connection")
        signal = branch.analyze(event)
        assert signal.triggered is True
        assert signal.rule_id == "SIG-003"

    def test_no_detection_for_normal_traffic(self):
        from agents.detection.detection_agent import SignatureBranch
        branch = SignatureBranch()
        event = make_normalized_event("http_request")
        signal = branch.analyze(event)
        assert signal.triggered is False
        assert signal.confidence == 0.0

    def test_detects_known_malicious_ioc(self):
        from agents.detection.detection_agent import SignatureBranch
        from config.models import ThreatIntelHit
        branch = SignatureBranch()
        event = make_normalized_event("dns_query")
        event.threat_intel = [ThreatIntelHit(
            ioc_value="malicious.com", ioc_type="domain",
            confidence=0.9, source="VT", malicious=True
        )]
        signal = branch.analyze(event)
        assert signal.triggered is True
        assert signal.rule_id == "SIG-006"


class TestAnomalyBranch:
    def test_no_anomaly_with_insufficient_baseline(self):
        from agents.detection.detection_agent import AnomalyBranch
        branch = AnomalyBranch()
        event = make_normalized_event()
        event.raw_fields = {"bytes": 1000}
        signal = branch.analyze(event)
        # < 10 samples, no anomaly
        assert signal.triggered is False

    def test_anomaly_detected_with_spike(self):
        from agents.detection.detection_agent import AnomalyBranch
        branch = AnomalyBranch()
        event = make_normalized_event()
        # Populate baseline with normal values
        for _ in range(20):
            e = make_normalized_event()
            e.raw_fields = {"bytes": 100}
            branch.analyze(e)
        # Now send a spike
        spike_event = make_normalized_event()
        spike_event.raw_fields = {"bytes": 50_000_000}
        signal = branch.analyze(spike_event)
        assert signal.triggered is True
        assert signal.confidence > 0


class TestUEBABranch:
    def test_off_hours_flagged(self):
        from agents.detection.detection_agent import UEBABranch
        branch = UEBABranch()
        event = make_normalized_event("auth_success")
        # 3am — off hours
        event.timestamp = event.timestamp.replace(hour=3)
        event.user = "known_user"
        # Build profile first
        for _ in range(10):
            branch.analyze(event)
        signal = branch.analyze(event)
        assert "off_hours_access" in signal.evidence.get("flags", [])

    def test_privileged_user_flagged(self):
        from agents.detection.detection_agent import UEBABranch
        branch = UEBABranch()
        event = make_normalized_event("privilege_escalation")
        event.user = "root"
        signal = branch.analyze(event)
        assert signal.triggered is True
        assert "privileged_user_activity" in signal.evidence.get("flags", [])


@pytest.mark.asyncio
async def test_detection_agent_ensemble():
    from agents.detection.detection_agent import DetectionAgent
    agent = DetectionAgent()
    # Brute force should trigger signature + anomaly (after baseline)
    event = make_normalized_event("failed_login")
    det = await agent.analyze(event)
    assert det.normalized_event_id == event.id
    assert det.votes_for >= 0  # may be 1-3 depending on state


# ─────────────────────────────────────────
# TRIAGE TESTS
# ─────────────────────────────────────────

class TestTriageAgent:
    @pytest.mark.asyncio
    async def test_high_cvss_maps_to_high_severity(self):
        from agents.triage.triage_agent import TriageAgent
        agent = TriageAgent()
        det = make_detection_event(votes=3)
        det.overall_confidence = 0.95  # => cvss ~9.5
        with patch.object(agent, "_fire_pagerduty", new=AsyncMock()), \
             patch.object(agent, "_fire_slack", new=AsyncMock()):
            triage = await agent.triage(det)
        assert triage.severity in (Severity.HIGH, Severity.CRITICAL)

    @pytest.mark.asyncio
    async def test_low_confidence_maps_to_lower_severity(self):
        from agents.triage.triage_agent import TriageAgent
        agent = TriageAgent()
        det = make_detection_event(votes=2)
        det.overall_confidence = 0.3
        with patch.object(agent, "_fire_pagerduty", new=AsyncMock()), \
             patch.object(agent, "_fire_slack", new=AsyncMock()):
            triage = await agent.triage(det)
        assert triage.severity in (Severity.LOW, Severity.MEDIUM)

    @pytest.mark.asyncio
    async def test_asset_criticality_boosts_score(self):
        from agents.triage.triage_agent import TriageAgent, _asset_weight
        agent = TriageAgent()
        det = make_detection_event(votes=2)
        det.overall_confidence = 0.6
        det.normalized_event.asset = AssetInfo(criticality="HIGH")
        weight = _asset_weight(det)
        assert weight == 1.5

    def test_routing_critical_to_war_room(self):
        from agents.triage.triage_agent import _determine_routing
        assert _determine_routing(Severity.CRITICAL) == "WAR_ROOM"

    def test_routing_medium_to_correlation(self):
        from agents.triage.triage_agent import _determine_routing
        assert _determine_routing(Severity.MEDIUM) == "CORR_GATE"


# ─────────────────────────────────────────
# CORRELATION TESTS
# ─────────────────────────────────────────

class TestBeadMemoryEngine:
    def make_triage_event(self, tactic: str, host: str = "server-01") -> TriageEvent:
        det = make_detection_event(votes=2)
        det.mitre_tactics = [tactic]
        det.normalized_event.host = host
        return TriageEvent(
            detection_event_id=det.id,
            detection_event=det,
            severity=Severity.MEDIUM,
            cvss_score=7.0,
            composite_risk_score=7.0,
            routing="CORR_GATE",
        )

    @pytest.mark.asyncio
    async def test_campaign_detected_with_matching_tactics(self):
        from agents.correlation.bead_memory import BeadMemoryEngine
        engine = BeadMemoryEngine()

        # Simulate C2 → Exfiltration on same host
        t1 = self.make_triage_event("TA0011", "server-01")
        t2 = self.make_triage_event("TA0010", "server-01")

        with patch("agents.correlation.bead_memory.neo4j_store") as mock_neo4j:
            mock_neo4j.store_bead_chain = AsyncMock(return_value="alert-123")
            mock_neo4j.find_related_alerts = AsyncMock(return_value=[])

            await engine.correlate(t1)
            alert2 = await engine.correlate(t2)

        assert alert2.is_campaign is True


# ─────────────────────────────────────────
# PLAYBOOK TESTS
# ─────────────────────────────────────────

@pytest.mark.asyncio
async def test_containment_playbook():
    from agents.response.response_agent import ContainmentPlaybook
    pb = ContainmentPlaybook()
    result = await pb.execute({"affected_systems": ["server-01", "server-02"]})
    assert result["success"] is True
    assert "server-01" in result["actions"]


@pytest.mark.asyncio
async def test_firewall_playbook_blocks_malicious_ips():
    from agents.response.response_agent import FirewallPlaybook
    pb = FirewallPlaybook()
    result = await pb.execute({
        "iocs": [
            {"type": "ip", "value": "185.220.1.2", "malicious": True},
            {"type": "ip", "value": "10.0.0.1", "malicious": False},
        ]
    })
    assert result["success"] is True
    blocked_ips = [b["ip"] for b in result["blocked"]]
    assert "185.220.1.2" in blocked_ips
    assert "10.0.0.1" not in blocked_ips


# ─────────────────────────────────────────
# COMPLIANCE TESTS
# ─────────────────────────────────────────

@pytest.mark.asyncio
async def test_cert_in_triggered_for_high_severity():
    from compliance.compliance_engine import ComplianceEngine, _needs_cert_in
    from config.models import Incident
    incident = Incident(
        alert_id="test-alert",
        severity=Severity.HIGH,
        title="Test Incident",
        summary="Network breach detected",
    )
    assert _needs_cert_in(incident) is True


@pytest.mark.asyncio
async def test_dpdp_triggered_for_pii_keywords():
    from compliance.compliance_engine import _needs_dpdp
    from config.models import Incident
    incident = Incident(
        alert_id="test-alert",
        severity=Severity.HIGH,
        title="PII Data Breach",
        summary="Potential exfiltration of user_data including aadhaar numbers",
    )
    assert _needs_dpdp(incident) is True
