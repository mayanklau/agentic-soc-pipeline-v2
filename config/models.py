"""
Core data models for the Agentic SOC Pipeline.
All pipeline stages produce/consume typed Pydantic models.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ─────────────────────────────────────────
# ENUMS
# ─────────────────────────────────────────

class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionBranch(str, Enum):
    SIGNATURE = "SIGNATURE"
    ANOMALY = "ANOMALY"
    UEBA = "UEBA"


class IncidentStatus(str, Enum):
    NEW = "NEW"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    RESPONDING = "RESPONDING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ESCALATED = "ESCALATED"


class PlaybookType(str, Enum):
    CONTAINMENT = "CONTAINMENT"
    IAM = "IAM"
    FIREWALL = "FIREWALL"
    DLP = "DLP"


class AnalystDecision(str, Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    MODIFY = "MODIFY"
    ESCALATE = "ESCALATE"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class SIEMSource(str, Enum):
    SPLUNK = "SPLUNK"
    SENTINEL = "SENTINEL"
    QRADAR = "QRADAR"
    SYSLOG = "SYSLOG"
    CLOUD_API = "CLOUD_API"
    GENERIC = "GENERIC"


# ─────────────────────────────────────────
# RAW LOG (Layer 1 output)
# ─────────────────────────────────────────

class RawLog(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: SIEMSource
    received_at: datetime = Field(default_factory=datetime.utcnow)
    raw_message: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    source_ip: Optional[str] = None
    host: Optional[str] = None


# ─────────────────────────────────────────
# NORMALIZED EVENT (Layer 2 output)
# ─────────────────────────────────────────

class GeoInfo(BaseModel):
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: Optional[str] = None
    org: Optional[str] = None


class AssetInfo(BaseModel):
    hostname: Optional[str] = None
    owner: Optional[str] = None
    department: Optional[str] = None
    criticality: Optional[str] = None  # HIGH / MEDIUM / LOW
    environment: Optional[str] = None  # PROD / STAGING / DEV
    tags: List[str] = Field(default_factory=list)


class ThreatIntelHit(BaseModel):
    ioc_value: str
    ioc_type: str  # ip / domain / hash / url
    confidence: float  # 0-1
    source: str
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class NormalizedEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    raw_log_id: str
    timestamp: datetime
    schema_version: str = "ECS-8.x"  # ECS or OCSF

    # Core ECS/OCSF fields
    event_category: Optional[str] = None
    event_type: Optional[str] = None
    event_action: Optional[str] = None
    event_outcome: Optional[str] = None

    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None

    user: Optional[str] = None
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None

    host: Optional[str] = None
    os: Optional[str] = None

    # Enrichment
    geo: Optional[GeoInfo] = None
    asset: Optional[AssetInfo] = None
    threat_intel: List[ThreatIntelHit] = Field(default_factory=list)

    raw_fields: Dict[str, Any] = Field(default_factory=dict)
    normalized_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# DETECTION EVENT (Layer 3 output)
# ─────────────────────────────────────────

class DetectionSignal(BaseModel):
    branch: DetectionBranch
    triggered: bool
    confidence: float  # 0-1
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)


class DetectionEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    normalized_event_id: str
    normalized_event: NormalizedEvent

    signals: List[DetectionSignal] = Field(default_factory=list)
    ensemble_vote: bool = False
    votes_for: int = 0
    overall_confidence: float = 0.0

    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)

    detected_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# TRIAGE EVENT (Layer 4 output)
# ─────────────────────────────────────────

class TriageEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    detection_event_id: str
    detection_event: DetectionEvent

    severity: Severity
    cvss_score: float = 0.0
    asset_criticality_weight: float = 1.0
    threat_context_weight: float = 1.0
    composite_risk_score: float = 0.0

    routing: str  # LOW_Q / CORR_GATE / HITL_FAST / WAR_ROOM
    war_room: bool = False
    pagerduty_fired: bool = False

    triaged_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# CORRELATION / ALERT (Layer 5 output)
# ─────────────────────────────────────────

class BeadNode(BaseModel):
    event_id: str
    timestamp: datetime
    tactic: Optional[str] = None
    technique: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    source_ip: Optional[str] = None


class CorrelatedAlert(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    triage_event_ids: List[str]
    is_campaign: bool = False
    campaign_id: Optional[str] = None

    bead_chain: List[BeadNode] = Field(default_factory=list)
    attack_stages: List[str] = Field(default_factory=list)

    # Combined context
    affected_hosts: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    iocs: List[str] = Field(default_factory=list)

    severity: Severity
    correlated_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# INVESTIGATION (Layer 6 output)
# ─────────────────────────────────────────

class IOC(BaseModel):
    value: str
    type: str  # ip / domain / hash / url / email
    context: str
    vt_malicious_count: Optional[int] = None
    vt_total_count: Optional[int] = None
    shodan_open_ports: Optional[List[int]] = None
    shodan_vulns: Optional[List[str]] = None
    malicious: bool = False


class TimelineEntry(BaseModel):
    timestamp: datetime
    event_id: str
    description: str
    tactic: Optional[str] = None
    technique: Optional[str] = None
    host: Optional[str] = None


class InvestigationReport(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    alert_id: str

    blast_radius: Dict[str, Any] = Field(default_factory=dict)
    affected_systems: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    estimated_impact: str = ""

    iocs: List[IOC] = Field(default_factory=list)
    timeline: List[TimelineEntry] = Field(default_factory=list)

    attack_chain_neo4j_id: Optional[str] = None
    recommended_playbook: PlaybookType = PlaybookType.CONTAINMENT

    investigated_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# INCIDENT (Full lifecycle record)
# ─────────────────────────────────────────

class Incident(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    alert_id: str
    investigation_id: Optional[str] = None

    status: IncidentStatus = IncidentStatus.NEW
    severity: Severity

    title: str = ""
    summary: str = ""
    narrative: str = ""

    assigned_to: Optional[str] = None
    analyst_notes: Optional[str] = None
    analyst_decision: Optional[AnalystDecision] = None

    playbook_type: Optional[PlaybookType] = None
    playbook_executed: bool = False
    auto_executed: bool = False

    # MITRE
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)

    # Compliance
    cert_in_notified: bool = False
    dpdp_notified: bool = False
    notification_sent_at: Optional[datetime] = None

    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None

    # Metrics
    mttd_seconds: Optional[float] = None  # Mean Time to Detect
    mttr_seconds: Optional[float] = None  # Mean Time to Respond


# ─────────────────────────────────────────
# HITL / ANALYST
# ─────────────────────────────────────────

class HITLRequest(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    reason: str
    context_bundle: Dict[str, Any] = Field(default_factory=dict)
    priority: Severity = Severity.HIGH
    created_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: Optional[datetime] = None
    resolved: bool = False


class HITLResponse(BaseModel):
    hitl_request_id: str
    analyst_id: str
    decision: AnalystDecision
    notes: Optional[str] = None
    modified_playbook: Optional[PlaybookType] = None
    responded_at: datetime = Field(default_factory=datetime.utcnow)


# ─────────────────────────────────────────
# FEEDBACK
# ─────────────────────────────────────────

class FeedbackRecord(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_id: str
    label: str  # "true_positive" / "false_positive" / "false_negative"
    agent: str  # which agent produced the result
    features: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=datetime.utcnow)
