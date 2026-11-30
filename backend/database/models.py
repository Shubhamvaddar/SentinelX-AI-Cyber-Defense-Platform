"""Pydantic schemas for events, alerts, incidents, assets, threat intel, AI, SOAR, and DFIR."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SecurityEvent(BaseModel):
    """Canonical normalized security telemetry event."""

    event_id: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)
    source: str = "sentinelx"
    host: str = "fedora-soc-host"
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    file_hash: str | None = None
    domain: str | None = None
    url: str | None = None
    event_type: str = "generic_event"
    severity: int = Field(default=3, ge=1, le=10)
    rule_hint: str | None = None
    status: str = "new"
    raw_log: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


class RawEventBatchIn(BaseModel):
    """Batch ingestion payload supporting raw vendor JSON or canonical events."""

    events: list[dict[str, Any]]
    source_hint: str | None = None


class RiskBreakdown(BaseModel):
    """Transparent multi-factor risk scoring breakdown."""

    total_score: float = Field(ge=0.0, le=100.0)
    severity_label: Literal["low", "medium", "high", "critical"]
    base_severity_points: float
    asset_criticality_points: float
    confidence_frequency_points: float
    threat_intel_points: float
    correlation_chain_points: float
    false_positive_penalty: float = 0.0
    explanation: list[str] = Field(default_factory=list)


class AlertRecord(BaseModel):
    """Detection alert generated from one or more normalized events."""

    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: Literal["low", "medium", "high", "critical"]
    severity_score: int = Field(ge=1, le=10)
    confidence: float = Field(ge=0.0, le=1.0)
    status: Literal["open", "acknowledged", "false_positive", "resolved"] = "open"
    host: str
    source_ip: str | None = None
    username: str | None = None
    source: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    hit_count: int = 1
    event_ids: list[str] = Field(default_factory=list)
    matched_iocs: list[dict[str, Any]] = Field(default_factory=list)
    incident_id: str | None = None
    first_seen: str
    last_seen: str
    detection_latency_ms: float = 0.0
    details: dict[str, Any] = Field(default_factory=dict)


class AlertStatusUpdate(BaseModel):
    status: Literal["open", "acknowledged", "false_positive", "resolved"]
    reason: str | None = None


class EventIngestResponse(BaseModel):
    ingested_count: int
    events: list[SecurityEvent]
    alerts_triggered: list[AlertRecord]
    incidents_affected: list[str]
    processing_ms: float


class IncidentRecord(BaseModel):
    """Correlated security incident aggregating alerts and timeline evidence."""

    incident_id: str
    title: str
    category: str
    status: Literal["new", "investigating", "contained", "resolved", "closed"] = "new"
    severity: Literal["low", "medium", "high", "critical"]
    risk_score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    affected_hosts: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    matched_iocs: list[dict[str, Any]] = Field(default_factory=list)
    risk_breakdown: RiskBreakdown | None = None
    is_multi_stage: bool = False
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str
    updated_at: str


class IncidentStatusUpdate(BaseModel):
    status: Literal["new", "investigating", "contained", "resolved", "closed"]
    note: str | None = None


class IncidentNoteCreate(BaseModel):
    author: str = "soc-analyst"
    content: str


class AssetUpsert(BaseModel):
    hostname: str
    ip_address: str
    mac_address: str | None = None
    os_type: str = "Linux"
    role: str = "endpoint"
    criticality: float = Field(default=1.5, ge=1.0, le=3.0)
    open_ports: list[int] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    status: Literal["online", "isolated", "offline", "unknown"] = "online"
    is_authorized: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetRecord(AssetUpsert):
    asset_id: str
    first_seen: str
    last_seen: str


class AssetScanRequest(BaseModel):
    subnet_cidr: str = "127.0.0.1/32"
    use_nmap: bool = False


class IOCCreate(BaseModel):
    ioc_type: Literal["ip", "domain", "hash", "url"]
    value: str
    threat_type: str = "suspicious_indicator"
    source: str = "manual-analyst"
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    ttl_days: int = Field(default=30, ge=1, le=3650)
    expires_at: str | None = None
    tags: list[str] = Field(default_factory=list)
    is_allowlisted: bool = False
    description: str = ""


class IOCRecord(IOCCreate):
    ioc_id: str
    created_at: str
    is_expired: bool = False


class IOCImportBatch(BaseModel):
    indicators: list[IOCCreate]


class AIActionRecommendation(BaseModel):
    action_id: str
    playbook_id: str | None = None
    description: str
    rationale: str
    requires_human_approval: bool = True


class AIInvestigationRequest(BaseModel):
    analyst_question: str | None = None
    prefer_cloud_llm: bool = True


class AIInvestigationReport(BaseModel):
    investigation_id: str
    incident_id: str
    created_at: str
    analysis_mode: Literal["cloud_llm", "offline_grounded"]
    provider_used: str
    incident_type: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_techniques: list[str] = Field(default_factory=list)
    affected_assets: list[str] = Field(default_factory=list)
    summary: str
    confirmed_facts: list[dict[str, Any]] = Field(default_factory=list)
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    hallucinated_ids_filtered: list[str] = Field(default_factory=list)
    recommended_actions: list[AIActionRecommendation] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    prompt_injection_findings: list[dict[str, Any]] = Field(default_factory=list)
    requires_human_approval: bool = True


class ResponseActionRequest(BaseModel):
    playbook_id: str
    incident_id: str | None = None
    target: str
    requested_by: str = "soc-analyst"
    justification: str = "Triggered during incident triage"


class ApprovalDecision(BaseModel):
    approver: str = "lead-soc-analyst"
    approved: bool
    comment: str = ""


class ResponseActionRecord(BaseModel):
    action_id: str
    playbook_id: str
    playbook_name: str
    action_type: str
    incident_id: str | None = None
    target: str
    requires_approval: bool
    status: Literal[
        "pending_approval",
        "approved",
        "executed",
        "rejected",
        "rolled_back",
        "blocked_by_policy",
    ]
    execution_mode: str
    requested_by: str
    approved_by: str | None = None
    justification: str
    execution_output: str = ""
    rollback_command: str = ""
    created_at: str
    updated_at: str


class EvidenceCaptureRequest(BaseModel):
    incident_id: str
    collected_by: str = "dfir-engine"
    notes: str = "Automated forensic snapshot"


class EvidenceArtifactRecord(BaseModel):
    evidence_id: str
    incident_id: str
    artifact_name: str
    artifact_type: str
    storage_path: str
    sha256_hash: str
    size_bytes: int
    integrity_status: Literal["INTACT", "TAMPERED", "MISSING"] = "INTACT"
    collected_by: str
    created_at: str
    last_verified_at: str


class ChainOfCustodyRecord(BaseModel):
    custody_id: str
    evidence_id: str
    incident_id: str
    action: str
    actor: str
    sha256_at_event: str
    notes: str
    timestamp: str


class IntegrityVerificationResult(BaseModel):
    evidence_id: str
    expected_sha256: str
    computed_sha256: str | None
    status: Literal["INTACT", "TAMPERED", "MISSING"]
    verified_at: str
    details: str
