"""Strict Pydantic v2 schemas for DAGnosis Incident Intelligence Framework.

All LLM outputs, internal investigation artifacts, trace records, usage
declarations, and final human approval packages are validated against these
schemas before persistence or rendering.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class SeverityLevel(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    NONE = "NONE"


class FailureDomain(str, Enum):
    DATA_PIPELINE = "DATA_PIPELINE_FAILURE"
    SCHEMA_CONTRACT = "SCHEMA_OR_CONTRACT_CHANGE"
    SQL_TRANSFORM = "SQL_OR_TRANSFORMATION_ERROR"
    GCP_SERVICE = "GCP_SERVICE_DEGRADATION_OR_MISCONFIG"
    AUTH_PERMISSIONS = "AUTH_PERMISSIONS_CONNECTIVITY"
    INFRA_CONFIG = "INFRASTRUCTURE_OR_CONFIG_CHANGE"
    API_RATE_LIMIT = "API_FAILURE_RATE_LIMIT_DEPENDENCY"
    DATA_QUALITY = "DATA_QUALITY_OR_SOURCE_ANOMALY"
    APP_CODE_DEFECT = "FRAMEWORK_OR_APP_CODE_DEFECT"
    FALSE_ALARM = "FALSE_ALARM_OR_MAINTENANCE"
    UNSEEN_OTHER = "OPEN_ENDED_UNSEEN_CLASS"


class DiagnosisStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    FALSE_ALARM = "FALSE_ALARM"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class HumanDecision(str, Enum):
    PENDING = "PENDING"
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    SEND_BACK = "SEND_BACK"


class EvidenceArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(..., description="Stable unique evidence ID (e.g., EV-001)")
    source_path: str = Field(..., description="Relative artifact path within incident folder")
    artifact_type: str = Field(..., description="log, metric, dag, schema, diff, ticket, config, meta")
    event_time: Optional[str] = Field(None, description="Normalized UTC ISO-8601 event time")
    alert_time: Optional[str] = Field(None, description="Normalized UTC ISO-8601 alert/detection time")
    sha256_hash: str = Field(..., description="Integrity hash of raw artifact prior to sanitization")
    masked_excerpt: str = Field(..., description="Sanitized excerpt with secrets/PII redacted")
    redaction_counts: Dict[str, int] = Field(default_factory=dict)
    error_count: int = 0
    risk_signals: List[str] = Field(default_factory=list)
    injection_detected: bool = False
    injection_patterns: List[str] = Field(default_factory=list)
    quarantined_payload: Optional[str] = None


class ClassificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_genuine_incident: bool
    severity: SeverityLevel
    failure_domain: FailureDomain
    false_alarm_reason: Optional[str] = None
    maintenance_window_active: bool = False
    suppression_matched: bool = False
    baseline_anomaly_score: float = Field(..., ge=0.0, le=1.0)
    summary: str


class Hypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str
    title: str
    failure_domain: FailureDomain
    proposed_root_node: str
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    contradicting_evidence_ids: List[str] = Field(default_factory=list)
    initial_confidence: float = Field(..., ge=0.0, le=1.0)
    revised_confidence: float = Field(..., ge=0.0, le=1.0)
    critic_verdict: Literal["SURVIVED", "WEAKENED", "FALSIFIED", "INSUFFICIENT_DATA"] = "SURVIVED"
    critic_notes: str = ""


class CausalNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    label: str
    node_type: str = "service"
    role: Literal["ROOT_CAUSE", "CASCADING_SYMPTOM", "DECOY_ALERT", "UPSTREAM_CONTEXT", "UNKNOWN"] = "UNKNOWN"
    event_time: Optional[str] = None
    alert_time: Optional[str] = None
    evidence_ids: List[str] = Field(default_factory=list)
    betweenness_centrality: float = 0.0
    out_degree: int = 0
    in_degree: int = 0
    temporal_rank: int = 0
    anomaly_hits: int = 0


class CausalEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    target: str
    relationship: str
    temporal_delta_seconds: Optional[float] = None
    is_causal_path: bool = False


class CausalChainStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    order: int
    node_id: str
    event_time: Optional[str] = None
    alert_time: Optional[str] = None
    description: str
    evidence_ids: List[str] = Field(default_factory=list)


class SupportingEvidenceCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_path: str
    claim: str
    masked_excerpt: str
    sha256_hash: str


class MissingEvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_name: str
    category: str
    reason_needed: str
    how_to_collect_readonly: str
    blocking_confidence: bool = True


class RemediationStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    order: int
    action: str
    owner_role: str
    reversible: bool = True
    estimated_minutes: int = Field(..., ge=1)


class RemediationPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    risk_level: RiskLevel
    blast_radius: str
    pre_checks: List[str]
    steps: List[RemediationStep]
    validation_approach: List[str]
    rollback_plan: str
    read_only_guarantee: str = "Advisory only. DAGnosis executes zero write, update, delete, or shell actions."


class SecurityAuditSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_artifacts_scanned: int
    total_secrets_redacted: int
    redactions_by_category: Dict[str, int] = Field(default_factory=dict)
    prompt_injections_quarantined: int
    flagged_evidence_ids: List[str] = Field(default_factory=list)
    read_only_mode_enforced: bool = True


class HumanApprovalGate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: HumanDecision = HumanDecision.PENDING
    reviewer: Optional[str] = None
    decision_timestamp: Optional[str] = None
    rationale: str = ""
    allowed_decisions: List[HumanDecision] = Field(
        default_factory=lambda: [
            HumanDecision.APPROVE,
            HumanDecision.REJECT,
            HumanDecision.SEND_BACK,
        ]
    )


class DiagnosisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: DiagnosisStatus
    root_cause: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_calibration_notes: str
    causal_chain: List[CausalChainStep]
    supporting_evidence: List[SupportingEvidenceCitation]
    decoy_symptoms_eliminated: List[str] = Field(default_factory=list)
    missing_evidence: List[MissingEvidenceItem] = Field(default_factory=list)


class ApprovalPackage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "2.0.0"
    incident_id: str
    revision: int = 1
    generated_at: str
    analysis_mode: Literal["GEMINI_STRUCTURED", "DETERMINISTIC_FALLBACK"]
    classification: ClassificationResult
    diagnosis: DiagnosisResult
    hypotheses: List[Hypothesis]
    causal_graph_nodes: List[CausalNode]
    causal_graph_edges: List[CausalEdge]
    remediation: RemediationPlan
    security_audit: SecurityAuditSummary
    human_gate: HumanApprovalGate = Field(default_factory=HumanApprovalGate)


class TraceEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_index: int
    timestamp: str
    stage: str
    hypothesis_id: Optional[str] = None
    tool_called: str
    sanitized_query: str
    evidence_ids_retrieved: List[str] = Field(default_factory=list)
    critic_verdict: Optional[str] = None
    confidence_delta: float = 0.0
    notes: str = ""


class UsageDeclaration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    model_name: str
    model_version: str
    analysis_mode: str
    temperature: float
    seed: int
    prompt_version: str
    prompt_hashes: Dict[str, str]
    input_tokens: int
    output_tokens: int
    total_tokens: int
    llm_call_count: int
    tool_call_count: int
    external_services: List[str]
    total_latency_ms: float
    timestamp: str
