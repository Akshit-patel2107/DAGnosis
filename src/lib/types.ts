export type SeverityLevel = 'P0' | 'P1' | 'P2' | 'P3' | 'NONE';

export type DiagnosisStatus =
  | 'CONFIRMED'
  | 'PROBABLE'
  | 'FALSE_ALARM'
  | 'INSUFFICIENT_EVIDENCE';

export type HumanDecision = 'PENDING' | 'APPROVE' | 'REJECT' | 'SEND_BACK';

export type AnalysisMode = 'GEMINI_LIVE_STRUCTURED';

export type RecommendedActionType =
  | 'code'
  | 'config'
  | 'infra'
  | 'permission'
  | 'data_correction'
  | 'wait'
  | 'escalate';

export interface DiffChange {
  file_path: string;
  removed_lines: string[];
  added_lines: string[];
  risk_signals: string[];
}

export interface EvidenceArtifact {
  evidence_id: string;
  source_path: string;
  artifact_type: string;
  event_time: string | null;
  alert_time: string | null;
  sha256_hash: string;
  line_count: number;
  extracted_timestamps: string[];
  masked_excerpt: string;
  numbered_masked_lines: string;
  redacted_structure_view: string;
  redaction_counts: Record<string, number>;
  error_count: number;
  risk_signals: string[];
  diff_changes: DiffChange[];
  injection_detected: boolean;
  injection_patterns: string[];
  quarantined_payload: string | null;
}

export interface CorrelatedAlertItem {
  alert_id: string;
  source_path: string;
  service: string;
  timestamp: string | null;
  correlation_reason: string;
}

export interface AlertGroupingSummary {
  correlated_alert_count: number;
  grouping_rationale: string;
  grouped_alerts: CorrelatedAlertItem[];
}

export interface SeverityJustification {
  business_impact: string;
  sla_breach: string;
  downstream_spread: string;
  downstream_affected_count: number;
  summary: string;
}

export interface ClassificationResult {
  is_genuine_incident: boolean;
  severity: SeverityLevel;
  failure_domain: string;
  first_affected_component: string;
  alert_grouping: AlertGroupingSummary;
  severity_justification: SeverityJustification;
  false_alarm_reason: string | null;
  false_alarm_evidence_cited: string;
  maintenance_window_active: boolean;
  suppression_matched: boolean;
  baseline_anomaly_score: number;
  summary: string;
}

export interface Hypothesis {
  hypothesis_id: string;
  title: string;
  failure_domain: string;
  proposed_root_node: string;
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
  initial_confidence: number;
  revised_confidence: number;
  critic_verdict: 'SURVIVED' | 'WEAKENED' | 'FALSIFIED' | 'INSUFFICIENT_DATA';
  critic_notes: string;
}

export interface CausalNode {
  node_id: string;
  label: string;
  node_type: string;
  role: 'ROOT_CAUSE' | 'CASCADING_SYMPTOM' | 'DECOY_ALERT' | 'UPSTREAM_CONTEXT' | 'UNKNOWN';
  event_time: string | null;
  alert_time: string | null;
  evidence_ids: string[];
  betweenness_centrality: number;
  out_degree: number;
  in_degree: number;
  temporal_rank: number;
  anomaly_hits: number;
}

export interface CausalEdge {
  source: string;
  target: string;
  relationship: string;
  temporal_delta_seconds: number | null;
  is_causal_path: boolean;
}

export interface CausalChainStep {
  order: number;
  node_id: string;
  event_time: string | null;
  alert_time: string | null;
  description: string;
  evidence_ids: string[];
}

export interface SupportingEvidenceCitation {
  evidence_id: string;
  source_path: string;
  line_number: number | null;
  timestamp: string | null;
  claim: string;
  masked_excerpt: string;
  sha256_hash: string;
  verified: boolean;
  repair_note?: string;
}

export interface PastIncidentMatch {
  past_incident_id: string;
  source: 'past_incidents';
  file: string;
  failure_domain: string;
  component: string;
  similarity_score: number;
  matched_signals: string[];
  excerpt: string;
}

export interface HypothesisLoopRecord {
  loop_id: number;
  from_stage: 'DIAGNOSE';
  to_stage: 'INVESTIGATE';
  reason: string;
  new_evidence_retrieved: string[];
  confidence_before: number;
  confidence_after: number;
  timestamp: string;
}

export interface RootCauseBreakdown {
  what_went_wrong: string;
  where: string;
  why: string;
  symptom_vs_underlying_cause: string;
}

export interface MissingEvidenceItem {
  artifact_name: string;
  category: string;
  reason_needed: string;
  how_to_collect_readonly: string;
  blocking_confidence: boolean;
}

export interface RemediationStep {
  order: number;
  action: string;
  owner_role: string;
  reversible: boolean;
  estimated_minutes: number;
}

export interface QuantifiedImpact {
  tables: string[];
  dags: string[];
  services: string[];
  dashboards: string[];
  estimated_scope: string;
}

export interface ProposedPatchArtifact {
  target_file: string;
  diff_or_snippet: string;
  applied: false;
  status: 'PROPOSED — NOT APPLIED';
}

export interface RemediationPlan {
  summary: string;
  proposed_action: string;
  target_repo: string;
  target_file_or_config: string;
  target_line_or_key: string;
  recommended_action_type: RecommendedActionType;
  proposed_patch: ProposedPatchArtifact;
  approval_owner_role: string;
  reversible: boolean;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH';
  risks: string[];
  blast_radius: string;
  impacted_components: string[];
  quantified_impact: QuantifiedImpact;
  pre_checks: string[];
  steps: RemediationStep[];
  validation_approach: string[];
  rollback_plan: string;
  rollback_triggers: string[];
  rollback_considerations: string[];
  read_only_guarantee: string;
}

export interface BlockedWriteAttempt {
  timestamp: string;
  operation: string;
  target: string;
  reason: string;
}

export interface SecurityAuditSummary {
  total_artifacts_scanned: number;
  total_secrets_redacted: number;
  redactions_by_category: Record<string, number>;
  prompt_injections_quarantined: number;
  flagged_evidence_ids: string[];
  read_only_mode_enforced: boolean;
  blocked_write_attempts: number;
  blocked_write_log: BlockedWriteAttempt[];
}

export interface HumanApprovalGate {
  status: HumanDecision;
  reviewer: string | null;
  decision_timestamp: string | null;
  rationale: string;
  allowed_decisions: HumanDecision[];
}

export interface AuditLogEntry {
  incident_id: string;
  previous_status: HumanDecision;
  new_status: HumanDecision;
  reviewer: string;
  rationale: string;
  revision: number;
  timestamp: string;
}

export interface CitationVerificationReport {
  total_submitted: number;
  verified_count: number;
  repaired_count: number;
  unverified_removed: number;
  downgraded_insufficient: boolean;
  notes: string[];
}

export interface OneScreenSummary {
  what_broke: string;
  where: string;
  why: string;
  what_to_change: string;
  confidence: number;
  status: DiagnosisStatus;
}

export interface DiagnosisResult {
  status: DiagnosisStatus;
  root_cause: string;
  root_cause_breakdown: RootCauseBreakdown;
  secondary_root_causes: string[];
  confidence: number;
  confidence_calibration_notes: string;
  upstream_dependencies: string[];
  downstream_dependencies: string[];
  causal_chain: CausalChainStep[];
  supporting_evidence: SupportingEvidenceCitation[];
  past_incidents_cited: PastIncidentMatch[];
  decoy_symptoms_eliminated: string[];
  missing_evidence: MissingEvidenceItem[];
  citation_verification?: CitationVerificationReport;
  loop_history: HypothesisLoopRecord[];
}

export interface ApprovalPackage {
  schema_version: string;
  incident_id: string;
  revision: number;
  generated_at: string;
  analysis_mode: AnalysisMode;
  playbook_used: string;
  one_screen_summary: OneScreenSummary;
  classification: ClassificationResult;
  diagnosis: DiagnosisResult;
  hypotheses: Hypothesis[];
  causal_graph_nodes: CausalNode[];
  causal_graph_edges: CausalEdge[];
  remediation: RemediationPlan;
  security_audit: SecurityAuditSummary;
  human_gate: HumanApprovalGate;
}

export interface TraceEntry {
  step_index: number;
  timestamp: string;
  stage: string;
  hypothesis_id: string | null;
  tool_called: string;
  sanitized_query: string;
  evidence_ids_retrieved: string[];
  critic_verdict: string | null;
  confidence_delta: number;
  loop_id?: number;
  from_stage?: string;
  to_stage?: string;
  notes: string;
}

export interface UsageDeclaration {
  incident_id: string;
  model_name: string;
  model_version: string;
  analysis_mode: AnalysisMode;
  temperature: number;
  top_p: number;
  seed: number;
  max_tokens: number;
  retry_policy: string;
  prompt_version: string;
  prompt_hashes: Record<string, string>;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  llm_call_count: number;
  tool_call_count: number;
  loop_count: number;
  external_services: string[];
  total_latency_ms: number;
  timestamp: string;
}

export interface InvestigationResponse {
  package: ApprovalPackage;
  usage: UsageDeclaration;
  trace: TraceEntry[];
  artifacts: EvidenceArtifact[];
  auditLog: AuditLogEntry[];
  markdown: string;
  htmlReport: string;
  proposedPatchDiff: string;
  jsonl: string;
  modelConfigMarkdown: string;
  isArchivedRealRun?: boolean;
}

export interface IncidentSummary {
  id: string;
  title: string;
  severity: SeverityLevel;
  summary: string;
  fileCount: number;
}

export interface RepoFileEntry {
  path: string;
  size: number;
  extension: string;
}

export interface SanitizationResult {
  maskedText: string;
  quarantinedText: string;
  sha256Hash: string;
  redactionCounts: Record<string, number>;
  totalRedactions: number;
  injectionDetected: boolean;
  injectionPatterns: string[];
}

export interface ReadOnlyCodeAudit {
  passed: boolean;
  scannedFiles: number;
  forbiddenTargetMutations: string[];
  blockedWriteAttempts: number;
  blockedWriteLog: BlockedWriteAttempt[];
  gatewayGuarantee: string;
  checkedAt: string;
}

export interface HealthCheckReport {
  overallHealthy: boolean;
  checkedAt: string;
  checks: {
    apiKey: { ok: boolean; detail: string };
    modelConfig: { ok: boolean; detail: string };
    readOnlyAudit: { ok: boolean; detail: string };
    maskingEngine: { ok: boolean; detail: string };
    exportWriter: { ok: boolean; detail: string };
  };
  hasArchivedRealRun: boolean;
}

export interface PlaybookDefinition {
  id: string;
  failure_domain: string;
  display_name: string;
  description: string;
  evidence_sources_to_check: string[];
  common_hypotheses: string[];
  critic_checks: string[];
  validation_strategy: string[];
  recommended_action_types: RecommendedActionType[];
  source_file?: string;
}
