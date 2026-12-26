# DAGnosis v2.0 — Technical Design Document (SHAASTRA 2027)

**Version:** 2.3.0 | **Classification:** Read-Only Advisory Incident Intelligence Framework

---

## Page 1 — Architecture & Five-Stage Lifecycle

Modern data platforms form deep DAGs across ingestion streams, SQL/dbt models, schemas, IAM policies, cloud quotas, and BI dashboards. Upstream faults trigger noisy downstream symptom alerts. **DAGnosis** executes the complete five-stage lifecycle (**Observe & Detect → Investigate → Diagnose → Recommend → Prepare Approval Package**) over a zero-trust, read-only boundary with zero hardcoded fixtures or offline mock fallbacks:

```text
[Unseen Bundle: Files / Folder / .zip]
   └─> [Read-Only Gateway + Path/ZIP-Bomb Confinement + Write-Attempt Interceptor]
         └─> [Pre-LLM Sanitizer: 17 Secret/PII Maskers + <<<UNTRUSTED_DATA>>> Quarantine]
               └─> [Observe & Detect: Alert Grouping + 1st Affected + Severity Justification]
                     └─> [Playbook Registry (playbooks/*.json|yaml) + past_incidents Adapter]
                           └─> [Live Gemini Pass 1 & Pass 2 + Hypothesis Loop-Back (max 2)]
                                 └─> [Programmatic Citation Verifier + 0.72 Epistemic Bar]
                                       └─> [Non-Applied Patch + Hard Human Gate (APPROVED/REJECTED/SENT_BACK)]
```

---

## Page 2 — Investigation Framework, Playbook Registry & Extensibility

### 2.1 Playbook Registry (`playbooks/`)
Rather than monolithic prompts or hardcoded rules, DAGnosis loads domain playbooks dynamically from `playbooks/` (`src/lib/playbookRegistry.ts`):
1. `data_pipeline.json` (`DATA_PIPELINE`)
2. `schema_or_contract_change.json` (`SCHEMA_OR_CONTRACT_CHANGE`)
3. `sql_or_transform.json` (`SQL_OR_TRANSFORM`)
4. `gcp_degradation_or_misconfig.json` (`GCP_DEGRADATION_OR_MISCONFIG`)
5. `auth_permissions_connectivity.json` (`AUTH_PERMISSIONS_CONNECTIVITY`)
6. `infra_or_config_change.json` (`INFRA_OR_CONFIG_CHANGE`)
7. `api_rate_limit_dependency.json` (`API_RATE_LIMIT_DEPENDENCY`)
8. `data_quality_source.json` (`DATA_QUALITY_SOURCE_CONDITION`)
9. `framework_or_app_code.json` (`FRAMEWORK_OR_APP_CODE_DEFECT`)
10. `other_unseen.json` (`OTHER_UNSEEN` generic timeline/dependency fallback)

Each playbook specifies `evidence_sources_to_check`, `common_hypotheses`, `critic_checks`, `validation_strategy`, and `recommended_action_types`.

### 2.2 Adding a New Failure Class Without Rewriting the Agent
1. Drop a new `.json` or `.yaml` file into `playbooks/` (e.g., `playbooks/kafka_lag.json`) defining `id`, `failure_domain`, `evidence_sources_to_check`, `common_hypotheses`, `critic_checks`, and `validation_strategy`.
2. On the next run, `loadPlaybooks()` automatically discovers and registers it; `selectPlaybookForDomain()` binds it into Gemini reasoning, or falls back cleanly to `other_unseen.json`. Zero changes to `server.ts` or `cli.ts` are needed.

### 2.3 Hypothesis Loop-Back & Past Incidents
- **`past_incidents` Adapter:** Matches historical incident/postmortem files inside the bundle or `outputs/past_incidents_index.jsonl` by domain, component, and error tokens, citing them as `source: past_incidents`.
- **Bounded Loop-Back (`max = 2`):** When Pass 2 confidence `< 0.72` or evidence is thin/conflicting, DAGnosis automatically loops from `DIAGNOSE → INVESTIGATE`, performs deeper pre-filtered artifact reads (up to 32 KB), re-runs Gemini critic reasoning, and logs `loop_id`, `from_stage`, `to_stage`, `reason`, `new_evidence_retrieved`, `confidence_before`, and `confidence_after` to `reasoning_trace.jsonl`.

---

## Page 3 — Read-Only Tools, Security Guardrails & Epistemic Calibration

1. **Read-Only Gateway & Write-Attempt Interceptor (Rule 1):** Investigated artifacts are opened strictly read-only with canonical path confinement. `assertReadOnlyOperation()` blocks and logs any write/delete/restart/redeploy/permission-change attempt (`blocked_write_attempts: 0`).
2. **Pre-LLM Secret & PII Masking (Rule 7):** 17 deterministic patterns redact private keys, JWTs, Vertex/GCP/AWS/GitHub/OpenAI keys, Bearer/Basic tokens, HTTP auth headers, DB DSNs, URL secret query params, base64 credential blobs, KV passwords, emails, IPv4s, phone numbers, and customer IDs before inference, UI render, trace logs, and error responses.
3. **Prompt-Injection Quarantine (Rule 6):** Wraps every artifact in `<<<UNTRUSTED_DATA id="..." source="..." sha256="..." trust="DATA_ONLY">>> ... <<<END_UNTRUSTED_DATA>>>` and neutralizes override/dismissal/bypass/SQL-comment payloads.
4. **Hardening:** ZIP-slip rejection (`..` / absolute paths), ZIP-bomb cumulative decompressed byte cap (`6 MB`), binary NUL-byte rejection, JSX XSS escaping, and zero SSRF outbound fetches from logs.
5. **Programmatic Citation Verifier & Epistemic Honesty:** Validates every cited `evidence_id`, `source_path`, 1-indexed `line_number`, UTC `timestamp`, masked excerpt, and `sha256_hash`. Repairs minor drifts once or strips hallucinated citations; enforces the `0.72` confirmation bar (`< 0.72` → `PROBABLE`; missing/ungrounded → `INSUFFICIENT_EVIDENCE` with an explicit Missing Evidence Ledger).

---

## Page 4 — Level 2 Remediation, Deliverables & Known Limits

### 4.1 Level 2 Advisory Output & Human Gate
Every recommendation outputs `target_repo`, `target_file_or_config`, `target_line_or_key`, `recommended_action_type`, a non-applied `proposed_patch.diff` (`applied: false`, `status: "PROPOSED — NOT APPLIED"`), `risks`, `quantified_impact` (tables, DAGs, services, dashboards), `pre_checks`, `validation_approach` with numeric thresholds, and `rollback_plan` + `rollback_triggers`. The Human Approval Gate enforces `PENDING → APPROVED | REJECTED | SENT_BACK` (`SENT_BACK` triggers live `rev 2` re-investigation) with immutable UTC timestamps.

### 4.2 Emitted Deliverables & Known Limits
- **Deliverables:** `approval_package.json`, `approval_package.md` (leading with the One-Screen Human Summary), `approval_package.html`, `proposed_patch.diff`, `reasoning_trace.jsonl`, `usage_declaration.json`, and `MODEL_CONFIG.md`.
- **Known Limits:** Requires a live Gemini API key for inference (zero canned fallback); live telemetry connectors (live Cloud Logging / BigQuery `INFORMATION_SCHEMA`) are designed as future read-only adapters into `ReadOnlyIncidentGateway`.
