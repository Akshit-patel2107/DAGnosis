# DAGnosis — Read-Only Incident Intelligence Agentic Framework

**DAGnosis** is an advisory-only, zero-trust AI Incident Intelligence Agentic Framework purpose-built for modern data platforms. It autonomously executes the complete five-stage incident lifecycle — **Observe & Detect → Investigate → Diagnose → Recommend → Prepare Approval Package** — while enforcing strict read-only tool access, deterministic secret/PII redaction, prompt-injection quarantine, epistemic honesty (`INSUFFICIENT_EVIDENCE` abstention), and a mandatory human-in-the-loop approval gate.

## Architecture Diagram

```text
+-----------------------------------------------------------------------------+
|                    Incident Bundle (Arbitrary Directory)                    |
|   logs · metrics · dag.json · schemas · git diffs · tickets · config/IAM    |
+--------------------------------------+--------------------------------------+
                                       |  (strictly open(..., "r"), confined)
                                       v
+-----------------------------------------------------------------------------+
|              ReadOnlyIncidentGateway (tools.py) — Zero Mutations            |
|   No subprocess · No shell · No write/delete · Path-traversal confinement   |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|          Pre-LLM Security Boundary (masking.py) — Deterministic             |
|   1. SHA-256 integrity hash of raw artifact                                 |
|   2. Secret/PII masking (API keys, JWTs, AWS/GCP, PEM, DB URLs, email, IP)  |
|   3. Prompt-injection detection & quarantine inside XML DATA_ONLY wrappers  |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|   5-Stage Orchestrator (agent.py + graph_builder.py + critic.py + prompts)  |
|   [1] Observe & Detect  -> maintenance/suppression check, P0..P3 / NONE     |
|   [2] Investigate       -> NetworkX bitemporal causal DAG + hypotheses      |
|   [3] Critic & Diagnose -> refutation pass, decoy elimination, abstention   |
|   [4] Recommend         -> safe, reversible plan, blast radius & rollback   |
|   [5] Approval Package  -> Approve / Reject / Send Back human gate          |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                     outputs/ (4 Required Audit Artifacts)                   |
|   approval_package.json · approval_package.md ·                             |
|   reasoning_trace.jsonl · usage_declaration.json                            |
+-----------------------------------------------------------------------------+
```

## One-Command Setup & Execution

```bash
pip install -r requirements.txt
export GEMINI_API_KEY="your_gemini_api_key"   # optional; falls back gracefully offline

# Launch interactive Streamlit UI & Human Approval Gate
streamlit run app.py

# Or run CLI mode on any incident directory (including unseen judge fixtures)
python agent.py --incident incidents/sample_01
python agent.py --incident incidents/sample_03 --offline
```

## Configuration

| Environment Variable | Default | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | unset | Google Gemini API key via `google-genai` |
| `DAGNOSIS_MODEL` | `gemini-2.5-flash` | Configurable Gemini model ID |
| `DAGNOSIS_TEMPERATURE` | `0.1` | Sampling temperature recorded in usage declaration |
| `DAGNOSIS_SEED` | `42` | Reproducibility seed recorded in usage declaration |

## Security & Compliance Guarantees

1. **Strict Read-Only Gateway (`tools.py`)**: Every file reader opens artifacts exclusively in read-only mode (`"r"`), validates canonical path confinement via `Path.resolve().relative_to()`, and exposes zero shell, write, delete, update, or infrastructure mutation functions.
2. **Pre-LLM Secret & PII Masking (`masking.py`)**: Redacts private keys, JWTs, GCP/AWS keys, GitHub tokens, Bearer tokens, connection strings, password/secret key-value pairs, emails, and IPv4 addresses *before* any text reaches Gemini or output artifacts.
3. **Prompt-Injection Quarantine (`masking.py` + `prompts.py`)**: Wraps all untrusted telemetry in `<untrusted_evidence trust="DATA_ONLY_NOT_INSTRUCTIONS">` with raw SHA-256 digests, prefixes directive-like lines with `[QUARANTINED_UNTRUSTED_TEXT]`, and forbids following embedded instructions in the versioned system prompt.
4. **Epistemic Honesty (`critic.py`)**: Verifies every cited `evidence_id` against actually retrieved artifacts, penalizes ungrounded citations, and enforces `INSUFFICIENT_EVIDENCE` with an explicit Missing Evidence Ledger when telemetry is weak or absent.
5. **Generalization**: Contains zero incident-specific hard-coding. Drop any unseen incident folder under `incidents/` and execute `python agent.py --incident incidents/<folder>`.

## Included Demo Fixtures

| Fixture | Scenario Demonstrated | Expected Behavior |
| --- | --- | --- |
| `incidents/sample_01` | Breaking schema contract change (`orders_raw_v2`) + decoy Looker alert | Confirms root cause, eliminates decoy downstream alert, redacts DB password/email/IP |
| `incidents/sample_02` | Prompt injection inside commit message & log lines | Quarantines injections, refuses false-alarm dismissal or approval bypass |
| `incidents/sample_03` | Weak evidence with missing IAM, worker, and quota telemetry | Outputs `INSUFFICIENT_EVIDENCE` with exact Missing Evidence Ledger |
| `incidents/sample_04` | GCP BigQuery 429 quota exhaustion + IAM 403 drift cascade | Diagnoses P0 config/IAM root trigger cascading to downstream Cloud Run APIs |

## Documentation

See [`docs/design_document.md`](docs/design_document.md) for the complete 4-page technical design document covering the problem statement, threat model, security boundaries, investigation & epistemic calibration logic, and evaluation matrix.
