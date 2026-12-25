# Model & Configuration Specification (`MODEL_CONFIG.md`)

This document records the exact LLM models, sampling parameters, prompt templates, SHA-256 prompt integrity hashes, tool boundaries, and external services used by **DAGnosis**.

## 1. Supported Live Models (`@google/genai` & `google-genai`)

| Role | Default Model | Selectable Alternatives | Failover Behavior |
| --- | --- | --- | --- |
| Primary Reasoning & Critic | `gemini-3-flash-preview` | `gemini-3.1-flash-lite`, `gemini-3.1-pro-preview`, `gemini-flash-latest` | Automatic 404/429 failover across configured Gemini models; zero offline/mock fallback |

## 2. Sampling & Reproducibility Defaults

| Parameter | Default | Configurable Range | Purpose |
| --- | --- | --- | --- |
| `temperature` | `0.1` | `0.0` – `1.0` | Low-variance deterministic forensic triage |
| `top_p` | `0.95` | `0.1` – `1.0` | Nucleus sampling bound |
| `seed` | `42` | Any integer | Reproducible structured output generation |
| `responseMimeType` | `application/json` | Fixed | Strict structured JSON enforced with Zod / Pydantic schemas |

## 3. Versioned Prompt Architecture

- **Prompt Version:** `2.1.0`
- **Security Preamble (`SECURITY_PREAMBLE`):** Enforces passive `<<<UNTRUSTED_DATA>>>` boundaries, bans obeying embedded telemetry instructions, enforces read-only advisory mode, requires exact `evidence_id` + filename + line citations, and mandates `INSUFFICIENT_EVIDENCE` abstention when telemetry is incomplete.
- **Stage 1 & 2 (`STAGE_1_OBSERVE_HYPOTHESIZE`):** Genuine incident vs. false-alarm triage (checked strictly against trusted metadata), failure domain classification across 10 classes, severity (`P0`–`P3`/`NONE`), and generation of 3+ competing hypotheses.
- **Stage 3–5 (`STAGE_2_CRITIC_DIAGNOSE_REMEDIATE`):** Adversarial critic falsification using bitemporal precedence (`event_time` vs `alert_time`), grounded citation extraction, `0.72` confirmation calibration, Missing Evidence Ledger generation, and full Level 2 remediation (`proposed_action`, `risks`, `blast_radius`, `pre_checks`, `steps`, `validation_approach`, `rollback_plan`, `rollback_considerations`).
- **Deterministic Post-LLM Gate (`verifyAndRepairCitations`):** Programmatically checks every cited `evidence_id`, `source_path`, `line_number`, excerpt, and `sha256_hash` against parsed artifacts. Runtime prompt hashes (`16-char SHA-256`) are emitted in every `usage_declaration.json`.

## 4. External Services & Telemetry

- **Google Gemini API (`@google/genai`)**: Sole external AI inference service; receives strictly pre-masked, injection-quarantined artifact excerpts only.
- **Token & Latency Accounting**: Prompt tokens, completion/thought tokens, total tokens, LLM call count, artifact tool-read count, and wall-clock latency are captured directly from `response.usageMetadata` and written to `usage_declaration.json`.
