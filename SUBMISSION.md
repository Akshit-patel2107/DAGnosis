# DAGnosis — Level 2 Hackathon Submission Summary (`SUBMISSION.md`)

- **Project:** DAGnosis — Read-Only, Zero-Trust AI Incident Intelligence Workbench
- **Repository:** https://github.com/Akshit-patel2107/DAGnosis
- **Primary Model Family:** Google Gemini 3 (`gemini-3-flash-preview` default, with automatic `404`/`429` failover to `gemini-3.1-flash-lite`, `gemini-3.1-pro-preview`, `gemini-flash-latest`)

## Level 2 Anti-Disqualification Compliance Checklist

1. **Zero Hard-Coding & Zero Mock Fallback:** All uploaded files/folders/ZIPs parse dynamically by content and extension. Missing or failing API keys return explicit errors with retry/configuration guidance—never canned verdicts.
2. **Read-Only Zero-Trust Gateway:** Zero write, update, delete, SSRF, or shell execution calls against investigated systems. Static code-audit endpoint (`GET /api/compliance-audit`) and unit tests verify compliance continuously.
3. **Hardened Pre-LLM Security:** Masks secrets across URLs, HTTP headers, JSON/KV pairs, DB DSNs, stack traces, JWTs, base64 blobs, multiline private keys, emails, IPv4s, phones, and customer IDs prior to LLM inference, UI display, trace logging, and exports. Neutralizes prompt injections inside `<<<UNTRUSTED_DATA ... trust="DATA_ONLY">>>`. Protects against ZIP slip, path traversal, ZIP bombs, and XSS.
4. **Programmatic Evidence Citation Verifier:** Validates `evidence_id`, `source_path`, 1-indexed `line_number`, UTC `timestamp`, masked excerpt, and `sha256_hash` against parsed artifacts. Repairs minor drifts or downgrades to `INSUFFICIENT_EVIDENCE` (with `0.72` confirmation bar and Missing Evidence Ledger).
5. **Level 2 Remediation & Hard Human Gate:** Outputs `proposed_action`, `approval_owner_role`, `reversible`, `risks`, `quantified_impact` (tables, DAGs, services, dashboards), `pre_checks`, ordered `steps`, `validation_approach` (SQL/dbt/telemetry checks), `rollback_plan`, and `rollback_triggers`. Enforces `PENDING -> APPROVED / REJECTED / SEND_BACK` with immutable `approval_audit.jsonl`.
6. **Live Demo Reliability:** Includes `GET /api/health` pre-flight check (API key, model config, read-only audit, masking engine, export writer) and archived real-run viewer (`GET /api/runs/latest`) explicitly labeled when network is offline.

## Quick Verification Commands

```bash
npm install
npm run lint     # TypeScript check
npm test         # Run unit & compliance suite in tests/ and src/lib/
npm run build    # Production Vite build
npm run dev      # Launch Web UI + API server
npm run cli -- --bundle /path/to/bundle --out outputs
```
