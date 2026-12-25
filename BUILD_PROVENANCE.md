# Build Provenance Statement (`BUILD_PROVENANCE.md`)

- **Project:** DAGnosis — Incident Intelligence Workbench (Level 2)
- **Provenance Declaration:** This application, its deterministic pre-LLM security firewall, bitemporal causal graph engine, programmatic evidence citation verifier, Level 2 remediation schema, and matte spatial UI were designed and built during the hackathon.
- **Zero-Mock & Anti-Hardcoding Verification:**
  - Zero pre-baked sample incidents, node names, confidence percentages, or canned outputs exist in source code.
  - All telemetry files, folders, and ZIP archives are parsed dynamically at runtime.
  - All reasoning outputs come live from the Google Gemini API (`@google/genai` / `google-genai`) and are validated by Zod/Pydantic + deterministic citation verification.
  - Investigated systems are accessed strictly read-only; no write, update, delete, or shell mutation capabilities exist against target infrastructure.
- **Auditability:** Every investigation emits `approval_package.json`, `approval_package.md`, `reasoning_trace.jsonl`, and `usage_declaration.json` with SHA-256 prompt hashes, raw artifact digests, token counts, and immutable human approval timestamps.
