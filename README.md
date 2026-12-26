# DAGnosis — Read-Only, Zero-Trust AI Incident Intelligence Workbench

> **Autonomous Level 2 Incident Intelligence for Modern Data Platforms & Cloud Systems**  
> **Observe & Detect → Bitemporal Causal Graph → Adversarial Critic & Citation Verifier → Level 2 Reversible Remediation → Hard Human Approval Gate**

DAGnosis is a 100% live, read-only, zero-trust incident intelligence workbench and Python companion framework. It ingests unseen multi-file incident bundles (`.log`, `.txt`, `.json`, `.jsonl`, `.csv`, `.sql`, `.yaml`, `.yml`, `.diff`, `.patch`, `.md`, `.zip`, or entire directories) dynamically at runtime, enforces deterministic pre-LLM secret/PII masking and prompt-injection quarantine, reconstructs bitemporal causal dependency graphs (`event_time` vs. `alert_time`), runs live structured Google Gemini reasoning with adversarial falsification and programmatic evidence citation verification, and requires a stateful human approval gate before any remediation can proceed.

---

## Core Guarantees (Level 2 Compliance)

| Guarantee | Enforcement Mechanism | Code Location |
| --- | --- | --- |
| **Zero Hard-Coding & Zero Mock Fallback** | No pre-baked incident fixtures, node names, confidence percentages, or offline verdict fallbacks. Missing `GEMINI_API_KEY` returns an explicit HTTP `400` configuration prompt. | [`server.ts`](server.ts), [`src/lib/dagnosisEngine.ts`](src/lib/dagnosisEngine.ts) |
| **Read-Only Zero-Trust Gateway** | Investigated systems are strictly read-only with canonical path confinement (`resolveConfined`) and zero write, update, delete, or shell execution calls against target infrastructure. Verified live via `/api/compliance-audit`. | [`server.ts`](server.ts), [`dagnosis/tools.py`](dagnosis/tools.py) |
| **Mandatory Pre-LLM Secret & PII Masking** | Redacts private keys, JWTs, GCP/AWS/GitHub/OpenAI keys, Bearer tokens, DB DSNs, password/secret KV pairs, emails, IPv4s, phone numbers, and customer IDs *before* Gemini inference, trace logging, UI display, and exports. | [`src/lib/dagnosisEngine.ts`](src/lib/dagnosisEngine.ts), [`dagnosis/masking.py`](dagnosis/masking.py) |
| **Prompt-Injection Quarantine** | Wraps every artifact in `<<<UNTRUSTED_DATA id="..." source="..." sha256="..." trust="DATA_ONLY">>> ... <<<END_UNTRUSTED_DATA>>>`, detects override/dismissal/bypass/SQL-comment payloads, and neutralizes directive lines as `[QUARANTINED_UNTRUSTED_TEXT]`. | [`src/lib/dagnosisEngine.ts`](src/lib/dagnosisEngine.ts), [`dagnosis/masking.py`](dagnosis/masking.py) |
| **Programmatic Evidence Citation Verifier** | Verifies every LLM-cited `evidence_id`, `source_path`, 1-indexed `line_number`, masked excerpt, and `sha256_hash` against parsed artifacts. Auto-repairs minor drifts or downgrades ungrounded diagnoses to `INSUFFICIENT_EVIDENCE`. | [`src/lib/dagnosisEngine.ts`](src/lib/dagnosisEngine.ts) |
| **Epistemic Honesty Guardrail** | Enforces a `0.72` confirmation bar (`CONFIRMED >= 0.72`, `PROBABLE 0.45..0.71`, `INSUFFICIENT_EVIDENCE < 0.45` or blocking telemetry gaps) and populates an explicit **Missing Evidence Ledger** with read-only collection instructions. | [`src/lib/dagnosisEngine.ts`](src/lib/dagnosisEngine.ts), [`dagnosis/critic.py`](dagnosis/critic.py) |
| **Hard Human Approval Interlock** | Stateful gate enforcing `PENDING -> APPROVED / REJECTED / SEND_BACK` with immutable UTC audit logs (`approval_audit.jsonl`). `SEND_BACK` triggers a live Gemini re-investigation incorporating reviewer rationale. | [`server.ts`](server.ts), [`dagnosis/state_store.py`](dagnosis/state_store.py) |

---

## System Architecture

# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```mermaid
flowchart LR
  A["Unseen Bundle<br/>(Files / Folder / .zip)"] --> B["Read-Only Gateway<br/>(Path Confinement + SHA-256)"]
  B --> C["Pre-LLM Firewall<br/>(13 Secret/PII Maskers +<br/>UNTRUSTED_DATA Quarantine)"]
  C --> D["Bitemporal Graph Engine<br/>(Brandes Centrality + UTC Lag +<br/>Dynamic SQL/YAML Lineage)"]
  C --> E["Live Gemini Pass 1<br/>(Observe, Classify, 3+ Hypotheses)"]
  D --> E
  E --> F["Live Gemini Pass 2<br/>(Adversarial Critic + Diagnosis +<br/>Level 2 Remediation)"]
  F --> G["Programmatic Citation Verifier<br/>(0.72 Bar + Auto-Repair +<br/>INSUFFICIENT_EVIDENCE Gate)"]
  G --> H["Human Approval Interlock<br/>(APPROVED / REJECTED / SEND_BACK)"]
  H --> I["4 Audit Deliverables<br/>(JSON · MD · Trace JSONL · Usage)"]
# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```

---

## Key Capabilities & Workspaces

### 1. Runtime Ingestion & Unseen Generalization
- **Multi-File, Folder & `.zip` Upload**: Drag-and-drop files, select an entire directory (`webkitdirectory`), upload `.zip` archives (zip-slip confined), or paste raw telemetry directly in the **Load Hidden Incident Bundle** modal.
- **Dynamic Parsing Without Pre-Configuration**: Extracts UTC/ISO timestamps (`event_time` vs `alert_time`), error/severity lines with 1-indexed line numbers (`L1: ...`), unified git diffs (`SQL_GUARD_REMOVED`, `IAM_ROLE_CHANGED`, `SCHEMA_CONTRACT_CHANGED`, `CONCURRENCY_LIMIT_CHANGED`, `RESOURCE_OR_QUOTA_CHANGED`), SQL/YAML/log dependency edges (even when `dag.json` is absent), and trusted `metadata.json` maintenance/suppression flags.
- **Unseen Synthetic Incident Self-Test**: Built-in `generateSyntheticIncidentBundle` utility constructs randomized unseen incidents locally (`SCHEMA_CONTRACT_BREAK`, `GCP_IAM_AND_RATE_LIMIT`, `SQL_NULL_EXPLOSION`, `DATA_QUALITY_DRIFT`, `INJECTION_AND_SECRET_LEAK`) to prove zero hard-coding.
- **10 Supported Failure Domains**: `DATA_PIPELINE`, `SCHEMA_OR_CONTRACT_CHANGE`, `SQL_OR_TRANSFORM`, `GCP_DEGRADATION_OR_MISCONFIG`, `AUTH_PERMISSIONS_CONNECTIVITY`, `INFRA_OR_CONFIG_CHANGE`, `API_RATE_LIMIT_DEPENDENCY`, `DATA_QUALITY_SOURCE_CONDITION`, `FRAMEWORK_OR_APP_CODE_DEFECT`, and `OTHER_UNSEEN`.

### 2. Matte Architectural Spatial Workbench UI
1. **Topology Workbench**: Interactive pan/zoom causal DAG canvas with emerald topographic contour matrix, surgical vermilion root-cause module, cascading dark-glass symptom nodes, ghosted dashed `DECOY / SEVERED` nodes, animated traveling light traces, floating node telemetry HUD popover, bitemporal precision ruler with chronological `Play Replay` scrubber, Schema & Commit Diff Inspector, Level 2 Remediation Deck, and frosted-glass Cockpit Inspector.
2. **Evidence & Masking**: Per-artifact audit ledger with SHA-256 digests, masked span counts, and toggleable **Masked / Span Audit / Quarantine** views (secrets remain permanently `[REDACTED_*]`), plus an interactive **Pre-LLM Sanitizer Tester**.
3. **Critic & Trace**: Competing hypotheses matrix (`SURVIVED` / `WEAKENED` / `FALSIFIED` / `INSUFFICIENT_DATA`), Programmatic Citation Verification report, step-by-step `reasoning_trace.jsonl` table, and immutable `approval_audit.jsonl` ledger.
4. **Security & Read-Only Audit**: Live compliance checklist proving Read-Only Code Audit pass, Pre-LLM masking counts, injection quarantines, citation verification, human gate status, and model/seed/prompt hash provenance.
5. **Deliverables & Design Doc**: Built-in 4-page Technical Design Document viewer and downloads for `design_document.md`, `MODEL_CONFIG.md`, `THIRD_PARTY_NOTICES.md`, and `BUILD_PROVENANCE.md`.
6. **Usage Declaration**: Live model version, `temperature`, `top_p`, `seed`, `prompt_version`, 16-char SHA-256 prompt hashes, exact input/output/total tokens from Gemini `usageMetadata`, tool call counts, external services, and total latency.
7. **Source / README**: Full repository file explorer and one-click `.zip` download of the standalone codebase.

---

## One-Command Setup & Run

### Option A — Full Web Workbench (Node.js 20+ · Express · React · Vite)

# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```bash
cp .env.example .env
# Add your GEMINI_API_KEY to .env (or enter it at runtime via the UI Config drawer)

npm install
npm run dev
# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```

Open **`http://localhost:3000`**.

#### Production Build & Verification Commands

# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```bash
npm run lint     # TypeScript type-check (tsc --noEmit)
npm test         # Run unit test suite (node --test src/lib/dagnosisEngine.test.ts)
npm run build    # Build production bundle into dist/
NODE_ENV=production npm start
# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```

### Option B — Python Companion CLI & Streamlit Runner (`dagnosis/`)

# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```bash
cd dagnosis
pip install -r requirements.txt
export GEMINI_API_KEY="your_gemini_api_key"

# Interactive Streamlit workbench
streamlit run app.py

# CLI execution on any unseen incident folder
python agent.py --incident /path/to/unseen_incident_bundle
# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```

---

## Configuration & Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(required for live runs)* | Google Gemini API key (`@google/genai`). Can also be supplied per-session in RAM via the UI Config drawer (`POST /api/config`). |
| `DAGNOSIS_MODEL` | `gemini-3-flash-preview` | Default Gemini model (`gemini-3-flash-preview`, `gemini-3.1-flash-lite`, `gemini-3.1-pro-preview`, `gemini-flash-latest`). |
| `DAGNOSIS_TEMPERATURE` | `0.1` | Sampling temperature (`0.0` – `1.0`) logged in `usage_declaration.json`. |
| `DAGNOSIS_SEED` | `42` | Reproducibility seed logged in `usage_declaration.json`. |
| `PORT` | `3000` | Express server & Vite dev/prod port. |

See [`MODEL_CONFIG.md`](MODEL_CONFIG.md) for complete prompt hashes, schema validation rules, and failover configuration.

---

## HTTP API Reference (`server.ts`)

| Method & Path | Purpose |
| --- | --- |
| `GET /api/status` | Reports live Gemini configuration status, supported models, prompt version, and read-only enforcement. |
| `POST /api/config` | Sets or clears an in-memory session Gemini API key (never written to disk). |
| `GET /api/compliance-audit` | Runs static read-only code audit across gateway and engine files. |
| `GET /api/incidents` | Lists runtime-ingested incident bundles in `runtime_incidents/`. |
| `POST /api/incidents/create` | Ingests multi-file / folder / pasted / synthetic incident artifacts. |
| `POST /api/incidents/ingest-zip` | Safely extracts supported telemetry files from an uploaded `.zip` archive (zip-slip confined). |
| `DELETE /api/incidents/:incidentId` | Removes an ingested runtime bundle. |
| `POST /api/investigate` | Executes live 2-pass Gemini reasoning + Zod validation + citation verifier + writes 4 deliverables to `outputs/`. |
| `GET /api/approval/:incidentId` | Retrieves current Human Approval Gate state and `approval_audit.jsonl` entries. |
| `POST /api/approval` | Records `APPROVE`, `REJECT`, or `SEND_BACK` transition with reviewer handle, rationale, and UTC timestamp. |
| `POST /api/sanitize` | Runs the deterministic pre-LLM secret masker and prompt-injection quarantine sandbox. |
| `GET /api/repo/tree` / `GET /api/repo/file` | Read-only source explorer for workspace and `dagnosis/` files. |
| `GET /api/repo/download-zip` | Downloads the complete standalone repository as a `.zip` archive. |
| `GET /api/design-doc` | Returns the 4-page Technical Design Document markdown. |

---

## Audit Deliverables Emitted Per Run (`outputs/`)

Every completed live investigation emits downloadable, audit-ready artifacts:

1. **`approval_package.json`** — Complete schema-validated Level 2 package (one-screen summary, alert grouping, first affected component, severity justification, root cause breakdown, citation verification report, loop history, past incidents cited, bitemporal causal graph, remediation with target & non-applied patch, security audit, and human gate state).
2. **`approval_package.md`** — Human-readable incident dossier leading with the **One-Screen Human Summary**.
3. **`approval_package.html`** — Standalone XSS-escaped HTML approval report.
4. **`proposed_patch.diff`** — Minimal unified diff or config snippet stamped `APPLIED: FALSE` / `PROPOSED — NOT APPLIED`.
5. **`reasoning_trace.jsonl`** — Line-delimited audit log of every stage, tool call, evidence ID, hypothesis loop-back (`loop_id`, `from_stage`, `to_stage`), critic verdict, and confidence delta.
6. **`usage_declaration.json`** — Exact model ID, `temperature`, `top_p`, `seed`, `max_tokens`, `retry_policy`, `prompt_version`, 16-char SHA-256 prompt hashes, `input_tokens`, `output_tokens`, `total_tokens`, `llm_call_count`, `tool_call_count`, `loop_count`, external services, and latency.
7. **`approval_audit.jsonl`** — Append-only immutable ledger of human gate decisions (`PENDING -> APPROVED / REJECTED / SEND_BACK`).

---

## Repository Structure

# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```text
DAGnosis/
├── server.ts                        # Express server, read-only gateway, live Gemini 2-pass orchestrator
├── package.json                     # Node.js dependencies & scripts (dev, build, lint, test)
├── tsconfig.json / vite.config.ts   # TypeScript & Vite configuration
├── .env.example                     # Sample environment variables
├── README.md                        # Project overview, architecture, API, and setup guide
├── MODEL_CONFIG.md                  # Model IDs, sampling defaults, prompt hashes, telemetry specs
├── THIRD_PARTY_NOTICES.md           # Open-source dependency & model license attributions
├── BUILD_PROVENANCE.md              # Hackathon build provenance & zero-mock statement
├── LICENSE                          # MIT License
├── src/
│   ├── App.tsx                      # Spatial workbench UI, 7 workspaces, Level 2 remediation & Human Gate
│   ├── index.css                    # Matte obsidian architectural styling & animations
│   ├── lib/
│   │   ├── types.ts                 # Domain & ApprovalPackage TypeScript interfaces
│   │   ├── dagnosisEngine.ts        # Secret masker, injection quarantine, dynamic graph builder, Zod schemas, citation verifier
│   │   ├── dagnosisEngine.test.ts   # Node test suite (8 unit & compliance audit tests)
│   │   └── syntheticGenerator.ts    # Runtime unseen synthetic incident generator
│   └── components/
│       ├── SpatialTopologyCanvas.tsx
│       ├── BitemporalTimeline.tsx
│       ├── ConfidenceArcGauge.tsx
│       ├── CustomIncidentModal.tsx
│       ├── ConfigModal.tsx
│       ├── SecuritySandbox.tsx
│       ├── TraceUsageView.tsx
│       ├── DiffViewer.tsx
│       ├── DesignDocView.tsx
│       └── RepoExplorer.tsx
└── dagnosis/                        # Python 3.11+ companion CLI & Streamlit implementation
    ├── agent.py
    ├── app.py
    ├── critic.py
    ├── graph_builder.py
    ├── masking.py
    ├── parsers.py
    ├── prompts.py
    ├── schemas.py
    ├── state_store.py
    ├── tools.py
    ├── tracing.py
    ├── usage_tracker.py
    ├── requirements.txt
    ├── README.md
    └── docs/design_document.md
# Or run Node CLI mode directly:
npx tsx cli.ts run --bundle /path/to/bundle --out outputs
npm run cli -- run --bundle /path/to/bundle --out outputs
```

---

## Documentation, Attribution & License

- **Technical Design Document:** [`dagnosis/docs/design_document.md`](dagnosis/docs/design_document.md)
- **Model & Prompt Governance:** [`MODEL_CONFIG.md`](MODEL_CONFIG.md)
- **Third-Party Open-Source Notices:** [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- **Build Provenance:** [`BUILD_PROVENANCE.md`](BUILD_PROVENANCE.md)
- **License:** [`LICENSE`](LICENSE) (MIT)
