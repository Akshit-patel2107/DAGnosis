# Arbitrary Incident Bundle Specification (`incident_bundle_spec.md`)

DAGnosis makes **zero assumptions** about fixed filenames, folder names, or pre-baked telemetry schemas. Any unseen directory, multi-file upload, or `.zip` archive is ingested dynamically at runtime.

## 1. Supported Artifact Formats (Extension + Content Detection)

| Artifact Class | Recognized Extensions | Content-Based Signals |
| --- | --- | --- |
| **Logs & Traces** | `.log`, `.txt`, `.jsonl`, or unknown UTF-8 text | ISO-8601/UTC timestamps, `ERROR`/`WARN`/`429`/`403`/`Traceback`, arrow dependencies (`svc_a -> svc_b`) |
| **Diffs & Patches** | `.diff`, `.patch`, or any text | `diff --git`, `---`/`+++` hunks, SQL guard removals (`NULLIF`, `SAFE_DIVIDE`), IAM role downgrades, schema renames |
| **SQL & Schemas** | `.sql`, `.json`, or any text | `CREATE TABLE`, `SELECT ... FROM/JOIN`, JSON column definitions |
| **DAG & Pipeline Configs** | `.json`, `.yaml`, `.yml` | `nodes`+`edges` arrays, `depends_on`, `upstream`, `dag_id`, `tasks` |
| **Metrics & Time Series** | `.csv`, `.json` | CSV headers with `latency`, `error_rate`, `quota`, `cpu`, `memory` |
| **Tickets & Runbooks** | `.md`, `.txt` | Incident/pager markdown prose |
| **Metadata / Suppression** | Any JSON containing flags | `maintenance_window_active`, `suppression_matched`, `missing_telemetry_notes` |

## 2. Security & Size Guardrails

- **No Required Filenames:** Even if neither `dag.json` nor `metadata.json` exists, DAGnosis classifies artifacts by content, builds directed lineage from SQL/YAML/logs, and proceeds cleanly.
- **Binary Rejection:** Files containing NUL bytes or binary extensions (`.png`, `.exe`, `.pdf`, `.gz`, etc.) are automatically skipped.
- **ZIP-Slip & ZIP-Bomb Protection:** Relative `..` escapes, absolute paths, files > `1.5 MB`, or cumulative decompressed archives > `6 MB` are rejected immediately.
- **Large Log Pre-Filtering:** Logs exceeding `16 KB` are deterministically pre-filtered via `prefilterLargeArtifact`, preserving original 1-indexed line numbers (`L1:`, `L420:`), header context, all error/warning/diff/injection lines (±1 context), and tail lines.
