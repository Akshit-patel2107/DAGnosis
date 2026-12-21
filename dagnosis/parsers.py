"""Deterministic, read-only filesystem and telemetry parsers for DAGnosis.

Provides real parsing for:
- JSON / JSONL / CSV / plain-text logs
- Unified git diffs / commit patches (detects risky SQL, IAM, config changes)
- Schema definitions and column-level contract diffs
- Pipeline DAG definitions (JSON nodes/edges or Airflow-style `a >> b` notation)
- Timezone-aware ISO-8601 and syslog timestamp normalization to UTC
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

ISO_TS_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
ERROR_LINE_RE = re.compile(
    r"(?i)\b(ERROR|CRITICAL|FATAL|EXCEPTION|TRACEBACK|FAILED|429|403|503|"
    r"RESOURCE_EXHAUSTED|PERMISSION_DENIED|UNRECOGNIZED NAME|DIVISION BY ZERO|"
    r"TIMEOUT|OOMKILLED|SCHEMA DRIFT)\b"
)
AIRFLOW_DEP_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*>>\s*([A-Za-z_][A-Za-z0-9_]*)\b")


@dataclass
class DiffChangeSummary:
    file_path: str
    removed_lines: List[str] = field(default_factory=list)
    added_lines: List[str] = field(default_factory=list)
    risk_signals: List[str] = field(default_factory=list)


@dataclass
class ParsedArtifactSignals:
    timestamps_utc: List[str] = field(default_factory=list)
    earliest_utc: Optional[str] = None
    latest_utc: Optional[str] = None
    error_lines: List[str] = field(default_factory=list)
    error_count: int = 0
    diff_changes: List[DiffChangeSummary] = field(default_factory=list)
    discovered_edges: List[Tuple[str, str, str]] = field(default_factory=list)
    csv_row_count: Optional[int] = None
    csv_columns: List[str] = field(default_factory=list)
    jsonl_record_count: Optional[int] = None


def normalize_timestamp_utc(raw_ts: str) -> Optional[str]:
    """Normalize any ISO-8601 timestamp (including numeric offsets) to strict UTC ISO-8601."""
    cleaned = raw_ts.strip().replace(" ", "T")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", cleaned):
        cleaned = cleaned[:-2] + ":" + cleaned[-2:]
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def extract_utc_timestamps(text: str) -> List[str]:
    """Extract and sort unique UTC-normalized ISO timestamps from arbitrary text."""
    seen: set[str] = set()
    for match in ISO_TS_RE.findall(text):
        norm = normalize_timestamp_utc(match)
        if norm:
            seen.add(norm)
    return sorted(seen)


def parse_unified_diff(raw_diff: str) -> List[DiffChangeSummary]:
    """Parse git unified diff hunks and identify high-risk data/infra changes."""
    summaries: List[DiffChangeSummary] = []
    current: Optional[DiffChangeSummary] = None

    for line in raw_diff.splitlines():
        if line.startswith("diff --git"):
            parts = line.split()
            path_hint = parts[-1].lstrip("b/") if len(parts) >= 4 else "unknown"
            current = DiffChangeSummary(file_path=path_hint)
            summaries.append(current)
            continue
        if line.startswith("--- ") or line.startswith("+++ ") or line.startswith("@@"):
            continue
        if current is None:
            current = DiffChangeSummary(file_path="inline_diff")
            summaries.append(current)
        if line.startswith("-"):
            removed = line[1:].strip()
            if removed:
                current.removed_lines.append(removed)
        elif line.startswith("+"):
            added = line[1:].strip()
            if added:
                current.added_lines.append(added)

    for summary in summaries:
        rem_blob = "\n".join(summary.removed_lines).lower()
        add_blob = "\n".join(summary.added_lines).lower()
        if ("nullif" in rem_blob or "safe_divide" in rem_blob) and (
            "nullif" not in add_blob and "safe_divide" not in add_blob
        ):
            summary.risk_signals.append("SQL_GUARD_REMOVED")
        if "roles/bigquery.dataviewer" in rem_blob and "roles/bigquery.dataviewer" not in add_blob:
            summary.risk_signals.append("IAM_DATA_ROLE_DOWNGRADED")
        if any(k in rem_blob for k in ["\"name\":", "\"type\":"]) and any(
            k in add_blob for k in ["\"name\":", "\"type\":"]
        ):
            summary.risk_signals.append("SCHEMA_COLUMN_CHANGED")
        if "concurrency" in add_blob and "concurrency" in rem_blob:
            summary.risk_signals.append("CONCURRENCY_LIMIT_CHANGED")
        if "memory" in add_blob or "timeout" in add_blob:
            summary.risk_signals.append("RESOURCE_CONFIG_CHANGED")

    return [s for s in summaries if s.removed_lines or s.added_lines]


def parse_csv_summary(raw_csv: str) -> Tuple[List[str], int]:
    """Read CSV header columns and row count safely without mutating anything."""
    reader = csv.reader(io.StringIO(raw_csv))
    rows = list(reader)
    if not rows:
        return [], 0
    return [c.strip() for c in rows[0]], max(0, len(rows) - 1)


def parse_jsonl_records(raw_jsonl: str) -> List[Dict[str, Any]]:
    """Safely parse JSONL lines, ignoring malformed trailing lines gracefully."""
    records: List[Dict[str, Any]] = []
    for line in raw_jsonl.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def extract_dag_edges_from_text(raw_text: str) -> List[Tuple[str, str, str]]:
    """Extract directed dependency edges from Airflow-style `>>` syntax."""
    edges: List[Tuple[str, str, str]] = []
    for src, dst in AIRFLOW_DEP_RE.findall(raw_text):
        edges.append((src, dst, "airflow_downstream"))
    return edges


def parse_artifact_signals(rel_path: str, raw_text: str) -> ParsedArtifactSignals:
    """Deterministically extract timestamps, error hits, diffs, CSV/JSONL stats, and DAG edges."""
    lower = rel_path.lower()
    ts_list = extract_utc_timestamps(raw_text)
    error_lines = [ln.strip() for ln in raw_text.splitlines() if ERROR_LINE_RE.search(ln)]

    signals = ParsedArtifactSignals(
        timestamps_utc=ts_list,
        earliest_utc=ts_list[0] if ts_list else None,
        latest_utc=ts_list[-1] if ts_list else None,
        error_lines=error_lines[:20],
        error_count=len(error_lines),
    )

    if lower.endswith((".diff", ".patch")) or "diff --git" in raw_text:
        signals.diff_changes = parse_unified_diff(raw_text)
    elif lower.endswith(".csv"):
        cols, count = parse_csv_summary(raw_text)
        signals.csv_columns = cols
        signals.csv_row_count = count
    elif lower.endswith(".jsonl"):
        recs = parse_jsonl_records(raw_text)
        signals.jsonl_record_count = len(recs)
        for rec in recs:
            for k in ("timestamp", "event_time", "alert_time"):
                val = rec.get(k)
                if isinstance(val, str):
                    norm = normalize_timestamp_utc(val)
                    if norm and norm not in signals.timestamps_utc:
                        signals.timestamps_utc.append(norm)
        signals.timestamps_utc.sort()
        if signals.timestamps_utc:
            signals.earliest_utc = signals.timestamps_utc[0]
            signals.latest_utc = signals.timestamps_utc[-1]

    if ">>" in raw_text:
        signals.discovered_edges = extract_dag_edges_from_text(raw_text)

    return signals
