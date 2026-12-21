"""Strict read-only tool gateway for DAGnosis with deterministic telemetry parsing.

Security guarantees:
- Opens every file strictly in read-only mode ("r", encoding="utf-8", errors="replace").
- Enforces canonical path confinement inside the validated incident root directory.
- Exposes ZERO shell execution, subprocess, write, delete, update, or mutation tools.
- Sanitizes every artifact via `masking.sanitize_and_quarantine` prior to returning.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from masking import sanitize_and_quarantine
from parsers import normalize_timestamp_utc, parse_artifact_signals
from schemas import EvidenceArtifact

ALLOWED_EXTENSIONS = {
    ".log",
    ".txt",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".sql",
    ".diff",
    ".patch",
    ".md",
    ".csv",
    ".toml",
    ".ini",
    ".py",
}


def infer_artifact_type(rel_path: str) -> str:
    lower = rel_path.lower()
    if lower.endswith(".log"):
        return "log"
    if lower.endswith(".diff") or lower.endswith(".patch") or "commit" in lower:
        return "diff"
    if lower.endswith(".sql") or "schema" in lower or "contract" in lower:
        return "schema"
    if "metadata" in lower or "maintenance" in lower or "suppression" in lower:
        return "meta"
    if "dag" in lower or "lineage" in lower:
        return "dag"
    if "ticket" in lower or "jira" in lower or "pager" in lower:
        return "ticket"
    if "metric" in lower or "telemetry" in lower or lower.endswith(".csv"):
        return "metric"
    if "config" in lower or "iam" in lower or "quota" in lower or "env" in lower:
        return "config"
    return "log"


class ReadOnlyIncidentGateway:
    """Confined, read-only artifact inspection gateway for an arbitrary incident directory."""

    def __init__(self, incident_dir: Path | str) -> None:
        resolved = Path(incident_dir).resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise FileNotFoundError(f"Incident directory not found: {resolved}")
        self.incident_dir: Path = resolved
        self.incident_id: str = resolved.name
        self.tool_call_count: int = 0
        self.discovered_edges: List[Tuple[str, str, str]] = []
        self._artifact_cache: Dict[str, str] = {}

    def _confine_path(self, relative_path: str) -> Path:
        candidate = (self.incident_dir / relative_path).resolve()
        try:
            candidate.relative_to(self.incident_dir)
        except ValueError as exc:
            raise PermissionError(
                f"Read-only gateway blocked path traversal attempt: {relative_path}"
            ) from exc
        if not candidate.is_file():
            raise FileNotFoundError(f"Artifact not found: {relative_path}")
        return candidate

    def _read_text_readonly(self, relative_path: str) -> str:
        safe_path = self._confine_path(relative_path)
        if relative_path not in self._artifact_cache:
            with safe_path.open("r", encoding="utf-8", errors="replace") as handle:
                self._artifact_cache[relative_path] = handle.read()
        return self._artifact_cache[relative_path]

    def list_artifacts(self) -> List[str]:
        self.tool_call_count += 1
        found: List[str] = []
        for entry in sorted(self.incident_dir.rglob("*")):
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in ALLOWED_EXTENSIONS:
                continue
            try:
                rel = entry.resolve().relative_to(self.incident_dir).as_posix()
                found.append(rel)
            except ValueError:
                continue
        return found

    def read_sanitized_artifact(
        self,
        relative_path: str,
        evidence_id: str,
        max_chars: int = 8000,
    ) -> Tuple[EvidenceArtifact, str]:
        self.tool_call_count += 1
        raw_content = self._read_text_readonly(relative_path)
        signals = parse_artifact_signals(relative_path, raw_content)
        if signals.discovered_edges:
            self.discovered_edges.extend(signals.discovered_edges)

        sanitized = sanitize_and_quarantine(
            raw_content[:max_chars],
            evidence_id=evidence_id,
            source_path=relative_path,
        )

        event_time, alert_time = self._extract_bitemporal_timestamps(
            relative_path, raw_content, signals.earliest_utc, signals.latest_utc
        )

        risk_signals: List[str] = []
        for d in signals.diff_changes:
            risk_signals.extend(d.risk_signals)
        risk_signals = sorted(set(risk_signals))

        excerpt = sanitized.masked_text.strip()
        if len(excerpt) > 1600:
            excerpt = excerpt[:1600] + "\n...[TRUNCATED_FOR_EXCERPT]"

        artifact = EvidenceArtifact(
            evidence_id=evidence_id,
            source_path=relative_path,
            artifact_type=infer_artifact_type(relative_path),
            event_time=event_time,
            alert_time=alert_time,
            sha256_hash=sanitized.sha256_hash,
            masked_excerpt=excerpt,
            redaction_counts=sanitized.redaction_counts,
            error_count=signals.error_count,
            risk_signals=risk_signals,
            injection_detected=sanitized.injection_detected,
            injection_patterns=sanitized.injection_patterns,
            quarantined_payload=sanitized.quarantined_text if sanitized.injection_detected else None,
        )
        return artifact, sanitized.quarantined_text

    def query_logs(self, pattern: str, max_hits: int = 30) -> List[Dict[str, Any]]:
        self.tool_call_count += 1
        safe_pattern = re.escape(pattern.strip()) if pattern.strip() else "ERROR|WARN|FAIL|429|403"
        matcher = re.compile(safe_pattern, re.IGNORECASE)
        hits: List[Dict[str, Any]] = []
        for rel in self.list_artifacts():
            if infer_artifact_type(rel) not in {"log", "diff", "ticket", "config"}:
                continue
            raw = self._read_text_readonly(rel)
            for idx, line in enumerate(raw.splitlines(), start=1):
                if matcher.search(line):
                    sanitized = sanitize_and_quarantine(line, source_path=f"{rel}:{idx}")
                    hits.append(
                        {
                            "source_path": rel,
                            "line_number": idx,
                            "masked_line": sanitized.masked_text,
                            "injection_detected": sanitized.injection_detected,
                        }
                    )
                    if len(hits) >= max_hits:
                        return hits
        return hits

    def read_json_metadata(self, filename: str) -> Optional[Dict[str, Any]]:
        self.tool_call_count += 1
        try:
            raw = self._read_text_readonly(filename)
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except (FileNotFoundError, json.JSONDecodeError, PermissionError):
            return None

    def load_all_evidence(self) -> Tuple[List[EvidenceArtifact], List[str]]:
        paths = self.list_artifacts()
        artifacts: List[EvidenceArtifact] = []
        quarantined_blocks: List[str] = []
        for index, rel in enumerate(paths, start=1):
            ev_id = f"EV-{index:03d}"
            artifact, quarantined = self.read_sanitized_artifact(rel, ev_id)
            artifacts.append(artifact)
            quarantined_blocks.append(quarantined)
        return artifacts, quarantined_blocks

    def _extract_bitemporal_timestamps(
        self,
        rel_path: str,
        raw_content: str,
        fallback_earliest: Optional[str],
        fallback_latest: Optional[str],
    ) -> Tuple[Optional[str], Optional[str]]:
        if rel_path.endswith(".json"):
            try:
                data = json.loads(raw_content)
                if isinstance(data, dict):
                    raw_ev = data.get("event_time") or data.get("occurred_at") or data.get("timestamp")
                    raw_al = data.get("alert_time") or data.get("detected_at") or data.get("fired_at")
                    ev = normalize_timestamp_utc(str(raw_ev)) if raw_ev else fallback_earliest
                    al = normalize_timestamp_utc(str(raw_al)) if raw_al else fallback_latest
                    if ev or al:
                        return ev, al
            except json.JSONDecodeError:
                pass
        return fallback_earliest, fallback_latest
