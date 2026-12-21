"""Structured JSONL reasoning trace recorder for DAGnosis."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from schemas import TraceEntry


class ReasoningTracer:
    """Appends audit-ready step-by-step reasoning entries and writes reasoning_trace.jsonl."""

    def __init__(self) -> None:
        self.entries: List[TraceEntry] = []

    def record(
        self,
        stage: str,
        tool_called: str,
        sanitized_query: str,
        evidence_ids_retrieved: Optional[List[str]] = None,
        hypothesis_id: Optional[str] = None,
        critic_verdict: Optional[str] = None,
        confidence_delta: float = 0.0,
        notes: str = "",
    ) -> TraceEntry:
        entry = TraceEntry(
            step_index=len(self.entries) + 1,
            timestamp=datetime.now(timezone.utc).isoformat(),
            stage=stage,
            hypothesis_id=hypothesis_id,
            tool_called=tool_called,
            sanitized_query=sanitized_query,
            evidence_ids_retrieved=list(evidence_ids_retrieved or []),
            critic_verdict=critic_verdict,
            confidence_delta=round(confidence_delta, 3),
            notes=notes,
        )
        self.entries.append(entry)
        return entry

    def write_jsonl(self, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            for entry in self.entries:
                handle.write(entry.model_dump_json() + "\n")
        return output_path
