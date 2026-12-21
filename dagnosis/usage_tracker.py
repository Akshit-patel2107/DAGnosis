"""Model, token, tool-call, prompt-hash, and latency usage declaration tracker."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from schemas import UsageDeclaration


class UsageTracker:
    """Records auditable compute, model, prompt, and tool usage metrics per run."""

    def __init__(
        self,
        incident_id: str,
        model_name: str,
        temperature: float,
        seed: int,
        prompt_version: str,
        prompt_hashes: Dict[str, str],
    ) -> None:
        self.incident_id = incident_id
        self.model_name = model_name
        self.model_version = model_name
        self.temperature = temperature
        self.seed = seed
        self.prompt_version = prompt_version
        self.prompt_hashes = dict(prompt_hashes)
        self.analysis_mode = "DETERMINISTIC_FALLBACK"
        self.input_tokens = 0
        self.output_tokens = 0
        self.llm_call_count = 0
        self.tool_call_count = 0
        self.external_services: List[str] = []
        self._start = time.perf_counter()

    def record_llm_call(self, input_tokens: int, output_tokens: int, service: str = "google-genai") -> None:
        self.llm_call_count += 1
        self.input_tokens += max(0, input_tokens)
        self.output_tokens += max(0, output_tokens)
        self.analysis_mode = "GEMINI_STRUCTURED"
        if service not in self.external_services:
            self.external_services.append(service)

    def build_declaration(self, tool_call_count: int) -> UsageDeclaration:
        self.tool_call_count = tool_call_count
        latency_ms = round((time.perf_counter() - self._start) * 1000.0, 2)
        return UsageDeclaration(
            incident_id=self.incident_id,
            model_name=self.model_name,
            model_version=self.model_version,
            analysis_mode=self.analysis_mode,
            temperature=self.temperature,
            seed=self.seed,
            prompt_version=self.prompt_version,
            prompt_hashes=self.prompt_hashes,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            total_tokens=self.input_tokens + self.output_tokens,
            llm_call_count=self.llm_call_count,
            tool_call_count=self.tool_call_count,
            external_services=self.external_services or ["none (offline deterministic mode)"],
            total_latency_ms=latency_ms,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def write_json(self, output_path: Path, tool_call_count: int) -> UsageDeclaration:
        declaration = self.build_declaration(tool_call_count)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            handle.write(declaration.model_dump_json(indent=2))
        return declaration
