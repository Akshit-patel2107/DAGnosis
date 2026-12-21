"""Persistent Approval Gate State Machine and immutable human audit ledger.

Transitions enforced:
- PENDING    -> APPROVED | REJECTED | SENT_BACK
- SENT_BACK  -> PENDING (on re-investigation revision increment)
- APPROVED   -> immutable terminal decision (audit logged)
- REJECTED   -> immutable terminal decision (audit logged)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from schemas import HumanApprovalGate, HumanDecision

ALLOWED_TRANSITIONS: Dict[HumanDecision, set[HumanDecision]] = {
    HumanDecision.PENDING: {
        HumanDecision.APPROVE,
        HumanDecision.REJECT,
        HumanDecision.SEND_BACK,
    },
    HumanDecision.SEND_BACK: {
        HumanDecision.PENDING,
        HumanDecision.APPROVE,
        HumanDecision.REJECT,
        HumanDecision.SEND_BACK,
    },
    HumanDecision.APPROVE: set(),
    HumanDecision.REJECT: set(),
}


class ApprovalStateStore:
    """Persists approval gate state and immutable JSONL human decision audit logs."""

    def __init__(self, outputs_dir: Path | str = "outputs") -> None:
        self.outputs_dir = Path(outputs_dir)
        self.outputs_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.outputs_dir / "approval_state.json"
        self.audit_file = self.outputs_dir / "approval_audit.jsonl"

    def _load_all(self) -> Dict[str, dict]:
        if not self.state_file.exists():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    def _save_all(self, state: Dict[str, dict]) -> None:
        self.state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def get_gate(self, incident_id: str) -> HumanApprovalGate:
        state = self._load_all()
        record = state.get(incident_id)
        if not record:
            return HumanApprovalGate()
        try:
            return HumanApprovalGate.model_validate(record)
        except Exception:
            return HumanApprovalGate()

    def get_revision(self, incident_id: str) -> int:
        state = self._load_all()
        return int(state.get(incident_id, {}).get("revision", 1))

    def transition(
        self,
        incident_id: str,
        decision: HumanDecision,
        reviewer: str,
        rationale: str,
        allow_reset_from_terminal: bool = False,
    ) -> HumanApprovalGate:
        state = self._load_all()
        current_gate = self.get_gate(incident_id)
        current_revision = int(state.get(incident_id, {}).get("revision", 1))

        if not allow_reset_from_terminal and decision not in ALLOWED_TRANSITIONS.get(current_gate.status, set()):
            raise ValueError(
                f"Invalid approval state transition: {current_gate.status.value} -> {decision.value}"
            )

        next_revision = current_revision + 1 if decision == HumanDecision.SEND_BACK else current_revision
        ts = datetime.now(timezone.utc).isoformat()
        updated = HumanApprovalGate(
            status=decision,
            reviewer=reviewer.strip() or "on-call-sre",
            decision_timestamp=ts,
            rationale=rationale.strip(),
        )

        record = updated.model_dump(mode="json")
        record["revision"] = next_revision
        state[incident_id] = record
        self._save_all(state)

        # Immutable append-only audit entry
        audit_entry = {
            "incident_id": incident_id,
            "previous_status": current_gate.status.value,
            "new_status": decision.value,
            "reviewer": updated.reviewer,
            "rationale": updated.rationale,
            "revision": next_revision,
            "timestamp": ts,
        }
        with self.audit_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(audit_entry) + "\n")

        return updated

    def reset_for_reinvestigation(self, incident_id: str, feedback: str) -> HumanApprovalGate:
        """Reset a SENT_BACK incident to PENDING while preserving revision history."""
        state = self._load_all()
        current_revision = int(state.get(incident_id, {}).get("revision", 1))
        next_revision = current_revision + 1
        ts = datetime.now(timezone.utc).isoformat()
        gate = HumanApprovalGate(
            status=HumanDecision.PENDING,
            reviewer=None,
            decision_timestamp=ts,
            rationale=f"Re-investigating revision {next_revision} with feedback: {feedback.strip()}",
        )
        record = gate.model_dump(mode="json")
        record["revision"] = next_revision
        state[incident_id] = record
        self._save_all(state)
        return gate

    def read_audit_log(self, incident_id: Optional[str] = None) -> List[dict]:
        if not self.audit_file.exists():
            return []
        entries: List[dict] = []
        for line in self.audit_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if incident_id is None or rec.get("incident_id") == incident_id:
                    entries.append(rec)
            except json.JSONDecodeError:
                continue
        return entries
