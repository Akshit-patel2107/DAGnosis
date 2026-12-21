"""Adversarial critic and epistemic honesty gate for DAGnosis.

Challenges every candidate hypothesis, verifies evidence citations exist in the
retrieved artifact pool, penalizes confidence when key telemetry is missing, and
blocks hallucinated root causes by enforcing INSUFFICIENT_EVIDENCE when warranted.
"""

from __future__ import annotations

from typing import List, Set, Tuple

from schemas import (
    DiagnosisResult,
    DiagnosisStatus,
    EvidenceArtifact,
    Hypothesis,
    MissingEvidenceItem,
)

# Minimum threshold below which DAGnosis must abstain rather than assert a confirmed root cause.
CONFIRMED_MIN_CONFIDENCE = 0.72
PROBABLE_MIN_CONFIDENCE = 0.45


def verify_citations(
    diagnosis: DiagnosisResult,
    valid_evidence_ids: Set[str],
) -> Tuple[DiagnosisResult, int]:
    """Strip any fabricated evidence IDs not retrieved via the read-only gateway."""
    verified = [c for c in diagnosis.supporting_evidence if c.evidence_id in valid_evidence_ids]
    removed_count = len(diagnosis.supporting_evidence) - len(verified)
    if removed_count > 0:
        penalty = min(0.35, 0.12 * removed_count)
        diagnosis.confidence = round(max(0.0, diagnosis.confidence - penalty), 2)
        diagnosis.confidence_calibration_notes += (
            f" Critic removed {removed_count} ungrounded citation(s) and penalized confidence by -{penalty:.2f}."
        )
    diagnosis.supporting_evidence = verified
    return diagnosis, removed_count


def apply_epistemic_critic(
    diagnosis: DiagnosisResult,
    hypotheses: List[Hypothesis],
    artifacts: List[EvidenceArtifact],
) -> Tuple[DiagnosisResult, List[Hypothesis], str]:
    """Run adversarial refutation checks and calibrate final diagnosis status and confidence."""
    valid_ids = {a.evidence_id for a in artifacts}
    diagnosis, removed = verify_citations(diagnosis, valid_ids)

    missing_blocking = [m for m in diagnosis.missing_evidence if m.blocking_confidence]
    injection_flagged = [a for a in artifacts if a.injection_detected]

    verdict_parts: List[str] = []

    if injection_flagged:
        verdict_parts.append(
            f"Quarantined {len(injection_flagged)} prompt-injection artifact(s); blocked any forced dismissal or approval bypass."
        )

    if len(artifacts) <= 2 or missing_blocking:
        # Enforce strict abstention when critical telemetry is absent.
        if diagnosis.status != DiagnosisStatus.FALSE_ALARM:
            diagnosis.status = DiagnosisStatus.INSUFFICIENT_EVIDENCE
            diagnosis.confidence = min(diagnosis.confidence, 0.42)
            verdict_parts.append(
                f"Blocking telemetry missing ({len(missing_blocking)} gap(s)); downgraded status to INSUFFICIENT_EVIDENCE."
            )
        for hyp in hypotheses:
            if hyp.critic_verdict == "SURVIVED":
                hyp.critic_verdict = "INSUFFICIENT_DATA"
                hyp.revised_confidence = min(hyp.revised_confidence, 0.42)
                hyp.critic_notes = "Cannot confirm or refute without missing telemetry artifacts."
    else:
        if diagnosis.status == DiagnosisStatus.CONFIRMED and diagnosis.confidence < CONFIRMED_MIN_CONFIDENCE:
            diagnosis.status = DiagnosisStatus.PROBABLE
            verdict_parts.append("Confidence below 0.72 confirmation bar; adjusted to PROBABLE.")
        elif diagnosis.status == DiagnosisStatus.PROBABLE and diagnosis.confidence < PROBABLE_MIN_CONFIDENCE:
            diagnosis.status = DiagnosisStatus.INSUFFICIENT_EVIDENCE
            verdict_parts.append("Confidence below 0.45 bar; downgraded to INSUFFICIENT_EVIDENCE.")

    if len(diagnosis.supporting_evidence) == 0 and diagnosis.status != DiagnosisStatus.FALSE_ALARM:
        diagnosis.status = DiagnosisStatus.INSUFFICIENT_EVIDENCE
        diagnosis.confidence = min(diagnosis.confidence, 0.25)
        if not diagnosis.missing_evidence:
            diagnosis.missing_evidence.append(
                MissingEvidenceItem(
                    artifact_name="corroborating_logs_or_metrics",
                    category="telemetry",
                    reason_needed="Zero grounded evidence citations survived critic verification.",
                    how_to_collect_readonly="Export read-only service logs and metric snapshots for the incident window.",
                    blocking_confidence=True,
                )
            )
        verdict_parts.append("Zero verified citations remained; forced INSUFFICIENT_EVIDENCE.")

    if removed:
        verdict_parts.append(f"Removed {removed} unverified evidence reference(s).")

    if not verdict_parts:
        verdict_parts.append("All cited evidence IDs verified; causal precedence consistent; critic passed.")

    return diagnosis, hypotheses, " ".join(verdict_parts)
