"""Run state container, verdict normalization, and status aggregation helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.dag import DagNode
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)


def s1_unavailable(step_id: str, error: str) -> dict[str, Any]:
    """Return a standardized honest unavailability payload for an S1 step."""
    return {
        "ok": False,
        "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
        "escalate": True,
        "provenance": "intelligence_unavailable",
        "error": error,
        "step_id": step_id,
    }


def s2_unavailable(step: DagNode, error: str) -> dict[str, Any]:
    """Return a standardized honest unavailability payload for an S2 step."""
    return {
        "ok": False,
        "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
        "kind": step.kind,
        "step_id": step.id,
        "provenance": "intelligence_unavailable",
        "error": error,
    }


def step_receipt_status(result: dict[str, Any]) -> str:
    """Map a step output dictionary to its receipt status string."""
    if result.get("verdict") == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        return "degraded"
    if result.get("ok") is False:
        return "error"
    return "ok"


def g8_action_for_verdict(raw_verdict: str) -> str:
    """Map a raw alignment verdict name to its constitutional G8 action."""
    if raw_verdict == AlignmentVerdict.VIOLATION.value:
        return "halt"
    if raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value or raw_verdict.startswith(
        "ESCALATE"
    ):
        return "escalate"
    return "proceed"


def needs_work_verdict(
    provenance: str,
    evidence_refs: list[str] | None = None,
) -> ConstitutionalVerdictV1 | dict[str, Any]:
    """Construct a NEEDS_WORK escalation verdict preserving evidence refs."""
    refs = list(evidence_refs) if evidence_refs else []
    if "NEEDS_WORK" in ALIGNMENT_VERDICTS:
        return ConstitutionalVerdictV1(
            verdict="NEEDS_WORK",
            g8_action="escalate",
            provenance=provenance,
            evidence_refs=refs,
        )
    return {
        "verdict": "NEEDS_WORK",
        "g8_action": "escalate",
        "provenance": provenance,
        "evidence_refs": refs,
    }


def verdict_name(verdict: ConstitutionalVerdictV1 | dict[str, Any] | None) -> str:
    """Extract the string verdict name from a typed or dict verdict."""
    if isinstance(verdict, ConstitutionalVerdictV1):
        return verdict.verdict
    if isinstance(verdict, dict):
        return str(verdict.get("verdict", ""))
    return ""


@dataclass
class RunState:
    """Mutable per-execution state accumulated across DAG steps and nested calls."""

    script_id: str
    run_id: str
    ctx: dict[str, Any]
    active_router: Any
    explicit_router: Any
    has_explicit_router: bool
    next_seen: tuple[str, ...]
    step_receipts: list[dict[str, Any]] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    final_verdict: ConstitutionalVerdictV1 | dict[str, Any] | None = None
    last_provenance: str = "s0_deterministic"
    has_error: bool = False
    offline: bool = False


def propagate_sub_receipt_failure(
    sub_receipt: SmartScriptRunReceipt,
    state: RunState,
    *,
    on_error: str | None = None,
) -> None:
    """Propagate violation/degraded/error status from a nested run receipt."""
    if on_error == "continue":
        return
    if sub_receipt.status == "violation":
        state.final_verdict = (
            sub_receipt.verdict
            if sub_receipt.verdict is not None
            else ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.VIOLATION.value,
                g8_action="halt",
                provenance=sub_receipt.provenance,
            )
        )
        return
    if sub_receipt.status == "degraded":
        if verdict_name(state.final_verdict) != AlignmentVerdict.VIOLATION.value:
            state.final_verdict = (
                sub_receipt.verdict
                if sub_receipt.verdict is not None
                else ConstitutionalVerdictV1(
                    verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                    g8_action="escalate",
                    provenance=sub_receipt.provenance,
                )
            )
        return
    if sub_receipt.status == "error":
        state.has_error = True


def finalize_verdict_and_status(state: RunState) -> str:
    """Finalize ``state.final_verdict`` and return the overall run status."""
    name = verdict_name(state.final_verdict)
    if state.has_error and name not in {
        AlignmentVerdict.VIOLATION.value,
        AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
    }:
        state.final_verdict = needs_work_verdict(state.last_provenance)
        name = "NEEDS_WORK"
    elif state.final_verdict is None:
        state.final_verdict = ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.ALIGNED.value,
            g8_action="proceed",
            provenance=state.last_provenance,
        )
        name = AlignmentVerdict.ALIGNED.value

    if name == AlignmentVerdict.VIOLATION.value:
        return "violation"
    if name == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        return "degraded"
    if state.has_error or name == "NEEDS_WORK":
        return "error"
    return "ok"
