"""Algebraic expression execution and signed receipt assembly helpers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from smartscript_depot.core._executor_cells.state_and_verdicts import (
    RunState,
    needs_work_verdict,
)
from smartscript_depot.core.algebra import ExecContext
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)


def build_step_ref_resolver(
    *,
    registry: PackRegistry,
    blood_accelerator: Any,
    manifest: DagManifest,
    state: RunState,
    execute_fn: Callable[..., SmartScriptRunReceipt],
) -> Any:
    """Lazily construct a ``StepRefResolver`` bound to the current run state."""
    try:
        from smartscript_depot.core.ref_resolver import (
            StepRefResolver,  # type: ignore[import-not-found]
        )
    except ImportError:
        return None
    return StepRefResolver(
        registry=registry,
        router=state.active_router,
        blood_accelerator=blood_accelerator,
        manifest=manifest,
        bindings=dict(manifest.params),
        execute_manifest_fn=lambda sub_ref, sub_ctx: execute_fn(
            sub_ref,
            context=sub_ctx,
            router=state.active_router,
            _seen=state.next_seen,
            offline=state.offline,
        ),
    )


def classify_expr_verdict(
    res: Any,
    state: RunState,
) -> tuple[str, str, str | None, ConstitutionalVerdictV1 | dict[str, Any]]:
    """Classify an algebraic evaluation result into status, verdict name, and code."""
    raw_verdict = (
        res.verdict
        if res.verdict in ALIGNMENT_VERDICTS or res.verdict == "UNRESOLVED_REF"
        else AlignmentVerdict.ALIGNED.value
    )
    refs = list(res.evidence_refs)
    if raw_verdict == "UNRESOLVED_REF":
        return "error", raw_verdict, "UNRESOLVED_REF", needs_work_verdict(res.provenance, refs)
    if raw_verdict == AlignmentVerdict.VIOLATION.value:
        verdict = ConstitutionalVerdictV1(
            verdict=raw_verdict,
            g8_action="halt",
            provenance=res.provenance,
            evidence_refs=refs,
        )
        return "violation", raw_verdict, None, verdict
    if raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        verdict = ConstitutionalVerdictV1(
            verdict=raw_verdict,
            g8_action="escalate",
            provenance=res.provenance,
            evidence_refs=refs,
        )
        return "degraded", raw_verdict, None, verdict
    if raw_verdict.startswith("ESCALATE"):
        status = "ok" if res.ok and not state.has_error else "error"
        verdict = ConstitutionalVerdictV1(
            verdict=raw_verdict,
            g8_action="escalate",
            provenance=res.provenance,
            evidence_refs=refs,
        )
        return status, raw_verdict, None, verdict
    if not res.ok or state.has_error:
        return "error", "NEEDS_WORK", None, needs_work_verdict(res.provenance, refs)
    verdict = ConstitutionalVerdictV1(
        verdict=raw_verdict,
        g8_action="proceed",
        provenance=res.provenance,
        evidence_refs=refs,
    )
    return "ok", raw_verdict, None, verdict


def extract_jev_call_id(res: Any, trace: list[Any]) -> Any:
    """Locate a ``jev_call_id`` on the result value or execution trace."""
    if isinstance(res.value, dict) and res.value.get("jev_call_id"):
        return res.value["jev_call_id"]
    for entry in trace:
        if isinstance(entry, dict) and entry.get("jev_call_id"):
            return entry["jev_call_id"]
    return None


def build_expr_step_receipt(
    manifest: DagManifest,
    res: Any,
    exec_ctx: ExecContext,
    *,
    status: str,
    raw_verdict: str,
    error_code: str | None,
    jev_call_id: Any,
) -> dict[str, Any]:
    """Assemble the step receipt dictionary for an algebraic expression run."""
    expr = manifest.expr or {}
    step_receipt: dict[str, Any] = {
        "step": "expr",
        "kind": "expr",
        "op": expr.get("op") or expr.get("engine"),
        "status": status,
        "ok": res.ok,
        "verdict": raw_verdict,
        "provenance": res.provenance,
        "cost_usd": res.cost_usd,
        "latency_ms": res.latency_ms,
        "evidence_refs": list(res.evidence_refs),
        "error": res.error,
        "trace": list(exec_ctx.trace),
    }
    if error_code is not None:
        step_receipt["error_code"] = error_code
    if jev_call_id:
        step_receipt["jev_call_id"] = jev_call_id
    return step_receipt


def assemble_signed_receipt(
    state: RunState,
    *,
    status: str,
    provenance: str,
    verdict: ConstitutionalVerdictV1 | dict[str, Any] | None,
) -> SmartScriptRunReceipt:
    """Build and sign a ``SmartScriptRunReceipt`` from accumulated run state."""
    receipt = SmartScriptRunReceipt(
        script_id=state.script_id,
        run_id=state.run_id,
        status=status,
        provenance=provenance,
        verdict=verdict,
        step_receipts=state.step_receipts,
        outputs=state.outputs,
    )
    receipt.sign()
    return receipt


def execute_expr_manifest(
    manifest: DagManifest,
    state: RunState,
    *,
    registry: PackRegistry,
    compile_expr_fn: Callable[[dict[str, Any]], Any],
    build_resolver_fn: Callable[[DagManifest, RunState], Any],
) -> SmartScriptRunReceipt:
    """Compile and evaluate a v2.1 algebraic expression manifest and sign its receipt."""
    if manifest.expr is None:
        msg = f"Manifest {state.script_id!r} has no expr to execute"
        raise ValueError(msg)
    comb = compile_expr_fn(manifest.expr)
    exec_ctx = ExecContext(
        inputs=dict(state.ctx),
        bindings=dict(manifest.params),
        budget_remaining_usd=state.ctx.get("budget_remaining_usd"),
        router=state.active_router,
        registry=registry,
    )
    resolver = build_resolver_fn(manifest, state)
    setattr(exec_ctx, "resolver", resolver)  # noqa: B010
    setattr(exec_ctx, "manifest", manifest)  # noqa: B010
    res = comb(state.ctx, exec_ctx)

    status, raw_verdict, error_code, final_verdict = classify_expr_verdict(res, state)
    if error_code is not None:
        state.outputs["error_code"] = error_code

    jev_call_id = extract_jev_call_id(res, exec_ctx.trace)
    step_receipt = build_expr_step_receipt(
        manifest,
        res,
        exec_ctx,
        status=status,
        raw_verdict=raw_verdict,
        error_code=error_code,
        jev_call_id=jev_call_id,
    )
    if jev_call_id:
        state.outputs["jev_call_id"] = jev_call_id

    state.step_receipts.append(step_receipt)
    state.outputs["value"] = res.value
    state.outputs["error"] = res.error
    return assemble_signed_receipt(
        state,
        status=status,
        provenance=res.provenance,
        verdict=final_verdict,
    )
