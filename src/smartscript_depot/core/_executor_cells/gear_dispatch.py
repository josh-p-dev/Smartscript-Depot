"""Gear dispatch (S0/S1/S2) and router fallback telemetry helpers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from smartscript_depot.core._executor_cells.state_and_verdicts import (
    RunState,
    g8_action_for_verdict,
    s1_unavailable,
    s2_unavailable,
    step_receipt_status,
)
from smartscript_depot.core.dag import DagNode
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
)


def run_s0_step(
    step: DagNode,
    context: dict[str, Any],
    step_outputs: dict[str, Any],
    blood_accelerator: Any,
) -> dict[str, Any]:
    """Dispatch a deterministic S0 step to the configured accelerator."""
    action = str(step.params.get("action") or step.id)
    payload = {
        "step_id": step.id,
        "params": step.params,
        "context_keys": sorted(context.keys()),
        "deps": {dep: step_outputs.get(dep) for dep in step.depends_on},
    }
    return blood_accelerator.run_s0(action, payload)


def call_s1_router(
    step: DagNode,
    context: dict[str, Any],
    step_outputs: dict[str, Any],
    active_router: Any,
) -> tuple[Any, bool, str | None]:
    """Invoke ``gate_s1`` or ``invoke_s1`` on the active router, capturing errors."""
    try:
        if hasattr(active_router, "gate_s1"):
            out = active_router.gate_s1(step=step, context=context, step_outputs=step_outputs)
            return out, False, None
        if hasattr(active_router, "invoke_s1"):
            primitive = str(step.params.get("primitive") or step.params.get("action") or step.id)
            prompt = str(step.params.get("prompt") or step.params.get("text") or "")
            raw_options = step.params.get("options")
            options = raw_options if isinstance(raw_options, dict) else None
            out = active_router.invoke_s1(primitive, prompt, options=options)
            return out, True, None
    except Exception as err:  # noqa: BLE001
        return None, False, str(err)
    return None, False, "Router does not implement gate_s1 or invoke_s1"


def run_s1_step(
    step: DagNode,
    context: dict[str, Any],
    step_outputs: dict[str, Any],
    active_router: Any,
    *,
    is_offline: bool = False,
    call_router_fn: Callable[..., tuple[Any, bool, str | None]] = call_s1_router,
) -> dict[str, Any]:
    """Execute an S1 gate step and normalize provenance and unavailability payloads."""
    if active_router is None:
        reason = "Offline mode enabled" if is_offline else "No intelligence router attached"
        return s1_unavailable(step.id, reason)

    out, used_invoke, err = call_router_fn(step, context, step_outputs, active_router)
    if err is not None:
        return s1_unavailable(step.id, err)
    if not isinstance(out, dict):
        return s1_unavailable(step.id, f"Invalid S1 response type: {type(out).__name__}")
    if (
        out.get("ok") is False
        or str(out.get("status", "")).lower() == "intelligence_unavailable"
        or str(out.get("verdict", "")).upper()
        == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
    ):
        err_msg = str(out.get("error") or out.get("reason") or "S1 intelligence unavailable")
        return s1_unavailable(step.id, err_msg)

    out = dict(out)
    jev_call_id = out.get("jev_call_id")
    if not jev_call_id and isinstance(out.get("raw"), dict):
        jev_call_id = out["raw"].get("jev_call_id")
    if jev_call_id:
        out["jev_call_id"] = jev_call_id
    if used_invoke:
        out.setdefault("ok", True)
        out.setdefault("verdict", AlignmentVerdict.ALIGNED.value)
        out.setdefault("escalate", False)
        out.setdefault("provenance", "s1_jev_live" if jev_call_id else "s1_invoke")
        out.setdefault("step_id", step.id)
    elif jev_call_id and out.get("provenance") in (None, "", "s1_invoke", "s1_gate"):
        out["provenance"] = "s1_jev_live"
    return out


def call_s2_router(
    step: DagNode,
    context: dict[str, Any],
    step_outputs: dict[str, Any],
    active_router: Any,
) -> tuple[Any, str | None]:
    """Invoke ``reason_s2`` or ``invoke_s2`` on the active router, capturing errors."""
    try:
        if hasattr(active_router, "reason_s2"):
            return active_router.reason_s2(
                step=step, context=context, step_outputs=step_outputs
            ), None
        if hasattr(active_router, "invoke_s2"):
            raw_messages = step.params.get("messages")
            if isinstance(raw_messages, list):
                messages = raw_messages
            else:
                prompt = str(step.params.get("prompt") or step.params.get("task") or step.id)
                messages = [{"role": "user", "content": prompt}]
            need = str(step.params.get("need") or "reasoning")
            return active_router.invoke_s2(messages, need=need), None
    except Exception as err:  # noqa: BLE001
        return None, str(err)
    return None, "Router does not implement reason_s2 or invoke_s2"


def run_s2_step(
    step: DagNode,
    context: dict[str, Any],
    step_outputs: dict[str, Any],
    active_router: Any,
    *,
    is_offline: bool = False,
    call_router_fn: Callable[..., tuple[Any, str | None]] = call_s2_router,
) -> dict[str, Any]:
    """Execute an S2 reasoning step and normalize unavailability payloads."""
    if active_router is None:
        reason = "Offline mode enabled" if is_offline else "No intelligence router attached"
        return s2_unavailable(step, reason)

    out, err = call_router_fn(step, context, step_outputs, active_router)
    if err is not None:
        return s2_unavailable(step, err)
    if not isinstance(out, dict):
        return s2_unavailable(step, f"Invalid S2 response type: {type(out).__name__}")
    if (
        out.get("ok") is False
        or str(out.get("status", "")).lower() in ("intelligence_unavailable", "error")
        or str(out.get("verdict", "")).upper()
        == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
    ):
        err_msg = str(out.get("error") or out.get("reason") or "S2 intelligence unavailable")
        return s2_unavailable(step, err_msg)
    return out


def execute_s0_node(
    step: DagNode,
    state: RunState,
    run_s0_fn: Callable[[DagNode, dict[str, Any], dict[str, Any]], dict[str, Any]],
) -> None:
    """Run an S0 node and record its receipt and output in ``state``."""
    result = run_s0_fn(step, state.ctx, state.outputs)
    state.last_provenance = str(result.get("backend") or "s0_deterministic")
    status = step_receipt_status(result)
    if status == "error":
        if step.on_error == "continue":
            status = "ok"
        else:
            state.has_error = True
    state.step_receipts.append(
        {"step": step.id, "kind": step.kind, "status": status, "output": result}
    )
    state.outputs[step.id] = result


def execute_s1_node(
    step: DagNode,
    state: RunState,
    run_s1_fn: Callable[..., dict[str, Any]],
) -> None:
    """Run an S1 node and update verdict, provenance, receipt, and output."""
    result = run_s1_fn(
        step,
        state.ctx,
        state.outputs,
        state.active_router,
        is_offline=state.offline,
    )
    state.last_provenance = str(result.get("provenance") or "s1_gate")
    raw_verdict = result.get("verdict")
    if isinstance(raw_verdict, ConstitutionalVerdictV1):
        state.final_verdict = raw_verdict
    elif isinstance(raw_verdict, str) and raw_verdict in ALIGNMENT_VERDICTS:
        state.final_verdict = ConstitutionalVerdictV1(
            verdict=raw_verdict,
            g8_action=g8_action_for_verdict(raw_verdict),
            provenance=state.last_provenance,
        )
    status = step_receipt_status(result)
    if status == "error" and step.on_error != "continue":
        state.has_error = True
    state.step_receipts.append(
        {"step": step.id, "kind": step.kind, "status": status, "output": result}
    )
    state.outputs[step.id] = result


def execute_s2_node(
    step: DagNode,
    state: RunState,
    run_s2_fn: Callable[..., dict[str, Any]],
) -> None:
    """Run an S2 node and update verdict, provenance, receipt, and output."""
    result = run_s2_fn(
        step,
        state.ctx,
        state.outputs,
        state.active_router,
        is_offline=state.offline,
    )
    default_prov = (
        "s2_openrouter_live"
        if result.get("model") or result.get("usage") or result.get("cache_hit") is not None
        else "s2_router"
    )
    state.last_provenance = str(result.get("provenance") or default_prov)
    raw_verdict = result.get("verdict")
    if raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        state.final_verdict = ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
            g8_action="escalate",
            provenance=state.last_provenance,
        )
    elif raw_verdict == AlignmentVerdict.VIOLATION.value:
        state.final_verdict = ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="halt",
            provenance=state.last_provenance,
        )
    status = step_receipt_status(result)
    if status == "error" and step.on_error != "continue":
        state.has_error = True
    state.step_receipts.append(
        {"step": step.id, "kind": step.kind, "status": status, "output": result}
    )
    state.outputs[step.id] = result
