"""Async decision gate combinator cell for SmartScript-Depot."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult, MaturityMeta
from smartscript_depot.runtime_async._combinators_helpers import _DEFAULT_GATE_META
from smartscript_depot.runtime_async.streaming import AsyncExecContext

__all__ = ["AsyncGate"]


def _normalize_gate_decision(raw: Any) -> str:
    """Normalize a gate decision into 'act', 'escalate', or 'hold' (fail-closed)."""
    if isinstance(raw, AlgebraicResult):
        raw = raw.value
    if isinstance(raw, Mapping):
        raw = raw.get("decision", raw.get("action", "hold"))
    if isinstance(raw, bool):
        return "act" if raw else "hold"
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in ("act", "escalate", "hold"):
            return cleaned
    return "hold"


def AsyncGate(
    gate_fn: Any,
    *,
    on_act: Any = None,
    on_escalate: Any = None,
    on_hold: Any = None,
    node_id: str = "async_gate",
    meta: MaturityMeta = _DEFAULT_GATE_META,
) -> Any:
    """Async calibrated decision gate routing to act, escalate, or hold branches."""
    from smartscript_depot.runtime_async.combinators import AsyncComb, _coerce_async_comb

    gate_comb = _coerce_async_comb(gate_fn, default_name=f"{node_id}_eval")
    act_comb = _coerce_async_comb(on_act, default_name=f"{node_id}_act") if on_act is not None else None
    esc_comb = (
        _coerce_async_comb(on_escalate, default_name=f"{node_id}_escalate")
        if on_escalate is not None
        else None
    )
    hold_comb = _coerce_async_comb(on_hold, default_name=f"{node_id}_hold") if on_hold is not None else None

    async def _gate_eval(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
        gate_res = await gate_comb._exec(inp, async_ctx)
        decision = _normalize_gate_decision(gate_res)
        async_ctx.emit(
            "partial_chunk",
            node_id=node_id,
            payload={"decision": decision},
            provenance=meta.provenance,
        )

        if decision == "act":
            if act_comb is not None:
                return await act_comb._exec(inp, async_ctx)
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance=meta.provenance,
                verdict="ALIGNED",
                evidence_refs=(f"gate:{node_id}:act",),
                cost_usd=gate_res.cost_usd,
                meta=meta,
            )

        if decision == "escalate":
            if esc_comb is not None:
                return await esc_comb._exec(inp, async_ctx)
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance=meta.provenance,
                verdict="ESCALATE_TO_CURIOUS_S2",
                evidence_refs=(f"gate:{node_id}:escalate",),
                cost_usd=gate_res.cost_usd,
                meta=meta,
            )

        if hold_comb is not None:
            return await hold_comb._exec(inp, async_ctx)
        return AlgebraicResult(
            value=inp,
            ok=False,
            provenance=meta.provenance,
            verdict="ESCALATE_TO_S2B",
            error=f"AsyncGate({node_id}) held execution",
            evidence_refs=(f"gate:{node_id}:hold",),
            cost_usd=gate_res.cost_usd,
            meta=meta,
        )

    return AsyncComb(_gate_eval, op="async_gate", node_id=node_id, meta=meta)
