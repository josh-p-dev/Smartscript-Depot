"""Shared helpers for async streaming algebraic combinators."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult, MaturityMeta
from smartscript_depot.runtime_async.governor import (
    AdaptiveBackpressureGovernor,
    BackpressureAdjustment,
    RateLimitError,
    parse_retry_after,
)
from smartscript_depot.runtime_async.streaming import AsyncExecContext

_DEFAULT_META = MaturityMeta()
_DEFAULT_GATE_META = MaturityMeta(stage=1, provenance="s1_gate")

_VERDICT_SEVERITY: dict[str, int] = {
    "ALIGNED": 0,
    "ESCALATE_TO_CURIOUS_S2": 1,
    "ESCALATE_TO_S2B": 2,
    "INTELLIGENCE_UNAVAILABLE": 3,
    "VIOLATION": 4,
}


def _worst_verdict(left: str, right: str) -> str:
    """Reduce two alignment verdicts using G8 severity ordering."""
    left_rank = _VERDICT_SEVERITY.get(left, 3)
    right_rank = _VERDICT_SEVERITY.get(right, 3)
    return left if left_rank >= right_rank else right


def _merge_evidence(*ref_tuples: tuple[str, ...]) -> tuple[str, ...]:
    """Merge evidence reference tuples while preserving order and uniqueness."""
    seen: set[str] = set()
    merged: list[str] = []
    for refs in ref_tuples:
        for ref in refs:
            if ref and ref not in seen:
                seen.add(ref)
                merged.append(ref)
    return tuple(merged)


def _call_with_optional_ctx(fn: Callable[..., Any], inp: Any, ctx: AsyncExecContext) -> Any:
    """Invoke a callable as fn(inp, ctx) if it accepts two positional args, else fn(inp)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        try:
            return fn(inp, ctx)
        except TypeError:
            return fn(inp)

    params = list(sig.parameters.values())
    has_varargs = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if has_varargs or len(pos_params) >= 2:
        return fn(inp, ctx)
    if len(pos_params) == 1:
        return fn(inp)
    return fn()


def _is_rate_limit_error(exc: BaseException) -> bool:
    """Return True if an exception represents an HTTP 429 rate-limit signal."""
    if isinstance(exc, RateLimitError):
        return True
    status = getattr(exc, "status", None)
    if status is None:
        status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "code", None)
    return status == 429


def _extract_retry_after_s(exc: BaseException) -> float | None:
    """Extract Retry-After seconds from a rate-limit exception if available."""
    direct = getattr(exc, "retry_after_s", None)
    if isinstance(direct, (int, float)) and direct >= 0:
        return float(direct)
    raw = getattr(exc, "retry_after", None)
    if raw is not None:
        parsed = parse_retry_after(raw)
        if parsed is not None:
            return parsed
    headers = getattr(exc, "headers", None)
    if isinstance(headers, Mapping):
        for key in ("Retry-After", "retry-after"):
            if key in headers:
                parsed = parse_retry_after(headers[key])
                if parsed is not None:
                    return parsed
    return None


def _attach_governor_listener(
    governor: AdaptiveBackpressureGovernor,
    async_ctx: AsyncExecContext,
) -> Callable[[BackpressureAdjustment], None]:
    """Attach a listener forwarding governor adjustments to context and telemetry."""

    def _on_adjust(adj: BackpressureAdjustment) -> None:
        async_ctx.emit(
            "backpressure_adjust",
            node_id="governor",
            payload=adj.to_dict(),
            provenance="s0_deterministic",
        )

    governor.add_listener(_on_adjust)
    return _on_adjust


def _default_race_judge(res: AlgebraicResult[Any]) -> bool:
    return bool(res.ok and res.verdict != "VIOLATION")
