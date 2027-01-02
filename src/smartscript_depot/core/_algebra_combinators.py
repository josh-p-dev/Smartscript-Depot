"""Algebraic combinators for SmartScript-Depot."""

from __future__ import annotations

import concurrent.futures
import heapq
import json
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core.algebra import (
    _VERDICT_SEVERITY,
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    P,
    TIn,
    TOut,
    _call_with_optional_ctx,
    _merge_evidence,
    _record_trace,
    _worst_verdict,
)

_VALID_COMPOSE_VARIANTS: frozenset[str] = frozenset({"call", "extend", "mixin"})
_DEFAULT_META = MaturityMeta()

def Compose(
    variant: str = "call",
    *,
    ref: str | None = None,
    target: Comb[Any, Any] | Callable[..., Any] | None = None,
    stage: str | None = None,
    label: str | None = None,
    fallback_ref: str | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Compose primitive with cycle detection over ctx.bindings['_compose_stack']."""
    if variant not in _VALID_COMPOSE_VARIANTS:
        raise AlgebraCompileError(
            f"Invalid Compose variant {variant!r}; expected one of {sorted(_VALID_COMPOSE_VARIANTS)}"
        )

    op_name = f"compose:{variant}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        frame_id = ref or getattr(target, "op", None) or getattr(target, "__name__", None) or "anonymous"
        stack: tuple[str, ...] = tuple(ctx.bindings.get("_compose_stack", ()))

        if frame_id in stack:
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"Compose cycle detected for ref={frame_id!r}",
                evidence_refs=(f"compose:cycle:{frame_id}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        resolved_target = target
        if resolved_target is None and ref is not None:
            if ref in ctx.bindings:
                resolved_target = ctx.bindings[ref]
            elif ctx.resolver is not None:
                resolved_target = ctx.resolver.resolve(
                    ref,
                    ctx=ctx,
                    stage=stage,
                    label=label,
                    fallback_ref=fallback_ref,
                )
            elif ctx.registry is not None:
                if isinstance(ctx.registry, Mapping) and ref in ctx.registry:
                    resolved_target = ctx.registry[ref]
                elif hasattr(ctx.registry, "get"):
                    resolved_target = ctx.registry.get(ref)
                if resolved_target is None:
                    from smartscript_depot.core.ref_resolver import StepRefResolver

                    resolver = StepRefResolver(
                        registry=ctx.registry,
                        router=ctx.router,
                        manifest=ctx.manifest,
                        bindings=ctx.bindings,
                    )
                    resolved_target = resolver.resolve(
                        ref,
                        ctx=ctx,
                        stage=stage,
                        label=label,
                        fallback_ref=fallback_ref,
                    )

        if resolved_target is None:
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="UNRESOLVED_REF",
                error=f"UNRESOLVED_REF: Compose target not found for ref={frame_id!r}",
                evidence_refs=(f"compose:unresolved_ref:{frame_id}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        prev_stack = ctx.bindings.get("_compose_stack", ())
        ctx.bindings["_compose_stack"] = (*stack, frame_id)
        try:
            if isinstance(resolved_target, Comb):
                inner = resolved_target(inp, ctx)
            elif callable(resolved_target):
                raw = _call_with_optional_ctx(resolved_target, inp, ctx)
                inner = (
                    raw
                    if isinstance(raw, AlgebraicResult)
                    else AlgebraicResult(
                        value=raw,
                        ok=True,
                        provenance=meta.provenance,
                        verdict="ALIGNED",
                        evidence_refs=(f"compose:{variant}:{frame_id}",),
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                )
            elif isinstance(resolved_target, Mapping) and isinstance(inp, Mapping):
                merged = {**resolved_target, **inp} if variant == "mixin" else {**inp, **resolved_target}
                inner = AlgebraicResult(
                    value=merged,
                    ok=True,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"compose:{variant}:{frame_id}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
            else:
                inner = AlgebraicResult(
                    value=resolved_target,
                    ok=True,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"compose:{variant}:{frame_id}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
        finally:
            ctx.bindings["_compose_stack"] = prev_stack

        _record_trace(ctx, op_name, inner)
        return inner

    compose_expr: dict[str, Any] = {"op": "compose", "variant": variant}
    if ref is not None:
        compose_expr["ref"] = ref
    if stage is not None:
        compose_expr["stage"] = stage
    if label is not None:
        compose_expr["label"] = label
    if fallback_ref is not None:
        compose_expr["fallback_ref"] = fallback_ref
    if isinstance(target, Comb):
        compose_expr["target"] = target.to_expr()
    return Comb(_run, op=op_name, meta=meta, expr_dict=compose_expr)


# ---------------------------------------------------------------------------
# 6 Functional-Programming Combinators
# ---------------------------------------------------------------------------


def Pipe(
    left: Comb[TIn, TOut],
    right: Comb[TOut, P],
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[TIn, P]:
    """Sequential composition with short-circuiting on failure or VIOLATION."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[P]:
        l_res = left(inp, ctx)
        if not l_res.ok or l_res.verdict == "VIOLATION":
            return l_res  # type: ignore[return-value]
        r_res = right(l_res.value, ctx)
        return AlgebraicResult(
            value=r_res.value,
            ok=l_res.ok and r_res.ok,
            provenance=r_res.provenance,
            verdict=_worst_verdict(l_res.verdict, r_res.verdict),
            evidence_refs=_merge_evidence(l_res.evidence_refs, r_res.evidence_refs),
            cost_usd=l_res.cost_usd + r_res.cost_usd,
            latency_ms=l_res.latency_ms + r_res.latency_ms,
            error=r_res.error or l_res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"pipe({left.op},{right.op})",
        meta=meta,
        expr_dict={"op": "pipe", "steps": [left.to_expr(), right.to_expr()]},
    )


def FanOut(
    left: Comb[TIn, TOut],
    right: Comb[TIn, P],
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[TIn, tuple[TOut, P]]:
    """Parallel-semantics product returning (left_val, right_val) with G8 verdict reduction."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[tuple[TOut, P]]:
        l_res = left(inp, ctx)
        r_res = right(inp, ctx)
        err = l_res.error or r_res.error
        return AlgebraicResult(
            value=(l_res.value, r_res.value),
            ok=l_res.ok and r_res.ok,
            provenance=r_res.provenance if _VERDICT_SEVERITY.get(r_res.verdict, 0) > _VERDICT_SEVERITY.get(l_res.verdict, 0) else l_res.provenance,
            verdict=_worst_verdict(l_res.verdict, r_res.verdict),
            evidence_refs=_merge_evidence(l_res.evidence_refs, r_res.evidence_refs),
            cost_usd=l_res.cost_usd + r_res.cost_usd,
            latency_ms=l_res.latency_ms + r_res.latency_ms,
            error=err,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"fanout({left.op},{right.op})",
        meta=meta,
        expr_dict={"op": "fanout", "branches": [left.to_expr(), right.to_expr()]},
    )


def Fallback(
    primary: Comb[TIn, TOut],
    fallback: Comb[TIn, Any],
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[TIn, Any]:
    """Try primary; on failure or VIOLATION, run fallback and combine telemetry."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[Any]:
        p_res = primary(inp, ctx)
        if p_res.ok and p_res.verdict != "VIOLATION":
            return p_res
        f_res = fallback(inp, ctx)
        return AlgebraicResult(
            value=f_res.value,
            ok=f_res.ok,
            provenance=f_res.provenance,
            verdict=f_res.verdict,
            evidence_refs=_merge_evidence(p_res.evidence_refs, f_res.evidence_refs),
            cost_usd=p_res.cost_usd + f_res.cost_usd,
            latency_ms=p_res.latency_ms + f_res.latency_ms,
            error=f_res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"fallback({primary.op},{fallback.op})",
        meta=meta,
        expr_dict={
            "op": "fallback",
            "primary": primary.to_expr(),
            "fallback": fallback.to_expr(),
        },
    )


def Map(
    inner: Comb[TIn, TOut],
    *,
    max_workers: int | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Sequence[TIn], list[TOut]]:
    """Element-wise lift over a sequence with zero invented concurrency caps."""

    def _run(inp: Sequence[TIn], ctx: ExecContext) -> AlgebraicResult[list[TOut]]:
        start = time.perf_counter()
        items = list(inp)
        if not items:
            return AlgebraicResult(
                value=[],
                ok=True,
                provenance=meta.provenance,
                verdict="ALIGNED",
                meta=meta,
            )

        if len(items) == 1 or max_workers == 1:
            results = [inner(item, ctx) for item in items]
        else:
            workers = len(items) if max_workers is None else max(1, int(max_workers))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(lambda item: inner(item, ctx), items))

        verdict = "ALIGNED"
        evidence: tuple[str, ...] = ()
        total_cost = 0.0
        errors: list[str] = []
        all_ok = True
        values: list[TOut] = []
        for idx, item_res in enumerate(results):
            values.append(item_res.value)
            verdict = _worst_verdict(verdict, item_res.verdict)
            evidence = _merge_evidence(evidence, item_res.evidence_refs)
            total_cost += item_res.cost_usd
            if not item_res.ok:
                all_ok = False
                if item_res.error:
                    errors.append(f"[{idx}] {item_res.error}")

        return AlgebraicResult(
            value=values,
            ok=all_ok,
            provenance=results[-1].provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            error="; ".join(errors) if errors else None,
            meta=meta,
        )

    map_expr: dict[str, Any] = {"op": "map", "inner": inner.to_expr()}
    if max_workers is not None:
        map_expr["max_workers"] = max_workers
    return Comb(_run, op=f"map({inner.op})", meta=meta, expr_dict=map_expr)


def Filter(
    pred: Comb[TIn, Any] | Callable[..., Any],
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Sequence[TIn], list[TIn]]:
    """Keep elements of a sequence for which pred evaluates truthy."""

    def _run(inp: Sequence[TIn], ctx: ExecContext) -> AlgebraicResult[list[TIn]]:
        start = time.perf_counter()
        kept: list[TIn] = []
        evidence: tuple[str, ...] = ()
        total_cost = 0.0
        verdict = "ALIGNED"

        for item in inp:
            if isinstance(pred, Comb):
                p_res = pred(item, ctx)
                evidence = _merge_evidence(evidence, p_res.evidence_refs)
                total_cost += p_res.cost_usd
                verdict = _worst_verdict(verdict, p_res.verdict)
                if not p_res.ok or p_res.verdict == "VIOLATION":
                    return AlgebraicResult(
                        value=kept,
                        ok=False,
                        provenance=p_res.provenance,
                        verdict=verdict,
                        evidence_refs=evidence,
                        cost_usd=total_cost,
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        error=p_res.error,
                        meta=meta,
                    )
                if p_res.value:
                    kept.append(item)
            else:
                if _call_with_optional_ctx(pred, item, ctx):
                    kept.append(item)

        return AlgebraicResult(
            value=kept,
            ok=True,
            provenance=meta.provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )

    filter_expr: dict[str, Any] = {"op": "filter"}
    if isinstance(pred, Comb):
        filter_expr["pred"] = pred.to_expr()
    return Comb(_run, op="filter", meta=meta, expr_dict=filter_expr)


def Branch(
    pred: Comb[TIn, Any] | Callable[..., Any],
    on_true: Comb[TIn, TOut],
    on_false: Comb[TIn, TOut] | None = None,
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[TIn, TOut | TIn]:
    """Conditional routing between on_true and on_false (or identity when omitted)."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[TOut | TIn]:
        if isinstance(pred, Comb):
            p_res = pred(inp, ctx)
            if not p_res.ok or p_res.verdict == "VIOLATION":
                return p_res  # type: ignore[return-value]
            take_true = bool(p_res.value)
            prefix_refs = p_res.evidence_refs
            prefix_cost = p_res.cost_usd
            prefix_latency = p_res.latency_ms
            prefix_verdict = p_res.verdict
        else:
            take_true = bool(_call_with_optional_ctx(pred, inp, ctx))
            prefix_refs = ()
            prefix_cost = 0.0
            prefix_latency = 0.0
            prefix_verdict = "ALIGNED"

        chosen = on_true if take_true else on_false
        if chosen is None:
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance=meta.provenance,
                verdict=prefix_verdict,
                evidence_refs=prefix_refs,
                cost_usd=prefix_cost,
                latency_ms=prefix_latency,
                meta=meta,
            )

        res = chosen(inp, ctx)
        return AlgebraicResult(
            value=res.value,
            ok=res.ok,
            provenance=res.provenance,
            verdict=_worst_verdict(prefix_verdict, res.verdict),
            evidence_refs=_merge_evidence(prefix_refs, res.evidence_refs),
            cost_usd=prefix_cost + res.cost_usd,
            latency_ms=prefix_latency + res.latency_ms,
            error=res.error,
            meta=meta,
        )

    branch_expr: dict[str, Any] = {"op": "branch", "on_true": on_true.to_expr()}
    if isinstance(pred, Comb):
        branch_expr["pred"] = pred.to_expr()
    if on_false is not None:
        branch_expr["on_false"] = on_false.to_expr()
    return Comb(_run, op="branch", meta=meta, expr_dict=branch_expr)


def Recurse(
    step: Comb[Any, Any],
    *,
    stop_when: Callable[[Any, ExecContext], bool] | Comb[Any, Any] | None = None,
    max_depth: int = 16,
    max_budget_usd: float | None = None,
    deadline_s: float | None = None,
    key_fn: Callable[[Any], Any] | None = None,
    priority_fn: Callable[[Any], float] | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Host-owned bounded heapq fixed-point loop with visited set, budget, and deadline guards."""

    def _should_stop(state: Any, ctx: ExecContext) -> bool:
        if stop_when is None:
            return False
        if isinstance(stop_when, Comb):
            return bool(stop_when(state, ctx).value)
        return bool(_call_with_optional_ctx(stop_when, state, ctx))

    def _state_key(state: Any) -> Any:
        if key_fn is not None:
            return key_fn(state)
        try:
            hash(state)
            return state
        except TypeError:
            return json.dumps(state, sort_keys=True, default=str)

    def _priority(state: Any) -> float:
        if priority_fn is not None:
            return float(priority_fn(state))
        return 0.0

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start_mono = time.monotonic()
        start_perf = time.perf_counter()
        effective_max_depth = min(max_depth, ctx.max_depth) if ctx.max_depth is not None else max_depth

        seq = 0
        heap: list[tuple[float, int, int, Any]] = [(_priority(inp), seq, ctx.depth, inp)]
        visited: set[Any] = set()
        total_cost = 0.0
        evidence: tuple[str, ...] = ()
        verdict = "ALIGNED"
        last_state: Any = inp
        last_error: str | None = None

        while heap:
            if deadline_s is not None and (time.monotonic() - start_mono) > deadline_s:
                return AlgebraicResult(
                    value=last_state,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse deadline exceeded ({deadline_s}s)",
                    meta=meta,
                )

            if max_budget_usd is not None and total_cost >= max_budget_usd:
                return AlgebraicResult(
                    value=last_state,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse budget exceeded (${total_cost:.4f} >= ${max_budget_usd:.4f})",
                    meta=meta,
                )

            _prio, _order, depth, current = heapq.heappop(heap)
            last_state = current

            if _should_stop(current, ctx):
                return AlgebraicResult(
                    value=current,
                    ok=True,
                    provenance=meta.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    meta=meta,
                )

            if depth >= effective_max_depth:
                return AlgebraicResult(
                    value=current,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse max_depth exceeded ({effective_max_depth})",
                    meta=meta,
                )

            state_key = _state_key(current)
            if state_key in visited:
                continue
            visited.add(state_key)

            prev_depth = ctx.depth
            ctx.depth = depth + 1
            try:
                step_res = step(current, ctx)
            finally:
                ctx.depth = prev_depth

            total_cost += step_res.cost_usd
            evidence = _merge_evidence(evidence, step_res.evidence_refs)
            verdict = _worst_verdict(verdict, step_res.verdict)

            if not step_res.ok or step_res.verdict == "VIOLATION":
                return AlgebraicResult(
                    value=step_res.value,
                    ok=False,
                    provenance=step_res.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=step_res.error,
                    meta=meta,
                )

            last_state = step_res.value
            last_error = step_res.error
            if _should_stop(last_state, ctx):
                return AlgebraicResult(
                    value=last_state,
                    ok=True,
                    provenance=step_res.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    meta=meta,
                )

            next_key = _state_key(last_state)
            if next_key not in visited:
                seq += 1
                heapq.heappush(heap, (_priority(last_state), seq, depth + 1, last_state))

        return AlgebraicResult(
            value=last_state,
            ok=True,
            provenance=meta.provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start_perf) * 1000.0,
            error=last_error,
            meta=meta,
        )

    recurse_expr: dict[str, Any] = {
        "op": "recurse",
        "step": step.to_expr(),
        "max_depth": max_depth,
    }
    if max_budget_usd is not None:
        recurse_expr["max_budget_usd"] = max_budget_usd
    if deadline_s is not None:
        recurse_expr["deadline_s"] = deadline_s
    if isinstance(stop_when, Comb):
        recurse_expr["stop_when"] = stop_when.to_expr()
    return Comb(_run, op=f"recurse({step.op})", meta=meta, expr_dict=recurse_expr)


def _json_safe_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    try:
        json.dumps(val)
    except (TypeError, ValueError):
        return repr(val)
    return val


def Partial(comb: Comb[Any, TOut], **bound: Any) -> Comb[Any, TOut]:
    """Bind default mapping arguments into a combinator invocation."""

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[TOut]:
        merged = {**bound, **inp} if isinstance(inp, Mapping) else dict(bound)
        return comb(merged, ctx)

    safe_kwargs = {k: _json_safe_value(v) for k, v in bound.items()}
    return Comb(
        _run,
        op=f"partial({comb.op})",
        meta=comb.meta,
        expr_dict={"op": "partial", "fn": comb.to_expr(), "kwargs": safe_kwargs},
    )


def Adapt(
    comb: Comb[Any, Any],
    inp_fn: Callable[[Any], Any] | None = None,
    out_fn: Callable[[Any], Any] | None = None,
    *,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Transform input before and/or output value after invoking a combinator."""

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        adapted_inp = inp_fn(inp) if inp_fn is not None else inp
        res = comb(adapted_inp, ctx)
        if not res.ok or out_fn is None:
            return res
        return AlgebraicResult(
            value=out_fn(res.value),
            ok=res.ok,
            provenance=res.provenance,
            verdict=res.verdict,
            evidence_refs=res.evidence_refs,
            cost_usd=res.cost_usd,
            latency_ms=res.latency_ms,
            error=res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"adapt({comb.op})",
        meta=meta,
        expr_dict={"op": "adapt", "inner": comb.to_expr()},
    )
