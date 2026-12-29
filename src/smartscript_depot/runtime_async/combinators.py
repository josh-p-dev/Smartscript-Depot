"""Async streaming algebraic combinators for SmartScript-Depot.

Provides non-blocking, backpressure-governed, race-cancelling, and
speculatively-executed combinators built purely on Python 3.11+ stdlib
asyncio, seamlessly interoperating with synchronous ``core.algebra.Comb``
primitives.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from typing import Any, Generic, TypeVar

from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
)
from smartscript_depot.runtime_async.governor import (
    AdaptiveBackpressureGovernor,
    BackpressureAdjustment,
    RateLimitError,
    parse_retry_after,
)
from smartscript_depot.runtime_async.streaming import (
    AsyncExecContext,
    StreamChannel,
    StreamEventV1,
    ensure_async_context,
)

__all__ = [
    "AsyncComb",
    "AsyncFanOut",
    "AsyncGate",
    "AsyncPipe",
    "AsyncRace",
    "AsyncSpeculate",
    "lift_sync_comb",
]

TIn = TypeVar("TIn")
TOut = TypeVar("TOut")
P = TypeVar("P")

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


def _coerce_async_comb(step: Any, *, default_name: str = "async_step") -> AsyncComb[Any, Any]:
    """Normalize an AsyncComb, sync Comb, or callable into an AsyncComb."""
    if isinstance(step, AsyncComb):
        return step
    if isinstance(step, Comb):
        return lift_sync_comb(step)
    if callable(step):
        name = getattr(step, "__name__", None) or default_name
        return AsyncComb(step, op=name, node_id=name)
    raise TypeError(f"Expected AsyncComb, Comb, or callable; got {type(step).__name__}")


def _attach_governor_listener(
    governor: AdaptiveBackpressureGovernor,
    async_ctx: AsyncExecContext,
) -> Callable[[BackpressureAdjustment], None]:
    """Attach a listener forwarding governor adjustments to context and telemetry."""

    def _on_adjust(adj: BackpressureAdjustment) -> None:
        async_ctx.telemetry.record_backpressure(adj)
        async_ctx.emit(
            "backpressure_adjust",
            node_id="governor",
            payload=adj.to_dict(),
            provenance="s0_deterministic",
        )

    governor.add_listener(_on_adjust)
    return _on_adjust


class AsyncComb(Generic[TIn, TOut]):
    """Async streaming algebraic combinator supporting ``>>`` and ``|`` composition."""

    def __init__(
        self,
        fn: Callable[..., Any],
        op: str = "async_comb",
        *,
        node_id: str | None = None,
        meta: MaturityMeta = _DEFAULT_META,
        stream_fn: Callable[..., AsyncIterator[Any]] | None = None,
    ) -> None:
        self._fn = fn
        self._stream_fn = stream_fn
        self.op = op
        self.node_id = node_id or op
        self.meta = meta

    async def _exec(self, inp: TIn, async_ctx: AsyncExecContext) -> AlgebraicResult[TOut]:
        """Execute this node within an already-prepared AsyncExecContext."""
        t0 = time.monotonic()
        async_ctx.telemetry.record_node_start(self.node_id)
        async_ctx.emit(
            "node_start",
            node_id=self.node_id,
            payload={"op": self.op},
            provenance=self.meta.provenance,
        )

        try:
            if self._stream_fn is not None:
                stream_obj = _call_with_optional_ctx(self._stream_fn, inp, async_ctx)
                if inspect.isawaitable(stream_obj):
                    stream_obj = await stream_obj
                chunks: list[Any] = []
                async for chunk in stream_obj:
                    chunks.append(chunk)
                    async_ctx.emit(
                        "partial_chunk",
                        node_id=self.node_id,
                        payload=chunk,
                        provenance=self.meta.provenance,
                    )
                if self._fn is not None:
                    raw = _call_with_optional_ctx(self._fn, inp, async_ctx)
                    if inspect.isawaitable(raw):
                        raw = await raw
                else:
                    raw = chunks
            else:
                raw = _call_with_optional_ctx(self._fn, inp, async_ctx)
                if inspect.isawaitable(raw):
                    raw = await raw
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            err_res: AlgebraicResult[Any] = AlgebraicResult(
                value=None,
                ok=False,
                provenance=self.meta.provenance,
                verdict="ESCALATE_TO_S2B",
                cost_usd=0.0,
                latency_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
                meta=self.meta,
            )
            async_ctx.telemetry.record_node_done(
                self.node_id,
                elapsed_ms,
                ok=False,
                cost_usd=0.0,
            )
            async_ctx.telemetry.update_inflight_high_water(async_ctx.governor.high_water_inflight)
            async_ctx.emit(
                "node_done",
                node_id=self.node_id,
                payload={
                    "ok": False,
                    "verdict": err_res.verdict,
                    "latency_ms": round(elapsed_ms, 3),
                    "error": err_res.error,
                },
                provenance=self.meta.provenance,
                cost_usd=0.0,
            )
            return err_res

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        if isinstance(raw, AlgebraicResult):
            res: AlgebraicResult[Any] = raw
            if res.latency_ms <= 0.0:
                res = AlgebraicResult(
                    value=res.value,
                    ok=res.ok,
                    provenance=res.provenance,
                    verdict=res.verdict,
                    evidence_refs=res.evidence_refs,
                    cost_usd=res.cost_usd,
                    latency_ms=elapsed_ms,
                    error=res.error,
                    meta=res.meta,
                )
        else:
            res = AlgebraicResult(
                value=raw,
                ok=True,
                provenance=self.meta.provenance,
                verdict="ALIGNED",
                cost_usd=0.0,
                latency_ms=elapsed_ms,
                meta=self.meta,
            )

        async_ctx.telemetry.record_node_done(
            self.node_id,
            res.latency_ms,
            ok=res.ok,
            cost_usd=res.cost_usd,
        )
        async_ctx.telemetry.update_inflight_high_water(async_ctx.governor.high_water_inflight)
        async_ctx.emit(
            "node_done",
            node_id=self.node_id,
            payload={
                "ok": res.ok,
                "verdict": res.verdict,
                "latency_ms": round(res.latency_ms, 3),
                "error": res.error,
            },
            provenance=res.provenance,
            cost_usd=res.cost_usd,
        )
        return res

    async def arun(
        self,
        inp: TIn,
        ctx: ExecContext | AsyncExecContext | None = None,
    ) -> AlgebraicResult[TOut]:
        """Run the combinator asynchronously and return its AlgebraicResult."""
        async_ctx = ensure_async_context(ctx)
        listener = _attach_governor_listener(async_ctx.governor, async_ctx)
        try:
            return await self._exec(inp, async_ctx)
        finally:
            async_ctx.governor.remove_listener(listener)

    async def astream(
        self,
        inp: TIn,
        ctx: ExecContext | AsyncExecContext | None = None,
    ) -> AsyncIterator[StreamEventV1]:
        """Stream ``StreamEventV1`` events incrementally as execution progresses."""
        base_ctx = ensure_async_context(ctx)
        channel = StreamChannel(telemetry=base_ctx.telemetry)
        stream_ctx = AsyncExecContext(
            exec_ctx=base_ctx.exec_ctx,
            governor=base_ctx.governor,
            telemetry=base_ctx.telemetry,
            channel=channel,
        )
        listener = _attach_governor_listener(stream_ctx.governor, stream_ctx)

        async def _runner() -> None:
            try:
                result = await self._exec(inp, stream_ctx)
                receipt = stream_ctx.telemetry.finalize(ok=result.ok, verdict=result.verdict)
                channel.emit(
                    "final_receipt",
                    node_id=self.node_id,
                    payload={
                        "ok": result.ok,
                        "verdict": result.verdict,
                        "value": result.value,
                        "error": result.error,
                        "receipt": receipt.to_dict(),
                    },
                    provenance=result.provenance,
                    cost_usd=result.cost_usd,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                receipt = stream_ctx.telemetry.finalize(ok=False, verdict="ESCALATE_TO_S2B")
                channel.emit(
                    "final_receipt",
                    node_id=self.node_id,
                    payload={
                        "ok": False,
                        "verdict": "ESCALATE_TO_S2B",
                        "value": None,
                        "error": f"{type(exc).__name__}: {exc}",
                        "receipt": receipt.to_dict(),
                    },
                    provenance=self.meta.provenance,
                )
            finally:
                stream_ctx.governor.remove_listener(listener)
                channel.close()

        task = asyncio.create_task(_runner())
        try:
            async for event in channel:
                yield event
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def __call__(
        self,
        inp: TIn,
        ctx: ExecContext | AsyncExecContext | None = None,
    ) -> AlgebraicResult[TOut]:
        return await self.arun(inp, ctx)

    def __rshift__(self, other: AsyncComb[TOut, P] | Comb[TOut, P]) -> AsyncComb[TIn, P]:
        return AsyncPipe(self, other)

    def __or__(self, other: AsyncComb[TIn, P] | Comb[TIn, P]) -> AsyncComb[TIn, tuple[TOut, P]]:
        return AsyncFanOut(self, other, return_tuple=True)


def lift_sync_comb(
    comb: Comb[TIn, TOut] | AsyncComb[TIn, TOut],
    *,
    run_in_thread: bool = False,
    node_id: str | None = None,
) -> AsyncComb[TIn, TOut]:
    """Lift a synchronous ``core.algebra.Comb`` into an ``AsyncComb``."""
    if isinstance(comb, AsyncComb):
        return comb

    async def _run_sync(inp: TIn, async_ctx: AsyncExecContext) -> AlgebraicResult[TOut]:
        if run_in_thread:
            return await asyncio.to_thread(comb, inp, async_ctx.exec_ctx)
        return comb(inp, async_ctx.exec_ctx)

    return AsyncComb(
        _run_sync,
        op=comb.op,
        node_id=node_id or comb.op,
        meta=comb.meta,
    )


def AsyncPipe(
    *steps: Any,
    node_id: str = "async_pipe",
    meta: MaturityMeta = _DEFAULT_META,
) -> AsyncComb[Any, Any]:
    """Sequential async pipeline with G8 short-circuiting and incremental streaming."""
    if len(steps) == 1 and isinstance(steps[0], Sequence) and not isinstance(steps[0], (str, bytes)):
        raw_steps = list(steps[0])
    else:
        raw_steps = list(steps)

    if not raw_steps:
        raise ValueError("AsyncPipe requires at least one step")

    lifted: list[AsyncComb[Any, Any]] = [
        _coerce_async_comb(step, default_name=f"{node_id}_step_{idx}")
        for idx, step in enumerate(raw_steps)
    ]

    async def _pipe_fn(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
        current = inp
        worst_verdict = "ALIGNED"
        evidence: tuple[str, ...] = ()
        total_cost = 0.0
        total_latency = 0.0
        last_res: AlgebraicResult[Any] | None = None

        for step in lifted:
            res = await step._exec(current, async_ctx)
            last_res = res
            worst_verdict = _worst_verdict(worst_verdict, res.verdict)
            evidence = _merge_evidence(evidence, res.evidence_refs)
            total_cost += res.cost_usd
            total_latency += res.latency_ms

            if not res.ok or res.verdict == "VIOLATION":
                return AlgebraicResult(
                    value=res.value,
                    ok=False,
                    provenance=res.provenance,
                    verdict=worst_verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=total_latency,
                    error=res.error,
                    meta=res.meta,
                )
            current = res.value

        assert last_res is not None
        return AlgebraicResult(
            value=current,
            ok=True,
            provenance=last_res.provenance,
            verdict=worst_verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=total_latency,
            error=None,
            meta=last_res.meta,
        )

    return AsyncComb(_pipe_fn, op="async_pipe", node_id=node_id, meta=meta)


class _AsyncFanOutFactory:
    """Callable factory for AsyncFanOut with ``.over(...)`` map-mode helper."""

    def __call__(
        self,
        *branches: Any,
        governor: AdaptiveBackpressureGovernor | None = None,
        node_id: str = "async_fanout",
        return_tuple: bool | None = None,
        retry_on_429: int = 0,
        meta: MaturityMeta = _DEFAULT_META,
    ) -> AsyncComb[Any, Any]:
        if not branches:
            raise ValueError("AsyncFanOut requires at least one branch or worker combinator")

        # Mode A: explicit sequence of branches passed as single positional list/tuple
        if (
            len(branches) == 1
            and isinstance(branches[0], Sequence)
            and not isinstance(branches[0], (str, bytes))
        ):
            branch_list = [
                _coerce_async_comb(b, default_name=f"{node_id}_branch_{idx}")
                for idx, b in enumerate(branches[0])
            ]
            use_tuple = False if return_tuple is None else return_tuple
            return self._build_multi_branch(
                branch_list,
                governor=governor,
                node_id=node_id,
                return_tuple=use_tuple,
                retry_on_429=retry_on_429,
                meta=meta,
            )

        # Mode B: single comb -> map fan-out across input Sequence
        if len(branches) == 1:
            worker = _coerce_async_comb(branches[0], default_name=f"{node_id}_worker")
            return self.over(
                worker,
                governor=governor,
                node_id=node_id,
                retry_on_429=retry_on_429,
                meta=meta,
            )

        # Mode C: binary or multi-positional branches
        branch_list = [
            _coerce_async_comb(b, default_name=f"{node_id}_branch_{idx}")
            for idx, b in enumerate(branches)
        ]
        use_tuple = (len(branch_list) == 2) if return_tuple is None else return_tuple
        return self._build_multi_branch(
            branch_list,
            governor=governor,
            node_id=node_id,
            return_tuple=use_tuple,
            retry_on_429=retry_on_429,
            meta=meta,
        )

    def over(
        self,
        comb: Any,
        *,
        governor: AdaptiveBackpressureGovernor | None = None,
        node_id: str = "async_fanout_map",
        retry_on_429: int = 0,
        meta: MaturityMeta = _DEFAULT_META,
    ) -> AsyncComb[Any, Any]:
        """Fan out a single combinator concurrently across every item in an input Sequence."""
        worker = _coerce_async_comb(comb, default_name=f"{node_id}_worker")

        async def _map_fn(inp: Sequence[Any], async_ctx: AsyncExecContext) -> AlgebraicResult[list[Any]]:
            items = list(inp)
            if not items:
                return AlgebraicResult(
                    value=[],
                    ok=True,
                    provenance=meta.provenance,
                    verdict="ALIGNED",
                    meta=meta,
                )

            active_gov = governor if governor is not None else async_ctx.governor
            extra_listener = (
                _attach_governor_listener(active_gov, async_ctx)
                if active_gov is not async_ctx.governor
                else None
            )

            async def _run_item(idx: int, item: Any) -> AlgebraicResult[Any]:
                child_id = f"{node_id}[{idx}]"
                attempts = 0
                while True:
                    try:
                        async with active_gov.acquire(child_id):
                            async_ctx.telemetry.update_inflight_high_water(active_gov.high_water_inflight)
                            return await worker._exec(item, async_ctx)
                    except BaseException as exc:
                        if _is_rate_limit_error(exc) and attempts < retry_on_429:
                            attempts += 1
                            delay_s = _extract_retry_after_s(exc)
                            if delay_s is not None and delay_s > 0:
                                await asyncio.sleep(delay_s)
                            else:
                                await asyncio.sleep(0)
                            continue
                        if isinstance(exc, asyncio.CancelledError):
                            raise
                        return AlgebraicResult(
                            value=None,
                            ok=False,
                            provenance=worker.meta.provenance,
                            verdict="ESCALATE_TO_S2B",
                            error=f"{type(exc).__name__}: {exc}",
                            meta=worker.meta,
                        )

            try:
                tasks = [asyncio.create_task(_run_item(i, item)) for i, item in enumerate(items)]
                results = await asyncio.gather(*tasks)
            finally:
                if extra_listener is not None:
                    active_gov.remove_listener(extra_listener)

            async_ctx.telemetry.update_inflight_high_water(active_gov.high_water_inflight)
            return _merge_fanout_results(results, return_tuple=False, meta=meta)

        return AsyncComb(_map_fn, op="async_fanout_map", node_id=node_id, meta=meta)

    def _build_multi_branch(
        self,
        branches: list[AsyncComb[Any, Any]],
        *,
        governor: AdaptiveBackpressureGovernor | None,
        node_id: str,
        return_tuple: bool,
        retry_on_429: int,
        meta: MaturityMeta,
    ) -> AsyncComb[Any, Any]:
        async def _branch_fn(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
            active_gov = governor if governor is not None else async_ctx.governor
            extra_listener = (
                _attach_governor_listener(active_gov, async_ctx)
                if active_gov is not async_ctx.governor
                else None
            )

            async def _run_branch(idx: int, branch: AsyncComb[Any, Any]) -> AlgebraicResult[Any]:
                child_id = f"{node_id}:{branch.node_id}:{idx}"
                attempts = 0
                while True:
                    try:
                        async with active_gov.acquire(child_id):
                            async_ctx.telemetry.update_inflight_high_water(active_gov.high_water_inflight)
                            return await branch._exec(inp, async_ctx)
                    except BaseException as exc:
                        if _is_rate_limit_error(exc) and attempts < retry_on_429:
                            attempts += 1
                            delay_s = _extract_retry_after_s(exc)
                            if delay_s is not None and delay_s > 0:
                                await asyncio.sleep(delay_s)
                            else:
                                await asyncio.sleep(0)
                            continue
                        if isinstance(exc, asyncio.CancelledError):
                            raise
                        return AlgebraicResult(
                            value=None,
                            ok=False,
                            provenance=branch.meta.provenance,
                            verdict="ESCALATE_TO_S2B",
                            error=f"{type(exc).__name__}: {exc}",
                            meta=branch.meta,
                        )

            try:
                tasks = [asyncio.create_task(_run_branch(i, b)) for i, b in enumerate(branches)]
                results = await asyncio.gather(*tasks)
            finally:
                if extra_listener is not None:
                    active_gov.remove_listener(extra_listener)

            async_ctx.telemetry.update_inflight_high_water(active_gov.high_water_inflight)
            return _merge_fanout_results(results, return_tuple=return_tuple, meta=meta)

        return AsyncComb(_branch_fn, op="async_fanout", node_id=node_id, meta=meta)


def _merge_fanout_results(
    results: Sequence[AlgebraicResult[Any]],
    *,
    return_tuple: bool,
    meta: MaturityMeta,
) -> AlgebraicResult[Any]:
    """Merge parallel fan-out results preserving order, worst verdict, and costs."""
    values = [r.value for r in results]
    all_ok = all(r.ok for r in results)
    worst_verdict = "ALIGNED"
    evidence: tuple[str, ...] = ()
    total_cost = 0.0
    max_latency = 0.0
    errors: list[str] = []

    for r in results:
        worst_verdict = _worst_verdict(worst_verdict, r.verdict)
        evidence = _merge_evidence(evidence, r.evidence_refs)
        total_cost += r.cost_usd
        max_latency = max(max_latency, r.latency_ms)
        if r.error:
            errors.append(r.error)

    out_value: Any = tuple(values) if return_tuple else values
    return AlgebraicResult(
        value=out_value,
        ok=all_ok,
        provenance=meta.provenance,
        verdict=worst_verdict,
        evidence_refs=evidence,
        cost_usd=total_cost,
        latency_ms=max_latency,
        error="; ".join(errors) if errors else None,
        meta=meta,
    )


AsyncFanOut = _AsyncFanOutFactory()


def _default_race_judge(res: AlgebraicResult[Any]) -> bool:
    return bool(res.ok and res.verdict != "VIOLATION")


def _select_best_winner(
    accepted: Sequence[tuple[str, AlgebraicResult[Any]]],
) -> tuple[str, AlgebraicResult[Any]]:
    """Select best winner by highest verdict safety, lowest latency, lowest cost."""
    return min(
        accepted,
        key=lambda pair: (
            _VERDICT_SEVERITY.get(pair[1].verdict, 3),
            pair[1].latency_ms,
            pair[1].cost_usd,
        ),
    )


def AsyncRace(
    arms: Mapping[str, Any] | Sequence[Any],
    *,
    quorum: int = 1,
    judge: Callable[[AlgebraicResult[Any]], bool] | None = None,
    timeout_s: float | None = None,
    cancel_losers: bool = True,
    node_id: str = "async_race",
    meta: MaturityMeta = _DEFAULT_META,
) -> AsyncComb[Any, Any]:
    """Race multiple async arms concurrently, returning once ``quorum`` pass ``judge``."""
    if quorum < 1:
        raise ValueError(f"quorum must be >= 1, got {quorum}")

    normalized: list[tuple[str, AsyncComb[Any, Any]]] = []
    if isinstance(arms, Mapping):
        for arm_id, arm in arms.items():
            normalized.append((str(arm_id), _coerce_async_comb(arm, default_name=str(arm_id))))
    else:
        for idx, arm in enumerate(arms):
            arm_id = getattr(arm, "node_id", None) or getattr(arm, "op", None) or f"arm_{idx}"
            normalized.append((str(arm_id), _coerce_async_comb(arm, default_name=str(arm_id))))

    if not normalized:
        raise ValueError("AsyncRace requires at least one arm")

    active_judge = judge or _default_race_judge

    async def _race_fn(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
        t0 = time.monotonic()
        deadline = (t0 + timeout_s) if timeout_s is not None else None
        task_to_id: dict[asyncio.Task[AlgebraicResult[Any]], str] = {}
        pending: set[asyncio.Task[AlgebraicResult[Any]]] = set()

        for arm_id, comb in normalized:
            task = asyncio.create_task(comb._exec(inp, async_ctx))
            task_to_id[task] = arm_id
            pending.add(task)

        accepted: list[tuple[str, AlgebraicResult[Any]]] = []
        rejected: list[tuple[str, AlgebraicResult[Any]]] = []
        timed_out = False

        try:
            while pending and len(accepted) < quorum:
                remaining: float | None = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break

                done, pending = await asyncio.wait(
                    pending,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    timed_out = True
                    break

                for task in done:
                    arm_id = task_to_id[task]
                    try:
                        res = task.result()
                    except asyncio.CancelledError:
                        continue
                    except Exception as exc:  # noqa: BLE001
                        res = AlgebraicResult(
                            value=None,
                            ok=False,
                            provenance=meta.provenance,
                            verdict="ESCALATE_TO_S2B",
                            error=f"{type(exc).__name__}: {exc}",
                            meta=meta,
                        )
                    if active_judge(res):
                        accepted.append((arm_id, res))
                    else:
                        rejected.append((arm_id, res))

            elapsed_ms = (time.monotonic() - t0) * 1000.0

            if len(accepted) >= quorum:
                winner_id, winner_res = _select_best_winner(accepted)
                async_ctx.emit(
                    "race_winner",
                    node_id=node_id,
                    payload={
                        "arm_id": winner_id,
                        "quorum_met": len(accepted),
                        "quorum_target": quorum,
                        "latency_ms": round(elapsed_ms, 3),
                    },
                    provenance=winner_res.provenance,
                    cost_usd=winner_res.cost_usd,
                )

                if cancel_losers and pending:
                    saved_ms = (
                        max(0.0, timeout_s * 1000.0 - elapsed_ms)
                        if timeout_s is not None
                        else max(1.0, elapsed_ms)
                    )
                    cancelled_tasks = list(pending)
                    for task in cancelled_tasks:
                        task.cancel()
                    await asyncio.gather(*cancelled_tasks, return_exceptions=True)
                    for task in cancelled_tasks:
                        loser_id = task_to_id[task]
                        async_ctx.emit(
                            "task_cancelled",
                            node_id=loser_id,
                            payload={
                                "arm_id": loser_id,
                                "reason": "quorum_met",
                                "saved_ms": round(saved_ms, 3),
                            },
                            provenance="s0_deterministic",
                        )
                elif pending:
                    await asyncio.gather(*pending, return_exceptions=True)

                return AlgebraicResult(
                    value=winner_res.value,
                    ok=winner_res.ok,
                    provenance=winner_res.provenance,
                    verdict=winner_res.verdict,
                    evidence_refs=_merge_evidence(winner_res.evidence_refs, (f"race_winner:{winner_id}",)),
                    cost_usd=winner_res.cost_usd,
                    latency_ms=elapsed_ms,
                    error=winner_res.error,
                    meta=winner_res.meta,
                )

            # Quorum not met (timeout or all arms rejected)
            if pending:
                cancelled_tasks = list(pending)
                for task in cancelled_tasks:
                    task.cancel()
                await asyncio.gather(*cancelled_tasks, return_exceptions=True)
                for task in cancelled_tasks:
                    loser_id = task_to_id[task]
                    async_ctx.emit(
                        "task_cancelled",
                        node_id=loser_id,
                        payload={
                            "arm_id": loser_id,
                            "reason": "timeout",
                            "saved_ms": 0.0,
                        },
                        provenance="s0_deterministic",
                    )

            err_msg = (
                "AsyncRace timed out waiting for quorum"
                if timed_out
                else f"AsyncRace failed to reach quorum ({len(accepted)}/{quorum})"
            )
            return AlgebraicResult(
                value=None,
                ok=False,
                provenance=meta.provenance,
                verdict="ESCALATE_TO_S2B",
                latency_ms=elapsed_ms,
                error=err_msg,
                meta=meta,
            )
        finally:
            for task in pending:
                if not task.done():
                    task.cancel()

    return AsyncComb(_race_fn, op="async_race", node_id=node_id, meta=meta)


def _extract_confidence(
    res: AlgebraicResult[Any],
    confidence_fn: Callable[[AlgebraicResult[Any]], float] | None,
) -> float:
    if confidence_fn is not None:
        return float(confidence_fn(res))
    if isinstance(res.value, Mapping) and "confidence" in res.value:
        return float(res.value["confidence"])
    return 1.0 if res.ok else 0.0


def AsyncSpeculate(
    fast_arm: Any,
    deep_arm: Any,
    *,
    confidence_threshold: float = 0.85,
    confidence_fn: Callable[[AlgebraicResult[Any]], float] | None = None,
    judge: Callable[[AlgebraicResult[Any]], bool] | None = None,
    timeout_s: float | None = None,
    parallel_launch: bool = True,
    node_id: str = "async_speculate",
    meta: MaturityMeta = _DEFAULT_META,
) -> AsyncComb[Any, Any]:
    """Speculatively run a fast arm alongside a deep arm, cancelling deep on high confidence."""
    fast_comb = _coerce_async_comb(fast_arm, default_name=f"{node_id}_fast")
    deep_comb = _coerce_async_comb(deep_arm, default_name=f"{node_id}_deep")
    active_judge = judge or _default_race_judge

    async def _speculate_fn(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
        t0 = time.monotonic()
        fast_task = asyncio.create_task(fast_comb._exec(inp, async_ctx))
        deep_task: asyncio.Task[AlgebraicResult[Any]] | None = (
            asyncio.create_task(deep_comb._exec(inp, async_ctx)) if parallel_launch else None
        )

        try:
            fast_res = await asyncio.wait_for(fast_task, timeout=timeout_s)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            conf = _extract_confidence(fast_res, confidence_fn)

            if active_judge(fast_res) and conf >= confidence_threshold:
                async_ctx.emit(
                    "race_winner",
                    node_id=node_id,
                    payload={
                        "arm_id": "fast",
                        "confidence": conf,
                        "latency_ms": round(elapsed_ms, 3),
                    },
                    provenance=fast_res.provenance,
                    cost_usd=fast_res.cost_usd,
                )
                if deep_task is not None and not deep_task.done():
                    saved_ms = (
                        max(0.0, timeout_s * 1000.0 - elapsed_ms)
                        if timeout_s is not None
                        else max(1.0, elapsed_ms)
                    )
                    deep_task.cancel()
                    await asyncio.gather(deep_task, return_exceptions=True)
                    async_ctx.emit(
                        "task_cancelled",
                        node_id="deep",
                        payload={
                            "arm_id": "deep",
                            "reason": "speculate_fast_accepted",
                            "saved_ms": round(saved_ms, 3),
                        },
                        provenance="s0_deterministic",
                    )
                return AlgebraicResult(
                    value=fast_res.value,
                    ok=fast_res.ok,
                    provenance=fast_res.provenance,
                    verdict=fast_res.verdict,
                    evidence_refs=_merge_evidence(fast_res.evidence_refs, ("race_winner:fast",)),
                    cost_usd=fast_res.cost_usd,
                    latency_ms=elapsed_ms,
                    error=fast_res.error,
                    meta=fast_res.meta,
                )

            if deep_task is None:
                deep_task = asyncio.create_task(deep_comb._exec(inp, async_ctx))

            remaining = (
                max(0.0, timeout_s - (time.monotonic() - t0)) if timeout_s is not None else None
            )
            deep_res = await asyncio.wait_for(deep_task, timeout=remaining)
            total_ms = (time.monotonic() - t0) * 1000.0
            async_ctx.emit(
                "race_winner",
                node_id=node_id,
                payload={
                    "arm_id": "deep",
                    "fast_confidence": conf,
                    "latency_ms": round(total_ms, 3),
                },
                provenance=deep_res.provenance,
                cost_usd=deep_res.cost_usd,
            )
            return AlgebraicResult(
                value=deep_res.value,
                ok=deep_res.ok,
                provenance=deep_res.provenance,
                verdict=deep_res.verdict,
                evidence_refs=_merge_evidence(deep_res.evidence_refs, ("race_winner:deep",)),
                cost_usd=fast_res.cost_usd + deep_res.cost_usd,
                latency_ms=total_ms,
                error=deep_res.error,
                meta=deep_res.meta,
            )
        except TimeoutError:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            for label, task in (("fast", fast_task), ("deep", deep_task)):
                if task is not None and not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    async_ctx.emit(
                        "task_cancelled",
                        node_id=label,
                        payload={"arm_id": label, "reason": "timeout", "saved_ms": 0.0},
                        provenance="s0_deterministic",
                    )
            return AlgebraicResult(
                value=None,
                ok=False,
                provenance=meta.provenance,
                verdict="ESCALATE_TO_S2B",
                latency_ms=elapsed_ms,
                error="AsyncSpeculate timed out",
                meta=meta,
            )

    return AsyncComb(_speculate_fn, op="async_speculate", node_id=node_id, meta=meta)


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
) -> AsyncComb[Any, Any]:
    """Async calibrated decision gate routing to act, escalate, or hold branches."""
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
