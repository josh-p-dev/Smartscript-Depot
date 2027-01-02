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
from collections.abc import AsyncIterator, Callable, Sequence
from typing import Any, Generic, TypeVar

from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
)
from smartscript_depot.runtime_async._combinators_fanout import AsyncFanOut
from smartscript_depot.runtime_async._combinators_gate import AsyncGate
from smartscript_depot.runtime_async._combinators_helpers import (
    _DEFAULT_META,
    _attach_governor_listener,
    _call_with_optional_ctx,
    _merge_evidence,
    _worst_verdict,
)
from smartscript_depot.runtime_async._combinators_race import AsyncRace, AsyncSpeculate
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
            async_ctx.telemetry.release_active_node(self.node_id)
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
