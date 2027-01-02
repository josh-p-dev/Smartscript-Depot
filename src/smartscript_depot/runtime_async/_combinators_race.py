"""Async race and speculative execution combinator cell for SmartScript-Depot."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult, MaturityMeta
from smartscript_depot.runtime_async._combinators_helpers import (
    _DEFAULT_META,
    _VERDICT_SEVERITY,
    _default_race_judge,
    _merge_evidence,
)
from smartscript_depot.runtime_async.streaming import AsyncExecContext

__all__ = ["AsyncRace", "AsyncSpeculate"]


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
) -> Any:
    """Race multiple async arms concurrently, returning once ``quorum`` pass ``judge``."""
    from smartscript_depot.runtime_async.combinators import AsyncComb, _coerce_async_comb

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
) -> Any:
    """Speculatively run a fast arm alongside a deep arm, cancelling deep on high confidence."""
    from smartscript_depot.runtime_async.combinators import AsyncComb, _coerce_async_comb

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
