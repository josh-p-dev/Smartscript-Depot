"""Async fan-out combinator cell for SmartScript-Depot."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult, MaturityMeta
from smartscript_depot.runtime_async._combinators_helpers import (
    _DEFAULT_META,
    _attach_governor_listener,
    _extract_retry_after_s,
    _is_rate_limit_error,
    _merge_evidence,
    _worst_verdict,
)
from smartscript_depot.runtime_async.governor import AdaptiveBackpressureGovernor
from smartscript_depot.runtime_async.streaming import AsyncExecContext

__all__ = ["AsyncFanOut"]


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
    ) -> Any:
        from smartscript_depot.runtime_async.combinators import _coerce_async_comb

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
    ) -> Any:
        """Fan out a single combinator concurrently across every item in an input Sequence."""
        from smartscript_depot.runtime_async.combinators import AsyncComb, _coerce_async_comb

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
        branches: list[Any],
        *,
        governor: AdaptiveBackpressureGovernor | None,
        node_id: str,
        return_tuple: bool,
        retry_on_429: int,
        meta: MaturityMeta,
    ) -> Any:
        from smartscript_depot.runtime_async.combinators import AsyncComb

        async def _branch_fn(inp: Any, async_ctx: AsyncExecContext) -> AlgebraicResult[Any]:
            active_gov = governor if governor is not None else async_ctx.governor
            extra_listener = (
                _attach_governor_listener(active_gov, async_ctx)
                if active_gov is not async_ctx.governor
                else None
            )

            async def _run_branch(idx: int, branch: Any) -> AlgebraicResult[Any]:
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
