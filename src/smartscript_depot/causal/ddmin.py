"""Canonical Zeller Delta Debugging (ddmin) minimizer for sequences and causal DAGs."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.causal.interventions import (
    CausalDag,
    CounterfactualIntervener,
    DagRunObservation,
)


@dataclass
class DdminResult:
    """Result of delta debugging minimization."""

    original_items: tuple[str, ...]
    minimal_subset: tuple[str, ...]
    minimal_closure: tuple[str, ...]
    is_one_minimal: bool
    evaluations: int
    cache_hits: int
    reduction_ratio: float
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the minimization result to a JSON-compatible dictionary."""
        return {
            "original_items": list(self.original_items),
            "minimal_subset": list(self.minimal_subset),
            "minimal_closure": list(self.minimal_closure),
            "is_one_minimal": self.is_one_minimal,
            "evaluations": self.evaluations,
            "cache_hits": self.cache_hits,
            "reduction_ratio": self.reduction_ratio,
            "history": list(self.history),
        }


def _partition(items: list[str], n: int) -> list[list[str]]:
    """Partition ``items`` into ``n`` contiguous non-empty chunks."""
    base, rem = divmod(len(items), n)
    chunks: list[list[str]] = []
    start = 0
    for idx in range(n):
        size = base + (1 if idx < rem else 0)
        chunks.append(items[start : start + size])
        start += size
    return chunks


class DeltaDebugMinimizer:
    """Canonical Zeller ``ddmin`` minimizer for failure-inducing sequences and causal DAGs."""

    def minimize_sequence(
        self,
        items: Sequence[str],
        predicate: Callable[[list[str]], bool],
        *,
        verify_one_minimal: bool = True,
    ) -> DdminResult:
        """Minimize ``items`` to a 1-minimal failure-inducing subset using Zeller's ddmin."""
        cache: dict[tuple[str, ...], bool] = {}
        evaluations = 0
        cache_hits = 0

        def evaluate(candidate: Sequence[str]) -> bool:
            nonlocal evaluations, cache_hits
            key = tuple(candidate)
            if key in cache:
                cache_hits += 1
                return cache[key]
            evaluations += 1
            result = bool(predicate(list(key)))
            cache[key] = result
            return result

        original = tuple(items)
        if not original or not evaluate(original):
            raise ValueError("Initial candidate does not reproduce failure")

        current = list(original)
        n = 2
        history: list[dict[str, Any]] = []

        while len(current) > 1:
            granularity = min(n, len(current))
            deltas = _partition(current, granularity)

            # Phase 1: reduce to subset
            reduced = False
            for delta in deltas:
                if evaluate(delta):
                    current = list(delta)
                    n = 2
                    history.append(
                        {
                            "phase": "subset",
                            "granularity": granularity,
                            "candidate": list(current),
                            "size": len(current),
                        }
                    )
                    reduced = True
                    break
            if reduced:
                continue

            # Phase 2: reduce to complement
            for delta in deltas:
                delta_set = set(delta)
                complement = [x for x in current if x not in delta_set]
                if not complement:
                    continue
                if evaluate(complement):
                    current = complement
                    n = max(granularity - 1, 2)
                    history.append(
                        {
                            "phase": "complement",
                            "granularity": granularity,
                            "candidate": list(current),
                            "size": len(current),
                        }
                    )
                    reduced = True
                    break
            if reduced:
                continue

            # Phase 3: increase granularity
            if granularity < len(current):
                n = min(len(current), 2 * granularity)
            else:
                break

        is_one_minimal = False
        if verify_one_minimal:
            while len(current) > 1:
                shrunk = False
                for idx in range(len(current)):
                    candidate = current[:idx] + current[idx + 1 :]
                    if evaluate(candidate):
                        current = candidate
                        history.append(
                            {
                                "phase": "verify_one_minimal",
                                "granularity": len(current),
                                "candidate": list(current),
                                "size": len(current),
                            }
                        )
                        shrunk = True
                        break
                if not shrunk:
                    break
            is_one_minimal = True

        minimal_tuple = tuple(current)
        reduction_ratio = 1.0 - (len(minimal_tuple) / len(original)) if original else 0.0

        return DdminResult(
            original_items=original,
            minimal_subset=minimal_tuple,
            minimal_closure=minimal_tuple,
            is_one_minimal=is_one_minimal,
            evaluations=evaluations,
            cache_hits=cache_hits,
            reduction_ratio=reduction_ratio,
            history=history,
        )

    def minimize_dag(
        self,
        dag: CausalDag,
        *,
        context: dict[str, Any] | None = None,
        mode: str = "intervention",
        verify_one_minimal: bool = True,
        replay_hook: Callable[[CausalDag, dict[str, Any], Mapping[str, Any]], DagRunObservation] | None = None,
    ) -> DdminResult:
        """Minimize a failing ``CausalDag`` via counterfactual intervention or dependency-closed sub-DAGs."""
        if mode not in {"intervention", "subdag"}:
            raise ValueError(f"Unsupported ddmin mode: {mode!r}. Expected 'intervention' or 'subdag'.")

        items = list(dag.topological_order())
        all_nodes = set(items)

        if mode == "intervention":
            intervener = CounterfactualIntervener(dag, context=context, replay_hook=replay_hook)

            def predicate(subset: list[str]) -> bool:
                return bool(intervener.do_healthy(all_nodes - set(subset)).failed)
        else:

            def predicate(subset: list[str]) -> bool:
                sub = dag.subdag(subset, auto_close=True)
                if replay_hook is not None:
                    obs = replay_hook(sub, dict(context) if context is not None else {}, {})
                else:
                    obs = sub.execute(context=context)
                return bool(obs.failed)

        result = self.minimize_sequence(
            items,
            predicate,
            verify_one_minimal=verify_one_minimal,
        )
        result.minimal_closure = tuple(dag.closure(result.minimal_subset))
        return result
