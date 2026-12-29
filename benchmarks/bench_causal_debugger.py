#!/usr/bin/env python3
"""Executable CLI benchmark harness for the SmartScript Depot v0.4.0 Causal Debugger.

Measures real wall-clock timings with ``time.perf_counter()`` and emits a
structured JSON receipt (``schema_version: "causal_debugger_bench.v1"``).

Usage:
    python benchmarks/bench_causal_debugger.py [--mc-samples 512] [--seed 42] [--out <file>]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.causal import (  # noqa: E402
    CausalDag,
    CausalStepNode,
    DeltaDebugMinimizer,
    StepOutcome,
    diagnose_dag_failure,
    exact_shapley_values,
    monte_carlo_shapley_values,
)

SCHEMA_VERSION = "causal_debugger_bench.v1"


def _round_ms(value: float) -> float:
    return round(value, 4)


def _round_metric(value: float) -> float:
    return round(value, 6)


def _extract_shapley_values(result: Any, players: Sequence[str]) -> dict[str, float]:
    """Extract per-player Shapley values defensively across ShapleyResult shapes."""
    values_map = getattr(result, "values", None)
    if isinstance(values_map, dict):
        return {p: float(values_map[p]) for p in players}
    attributions = getattr(result, "attributions", None)
    if isinstance(attributions, dict):
        extracted: dict[str, float] = {}
        for p in players:
            entry = attributions[p]
            extracted[p] = float(getattr(entry, "value", entry))
        return extracted
    raise TypeError(f"Unsupported ShapleyResult shape: {type(result).__name__}")


def _make_synergy_value_fn(players: Sequence[str]) -> Callable[[frozenset[str]], float]:
    """Build a deterministic non-linear cooperative game value function."""
    weights = {player: (idx + 1) / float(len(players)) for idx, player in enumerate(players)}
    pairs: list[tuple[str, str, float]] = []
    for idx in range(0, len(players) - 1, 2):
        pairs.append((players[idx], players[idx + 1], 0.35 + 0.05 * idx))

    def value_fn(coalition: frozenset[str]) -> float:
        if not coalition:
            return 0.0
        total = sum(weights[p] for p in coalition)
        for left, right, bonus in pairs:
            if left in coalition and right in coalition:
                total += bonus
        return total

    return value_fn


def _build_failing_dag(
    dag_id: str,
    n_steps: int,
    fault_indices: Sequence[int],
    *,
    require_all_faults: bool = False,
) -> CausalDag:
    """Construct a deterministic failing CausalDag for ddmin and end-to-end benchmarks."""
    fault_set = set(fault_indices)
    steps: list[CausalStepNode] = []

    for idx in range(n_steps):
        node_id = f"step_{idx:02d}"
        deps: tuple[str, ...] = (f"step_{idx - 1:02d}",) if idx > 0 else ()
        base_cost = 0.0005 * (idx + 1)
        base_latency = 2.0 + 0.5 * idx

        if idx in fault_set:
            if require_all_faults:
                def _fault_signal(
                    _parents: dict[str, StepOutcome],
                    _ctx: dict[str, Any],
                    nid: str = node_id,
                    cost: float = base_cost * 3.0,
                    lat: float = base_latency * 2.5,
                ) -> StepOutcome:
                    return StepOutcome(
                        node_id=nid,
                        ok=True,
                        value={"corrupted": True},
                        cost_usd=cost,
                        latency_ms=lat,
                        verdict="ALIGNED",
                    )

                def _healthy_signal(
                    _parents: dict[str, StepOutcome],
                    _ctx: dict[str, Any],
                    nid: str = node_id,
                    cost: float = base_cost,
                    lat: float = base_latency,
                ) -> StepOutcome:
                    return StepOutcome(
                        node_id=nid,
                        ok=True,
                        value={"corrupted": False},
                        cost_usd=cost,
                        latency_ms=lat,
                        verdict="ALIGNED",
                    )

                steps.append(
                    CausalStepNode(
                        id=node_id,
                        fn=_fault_signal,
                        depends_on=deps,
                        healthy_baseline=_healthy_signal,
                    )
                )
            else:
                def _fault_node(
                    _parents: dict[str, StepOutcome],
                    _ctx: dict[str, Any],
                    nid: str = node_id,
                    cost: float = base_cost * 4.0,
                    lat: float = base_latency * 3.0,
                ) -> StepOutcome:
                    return StepOutcome(
                        node_id=nid,
                        ok=False,
                        value=None,
                        cost_usd=cost,
                        latency_ms=lat,
                        verdict="ERROR",
                        error=f"synthetic_fault_at_{nid}",
                    )

                def _healthy_node(
                    _parents: dict[str, StepOutcome],
                    _ctx: dict[str, Any],
                    nid: str = node_id,
                    cost: float = base_cost,
                    lat: float = base_latency,
                ) -> StepOutcome:
                    return StepOutcome(
                        node_id=nid,
                        ok=True,
                        value={"status": "ok"},
                        cost_usd=cost,
                        latency_ms=lat,
                        verdict="ALIGNED",
                    )

                steps.append(
                    CausalStepNode(
                        id=node_id,
                        fn=_fault_node,
                        depends_on=deps,
                        healthy_baseline=_healthy_node,
                    )
                )
        else:
            def _normal_node(
                _parents: dict[str, StepOutcome],
                _ctx: dict[str, Any],
                nid: str = node_id,
                cost: float = base_cost,
                lat: float = base_latency,
            ) -> StepOutcome:
                return StepOutcome(
                    node_id=nid,
                    ok=True,
                    value={"step": nid},
                    cost_usd=cost,
                    latency_ms=lat,
                    verdict="ALIGNED",
                )

            steps.append(
                CausalStepNode(
                    id=node_id,
                    fn=_normal_node,
                    depends_on=deps,
                    healthy_baseline=_normal_node,
                )
            )

    failure_predicate = None
    if require_all_faults:
        fault_ids = tuple(f"step_{idx:02d}" for idx in sorted(fault_set))

        def _conjunctive_failure(obs: Any) -> bool:
            outcomes = obs.step_outcomes
            return all(
                isinstance(outcomes[fid].value, dict) and bool(outcomes[fid].value.get("corrupted"))
                for fid in fault_ids
                if fid in outcomes
            ) and all(fid in outcomes for fid in fault_ids)

        failure_predicate = _conjunctive_failure

    return CausalDag(dag_id, steps, failure_predicate=failure_predicate)


def _bench_exact_shapley() -> list[dict[str, Any]]:
    """Benchmark exact Shapley latency across n = 4, 6, 8, 10 nodes."""
    results: list[dict[str, Any]] = []
    for n in (4, 6, 8, 10):
        players = [f"n{i}" for i in range(n)]
        value_fn = _make_synergy_value_fn(players)

        start = time.perf_counter()
        res = exact_shapley_values(players, value_fn, max_exact_players=10)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        results.append(
            {
                "n_players": n,
                "method": getattr(res, "method", "exact"),
                "elapsed_ms": _round_ms(elapsed_ms),
                "efficiency_error": _round_metric(abs(float(getattr(res, "efficiency_error", 0.0)))),
            }
        )
    return results


def _bench_shapley_exact_vs_mc(mc_samples: int, seed: int) -> dict[str, Any]:
    """Benchmark exact vs antithetic Monte-Carlo Shapley accuracy and latency."""
    comparisons: list[dict[str, Any]] = []
    for n in (8, 10):
        players = [f"n{i}" for i in range(n)]
        value_fn = _make_synergy_value_fn(players)

        t0 = time.perf_counter()
        exact_res = exact_shapley_values(players, value_fn, max_exact_players=10)
        exact_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        mc_res = monte_carlo_shapley_values(
            players,
            value_fn,
            n_samples=mc_samples,
            seed=seed,
            antithetic=True,
        )
        mc_ms = (time.perf_counter() - t1) * 1000.0

        exact_vals = _extract_shapley_values(exact_res, players)
        mc_vals = _extract_shapley_values(mc_res, players)
        abs_errors = [abs(exact_vals[p] - mc_vals[p]) for p in players]
        mae = sum(abs_errors) / len(abs_errors)
        max_abs_error = max(abs_errors)

        comparisons.append(
            {
                "n_players": n,
                "n_samples": mc_samples,
                "exact_ms": _round_ms(exact_ms),
                "mc_ms": _round_ms(mc_ms),
                "speedup_x": round((exact_ms / mc_ms) if mc_ms > 0 else 0.0, 3),
                "mae": _round_metric(mae),
                "max_abs_error": _round_metric(max_abs_error),
                "efficiency_error": _round_metric(abs(float(getattr(mc_res, "efficiency_error", 0.0)))),
            }
        )

    players_16 = [f"n{i}" for i in range(16)]
    value_fn_16 = _make_synergy_value_fn(players_16)
    t2 = time.perf_counter()
    mc_res_16 = monte_carlo_shapley_values(
        players_16,
        value_fn_16,
        n_samples=mc_samples,
        seed=seed,
        antithetic=True,
    )
    mc_16_ms = (time.perf_counter() - t2) * 1000.0

    return {
        "exact_vs_mc": comparisons,
        "mc_n16": {
            "n_players": 16,
            "n_samples": mc_samples,
            "mc_ms": _round_ms(mc_16_ms),
            "efficiency_error": _round_metric(abs(float(getattr(mc_res_16, "efficiency_error", 0.0)))),
        },
    }


def _bench_ddmin() -> dict[str, Any]:
    """Benchmark ddmin reduction ratio, evaluation count, and latency on 16- and 32-step DAGs."""
    minimizer = DeltaDebugMinimizer()
    scenarios = [
        ("dag_16_single_fault", 16, [11], False),
        ("dag_16_double_fault", 16, [4, 13], True),
        ("dag_32_single_fault", 32, [23], False),
    ]
    results: dict[str, Any] = {}
    for label, n_steps, faults, conjunctive in scenarios:
        dag = _build_failing_dag(
            f"bench/{label}",
            n_steps=n_steps,
            fault_indices=faults,
            require_all_faults=conjunctive,
        )
        start = time.perf_counter()
        dd_res = minimizer.minimize_dag(dag, mode="intervention", verify_one_minimal=True)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        results[label] = {
            "original_node_count": len(dd_res.original_items),
            "minimal_subset_size": len(dd_res.minimal_subset),
            "minimal_closure_size": len(dd_res.minimal_closure),
            "minimal_subset": list(dd_res.minimal_subset),
            "is_one_minimal": bool(dd_res.is_one_minimal),
            "reduction_ratio": _round_metric(float(dd_res.reduction_ratio)),
            "evaluations": int(dd_res.evaluations),
            "cache_hits": int(dd_res.cache_hits),
            "elapsed_ms": _round_ms(elapsed_ms),
        }
    return results


def _bench_end_to_end_diagnosis(mc_samples: int, seed: int) -> dict[str, Any]:
    """Benchmark end-to-end diagnose_dag_failure wall-clock latency and receipt verification."""
    dag = _build_failing_dag(
        "bench/e2e-causal-diagnosis",
        n_steps=8,
        fault_indices=[5],
        require_all_faults=False,
    )
    start = time.perf_counter()
    receipt = diagnose_dag_failure(
        dag,
        exact_threshold=10,
        n_samples=mc_samples,
        seed=seed,
        max_contingency_size=2,
        ddmin_mode="intervention",
        run_id="bench-e2e-001",
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    receipt_verified = bool(receipt.verify())

    return {
        "dag_id": receipt.dag_id,
        "schema_version": receipt.schema_version,
        "elapsed_ms": _round_ms(elapsed_ms),
        "receipt_verified": receipt_verified,
        "shapley_method": receipt.shapley_method,
        "original_node_count": int(receipt.original_node_count),
        "minimal_subset_size": len(receipt.minimal_failing_subset),
        "reduction_ratio": _round_metric(float(receipt.reduction_ratio)),
        "actual_cause_count": len(receipt.actual_cause_witnesses),
        "repair_hint_count": len(receipt.repair_hints),
        "sha256_digest": receipt.sha256_digest,
    }


def run_benchmarks(*, mc_samples: int = 512, seed: int = 42) -> dict[str, Any]:
    """Execute the full v0.4.0 causal debugger benchmark suite and return a structured receipt."""
    if mc_samples < 2:
        raise ValueError(f"mc_samples must be >= 2, got {mc_samples}")

    return {
        "schema_version": SCHEMA_VERSION,
        "config": {
            "mc_samples": int(mc_samples),
            "seed": int(seed),
        },
        "benchmarks": {
            "exact_shapley": _bench_exact_shapley(),
            "shapley_exact_vs_mc": _bench_shapley_exact_vs_mc(mc_samples=mc_samples, seed=seed),
            "ddmin": _bench_ddmin(),
            "end_to_end_diagnosis": _bench_end_to_end_diagnosis(mc_samples=mc_samples, seed=seed),
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot v0.4.0 Causal Debugger benchmark suite and emit JSON receipt."
    )
    parser.add_argument(
        "--mc-samples",
        type=int,
        default=512,
        help="Number of Monte-Carlo Shapley permutation samples (default: 512).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed for Monte-Carlo Shapley sampling (default: 42).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path to write the JSON receipt.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    receipt = run_benchmarks(mc_samples=args.mc_samples, seed=args.seed)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
