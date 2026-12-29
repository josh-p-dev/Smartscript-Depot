#!/usr/bin/env python3
"""Executable stdlib benchmark harness for the SmartScript Depot v0.3.0 Evolutionary Compiler.

Measures real wall-clock timings with ``time.perf_counter()`` and emits a
structured JSON receipt (``schema_version: "evolution_bench_receipt.v1"``).

Usage:
    python benchmarks/bench_evolutionary_compiler.py [--generations 20] [--rounds 300] [--out <file>]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.core.executor import DagExecutor  # noqa: E402
from smartscript_depot.evolution import (  # noqa: E402
    BanditPolicy,
    ContextualBanditRouter,
    EffectBudget,
    MapElitesArchive,
    SmartScriptEvolver,
    build_default_seed_genome,
    dot,
    evaluate_genome_with_executor,
    mutate_genome,
    validate_genome_invariants,
)

SCHEMA_VERSION = "evolution_bench_receipt.v1"


def _round_ms(value: float) -> float:
    return round(value, 4)


def _bench_map_elites_evolution(
    *,
    generations: int = 20,
    offspring_per_gen: int = 4,
    seed: int = 42,
) -> dict[str, Any]:
    """Benchmark MAP-Elites multi-generation DAG evolution."""
    rng = random.Random(seed)
    budget = EffectBudget()
    archive = MapElitesArchive(budget=budget)
    executor = DagExecutor()
    seed_genome = build_default_seed_genome()
    ctx = {"complexity": 0.5, "risk": 0.3}

    t0 = time.perf_counter()
    seed_desc, _ = evaluate_genome_with_executor(seed_genome, executor=executor, context=ctx)
    archive.try_insert(seed_genome, seed_desc, generation=0)
    population_evaluated = 1

    for gen in range(1, generations + 1):
        parents = archive.sample_elites(rng, k=offspring_per_gen)
        for idx in range(offspring_per_gen):
            parent = parents[idx % len(parents)].genome
            child, _ = mutate_genome(parent, rng, budget=budget, generation=gen)
            if not validate_genome_invariants(child, budget=budget).valid:
                continue
            desc, _ = evaluate_genome_with_executor(child, executor=executor, context=ctx)
            population_evaluated += 1
            archive.try_insert(child, desc, generation=gen)

    elapsed_s = time.perf_counter() - t0
    elapsed_ms = elapsed_s * 1000.0
    genomes_per_sec = (population_evaluated / elapsed_s) if elapsed_s > 0 else 0.0

    cells = archive.all_cells()
    frontier = archive.pareto_frontier()
    best_latency = min(c.descriptor.latency_ms for c in cells) if cells else seed_desc.latency_ms
    best_cost = min(c.descriptor.cost_usd for c in cells) if cells else seed_desc.cost_usd

    return {
        "generations": generations,
        "population_evaluated": population_evaluated,
        "elapsed_ms": _round_ms(elapsed_ms),
        "genomes_per_sec": round(genomes_per_sec, 2),
        "archive_size": len(cells),
        "coverage": round(archive.coverage(), 6),
        "pareto_frontier_size": len(frontier),
        "seed_vs_best_latency_ratio": round(seed_desc.latency_ms / max(best_latency, 1e-9), 4),
        "seed_vs_best_cost_ratio": round(seed_desc.cost_usd / max(best_cost, 1e-9), 4),
    }


def _bench_bandit(
    policy: BanditPolicy,
    *,
    rounds: int = 300,
    seed: int = 42,
) -> dict[str, Any]:
    """Benchmark contextual bandit routing throughput and sublinear regret."""
    arms = ["arm_fast", "arm_balanced", "arm_safe"]
    thetas = {
        "arm_fast": [0.90, 0.10, 0.05, 0.05],
        "arm_balanced": [0.10, 0.90, 0.10, 0.05],
        "arm_safe": [0.05, 0.10, 0.90, 0.10],
    }
    router = ContextualBanditRouter(
        arms,
        feature_dim=4,
        policy=policy,
        alpha=0.8,
        exploration_floor=0.02,
        seed=seed,
    )
    env_rng = random.Random(seed + 100)
    regrets: list[float] = []

    t0 = time.perf_counter()
    for _ in range(rounds):
        quad = env_rng.randrange(3)
        ctx = [0.05, 0.05, 0.05, 0.10]
        ctx[quad] = 0.90
        rewards = {aid: max(0.0, min(1.0, dot(thetas[aid], ctx))) for aid in arms}
        opt = max(rewards.values())

        decision = router.select(ctx)
        r = rewards[decision.arm_id]
        router.update(decision.arm_id, ctx, r, optimal_reward=opt)
        regrets.append(opt - r)

    elapsed_s = time.perf_counter() - t0
    elapsed_ms = elapsed_s * 1000.0
    ops_per_sec = (rounds / elapsed_s) if elapsed_s > 0 else 0.0

    half = max(1, rounds // 2)
    first_half_mean = sum(regrets[:half]) / half
    second_half_mean = sum(regrets[half:]) / max(1, len(regrets) - half)

    return {
        "rounds": rounds,
        "elapsed_ms": _round_ms(elapsed_ms),
        "ops_per_sec": round(ops_per_sec, 2),
        "cumulative_regret": round(sum(regrets), 6),
        "first_half_mean_regret": round(first_half_mean, 6),
        "second_half_mean_regret": round(second_half_mean, 6),
        "sublinear_regret_confirmed": second_half_mean < first_half_mean,
    }


def _bench_closed_loop_evolver(*, generations: int = 12, offspring_per_gen: int = 4, seed: int = 42) -> dict[str, Any]:
    """Benchmark full SmartScriptEvolver closed-loop evolution + receipt digest verification."""
    evolver = SmartScriptEvolver(seed=seed, bandit_policy="linucb", feature_dim=4)
    t0 = time.perf_counter()
    receipt = evolver.evolve(generations=generations, offspring_per_gen=offspring_per_gen)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "elapsed_ms": _round_ms(elapsed_ms),
        "receipt_verified": receipt.verify_digest(),
        "sha256_digest": receipt.sha256_digest,
    }


def run_benchmarks(
    *,
    generations: int = 20,
    offspring_per_gen: int = 4,
    rounds: int = 300,
    seed: int = 42,
) -> dict[str, Any]:
    """Run the full v0.3.0 evolutionary compiler benchmark suite."""
    return {
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "benchmarks": {
            "map_elites_evolution": _bench_map_elites_evolution(
                generations=generations,
                offspring_per_gen=offspring_per_gen,
                seed=seed,
            ),
            "bandit_linucb": _bench_bandit("linucb", rounds=rounds, seed=seed),
            "bandit_thompson_nig": _bench_bandit("thompson_nig", rounds=rounds, seed=seed),
            "closed_loop_evolver": _bench_closed_loop_evolver(
                generations=min(generations, 12),
                offspring_per_gen=offspring_per_gen,
                seed=seed,
            ),
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot v0.3.0 evolutionary compiler benchmarks and emit JSON receipt."
    )
    parser.add_argument("--generations", type=int, default=20, help="MAP-Elites generations (default: 20).")
    parser.add_argument("--offspring", type=int, default=4, help="Offspring per generation (default: 4).")
    parser.add_argument("--rounds", type=int, default=300, help="Bandit simulation rounds (default: 300).")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42).")
    parser.add_argument("--out", type=Path, default=None, help="Optional output file path for JSON receipt.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    receipt = run_benchmarks(
        generations=args.generations,
        offspring_per_gen=args.offspring,
        rounds=args.rounds,
        seed=args.seed,
    )
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
