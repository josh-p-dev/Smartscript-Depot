#!/usr/bin/env python3
"""Executable CLI benchmark harness for SmartScript Depot v0.3.0 Merkle Ledger.

Measures real wall-clock timings with ``time.perf_counter()`` and emits a
structured JSON receipt (``schema_version: "ssdepot_merkle_ledger_bench.v1"``).

Usage:
    python benchmarks/bench_merkle_ledger.py [--iterations 1000] [--out <path>]
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.ledger.merkle import (  # noqa: E402
    ExecutionMerkleDAG,
    verify_inclusion_proof,
)
from smartscript_depot.ledger.store import MerkleLedgerStore  # noqa: E402

SCHEMA_VERSION = "ssdepot_merkle_ledger_bench.v1"
MEMO_TARGET_US = 100.0


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute percentile via linear interpolation on a non-empty sorted list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def _round_metric(value: float, digits: int = 3) -> float:
    return round(value, digits)


def _bench_merkle_dag_append_and_proof(iterations: int) -> dict[str, Any]:
    """Benchmark Merkle DAG append throughput and 64-step inclusion proof build+verify."""
    # Phase A: Measure pure append throughput into a fresh ExecutionMerkleDAG.
    append_dag = ExecutionMerkleDAG(run_id="bench-merkle-dag-append-001")
    append_samples_us: list[float] = []

    append_wall_start = time.perf_counter()
    for idx in range(iterations):
        t0 = time.perf_counter()
        append_dag.append_step(
            step_id=f"step_{idx}",
            input_data={"idx": idx, "payload": f"input-{idx}"},
            op_spec={"op": "transform", "version": "1.0"},
            effect_row=("read_only",),
            output_data={"idx": idx, "result": idx * 2},
            latency_ms=0.05,
            cost_usd=0.0001,
        )
        t1 = time.perf_counter()
        append_samples_us.append((t1 - t0) * 1_000_000.0)
    append_total_s = time.perf_counter() - append_wall_start

    append_samples_us.sort()
    append_ops_per_sec = (iterations / append_total_s) if append_total_s > 0 else 0.0

    # Phase B: Build a representative 64-step DAG and time inclusion proof build + verify.
    proof_tree_size = 64
    proof_dag = ExecutionMerkleDAG(run_id="bench-merkle-dag-proof-001")
    for idx in range(proof_tree_size):
        proof_dag.append_step(
            step_id=f"proof_step_{idx}",
            input_data={"idx": idx, "payload": f"proof-input-{idx}"},
            op_spec={"op": "transform", "version": "1.0"},
            effect_row=("read_only",),
            output_data={"idx": idx, "result": idx * 2},
            latency_ms=0.05,
            cost_usd=0.0001,
        )
    expected_root = proof_dag.root_hash

    proof_samples_us: list[float] = []
    all_verified = True
    proof_wall_start = time.perf_counter()
    for idx in range(iterations):
        target_idx = idx % proof_tree_size
        t0 = time.perf_counter()
        proof = proof_dag.build_inclusion_proof(target_idx)
        verified = verify_inclusion_proof(proof, expected_root=expected_root)
        t1 = time.perf_counter()
        if not verified:
            all_verified = False
        proof_samples_us.append((t1 - t0) * 1_000_000.0)
    proof_total_s = time.perf_counter() - proof_wall_start

    proof_samples_us.sort()
    proof_ops_per_sec = (iterations / proof_total_s) if proof_total_s > 0 else 0.0

    return {
        "status": "ok",
        "count": iterations,
        "ops_per_sec": _round_metric(append_ops_per_sec, 2),
        "append_ops_per_sec": _round_metric(append_ops_per_sec, 2),
        "append_p50_us": _round_metric(_percentile(append_samples_us, 50.0)),
        "append_p95_us": _round_metric(_percentile(append_samples_us, 95.0)),
        "append_p99_us": _round_metric(_percentile(append_samples_us, 99.0)),
        "proof_tree_size": proof_tree_size,
        "proof_ops_per_sec": _round_metric(proof_ops_per_sec, 2),
        "p50_us": _round_metric(_percentile(proof_samples_us, 50.0)),
        "p95_us": _round_metric(_percentile(proof_samples_us, 95.0)),
        "p99_us": _round_metric(_percentile(proof_samples_us, 99.0)),
        "all_verified": all_verified,
    }


def _bench_memoization_lookup_latency(iterations: int) -> dict[str, Any]:
    """Benchmark read-only memoization lookup latency in SQLite WAL (warm & cold)."""
    with tempfile.TemporaryDirectory(prefix="ssdepot_merkle_bench_") as tmp_dir:
        db_path = Path(tmp_dir) / "ledger.sqlite3"
        dag = ExecutionMerkleDAG(run_id="bench-memo-run-001")
        step_inputs: dict[int, Any] = {}
        step_outputs: dict[int, Any] = {}
        lookup_keys: list[tuple[str, str]] = []

        seed_steps = min(max(iterations, 16), 256)
        for idx in range(seed_steps):
            inp = {"query_id": idx, "text": f"memo-input-{idx}"}
            out = {"query_id": idx, "answer": f"memo-output-{idx}", "score": 0.99}
            node = dag.append_step(
                step_id=f"memo_step_{idx}",
                input_data=inp,
                op_spec={"op": "read_only_eval", "stage": "S0"},
                effect_row=("read_only",),
                output_data=out,
                latency_ms=2.5,
                cost_usd=0.0005,
            )
            step_inputs[idx] = inp
            step_outputs[idx] = out
            lookup_keys.append((node.op_hash, node.input_hash))

        with MerkleLedgerStore(db_path=db_path, enable_hot_cache=True) as store:
            journal_mode = store.journal_mode
            store.put_run(
                dag,
                script_id="bench/merkle-memo",
                step_inputs=step_inputs,
                step_outputs=step_outputs,
            )

            # Warmup single lookup for both paths.
            op0, inp0 = lookup_keys[0]
            _ = store.lookup_memo(
                op0,
                inp0,
                effect_row=("read_only",),
                bypass_hot_cache=False,
            )
            _ = store.lookup_memo(
                op0,
                inp0,
                effect_row=("read_only",),
                bypass_hot_cache=True,
            )

            warm_samples_us: list[float] = []
            warm_hits = 0
            for idx in range(iterations):
                op_hash, input_hash = lookup_keys[idx % seed_steps]
                t0 = time.perf_counter()
                hit = store.lookup_memo(
                    op_hash,
                    input_hash,
                    effect_row=("read_only",),
                    bypass_hot_cache=False,
                )
                t1 = time.perf_counter()
                if hit is not None:
                    warm_hits += 1
                warm_samples_us.append((t1 - t0) * 1_000_000.0)

            cold_samples_us: list[float] = []
            cold_hits = 0
            for idx in range(iterations):
                op_hash, input_hash = lookup_keys[idx % seed_steps]
                t0 = time.perf_counter()
                hit = store.lookup_memo(
                    op_hash,
                    input_hash,
                    effect_row=("read_only",),
                    bypass_hot_cache=True,
                )
                t1 = time.perf_counter()
                if hit is not None:
                    cold_hits += 1
                cold_samples_us.append((t1 - t0) * 1_000_000.0)

    warm_samples_us.sort()
    cold_samples_us.sort()
    warm_p50 = _percentile(warm_samples_us, 50.0)
    warm_p95 = _percentile(warm_samples_us, 95.0)
    warm_p99 = _percentile(warm_samples_us, 99.0)
    cold_p50 = _percentile(cold_samples_us, 50.0)
    cold_p95 = _percentile(cold_samples_us, 95.0)
    cold_p99 = _percentile(cold_samples_us, 99.0)

    return {
        "status": "ok",
        "count": iterations,
        "journal_mode": journal_mode,
        "warm_hits": warm_hits,
        "cold_hits": cold_hits,
        "warm_hot_cache_p50_us": _round_metric(warm_p50),
        "warm_hot_cache_p95_us": _round_metric(warm_p95),
        "warm_hot_cache_p99_us": _round_metric(warm_p99),
        "cold_sqlite_wal_p50_us": _round_metric(cold_p50),
        "cold_sqlite_wal_p95_us": _round_metric(cold_p95),
        "cold_sqlite_wal_p99_us": _round_metric(cold_p99),
        "target_us": MEMO_TARGET_US,
        "within_100us_target": warm_p95 <= MEMO_TARGET_US,
        "cold_within_100us_target": cold_p95 <= MEMO_TARGET_US,
    }


def _bench_time_travel_fork_speedup() -> dict[str, Any]:
    """Benchmark 10-step pipeline forked at step 8: full replay vs Merkle prefix reuse."""
    try:
        replay_mod = importlib.import_module("smartscript_depot.ledger.replay")
    except ImportError:
        return {"status": "skipped_module_not_present"}

    engine_cls = getattr(replay_mod, "TimeTravelReplayEngine", None)
    step_spec_cls = getattr(replay_mod, "ReplayStepSpec", None)
    if engine_cls is None or step_spec_cls is None:
        return {"status": "skipped_module_not_present"}

    num_steps = 10
    fork_step_index = 8
    step_sleep_s = 0.025
    step_cost_usd = 0.0025

    def _make_step_fn(step_idx: int) -> Any:
        def _fn(payload: Any) -> dict[str, Any]:
            time.sleep(step_sleep_s)
            acc = payload.get("value", 0) if isinstance(payload, dict) else 0
            return {
                "step": step_idx,
                "value": acc + step_idx + 1,
                "tag": f"s{step_idx}",
            }

        return _fn

    steps = [
        step_spec_cls(
            step_id=f"stage_{idx}",
            fn=_make_step_fn(idx),
            op_id=f"pipeline_stage_{idx}",
            op_expr={"op": "pipeline_stage", "stage": idx},
            effect_row=("read_only",),
            cost_usd=step_cost_usd,
        )
        for idx in range(num_steps)
    ]

    warmup_steps = [
        step_spec_cls(
            step_id="warmup_0",
            fn=lambda payload: {"warm": True, "value": payload.get("value", 0) if isinstance(payload, dict) else 0},
            op_id="pipeline_warmup_0",
            op_expr={"op": "pipeline_warmup", "stage": 0},
            effect_row=("read_only",),
            cost_usd=0.0,
        )
    ]

    with tempfile.TemporaryDirectory(prefix="ssdepot_replay_bench_") as tmp_dir:
        db_path = Path(tmp_dir) / "replay.sqlite3"
        with MerkleLedgerStore(db_path=db_path, enable_hot_cache=True) as store:
            engine = engine_cls(store)

            # Warmup SQLite schema/WAL page cache so first timed run is not skewed.
            engine.record_run(
                warmup_steps,
                {"value": 0},
                script_id="bench/time-travel-warmup",
                run_id="bench-warmup-0",
                use_memo=False,
            )

            # Baseline full 10-step execution.
            t_full_start = time.perf_counter()
            base_result = engine.record_run(
                steps,
                {"value": 0},
                script_id="bench/time-travel-10step",
                run_id="bench-base-10step",
                use_memo=False,
            )
            full_replay_ms = (time.perf_counter() - t_full_start) * 1000.0

            # Counterfactual fork at step 8 (reuses steps 0..7, re-executes steps 8..9).
            t_fork_start = time.perf_counter()
            _cf_run, diff_receipt = engine.fork_and_replay(
                base_result.run_id,
                fork_step_index,
                steps,
                counterfactual_input={"step": 7, "value": 999, "tag": "counterfactual"},
                new_run_id="bench-fork-step8",
                use_memo=False,
            )
            time_travel_ms = (time.perf_counter() - t_fork_start) * 1000.0

    steps_reused = len(diff_receipt.reused_step_indices)
    steps_reexecuted = len(diff_receipt.reexecuted_step_indices)
    cost_saved_usd = float(diff_receipt.cost_saved_usd)
    speedup_x = (full_replay_ms / time_travel_ms) if time_travel_ms > 0 else 0.0

    return {
        "status": "ok",
        "pipeline_steps": num_steps,
        "fork_step_index": fork_step_index,
        "full_replay_ms": _round_metric(full_replay_ms),
        "time_travel_ms": _round_metric(time_travel_ms),
        "speedup_x": _round_metric(speedup_x),
        "steps_reused": steps_reused,
        "steps_reexecuted": steps_reexecuted,
        "cost_saved_usd": round(cost_saved_usd, 6),
    }


def run_benchmarks(iterations: int = 1000) -> dict[str, Any]:
    """Execute the full v0.3.0 Merkle Ledger benchmark suite and return a receipt."""
    n = int(iterations)
    if n < 1:
        raise ValueError(f"iterations must be >= 1, got {n}")

    return {
        "schema_version": SCHEMA_VERSION,
        "iterations": n,
        "benchmarks": {
            "merkle_dag_append_and_proof": _bench_merkle_dag_append_and_proof(n),
            "memoization_lookup_latency": _bench_memoization_lookup_latency(n),
            "time_travel_fork_speedup": _bench_time_travel_fork_speedup(),
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run SmartScript Depot v0.3.0 Merkle Ledger benchmark suite "
            "and emit a structured JSON receipt."
        )
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=1000,
        help="Number of iterations for micro-benchmarks (default: 1000).",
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

    receipt = run_benchmarks(iterations=args.iterations)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
