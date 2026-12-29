#!/usr/bin/env python3
"""Executable CLI stress benchmark harness for SmartScript Depot async streaming runtime.

Measures real wall-clock timings with ``time.perf_counter()`` and emits a
structured JSON receipt (``schema_version: "ssdepot_async_bench_receipt.v1"``).

Usage:
    python benchmarks/bench_async_streaming.py [--tasks 600] [--iterations 200] [--out <file>]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.runtime_async import (  # noqa: E402
    AdaptiveBackpressureGovernor,
    AsyncComb,
    AsyncExecContext,
    AsyncExecutionTelemetry,
    AsyncFanOut,
    AsyncRace,
    RateLimitError,
    StreamEventV1,
)

SCHEMA_VERSION = "ssdepot_async_bench_receipt.v1"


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


def _round_metric(value: float) -> float:
    return round(value, 4)


async def _bench_fanout_throughput(tasks: int) -> dict[str, Any]:
    """Benchmark concurrent AsyncFanOut.over throughput with AdaptiveBackpressureGovernor."""
    governor = AdaptiveBackpressureGovernor()
    telemetry = AsyncExecutionTelemetry()
    ctx = AsyncExecContext(governor=governor, telemetry=telemetry)
    latencies_ms: list[float] = []

    async def _worker(item: int) -> dict[str, int]:
        t0 = time.perf_counter()
        await asyncio.sleep(0.001)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        return {"item": item}

    fanout = AsyncFanOut.over(_worker, governor=governor, node_id="bench_fanout")

    start = time.perf_counter()
    result = await fanout.arun(list(range(tasks)), ctx)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    receipt = telemetry.finalize(ok=result.ok, verdict=result.verdict)
    receipt_verified = bool(
        result.ok
        and isinstance(result.value, list)
        and len(result.value) == tasks
        and len(receipt.sha256_digest) == 64
    )

    latencies_ms.sort()
    tasks_per_sec = (tasks / (elapsed_ms / 1000.0)) if elapsed_ms > 0.0 else 0.0

    return {
        "tasks": tasks,
        "elapsed_ms": _round_metric(elapsed_ms),
        "tasks_per_sec": round(tasks_per_sec, 2),
        "inflight_high_water": governor.high_water_inflight,
        "receipt_verified": receipt_verified,
        "p50_ms": _round_metric(_percentile(latencies_ms, 50.0)),
        "p95_ms": _round_metric(_percentile(latencies_ms, 95.0)),
        "p99_ms": _round_metric(_percentile(latencies_ms, 99.0)),
    }


async def _bench_streaming_first_event_latency(iterations: int) -> dict[str, Any]:
    """Measure wall-clock latency from calling astream() to receiving the first StreamEventV1."""

    async def _unit(item: int) -> int:
        return item + 1

    comb = AsyncComb(_unit, op="bench_stream_unit", node_id="bench_stream_unit")

    # Single untimed warmup iteration.
    async for _ in comb.astream(0):
        break

    samples_us: list[float] = []
    for i in range(iterations):
        t0 = time.perf_counter()
        async for ev in comb.astream(i):
            if isinstance(ev, StreamEventV1):
                samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
                break

    samples_us.sort()
    mean_us = sum(samples_us) / len(samples_us) if samples_us else 0.0

    return {
        "iterations": iterations,
        "first_event_p50_us": _round_metric(_percentile(samples_us, 50.0)),
        "first_event_p95_us": _round_metric(_percentile(samples_us, 95.0)),
        "first_event_p99_us": _round_metric(_percentile(samples_us, 99.0)),
        "first_event_mean_us": _round_metric(mean_us),
    }


async def _bench_rate_limit_429_burst_recovery() -> dict[str, Any]:
    """Simulate a burst of HTTP 429 + Retry-After (0.02s) events followed by healthy recovery."""
    governor = AdaptiveBackpressureGovernor(min_limit=1, backoff_factor=0.5, additive_increase=1.0)
    retry_after_s = 0.02
    burst_size = 5
    recovery_tasks = 20

    # Seed governor with an initial concurrency target via simulated 429 burst.
    throttle_limits: list[float] = []
    for _ in range(burst_size):
        err = RateLimitError(retry_after=retry_after_s)
        adj = governor.on_rate_limit(err.retry_after, headers=err.headers)
        if adj.new_limit is not None:
            throttle_limits.append(adj.new_limit)

    throttle_min_limit = min(throttle_limits) if throttle_limits else float(governor.effective_limit or 1)

    # Measure recovery across cooldown + healthy recovery acquisitions.
    recovery_start = time.perf_counter()
    for _ in range(recovery_tasks):
        async with governor.acquire("bench_recovery"):
            await asyncio.sleep(0.001)
    recovery_ms = (time.perf_counter() - recovery_start) * 1000.0

    recovered_limit = governor.target_limit if governor.target_limit is not None else 0.0

    return {
        "throttle_min_limit": _round_metric(throttle_min_limit),
        "recovered_limit": _round_metric(recovered_limit),
        "recovery_ms": _round_metric(recovery_ms),
        "adjustments_count": len(governor.history),
    }


async def _bench_race_cancellation_speedup() -> dict[str, Any]:
    """Compare AsyncRace (2ms fast arm vs 80ms slow arms) against sequential baseline."""
    cancelled_tasks = 0

    async def _fast_arm(payload: Any) -> dict[str, Any]:
        await asyncio.sleep(0.002)
        return {"winner": "fast", "payload": payload}

    async def _slow_arm_a(payload: Any) -> dict[str, Any]:
        nonlocal cancelled_tasks
        try:
            await asyncio.sleep(0.080)
            return {"winner": "slow_a", "payload": payload}
        except asyncio.CancelledError:
            cancelled_tasks += 1
            raise

    async def _slow_arm_b(payload: Any) -> dict[str, Any]:
        nonlocal cancelled_tasks
        try:
            await asyncio.sleep(0.080)
            return {"winner": "slow_b", "payload": payload}
        except asyncio.CancelledError:
            cancelled_tasks += 1
            raise

    payload = {"query": "bench_race"}

    # Sequential baseline
    seq_start = time.perf_counter()
    await _slow_arm_a(payload)
    await _slow_arm_b(payload)
    await _fast_arm(payload)
    sequential_baseline_ms = (time.perf_counter() - seq_start) * 1000.0

    # Concurrent AsyncRace with cooperative cancellation of losers
    race = AsyncRace(
        {
            "fast": AsyncComb(_fast_arm, op="fast", node_id="fast"),
            "slow_a": AsyncComb(_slow_arm_a, op="slow_a", node_id="slow_a"),
            "slow_b": AsyncComb(_slow_arm_b, op="slow_b", node_id="slow_b"),
        },
        quorum=1,
        cancel_losers=True,
        node_id="bench_race",
    )

    race_start = time.perf_counter()
    await race.arun(payload)
    race_ms = (time.perf_counter() - race_start) * 1000.0

    speedup_x = (sequential_baseline_ms / race_ms) if race_ms > 0.0 else 0.0
    cancellation_saved_ms = max(0.0, sequential_baseline_ms - race_ms)

    return {
        "race_ms": _round_metric(race_ms),
        "sequential_baseline_ms": _round_metric(sequential_baseline_ms),
        "speedup_x": round(speedup_x, 3),
        "cancelled_tasks": cancelled_tasks,
        "cancellation_saved_ms": _round_metric(cancellation_saved_ms),
    }


async def run_benchmarks_async(tasks: int = 600, iterations: int = 200) -> dict[str, Any]:
    """Execute the full async streaming benchmark suite and return a structured receipt dict."""
    t = int(tasks)
    n = int(iterations)
    if t < 1:
        raise ValueError(f"tasks must be >= 1, got {t}")
    if n < 1:
        raise ValueError(f"iterations must be >= 1, got {n}")

    return {
        "schema_version": SCHEMA_VERSION,
        "tasks": t,
        "iterations": n,
        "benchmarks": {
            "fanout_throughput": await _bench_fanout_throughput(t),
            "streaming_first_event_latency": await _bench_streaming_first_event_latency(n),
            "rate_limit_429_burst_recovery": await _bench_rate_limit_429_burst_recovery(),
            "race_cancellation_speedup": await _bench_race_cancellation_speedup(),
        },
    }


def run_benchmarks(tasks: int = 600, iterations: int = 200) -> dict[str, Any]:
    """Synchronous wrapper around ``run_benchmarks_async``."""
    return asyncio.run(run_benchmarks_async(tasks=tasks, iterations=iterations))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot async streaming benchmark suite and emit JSON receipt."
    )
    parser.add_argument(
        "--tasks",
        type=int,
        default=600,
        help="Number of concurrent async tasks for fanout_throughput (default: 600).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=200,
        help="Number of iterations for streaming_first_event_latency (default: 200).",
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

    receipt = run_benchmarks(tasks=args.tasks, iterations=args.iterations)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
