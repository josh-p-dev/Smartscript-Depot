"""Wall-clock benchmark suite for v0.3.0 conformal + E-value drift-monitored gating.

Usage:
    python benchmarks/bench_conformal_evalue.py [--out <path>]
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly as a script
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.calibration import (  # noqa: E402
    ConformalGateComb,
    EValueDriftMonitor,
    OnlineAdaptiveConformalCalibrator,
    SplitConformalCalibrator,
)
from smartscript_depot.calibration.conformal import DtACICalibrator  # noqa: E402
from smartscript_depot.core.algebra import ExecContext  # noqa: E402


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * (len(sorted_values) - 1)))))
    return sorted_values[idx]


def bench_gate_latency(*, n_evals: int = 2000, seed: int = 20260301) -> dict[str, Any]:
    rng = random.Random(seed)
    initial_scores = [rng.uniform(0.01, 0.25) for _ in range(100)]
    gate = ConformalGateComb(alpha=0.10, initial_scores=initial_scores, min_calibration=10)
    probs = [rng.uniform(0.01, 0.99) for _ in range(n_evals)]

    # Warmup
    for p in probs[:50]:
        gate({"p_hat": p}, ExecContext())

    latencies_us: list[float] = []
    t_start_all = time.perf_counter()
    for p in probs:
        ctx = ExecContext()
        t0 = time.perf_counter()
        gate({"p_hat": p}, ctx)
        latencies_us.append((time.perf_counter() - t0) * 1_000_000.0)
    total_s = time.perf_counter() - t_start_all

    latencies_us.sort()
    return {
        "n_evals": n_evals,
        "p50_us": round(_percentile(latencies_us, 50.0), 3),
        "p95_us": round(_percentile(latencies_us, 95.0), 3),
        "p99_us": round(_percentile(latencies_us, 99.0), 3),
        "mean_us": round(statistics.fmean(latencies_us), 3),
        "ops_per_sec": round(n_evals / total_s, 2) if total_s > 0 else 0.0,
    }


def bench_coverage_vs_shift(
    *,
    shifts: list[float] | None = None,
    alpha: float = 0.10,
    n_pre: int = 150,
    n_post: int = 350,
    seed: int = 20260302,
) -> list[dict[str, Any]]:
    shift_list = shifts if shifts is not None else [0.0, 0.10, 0.20, 0.30, 0.40]
    results: list[dict[str, Any]] = []

    for idx, shift in enumerate(shift_list):
        rng = random.Random(seed + idx)
        pre_data = []
        for _ in range(n_pre):
            p_true = rng.uniform(0.05, 0.20) if rng.random() < 0.5 else rng.uniform(0.80, 0.95)
            y = 1 if rng.random() < p_true else 0
            pre_data.append((p_true, y))

        post_data = []
        for _ in range(n_post):
            if shift == 0.0:
                p_true = rng.uniform(0.05, 0.20) if rng.random() < 0.5 else rng.uniform(0.80, 0.95)
            else:
                p_true = rng.uniform(0.45, max(0.50, 0.95 - shift))
            y = 1 if rng.random() < p_true else 0
            p_hat = min(0.99, p_true + shift)
            post_data.append((p_hat, y))

        static_cal = SplitConformalCalibrator(alpha=alpha).fit(
            [p for p, _ in pre_data],
            [y for _, y in pre_data],
        )
        aci_cal = OnlineAdaptiveConformalCalibrator(
            alpha=alpha,
            gamma=0.05,
            window_size=150,
            min_calibration=10,
        )
        dtaci_cal = DtACICalibrator(
            alpha=alpha,
            window_size=150,
            min_calibration=10,
        )
        for p, y in pre_data:
            aci_cal.update(p, y)
            dtaci_cal.update(p, y)

        aci_post_cov_flags: list[int] = []
        dtaci_post_cov_flags: list[int] = []
        for p, y in post_data:
            step = aci_cal.update(p, y)
            aci_post_cov_flags.append(1 if step["covered"] else 0)
            dtaci_step = dtaci_cal.update(p, y)
            dtaci_post_cov_flags.append(1 if dtaci_step["covered"] else 0)

        static_cov = static_cal.evaluate_coverage(
            [p for p, _ in post_data],
            [y for _, y in post_data],
        )
        aci_cov = sum(aci_post_cov_flags) / len(aci_post_cov_flags)
        aci_late_cov = sum(aci_post_cov_flags[-150:]) / 150.0
        dtaci_cov = sum(dtaci_post_cov_flags) / len(dtaci_post_cov_flags)
        dtaci_late_cov = sum(dtaci_post_cov_flags[-150:]) / 150.0

        results.append(
            {
                "shift": shift,
                "target_coverage": round(1.0 - alpha, 4),
                "static_coverage": round(static_cov, 4),
                "aci_post_coverage": round(aci_cov, 4),
                "aci_late_coverage": round(aci_late_cov, 4),
                "aci_final_alpha_t": round(aci_cal.alpha_t, 4),
                "dtaci_post_coverage": round(dtaci_cov, 4),
                "dtaci_late_coverage": round(dtaci_late_cov, 4),
                "dtaci_dominant_gamma": dtaci_cal.dominant_gamma,
            }
        )

    return results


def bench_evalue_drift(
    *,
    mu_0: float = 0.10,
    alpha: float = 0.05,
    h0_trajectories: int = 200,
    h0_steps: int = 250,
    h1_trajectories: int = 100,
    h1_steps: int = 300,
    h1_shifts: list[float] | None = None,
    seed: int = 20260303,
) -> dict[str, Any]:
    shift_list = h1_shifts if h1_shifts is not None else [0.10, 0.20, 0.30, 0.40]

    # H0 false-alarm rate
    rng_h0 = random.Random(seed)
    h0_alarms = 0
    for _ in range(h0_trajectories):
        mon = EValueDriftMonitor(mu_0=mu_0, alpha=alpha, side="upper", strategy="ons")
        for _ in range(h0_steps):
            x_t = 1.0 if rng_h0.random() < mu_0 else 0.0
            mon.update(x_t)
        if mon.drift_alarm:
            h0_alarms += 1

    # H1 detection delay across shift magnitudes
    h1_results: list[dict[str, Any]] = []
    for idx, delta in enumerate(shift_list):
        p_h1 = min(0.99, mu_0 + delta)
        rng_h1 = random.Random(seed + 100 + idx)
        delays: list[int] = []
        for _ in range(h1_trajectories):
            mon = EValueDriftMonitor(mu_0=mu_0, alpha=alpha, side="upper", strategy="ons")
            for step in range(1, h1_steps + 1):
                x_t = 1.0 if rng_h1.random() < p_h1 else 0.0
                if mon.update(x_t).drift_alarm:
                    delays.append(step)
                    break

        delays.sort()
        h1_results.append(
            {
                "shift": delta,
                "p_h1": round(p_h1, 4),
                "detection_rate": round(len(delays) / h1_trajectories, 4),
                "mean_delay": round(statistics.fmean(delays), 2) if delays else None,
                "median_delay": round(statistics.median(delays), 2) if delays else None,
                "p95_delay": round(_percentile([float(d) for d in delays], 95.0), 2)
                if delays
                else None,
            }
        )

    return {
        "h0": {
            "mu_0": mu_0,
            "alpha": alpha,
            "trajectories": h0_trajectories,
            "steps_per_trajectory": h0_steps,
            "false_alarm_rate": round(h0_alarms / h0_trajectories, 4),
        },
        "h1": h1_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark ConformalGateComb latency, ACI shift recovery, and E-value drift detection."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write JSON benchmark report.",
    )
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    report = {
        "benchmark": "v030_conformal_evalue",
        "gate_latency": bench_gate_latency(),
        "coverage_vs_shift": bench_coverage_vs_shift(),
        "evalue_drift": bench_evalue_drift(),
        "total_wall_seconds": 0.0,
    }
    report["total_wall_seconds"] = round(time.perf_counter() - t0, 3)

    payload = json.dumps(report, indent=2, sort_keys=False)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
