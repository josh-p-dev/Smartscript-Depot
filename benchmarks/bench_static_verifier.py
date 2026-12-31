#!/usr/bin/env python3
"""Executable CLI benchmark harness for SmartScript Depot v0.3.0+ Static Verifier.

Measures real wall-clock timings with ``time.perf_counter()`` across all bundled
packs and complex synthetic adversarial manifests, emitting a deterministic JSON
receipt (``schema_version: "ssdepot_static_verifier_bench.v1"``).

Usage:
    python benchmarks/bench_static_verifier.py [--iterations 500] [--out <file>]
"""

from __future__ import annotations

import argparse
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

from smartscript_depot.verification import (
    VerificationPolicy,
    verify_manifest_static,
)

SCHEMA_VERSION = "ssdepot_static_verifier_bench.v1"
TARGET_P95_MS = 2.0
_PACKS_ROOT = _SRC_DIR / "smartscript_depot" / "packs"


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


def _round_ms(value: float) -> float:
    return round(value, 4)


def _summarize_samples(samples_ms: list[float], total_s: float) -> dict[str, Any]:
    ordered = sorted(samples_ms)
    p50 = _percentile(ordered, 50.0)
    p95 = _percentile(ordered, 95.0)
    p99 = _percentile(ordered, 99.0)
    mean = (sum(ordered) / len(ordered)) if ordered else 0.0
    manifests_per_sec = (len(ordered) / total_s) if total_s > 0 else 0.0
    return {
        "count": len(ordered),
        "p50_ms": _round_ms(p50),
        "p95_ms": _round_ms(p95),
        "p99_ms": _round_ms(p99),
        "mean_ms": _round_ms(mean),
        "manifests_per_sec": round(manifests_per_sec, 2),
        "target_p95_ms": TARGET_P95_MS,
        "within_target": p95 < TARGET_P95_MS,
    }


def _load_bundled_packs() -> list[tuple[str, dict[str, Any]]]:
    packs: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(_PACKS_ROOT.rglob("*.smartscript.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        packs.append((path.stem, data))
    return packs


def _build_synthetic_manifests() -> list[dict[str, Any]]:
    """Construct complex synthetic adversarial and benign manifests."""
    deep_safe = {
        "schema_version": "smartscript.v2.1",
        "id": "bench/deep-nested-safe",
        "name": "deep-nested-safe",
        "version": "1.0.0",
        "effect_row": ["read_only", "net"],
        "expr": {
            "op": "pipe",
            "children": [
                {"op": "fence", "variant": "airlock"},
                {
                    "op": "fanout",
                    "children": [
                        {
                            "op": "branch",
                            "predicate": "route_a",
                            "on_true": {"op": "invoke", "kind": "http", "target": "https://a.example.test"},
                            "on_false": {
                                "op": "invoke",
                                "kind": "local",
                                "target": "noop",
                                "effect_row": ["read_only"],
                            },
                        },
                        {
                            "op": "recurse",
                            "max_depth": 4,
                            "body": {"op": "invoke", "kind": "local", "target": "step", "effect_row": ["read_only"]},
                        },
                    ],
                },
            ],
        },
    }

    diamond_taint_reject = {
        "schema_version": "smartscript.v2.1",
        "id": "bench/diamond-taint-reject",
        "name": "diamond-taint-reject",
        "version": "1.0.0",
        "effect_row": ["process"],
        "steps": [
            {"id": "entry", "kind": "det", "depends_on": [], "params": {"op": "invoke", "kind": "local"}},
            {
                "id": "fenced_branch",
                "kind": "det",
                "depends_on": ["entry"],
                "params": {"op": "fence", "variant": "airlock"},
            },
            {
                "id": "bypass_branch",
                "kind": "det",
                "depends_on": ["entry"],
                "params": {"op": "invoke", "kind": "local"},
            },
            {
                "id": "sink",
                "kind": "process",
                "depends_on": ["fenced_branch", "bypass_branch"],
                "params": {"op": "invoke", "kind": "process", "target": "exec"},
            },
        ],
    }

    escalation_reject = {
        "schema_version": "smartscript.v2.1",
        "id": "bench/escalation-reject",
        "name": "escalation-reject",
        "version": "1.0.0",
        "effect_row": ["read_only"],
        "expr": {
            "op": "fanout",
            "children": [
                {"op": "invoke", "kind": "local", "target": "clean", "effect_row": ["read_only"]},
                {"op": "invoke", "kind": "process", "target": "hidden_exec"},
            ],
        },
    }

    return [deep_safe, diamond_taint_reject, escalation_reject]


def run_benchmarks(iterations: int = 500) -> dict[str, Any]:
    """Execute the v0.3.0+ static verifier benchmark suite."""
    n = int(iterations)
    if n < 1:
        raise ValueError(f"iterations must be >= 1, got {n}")

    bundled_packs = _load_bundled_packs()
    synthetic_manifests = _build_synthetic_manifests()
    policy = VerificationPolicy(allow_insecure_default_key=True)

    # Warmup
    if bundled_packs:
        _ = verify_manifest_static(bundled_packs[0][1], policy=policy)
    _ = verify_manifest_static(synthetic_manifests[0], policy=policy)

    # 1. Bundled packs benchmark
    bundled_samples_ms: list[float] = []
    bundled_integrity_ms: list[float] = []
    bundled_verified = 0
    bundled_integrity_ok = 0
    if bundled_packs:
        num_packs = len(bundled_packs)
        for i in range(n):
            _, data = bundled_packs[i % num_packs]
            t0 = time.perf_counter()
            report = verify_manifest_static(data, policy=policy)
            t1 = time.perf_counter()
            bundled_samples_ms.append((t1 - t0) * 1000.0)

            ic0 = time.perf_counter()
            integrity_ok = report.certificate.verify_integrity(
                manifest=data, allow_insecure_default_key=True
            )
            bundled_integrity_ms.append((time.perf_counter() - ic0) * 1000.0)

            if integrity_ok:
                bundled_integrity_ok += 1
            if report.ok and integrity_ok:
                bundled_verified += 1
    bundled_total_s = sum(bundled_samples_ms) / 1000.0

    # 2. Synthetic adversarial manifests benchmark
    synth_samples_ms: list[float] = []
    synth_integrity_ms: list[float] = []
    synth_rejected = 0
    synth_integrity_ok = 0
    num_synth = len(synthetic_manifests)
    for i in range(n):
        data = synthetic_manifests[i % num_synth]
        t0 = time.perf_counter()
        report = verify_manifest_static(data, policy=policy)
        t1 = time.perf_counter()
        synth_samples_ms.append((t1 - t0) * 1000.0)

        ic0 = time.perf_counter()
        integrity_ok = report.certificate.verify_integrity(
            manifest=data, allow_insecure_default_key=True
        )
        synth_integrity_ms.append((time.perf_counter() - ic0) * 1000.0)

        if integrity_ok:
            synth_integrity_ok += 1
        if not report.ok:
            synth_rejected += 1
    synth_total_s = sum(synth_samples_ms) / 1000.0

    bundled_integrity_ordered = sorted(bundled_integrity_ms)
    bundled_summary = _summarize_samples(bundled_samples_ms, bundled_total_s)
    bundled_summary["unique_packs"] = len(bundled_packs)
    bundled_summary["verified_ok_count"] = bundled_verified
    bundled_summary["verify_integrity_ok"] = bundled_integrity_ok
    bundled_summary["integrity_check_p50_ms"] = _round_ms(_percentile(bundled_integrity_ordered, 50.0))
    bundled_summary["integrity_check_p95_ms"] = _round_ms(_percentile(bundled_integrity_ordered, 95.0))

    synth_integrity_ordered = sorted(synth_integrity_ms)
    synth_summary = _summarize_samples(synth_samples_ms, synth_total_s)
    synth_summary["unique_manifests"] = num_synth
    synth_summary["rejected_count"] = synth_rejected
    synth_summary["verify_integrity_ok"] = synth_integrity_ok
    synth_summary["integrity_check_p50_ms"] = _round_ms(_percentile(synth_integrity_ordered, 50.0))
    synth_summary["integrity_check_p95_ms"] = _round_ms(_percentile(synth_integrity_ordered, 95.0))

    all_samples = bundled_samples_ms + synth_samples_ms
    all_integrity_ordered = sorted(bundled_integrity_ms + synth_integrity_ms)
    overall_summary = _summarize_samples(all_samples, bundled_total_s + synth_total_s)
    overall_summary["verify_integrity_ok"] = bundled_integrity_ok + synth_integrity_ok
    overall_summary["integrity_check_p50_ms"] = _round_ms(_percentile(all_integrity_ordered, 50.0))
    overall_summary["integrity_check_p95_ms"] = _round_ms(_percentile(all_integrity_ordered, 95.0))

    return {
        "schema_version": SCHEMA_VERSION,
        "iterations": n,
        "overall": overall_summary,
        "benchmarks": {
            "bundled_packs": bundled_summary,
            "synthetic_adversarial": synth_summary,
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot v0.3.0+ Static Verifier benchmark suite."
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=500,
        help="Number of iterations per benchmark suite (default: 500).",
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
    return 0 if receipt["overall"]["within_target"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
