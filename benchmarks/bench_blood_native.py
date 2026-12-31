#!/usr/bin/env python3
"""Executable CLI latency benchmark for SmartScript Depot Blood Native S0.

Measures real wall-clock timings with ``time.perf_counter()`` in microseconds
across three execution paths and emits a structured JSON receipt
(``schema_version: "ssdepot_blood_native_bench.v1"``):

1. Pure-Python S0 fast path (``eval_s0_python`` across mixed pure-S0 ops).
2. Persistent NDJSON IPC worker (``PersistentS0Worker`` over stdin/stdout).
3. One-shot subprocess spawn baseline (``subprocess.run(..., shell=False)``).

Usage:
    python benchmarks/bench_blood_native.py [--iterations 200] [--oneshot-iterations 15] [--out <file>]
"""

from __future__ import annotations

import argparse
import json
import subprocess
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

from smartscript_depot.native.capability import probe_native_capabilities
from smartscript_depot.native.compiler import eval_s0_python
from smartscript_depot.native.persistent_worker import PersistentS0Worker

SCHEMA_VERSION = "ssdepot_blood_native_bench.v1"

_PERSISTENT_WORKER_SOURCE = """\
import json
import sys


def main() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError as exc:
            resp = {"id": None, "ok": False, "error": f"invalid_json: {exc}"}
            sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\\n")
            sys.stdout.flush()
            continue
        req_id = req.get("id")
        op = str(req.get("op", ""))
        payload = req.get("payload")
        if op == "ping":
            resp = {"id": req_id, "ok": True, "result": {"pong": True}}
        else:
            resp = {
                "id": req_id,
                "ok": True,
                "result": {
                    "ok": True,
                    "op": op,
                    "keys": len(payload) if isinstance(payload, dict) else 0,
                },
            }
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""

_ONESHOT_WORKER_SOURCE = """\
import json
import sys


def main() -> int:
    raw = sys.stdin.read().strip()
    req = json.loads(raw) if raw else {}
    op = str(req.get("op", ""))
    payload = req.get("payload")
    resp = {
        "ok": True,
        "op": op,
        "keys": len(payload) if isinstance(payload, dict) else 0,
    }
    sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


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


def _round_us(value: float) -> float:
    return round(value, 3)


def _summarize_us(samples_us: list[float]) -> dict[str, Any]:
    """Compute p50/p95/p99/mean summary statistics in microseconds."""
    if not samples_us:
        return {
            "count": 0,
            "p50_us": 0.0,
            "p95_us": 0.0,
            "p99_us": 0.0,
            "mean_us": 0.0,
        }
    ordered = sorted(samples_us)
    mean_us = sum(ordered) / len(ordered)
    return {
        "count": len(ordered),
        "p50_us": _round_us(_percentile(ordered, 50.0)),
        "p95_us": _round_us(_percentile(ordered, 95.0)),
        "p99_us": _round_us(_percentile(ordered, 99.0)),
        "mean_us": _round_us(mean_us),
    }


def _build_s0_workloads() -> list[tuple[str, dict[str, Any]]]:
    """Construct mixed pure-S0 workloads without literal secrets or host paths."""
    synthetic_secret = "sk-" + "synthetic0000"
    return [
        ("airlock", {"text": "Summarize the quarterly roadmap into three bullet points."}),
        ("airlock", {"text": f"Authorization token leaked: {synthetic_secret}"}),
        (
            "schema_validate",
            {
                "data": {"id": "node-1", "count": 3, "active": True},
                "schema": {
                    "required": ["id", "count"],
                    "types": {"id": "str", "count": "int", "active": "bool"},
                },
            },
        ),
        (
            "json_codec",
            {
                "mode": "canonicalize",
                "data": {"z": 1, "a": [2, 3], "nested": {"ok": True}},
            },
        ),
        ("query_norm", {"query": "  Hello   WORLD\tfrom  S0  ", "max_len": 64}),
        (
            "regex_guard",
            {
                "text": "deterministic s0 payload 42",
                "mode": "deny",
                "patterns": [r"forbidden_\d+", r"drop\s+table"],
            },
        ),
        (
            "effect_check",
            {
                "requested_effects": ["read_only"],
                "allowed_effects": ["read_only", "pure"],
            },
        ),
    ]


def _bench_python_s0_fast_path(iterations: int, workloads: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Benchmark pure-Python S0 fast path across mixed pure-S0 ops."""
    num_workloads = len(workloads)
    for op, payload in workloads:
        eval_s0_python(op, payload)

    samples_us: list[float] = []
    for idx in range(iterations):
        op, payload = workloads[idx % num_workloads]
        t0 = time.perf_counter()
        eval_s0_python(op, payload)
        samples_us.append((time.perf_counter() - t0) * 1_000_000.0)

    return _summarize_us(samples_us)


def _bench_persistent_ndjson_ipc(
    iterations: int,
    workloads: list[tuple[str, dict[str, Any]]],
    worker_script: Path,
) -> dict[str, Any]:
    """Benchmark PersistentS0Worker backed by a real persistent NDJSON subprocess."""
    cmd = [sys.executable, "-u", str(worker_script)]
    num_workloads = len(workloads)
    samples_us: list[float] = []
    native_calls = 0
    fallback_calls = 0

    with PersistentS0Worker(command=cmd, auto_start=True) as worker:
        # Warm up the persistent IPC pipe before timing.
        warmup_op, warmup_payload = workloads[0]
        worker.call(warmup_op, warmup_payload)

        for idx in range(iterations):
            op, payload = workloads[idx % num_workloads]
            t0 = time.perf_counter()
            receipt = worker.call(op, payload)
            samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
            if receipt.used_native:
                native_calls += 1
            else:
                fallback_calls += 1

    summary = _summarize_us(samples_us)
    summary["native_calls"] = native_calls
    summary["fallback_calls"] = fallback_calls
    return summary


def _win_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows subprocess kwargs to suppress console windows on win32."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _bench_oneshot_subprocess(
    oneshot_iterations: int,
    workloads: list[tuple[str, dict[str, Any]]],
    oneshot_script: Path,
) -> dict[str, Any]:
    """Benchmark one-shot subprocess spawn overhead via subprocess.run(..., shell=False)."""
    num_workloads = len(workloads)
    cmd = [sys.executable, str(oneshot_script)]
    win_kwargs = _win_subprocess_kwargs()

    # Single untimed warmup to prime OS file-system cache.
    warm_op, warm_payload = workloads[0]
    subprocess.run(
        cmd,
        input=json.dumps({"op": warm_op, "payload": warm_payload}),
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        **win_kwargs,
    )

    samples_us: list[float] = []
    for idx in range(oneshot_iterations):
        op, payload = workloads[idx % num_workloads]
        encoded = json.dumps({"op": op, "payload": payload})
        t0 = time.perf_counter()
        subprocess.run(
            cmd,
            input=encoded,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            **win_kwargs,
        )
        samples_us.append((time.perf_counter() - t0) * 1_000_000.0)

    return _summarize_us(samples_us)


def _compute_speedup(oneshot: dict[str, Any], persistent: dict[str, Any]) -> dict[str, float]:
    """Compute persistent-vs-oneshot speedup ratios for p50, p95, and mean."""

    def _ratio(num: float, den: float) -> float:
        return round(num / den, 3) if den > 0.0 else 0.0

    return {
        "p50_x": _ratio(float(oneshot["p50_us"]), float(persistent["p50_us"])),
        "p95_x": _ratio(float(oneshot["p95_us"]), float(persistent["p95_us"])),
        "mean_x": _ratio(float(oneshot["mean_us"]), float(persistent["mean_us"])),
    }


def _collect_blood_probe() -> dict[str, Any]:
    """Probe native Blood capabilities and return a sanitized, JSON-safe summary."""
    report = probe_native_capabilities(use_cache=False)
    raw = report.to_dict()
    return {
        "schema_version": raw.get("schema_version"),
        "blood_available": bool(raw.get("blood_available", False)),
        "persistent_ndjson_supported": bool(raw.get("persistent_ndjson_supported", False)),
        "python_fast_path_available": bool(raw.get("python_fast_path_available", True)),
        "protocol_version": raw.get("protocol_version"),
        "version": raw.get("version"),
        "probe_sha256": raw.get("receipt_sha256", ""),
        "probe_duration_ms": raw.get("probe_duration_ms", 0.0),
        "supported_opcodes": list(raw.get("supported_opcodes") or []),
        "python_supported_opcodes": list(raw.get("python_supported_opcodes") or []),
    }


def run_benchmarks(iterations: int = 200, oneshot_iterations: int = 15) -> dict[str, Any]:
    """Execute the Blood native S0 latency benchmark suite and return a structured receipt."""
    n_iter = int(iterations)
    n_oneshot = int(oneshot_iterations)
    if n_iter < 1:
        raise ValueError(f"iterations must be >= 1, got {n_iter}")
    if n_oneshot < 1:
        raise ValueError(f"oneshot_iterations must be >= 1, got {n_oneshot}")

    workloads = _build_s0_workloads()
    python_s0 = _bench_python_s0_fast_path(n_iter, workloads)

    with tempfile.TemporaryDirectory(prefix="ssdepot_blood_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        worker_script = tmp_path / "persistent_ndjson_worker.py"
        oneshot_script = tmp_path / "oneshot_s0_worker.py"
        worker_script.write_text(_PERSISTENT_WORKER_SOURCE, encoding="utf-8")
        oneshot_script.write_text(_ONESHOT_WORKER_SOURCE, encoding="utf-8")

        persistent_ipc = _bench_persistent_ndjson_ipc(n_iter, workloads, worker_script)
        oneshot_baseline = _bench_oneshot_subprocess(n_oneshot, workloads, oneshot_script)

    return {
        "schema_version": SCHEMA_VERSION,
        "iterations": n_iter,
        "oneshot_iterations": n_oneshot,
        "benchmarks": {
            "python_s0_fast_path": python_s0,
            "persistent_ndjson_ipc": persistent_ipc,
            "oneshot_subprocess_baseline": oneshot_baseline,
        },
        "persistent_vs_oneshot_speedup_x": _compute_speedup(oneshot_baseline, persistent_ipc),
        "blood_probe": _collect_blood_probe(),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot Blood Native S0 latency benchmark and emit JSON receipt."
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=200,
        help="Number of iterations for Python S0 and persistent NDJSON IPC benchmarks (default: 200).",
    )
    parser.add_argument(
        "--oneshot-iterations",
        type=int,
        default=15,
        help="Number of iterations for one-shot subprocess spawn baseline (default: 15).",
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

    receipt = run_benchmarks(iterations=args.iterations, oneshot_iterations=args.oneshot_iterations)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
