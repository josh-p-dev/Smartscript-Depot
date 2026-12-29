#!/usr/bin/env python3
from __future__ import annotations

import argparse
import http.client
import json
import math
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.studio.server import StudioServer  # noqa: E402


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return sorted_values[lower]
    weight = rank - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _summarize_ms(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    return {
        "p50_ms": round(_percentile(ordered, 50.0), 4),
        "p95_ms": round(_percentile(ordered, 95.0), 4),
        "p99_ms": round(_percentile(ordered, 99.0), 4),
        "mean_ms": round(statistics.fmean(ordered), 4) if ordered else 0.0,
        "min_ms": round(ordered[0], 4) if ordered else 0.0,
        "max_ms": round(ordered[-1], 4) if ordered else 0.0,
    }


def _http_call(
    port: int,
    method: str,
    path: str,
    body_bytes: bytes | None = None,
) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        headers: dict[str, str] = {}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body_bytes))
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def _sse_first_byte_ms(port: int) -> float:
    start = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    resp: http.client.HTTPResponse | None = None
    try:
        conn.request("GET", "/api/events", headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise RuntimeError(f"Expected 200 from /api/events, got {resp.status}")
        while True:
            line = resp.readline()
            if not line or line in (b"\n", b"\r\n"):
                break
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return elapsed_ms
    finally:
        if resp is not None:
            resp.close()
        conn.close()


def run_benchmark(iterations: int, warmups: int = 3) -> dict[str, Any]:
    execute_body = json.dumps({"pack_uri": "depot://bases/3gear-core", "mode": "dry_run"}).encode("utf-8")

    with StudioServer(host="127.0.0.1", port=0, heartbeat_interval_s=5.0) as server:
        port = server.port

        for _ in range(warmups):
            _http_call(port, "GET", "/api/health")
            _http_call(port, "GET", "/api/packs")
            _http_call(port, "POST", "/api/execute", execute_body)
            _sse_first_byte_ms(port)

        health_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            status = _http_call(port, "GET", "/api/health")
            elapsed = (time.perf_counter() - t0) * 1000.0
            if status != 200:
                raise RuntimeError(f"GET /api/health returned {status}")
            health_ms.append(elapsed)

        packs_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            status = _http_call(port, "GET", "/api/packs")
            elapsed = (time.perf_counter() - t0) * 1000.0
            if status != 200:
                raise RuntimeError(f"GET /api/packs returned {status}")
            packs_ms.append(elapsed)

        execute_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            status = _http_call(port, "POST", "/api/execute", execute_body)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if status != 200:
                raise RuntimeError(f"POST /api/execute returned {status}")
            execute_ms.append(elapsed)

        sse_ms: list[float] = []
        for _ in range(iterations):
            sse_ms.append(_sse_first_byte_ms(port))

    return {
        "schema_version": "ssdepot_studio_bench.v1",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "iterations": iterations,
        "warmups": warmups,
        "benchmarks": {
            "get_health": _summarize_ms(health_ms),
            "get_packs": _summarize_ms(packs_ms),
            "post_execute": _summarize_ms(execute_ms),
            "sse_first_byte": _summarize_ms(sse_ms),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark SmartScript Depot Cognitive Studio HTTP/SSE server.")
    parser.add_argument("--iterations", type=int, default=50, help="Number of measured iterations per endpoint.")
    parser.add_argument("--out", type=str, default=None, help="Optional path to write JSON benchmark receipt.")
    args = parser.parse_args(argv)

    if args.iterations < 1:
        parser.error("--iterations must be >= 1")

    receipt = run_benchmark(iterations=args.iterations)
    rendered = json.dumps(receipt, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
