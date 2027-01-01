"""Repeatable 10K-pack scale benchmark and regression harness (pure stdlib)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
import tracemalloc
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.ref_resolver import StepRefResolver

DEFAULT_PACK_COUNT = 10_000
DEFAULT_RESOLVE_SAMPLES = 1_000


@dataclass(frozen=True)
class ScaleBenchmarkBudgets:
    """Latency and memory budgets for scale benchmark regression gating."""

    max_index_ms: float = 5_000.0
    max_resolve_p99_ms: float = 5.0
    max_verify_ms: float = 5_000.0
    max_peak_memory_kb: float = 131_072.0


@dataclass(frozen=True)
class ScaleBenchmarkReceipt:
    """Structured receipt emitted by :func:`run_scale_benchmark`."""

    pack_count: int
    resolve_samples: int
    index_ms: float
    resolve_p99_ms: float
    verify_ms: float
    peak_memory_kb: float
    passed: bool
    breaches: tuple[str, ...]
    timestamp_utc: str
    sha384_sample_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        data = asdict(self)
        data["breaches"] = list(self.breaches)
        return data

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize this receipt as JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)


class ScaleBenchmarkBudgetError(RuntimeError):
    """Raised when a fail-closed scale benchmark breaches one or more budgets."""

    def __init__(self, receipt: ScaleBenchmarkReceipt, message: str | None = None) -> None:
        self.receipt = receipt
        detail = message or f"Scale benchmark budget breached: {'; '.join(receipt.breaches)}"
        super().__init__(detail)


def _compute_percentile(samples: Sequence[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low_idx = math.floor(rank)
    high_idx = math.ceil(rank)
    if low_idx == high_idx:
        return ordered[low_idx]
    weight = rank - low_idx
    return ordered[low_idx] + (ordered[high_idx] - ordered[low_idx]) * weight


def _build_pack_entry(index: int) -> tuple[str, dict[str, Any], bytes]:
    namespace = f"ns-{index % 64:02d}"
    uri = f"depot://bench/{namespace}/pack-{index:05d}"
    manifest = {
        "id": f"bench.{namespace}.pack_{index:05d}",
        "uri": uri,
        "version": f"1.{index % 20}.{index % 10}",
        "tags": (f"ns:{namespace}", f"bucket:{index % 16}"),
        "gear": "s0",
    }
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return uri, manifest, payload


def _evaluate_budgets(
    *,
    index_ms: float,
    resolve_p99_ms: float,
    verify_ms: float,
    peak_memory_kb: float,
    budgets: ScaleBenchmarkBudgets,
) -> tuple[str, ...]:
    breaches: list[str] = []
    if index_ms > budgets.max_index_ms:
        breaches.append(f"index_ms={index_ms:.3f} > max_index_ms={budgets.max_index_ms:.3f}")
    if resolve_p99_ms > budgets.max_resolve_p99_ms:
        breaches.append(
            f"resolve_p99_ms={resolve_p99_ms:.6f} > max_resolve_p99_ms={budgets.max_resolve_p99_ms:.6f}"
        )
    if verify_ms > budgets.max_verify_ms:
        breaches.append(f"verify_ms={verify_ms:.3f} > max_verify_ms={budgets.max_verify_ms:.3f}")
    if peak_memory_kb > budgets.max_peak_memory_kb:
        breaches.append(
            f"peak_memory_kb={peak_memory_kb:.3f} > max_peak_memory_kb={budgets.max_peak_memory_kb:.3f}"
        )
    return tuple(breaches)


def run_scale_benchmark(
    pack_count: int = DEFAULT_PACK_COUNT,
    *,
    resolve_samples: int = DEFAULT_RESOLVE_SAMPLES,
    budgets: ScaleBenchmarkBudgets | None = None,
    fail_closed: bool = True,
) -> ScaleBenchmarkReceipt:
    """Run index build, URI resolution P99, SHA-384 verify, and peak-memory benchmarks."""
    if pack_count < 0:
        raise ValueError(f"pack_count must be >= 0, got {pack_count}")
    if resolve_samples < 0:
        raise ValueError(f"resolve_samples must be >= 0, got {resolve_samples}")

    active_budgets = budgets if budgets is not None else ScaleBenchmarkBudgets()

    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        tracemalloc.reset_peak()
    else:
        tracemalloc.start()

    try:
        # 1. Index build via StepRefResolver.index_bindings
        t_index_start = time.perf_counter()
        entries: dict[str, dict[str, Any]] = {}
        payloads: list[bytes] = []
        uris: list[str] = []
        for idx in range(pack_count):
            uri, manifest, payload = _build_pack_entry(idx)
            entries[uri] = manifest
            payloads.append(payload)
            uris.append(uri)
        resolver = StepRefResolver()
        resolver.index_bindings(entries)
        index_ms = (time.perf_counter() - t_index_start) * 1000.0

        # 2. URI/tag resolution latency P99 via StepRefResolver
        sample_uris: list[str] = []
        if uris and resolve_samples > 0:
            step = max(1, len(uris) // resolve_samples)
            for idx in range(resolve_samples):
                sample_uris.append(uris[(idx * step) % len(uris)])

        resolve_latencies_ms: list[float] = []
        for uri in sample_uris:
            t_res_start = time.perf_counter()
            resolved = resolver.resolve(uri)
            resolve_latencies_ms.append((time.perf_counter() - t_res_start) * 1000.0)
            if resolved is None:
                raise RuntimeError(f"Failed to resolve indexed benchmark URI: {uri}")

        if sample_uris:
            batch_check = resolver.resolve_batch(sample_uris[: min(8, len(sample_uris))])
            if any(value is None for value in batch_check.values()):
                raise RuntimeError("Batch resolution returned None for an indexed benchmark URI")

        resolve_p99_ms = _compute_percentile(resolve_latencies_ms, 99.0)

        # 3. SHA-384 payload verification
        t_verify_start = time.perf_counter()
        expected_digests = [hashlib.sha384(payload).hexdigest() for payload in payloads]
        rolling = hashlib.sha384()
        for payload, expected in zip(payloads, expected_digests, strict=True):
            actual = hashlib.sha384(payload).hexdigest()
            if actual != expected:
                raise RuntimeError("SHA-384 verification mismatch during scale benchmark")
            rolling.update(actual.encode("ascii"))
        verify_ms = (time.perf_counter() - t_verify_start) * 1000.0
        sha384_sample_digest = expected_digests[0] if expected_digests else rolling.hexdigest()

        # 4. Peak memory snapshot
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_memory_kb = peak_bytes / 1024.0
    finally:
        if not was_tracing:
            tracemalloc.stop()

    index_ms = round(index_ms, 3)
    resolve_p99_ms = round(resolve_p99_ms, 6)
    verify_ms = round(verify_ms, 3)
    peak_memory_kb = round(peak_memory_kb, 3)

    breaches = _evaluate_budgets(
        index_ms=index_ms,
        resolve_p99_ms=resolve_p99_ms,
        verify_ms=verify_ms,
        peak_memory_kb=peak_memory_kb,
        budgets=active_budgets,
    )
    receipt = ScaleBenchmarkReceipt(
        pack_count=pack_count,
        resolve_samples=len(sample_uris),
        index_ms=index_ms,
        resolve_p99_ms=resolve_p99_ms,
        verify_ms=verify_ms,
        peak_memory_kb=peak_memory_kb,
        passed=not breaches,
        breaches=breaches,
        timestamp_utc=datetime.now(UTC).isoformat(),
        sha384_sample_digest=sha384_sample_digest,
    )
    if breaches and fail_closed:
        raise ScaleBenchmarkBudgetError(receipt)
    return receipt


def _build_parser() -> argparse.ArgumentParser:
    defaults = ScaleBenchmarkBudgets()
    parser = argparse.ArgumentParser(
        prog="smartscript-scale-benchmark",
        description="Run the repeatable SmartScript-Depot pack scale benchmark harness.",
    )
    parser.add_argument(
        "--packs",
        type=int,
        default=DEFAULT_PACK_COUNT,
        help=f"Number of synthetic packs to index and verify (default: {DEFAULT_PACK_COUNT}).",
    )
    parser.add_argument(
        "--resolve-samples",
        type=int,
        default=DEFAULT_RESOLVE_SAMPLES,
        help=f"Number of URI resolutions to sample for P99 latency (default: {DEFAULT_RESOLVE_SAMPLES}).",
    )
    parser.add_argument(
        "--max-index-ms",
        type=float,
        default=defaults.max_index_ms,
        help="Maximum allowed index build time in milliseconds.",
    )
    parser.add_argument(
        "--max-resolve-p99-ms",
        type=float,
        default=defaults.max_resolve_p99_ms,
        help="Maximum allowed URI resolution P99 latency in milliseconds.",
    )
    parser.add_argument(
        "--max-verify-ms",
        type=float,
        default=defaults.max_verify_ms,
        help="Maximum allowed SHA-384 verification time in milliseconds.",
    )
    parser.add_argument(
        "--max-peak-memory-kb",
        type=float,
        default=defaults.max_peak_memory_kb,
        help="Maximum allowed peak traced memory in KiB.",
    )
    parser.add_argument(
        "--no-fail-closed",
        action="store_true",
        help="Exit 0 even when one or more budgets are breached.",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print the JSON receipt.",
    )
    parser.add_argument(
        "--certify",
        action="store_true",
        help="Run the end-to-end scale readiness certification suite.",
    )
    parser.add_argument(
        "--certify-profile",
        choices=("fast", "full"),
        default="fast",
        help="Certification suite profile when --certify is enabled (default: fast).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint emitting a JSON receipt and exiting non-zero on budget breach."""
    args = _build_parser().parse_args(argv)
    if args.certify:
        from smartscript_depot.benchmarks.scale_certification_suite import (
            run_scale_certification_suite,
        )

        cert_receipt = run_scale_certification_suite(
            profile=args.certify_profile,
            fail_closed=False,
        )
        print(cert_receipt.to_canonical_json(indent=2 if args.pretty else None))
        return 0 if cert_receipt.certified or args.no_fail_closed else 1
    budgets = ScaleBenchmarkBudgets(
        max_index_ms=args.max_index_ms,
        max_resolve_p99_ms=args.max_resolve_p99_ms,
        max_verify_ms=args.max_verify_ms,
        max_peak_memory_kb=args.max_peak_memory_kb,
    )
    receipt = run_scale_benchmark(
        pack_count=args.packs,
        resolve_samples=args.resolve_samples,
        budgets=budgets,
        fail_closed=False,
    )
    print(receipt.to_json(indent=2 if args.pretty else None))
    if not receipt.passed and not args.no_fail_closed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
