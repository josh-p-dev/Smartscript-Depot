"""Cross-OS `do` router and pack discovery latency regression benchmark suite.

Pure Python 3.11+ stdlib. Measures cold and warm pack discovery latency
(``PackRegistry.list_packs()`` / ``resolve_uri()``) and ``DoRouter`` lookup
latency with percentile receipts (P50, P95, P99) and fail-closed budget gating.
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from smartscript_depot.core.registry import PackRegistry

__all__ = [
    "ROUTER_DISCOVERY_SCHEMA_VERSION",
    "DiscoveryLatencyBudgets",
    "DiscoveryLatencyReceipt",
    "main",
    "run_router_discovery_benchmark",
]

ROUTER_DISCOVERY_SCHEMA_VERSION = "router_discovery_regression.v1"


@dataclass(frozen=True)
class DiscoveryLatencyBudgets:
    """Per-phase latency budgets (in milliseconds) for regression gating."""

    cold_p50_ms: float = 2_000.0
    cold_p95_ms: float = 5_000.0
    cold_p99_ms: float = 5_000.0
    warm_p50_ms: float = 1_000.0
    warm_p95_ms: float = 2_500.0
    warm_p99_ms: float = 2_500.0
    router_p50_ms: float = 1_000.0
    router_p95_ms: float = 2_500.0
    router_p99_ms: float = 2_500.0

    def to_dict(self) -> dict[str, float]:
        """Return a JSON-serializable dictionary of configured budgets."""
        return {
            "cold_p50_ms": self.cold_p50_ms,
            "cold_p95_ms": self.cold_p95_ms,
            "cold_p99_ms": self.cold_p99_ms,
            "warm_p50_ms": self.warm_p50_ms,
            "warm_p95_ms": self.warm_p95_ms,
            "warm_p99_ms": self.warm_p99_ms,
            "router_p50_ms": self.router_p50_ms,
            "router_p95_ms": self.router_p95_ms,
            "router_p99_ms": self.router_p99_ms,
        }


@dataclass(frozen=True)
class DiscoveryLatencyReceipt:
    """Structured latency regression receipt for pack discovery and `do` routing.

    Top-level ``p50_ms``, ``p95_ms``, and ``p99_ms`` properties alias the
    steady-state warm discovery percentiles for ergonomic callers.
    """

    schema_version: str
    passed: bool
    pack_count: int
    cold_p50_ms: float
    cold_p95_ms: float
    cold_p99_ms: float
    warm_p50_ms: float
    warm_p95_ms: float
    warm_p99_ms: float
    router_p50_ms: float
    router_p95_ms: float
    router_p99_ms: float
    cold_iterations: int
    warm_iterations: int
    router_iterations: int
    budget_ms: float | None
    budgets: DiscoveryLatencyBudgets
    breaches: tuple[str, ...]
    measured_at_utc: str
    platform_tag: str

    @property
    def p50_ms(self) -> float:
        """Primary steady-state P50 discovery latency in milliseconds."""
        return self.warm_p50_ms

    @property
    def p95_ms(self) -> float:
        """Primary steady-state P95 discovery latency in milliseconds."""
        return self.warm_p95_ms

    @property
    def p99_ms(self) -> float:
        """Primary steady-state P99 discovery latency in milliseconds."""
        return self.warm_p99_ms

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "schema_version": self.schema_version,
            "passed": self.passed,
            "pack_count": self.pack_count,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "cold_p50_ms": self.cold_p50_ms,
            "cold_p95_ms": self.cold_p95_ms,
            "cold_p99_ms": self.cold_p99_ms,
            "warm_p50_ms": self.warm_p50_ms,
            "warm_p95_ms": self.warm_p95_ms,
            "warm_p99_ms": self.warm_p99_ms,
            "router_p50_ms": self.router_p50_ms,
            "router_p95_ms": self.router_p95_ms,
            "router_p99_ms": self.router_p99_ms,
            "cold_iterations": self.cold_iterations,
            "warm_iterations": self.warm_iterations,
            "router_iterations": self.router_iterations,
            "budget_ms": self.budget_ms,
            "budgets": self.budgets.to_dict(),
            "breaches": list(self.breaches),
            "measured_at_utc": self.measured_at_utc,
            "platform_tag": self.platform_tag,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize this receipt as deterministic JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)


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


def _percentiles(samples: Sequence[float]) -> tuple[float, float, float]:
    return (
        round(_compute_percentile(samples, 50.0), 6),
        round(_compute_percentile(samples, 95.0), 6),
        round(_compute_percentile(samples, 99.0), 6),
    )


def _snapshot_roots(registry: PackRegistry) -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = []
    raw_roots = getattr(registry, "_roots", {})
    for ns, paths in sorted(raw_roots.items()):
        for path in paths:
            roots.append((ns, Path(path)))
    return roots


def _make_fresh_registry(
    *,
    source_roots: Sequence[tuple[str, Path]] | None,
    include_defaults: bool,
    discover_plugins: bool,
) -> PackRegistry:
    from smartscript_depot.core.registry import PackRegistry as RegistryCls

    if source_roots is not None:
        fresh = RegistryCls(include_defaults=False, discover_plugins=False)
        for ns, root in source_roots:
            fresh.register_root(ns, root)
        if discover_plugins:
            fresh.discover_entry_points()
        return fresh
    return RegistryCls(include_defaults=include_defaults, discover_plugins=discover_plugins)


def _evaluate_budgets(
    *,
    metrics: dict[str, float],
    budgets: DiscoveryLatencyBudgets,
    budget_ms: float | None,
) -> tuple[str, ...]:
    breaches: list[str] = []
    if budget_ms is not None:
        if not math.isfinite(budget_ms) or budget_ms <= 0.0:
            breaches.append(f"invalid budget_ms={budget_ms!r}; must be finite and > 0")
            return tuple(breaches)
        for name, value in metrics.items():
            if value > budget_ms:
                breaches.append(f"{name}={value:.6f}ms > budget_ms={budget_ms:.6f}ms")
        return tuple(breaches)

    limits = budgets.to_dict()
    for name, value in metrics.items():
        limit = limits[name]
        if not math.isfinite(limit) or limit <= 0.0:
            breaches.append(f"invalid {name} budget={limit!r}; must be finite and > 0")
        elif value > limit:
            breaches.append(f"{name}={value:.6f}ms > budget={limit:.6f}ms")
    return tuple(breaches)


def run_router_discovery_benchmark(
    *,
    registry: PackRegistry | None = None,
    cold_iterations: int = 3,
    warm_iterations: int = 10,
    router_iterations: int = 10,
    budgets: DiscoveryLatencyBudgets | None = None,
    budget_ms: float | None = None,
    include_defaults: bool = True,
    discover_plugins: bool = False,
) -> DiscoveryLatencyReceipt:
    """Measure cold/warm pack discovery and `do` router lookup latency percentiles.

    Fails closed by returning a receipt with ``passed=False`` and populated
    ``breaches`` whenever any configured latency budget is exceeded or invalid.
    """
    if cold_iterations < 1:
        raise ValueError(f"cold_iterations must be >= 1, got {cold_iterations}")
    if warm_iterations < 1:
        raise ValueError(f"warm_iterations must be >= 1, got {warm_iterations}")
    if router_iterations < 1:
        raise ValueError(f"router_iterations must be >= 1, got {router_iterations}")

    from smartscript_depot.meta.do_router import DoRouter

    active_budgets = budgets if budgets is not None else DiscoveryLatencyBudgets()
    source_roots = _snapshot_roots(registry) if registry is not None else None

    cold_samples_ms: list[float] = []
    pack_count = 0
    sample_uri: str | None = None

    for _ in range(cold_iterations):
        t0 = time.perf_counter()
        cold_reg = _make_fresh_registry(
            source_roots=source_roots,
            include_defaults=include_defaults,
            discover_plugins=discover_plugins,
        )
        packs = cold_reg.list_packs()
        if packs:
            cold_reg.resolve_uri(str(packs[0]["uri"]))
        cold_samples_ms.append((time.perf_counter() - t0) * 1000.0)
        pack_count = len(packs)
        if packs and sample_uri is None:
            sample_uri = str(packs[0]["uri"])

    warm_reg = (
        registry
        if registry is not None
        else _make_fresh_registry(
            source_roots=None,
            include_defaults=include_defaults,
            discover_plugins=discover_plugins,
        )
    )
    # Prime warm discovery once before sampling.
    warm_packs = warm_reg.list_packs()
    if warm_packs and sample_uri is None:
        sample_uri = str(warm_packs[0]["uri"])
    pack_count = len(warm_packs)

    warm_samples_ms: list[float] = []
    for _ in range(warm_iterations):
        t0 = time.perf_counter()
        packs = warm_reg.list_packs()
        if sample_uri is not None:
            warm_reg.resolve_uri(sample_uri)
        warm_samples_ms.append((time.perf_counter() - t0) * 1000.0)
        pack_count = len(packs)

    # DoRouter.__init__ registers default meta/verify roots; isolate on a snapshot
    # so callers' PackRegistry instances are never mutated.
    router_reg = (
        _make_fresh_registry(
            source_roots=source_roots,
            include_defaults=False,
            discover_plugins=False,
        )
        if source_roots is not None
        else warm_reg
    )
    router = DoRouter(registry=router_reg, enable_live_s1=False)
    router_samples_ms: list[float] = []
    s1_scores = {
        "route_action": "ROUTE_TO_EXISTING",
        "existing_fit_confidence": 0.9,
        "composition_tractable": 0.1,
        "authority_fence_clear": 1.0,
        "non_convergence_risk": 0.0,
    }
    for _ in range(router_iterations):
        t0 = time.perf_counter()
        router.dispatch("benchmark.router.discovery.lookup", s1_scores=s1_scores)
        router_samples_ms.append((time.perf_counter() - t0) * 1000.0)

    cold_p50, cold_p95, cold_p99 = _percentiles(cold_samples_ms)
    warm_p50, warm_p95, warm_p99 = _percentiles(warm_samples_ms)
    router_p50, router_p95, router_p99 = _percentiles(router_samples_ms)

    metrics = {
        "cold_p50_ms": cold_p50,
        "cold_p95_ms": cold_p95,
        "cold_p99_ms": cold_p99,
        "warm_p50_ms": warm_p50,
        "warm_p95_ms": warm_p95,
        "warm_p99_ms": warm_p99,
        "router_p50_ms": router_p50,
        "router_p95_ms": router_p95,
        "router_p99_ms": router_p99,
    }
    breaches = _evaluate_budgets(
        metrics=metrics,
        budgets=active_budgets,
        budget_ms=budget_ms,
    )

    return DiscoveryLatencyReceipt(
        schema_version=ROUTER_DISCOVERY_SCHEMA_VERSION,
        passed=not breaches,
        pack_count=pack_count,
        cold_p50_ms=cold_p50,
        cold_p95_ms=cold_p95,
        cold_p99_ms=cold_p99,
        warm_p50_ms=warm_p50,
        warm_p95_ms=warm_p95,
        warm_p99_ms=warm_p99,
        router_p50_ms=router_p50,
        router_p95_ms=router_p95,
        router_p99_ms=router_p99,
        cold_iterations=cold_iterations,
        warm_iterations=warm_iterations,
        router_iterations=router_iterations,
        budget_ms=budget_ms,
        budgets=active_budgets,
        breaches=breaches,
        measured_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        platform_tag=f"{platform.system().lower()}-{platform.machine().lower()}",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="router_discovery_regression",
        description="Benchmark cross-OS `do` router and pack discovery latency.",
    )
    parser.add_argument("--cold-iterations", type=int, default=3)
    parser.add_argument("--warm-iterations", type=int, default=10)
    parser.add_argument("--router-iterations", type=int, default=10)
    parser.add_argument("--budget-ms", type=float, default=None)
    parser.add_argument("--pretty", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint emitting a JSON receipt and exiting non-zero on budget breach."""
    args = _build_parser().parse_args(argv)
    receipt = run_router_discovery_benchmark(
        cold_iterations=args.cold_iterations,
        warm_iterations=args.warm_iterations,
        router_iterations=args.router_iterations,
        budget_ms=args.budget_ms,
    )
    sys.stdout.write(receipt.to_json(indent=2 if args.pretty else None) + "\n")
    return 0 if receipt.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
