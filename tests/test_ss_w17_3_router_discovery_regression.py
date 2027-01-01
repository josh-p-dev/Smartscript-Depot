"""Tests for cross-OS `do` router and pack discovery latency regression suite."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from smartscript_depot.benchmarks.router_discovery_regression import (
    DiscoveryLatencyBudgets,
    DiscoveryLatencyReceipt,
    run_router_discovery_benchmark,
)
from smartscript_depot.core.registry import PackRegistry

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src" / "smartscript_depot"
_DO_ROUTER_PATH = _SRC_ROOT / "meta" / "do_router.py"
_ETA_RE = re.compile(r"\b(?:eta|estimated\s+time)\b", re.IGNORECASE)


def test_router_discovery_benchmark_passes_with_normal_budgets() -> None:
    receipt = run_router_discovery_benchmark(
        cold_iterations=2,
        warm_iterations=5,
        router_iterations=5,
    )
    assert isinstance(receipt, DiscoveryLatencyReceipt)
    assert receipt.passed is True
    assert receipt.breaches == ()
    assert receipt.pack_count >= 1

    assert 0.0 <= receipt.cold_p50_ms <= receipt.cold_p95_ms <= receipt.cold_p99_ms
    assert 0.0 <= receipt.warm_p50_ms <= receipt.warm_p95_ms <= receipt.warm_p99_ms
    assert 0.0 <= receipt.router_p50_ms <= receipt.router_p95_ms <= receipt.router_p99_ms
    assert receipt.p50_ms == receipt.warm_p50_ms
    assert receipt.p95_ms == receipt.warm_p95_ms
    assert receipt.p99_ms == receipt.warm_p99_ms
    assert receipt.measured_at_utc.endswith("Z")

    payload = receipt.to_dict()
    assert payload["passed"] is True
    assert payload["pack_count"] == receipt.pack_count
    serialized = receipt.to_json(indent=2)
    assert json.loads(serialized)["schema_version"] == receipt.schema_version
    assert not _ETA_RE.search(serialized)


def test_router_discovery_benchmark_fails_closed_on_tight_budget() -> None:
    receipt = run_router_discovery_benchmark(
        cold_iterations=2,
        warm_iterations=3,
        router_iterations=3,
        budget_ms=0.000001,
    )
    assert receipt.passed is False
    assert len(receipt.breaches) > 0
    assert any("budget_ms=" in item for item in receipt.breaches)


def test_router_discovery_benchmark_fails_closed_on_per_phase_budget() -> None:
    tight = DiscoveryLatencyBudgets(
        cold_p99_ms=0.000001,
        warm_p99_ms=0.000001,
        router_p99_ms=0.000001,
    )
    receipt = run_router_discovery_benchmark(
        cold_iterations=2,
        warm_iterations=3,
        router_iterations=3,
        budgets=tight,
    )
    assert receipt.passed is False
    assert any("cold_p99_ms" in item or "warm_p99_ms" in item or "router_p99_ms" in item for item in receipt.breaches)


def test_router_discovery_benchmark_fails_closed_on_invalid_budget() -> None:
    for bad_budget in (0.0, -1.0, float("nan"), float("inf")):
        receipt = run_router_discovery_benchmark(
            cold_iterations=1,
            warm_iterations=1,
            router_iterations=1,
            budget_ms=bad_budget,
        )
        assert receipt.passed is False
        assert any("invalid budget_ms" in item for item in receipt.breaches)


def test_pack_registry_measure_discovery_latency_with_temp_pack(tmp_path: Path) -> None:
    ns_dir = tmp_path / "demo"
    ns_dir.mkdir(parents=True)
    manifest = {
        "id": "demo/hello",
        "version": "1.0.0",
        "ability": "echo",
    }
    (ns_dir / "hello.smartscript.json").write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    registry.register_root("demo", ns_dir)

    receipt = registry.measure_discovery_latency(
        cold_iterations=2,
        warm_iterations=3,
        router_iterations=3,
    )
    assert isinstance(receipt, DiscoveryLatencyReceipt)
    assert receipt.passed is True
    assert receipt.pack_count == 1
    assert len(registry.list_packs()) == 1
    assert not _ETA_RE.search(receipt.to_json())


def test_do_router_loc_ceiling_and_zero_fractalpus_imports() -> None:
    lines = _DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 250, f"do_router.py exceeded 250 LOC: {len(lines)}"

    violations: list[str] = []
    for py_file in sorted(_SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                        violations.append(f"{py_file.relative_to(_REPO_ROOT)}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module and (
                node.module == "fractalpus" or node.module.startswith("fractalpus.")
            ):
                violations.append(
                    f"{py_file.relative_to(_REPO_ROOT)}: from {node.module} import ..."
                )
    assert violations == [], f"Unexpected fractalpus imports: {violations}"
