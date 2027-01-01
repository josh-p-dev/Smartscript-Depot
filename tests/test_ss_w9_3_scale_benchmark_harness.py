"""Adversarial tests for the repeatable 10K-pack scale benchmark harness."""

from __future__ import annotations

import json
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

import pytest

from smartscript_depot.benchmarks import (
    ScaleBenchmarkBudgetError,
    ScaleBenchmarkBudgets,
    ScaleBenchmarkReceipt,
    main,
    run_scale_benchmark,
)
from smartscript_depot.core.algebra import ExecContext
from smartscript_depot.core.ref_resolver import StepRefResolver

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_run_scale_benchmark_emits_structured_receipt() -> None:
    receipt = run_scale_benchmark(pack_count=200, resolve_samples=50)
    assert isinstance(receipt, ScaleBenchmarkReceipt)
    assert receipt.pack_count == 200
    assert receipt.resolve_samples == 50
    assert receipt.index_ms >= 0.0
    assert receipt.resolve_p99_ms >= 0.0
    assert receipt.verify_ms >= 0.0
    assert receipt.peak_memory_kb >= 0.0
    assert receipt.passed is True
    assert receipt.breaches == ()

    parsed_ts = datetime.fromisoformat(receipt.timestamp_utc)
    assert parsed_ts.tzinfo is not None
    assert parsed_ts.utcoffset() == UTC.utcoffset(parsed_ts)

    assert len(receipt.sha384_sample_digest) == 96
    int(receipt.sha384_sample_digest, 16)

    roundtrip = json.loads(receipt.to_json())
    assert roundtrip == receipt.to_dict()
    assert roundtrip["breaches"] == []


def test_run_scale_benchmark_fails_closed_on_budget_breach() -> None:
    tight = ScaleBenchmarkBudgets(
        max_index_ms=0.0001,
        max_resolve_p99_ms=0.000001,
        max_verify_ms=0.0001,
        max_peak_memory_kb=0.001,
    )
    with pytest.raises(ScaleBenchmarkBudgetError) as exc_info:
        run_scale_benchmark(pack_count=100, resolve_samples=25, budgets=tight, fail_closed=True)

    receipt = exc_info.value.receipt
    assert receipt.passed is False
    assert len(receipt.breaches) >= 1
    assert any("peak_memory_kb=" in item for item in receipt.breaches)


def test_run_scale_benchmark_returns_failed_receipt_when_not_fail_closed() -> None:
    tight = ScaleBenchmarkBudgets(max_peak_memory_kb=0.001)
    receipt = run_scale_benchmark(
        pack_count=50,
        resolve_samples=10,
        budgets=tight,
        fail_closed=False,
    )
    assert receipt.passed is False
    assert any("peak_memory_kb=" in item for item in receipt.breaches)


def test_run_scale_benchmark_handles_zero_and_negative_inputs() -> None:
    receipt = run_scale_benchmark(pack_count=0, resolve_samples=0)
    assert receipt.pack_count == 0
    assert receipt.resolve_samples == 0
    assert receipt.resolve_p99_ms == 0.0
    assert len(receipt.sha384_sample_digest) == 96

    with pytest.raises(ValueError, match="pack_count"):
        run_scale_benchmark(pack_count=-1)
    with pytest.raises(ValueError, match="resolve_samples"):
        run_scale_benchmark(pack_count=10, resolve_samples=-5)


def test_run_scale_benchmark_preserves_tracemalloc_state() -> None:
    already_tracing = tracemalloc.is_tracing()
    try:
        if already_tracing:
            tracemalloc.stop()
        assert not tracemalloc.is_tracing()
        run_scale_benchmark(pack_count=40, resolve_samples=10)
        assert not tracemalloc.is_tracing()

        tracemalloc.start()
        assert tracemalloc.is_tracing()
        run_scale_benchmark(pack_count=40, resolve_samples=10)
        assert tracemalloc.is_tracing()
    finally:
        if already_tracing and not tracemalloc.is_tracing():
            tracemalloc.start()
        elif not already_tracing and tracemalloc.is_tracing():
            tracemalloc.stop()


def test_step_ref_resolver_index_bindings_and_resolve_batch() -> None:
    resolver = StepRefResolver()
    count = resolver.index_bindings(
        {
            "depot://bench/ns-00/pack-00001": {"id": "p1"},
            "depot://bench/ns-00/pack-00002": {"id": "p2"},
        }
    )
    assert count == 2

    batch = resolver.resolve_batch(
        [
            "depot://bench/ns-00/pack-00001",
            "depot://bench/ns-00/missing",
            "normalize_log_s0",
        ]
    )
    assert batch["depot://bench/ns-00/pack-00001"] == {"id": "p1"}
    assert batch["depot://bench/ns-00/missing"] is None
    assert callable(batch["normalize_log_s0"])

    ctx = ExecContext(bindings={"depot://bench/ns-00/pack-00001": {"id": "override"}})
    ctx_batch = resolver.resolve_batch(["depot://bench/ns-00/pack-00001"], ctx=ctx)
    assert ctx_batch["depot://bench/ns-00/pack-00001"] == {"id": "override"}


def test_cli_main_emits_json_and_enforces_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    exit_ok = main(["--packs", "50", "--resolve-samples", "20"])
    out_ok = capsys.readouterr().out
    payload_ok = json.loads(out_ok)
    assert exit_ok == 0
    assert payload_ok["passed"] is True
    assert payload_ok["pack_count"] == 50

    exit_fail = main(
        ["--packs", "50", "--resolve-samples", "20", "--max-peak-memory-kb", "0.001"]
    )
    out_fail = capsys.readouterr().out
    payload_fail = json.loads(out_fail)
    assert exit_fail == 1
    assert payload_fail["passed"] is False
    assert payload_fail["breaches"]


def test_repo_invariants_do_router_loc_and_zero_fractalpus_imports() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert loc <= 250, f"do_router.py exceeded 250 LOC: {loc}"

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    offenders: list[str] = []
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import fractalpus", "from fractalpus")):
                offenders.append(f"{py_file.relative_to(REPO_ROOT)}: {stripped}")
    assert not offenders, f"Unexpected fractalpus imports: {offenders}"
