"""Tests for the pure-stdlib Strangler-Fig Differential Equivalence Gate."""

from __future__ import annotations

import copy
import json
import time
from dataclasses import dataclass
from typing import Any

import pytest

import smartscript_depot
from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext
from smartscript_depot.testing.differential import (
    DifferentialCaseResult,
    DifferentialEquivalenceError,
    DifferentialMismatch,
    DifferentialReceiptV1,
    assert_differential_equivalence,
    run_differential_equivalence,
)


@dataclass
class _ExitResult:
    value: str
    exit_code: int
    cost_usd: float = 0.0


@dataclass
class _ReturncodeResult:
    value: str
    returncode: int


def test_exact_parity_pass_receipt_speedup_cost_and_json() -> None:
    def legacy(x: int) -> dict[str, Any]:
        time.sleep(0.004)
        return {"squared": x * x, "cost_usd": 0.010}

    def candidate(x: int) -> dict[str, Any]:
        return {"squared": x * x, "cost_usd": 0.010}

    receipt = assert_differential_equivalence(legacy, candidate, [1, 2, 3, 4])

    assert isinstance(receipt, DifferentialReceiptV1)
    assert receipt.schema_version == "1.0"
    assert receipt.total_cases == 4
    assert receipt.equivalent_cases == 4
    assert receipt.equivalence_rate == 1.0
    assert receipt.passed is True
    assert receipt.latency_gate_passed is True
    assert receipt.mismatches == []
    assert len(receipt.case_results) == 4
    assert all(isinstance(r, DifferentialCaseResult) and r.equivalent for r in receipt.case_results)

    assert receipt.legacy_p50_ms > 0.0
    assert receipt.candidate_p50_ms >= 0.0
    assert receipt.p50_speedup_ratio > 1.0
    assert receipt.p95_speedup_ratio > 1.0

    assert receipt.legacy_total_cost_usd == pytest.approx(0.040)
    assert receipt.candidate_total_cost_usd == pytest.approx(0.040)
    assert receipt.cost_delta_usd == pytest.approx(0.0)

    # Identical outputs with differing cost_usd (via Comb envelope) also pass exact parity and report cost delta.
    legacy_comb = Comb(
        lambda x, _ctx: AlgebraicResult(value={"squared": x * x}, cost_usd=0.010),
        op="legacy_sq",
    )
    candidate_comb = Comb(
        lambda x, _ctx: AlgebraicResult(value={"squared": x * x}, cost_usd=0.002),
        op="candidate_sq",
    )
    cost_receipt = assert_differential_equivalence(legacy_comb, candidate_comb, [1, 2, 3, 4])
    assert cost_receipt.passed is True
    assert cost_receipt.equivalence_rate == 1.0
    assert cost_receipt.legacy_total_cost_usd == pytest.approx(0.040)
    assert cost_receipt.candidate_total_cost_usd == pytest.approx(0.008)
    assert cost_receipt.cost_delta_usd == pytest.approx(-0.032)

    serialized = receipt.to_dict()
    dumped = json.dumps(serialized)
    parsed = json.loads(dumped)
    assert parsed["schema_version"] == "1.0"
    assert parsed["passed"] is True
    assert parsed["total_cases"] == 4
    assert parsed["equivalence_rate"] == 1.0
    assert len(parsed["case_results"]) == 4


def test_subtle_output_divergence_fail_with_minimal_counterexample() -> None:
    def legacy(x: int) -> dict[str, Any]:
        return {"count": x, "status": "ok"}

    def candidate(x: int) -> dict[str, Any]:
        return {"count": x + 1 if x == 3 else x, "status": "ok"}

    corpus = [("alpha", 1), ("beta", 2), ("gamma", 3)]

    with pytest.raises(DifferentialEquivalenceError) as exc_info:
        assert_differential_equivalence(legacy, candidate, corpus)

    exc = exc_info.value
    assert isinstance(exc.receipt, DifferentialReceiptV1)
    assert exc.receipt.passed is False
    assert exc.receipt.total_cases == 3
    assert exc.receipt.equivalent_cases == 2
    assert exc.receipt.equivalence_rate == pytest.approx(2 / 3)
    assert len(exc.receipt.mismatches) == 1

    mm = exc.receipt.mismatches[0]
    assert isinstance(mm, DifferentialMismatch)
    assert mm.case_id == "gamma"
    assert mm.reason == "output_mismatch"
    assert "3" in mm.legacy_summary
    assert "4" in mm.candidate_summary
    assert mm.diff

    msg = str(exc)
    assert "gamma" in msg
    assert "output_mismatch" in msg
    assert "3" in msg
    assert "4" in msg


def test_exception_mismatch_and_match() -> None:
    def raises_value(x: int) -> int:
        if x < 0:
            raise ValueError("negative")
        return x

    def returns_zero(x: int) -> int:
        return 0 if x < 0 else x

    def raises_key(x: int) -> int:
        if x < 0:
            raise KeyError("negative")
        return x

    def raises_value_too(x: int) -> int:
        if x < 0:
            raise ValueError("different message same type")
        return x

    # Legacy raises ValueError, candidate returns value -> FAIL
    r1 = run_differential_equivalence(raises_value, returns_zero, [-1, 2])
    assert r1.passed is False
    assert len(r1.mismatches) == 1
    assert r1.mismatches[0].reason == "exception_mismatch"
    assert r1.mismatches[0].case_id == "case_0"

    # Legacy raises ValueError, candidate raises KeyError -> FAIL
    r2 = run_differential_equivalence(raises_value, raises_key, [-1, 2])
    assert r2.passed is False
    assert len(r2.mismatches) == 1
    assert r2.mismatches[0].reason == "exception_mismatch"
    assert "ValueError" in r2.mismatches[0].legacy_summary
    assert "KeyError" in r2.mismatches[0].candidate_summary

    # Both raise ValueError -> PASS
    r3 = assert_differential_equivalence(raises_value, raises_value_too, [-1, 2])
    assert r3.passed is True
    assert r3.equivalence_rate == 1.0
    assert r3.case_results[0].legacy_exception is not None
    assert r3.case_results[0].candidate_exception is not None


def test_exit_code_and_returncode_mismatch_fail() -> None:
    def legacy_dict(_x: str) -> dict[str, Any]:
        return {"exit_code": 0, "stdout": "ok"}

    def candidate_dict(_x: str) -> dict[str, Any]:
        return {"exit_code": 1, "stdout": "ok"}

    r_dict = run_differential_equivalence(legacy_dict, candidate_dict, ["cmd"])
    assert r_dict.passed is False
    assert len(r_dict.mismatches) == 1
    assert r_dict.mismatches[0].reason == "exit_code_mismatch"
    assert r_dict.case_results[0].legacy_exit_code == 0
    assert r_dict.case_results[0].candidate_exit_code == 1

    def legacy_rc(_x: str) -> dict[str, Any]:
        return {"returncode": 0, "stdout": "ok"}

    def candidate_rc(_x: str) -> dict[str, Any]:
        return {"returncode": 2, "stdout": "ok"}

    r_rc = run_differential_equivalence(legacy_rc, candidate_rc, ["cmd"])
    assert r_rc.passed is False
    assert r_rc.mismatches[0].reason == "exit_code_mismatch"
    assert r_rc.case_results[0].legacy_exit_code == 0
    assert r_rc.case_results[0].candidate_exit_code == 2

    r_obj = run_differential_equivalence(
        lambda _x: _ExitResult(value="ok", exit_code=0, cost_usd=0.05),
        lambda _x: _ExitResult(value="ok", exit_code=3, cost_usd=0.01),
        ["cmd"],
    )
    assert r_obj.passed is False
    assert r_obj.mismatches[0].reason == "exit_code_mismatch"
    assert r_obj.legacy_total_cost_usd == pytest.approx(0.05)
    assert r_obj.candidate_total_cost_usd == pytest.approx(0.01)

    r_obj_rc = run_differential_equivalence(
        lambda _x: _ReturncodeResult(value="ok", returncode=0),
        lambda _x: _ReturncodeResult(value="ok", returncode=1),
        ["cmd"],
    )
    assert r_obj_rc.passed is False
    assert r_obj_rc.mismatches[0].reason == "exit_code_mismatch"


def test_comb_and_pipe_vs_legacy_callable_with_cost_extraction() -> None:
    def legacy_pipeline(x: int) -> int:
        return (x + 1) * 2

    step_add = Comb(
        lambda inp, _ctx: AlgebraicResult(value=inp + 1, cost_usd=0.003),
        op="add_one",
    )
    step_double = Comb(
        lambda inp, _ctx: AlgebraicResult(value=inp * 2, cost_usd=0.007),
        op="double",
    )
    comb_pipeline = step_add >> step_double

    receipt = assert_differential_equivalence(legacy_pipeline, comb_pipeline, [0, 1, 5, 10])
    assert receipt.passed is True
    assert receipt.equivalence_rate == 1.0
    assert receipt.candidate_total_cost_usd == pytest.approx(4 * 0.010)
    assert receipt.cost_delta_usd == pytest.approx(4 * 0.010)

    # Failed Comb returning ok=False, error="boom", value=None must not equal legacy None.
    def _fail_comb(_inp: Any, _ctx: ExecContext) -> AlgebraicResult[None]:
        return AlgebraicResult(value=None, ok=False, error="boom", cost_usd=0.001)

    failing_comb = Comb(_fail_comb, op="always_fail")
    fail_receipt = run_differential_equivalence(lambda _x: None, failing_comb, ["item"])
    assert fail_receipt.passed is False
    assert fail_receipt.mismatches[0].reason == "exception_mismatch"
    assert fail_receipt.candidate_total_cost_usd == pytest.approx(0.001)


def test_smartscript_depot_do_compatibility() -> None:
    def legacy_do_stub(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "ok",
            "route": "S0_PRECISION_LEAF",
            "outputs": {
                "intent": payload["intent"],
                "bypass": "s0_precision_leaf",
                "s1_calls": 0,
                "s2_calls": 0,
            },
        }

    def compare_do_shape(left: dict[str, Any], right: dict[str, Any]) -> bool:
        return (
            left.get("status") == right.get("status")
            and left.get("route") == right.get("route")
            and left.get("outputs") == right.get("outputs")
        )

    corpus = [
        {"intent": "echo hello", "read_only_leaf": True},
        {"intent": "inspect status", "read_only_leaf": True},
    ]

    receipt = assert_differential_equivalence(
        legacy_do_stub,
        smartscript_depot.do,
        corpus,
        comparator=compare_do_shape,
    )
    assert receipt.passed is True
    assert receipt.total_cases == 2
    assert receipt.equivalence_rate == 1.0


def test_latency_regression_gate_fails_and_raises() -> None:
    def fast_legacy(x: int) -> int:
        return x * 2

    def slow_candidate(x: int) -> int:
        time.sleep(0.008)
        return x * 2

    receipt = run_differential_equivalence(
        fast_legacy,
        slow_candidate,
        [1, 2, 3],
        max_latency_ratio=1.5,
    )
    assert receipt.equivalence_rate == 1.0
    assert receipt.mismatches == []
    assert receipt.latency_gate_passed is False
    assert receipt.passed is False
    assert receipt.max_latency_ratio == 1.5

    with pytest.raises(DifferentialEquivalenceError) as exc_info:
        assert_differential_equivalence(
            fast_legacy,
            slow_candidate,
            [1, 2, 3],
            max_latency_ratio=1.5,
        )
    assert "latency" in str(exc_info.value).lower()


def test_comparator_case_id_fn_corpus_normalization_relaxed_and_empty() -> None:
    # Custom comparator passing when values are within tolerance.
    r_cmp_pass = assert_differential_equivalence(
        lambda x: float(x),
        lambda x: float(x) + 0.01,
        [1.0, 2.0],
        comparator=lambda a, b: abs(a - b) <= 0.05,
    )
    assert r_cmp_pass.passed is True

    r_cmp_fail = run_differential_equivalence(
        lambda x: float(x),
        lambda x: float(x) + 1.0,
        [1.0],
        comparator=lambda a, b: abs(a - b) <= 0.05,
    )
    assert r_cmp_fail.passed is False
    assert r_cmp_fail.mismatches[0].reason == "comparator_mismatch"

    # 1-arg case_id_fn
    r_id1 = run_differential_equivalence(
        lambda x: x,
        lambda x: x,
        ["foo", "bar"],
        case_id_fn=lambda payload: f"item-{payload}",
    )
    assert [c.case_id for c in r_id1.case_results] == ["item-foo", "item-bar"]

    # 2-arg case_id_fn
    r_id2 = run_differential_equivalence(
        lambda x: x,
        lambda x: x,
        ["foo", "bar"],
        case_id_fn=lambda idx, payload: f"{idx}:{payload}",
    )
    assert [c.case_id for c in r_id2.case_results] == ["0:foo", "1:bar"]

    # Tuple corpus (case_id, payload)
    r_tuple = run_differential_equivalence(
        lambda x: x * 10,
        lambda x: x * 10,
        [("t1", 2), ("t2", 3)],
    )
    assert [c.case_id for c in r_tuple.case_results] == ["t1", "t2"]
    assert [c.case_input for c in r_tuple.case_results] == [2, 3]

    # Dict corpus with "id"/"case_id"/"input" without mutating caller dicts.
    d1 = {"id": "d_one", "input": 42}
    d2 = {"case_id": "d_two", "value": 7}
    d1_before = copy.deepcopy(d1)
    d2_before = copy.deepcopy(d2)

    seen_inputs: list[Any] = []

    def record_identity(payload: Any) -> Any:
        seen_inputs.append(payload)
        return payload

    r_dict = assert_differential_equivalence(record_identity, lambda p: p, [d1, d2])
    assert [c.case_id for c in r_dict.case_results] == ["d_one", "d_two"]
    assert seen_inputs[0] == 42
    assert seen_inputs[1] == d2
    assert d1 == d1_before
    assert d2 == d2_before

    # require_exact=False allows relaxed structural equivalence (e.g. int vs float / tuple vs list).
    r_relaxed = assert_differential_equivalence(
        lambda _x: {"nums": (1, 2, 3), "val": 1},
        lambda _x: {"nums": [1, 2, 3], "val": 1.0},
        ["x"],
        require_exact=False,
    )
    assert r_relaxed.passed is True

    # Empty corpus fails closed with ValueError.
    with pytest.raises(ValueError, match="non-empty"):
        run_differential_equivalence(lambda x: x, lambda x: x, [])
