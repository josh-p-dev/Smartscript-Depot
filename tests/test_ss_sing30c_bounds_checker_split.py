"""Behavioral and split-parity tests for bounds_checker Strangler-Fig cells (SS-SING-30C, #538)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.meta.do_router import DoCostLedger
from smartscript_depot.verification import _bounds_eval, _bounds_models, bounds_checker
from smartscript_depot.verification.bounds_checker import (
    BoundsCheckResult,
    BoundsViolation,
    CostModel,
    _check_recurse_bound,
    _EvalState,
    _leaf_cost_and_s2,
    _manifest_self_ids,
    _normalize_extends,
    _normalize_uses,
    _resolve_ref,
    check_manifest_bounds,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BOUNDS_CHECKER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "verification" / "bounds_checker.py"
PACKS_ROOT = REPO_ROOT / "src" / "smartscript_depot" / "packs"
MAX_BOUNDS_CHECKER_LOC = 500


def _make_state(
    *,
    cost_model: CostModel | None = None,
    require_explicit: bool = False,
    loader: Any = None,
) -> _EvalState:
    return _EvalState(
        cost_model=cost_model or CostModel(),
        require_explicit_recurse_bounds=require_explicit,
        manifest_loader=loader,
        violations=[],
        warnings=[],
    )


def test_bounds_checker_loc_budget_and_reexport_identity() -> None:
    line_count = len(BOUNDS_CHECKER_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= MAX_BOUNDS_CHECKER_LOC

    for name in (
        "BoundsCheckResult",
        "BoundsViolation",
        "CostModel",
        "DAGBoundsReceipt",
        "ResourceEnvelope",
        "check_manifest_bounds",
        "evaluate_dag_resource_bounds",
    ):
        assert name in bounds_checker.__all__
        assert hasattr(bounds_checker, name)

    # Split cells are the canonical owners re-exported through bounds_checker.
    assert bounds_checker.CostModel is _bounds_models.CostModel
    assert bounds_checker.BoundsViolation is _bounds_models.BoundsViolation
    assert bounds_checker.BoundsCheckResult is _bounds_models.BoundsCheckResult
    assert bounds_checker._EvalState is _bounds_models._EvalState
    assert bounds_checker._resolve_ref is _bounds_eval._resolve_ref
    assert bounds_checker._check_recurse_bound is _bounds_eval._check_recurse_bound
    assert bounds_checker._leaf_cost_and_s2 is _bounds_eval._leaf_cost_and_s2
    assert bounds_checker._eval_expr is _bounds_eval._eval_expr
    assert bounds_checker._eval_steps is _bounds_eval._eval_steps


def test_normalization_and_scalar_validators() -> None:
    manifest = {
        "id": " pack/primary ",
        "uri": "depot://primary",
        "metadata": {"id": "meta-id", "uri": "depot://meta-uri"},
    }
    assert _manifest_self_ids(manifest) == {
        "pack/primary",
        "depot://primary",
        "meta-id",
        "depot://meta-uri",
    }
    assert _normalize_extends("  base/pack  ") == ["base/pack"]
    assert _normalize_extends([" a ", "", 42, "b"]) == ["a", "b"]
    assert _normalize_extends(None) == []
    assert _normalize_uses("  util/pack  ") == ["util/pack"]
    assert _normalize_uses([" x ", None, "y"]) == ["x", "y"]
    assert _normalize_uses(123) == []

    assert _bounds_models._is_positive_int(1) is True
    assert _bounds_models._is_positive_int(0) is False
    assert _bounds_models._is_positive_int(True) is False
    assert _bounds_models._is_valid_positive_float(0.5) is True
    assert _bounds_models._is_valid_positive_float(0.0) is False
    assert _bounds_models._is_valid_positive_float(math.inf) is False
    assert _bounds_models._is_valid_nonneg_float(0.0) is True
    assert _bounds_models._is_valid_nonneg_float(-0.01) is False
    assert _bounds_models._is_valid_nonneg_float(math.nan) is False
    assert _bounds_models._is_valid_nonneg_float(False) is False


def test_deterministic_cost_and_s2_budgeting_across_combinators() -> None:
    cm = CostModel(
        s0_call_cost_usd=0.0,
        s1_call_cost_usd=0.001,
        s2_call_cost_usd=0.02,
        http_call_cost_usd=0.005,
        process_call_cost_usd=0.003,
        default_recurse_depth=4,
        default_map_factor=2,
    )
    manifest = {
        "id": "pack/budget",
        "expr": {
            "op": "pipe",
            "steps": [
                {"op": "judge", "tier": "s1"},
                {
                    "op": "branch",
                    "pred": {"op": "invoke", "kind": "http"},
                    "on_true": {"op": "invoke", "kind": "process"},
                    "on_false": {"op": "invoke", "tier": "s2_fast", "s2_calls": 2},
                },
                {
                    "op": "speculate",
                    "fast_arm": {"op": "judge"},
                    "deep_arm": {
                        "op": "map",
                        "max_items": 3,
                        "body": {"op": "invoke", "tier": "s2", "cost_usd": 0.03},
                    },
                },
                {
                    "op": "recurse",
                    "max_depth": 4,
                    "max_budget_usd": 0.05,
                    "budget": 3,
                    "body": {"op": "invoke", "tier": "s2_deep"},
                },
            ],
        },
    }

    first = check_manifest_bounds(manifest, cost_model=cm, max_cost_usd=1.0, max_s2_calls=20)
    second = check_manifest_bounds(manifest, cost_model=cm, max_cost_usd=1.0, max_s2_calls=20)

    # Expected:
    # pipe judge: (0.001, 0, depth 1)
    # branch: pred (0.005, 0) + max(on_true (0.003, 0), on_false (0.02, 2)) = (0.025, 2)
    # speculate: fast (0.001, 0) + map 3*(0.03, 1) = (0.091, 3)
    # recurse: min(4*0.02, 0.05) = 0.05, min(4*1, 3) = 3
    # total cost = 0.167, total s2 = 8
    assert isinstance(first, BoundsCheckResult)
    assert first.ok is True
    assert first.max_cost_usd_bound == pytest.approx(0.167)
    assert first.max_s2_calls_bound == 8
    assert (first.max_depth_bound, first.max_cost_usd_bound, first.max_s2_calls_bound) == (
        second.max_depth_bound,
        second.max_cost_usd_bound,
        second.max_s2_calls_bound,
    )

    # Leaf floor guarantees explicit cost_usd / s2_calls cannot under-report tier defaults.
    leaf_cost, leaf_s2 = _leaf_cost_and_s2(
        {"op": "invoke", "tier": "s2", "cost_usd": 0.001, "s2_calls": 0},
        "invoke",
        cm,
    )
    assert leaf_cost == pytest.approx(cm.s2_call_cost_usd)
    assert leaf_s2 == 1

    # Ledger remaining budget tightens effective limits.
    ledger = DoCostLedger(root_trace_id="t-1", max_cost_usd=0.20, max_s2_calls=9)
    ledger.charge(cost_usd=0.10, s2_calls=2)
    over = check_manifest_bounds(manifest, ledger=ledger, cost_model=cm)
    assert over.ok is False
    codes = {v.code for v in over.violations}
    assert {"COST_LIMIT_EXCEEDED", "S2_CALL_LIMIT_EXCEEDED"}.issubset(codes)


@pytest.mark.parametrize(
    ("node", "require_explicit", "expected_code", "expected_proved"),
    [
        ({"op": "recurse", "unbounded": True}, False, "UNBOUNDED_RECURSION", False),
        ({"op": "recurse", "max_depth": 0}, False, "UNBOUNDED_RECURSION", False),
        ({"op": "recurse", "max_depth": -3}, False, "UNBOUNDED_RECURSION", False),
        ({"op": "recurse", "max_depth": True}, False, "UNBOUNDED_RECURSION", False),
        ({"op": "recurse", "max_depth": "4"}, False, "UNBOUNDED_RECURSION", False),
        ({"op": "recurse"}, True, "MISSING_RECURSE_BOUND", False),
        ({"op": "recurse"}, False, None, True),
        ({"op": "recurse", "max_depth": 7}, True, None, True),
    ],
)
def test_check_recurse_bound_semantics(
    node: dict[str, Any],
    require_explicit: bool,
    expected_code: str | None,
    expected_proved: bool,
) -> None:
    cm = CostModel(default_recurse_depth=9)
    state = _make_state(cost_model=cm, require_explicit=require_explicit)
    bound = _check_recurse_bound(node, node_path="manifest.expr", state=state)

    assert state.recurse_nodes_checked == 1
    assert state.termination_proved is expected_proved
    if expected_code is not None:
        assert any(v.code == expected_code for v in state.violations)
        assert bound == cm.default_recurse_depth
    else:
        assert state.violations == []
        expected_bound = node.get("max_depth", cm.default_recurse_depth)
        assert bound == expected_bound
        if "max_depth" not in node:
            assert len(state.warnings) == 1


def test_resolve_ref_cycles_transitive_cost_and_load_failures() -> None:
    leaf = {"id": "pack/leaf", "expr": {"op": "invoke", "tier": "s2"}}
    mid = {"id": "pack/mid", "uses": ["pack/leaf"], "expr": {"op": "judge"}}
    cyc_a = {"id": "pack/a", "uses": ["pack/b"]}
    cyc_b = {"id": "pack/b", "uses": ["pack/a"]}
    store = {"pack/leaf": leaf, "pack/mid": mid, "pack/a": cyc_a, "pack/b": cyc_b}

    def _loader(ref: str) -> Any:
        if ref == "pack/none":
            return None
        return store[ref]

    # Transitive cost aggregation via _resolve_ref direct call
    state = _make_state(loader=_loader)
    cost, s2, depth = _resolve_ref(
        "pack/mid",
        code="USES_CYCLE_DETECTED",
        node_path="manifest.uses[0]",
        active_stack=("pack/root",),
        self_ids={"pack/root"},
        state=state,
        aggregate_cost=True,
    )
    assert state.acyclic is True
    assert state.violations == []
    assert cost == pytest.approx(0.0105)
    assert s2 == 1
    assert depth == 1

    # Indirect cycle rejected with full cycle path
    cyc_res = check_manifest_bounds(cyc_a, manifest_loader=_loader)
    assert cyc_res.ok is False
    assert cyc_res.acyclic is False
    assert any(
        v.code == "USES_CYCLE_DETECTED" and v.cycle_path == ("pack/a", "pack/b", "pack/a")
        for v in cyc_res.violations
    )

    # Compose cycle and call-step cycle rejected
    compose_cyc = {
        "id": "pack/compose",
        "expr": {"op": "compose", "ref": "pack/compose"},
    }
    res_compose = check_manifest_bounds(compose_cyc, manifest_loader=_loader)
    assert res_compose.ok is False
    assert res_compose.acyclic is False

    # Loader returning None or raising maps to REF_LOAD_FAILED
    fail_state = _make_state(loader=_loader)
    assert _resolve_ref(
        "pack/none",
        code="USES_CYCLE_DETECTED",
        node_path="manifest.uses[0]",
        active_stack=(),
        self_ids=set(),
        state=fail_state,
        aggregate_cost=True,
    ) == (0.0, 0, 0)
    assert _resolve_ref(
        "pack/missing",
        code="USES_CYCLE_DETECTED",
        node_path="manifest.uses[1]",
        active_stack=(),
        self_ids=set(),
        state=fail_state,
        aggregate_cost=True,
    ) == (0.0, 0, 0)
    assert [v.code for v in fail_state.violations] == ["REF_LOAD_FAILED", "REF_LOAD_FAILED"]

    # BoundsViolation serialization preserves cycle path
    payload = BoundsViolation(
        code="DAG_CYCLE_DETECTED",
        node_path="steps.a",
        measured=2,
        limit=0,
        cycle_path=("a", "b", "a"),
        message="cycle",
    ).to_dict()
    assert payload["cycle_path"] == ["a", "b", "a"]


def test_steps_dag_cycle_and_recursive_step_cost() -> None:
    cyclic = {
        "id": "pack/cyc-steps",
        "steps": [
            {"id": "a", "depends_on": ["b"]},
            {"id": "b", "depends_on": ["a"]},
        ],
    }
    res = check_manifest_bounds(cyclic)
    assert res.ok is False
    assert res.acyclic is False
    assert any(v.code == "DAG_CYCLE_DETECTED" for v in res.violations)

    valid = {
        "id": "pack/ok-steps",
        "steps": [
            {"id": "prep", "kind": "s1"},
            {
                "id": "loop",
                "kind": "recurse",
                "depends_on": ["prep"],
                "max_depth": 3,
                "params": {"body": {"op": "invoke", "tier": "s2"}},
            },
            {"id": "push", "kind": "http", "depends_on": ["loop"]},
        ],
    }
    ok_res = check_manifest_bounds(valid, max_depth=10, max_cost_usd=0.1, max_s2_calls=5)
    assert ok_res.ok is True
    assert ok_res.acyclic is True
    assert ok_res.termination_proved is True
    assert ok_res.max_s2_calls_bound == 3
    assert ok_res.max_cost_usd_bound == pytest.approx(0.0005 + 0.03 + 0.002)
    assert ok_res.max_depth_bound == 6


def test_all_bundled_packs_pass_bounds_deterministically() -> None:
    pack_paths = sorted(PACKS_ROOT.rglob("*.smartscript.json"))
    assert pack_paths, "expected bundled smartscript manifests"

    for path in pack_paths:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        first = check_manifest_bounds(manifest)
        second = check_manifest_bounds(manifest)
        assert first.ok is True, f"{path.name} failed bounds: {first.violations}"
        assert first.acyclic is True, f"{path.name} reported cycle: {first.violations}"
        assert first.termination_proved is True, f"{path.name} unproved termination: {first.violations}"
        assert (first.max_depth_bound, first.max_cost_usd_bound, first.max_s2_calls_bound) == (
            second.max_depth_bound,
            second.max_cost_usd_bound,
            second.max_s2_calls_bound,
        )
