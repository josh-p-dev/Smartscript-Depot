"""Tests for DAG Resource Bounds Gate (Epic #247, Issue #249)."""

from __future__ import annotations

import math

import pytest

from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.verification.bounds_checker import (
    ResourceEnvelope,
    check_manifest_bounds,
)
from smartscript_depot.verification.dag_resource_bounds_gate import (
    evaluate_dag_resource_bounds,
)


def test_acyclic_dag_within_envelope() -> None:
    manifest = {
        "id": "dag-ok",
        "steps": [
            {"id": "a", "memory_mb": 10.5, "time_ms": 100.0},
            {"id": "b", "depends_on": ["a"], "memory_mb": 20.0, "time_ms": 200.5},
            {"id": "c", "depends_on": ["b"], "memory_mb": 5.0, "time_ms": 50.0},
        ],
    }
    envelope = ResourceEnvelope(
        max_critical_path_depth=3,
        max_memory_mb=40.0,
        max_time_ms=400.0,
        max_nodes=5,
    )
    receipt = evaluate_dag_resource_bounds(manifest, envelope)
    assert receipt.admitted is True
    assert receipt.acyclic is True
    assert receipt.node_count == 3
    assert receipt.edge_count == 2
    assert receipt.critical_path_depth == 3
    assert receipt.total_memory_mb == pytest.approx(35.5)
    assert receipt.total_time_ms == pytest.approx(350.5)
    assert receipt.violations == ()


def test_empty_single_and_diamond_dags() -> None:
    env = ResourceEnvelope(max_critical_path_depth=3, max_nodes=4)

    empty = evaluate_dag_resource_bounds({"steps": []}, env)
    assert empty.admitted is True
    assert empty.node_count == 0
    assert empty.edge_count == 0
    assert empty.critical_path_depth == 0

    single = evaluate_dag_resource_bounds({"steps": [{"id": "only"}]}, env)
    assert single.admitted is True
    assert single.node_count == 1
    assert single.edge_count == 0
    assert single.critical_path_depth == 1

    diamond = evaluate_dag_resource_bounds(
        {
            "steps": [
                {"id": "a"},
                {"id": "b", "depends_on": "a"},
                {"id": "c", "depends_on": ["a"]},
                {"id": "d", "depends_on": ("b", "c")},
            ]
        },
        env,
    )
    assert diamond.admitted is True
    assert diamond.node_count == 4
    assert diamond.edge_count == 4
    assert diamond.critical_path_depth == 3


def test_cyclic_dag_fails_closed() -> None:
    manifest = {
        "steps": [
            {"id": "a", "depends_on": ["b"]},
            {"id": "b", "depends_on": ["a"]},
        ]
    }
    receipt = evaluate_dag_resource_bounds(manifest, ResourceEnvelope())
    assert receipt.admitted is False
    assert receipt.acyclic is False
    cycle_violations = [v for v in receipt.violations if v.code == "DAG_CYCLE_DETECTED"]
    assert len(cycle_violations) == 1
    assert cycle_violations[0].cycle_path == ("a", "b", "a")


def test_envelope_exceeded_violations() -> None:
    manifest = {
        "steps": [
            {"id": "s1", "memory_mb": 30.0, "time_ms": 150.0},
            {"id": "s2", "depends_on": ["s1"], "memory_mb": 30.0, "time_ms": 200.0},
        ]
    }
    mem_r = evaluate_dag_resource_bounds(manifest, ResourceEnvelope(max_memory_mb=50.0))
    assert mem_r.admitted is False
    assert any(v.code == "MEMORY_ENVELOPE_EXCEEDED" for v in mem_r.violations)

    time_r = evaluate_dag_resource_bounds(manifest, ResourceEnvelope(max_time_ms=300.0))
    assert time_r.admitted is False
    assert any(v.code == "TIME_ENVELOPE_EXCEEDED" for v in time_r.violations)

    depth_r = evaluate_dag_resource_bounds(manifest, ResourceEnvelope(max_critical_path_depth=1))
    assert depth_r.admitted is False
    assert any(v.code == "CRITICAL_PATH_DEPTH_EXCEEDED" for v in depth_r.violations)

    nodes_r = evaluate_dag_resource_bounds(manifest, ResourceEnvelope(max_nodes=1))
    assert nodes_r.admitted is False
    assert any(v.code == "NODE_COUNT_ENVELOPE_EXCEEDED" for v in nodes_r.violations)


def test_aliased_resource_fields() -> None:
    manifest = {
        "steps": [
            {"id": "a", "estimated_memory_mb": 12.5, "estimated_time_ms": 40.0},
            {"id": "b", "resources": {"memory_mb": 7.5, "time_ms": 60.0}},
            {"id": "c", "duration_ms": 25.0},
        ]
    }
    receipt = evaluate_dag_resource_bounds(manifest, ResourceEnvelope())
    assert receipt.admitted is True
    assert receipt.total_memory_mb == pytest.approx(20.0)
    assert receipt.total_time_ms == pytest.approx(125.0)


@pytest.mark.parametrize("bad_value", [-1, math.nan, math.inf, True, "10"])
def test_invalid_resource_declarations_fail_closed(bad_value: object) -> None:
    manifest = {"steps": [{"id": "bad", "memory_mb": bad_value, "time_ms": bad_value}]}
    receipt = evaluate_dag_resource_bounds(manifest, ResourceEnvelope())
    assert receipt.admitted is False
    codes = [v.code for v in receipt.violations]
    assert codes.count("INVALID_RESOURCE_DECLARATION") == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_critical_path_depth": -1},
        {"max_critical_path_depth": True},
        {"max_nodes": -2},
        {"max_nodes": False},
        {"max_memory_mb": -0.1},
        {"max_memory_mb": math.nan},
        {"max_memory_mb": math.inf},
        {"max_memory_mb": True},
        {"max_time_ms": -5.0},
        {"max_time_ms": math.inf},
    ],
)
def test_invalid_envelope_raises_value_error(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ResourceEnvelope(**kwargs)  # type: ignore[arg-type]


def test_missing_duplicate_ids_and_missing_dependencies() -> None:
    manifest = {
        "steps": [
            {"id": ""},
            {"id": "dup"},
            {"id": "dup"},
            {"id": "x", "depends_on": ["ghost"]},
        ]
    }
    receipt = evaluate_dag_resource_bounds(manifest, ResourceEnvelope())
    assert receipt.admitted is False
    codes = {v.code for v in receipt.violations}
    assert "MISSING_STEP_ID" in codes
    assert "DUPLICATE_STEP_ID" in codes
    assert "MISSING_STEP_DEPENDENCY" in codes


def test_dag_manifest_input_and_serialization() -> None:
    dm = DagManifest(
        name="sample",
        version="1.0.0",
        steps=[DagNode(id="a"), DagNode(id="b", depends_on=["a"])],
    )
    receipt = evaluate_dag_resource_bounds(dm, ResourceEnvelope(max_nodes=2))
    assert receipt.admitted is True
    assert receipt.node_count == 2
    assert receipt.edge_count == 1
    assert receipt.critical_path_depth == 2
    payload = receipt.to_dict()
    assert payload["admitted"] is True
    assert payload["acyclic"] is True
    assert payload["envelope"]["max_nodes"] == 2
    assert isinstance(payload["evaluated_at"], str)


def test_check_manifest_bounds_wired_with_resource_envelope() -> None:
    manifest = {
        "steps": [
            {"id": "a", "memory_mb": 20.0, "time_ms": 50.0},
            {"id": "b", "depends_on": ["a"], "memory_mb": 25.0, "time_ms": 75.0},
        ]
    }
    unchanged = check_manifest_bounds(manifest)
    assert unchanged.ok is True

    within = check_manifest_bounds(
        manifest,
        resource_envelope=ResourceEnvelope(max_memory_mb=50.0, max_time_ms=150.0),
    )
    assert within.ok is True

    exceeded = check_manifest_bounds(
        manifest,
        resource_envelope=ResourceEnvelope(max_memory_mb=10.0),
    )
    assert exceeded.ok is False
    assert any(v.code == "MEMORY_ENVELOPE_EXCEEDED" for v in exceeded.violations)
