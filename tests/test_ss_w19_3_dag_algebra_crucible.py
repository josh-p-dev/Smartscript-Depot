"""Behavioral and adversarial falsification tests for DAG algebra and crucible."""

from __future__ import annotations

import ast
import json
import random
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.dag_algebra_crucible import (
    DAGAlgebraCrucibleReceipt,
    run_dag_algebra_crucible,
)
from smartscript_depot.core.dag import (
    DagNode,
    DagValidationError,
    canonical_dag_digest,
    canonical_topological_sort_steps,
    compose_dags,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


def _reverse_nested_dicts(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reverse_nested_dicts(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [_reverse_nested_dicts(item) for item in value]
    return value


def _step_ids(steps: list[DagNode]) -> tuple[str, ...]:
    return tuple(step.id for step in steps)


def test_run_dag_algebra_crucible_receipt_and_json_round_trip() -> None:
    receipt = run_dag_algebra_crucible()

    assert isinstance(receipt, DAGAlgebraCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.permutation_invariance_ok is True
    assert receipt.associativity_ok is True
    assert receipt.cycle_rejection_ok is True
    assert receipt.violations == ()
    assert receipt.permutations_tested == 12
    assert SHA384_HEX_RE.fullmatch(receipt.canonical_digest_sha384)
    assert SHA384_HEX_RE.fullmatch(receipt.composition_digest_sha384)
    assert receipt.canonical_order
    assert receipt.timestamp_utc

    payload = receipt.to_dict()
    encoded = json.dumps(payload, sort_keys=True)
    decoded = json.loads(encoded)
    assert decoded == payload
    assert decoded["passed"] is True
    assert decoded["canonical_order"] == list(receipt.canonical_order)
    assert decoded["violations"] == []


@pytest.mark.parametrize("bad_permutations", [0, -1, -10])
def test_run_dag_algebra_crucible_rejects_non_positive_permutations(bad_permutations: int) -> None:
    with pytest.raises(ValueError):
        run_dag_algebra_crucible(permutations=bad_permutations)


def test_canonical_topological_sort_tie_breaking_disconnected_and_diamond() -> None:
    disconnected = [
        DagNode(id="zeta", ref="op.z"),
        DagNode(id="alpha", ref="op.a"),
        DagNode(id="gamma", ref="op.g"),
        DagNode(id="beta", ref="op.b"),
    ]
    assert _step_ids(canonical_topological_sort_steps(disconnected)) == (
        "alpha",
        "beta",
        "gamma",
        "zeta",
    )
    assert _step_ids(canonical_topological_sort_steps(list(reversed(disconnected)))) == (
        "alpha",
        "beta",
        "gamma",
        "zeta",
    )

    diamond = [
        DagNode(id="sink", ref="op.sink", depends_on=["right", "left", "left"]),
        DagNode(id="right", ref="op.right", depends_on=["root"]),
        DagNode(id="left", ref="op.left", depends_on=["root", "root"]),
        DagNode(id="root", ref="op.root"),
    ]
    expected = ("root", "left", "right", "sink")
    assert _step_ids(canonical_topological_sort_steps(diamond)) == expected

    rng = random.Random(1337)
    for _ in range(16):
        shuffled = [
            DagNode(
                id=node.id,
                kind=node.kind,
                ref=node.ref,
                params=dict(node.params),
                depends_on=rng.sample(node.depends_on, k=len(node.depends_on)),
                on_error=node.on_error,
            )
            for node in diamond
        ]
        rng.shuffle(shuffled)
        assert _step_ids(canonical_topological_sort_steps(shuffled)) == expected


def test_canonical_topological_sort_handles_duplicate_depends_on() -> None:
    steps = [
        DagNode(id="c", depends_on=["b", "a", "a", "b", "a"]),
        DagNode(id="b", depends_on=["a", "a"]),
        DagNode(id="a"),
    ]
    assert _step_ids(canonical_topological_sort_steps(steps)) == ("a", "b", "c")


@pytest.mark.parametrize(
    "invalid_steps",
    [
        [DagNode(id="dup"), DagNode(id="dup")],
        [DagNode(id="a", depends_on=["missing"])],
        [DagNode(id="self", depends_on=["self"])],
        [
            DagNode(id="a", depends_on=["c"]),
            DagNode(id="b", depends_on=["a"]),
            DagNode(id="c", depends_on=["b"]),
        ],
    ],
)
def test_canonical_topological_sort_rejects_invalid_dags(invalid_steps: list[DagNode]) -> None:
    with pytest.raises(DagValidationError):
        canonical_topological_sort_steps(invalid_steps)


def test_canonical_dag_digest_invariance_and_sensitivity() -> None:
    baseline = [
        DagNode(
            id="prepare",
            kind="det",
            ref="step.prepare",
            params={"z": 1, "a": {"k2": "v2", "k1": "v1"}},
            depends_on=[],
        ),
        DagNode(
            id="branch_b",
            kind="det",
            ref="step.b",
            params={"mode": "fast", "nested": {"b": 2, "a": 1}},
            depends_on=["prepare"],
        ),
        DagNode(
            id="branch_a",
            kind="det",
            ref="step.a",
            params={"mode": "safe", "nested": {"d": 4, "c": 3}},
            depends_on=["prepare"],
        ),
        DagNode(
            id="merge",
            kind="det",
            ref="step.merge",
            params={"output": "json", "flags": [1, 2, 3]},
            depends_on=["branch_b", "branch_a"],
        ),
    ]

    digest = canonical_dag_digest(baseline)
    assert SHA384_HEX_RE.fullmatch(digest)

    permuted = [
        DagNode(
            id=node.id,
            kind=node.kind,
            ref=node.ref,
            params=_reverse_nested_dicts(node.params),
            depends_on=[*reversed(node.depends_on), *node.depends_on],
            on_error=node.on_error,
        )
        for node in reversed(baseline)
    ]
    assert canonical_dag_digest(permuted) == digest

    mutated_param = [
        DagNode(
            id=node.id,
            kind=node.kind,
            ref=node.ref,
            params={"z": 999, "a": {"k2": "v2", "k1": "v1"}} if node.id == "prepare" else node.params,
            depends_on=list(node.depends_on),
            on_error=node.on_error,
        )
        for node in baseline
    ]
    assert canonical_dag_digest(mutated_param) != digest

    mutated_edge = [
        DagNode(
            id=node.id,
            kind=node.kind,
            ref=node.ref,
            params=dict(node.params),
            depends_on=["branch_a"] if node.id == "branch_b" else list(node.depends_on),
            on_error=node.on_error,
        )
        for node in baseline
    ]
    assert canonical_dag_digest(mutated_edge) != digest


def test_compose_dags_is_associative_and_unions_shared_node_deps() -> None:
    seg_a = [
        DagNode(id="a_init", ref="op.a_init"),
        DagNode(id="shared", ref="op.shared", params={"v": 1}, depends_on=["a_init"]),
    ]
    seg_b = [
        DagNode(id="b_init", ref="op.b_init"),
        DagNode(id="shared", ref="op.shared", params={"v": 1}, depends_on=["b_init"]),
        DagNode(id="b_mid", ref="op.b_mid", depends_on=["shared"]),
    ]
    seg_c = [
        DagNode(id="c_init", ref="op.c_init"),
        DagNode(id="shared", ref="op.shared", params={"v": 1}, depends_on=["c_init"]),
        DagNode(id="c_out", ref="op.c_out", depends_on=["b_mid", "c_init"]),
    ]

    left = compose_dags(compose_dags(seg_a, seg_b), seg_c)
    right = compose_dags(seg_a, compose_dags(seg_b, seg_c))

    assert _step_ids(left) == _step_ids(right)
    assert canonical_dag_digest(left) == canonical_dag_digest(right)

    shared_left = next(step for step in left if step.id == "shared")
    shared_right = next(step for step in right if step.id == "shared")
    assert shared_left.depends_on == ["a_init", "b_init", "c_init"]
    assert shared_right.depends_on == ["a_init", "b_init", "c_init"]


def test_compose_dags_rejects_cyclic_composition() -> None:
    left = [DagNode(id="a"), DagNode(id="b", depends_on=["a"])]
    right = [DagNode(id="b"), DagNode(id="a", depends_on=["b"])]
    with pytest.raises(DagValidationError):
        compose_dags(left, right)


def test_compose_dags_rejects_duplicates_within_single_side() -> None:
    dup_left = [DagNode(id="x"), DagNode(id="x")]
    with pytest.raises(DagValidationError):
        compose_dags(dup_left, [DagNode(id="y")])

    dup_right = [DagNode(id="y"), DagNode(id="y")]
    with pytest.raises(DagValidationError):
        compose_dags([DagNode(id="x")], dup_right)


@pytest.mark.parametrize(
    "conflicting_right",
    [
        DagNode(id="shared", kind="det", ref="op.shared", params={"k": 2}, on_error="fail"),
        DagNode(id="shared", kind="det", ref="op.other", params={"k": 1}, on_error="fail"),
        DagNode(id="shared", kind="llm", ref="op.shared", params={"k": 1}, on_error="fail"),
        DagNode(id="shared", kind="det", ref="op.shared", params={"k": 1}, on_error="skip"),
    ],
)
def test_compose_dags_rejects_conflicting_shared_step_definitions(conflicting_right: DagNode) -> None:
    left = [DagNode(id="shared", kind="det", ref="op.shared", params={"k": 1}, on_error="fail")]
    with pytest.raises(DagValidationError):
        compose_dags(left, [conflicting_right])


def test_repo_invariants_router_loc_and_zero_external_coupling() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    forbidden_pkg = "fractal" + "pus"
    src_root = REPO_ROOT / "src" / "smartscript_depot"
    violations: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == forbidden_pkg or alias.name.startswith(f"{forbidden_pkg}."):
                        violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module == forbidden_pkg or module.startswith(f"{forbidden_pkg}."):
                    violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}:{module}")
    assert violations == []
