"""DAG algebra crucible verifying canonical ordering, associativity, and cycle rejection."""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.dag import (
    DagNode,
    DagValidationError,
    canonical_dag_digest,
    canonical_topological_sort_steps,
    compose_dags,
)

__all__ = ["DAGAlgebraCrucibleReceipt", "run_dag_algebra_crucible"]

_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class DAGAlgebraCrucibleReceipt:
    """Immutable receipt capturing DAG algebra crucible verification results."""

    passed: bool
    canonical_digest_sha384: str
    composition_digest_sha384: str
    canonical_order: tuple[str, ...]
    permutation_invariance_ok: bool
    associativity_ok: bool
    cycle_rejection_ok: bool
    permutations_tested: int
    timestamp_utc: str
    violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "passed": self.passed,
            "canonical_digest_sha384": self.canonical_digest_sha384,
            "composition_digest_sha384": self.composition_digest_sha384,
            "canonical_order": list(self.canonical_order),
            "permutation_invariance_ok": self.permutation_invariance_ok,
            "associativity_ok": self.associativity_ok,
            "cycle_rejection_ok": self.cycle_rejection_ok,
            "permutations_tested": self.permutations_tested,
            "timestamp_utc": self.timestamp_utc,
            "violations": list(self.violations),
        }


def _is_sha384_hex(digest: str) -> bool:
    return len(digest) == _SHA384_HEX_LEN and all(ch in _HEX_CHARS for ch in digest)


def _permute_value(value: Any, rng: random.Random) -> Any:
    if isinstance(value, dict):
        items = list(value.items())
        rng.shuffle(items)
        return {key: _permute_value(item_value, rng) for key, item_value in items}
    if isinstance(value, list):
        return [_permute_value(item, rng) for item in value]
    return copy.deepcopy(value)


def _permute_steps(steps: list[DagNode], rng: random.Random) -> list[DagNode]:
    shuffled_steps = list(steps)
    rng.shuffle(shuffled_steps)
    permuted: list[DagNode] = []
    for step in shuffled_steps:
        deps = list(step.depends_on)
        rng.shuffle(deps)
        permuted.append(
            DagNode(
                id=step.id,
                kind=step.kind,
                ref=step.ref,
                params=_permute_value(step.params, rng),
                depends_on=deps,
                on_error=step.on_error,
                _depends_on_explicit=step._depends_on_explicit,
            )
        )
    return permuted


def _build_representative_dag() -> list[DagNode]:
    return [
        DagNode(
            id="ingest",
            kind="det",
            ref="depot://pipeline/ingest",
            params={"source": "batch", "options": {"strict": True, "format": "json", "retries": 2}},
            depends_on=[],
        ),
        DagNode(
            id="audit",
            kind="det",
            ref="depot://pipeline/audit",
            params={"mode": "passive", "tags": ["baseline", "algebra"], "meta": {"tier": 1, "scope": "dag"}},
            depends_on=[],
        ),
        DagNode(
            id="branch_b",
            kind="det",
            ref="depot://pipeline/transform_b",
            params={"weights": {"alpha": 1, "beta": 2, "gamma": 3}},
            depends_on=["ingest"],
        ),
        DagNode(
            id="branch_a",
            kind="det",
            ref="depot://pipeline/transform_a",
            params={"weights": {"delta": 4, "epsilon": 5}},
            depends_on=["ingest"],
        ),
        DagNode(
            id="join",
            kind="det",
            ref="depot://pipeline/join",
            params={"strategy": "merge", "nested": {"x": 10, "y": 20, "z": 30}},
            depends_on=["branch_b", "branch_a"],
        ),
        DagNode(
            id="verify",
            kind="det",
            ref="depot://pipeline/verify",
            params={"checks": {"digest": True, "schema": True}},
            depends_on=["join", "audit"],
        ),
    ]


def _build_composition_segments() -> tuple[list[DagNode], list[DagNode], list[DagNode]]:
    shared_gate_params: dict[str, Any] = {"policy": {"fail_closed": True, "mode": "union"}}
    bridge_ab_params: dict[str, Any] = {"channel": "ab", "version": 1}
    bridge_bc_params: dict[str, Any] = {"channel": "bc", "version": 1}

    segment_a = [
        DagNode(
            id="root_a",
            kind="det",
            ref="depot://seg/a/root",
            params={"label": "a"},
            depends_on=[],
        ),
        DagNode(
            id="bridge_ab",
            kind="det",
            ref="depot://seg/shared/bridge_ab",
            params=copy.deepcopy(bridge_ab_params),
            depends_on=["root_a"],
        ),
        DagNode(
            id="shared_gate",
            kind="det",
            ref="depot://seg/shared/gate",
            params=copy.deepcopy(shared_gate_params),
            depends_on=["root_a"],
        ),
    ]
    segment_b = [
        DagNode(
            id="root_b",
            kind="det",
            ref="depot://seg/b/root",
            params={"label": "b"},
            depends_on=[],
        ),
        DagNode(
            id="bridge_ab",
            kind="det",
            ref="depot://seg/shared/bridge_ab",
            params=copy.deepcopy(bridge_ab_params),
            depends_on=["root_b"],
        ),
        DagNode(
            id="bridge_bc",
            kind="det",
            ref="depot://seg/shared/bridge_bc",
            params=copy.deepcopy(bridge_bc_params),
            depends_on=["bridge_ab"],
        ),
        DagNode(
            id="shared_gate",
            kind="det",
            ref="depot://seg/shared/gate",
            params=copy.deepcopy(shared_gate_params),
            depends_on=["root_b"],
        ),
    ]
    segment_c = [
        DagNode(
            id="root_c",
            kind="det",
            ref="depot://seg/c/root",
            params={"label": "c"},
            depends_on=[],
        ),
        DagNode(
            id="bridge_bc",
            kind="det",
            ref="depot://seg/shared/bridge_bc",
            params=copy.deepcopy(bridge_bc_params),
            depends_on=["root_c"],
        ),
        DagNode(
            id="shared_gate",
            kind="det",
            ref="depot://seg/shared/gate",
            params=copy.deepcopy(shared_gate_params),
            depends_on=["root_c"],
        ),
        DagNode(
            id="c_sink",
            kind="det",
            ref="depot://seg/c/sink",
            params={"label": "sink"},
            depends_on=["bridge_bc", "shared_gate"],
        ),
    ]
    return segment_a, segment_b, segment_c


def _verify_permutation_invariance(
    base_steps: list[DagNode],
    permutations: int,
    rng: random.Random,
    violations: list[str],
) -> tuple[bool, tuple[str, ...], str]:
    base_order = tuple(step.id for step in canonical_topological_sort_steps(base_steps))
    base_digest = canonical_dag_digest(base_steps)
    ok = True

    if not _is_sha384_hex(base_digest):
        ok = False
        violations.append(f"Baseline canonical digest is not 96 lowercase hex chars: {base_digest!r}")

    for trial in range(permutations):
        permuted = _permute_steps(base_steps, rng)
        trial_order = tuple(step.id for step in canonical_topological_sort_steps(permuted))
        trial_digest = canonical_dag_digest(permuted)
        if trial_order != base_order:
            ok = False
            violations.append(
                f"Permutation trial {trial} changed canonical order: {trial_order!r} != {base_order!r}"
            )
        if trial_digest != base_digest or not _is_sha384_hex(trial_digest):
            ok = False
            violations.append(
                f"Permutation trial {trial} changed canonical digest: {trial_digest!r} != {base_digest!r}"
            )

    return ok, base_order, base_digest


def _verify_associativity(violations: list[str]) -> tuple[bool, str]:
    segment_a, segment_b, segment_c = _build_composition_segments()
    left = compose_dags(compose_dags(segment_a, segment_b), segment_c)
    right = compose_dags(segment_a, compose_dags(segment_b, segment_c))

    left_order = tuple(step.id for step in left)
    right_order = tuple(step.id for step in right)
    left_digest = canonical_dag_digest(left)
    right_digest = canonical_dag_digest(right)

    ok = True
    if left_order != right_order:
        ok = False
        violations.append(f"Composition is not associative in order: {left_order!r} != {right_order!r}")
    if left_digest != right_digest:
        ok = False
        violations.append(f"Composition is not associative in digest: {left_digest!r} != {right_digest!r}")
    if not _is_sha384_hex(left_digest):
        ok = False
        violations.append(f"Composition digest is not 96 lowercase hex chars: {left_digest!r}")

    return ok, left_digest


def _verify_cycle_rejection(violations: list[str]) -> bool:
    ok = True

    cyclic_steps = [
        DagNode(id="node_a", kind="det", ref="depot://cycle/a", depends_on=["node_b"]),
        DagNode(id="node_b", kind="det", ref="depot://cycle/b", depends_on=["node_a"]),
    ]
    try:
        canonical_topological_sort_steps(cyclic_steps)
    except DagValidationError:
        pass
    else:
        ok = False
        violations.append("canonical_topological_sort_steps failed to reject a cyclic DAG")

    side_left = [
        DagNode(id="x", kind="det", ref="depot://cycle/x", depends_on=[]),
        DagNode(id="y", kind="det", ref="depot://cycle/y", depends_on=["x"]),
    ]
    side_right = [
        DagNode(id="x", kind="det", ref="depot://cycle/x", depends_on=["y"]),
        DagNode(id="y", kind="det", ref="depot://cycle/y", depends_on=[]),
    ]
    try:
        compose_dags(side_left, side_right)
    except DagValidationError:
        pass
    else:
        ok = False
        violations.append("compose_dags failed to reject a cyclic cross-DAG composition")

    return ok


def run_dag_algebra_crucible(permutations: int = 12, seed: int = 42) -> DAGAlgebraCrucibleReceipt:
    """Run permutation invariance, associativity, and cycle rejection checks on DAG algebra."""
    if permutations < 1:
        msg = f"permutations must be >= 1, got {permutations}"
        raise ValueError(msg)

    rng = random.Random(seed)
    violations: list[str] = []

    base_steps = _build_representative_dag()
    permutation_invariance_ok, canonical_order, canonical_digest = _verify_permutation_invariance(
        base_steps,
        permutations,
        rng,
        violations,
    )
    associativity_ok, composition_digest = _verify_associativity(violations)
    cycle_rejection_ok = _verify_cycle_rejection(violations)

    return DAGAlgebraCrucibleReceipt(
        passed=not violations,
        canonical_digest_sha384=canonical_digest,
        composition_digest_sha384=composition_digest,
        canonical_order=canonical_order,
        permutation_invariance_ok=permutation_invariance_ok,
        associativity_ok=associativity_ok,
        cycle_rejection_ok=cycle_rejection_ok,
        permutations_tested=permutations,
        timestamp_utc=datetime.now(UTC).isoformat(),
        violations=tuple(violations),
    )
