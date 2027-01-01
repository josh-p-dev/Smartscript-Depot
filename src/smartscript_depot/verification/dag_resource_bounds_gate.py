"""DAG Resource Bounds Gate (Epic #247, Issue #249).

Pure-Python 3.11+ stdlib gate that checks SmartScript DAG manifests for
acyclicity, structural integrity, and caller-supplied resource envelope bounds
(critical-path depth, memory, time, and node count). Fail-closed: any violation
denies admission.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.dag import DagManifest

_FLOAT_TOLERANCE = 1e-12


def _validate_nonneg_int(name: str, value: int | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"{name} must be a non-negative int or None"
        raise ValueError(msg)


def _validate_nonneg_float(name: str, value: float | None) -> None:
    if value is None:
        return
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0.0
    ):
        msg = f"{name} must be a finite non-negative number or None"
        raise ValueError(msg)


def _is_valid_nonneg_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval >= 0.0


@dataclass(frozen=True)
class ResourceEnvelope:
    """Caller-supplied resource bounds envelope for a DAG manifest."""

    max_critical_path_depth: int | None = None
    max_memory_mb: float | None = None
    max_time_ms: float | None = None
    max_nodes: int | None = None

    def __post_init__(self) -> None:
        _validate_nonneg_int("max_critical_path_depth", self.max_critical_path_depth)
        _validate_nonneg_int("max_nodes", self.max_nodes)
        _validate_nonneg_float("max_memory_mb", self.max_memory_mb)
        _validate_nonneg_float("max_time_ms", self.max_time_ms)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_critical_path_depth": self.max_critical_path_depth,
            "max_memory_mb": self.max_memory_mb,
            "max_time_ms": self.max_time_ms,
            "max_nodes": self.max_nodes,
        }


@dataclass(frozen=True)
class DAGBoundsViolation:
    """Single DAG structural, acyclicity, or resource envelope violation."""

    code: str
    node_path: str
    measured: Any
    limit: Any
    cycle_path: tuple[str, ...] = ()
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "node_path": self.node_path,
            "measured": self.measured,
            "limit": self.limit,
            "cycle_path": list(self.cycle_path),
            "message": self.message,
        }


@dataclass(frozen=True)
class DAGBoundsReceipt:
    """Admission receipt produced by evaluating a DAG against a ResourceEnvelope."""

    admitted: bool
    acyclic: bool
    node_count: int
    edge_count: int
    critical_path_depth: int
    total_memory_mb: float
    total_time_ms: float
    envelope: ResourceEnvelope
    violations: tuple[DAGBoundsViolation, ...]
    evaluated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "admitted": self.admitted,
            "acyclic": self.acyclic,
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "critical_path_depth": self.critical_path_depth,
            "total_memory_mb": self.total_memory_mb,
            "total_time_ms": self.total_time_ms,
            "envelope": self.envelope.to_dict(),
            "violations": [v.to_dict() for v in self.violations],
            "evaluated_at": self.evaluated_at,
        }


def _as_manifest_dict(manifest: Mapping[str, Any] | DagManifest) -> dict[str, Any]:
    if isinstance(manifest, DagManifest):
        return manifest.to_dict()
    return dict(manifest)


def _extract_resource_value(
    step: Mapping[str, Any],
    top_keys: tuple[str, ...],
    nested_key: str,
) -> tuple[bool, Any]:
    for key in top_keys:
        if key in step:
            return (True, step[key])
    resources = step.get("resources")
    if isinstance(resources, Mapping) and nested_key in resources:
        return (True, resources[nested_key])
    return (False, None)


def _parse_steps(
    raw_steps: Any,
    violations: list[DAGBoundsViolation],
) -> tuple[dict[str, Mapping[str, Any]], list[str]]:
    step_map: dict[str, Mapping[str, Any]] = {}
    step_order: list[str] = []

    if raw_steps is None:
        return (step_map, step_order)
    if not isinstance(raw_steps, list):
        violations.append(
            DAGBoundsViolation(
                code="INVALID_STEPS_CONTAINER",
                node_path="manifest.steps",
                measured=type(raw_steps).__name__,
                limit="list",
                message="Manifest steps field must be a list",
            )
        )
        return (step_map, step_order)

    for idx, raw_step in enumerate(raw_steps):
        if not isinstance(raw_step, Mapping):
            violations.append(
                DAGBoundsViolation(
                    code="INVALID_STEP_ENTRY",
                    node_path=f"manifest.steps[{idx}]",
                    measured=type(raw_step).__name__,
                    limit="mapping",
                    message=f"Step at index {idx} must be a mapping",
                )
            )
            continue
        raw_id = raw_step.get("id")
        step_id = raw_id.strip() if isinstance(raw_id, str) else ""
        if not step_id:
            step_id = f"__missing_id_{idx}"
            violations.append(
                DAGBoundsViolation(
                    code="MISSING_STEP_ID",
                    node_path=f"manifest.steps[{idx}]",
                    measured=raw_id,
                    limit="non-empty unique string id",
                    message=f"Step at index {idx} is missing a non-empty string id",
                )
            )
        if step_id in step_map:
            violations.append(
                DAGBoundsViolation(
                    code="DUPLICATE_STEP_ID",
                    node_path=f"manifest.steps[{idx}]",
                    measured=step_id,
                    limit="unique step id",
                    message=f"Duplicate step id {step_id!r}",
                )
            )
            continue
        step_map[step_id] = raw_step
        step_order.append(step_id)

    return (step_map, step_order)


def _build_adjacency(
    step_map: dict[str, Mapping[str, Any]],
    step_order: list[str],
    violations: list[DAGBoundsViolation],
) -> tuple[dict[str, list[str]], int]:
    adj: dict[str, list[str]] = {sid: [] for sid in step_order}
    edge_count = 0

    for sid in step_order:
        raw_deps = step_map[sid].get("depends_on")
        if raw_deps is None:
            deps: list[Any] = []
        elif isinstance(raw_deps, str):
            deps = [raw_deps]
        elif isinstance(raw_deps, (list, tuple)):
            deps = list(raw_deps)
        else:
            deps = []

        for dep in deps:
            dep_id = str(dep).strip()
            if not dep_id:
                continue
            if dep_id not in step_map:
                violations.append(
                    DAGBoundsViolation(
                        code="MISSING_STEP_DEPENDENCY",
                        node_path=f"manifest.steps.{sid}",
                        measured=dep_id,
                        limit="declared step id",
                        message=f"Step {sid!r} depends on unknown step {dep_id!r}",
                    )
                )
            else:
                adj[sid].append(dep_id)
                edge_count += 1

    return (adj, edge_count)


def _detect_cycles(
    step_order: list[str],
    adj: dict[str, list[str]],
    violations: list[DAGBoundsViolation],
) -> bool:
    color: dict[str, int] = dict.fromkeys(step_order, 0)
    stack: list[str] = []
    reported: set[tuple[str, ...]] = set()
    acyclic = True

    def _dfs(node: str) -> None:
        nonlocal acyclic
        color[node] = 1
        stack.append(node)
        for neighbor in adj[node]:
            if color[neighbor] == 1:
                idx = stack.index(neighbor)
                cycle = (*stack[idx:], neighbor)
                if cycle not in reported:
                    reported.add(cycle)
                    acyclic = False
                    violations.append(
                        DAGBoundsViolation(
                            code="DAG_CYCLE_DETECTED",
                            node_path=f"manifest.steps.{node}",
                            measured=len(cycle) - 1,
                            limit=0,
                            cycle_path=cycle,
                            message=f"Cycle detected in steps DAG: {' -> '.join(cycle)}",
                        )
                    )
            elif color[neighbor] == 0:
                _dfs(neighbor)
        stack.pop()
        color[node] = 2

    for sid in step_order:
        if color[sid] == 0:
            _dfs(sid)

    return acyclic


def _compute_critical_path_depth(step_order: list[str], adj: dict[str, list[str]]) -> int:
    memo: dict[str, int] = {}
    visiting: set[str] = set()

    def _depth(node: str) -> int:
        if node in memo:
            return memo[node]
        if node in visiting:
            return 0
        visiting.add(node)
        best = 0
        for dep in adj[node]:
            best = max(best, _depth(dep))
        visiting.remove(node)
        res = 1 + best
        memo[node] = res
        return res

    max_depth = 0
    for sid in step_order:
        max_depth = max(max_depth, _depth(sid))
    return max_depth


def _sum_resources(
    step_map: dict[str, Mapping[str, Any]],
    step_order: list[str],
    violations: list[DAGBoundsViolation],
) -> tuple[float, float]:
    total_memory_mb = 0.0
    total_time_ms = 0.0

    for sid in step_order:
        step = step_map[sid]
        has_mem, raw_mem = _extract_resource_value(
            step, ("memory_mb", "estimated_memory_mb"), "memory_mb"
        )
        if has_mem and raw_mem is not None:
            if _is_valid_nonneg_number(raw_mem):
                total_memory_mb += float(raw_mem)
            else:
                violations.append(
                    DAGBoundsViolation(
                        code="INVALID_RESOURCE_DECLARATION",
                        node_path=f"manifest.steps.{sid}.memory_mb",
                        measured=raw_mem,
                        limit="finite non-negative number",
                        message=f"Step {sid!r} has invalid memory_mb declaration {raw_mem!r}",
                    )
                )

        has_time, raw_time = _extract_resource_value(
            step, ("time_ms", "estimated_time_ms", "duration_ms"), "time_ms"
        )
        if has_time and raw_time is not None:
            if _is_valid_nonneg_number(raw_time):
                total_time_ms += float(raw_time)
            else:
                violations.append(
                    DAGBoundsViolation(
                        code="INVALID_RESOURCE_DECLARATION",
                        node_path=f"manifest.steps.{sid}.time_ms",
                        measured=raw_time,
                        limit="finite non-negative number",
                        message=f"Step {sid!r} has invalid time_ms declaration {raw_time!r}",
                    )
                )

    return (total_memory_mb, total_time_ms)


def _check_envelope(
    *,
    envelope: ResourceEnvelope,
    node_count: int,
    critical_path_depth: int,
    total_memory_mb: float,
    total_time_ms: float,
    violations: list[DAGBoundsViolation],
) -> None:
    if (
        envelope.max_critical_path_depth is not None
        and critical_path_depth > envelope.max_critical_path_depth
    ):
        violations.append(
            DAGBoundsViolation(
                code="CRITICAL_PATH_DEPTH_EXCEEDED",
                node_path="manifest",
                measured=critical_path_depth,
                limit=envelope.max_critical_path_depth,
                message=(
                    f"Critical path depth {critical_path_depth} exceeds "
                    f"envelope limit {envelope.max_critical_path_depth}"
                ),
            )
        )

    if (
        envelope.max_memory_mb is not None
        and total_memory_mb > envelope.max_memory_mb + _FLOAT_TOLERANCE
    ):
        violations.append(
            DAGBoundsViolation(
                code="MEMORY_ENVELOPE_EXCEEDED",
                node_path="manifest",
                measured=round(total_memory_mb, 6),
                limit=envelope.max_memory_mb,
                message=(
                    f"Total memory {round(total_memory_mb, 6)} MB exceeds "
                    f"envelope limit {envelope.max_memory_mb} MB"
                ),
            )
        )

    if (
        envelope.max_time_ms is not None
        and total_time_ms > envelope.max_time_ms + _FLOAT_TOLERANCE
    ):
        violations.append(
            DAGBoundsViolation(
                code="TIME_ENVELOPE_EXCEEDED",
                node_path="manifest",
                measured=round(total_time_ms, 6),
                limit=envelope.max_time_ms,
                message=(
                    f"Total time {round(total_time_ms, 6)} ms exceeds "
                    f"envelope limit {envelope.max_time_ms} ms"
                ),
            )
        )

    if envelope.max_nodes is not None and node_count > envelope.max_nodes:
        violations.append(
            DAGBoundsViolation(
                code="NODE_COUNT_ENVELOPE_EXCEEDED",
                node_path="manifest",
                measured=node_count,
                limit=envelope.max_nodes,
                message=f"Node count {node_count} exceeds envelope limit {envelope.max_nodes}",
            )
        )


def evaluate_dag_resource_bounds(
    manifest: Mapping[str, Any] | DagManifest,
    envelope: ResourceEnvelope,
) -> DAGBoundsReceipt:
    """Evaluate a DAG manifest against a caller-supplied ResourceEnvelope."""
    if not isinstance(envelope, ResourceEnvelope):
        msg = "envelope must be a ResourceEnvelope instance"
        raise TypeError(msg)

    data = _as_manifest_dict(manifest)
    violations: list[DAGBoundsViolation] = []

    step_map, step_order = _parse_steps(data.get("steps"), violations)
    adj, edge_count = _build_adjacency(step_map, step_order, violations)
    total_memory_mb, total_time_ms = _sum_resources(step_map, step_order, violations)
    acyclic = _detect_cycles(step_order, adj, violations)
    critical_path_depth = _compute_critical_path_depth(step_order, adj)
    node_count = len(step_order)

    _check_envelope(
        envelope=envelope,
        node_count=node_count,
        critical_path_depth=critical_path_depth,
        total_memory_mb=total_memory_mb,
        total_time_ms=total_time_ms,
        violations=violations,
    )

    return DAGBoundsReceipt(
        admitted=len(violations) == 0,
        acyclic=acyclic,
        node_count=node_count,
        edge_count=edge_count,
        critical_path_depth=critical_path_depth,
        total_memory_mb=round(total_memory_mb, 6),
        total_time_ms=round(total_time_ms, 6),
        envelope=envelope,
        violations=tuple(violations),
        evaluated_at=datetime.now(UTC).isoformat(),
    )
