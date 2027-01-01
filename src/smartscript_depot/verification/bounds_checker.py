"""Static Termination, Acyclicity, Depth & Cost Upper-Bound Abstract Interpreter.

Pure-Python 3.11+ compile-time verifier for SmartScript DAG manifests (`smartscript.v2`).
Validates step DAG acyclicity, `uses`/`extends`/`Compose` acyclicity, `Recurse` termination
bounds, and worst-case depth, USD cost, and S2-call budgets against `DoCostLedger`.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.meta.do_router import DoCostLedger
from smartscript_depot.verification.dag_resource_bounds_gate import (
    DAGBoundsReceipt,
    ResourceEnvelope,
    evaluate_dag_resource_bounds,
)

__all__ = [
    "BoundsCheckResult",
    "BoundsViolation",
    "CostModel",
    "DAGBoundsReceipt",
    "ResourceEnvelope",
    "check_manifest_bounds",
    "evaluate_dag_resource_bounds",
]

_S2_TIERS = frozenset({"s2_deep", "s2_fast", "s2", "s2_curious", "embedded_s2"})
_S1_TIERS = frozenset({"s1_gate", "s1", "jev_s1"})
_PIPE_CHILD_KEYS = ("steps", "stages", "items", "children")
_FANOUT_CHILD_KEYS = ("branches", "arms", "children", "steps")
_UNARY_CHILD_KEYS = ("body", "step", "fn", "inner", "target", "pred", "predicate")
_PRED_KEYS = ("pred", "predicate", "cond", "condition")
_TRUE_BRANCH_KEYS = ("on_true", "then", "true_branch")
_FALSE_BRANCH_KEYS = ("on_false", "else", "else_branch", "false_branch")


@dataclass(frozen=True)
class CostModel:
    """Static upper-bound cost and default-factor parameters."""

    s0_call_cost_usd: float = 0.0
    s1_call_cost_usd: float = 0.0005
    s2_call_cost_usd: float = 0.01
    http_call_cost_usd: float = 0.002
    process_call_cost_usd: float = 0.001
    default_recurse_depth: int = 16
    default_map_factor: int = 1


@dataclass(frozen=True)
class BoundsViolation:
    """Single static bounds, acyclicity, or termination violation."""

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
class BoundsCheckResult:
    """Aggregate result of static bounds, acyclicity, and termination verification."""

    ok: bool
    acyclic: bool
    termination_proved: bool
    max_depth_bound: int
    max_cost_usd_bound: float
    max_s2_calls_bound: int
    recurse_nodes_checked: int
    violations: tuple[BoundsViolation, ...]
    warnings: tuple[str, ...]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "acyclic": self.acyclic,
            "termination_proved": self.termination_proved,
            "max_depth_bound": self.max_depth_bound,
            "max_cost_usd_bound": self.max_cost_usd_bound,
            "max_s2_calls_bound": self.max_s2_calls_bound,
            "recurse_nodes_checked": self.recurse_nodes_checked,
            "violations": [v.to_dict() for v in self.violations],
            "warnings": list(self.warnings),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class _EvalState:
    cost_model: CostModel
    require_explicit_recurse_bounds: bool
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest] | None
    violations: list[BoundsViolation]
    warnings: list[str]
    acyclic: bool = True
    termination_proved: bool = True
    recurse_nodes_checked: int = 0


def _as_dict(manifest: Mapping[str, Any] | DagManifest) -> dict[str, Any]:
    if isinstance(manifest, DagManifest):
        return manifest.to_dict()
    return dict(manifest)


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_valid_positive_float(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval > 0.0


def _is_valid_nonneg_float(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval >= 0.0


def _manifest_self_ids(data: Mapping[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in ("id", "uri"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            ids.add(val.strip())
    meta = data.get("metadata")
    if isinstance(meta, Mapping):
        for key in ("uri", "id"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                ids.add(val.strip())
    return ids


def _first_present(node: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in node and node[key] is not None:
            return node[key]
    return None


def _get_child_list(node: Mapping[str, Any], keys: tuple[str, ...]) -> list[Any]:
    for key in keys:
        val = node.get(key)
        if isinstance(val, list):
            return val
    return []


def _normalize_extends(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []


def _normalize_uses(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []


def _resolve_ref(
    ref: str,
    *,
    code: str,
    node_path: str,
    active_stack: tuple[str, ...],
    self_ids: set[str],
    state: _EvalState,
    aggregate_cost: bool,
) -> tuple[float, int, int]:
    """Check ref for cycles and optionally load & evaluate transitive bounds."""
    clean_ref = ref.strip()
    if not clean_ref:
        return (0.0, 0, 0)

    if clean_ref in active_stack:
        idx = active_stack.index(clean_ref)
        cycle = (*active_stack[idx:], clean_ref)
        state.acyclic = False
        state.violations.append(
            BoundsViolation(
                code=code,
                node_path=node_path,
                measured=len(cycle) - 1,
                limit=0,
                cycle_path=cycle,
                message=f"Cycle detected in {code.lower()}: {' -> '.join(cycle)}",
            )
        )
        return (0.0, 0, 0)

    if clean_ref in self_ids:
        origin = active_stack[-1] if active_stack else clean_ref
        cycle = (origin, clean_ref)
        state.acyclic = False
        state.violations.append(
            BoundsViolation(
                code=code,
                node_path=node_path,
                measured=1,
                limit=0,
                cycle_path=cycle,
                message=f"Direct self-reference detected: {origin} -> {clean_ref}",
            )
        )
        return (0.0, 0, 0)

    if state.manifest_loader is None:
        return (0.0, 0, 0)

    try:
        loaded = state.manifest_loader(clean_ref)
    except (KeyError, LookupError, ValueError, TypeError, OSError, RuntimeError) as exc:
        state.violations.append(
            BoundsViolation(
                code="REF_LOAD_FAILED",
                node_path=node_path,
                measured=clean_ref,
                limit="resolvable manifest ref",
                message=f"Failed to load referenced manifest {clean_ref!r}: {exc}",
            )
        )
        return (0.0, 0, 0)
    if loaded is None:
        state.violations.append(
            BoundsViolation(
                code="REF_LOAD_FAILED",
                node_path=node_path,
                measured=clean_ref,
                limit="resolvable manifest ref",
                message=f"Referenced manifest {clean_ref!r} resolved to None",
            )
        )
        return (0.0, 0, 0)

    child_dict = _as_dict(loaded)
    next_stack = (*active_stack, clean_ref)
    c_cost, c_s2, c_depth = _eval_manifest(
        child_dict,
        state=state,
        active_stack=next_stack,
        path_prefix=f"{node_path}({clean_ref})",
    )
    if aggregate_cost:
        return (c_cost, c_s2, c_depth)
    return (0.0, 0, 0)


def _check_recurse_bound(
    node: Mapping[str, Any],
    *,
    node_path: str,
    state: _EvalState,
) -> int:
    """Validate recursion bound and return effective iteration bound (>= 0)."""
    state.recurse_nodes_checked += 1

    if node.get("unbounded"):
        state.termination_proved = False
        state.violations.append(
            BoundsViolation(
                code="UNBOUNDED_RECURSION",
                node_path=node_path,
                measured="unbounded",
                limit=state.cost_model.default_recurse_depth,
                message=f"Recurse at {node_path} is explicitly marked unbounded",
            )
        )
        return state.cost_model.default_recurse_depth

    if "max_depth" in node:
        raw_depth = node["max_depth"]
        if not _is_positive_int(raw_depth):
            state.termination_proved = False
            state.violations.append(
                BoundsViolation(
                    code="UNBOUNDED_RECURSION",
                    node_path=node_path,
                    measured=raw_depth,
                    limit="positive int",
                    message=f"Recurse at {node_path} has invalid max_depth={raw_depth!r}",
                )
            )
            return state.cost_model.default_recurse_depth
        return int(raw_depth)

    if state.require_explicit_recurse_bounds:
        state.termination_proved = False
        state.violations.append(
            BoundsViolation(
                code="MISSING_RECURSE_BOUND",
                node_path=node_path,
                measured=None,
                limit="explicit positive int max_depth",
                message=f"Recurse at {node_path} omitted required max_depth",
            )
        )
        return state.cost_model.default_recurse_depth

    default_d = state.cost_model.default_recurse_depth
    state.warnings.append(f"recurse at {node_path} omitted max_depth; assumed host default {default_d}")
    return default_d


def _leaf_cost_and_s2(node: Mapping[str, Any], op: str, cost_model: CostModel) -> tuple[float, int]:
    """Compute (cost_usd, s2_calls) for a leaf expr node."""
    tier = str(node.get("tier") or "").strip().lower()

    default_cost = cost_model.s0_call_cost_usd
    default_s2 = 0

    if tier in _S2_TIERS:
        default_cost = cost_model.s2_call_cost_usd
        default_s2 = 1
    elif op == "judge" or tier in _S1_TIERS:
        default_cost = cost_model.s1_call_cost_usd
        default_s2 = 0
    elif op == "invoke":
        kind = str(node.get("kind") or "").strip().lower()
        if kind == "http":
            default_cost = cost_model.http_call_cost_usd
        elif kind == "process":
            default_cost = cost_model.process_call_cost_usd

    explicit_cost = node.get("cost_usd")
    if explicit_cost is None:
        explicit_cost = node.get("max_cost_usd")
    cost = (
        max(default_cost, float(explicit_cost))
        if _is_valid_nonneg_float(explicit_cost)
        else default_cost
    )

    explicit_s2 = node.get("s2_calls")
    if isinstance(explicit_s2, int) and not isinstance(explicit_s2, bool) and explicit_s2 >= 0:
        s2_calls = max(default_s2, int(explicit_s2))
    else:
        s2_calls = default_s2

    return (cost, s2_calls)


def _eval_expr(
    node: Any,
    *,
    path: str,
    active_stack: tuple[str, ...],
    self_ids: set[str],
    state: _EvalState,
) -> tuple[float, int, int]:
    """Abstractly interpret an `expr` AST node, returning (cost_usd, s2_calls, depth)."""
    if not isinstance(node, Mapping):
        return (0.0, 0, 0)

    op = str(node.get("op") or node.get("combinator") or node.get("type") or "").strip().lower()
    cm = state.cost_model

    if op == "pipe":
        children = _get_child_list(node, _PIPE_CHILD_KEYS)
        if not children:
            return (0.0, 0, 0)
        total_cost = 0.0
        total_s2 = 0
        max_child_depth = 0
        for idx, child in enumerate(children):
            c_cost, c_s2, c_depth = _eval_expr(
                child,
                path=f"{path}.steps[{idx}]",
                active_stack=active_stack,
                self_ids=self_ids,
                state=state,
            )
            total_cost += c_cost
            total_s2 += c_s2
            max_child_depth = max(max_child_depth, c_depth)
        return (total_cost, total_s2, 1 + max_child_depth)

    if op in ("fanout", "race"):
        children = _get_child_list(node, _FANOUT_CHILD_KEYS)
        if not children:
            return (0.0, 0, 0)
        total_cost = 0.0
        total_s2 = 0
        max_child_depth = 0
        for idx, child in enumerate(children):
            c_cost, c_s2, c_depth = _eval_expr(
                child,
                path=f"{path}.branches[{idx}]",
                active_stack=active_stack,
                self_ids=self_ids,
                state=state,
            )
            total_cost += c_cost
            total_s2 += c_s2
            max_child_depth = max(max_child_depth, c_depth)
        return (total_cost, total_s2, 1 + max_child_depth)

    if op == "speculate":
        arms: list[tuple[str, Any]] = []
        fast = _first_present(node, ("fast_arm", "fast"))
        deep = _first_present(node, ("deep_arm", "deep"))
        if fast is not None:
            arms.append(("fast_arm", fast))
        if deep is not None:
            arms.append(("deep_arm", deep))
        if not arms:
            fallback = _get_child_list(node, ("arms", "branches", "children"))
            arms = [(f"arms[{i}]", child) for i, child in enumerate(fallback)]
        if not arms:
            return (0.0, 0, 0)
        total_cost = 0.0
        total_s2 = 0
        max_child_depth = 0
        for label, arm in arms:
            c_cost, c_s2, c_depth = _eval_expr(
                arm,
                path=f"{path}.{label}",
                active_stack=active_stack,
                self_ids=self_ids,
                state=state,
            )
            total_cost += c_cost
            total_s2 += c_s2
            max_child_depth = max(max_child_depth, c_depth)
        return (total_cost, total_s2, 1 + max_child_depth)

    if op == "branch":
        pred = _first_present(node, _PRED_KEYS)
        on_true = _first_present(node, _TRUE_BRANCH_KEYS)
        on_false = _first_present(node, _FALSE_BRANCH_KEYS)
        p_cost, p_s2, p_depth = _eval_expr(
            pred, path=f"{path}.pred", active_stack=active_stack, self_ids=self_ids, state=state
        )
        t_cost, t_s2, t_depth = _eval_expr(
            on_true, path=f"{path}.on_true", active_stack=active_stack, self_ids=self_ids, state=state
        )
        f_cost, f_s2, f_depth = _eval_expr(
            on_false, path=f"{path}.on_false", active_stack=active_stack, self_ids=self_ids, state=state
        )
        return (
            p_cost + max(t_cost, f_cost),
            p_s2 + max(t_s2, f_s2),
            1 + max(p_depth, t_depth, f_depth),
        )

    if op == "map":
        inner = _first_present(node, _UNARY_CHILD_KEYS)
        raw_factor = node.get("max_items") or node.get("batch_size") or cm.default_map_factor
        factor = int(raw_factor) if _is_positive_int(raw_factor) else cm.default_map_factor
        c_cost, c_s2, c_depth = _eval_expr(
            inner, path=f"{path}.body", active_stack=active_stack, self_ids=self_ids, state=state
        )
        return (factor * c_cost, factor * c_s2, 1 + c_depth)

    if op == "recurse":
        d = _check_recurse_bound(node, node_path=path, state=state)
        inner = _first_present(node, _UNARY_CHILD_KEYS)
        c_cost, c_s2, c_depth = _eval_expr(
            inner, path=f"{path}.body", active_stack=active_stack, self_ids=self_ids, state=state
        )
        body_cost = d * c_cost
        max_budget = node.get("max_budget_usd")
        if _is_valid_positive_float(max_budget):
            body_cost = min(body_cost, float(max_budget))
        body_s2 = d * c_s2
        budget = node.get("budget")
        if _is_positive_int(budget) and c_s2 > 0:
            body_s2 = min(body_s2, int(budget))
        return (body_cost, body_s2, d + c_depth)

    if op in ("filter", "partial", "adapt", "fence"):
        inner = _first_present(node, _UNARY_CHILD_KEYS)
        if isinstance(inner, Mapping):
            c_cost, c_s2, c_depth = _eval_expr(
                inner, path=f"{path}.body", active_stack=active_stack, self_ids=self_ids, state=state
            )
            return (c_cost, c_s2, 1 + c_depth)
        cost, s2 = _leaf_cost_and_s2(node, op, cm)
        return (cost, s2, 1)

    if op == "compose":
        ref = str(node.get("ref") or "").strip()
        if ref:
            r_cost, r_s2, r_depth = _resolve_ref(
                ref,
                code="USES_CYCLE_DETECTED",
                node_path=path,
                active_stack=active_stack,
                self_ids=self_ids,
                state=state,
                aggregate_cost=True,
            )
            return (r_cost, r_s2, 1 + r_depth)
        return (0.0, 0, 1)

    cost, s2 = _leaf_cost_and_s2(node, op, cm)
    return (cost, s2, 1)


def _eval_steps(
    steps: list[Any],
    *,
    path_prefix: str,
    active_stack: tuple[str, ...],
    self_ids: set[str],
    state: _EvalState,
) -> tuple[float, int, int]:
    """Validate `steps` DAG acyclicity & dependencies, returning (cost_usd, s2_calls, depth)."""
    if not steps:
        return (0.0, 0, 0)

    cm = state.cost_model
    step_map: dict[str, Mapping[str, Any]] = {}
    step_order: list[str] = []

    for idx, raw_step in enumerate(steps):
        if not isinstance(raw_step, Mapping):
            continue
        raw_id = raw_step.get("id")
        step_id = raw_id.strip() if isinstance(raw_id, str) else ""
        if not step_id:
            step_id = f"__missing_id_{idx}"
            state.violations.append(
                BoundsViolation(
                    code="MISSING_STEP_ID",
                    node_path=f"{path_prefix}.steps[{idx}]",
                    measured=raw_id,
                    limit="non-empty unique step id",
                    message=f"Step at index {idx} is missing a non-empty string id",
                )
            )
        if step_id in step_map:
            state.violations.append(
                BoundsViolation(
                    code="DUPLICATE_STEP_ID",
                    node_path=f"{path_prefix}.steps[{idx}]",
                    measured=step_id,
                    limit="unique step id",
                    message=f"Duplicate step id {step_id!r}",
                )
            )
            continue
        step_map[step_id] = raw_step
        step_order.append(step_id)

    adj: dict[str, list[str]] = {sid: [] for sid in step_order}
    for sid in step_order:
        raw_deps = step_map[sid].get("depends_on") or []
        if isinstance(raw_deps, str):
            raw_deps = [raw_deps]
        for dep in raw_deps:
            dep_id = str(dep).strip()
            if not dep_id:
                continue
            if dep_id not in step_map:
                state.violations.append(
                    BoundsViolation(
                        code="MISSING_STEP_DEPENDENCY",
                        node_path=f"{path_prefix}.steps.{sid}",
                        measured=dep_id,
                        limit="declared step id",
                        message=f"Step {sid!r} depends on unknown step {dep_id!r}",
                    )
                )
            else:
                adj[sid].append(dep_id)

    # 3-color DFS for cycle detection (0=unvisited, 1=visiting, 2=visited)
    color: dict[str, int] = {sid: 0 for sid in step_order}
    dfs_stack: list[str] = []
    reported_cycles: set[tuple[str, ...]] = set()

    def _dfs_cycle(u: str) -> None:
        color[u] = 1
        dfs_stack.append(u)
        for v in adj[u]:
            if color[v] == 1:
                idx = dfs_stack.index(v)
                cycle = (*dfs_stack[idx:], v)
                if cycle not in reported_cycles:
                    reported_cycles.add(cycle)
                    state.acyclic = False
                    state.violations.append(
                        BoundsViolation(
                            code="DAG_CYCLE_DETECTED",
                            node_path=f"{path_prefix}.steps.{u}",
                            measured=len(cycle) - 1,
                            limit=0,
                            cycle_path=cycle,
                            message=f"Cycle detected in steps DAG: {' -> '.join(cycle)}",
                        )
                    )
            elif color[v] == 0:
                _dfs_cycle(v)
        dfs_stack.pop()
        color[u] = 2

    for sid in step_order:
        if color[sid] == 0:
            _dfs_cycle(sid)

    # Compute per-step cost, s2, and extra recursion depth
    total_cost = 0.0
    total_s2 = 0
    step_extra_depth: dict[str, int] = {}

    for sid in step_order:
        step = step_map[sid]
        kind = str(step.get("kind") or "det").strip().lower()
        params = step.get("params") if isinstance(step.get("params"), Mapping) else {}
        step_path = f"{path_prefix}.steps.{sid}"

        s_cost = cm.s0_call_cost_usd
        s_s2 = 0
        s_depth_add = 1

        if kind in _S1_TIERS:
            s_cost = cm.s1_call_cost_usd
        elif kind in _S2_TIERS:
            s_cost = cm.s2_call_cost_usd
            s_s2 = 1
        elif kind == "http":
            s_cost = cm.http_call_cost_usd
        elif kind == "process":
            s_cost = cm.process_call_cost_usd
        elif kind == "call":
            ref = str(step.get("ref") or "").strip()
            if ref:
                r_cost, r_s2, r_depth = _resolve_ref(
                    ref,
                    code="USES_CYCLE_DETECTED",
                    node_path=step_path,
                    active_stack=active_stack,
                    self_ids=self_ids,
                    state=state,
                    aggregate_cost=True,
                )
                s_cost = r_cost
                s_s2 = r_s2
                s_depth_add = 1 + r_depth
        elif kind == "recurse":
            recurse_node = dict(params)
            if "max_depth" not in recurse_node and "max_depth" in step:
                recurse_node["max_depth"] = step["max_depth"]
            if "unbounded" not in recurse_node and "unbounded" in step:
                recurse_node["unbounded"] = step["unbounded"]
            d = _check_recurse_bound(recurse_node, node_path=step_path, state=state)
            inner_expr = _first_present(params, _UNARY_CHILD_KEYS)
            if isinstance(inner_expr, Mapping):
                c_cost, c_s2, c_depth = _eval_expr(
                    inner_expr,
                    path=f"{step_path}.body",
                    active_stack=active_stack,
                    self_ids=self_ids,
                    state=state,
                )
                s_cost = d * c_cost
                s_s2 = d * c_s2
                s_depth_add = d + c_depth
            else:
                s_depth_add = d

        total_cost += s_cost
        total_s2 += s_s2
        step_extra_depth[sid] = s_depth_add

    # Longest path depth across acyclic steps
    depth_memo: dict[str, int] = {}
    visiting_depth: set[str] = set()

    def _longest_depth(u: str) -> int:
        if u in depth_memo:
            return depth_memo[u]
        if u in visiting_depth:
            return 0
        visiting_depth.add(u)
        best_dep = 0
        for v in adj[u]:
            d = _longest_depth(v)
            best_dep = max(best_dep, d)
        visiting_depth.remove(u)
        res = step_extra_depth.get(u, 1) + best_dep
        depth_memo[u] = res
        return res

    max_dag_depth = 0
    for sid in step_order:
        d = _longest_depth(sid)
        max_dag_depth = max(max_dag_depth, d)

    return (total_cost, total_s2, max_dag_depth)


def _eval_manifest(
    data: Mapping[str, Any],
    *,
    state: _EvalState,
    active_stack: tuple[str, ...],
    path_prefix: str,
) -> tuple[float, int, int]:
    """Evaluate a manifest dict for acyclicity, termination, and (cost, s2, depth)."""
    self_ids = _manifest_self_ids(data)
    if not active_stack and self_ids:
        primary_id = str(data.get("id") or data.get("uri") or "").strip()
        if primary_id:
            active_stack = (primary_id,)

    # 1. Check `extends` acyclicity
    for idx, ext_ref in enumerate(_normalize_extends(data.get("extends"))):
        _resolve_ref(
            ext_ref,
            code="EXTENDS_CYCLE_DETECTED",
            node_path=f"{path_prefix}.extends[{idx}]",
            active_stack=active_stack,
            self_ids=self_ids,
            state=state,
            aggregate_cost=False,
        )

    # 2. Check `uses` acyclicity & transitive bounds
    uses_cost = 0.0
    uses_s2 = 0
    uses_depth = 0
    for idx, use_ref in enumerate(_normalize_uses(data.get("uses"))):
        u_cost, u_s2, u_depth = _resolve_ref(
            use_ref,
            code="USES_CYCLE_DETECTED",
            node_path=f"{path_prefix}.uses[{idx}]",
            active_stack=active_stack,
            self_ids=self_ids,
            state=state,
            aggregate_cost=True,
        )
        uses_cost += u_cost
        uses_s2 += u_s2
        uses_depth = max(uses_depth, u_depth)

    # 3. Evaluate `expr` if present
    expr_cost = 0.0
    expr_s2 = 0
    expr_depth = 0
    raw_expr = data.get("expr")
    if isinstance(raw_expr, Mapping):
        expr_cost, expr_s2, expr_depth = _eval_expr(
            raw_expr,
            path=f"{path_prefix}.expr",
            active_stack=active_stack,
            self_ids=self_ids,
            state=state,
        )

    # 4. Evaluate `steps` if present
    steps_cost = 0.0
    steps_s2 = 0
    steps_depth = 0
    raw_steps = data.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        steps_cost, steps_s2, steps_depth = _eval_steps(
            raw_steps,
            path_prefix=path_prefix,
            active_stack=active_stack,
            self_ids=self_ids,
            state=state,
        )

    # Combine expr & steps via max, plus transitive uses when manifest_loader resolved them
    base_cost = max(expr_cost, steps_cost) + uses_cost
    base_s2 = max(expr_s2, steps_s2) + uses_s2
    base_depth = max(expr_depth, steps_depth, uses_depth)
    return (base_cost, base_s2, base_depth)


def check_manifest_bounds(
    manifest: Mapping[str, Any] | DagManifest,
    *,
    ledger: DoCostLedger | None = None,
    max_depth: int = 32,
    max_cost_usd: float | None = None,
    max_s2_calls: int | None = None,
    require_explicit_recurse_bounds: bool = False,
    cost_model: CostModel | None = None,
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest] | None = None,
    resource_envelope: ResourceEnvelope | None = None,
) -> BoundsCheckResult:
    """Statically verify acyclicity, termination, depth, cost, and S2-call bounds."""
    t0 = time.perf_counter()

    # 1. Resolve effective limits
    if ledger is not None:
        ledger_rem_cost = max(0.0, float(ledger.max_cost_usd) - float(ledger.spent_usd))
        ledger_rem_s2 = max(0, int(ledger.max_s2_calls) - int(ledger.s2_calls))
        effective_max_cost = (
            min(ledger_rem_cost, float(max_cost_usd)) if max_cost_usd is not None else ledger_rem_cost
        )
        effective_max_s2 = min(ledger_rem_s2, int(max_s2_calls)) if max_s2_calls is not None else ledger_rem_s2
    else:
        effective_max_cost = 1.0 if max_cost_usd is None else float(max_cost_usd)
        effective_max_s2 = 8 if max_s2_calls is None else int(max_s2_calls)

    cm = cost_model or CostModel()
    state = _EvalState(
        cost_model=cm,
        require_explicit_recurse_bounds=require_explicit_recurse_bounds,
        manifest_loader=manifest_loader,
        violations=[],
        warnings=[],
    )

    data = _as_dict(manifest)
    total_cost, total_s2, total_depth = _eval_manifest(
        data,
        state=state,
        active_stack=(),
        path_prefix="manifest",
    )

    # 2. Check aggregate bounds against effective limits
    if total_depth > max_depth:
        state.violations.append(
            BoundsViolation(
                code="DEPTH_LIMIT_EXCEEDED",
                node_path="manifest",
                measured=total_depth,
                limit=max_depth,
                message=f"Static depth bound {total_depth} exceeds max_depth {max_depth}",
            )
        )

    if total_cost > effective_max_cost + 1e-12:
        state.violations.append(
            BoundsViolation(
                code="COST_LIMIT_EXCEEDED",
                node_path="manifest",
                measured=round(total_cost, 6),
                limit=round(effective_max_cost, 6),
                message=f"Static cost bound ${total_cost:.4f} exceeds limit ${effective_max_cost:.4f}",
            )
        )

    if total_s2 > effective_max_s2:
        state.violations.append(
            BoundsViolation(
                code="S2_CALL_LIMIT_EXCEEDED",
                node_path="manifest",
                measured=total_s2,
                limit=effective_max_s2,
                message=f"Static S2 call bound {total_s2} exceeds limit {effective_max_s2}",
            )
        )

    if resource_envelope is not None:
        receipt = evaluate_dag_resource_bounds(data, resource_envelope)
        if not receipt.acyclic:
            state.acyclic = False
        seen = {(v.code, v.node_path, v.cycle_path) for v in state.violations}
        for gv in receipt.violations:
            key = (gv.code, gv.node_path, gv.cycle_path)
            if key not in seen:
                seen.add(key)
                state.violations.append(
                    BoundsViolation(
                        code=gv.code,
                        node_path=gv.node_path,
                        measured=gv.measured,
                        limit=gv.limit,
                        cycle_path=gv.cycle_path,
                        message=gv.message,
                    )
                )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    violations = tuple(state.violations)
    return BoundsCheckResult(
        ok=len(violations) == 0,
        acyclic=state.acyclic,
        termination_proved=state.termination_proved,
        max_depth_bound=total_depth,
        max_cost_usd_bound=round(total_cost, 6),
        max_s2_calls_bound=total_s2,
        recurse_nodes_checked=state.recurse_nodes_checked,
        violations=violations,
        warnings=tuple(state.warnings),
        elapsed_ms=round(elapsed_ms, 4),
    )
