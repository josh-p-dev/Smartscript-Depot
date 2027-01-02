"""Abstract-interpretation evaluators for static bounds, recursion, and DAG steps.

Pure-Python 3.11+ cell split from `bounds_checker.py` (SS-SING-30C, #538).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from smartscript_depot.verification._bounds_models import (
    _FALSE_BRANCH_KEYS,
    _FANOUT_CHILD_KEYS,
    _PIPE_CHILD_KEYS,
    _PRED_KEYS,
    _S1_TIERS,
    _S2_TIERS,
    _TRUE_BRANCH_KEYS,
    _UNARY_CHILD_KEYS,
    BoundsViolation,
    CostModel,
    _as_dict,
    _EvalState,
    _first_present,
    _get_child_list,
    _is_positive_int,
    _is_valid_nonneg_float,
    _is_valid_positive_float,
)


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

    from smartscript_depot.verification.bounds_checker import _eval_manifest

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
