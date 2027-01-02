"""Static Termination, Acyclicity, Depth & Cost Upper-Bound Abstract Interpreter.

Pure-Python 3.11+ compile-time verifier for SmartScript DAG manifests (`smartscript.v2`).
Validates step DAG acyclicity, `uses`/`extends`/`Compose` acyclicity, `Recurse` termination
bounds, and worst-case depth, USD cost, and S2-call budgets against `DoCostLedger`.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.meta.do_router import DoCostLedger
from smartscript_depot.verification._bounds_eval import (  # noqa: F401
    _check_recurse_bound,
    _eval_expr,
    _eval_steps,
    _leaf_cost_and_s2,
    _resolve_ref,
)
from smartscript_depot.verification._bounds_models import (  # noqa: F401
    _FALSE_BRANCH_KEYS,
    _FANOUT_CHILD_KEYS,
    _PIPE_CHILD_KEYS,
    _PRED_KEYS,
    _S1_TIERS,
    _S2_TIERS,
    _TRUE_BRANCH_KEYS,
    _UNARY_CHILD_KEYS,
    BoundsCheckResult,
    BoundsViolation,
    CostModel,
    _as_dict,
    _EvalState,
    _first_present,
    _get_child_list,
    _is_positive_int,
    _is_valid_nonneg_float,
    _is_valid_positive_float,
    _manifest_self_ids,
    _normalize_extends,
    _normalize_uses,
)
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
