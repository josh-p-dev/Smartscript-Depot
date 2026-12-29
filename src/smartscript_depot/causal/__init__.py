"""Causal failure debugging, Shapley attribution, counterfactual interventions, and delta debugging."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from smartscript_depot.causal.ddmin import DdminResult, DeltaDebugMinimizer
from smartscript_depot.causal.interventions import (
    HEALTHY_BASELINE,
    CausalDag,
    CausalStepNode,
    CounterfactualIntervener,
    DagRunObservation,
    InterventionResult,
    StepOutcome,
    make_recorded_replay_hook,
)
from smartscript_depot.causal.receipts import (
    CAUSAL_BLAME_SCHEMA_VERSION,
    ActualCauseWitnessV1,
    BlameAttributionV1,
    CausalBlameReceiptV1,
    RepairHintV1,
    canonical_json_dumps,
    compute_causal_receipt_digest,
)
from smartscript_depot.causal.shapley import (
    ShapleyAttribution,
    ShapleyAxiomReport,
    ShapleyResult,
    compute_shapley_values,
    exact_shapley_values,
    monte_carlo_shapley_values,
    verify_shapley_axioms,
)

__all__ = [
    # receipts
    "CAUSAL_BLAME_SCHEMA_VERSION",
    # interventions
    "HEALTHY_BASELINE",
    "ActualCauseWitnessV1",
    "BlameAttributionV1",
    "CausalBlameReceiptV1",
    "CausalDag",
    "CausalStepNode",
    "CounterfactualIntervener",
    "DagRunObservation",
    # ddmin
    "DdminResult",
    "DeltaDebugMinimizer",
    "InterventionResult",
    "RepairHintV1",
    # shapley
    "ShapleyAttribution",
    "ShapleyAxiomReport",
    "ShapleyResult",
    "StepOutcome",
    "canonical_json_dumps",
    "compute_causal_receipt_digest",
    "compute_shapley_values",
    # facade
    "diagnose_dag_failure",
    "exact_shapley_values",
    "make_recorded_replay_hook",
    "monte_carlo_shapley_values",
    "verify_shapley_axioms",
]

_HOTSPOT_SHARE_THRESHOLD = 0.35


def _extract_shapley_value(result: ShapleyResult, node_id: str) -> float:
    """Defensively extract a node's Shapley value from ``result.values`` or ``result.attributions``."""
    values = getattr(result, "values", None)
    if isinstance(values, dict) and node_id in values:
        return float(values[node_id])

    attributions = getattr(result, "attributions", None)
    if isinstance(attributions, dict) and node_id in attributions:
        entry = attributions[node_id]
        if hasattr(entry, "value"):
            return float(entry.value)
        return float(entry)

    return 0.0


def _extract_observation_metrics(observation: Any) -> tuple[bool, float, float]:
    """Extract ``(failed, total_cost_usd, total_latency_ms)`` from a ``DagRunObservation``."""
    failed = bool(getattr(observation, "failed", False))
    cost = float(getattr(observation, "total_cost_usd", getattr(observation, "cost_usd", 0.0)))
    latency = float(getattr(observation, "total_latency_ms", getattr(observation, "latency_ms", 0.0)))
    return failed, cost, latency


def _extract_intervention_deltas(
    result: Any,
    baseline_failed: bool,
    baseline_cost: float,
    baseline_latency: float,
) -> tuple[float, float, float]:
    """Extract ``(failure_delta, cost_delta_usd, latency_delta_ms)`` from an ``InterventionResult``."""
    intervened_obs = getattr(result, "intervened", None)
    if intervened_obs is not None:
        int_failed, int_cost, int_latency = _extract_observation_metrics(intervened_obs)
    else:
        int_failed = bool(getattr(result, "intervened_failed", getattr(result, "failed", baseline_failed)))
        int_cost = float(getattr(result, "total_cost_usd", getattr(result, "cost_usd", baseline_cost)))
        int_latency = float(getattr(result, "total_latency_ms", getattr(result, "latency_ms", baseline_latency)))

    raw_failure_delta = getattr(result, "counterfactual_delta", getattr(result, "failure_delta", None))
    if raw_failure_delta is not None:
        failure_delta = float(raw_failure_delta)
    else:
        failure_delta = (1.0 if baseline_failed else 0.0) - (1.0 if int_failed else 0.0)

    raw_cost_delta = getattr(result, "cost_delta_usd", None)
    cost_delta_usd = float(raw_cost_delta) if raw_cost_delta is not None else (baseline_cost - int_cost)

    raw_latency_delta = getattr(result, "latency_delta_ms", None)
    latency_delta_ms = float(raw_latency_delta) if raw_latency_delta is not None else (baseline_latency - int_latency)

    return failure_delta, cost_delta_usd, latency_delta_ms


def _to_actual_cause_witness(cause: Any, baseline_failed: bool) -> ActualCauseWitnessV1:
    """Convert an intervention actual-cause object into an ``ActualCauseWitnessV1``."""
    if isinstance(cause, ActualCauseWitnessV1):
        return cause

    node_id = str(getattr(cause, "node_id", ""))
    cause_type = str(getattr(cause, "cause_type", "but_for"))
    raw_contingency = getattr(cause, "contingency_set", ())
    contingency_set = [str(item) for item in raw_contingency] if raw_contingency else []
    cause_baseline_failed = bool(getattr(cause, "baseline_failed", baseline_failed))
    intervened_failed = bool(getattr(cause, "intervened_failed", False))

    raw_delta = getattr(cause, "counterfactual_delta", None)
    if raw_delta is not None:
        counterfactual_delta = float(raw_delta)
    else:
        counterfactual_delta = (1.0 if cause_baseline_failed else 0.0) - (1.0 if intervened_failed else 0.0)

    cost_delta_usd = float(getattr(cause, "cost_delta_usd", 0.0))
    latency_delta_ms = float(getattr(cause, "latency_delta_ms", 0.0))
    explanation = str(getattr(cause, "explanation", ""))

    return ActualCauseWitnessV1(
        node_id=node_id,
        cause_type=cause_type,
        contingency_set=contingency_set,
        baseline_failed=cause_baseline_failed,
        intervened_failed=intervened_failed,
        counterfactual_delta=counterfactual_delta,
        cost_delta_usd=cost_delta_usd,
        latency_delta_ms=latency_delta_ms,
        explanation=explanation,
    )


def diagnose_dag_failure(
    dag: CausalDag,
    *,
    context: dict[str, Any] | None = None,
    exact_threshold: int = 10,
    n_samples: int = 512,
    seed: int = 42,
    max_contingency_size: int = 2,
    ddmin_mode: str = "intervention",
    run_id: str | None = None,
    replay_hook: Callable[..., DagRunObservation] | None = None,
) -> CausalBlameReceiptV1:
    """Run end-to-end causal failure diagnosis on a ``CausalDag`` and return a signed blame receipt."""
    intervener = CounterfactualIntervener(
        dag,
        context=context,
        max_contingency_size=max_contingency_size,
        replay_hook=replay_hook,
    )
    baseline = intervener.baseline()
    baseline_failed, total_cost_usd, total_latency_ms = _extract_observation_metrics(baseline)

    nodes = list(dag.topological_order())
    effective_run_id = run_id or getattr(baseline, "run_id", None) or f"run-{uuid.uuid4().hex[:12]}"

    # Step 2: Actual causes (but-for and contingent)
    raw_actual_causes = intervener.identify_actual_causes(max_contingency_size=max_contingency_size)
    actual_cause_witnesses = [_to_actual_cause_witness(cause, baseline_failed) for cause in raw_actual_causes]

    but_for_nodes = {w.node_id for w in actual_cause_witnesses if w.cause_type == "but_for"}
    contingent_nodes = {w.node_id for w in actual_cause_witnesses if w.cause_type == "contingent"}

    # Step 3: Shapley attributions across failure, cost, and latency
    failure_shapley_res = compute_shapley_values(
        nodes,
        intervener.coalition_value_fn("failure"),
        exact_threshold=exact_threshold,
        n_samples=n_samples,
        seed=seed,
        antithetic=True,
    )
    cost_shapley_res = compute_shapley_values(
        nodes,
        intervener.coalition_value_fn("cost_usd"),
        exact_threshold=exact_threshold,
        n_samples=n_samples,
        seed=seed,
        antithetic=True,
    )
    latency_shapley_res = compute_shapley_values(
        nodes,
        intervener.coalition_value_fn("latency_ms"),
        exact_threshold=exact_threshold,
        n_samples=n_samples,
        seed=seed,
        antithetic=True,
    )

    # Step 4: Delta debugging minimization when baseline fails
    if baseline_failed:
        ddmin_res = DeltaDebugMinimizer().minimize_dag(
            dag,
            context=context,
            mode=ddmin_mode,
            replay_hook=replay_hook,
        )
        minimal_failing_subset = list(ddmin_res.minimal_subset)
        minimal_closure_subset = list(ddmin_res.minimal_closure)
        reduction_ratio = float(ddmin_res.reduction_ratio)
    else:
        minimal_failing_subset = []
        minimal_closure_subset = []
        reduction_ratio = 0.0

    minimal_failing_set = set(minimal_failing_subset)

    # Step 5: Per-node counterfactual deltas
    counterfactual_deltas: dict[str, dict[str, float]] = {}
    for node_id in nodes:
        int_res = intervener.do_healthy(node_id)
        f_delta, c_delta, l_delta = _extract_intervention_deltas(
            int_res,
            baseline_failed,
            total_cost_usd,
            total_latency_ms,
        )
        counterfactual_deltas[node_id] = {
            "failure_delta": f_delta,
            "cost_delta_usd": c_delta,
            "latency_delta_ms": l_delta,
        }

    # Step 6: Composite blame score and descending rank
    std_errors = getattr(failure_shapley_res, "std_errors", None)
    confidence_intervals = getattr(failure_shapley_res, "confidence_intervals", None)
    scored_nodes: list[tuple[float, float, str, BlameAttributionV1]] = []
    for node_id in nodes:
        f_shap = _extract_shapley_value(failure_shapley_res, node_id)
        c_shap = _extract_shapley_value(cost_shapley_res, node_id)
        l_shap = _extract_shapley_value(latency_shapley_res, node_id)
        f_delta = counterfactual_deltas[node_id]["failure_delta"]

        f_se = float(std_errors.get(node_id, 0.0)) if isinstance(std_errors, dict) else 0.0
        raw_ci = (
            confidence_intervals.get(node_id, (f_shap, f_shap))
            if isinstance(confidence_intervals, dict)
            else (f_shap, f_shap)
        )
        f_ci_low = float(raw_ci[0])
        f_ci_high = float(raw_ci[1])

        is_but_for = node_id in but_for_nodes
        is_contingent = node_id in contingent_nodes
        in_minimal = node_id in minimal_failing_set

        cost_share = (max(0.0, c_shap) / total_cost_usd) if total_cost_usd > 0.0 else 0.0
        latency_share = (max(0.0, l_shap) / total_latency_ms) if total_latency_ms > 0.0 else 0.0

        blame_score = (
            f_shap
            + (0.40 if is_but_for else 0.0)
            + (0.25 if is_contingent else 0.0)
            + (0.15 if in_minimal else 0.0)
            + (0.10 * max(0.0, f_delta))
            + (0.05 * cost_share)
            + (0.05 * latency_share)
        )

        attribution = BlameAttributionV1(
            node_id=node_id,
            failure_shapley=f_shap,
            cost_shapley_usd=c_shap,
            latency_shapley_ms=l_shap,
            counterfactual_delta=f_delta,
            is_but_for_cause=is_but_for,
            is_contingent_cause=is_contingent,
            in_minimal_failing_set=in_minimal,
            blame_score=blame_score,
            rank=1,
            failure_shapley_se=f_se,
            failure_shapley_ci_low=f_ci_low,
            failure_shapley_ci_high=f_ci_high,
        )
        scored_nodes.append((blame_score, f_shap, node_id, attribution))

    scored_nodes.sort(key=lambda item: (-item[0], -item[1], item[2]))
    ranked_attributions: list[BlameAttributionV1] = []
    for rank_idx, (_, _, _, attr) in enumerate(scored_nodes, start=1):
        attr.rank = rank_idx
        ranked_attributions.append(attr)

    # Step 7: Actionable repair hints
    repair_hints: list[RepairHintV1] = []
    seen_but_for: set[str] = set()
    seen_contingent: set[tuple[str, tuple[str, ...]]] = set()

    for witness in actual_cause_witnesses:
        if witness.cause_type == "but_for" and witness.node_id not in seen_but_for:
            seen_but_for.add(witness.node_id)
            repair_hints.append(
                RepairHintV1(
                    node_id=witness.node_id,
                    priority=1,
                    category="root_cause_fix",
                    action=f"Fix failing step '{witness.node_id}' directly to resolve the DAG failure.",
                    rationale=(
                        witness.explanation
                        or f"'{witness.node_id}' is a but-for cause: intervening it to healthy resolves the failure."
                    ),
                    estimated_impact={
                        "failure_delta": witness.counterfactual_delta,
                        "cost_delta_usd": witness.cost_delta_usd,
                        "latency_delta_ms": witness.latency_delta_ms,
                    },
                )
            )
        elif witness.cause_type == "contingent":
            key = (witness.node_id, tuple(witness.contingency_set))
            if key not in seen_contingent:
                seen_contingent.add(key)
                contingency_str = ", ".join(witness.contingency_set) if witness.contingency_set else "none"
                repair_hints.append(
                    RepairHintV1(
                        node_id=witness.node_id,
                        priority=1 if not but_for_nodes else 2,
                        category="contingent_fault_isolation",
                        action=(
                            f"Remediate '{witness.node_id}' together with contingency set [{contingency_str}] "
                            "to eliminate redundant failure paths."
                        ),
                        rationale=(
                            witness.explanation
                            or (
                                f"'{witness.node_id}' is a contingent cause masked by [{contingency_str}]; "
                                "all redundant faults must be fixed together to restore DAG health."
                            )
                        ),
                        estimated_impact={
                            "failure_delta": witness.counterfactual_delta,
                            "cost_delta_usd": witness.cost_delta_usd,
                            "latency_delta_ms": witness.latency_delta_ms,
                            "contingency_set": list(witness.contingency_set),
                        },
                    )
                )

    hotspot_priority = 2 if not baseline_failed else 3
    for attr in ranked_attributions:
        if total_cost_usd > 0.0:
            cost_share = attr.cost_shapley_usd / total_cost_usd
            if cost_share >= _HOTSPOT_SHARE_THRESHOLD:
                repair_hints.append(
                    RepairHintV1(
                        node_id=attr.node_id,
                        priority=hotspot_priority,
                        category="cost_hotspot",
                        action=f"Optimize cost of step '{attr.node_id}' (accounts for {cost_share:.0%} of run cost).",
                        rationale=(
                            f"Step '{attr.node_id}' contributes ${attr.cost_shapley_usd:.4f} "
                            f"({cost_share:.1%}) of total DAG cost (${total_cost_usd:.4f})."
                        ),
                        estimated_impact={
                            "cost_shapley_usd": attr.cost_shapley_usd,
                            "cost_share": cost_share,
                        },
                    )
                )
        if total_latency_ms > 0.0:
            latency_share = attr.latency_shapley_ms / total_latency_ms
            if latency_share >= _HOTSPOT_SHARE_THRESHOLD:
                repair_hints.append(
                    RepairHintV1(
                        node_id=attr.node_id,
                        priority=hotspot_priority,
                        category="latency_hotspot",
                        action=(
                            f"Optimize latency of step '{attr.node_id}' "
                            f"(accounts for {latency_share:.0%} of run latency)."
                        ),
                        rationale=(
                            f"Step '{attr.node_id}' contributes {attr.latency_shapley_ms:.1f} ms "
                            f"({latency_share:.1%}) of total DAG latency ({total_latency_ms:.1f} ms)."
                        ),
                        estimated_impact={
                            "latency_shapley_ms": attr.latency_shapley_ms,
                            "latency_share": latency_share,
                        },
                    )
                )

    repair_hints.sort(key=lambda hint: (hint.priority, hint.category, hint.node_id))

    # Step 8: Build and sign receipt
    metric_summary: dict[str, float] = {
        "failed": 1.0 if baseline_failed else 0.0,
        "total_cost_usd": total_cost_usd,
        "total_latency_ms": total_latency_ms,
        "failure_shapley_efficiency_error": float(getattr(failure_shapley_res, "efficiency_error", 0.0)),
        "cost_shapley_efficiency_error": float(getattr(cost_shapley_res, "efficiency_error", 0.0)),
        "latency_shapley_efficiency_error": float(getattr(latency_shapley_res, "efficiency_error", 0.0)),
    }

    receipt = CausalBlameReceiptV1(
        schema_version=CAUSAL_BLAME_SCHEMA_VERSION,
        dag_id=str(getattr(dag, "dag_id", "")),
        run_id=str(effective_run_id),
        metric_summary=metric_summary,
        shapley_method=str(getattr(failure_shapley_res, "method", "exact")),
        ranked_attributions=ranked_attributions,
        actual_cause_witnesses=actual_cause_witnesses,
        minimal_failing_subset=minimal_failing_subset,
        minimal_closure_subset=minimal_closure_subset,
        original_node_count=len(nodes),
        reduction_ratio=reduction_ratio,
        counterfactual_deltas=counterfactual_deltas,
        repair_hints=repair_hints,
        metadata={
            "exact_threshold": exact_threshold,
            "n_samples": n_samples,
            "seed": seed,
            "max_contingency_size": max_contingency_size,
            "ddmin_mode": ddmin_mode,
        },
        sha256_digest="",
    )
    signed = receipt.sign()
    return signed if isinstance(signed, CausalBlameReceiptV1) else receipt
