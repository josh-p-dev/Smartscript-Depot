from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.causal import diagnose_dag_failure, make_recorded_replay_hook
from smartscript_depot.causal.ddmin import DeltaDebugMinimizer
from smartscript_depot.causal.interventions import (
    HEALTHY_BASELINE,
    CausalDag,
    CausalStepNode,
    CounterfactualIntervener,
    DagRunObservation,
    StepOutcome,
)
from smartscript_depot.causal.receipts import (
    CAUSAL_BLAME_SCHEMA_VERSION,
    CausalBlameReceiptV1,
)
from smartscript_depot.causal.shapley import (
    compute_shapley_values,
    exact_shapley_values,
    monte_carlo_shapley_values,
    verify_shapley_axioms,
)
from smartscript_depot.core.dag import DagManifest, DagNode, load_manifest_from_file

# ---------------------------------------------------------------------------
# Helpers for building deterministic CausalDag topologies
# ---------------------------------------------------------------------------


def _healthy_step(
    step_id: str,
    depends_on: list[str] | tuple[str, ...] = (),
    *,
    cost_usd: float = 0.01,
    latency_ms: float = 10.0,
) -> CausalStepNode:
    def _fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
        if any(not out.ok for out in upstream.values()):
            return StepOutcome(
                node_id=step_id,
                ok=False,
                verdict="ERROR",
                error="upstream_failure",
                cost_usd=cost_usd,
                latency_ms=latency_ms,
            )
        return StepOutcome(
            node_id=step_id,
            ok=True,
            value={"ok": True, "step": step_id},
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )

    return CausalStepNode(
        id=step_id,
        fn=_fn,
        depends_on=tuple(depends_on),
        healthy_baseline=StepOutcome(
            node_id=step_id,
            ok=True,
            value={"ok": True, "step": step_id},
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        ),
    )


def _faulty_step(
    step_id: str,
    depends_on: list[str] | tuple[str, ...] = (),
    *,
    error: str = "intrinsic_fault",
    cost_usd: float = 0.02,
    latency_ms: float = 20.0,
) -> CausalStepNode:
    def _fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
        return StepOutcome(
            node_id=step_id,
            ok=False,
            verdict="ERROR",
            error=error,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )

    return CausalStepNode(
        id=step_id,
        fn=_fn,
        depends_on=tuple(depends_on),
        healthy_baseline=StepOutcome(
            node_id=step_id,
            ok=True,
            value={"ok": True, "step": step_id},
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        ),
    )


def _corrupt_emitter_step(
    step_id: str,
    depends_on: list[str] | tuple[str, ...] = (),
    *,
    cost_usd: float = 0.01,
    latency_ms: float = 15.0,
) -> CausalStepNode:
    """Emits a corrupted payload while succeeding locally; healthy baseline is clean."""

    def _fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
        return StepOutcome(
            node_id=step_id,
            ok=True,
            value={"corrupt": True, "step": step_id},
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )

    return CausalStepNode(
        id=step_id,
        fn=_fn,
        depends_on=tuple(depends_on),
        healthy_baseline=StepOutcome(
            node_id=step_id,
            ok=True,
            value={"corrupt": False, "step": step_id},
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        ),
    )


def _assert_topologically_closed(dag: CausalDag, node_ids: tuple[str, ...] | list[str]) -> None:
    node_set = set(node_ids)
    for nid in node_set:
        ancestors = set(dag.ancestors([nid]))
        assert ancestors.issubset(node_set), (
            f"Node {nid!r} is missing ancestors {ancestors - node_set} in closure {node_set}"
        )


# ---------------------------------------------------------------------------
# 1. Shapley Axiom Proofs
# ---------------------------------------------------------------------------


class TestShapleyAxioms:
    def test_exact_shapley_weighted_synergy_game_axioms(self) -> None:
        players = ("a", "b", "c", "dummy")

        def value_fn(coalition: frozenset[str]) -> float:
            total = 0.0
            if "a" in coalition:
                total += 2.0
            if "b" in coalition:
                total += 2.0
            if "c" in coalition:
                total += 1.0
            if {"a", "b"}.issubset(coalition):
                total += 3.0
            if {"a", "b", "c"}.issubset(coalition):
                total += 4.0
            return total

        result = exact_shapley_values(players, value_fn)
        assert result.method == "exact"

        grand = value_fn(frozenset(players))
        empty = value_fn(frozenset())
        assert abs(sum(result.values.values()) - (grand - empty)) < 1e-12
        assert result.efficiency_error < 1e-12

        # Symmetry: a and b are symmetric
        assert abs(result.values["a"] - result.values["b"]) < 1e-12
        # Dummy player: contributes 0 to every coalition
        assert result.values["dummy"] == 0.0

        report = verify_shapley_axioms(players, value_fn, result)
        assert report.all_hold is True
        assert report.efficiency_holds is True
        assert report.symmetry_holds is True
        assert report.dummy_holds is True

    def test_exact_shapley_weighted_voting_game(self) -> None:
        # Quota = 6, weights = {p1: 4, p2: 4, p3: 2, p4: 1}
        # Sums of subsets of {p1, p2, p3} are all even (0, 2, 4, 6, 8, 10),
        # so p4 (weight 1) is never pivotal -> exact dummy.
        weights = {"p1": 4, "p2": 4, "p3": 2, "p4": 1}
        players = tuple(weights.keys())

        def value_fn(coalition: frozenset[str]) -> float:
            return 1.0 if sum(weights[p] for p in coalition) >= 6 else 0.0

        result = exact_shapley_values(players, value_fn)
        assert result.values["p1"] == pytest.approx(1.0 / 3.0, abs=1e-12)
        assert result.values["p2"] == pytest.approx(1.0 / 3.0, abs=1e-12)
        assert result.values["p3"] == pytest.approx(1.0 / 3.0, abs=1e-12)
        assert result.values["p4"] == 0.0
        assert result.efficiency_error < 1e-12

        report = verify_shapley_axioms(players, value_fn, result)
        assert report.all_hold is True

    def test_monte_carlo_antithetic_vs_exact_n8(self) -> None:
        players = tuple(f"p{i}" for i in range(8))
        base_weights = {f"p{i}": float(i + 1) * 0.5 for i in range(7)}
        base_weights["p7"] = 0.0  # dummy player

        def value_fn(coalition: frozenset[str]) -> float:
            val = sum(base_weights[p] for p in coalition)
            if {"p0", "p1"}.issubset(coalition):
                val += 1.5
            if {"p2", "p3", "p4"}.issubset(coalition):
                val += 2.25
            if {"p5", "p6"}.issubset(coalition):
                val += 1.0
            return val

        exact = exact_shapley_values(players, value_fn)
        mc_a = monte_carlo_shapley_values(players, value_fn, n_samples=1024, seed=42, antithetic=True)
        mc_b = monte_carlo_shapley_values(players, value_fn, n_samples=1024, seed=42, antithetic=True)

        assert mc_a.method == "monte_carlo"
        # Determinism across identical seeds
        assert mc_a.values == mc_b.values
        # Finite-sample efficiency
        grand = value_fn(frozenset(players))
        empty = value_fn(frozenset())
        assert abs(sum(mc_a.values.values()) - (grand - empty)) < 1e-12
        assert mc_a.efficiency_error < 1e-12

        # MAE vs exact
        mae = sum(abs(mc_a.values[p] - exact.values[p]) for p in players) / len(players)
        assert mae < 0.05

        # 95% CI coverage
        covered = 0
        for attr in mc_a.attributions:
            exact_val = exact.values[attr.player]
            if attr.ci_low - 1e-9 <= exact_val <= attr.ci_high + 1e-9:
                covered += 1
        assert covered >= 6, f"Expected >= 6/8 players covered by 95% CI, got {covered}/8"

    def test_compute_shapley_auto_dispatch_n16(self) -> None:
        players = tuple(f"node_{i:02d}" for i in range(16))

        def value_fn(coalition: frozenset[str]) -> float:
            score = 0.0
            if "node_03" in coalition:
                score += 1.0
            if "node_11" in coalition:
                score += 2.0
            if {"node_03", "node_11"}.issubset(coalition):
                score += 1.0
            return score

        result = compute_shapley_values(
            players,
            value_fn,
            exact_threshold=10,
            n_samples=256,
            seed=123,
            antithetic=True,
        )
        assert result.method == "monte_carlo"
        assert result.efficiency_error < 1e-12
        assert result.values["node_00"] == pytest.approx(0.0, abs=1e-12)
        assert result.values["node_03"] == pytest.approx(1.5, abs=0.25)
        assert result.values["node_11"] == pytest.approx(2.5, abs=0.25)


# ---------------------------------------------------------------------------
# 2. Halpern-Pearl Counterfactual do-Interventions
# ---------------------------------------------------------------------------


class TestCounterfactualInterventions:
    def test_single_root_cause_with_innocent_downstream_victims(self) -> None:
        dag = CausalDag(
            "chain-single-root",
            [
                _faulty_step("ingest", error="bad_schema"),
                _healthy_step("transform", depends_on=["ingest"]),
                _healthy_step("publish", depends_on=["transform"]),
            ],
        )
        intervener = CounterfactualIntervener(dag)
        baseline = intervener.baseline()
        assert baseline.failed is True

        assert intervener.is_intrinsic_fault("ingest") is True
        assert intervener.is_intrinsic_fault("transform") is False
        assert intervener.is_intrinsic_fault("publish") is False

        but_for = intervener.identify_but_for_causes()
        assert [w.node_id for w in but_for] == ["ingest"]
        assert but_for[0].cause_type == "but_for"

        actual = {w.node_id: w for w in intervener.identify_actual_causes()}
        assert actual["ingest"].cause_type == "but_for"
        assert actual["transform"].cause_type == "non_cause"
        assert actual["publish"].cause_type == "non_cause"

        shapley = exact_shapley_values(dag.node_ids, intervener.coalition_value_fn(metric="failure"))
        assert shapley.values["ingest"] == pytest.approx(1.0, abs=1e-12)
        assert shapley.values["transform"] == pytest.approx(0.0, abs=1e-12)
        assert shapley.values["publish"] == pytest.approx(0.0, abs=1e-12)

        # Verify do_healthy on ingest repairs the entire DAG
        repair = intervener.do_healthy(["ingest"])
        assert repair.failed is False

    def test_overdetermined_disjunctive_double_fault(self) -> None:
        # fault_a OR fault_b causes merge -> emit to fail
        dag = CausalDag(
            "disjunctive-double-fault",
            [
                _healthy_step("start"),
                _faulty_step("fault_a", depends_on=["start"], error="timeout_a"),
                _faulty_step("fault_b", depends_on=["start"], error="timeout_b"),
                _healthy_step("merge", depends_on=["fault_a", "fault_b"]),
                _healthy_step("emit", depends_on=["merge"]),
            ],
        )
        intervener = CounterfactualIntervener(dag, max_contingency_size=2)
        assert intervener.baseline().failed is True

        # Neither is a solo but-for cause because the other still causes failure
        assert intervener.identify_but_for_causes() == []

        actual = {w.node_id: w for w in intervener.identify_actual_causes()}
        assert actual["fault_a"].cause_type == "contingent"
        assert actual["fault_b"].cause_type == "contingent"
        assert actual["start"].cause_type == "non_cause"
        assert actual["merge"].cause_type == "non_cause"
        assert actual["emit"].cause_type == "non_cause"
        assert "fault_b" in actual["fault_a"].contingency_set
        assert "fault_a" in actual["fault_b"].contingency_set

        shapley = exact_shapley_values(dag.node_ids, intervener.coalition_value_fn(metric="failure"))
        assert shapley.values["fault_a"] == pytest.approx(0.5, abs=1e-12)
        assert shapley.values["fault_b"] == pytest.approx(0.5, abs=1e-12)
        assert shapley.values["start"] == pytest.approx(0.0, abs=1e-12)
        assert shapley.values["merge"] == pytest.approx(0.0, abs=1e-12)
        assert shapley.values["emit"] == pytest.approx(0.0, abs=1e-12)

    def test_conjunctive_dual_fault(self) -> None:
        # Failure occurs ONLY when BOTH fault_a AND fault_b emit corrupt payloads
        def _conjunctive_failure(obs: DagRunObservation) -> bool:
            a_bad = bool((obs.step_outcomes["fault_a"].value or {}).get("corrupt"))
            b_bad = bool((obs.step_outcomes["fault_b"].value or {}).get("corrupt"))
            return a_bad and b_bad

        dag = CausalDag(
            "conjunctive-dual-fault",
            [
                _healthy_step("start"),
                _corrupt_emitter_step("fault_a", depends_on=["start"]),
                _corrupt_emitter_step("fault_b", depends_on=["start"]),
                _healthy_step("gate", depends_on=["fault_a", "fault_b"]),
            ],
            failure_predicate=_conjunctive_failure,
        )
        intervener = CounterfactualIntervener(dag)
        assert intervener.baseline().failed is True

        but_for = intervener.identify_but_for_causes()
        assert {w.node_id for w in but_for} == {"fault_a", "fault_b"}
        assert all(w.cause_type == "but_for" for w in but_for)

        shapley = exact_shapley_values(dag.node_ids, intervener.coalition_value_fn(metric="failure"))
        assert shapley.values["fault_a"] == pytest.approx(0.5, abs=1e-12)
        assert shapley.values["fault_b"] == pytest.approx(0.5, abs=1e-12)
        assert shapley.values["start"] == pytest.approx(0.0, abs=1e-12)
        assert shapley.values["gate"] == pytest.approx(0.0, abs=1e-12)

    def test_cost_and_latency_sla_attribution(self) -> None:
        # Cost-heavy node and latency-heavy node have elevated cost/latency vs healthy baseline
        def _make_sla_node(
            step_id: str,
            depends_on: tuple[str, ...],
            *,
            actual_cost: float,
            baseline_cost: float,
            actual_latency: float,
            baseline_latency: float,
        ) -> CausalStepNode:
            def _fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
                return StepOutcome(
                    node_id=step_id,
                    ok=True,
                    value={"ok": True},
                    cost_usd=actual_cost,
                    latency_ms=actual_latency,
                )

            return CausalStepNode(
                id=step_id,
                fn=_fn,
                depends_on=depends_on,
                healthy_baseline=StepOutcome(
                    node_id=step_id,
                    ok=True,
                    value={"ok": True},
                    cost_usd=baseline_cost,
                    latency_ms=baseline_latency,
                ),
            )

        dag = CausalDag(
            "sla-attribution",
            [
                _make_sla_node(
                    "parse", (), actual_cost=0.01, baseline_cost=0.01, actual_latency=10.0, baseline_latency=10.0
                ),
                _make_sla_node(
                    "expensive_llm",
                    ("parse",),
                    actual_cost=0.85,
                    baseline_cost=0.05,
                    actual_latency=120.0,
                    baseline_latency=100.0,
                ),
                _make_sla_node(
                    "slow_io",
                    ("parse",),
                    actual_cost=0.02,
                    baseline_cost=0.01,
                    actual_latency=2500.0,
                    baseline_latency=50.0,
                ),
                _make_sla_node(
                    "finalize",
                    ("expensive_llm", "slow_io"),
                    actual_cost=0.01,
                    baseline_cost=0.01,
                    actual_latency=15.0,
                    baseline_latency=15.0,
                ),
            ],
        )
        intervener = CounterfactualIntervener(dag)
        cost_shap = exact_shapley_values(dag.node_ids, intervener.coalition_value_fn(metric="cost_usd"))
        lat_shap = exact_shapley_values(dag.node_ids, intervener.coalition_value_fn(metric="latency_ms"))

        assert cost_shap.efficiency_error < 1e-9
        assert lat_shap.efficiency_error < 1e-9

        # expensive_llm dominates cost excess (0.85 - 0.05 = 0.80)
        assert max(cost_shap.values, key=lambda k: cost_shap.values[k]) == "expensive_llm"
        assert cost_shap.values["expensive_llm"] == pytest.approx(0.80, abs=1e-9)

        # slow_io dominates latency excess (2500 - 50 = 2450)
        assert max(lat_shap.values, key=lambda k: lat_shap.values[k]) == "slow_io"
        assert lat_shap.values["slow_io"] == pytest.approx(2450.0, abs=1e-9)

        # Direct do-intervention confirms counterfactual delta
        base_obs = intervener.baseline()
        cost_relief = intervener.do_intervene({"expensive_llm": HEALTHY_BASELINE})
        assert (base_obs.total_cost_usd - cost_relief.total_cost_usd) == pytest.approx(0.80, abs=1e-9)

    def test_causal_dag_from_dag_manifest(self) -> None:
        manifest = DagManifest(
            schema_version="smartscript.v2",
            id="etl-pipeline",
            name="ETL Pipeline",
            steps=[
                DagNode(id="extract", kind="det", ref="etl.extract"),
                DagNode(id="validate", kind="det", ref="etl.validate", depends_on=["extract"]),
                DagNode(id="load", kind="det", ref="etl.load", depends_on=["validate"]),
            ],
        )
        handlers = {
            "extract": lambda up, ctx: StepOutcome(node_id="extract", ok=True, value={"rows": 10}),
            "validate": lambda up, ctx: StepOutcome(node_id="validate", ok=True, value={"valid": True}),
            "load": lambda up, ctx: StepOutcome(node_id="load", ok=True, value={"loaded": 10}),
        }
        dag = CausalDag.from_dag_manifest(manifest, handlers)
        assert dag.dag_id == "etl-pipeline"
        assert dag.topological_order() == ("extract", "validate", "load")
        assert set(dag.ancestors(["load"])) == {"extract", "validate"}
        assert set(dag.descendants(["extract"])) == {"validate", "load"}
        assert set(dag.closure(["validate"])) == {"extract", "validate"}


# ---------------------------------------------------------------------------
# 3. ddmin DAG Minimizer
# ---------------------------------------------------------------------------


class TestDdminMinimizer:
    def test_ddmin_16_step_single_root_cause(self) -> None:
        steps: list[CausalStepNode] = []
        for idx in range(16):
            sid = f"s{idx:02d}"
            deps = [f"s{idx - 1:02d}"] if idx > 0 else []
            if sid == "s07":
                steps.append(_faulty_step(sid, depends_on=deps, error="root_crash"))
            else:
                steps.append(_healthy_step(sid, depends_on=deps))

        dag = CausalDag("chain-16-single", steps)
        minimizer = DeltaDebugMinimizer()
        res = minimizer.minimize_dag(dag, mode="intervention", verify_one_minimal=True)

        assert res.minimal_subset == ("s07",)
        assert res.reduction_ratio == pytest.approx(15.0 / 16.0, abs=1e-12)
        assert res.is_one_minimal is True
        _assert_topologically_closed(dag, res.minimal_closure)
        assert "s07" in res.minimal_closure

    def test_ddmin_16_step_two_step_conjunctive_root_cause(self) -> None:
        steps: list[CausalStepNode] = []
        for idx in range(15):
            sid = f"s{idx:02d}"
            deps = [f"s{idx - 1:02d}"] if idx > 0 else []
            if sid in {"s04", "s11"}:
                steps.append(_corrupt_emitter_step(sid, depends_on=deps))
            else:
                steps.append(_healthy_step(sid, depends_on=deps))

        def _sink_fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
            return StepOutcome(node_id="s15", ok=True, value={"ok": True})

        steps.append(
            CausalStepNode(
                id="s15",
                fn=_sink_fn,
                depends_on=("s14",),
                healthy_baseline=StepOutcome(node_id="s15", ok=True, value={"ok": True}),
            )
        )

        def _conjunctive_failure(obs: Any) -> bool:
            s04_bad = bool((obs.step_outcomes["s04"].value or {}).get("corrupt"))
            s11_bad = bool((obs.step_outcomes["s11"].value or {}).get("corrupt"))
            return s04_bad and s11_bad

        dag = CausalDag("chain-16-conjunctive", steps, failure_predicate=_conjunctive_failure)
        minimizer = DeltaDebugMinimizer()
        res = minimizer.minimize_dag(dag, mode="intervention", verify_one_minimal=True)

        assert set(res.minimal_subset) == {"s04", "s11"}
        assert res.reduction_ratio == pytest.approx(14.0 / 16.0, abs=1e-12)
        assert res.is_one_minimal is True

    def test_ddmin_subdag_mode_maintains_topological_closure(self) -> None:
        # 16-step multi-branch DAG:
        # root -> branch A (a1..a5 healthy)
        # root -> branch B (b1 -> b2 -> b3[faulty] -> b4 -> b5)
        # root -> branch C (c1..c5 healthy)
        steps: list[CausalStepNode] = [_healthy_step("root")]
        for branch in ("a", "b", "c"):
            for i in range(1, 6):
                sid = f"{branch}{i}"
                dep = ["root"] if i == 1 else [f"{branch}{i - 1}"]
                if sid == "b3":
                    steps.append(_faulty_step(sid, depends_on=dep, error="branch_b_fault"))
                else:
                    steps.append(_healthy_step(sid, depends_on=dep))

        dag = CausalDag("multi-branch-16", steps)
        assert len(dag.node_ids) == 16

        evaluated_subdags: list[tuple[str, ...]] = []

        def _spy_replay(
            target_dag: CausalDag,
            ctx: dict[str, Any],
            interventions: dict[str, Any],
        ) -> DagRunObservation:
            evaluated_subdags.append(target_dag.node_ids)
            return target_dag.execute(ctx, interventions=interventions)

        minimizer = DeltaDebugMinimizer()
        res = minimizer.minimize_dag(dag, mode="subdag", verify_one_minimal=True, replay_hook=_spy_replay)

        assert res.is_one_minimal is True
        _assert_topologically_closed(dag, res.minimal_closure)
        assert set(res.minimal_closure) == {"root", "b1", "b2", "b3"}
        assert len(evaluated_subdags) > 0
        # Every evaluated sub-DAG maintains topological dependency closure
        for sub_nodes in evaluated_subdags:
            _assert_topologically_closed(dag, sub_nodes)

    def test_ddmin_minimize_sequence_generic(self) -> None:
        items = [f"tok_{i:02d}" for i in range(20)]
        items[5] = "ERR_A"
        items[14] = "ERR_B"

        def predicate(seq: tuple[str, ...]) -> bool:
            return "ERR_A" in seq and "ERR_B" in seq

        minimizer = DeltaDebugMinimizer()
        res = minimizer.minimize_sequence(items, predicate, verify_one_minimal=True)

        assert res.minimal_subset == ("ERR_A", "ERR_B")
        assert res.is_one_minimal is True
        assert res.reduction_ratio == pytest.approx(18.0 / 20.0, abs=1e-12)
        assert res.evaluations > 0


# ---------------------------------------------------------------------------
# 4. End-to-End diagnose_dag_failure, Signed Receipts, Tamper Detection & Pack
# ---------------------------------------------------------------------------


class TestEndToEndAndReceipts:
    def test_diagnose_dag_failure_failing_and_healthy(self) -> None:
        failing_dag = CausalDag(
            "e2e-failing",
            [
                _healthy_step("fetch"),
                _faulty_step("parse", depends_on=["fetch"], error="json_decode_error"),
                _healthy_step("store", depends_on=["parse"]),
            ],
        )
        receipt = diagnose_dag_failure(failing_dag, seed=42, run_id="run-e2e-001")
        assert receipt.schema_version == CAUSAL_BLAME_SCHEMA_VERSION
        assert receipt.metric_summary["failed"] == 1.0
        assert receipt.verify() is True

        # JSON round-trip preserves signature validity
        raw_json = receipt.to_json()
        restored = CausalBlameReceiptV1.from_json(raw_json)
        assert restored.verify() is True
        assert restored.sha256_digest == receipt.sha256_digest

        # Attributions and repair hints
        assert len(receipt.repair_hints) > 0
        assert receipt.ranked_attributions[0].node_id == "parse"
        assert receipt.ranked_attributions[0].failure_shapley == pytest.approx(1.0, abs=1e-9)
        assert "parse" in receipt.minimal_failing_subset

        # Healthy DAG run
        healthy_dag = CausalDag(
            "e2e-healthy",
            [
                _healthy_step("fetch"),
                _healthy_step("parse", depends_on=["fetch"]),
                _healthy_step("store", depends_on=["parse"]),
            ],
        )
        healthy_receipt = diagnose_dag_failure(healthy_dag, seed=42, run_id="run-e2e-002")
        assert healthy_receipt.verify() is True
        assert healthy_receipt.metric_summary["failed"] == 0.0
        assert all(a.failure_shapley == pytest.approx(0.0, abs=1e-12) for a in healthy_receipt.ranked_attributions)

    def test_deterministic_replay_hook_and_noisy_step_monotonicity(self) -> None:
        # Underlying raw step is non-deterministic/flaky on repeated calls:
        # fails on call 1, then alternates ok/fail if re-executed directly.
        calls = {"flaky_root": 0}

        def _flaky_fn(upstream: dict[str, StepOutcome], ctx: dict[str, Any]) -> StepOutcome:
            calls["flaky_root"] += 1
            if calls["flaky_root"] % 2 == 1:
                return StepOutcome(node_id="flaky_root", ok=False, verdict="ERROR", error="transient_503")
            return StepOutcome(node_id="flaky_root", ok=True, value={"ok": True})

        dag = CausalDag(
            "noisy-replay-dag",
            [
                _healthy_step("sibling_ok"),
                CausalStepNode(
                    id="flaky_root",
                    fn=_flaky_fn,
                    depends_on=(),
                    healthy_baseline=StepOutcome(node_id="flaky_root", ok=True, value={"ok": True}),
                ),
                _healthy_step("post", depends_on=["flaky_root"]),
                _healthy_step("sink", depends_on=["sibling_ok", "post"]),
            ],
        )

        # Capture the failing baseline trace once, then replay deterministically
        recorded_baseline = dag.execute()
        assert recorded_baseline.failed is True
        recorded_hook = make_recorded_replay_hook(recorded_baseline.step_outcomes)

        # 1. CounterfactualIntervener with recorded replay hook
        intervener = CounterfactualIntervener(dag, replay_hook=recorded_hook)
        assert intervener.baseline().failed is True
        assert [w.node_id for w in intervener.identify_but_for_causes()] == ["flaky_root"]

        # 2. DeltaDebugMinimizer preserves monotonicity despite underlying flaky step
        minimizer = DeltaDebugMinimizer()
        dd_res = minimizer.minimize_dag(dag, mode="intervention", verify_one_minimal=True, replay_hook=recorded_hook)
        assert dd_res.minimal_subset == ("flaky_root",)
        assert dd_res.is_one_minimal is True

        # 3. End-to-end diagnose_dag_failure with recorded replay hook
        receipt = diagnose_dag_failure(dag, seed=42, run_id="run-replay-001", replay_hook=recorded_hook)
        assert receipt.verify() is True
        assert receipt.ranked_attributions[0].node_id == "flaky_root"
        assert receipt.ranked_attributions[0].failure_shapley == pytest.approx(1.0, abs=1e-9)

        # 4. Custom cassette-style replay hook
        cassette_hits = {"count": 0}

        def _cassette_hook(
            target_dag: CausalDag,
            ctx: dict[str, Any],
            interventions: dict[str, Any],
        ) -> DagRunObservation:
            cassette_hits["count"] += 1
            return recorded_hook(target_dag, ctx, interventions)

        receipt_cassette = diagnose_dag_failure(dag, seed=42, run_id="run-replay-002", replay_hook=_cassette_hook)
        assert cassette_hits["count"] > 0
        assert receipt_cassette.verify() is True
        assert receipt_cassette.minimal_failing_subset == ["flaky_root"]

    def test_diagnose_dag_failure_monte_carlo_gt10_nodes_ci_and_efficiency(self) -> None:
        # 12-node DAG (> exact_threshold=10) triggers Monte-Carlo Shapley in diagnose_dag_failure
        steps: list[CausalStepNode] = []
        for idx in range(12):
            sid = f"n{idx:02d}"
            deps = [f"n{idx - 1:02d}"] if idx > 0 else []
            if sid == "n05":
                steps.append(_faulty_step(sid, depends_on=deps, error="mc_root_fault"))
            else:
                steps.append(_healthy_step(sid, depends_on=deps))

        dag = CausalDag("mc-12-node-dag", steps)
        receipt = diagnose_dag_failure(
            dag,
            exact_threshold=10,
            n_samples=256,
            seed=42,
            run_id="run-mc-012",
        )
        assert receipt.verify() is True
        assert receipt.shapley_method == "monte_carlo"
        assert receipt.ranked_attributions[0].node_id == "n05"

        # Verify SE and CI bounds on every attribution
        total_failure_shapley = 0.0
        for attr in receipt.ranked_attributions:
            assert attr.failure_shapley_se >= 0.0
            assert attr.failure_shapley_ci_low - 1e-12 <= attr.failure_shapley <= attr.failure_shapley_ci_high + 1e-12
            total_failure_shapley += attr.failure_shapley

        # Exact finite-sample Efficiency (sum of failure Shapley == 1.0)
        assert abs(total_failure_shapley - 1.0) < 1e-12

    def test_causal_blame_receipt_tamper_detection(self) -> None:
        dag = CausalDag(
            "tamper-check",
            [
                _faulty_step("root_err", error="boom"),
                _healthy_step("downstream", depends_on=["root_err"]),
            ],
        )
        receipt = diagnose_dag_failure(dag, seed=42, run_id="run-tamper-001")
        assert receipt.verify() is True

        # 1. Tamper minimal_failing_subset (in-memory)
        t1 = copy.deepcopy(receipt)
        t1.minimal_failing_subset = ("downstream",)
        assert t1.verify() is False

        # 2. Tamper metric_summary (in-memory)
        t2 = copy.deepcopy(receipt)
        t2.metric_summary["total_cost_usd"] = 9999.0
        assert t2.verify() is False

        # 3. Tamper ranked_attributions[0].failure_shapley (in-memory)
        t3 = copy.deepcopy(receipt)
        t3.ranked_attributions[0].failure_shapley = 0.12345
        assert t3.verify() is False

        # 4. Tamper repair_hints (in-memory)
        t4 = copy.deepcopy(receipt)
        t4.repair_hints = ()
        assert t4.verify() is False

        # 5. Tamper sha256_digest (in-memory)
        t5 = copy.deepcopy(receipt)
        t5.sha256_digest = "0" * 64
        assert t5.verify() is False

        # 6. Tamper via serialized dict / JSON round-trip
        payload = receipt.to_dict()
        payload["minimal_failing_subset"] = ["downstream"]
        assert CausalBlameReceiptV1.from_dict(payload).verify() is False

        payload_json = json.loads(receipt.to_json())
        payload_json["ranked_attributions"][0]["failure_shapley"] = 0.0
        assert CausalBlameReceiptV1.from_json(json.dumps(payload_json)).verify() is False

    def test_causal_blame_pack_manifest_validation(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        pack_path = repo_root / "src" / "smartscript_depot" / "packs" / "frontier" / "causal-blame.smartscript.json"
        assert pack_path.exists(), f"Missing pack manifest at {pack_path}"

        manifest = load_manifest_from_file(pack_path)
        raw = json.loads(pack_path.read_text(encoding="utf-8"))

        assert manifest.schema_version == "smartscript.v2.1"
        assert isinstance(manifest.expr, dict) and len(manifest.expr) > 0
        assert isinstance(raw.get("io_schema"), dict) and len(raw["io_schema"]) > 0
        assert raw.get("effect_row") is not None
