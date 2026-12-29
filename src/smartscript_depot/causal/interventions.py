from __future__ import annotations

import graphlib
import itertools
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from smartscript_depot.core.dag import DagManifest

HEALTHY_BASELINE = "HEALTHY_BASELINE"

_FAILURE_VERDICTS = frozenset({"VIOLATION", "ERROR", "TIMEOUT", "REJECTED"})
_VALID_COALITION_METRICS = frozenset({"failure", "cost_usd", "latency_ms"})


def _is_outcome_failed(outcome: StepOutcome) -> bool:
    return (not outcome.ok) or (outcome.verdict in _FAILURE_VERDICTS)


def _normalize_outcome(node_id: str, raw: Any, *, intervened: bool) -> StepOutcome:
    if isinstance(raw, StepOutcome):
        return StepOutcome(
            node_id=raw.node_id or node_id,
            ok=bool(raw.ok),
            value=raw.value,
            cost_usd=float(raw.cost_usd),
            latency_ms=float(raw.latency_ms),
            verdict=str(raw.verdict),
            error=raw.error,
            intervened=True if intervened else bool(raw.intervened),
        )
    if isinstance(raw, dict):
        if "ok" in raw:
            ok = bool(raw["ok"])
        elif "failed" in raw:
            ok = not bool(raw["failed"])
        else:
            ok = True
        raw_verdict = raw.get("verdict")
        verdict = str(raw_verdict) if raw_verdict is not None else ("ALIGNED" if ok else "FAILED")
        return StepOutcome(
            node_id=node_id,
            ok=ok,
            value=raw.get("value"),
            cost_usd=float(raw.get("cost_usd", 0.0)),
            latency_ms=float(raw.get("latency_ms", 0.0)),
            verdict=verdict,
            error=raw.get("error"),
            intervened=intervened,
        )
    return StepOutcome(
        node_id=node_id,
        ok=True,
        value=raw,
        intervened=intervened,
    )


def _default_healthy_handler(
    _parent_outputs: dict[str, StepOutcome],
    _context: dict[str, Any],
) -> StepOutcome:
    return StepOutcome(node_id="", ok=True, verdict="ALIGNED")


def _apply_node_intervention(
    node: CausalStepNode,
    override: Any,
    parent_outputs: dict[str, StepOutcome],
    ctx: dict[str, Any],
) -> tuple[StepOutcome, str]:
    node_id = node.id
    if override == HEALTHY_BASELINE:
        label = HEALTHY_BASELINE
        if node.healthy_baseline is None:
            outcome = StepOutcome(
                node_id=node_id,
                ok=True,
                value=None,
                cost_usd=0.0,
                latency_ms=0.0,
                verdict="ALIGNED",
                intervened=True,
            )
        elif callable(node.healthy_baseline):
            try:
                raw = node.healthy_baseline(parent_outputs, ctx)
                outcome = _normalize_outcome(node_id, raw, intervened=True)
            except Exception as exc:  # noqa: BLE001
                outcome = StepOutcome(
                    node_id=node_id,
                    ok=False,
                    verdict="ERROR",
                    error=f"{type(exc).__name__}: {exc}",
                    intervened=True,
                )
        else:
            outcome = _normalize_outcome(node_id, node.healthy_baseline, intervened=True)
        return outcome, label

    if callable(override):
        label = getattr(override, "__name__", "callable_override")
        try:
            raw = override(parent_outputs, ctx)
            outcome = _normalize_outcome(node_id, raw, intervened=True)
        except Exception as exc:  # noqa: BLE001
            outcome = StepOutcome(
                node_id=node_id,
                ok=False,
                verdict="ERROR",
                error=f"{type(exc).__name__}: {exc}",
                intervened=True,
            )
        return outcome, label

    return _normalize_outcome(node_id, override, intervened=True), "override"


def _execute_node_fn(
    node: CausalStepNode,
    parent_outputs: dict[str, StepOutcome],
    ctx: dict[str, Any],
) -> StepOutcome:
    try:
        raw = node.fn(parent_outputs, ctx)
        return _normalize_outcome(node.id, raw, intervened=False)
    except Exception as exc:  # noqa: BLE001
        return StepOutcome(
            node_id=node.id,
            ok=False,
            verdict="ERROR",
            error=f"{type(exc).__name__}: {exc}",
            intervened=False,
        )


@dataclass
class StepOutcome:
    """Observed execution outcome for a single step in a causal DAG."""

    node_id: str
    ok: bool = True
    value: Any = None
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    verdict: str = "ALIGNED"
    error: str | None = None
    intervened: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "ok": self.ok,
            "value": self.value,
            "cost_usd": self.cost_usd,
            "latency_ms": self.latency_ms,
            "verdict": self.verdict,
            "error": self.error,
            "intervened": self.intervened,
        }


@dataclass
class CausalStepNode:
    """Executable node in a CausalDag with optional healthy baseline."""

    id: str
    fn: Callable[[dict[str, StepOutcome], dict[str, Any]], Any]
    depends_on: tuple[str, ...] = ()
    healthy_baseline: (
        Callable[[dict[str, StepOutcome], dict[str, Any]], Any] | StepOutcome | dict[str, Any] | None
    ) = None
    kind: str = "det"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.depends_on, str):
            self.depends_on = (self.depends_on,)
        else:
            self.depends_on = tuple(self.depends_on)


@dataclass
class DagRunObservation:
    """Aggregated outcome of executing a CausalDag under a given intervention set."""

    dag_id: str
    failed: bool
    verdict: str
    total_cost_usd: float
    total_latency_ms: float
    step_outcomes: dict[str, StepOutcome]
    executed_order: tuple[str, ...]
    interventions: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dag_id": self.dag_id,
            "failed": self.failed,
            "verdict": self.verdict,
            "total_cost_usd": self.total_cost_usd,
            "total_latency_ms": self.total_latency_ms,
            "step_outcomes": {node_id: outcome.to_dict() for node_id, outcome in self.step_outcomes.items()},
            "executed_order": list(self.executed_order),
            "interventions": dict(self.interventions),
        }


class CausalDag:
    """Executable directed acyclic graph supporting do-calculus interventions."""

    def __init__(
        self,
        dag_id: str,
        steps: Sequence[CausalStepNode],
        *,
        failure_predicate: Callable[[DagRunObservation], bool] | None = None,
    ) -> None:
        if not steps:
            raise ValueError("CausalDag requires at least one CausalStepNode")

        nodes: dict[str, CausalStepNode] = {}
        for step in steps:
            if not isinstance(step.id, str) or not step.id.strip():
                raise ValueError("CausalStepNode id must be a non-empty string")
            if step.id in nodes:
                raise ValueError(f"Duplicate CausalStepNode id: {step.id!r}")
            nodes[step.id] = step

        sorter: graphlib.TopologicalSorter[str] = graphlib.TopologicalSorter()
        children_map: dict[str, list[str]] = {step.id: [] for step in steps}
        for step in steps:
            for dep in step.depends_on:
                if dep not in nodes:
                    raise ValueError(f"Step {step.id!r} depends on unknown step {dep!r}")
                children_map[dep].append(step.id)
            sorter.add(step.id, *step.depends_on)

        try:
            order = tuple(sorter.static_order())
        except graphlib.CycleError as exc:
            raise ValueError(f"Cycle detected in CausalDag {dag_id!r}: {exc}") from exc

        self.dag_id = dag_id
        self._nodes = nodes
        self._order = order
        self._children: dict[str, tuple[str, ...]] = {
            nid: tuple(ch) for nid, ch in children_map.items()
        }
        self._failure_predicate = failure_predicate

    @property
    def node_ids(self) -> tuple[str, ...]:
        return self._order

    def get_node(self, node_id: str) -> CausalStepNode:
        if node_id not in self._nodes:
            raise KeyError(f"Unknown node_id: {node_id!r}")
        return self._nodes[node_id]

    def topological_order(self) -> tuple[str, ...]:
        return self._order

    def _validate_node_ids(self, node_ids: Iterable[str]) -> list[str]:
        seeds = list(node_ids)
        for nid in seeds:
            if nid not in self._nodes:
                raise KeyError(f"Unknown node_id: {nid!r}")
        return seeds

    def ancestors(self, node_ids: Iterable[str]) -> set[str]:
        seeds = self._validate_node_ids(node_ids)
        visited: set[str] = set()
        stack: list[str] = []
        for seed in seeds:
            stack.extend(self._nodes[seed].depends_on)
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            stack.extend(self._nodes[current].depends_on)
        return visited

    def descendants(self, node_ids: Iterable[str]) -> set[str]:
        seeds = self._validate_node_ids(node_ids)
        visited: set[str] = set()
        stack: list[str] = []
        for seed in seeds:
            stack.extend(self._children[seed])
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            stack.extend(self._children[current])
        return visited

    def closure(self, node_ids: Iterable[str]) -> list[str]:
        seeds = self._validate_node_ids(node_ids)
        required = set(seeds) | self.ancestors(seeds)
        return [nid for nid in self._order if nid in required]

    def subdag(self, node_ids: Iterable[str], *, auto_close: bool = True) -> CausalDag:
        seeds = self._validate_node_ids(node_ids)
        if auto_close:
            selected = self.closure(seeds)
        else:
            selected_set = set(seeds)
            for nid in seeds:
                missing = [dep for dep in self._nodes[nid].depends_on if dep not in selected_set]
                if missing:
                    raise ValueError(
                        f"Subdag selection is not dependency-closed: step {nid!r} is missing dependencies {missing!r}"
                    )
            selected = [nid for nid in self._order if nid in selected_set]
        return CausalDag(
            self.dag_id,
            [self._nodes[nid] for nid in selected],
            failure_predicate=self._failure_predicate,
        )

    def _build_observation(
        self,
        outcomes: dict[str, StepOutcome],
        applied_interventions: dict[str, str],
    ) -> DagRunObservation:
        total_cost_usd = sum(o.cost_usd for o in outcomes.values())
        total_latency_ms = sum(o.latency_ms for o in outcomes.values())
        failing_outcomes = [outcomes[nid] for nid in self._order if _is_outcome_failed(outcomes[nid])]
        failed = bool(failing_outcomes)
        if failed:
            first_verdict = failing_outcomes[0].verdict
            verdict = first_verdict if first_verdict != "ALIGNED" else "FAILED"
        else:
            verdict = "ALIGNED"

        obs = DagRunObservation(
            dag_id=self.dag_id,
            failed=failed,
            verdict=verdict,
            total_cost_usd=total_cost_usd,
            total_latency_ms=total_latency_ms,
            step_outcomes=outcomes,
            executed_order=self._order,
            interventions=applied_interventions,
        )

        if self._failure_predicate is not None:
            obs.failed = bool(self._failure_predicate(obs))
            if obs.failed and obs.verdict == "ALIGNED":
                obs.verdict = "FAILED"
            elif not obs.failed and obs.verdict != "ALIGNED":
                obs.verdict = "ALIGNED"

        return obs

    def execute(
        self,
        context: dict[str, Any] | None = None,
        *,
        interventions: Mapping[str, Any] | None = None,
    ) -> DagRunObservation:
        ctx = dict(context) if context is not None else {}
        active_interventions = dict(interventions) if interventions is not None else {}
        outcomes: dict[str, StepOutcome] = {}
        applied_interventions: dict[str, str] = {}

        for node_id in self._order:
            node = self._nodes[node_id]
            parent_outputs = {dep: outcomes[dep] for dep in node.depends_on}
            if node_id in active_interventions:
                outcome, label = _apply_node_intervention(
                    node,
                    active_interventions[node_id],
                    parent_outputs,
                    ctx,
                )
                applied_interventions[node_id] = label
            else:
                outcome = _execute_node_fn(node, parent_outputs, ctx)
            outcomes[node_id] = outcome

        return self._build_observation(outcomes, applied_interventions)

    @classmethod
    def from_dag_manifest(
        cls,
        manifest: DagManifest,
        step_handlers: Mapping[str, Callable[..., Any]],
        *,
        healthy_baselines: Mapping[str, Any] | None = None,
        failure_predicate: Callable[[DagRunObservation], bool] | None = None,
    ) -> CausalDag:
        dag_id = manifest.id or manifest.name or "dag"
        baselines = healthy_baselines or {}
        nodes = [
            CausalStepNode(
                id=step.id,
                fn=step_handlers.get(step.id, _default_healthy_handler),
                depends_on=tuple(step.depends_on),
                healthy_baseline=baselines.get(step.id),
                kind=step.kind,
                metadata={
                    "ref": step.ref,
                    "params": dict(step.params),
                    "on_error": step.on_error,
                },
            )
            for step in manifest.steps
        ]
        return cls(dag_id=dag_id, steps=nodes, failure_predicate=failure_predicate)


@dataclass
class InterventionResult:
    """Counterfactual actual-causation diagnosis for a single DAG node."""

    node_id: str
    cause_type: str
    contingency_set: tuple[str, ...]
    baseline_failed: bool
    intervened_failed: bool
    failure_delta: float
    cost_delta_usd: float
    latency_delta_ms: float
    is_intrinsic_fault: bool = False
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "cause_type": self.cause_type,
            "contingency_set": list(self.contingency_set),
            "baseline_failed": self.baseline_failed,
            "intervened_failed": self.intervened_failed,
            "failure_delta": self.failure_delta,
            "cost_delta_usd": self.cost_delta_usd,
            "latency_delta_ms": self.latency_delta_ms,
            "is_intrinsic_fault": self.is_intrinsic_fault,
            "explanation": self.explanation,
        }


def make_recorded_replay_hook(
    recorded_outcomes: Mapping[str, StepOutcome | dict[str, Any]],
    *,
    fallback_to_execute: bool = True,
) -> Callable[[CausalDag, dict[str, Any], Mapping[str, Any]], DagRunObservation]:
    """Build a deterministic replay hook that replays unaffected recorded node outcomes."""

    def _replay(
        target_dag: CausalDag,
        ctx: dict[str, Any],
        interventions: Mapping[str, Any],
    ) -> DagRunObservation:
        run_ctx = dict(ctx) if ctx is not None else {}
        active_interventions = dict(interventions) if interventions is not None else {}
        intervened_in_dag = set(active_interventions.keys()) & set(target_dag.node_ids)
        affected_downstream = target_dag.descendants(intervened_in_dag) if intervened_in_dag else set()

        outcomes: dict[str, StepOutcome] = {}
        applied_interventions: dict[str, str] = {}

        for node_id in target_dag.topological_order():
            node = target_dag.get_node(node_id)
            parent_outputs = {dep: outcomes[dep] for dep in node.depends_on}

            if node_id in active_interventions:
                outcome, label = _apply_node_intervention(
                    node,
                    active_interventions[node_id],
                    parent_outputs,
                    run_ctx,
                )
                applied_interventions[node_id] = label
            elif node_id not in affected_downstream and node_id in recorded_outcomes:
                outcome = _normalize_outcome(node_id, recorded_outcomes[node_id], intervened=False)
            elif fallback_to_execute:
                outcome = _execute_node_fn(node, parent_outputs, run_ctx)
            elif node_id in recorded_outcomes:
                outcome = _normalize_outcome(node_id, recorded_outcomes[node_id], intervened=False)
            else:
                raise KeyError(f"No recorded outcome for node {node_id!r} and fallback_to_execute=False")

            outcomes[node_id] = outcome

        return target_dag._build_observation(outcomes, applied_interventions)

    return _replay


class CounterfactualIntervener:
    """Halpern-Pearl style counterfactual intervener for CausalDag root-cause analysis."""

    def __init__(
        self,
        dag: CausalDag,
        context: dict[str, Any] | None = None,
        *,
        max_contingency_size: int = 2,
        replay_hook: Callable[[CausalDag, dict[str, Any], Mapping[str, Any]], DagRunObservation] | None = None,
    ) -> None:
        self.dag = dag
        self._context = dict(context) if context is not None else {}
        self.max_contingency_size = max_contingency_size
        self._replay_hook = replay_hook
        self._baseline: DagRunObservation | None = None
        self._healthy_cache: dict[frozenset[str], DagRunObservation] = {}
        self._intrinsic_cache: dict[str, bool] = {}

    def _run(self, interventions: Mapping[str, Any]) -> DagRunObservation:
        if self._replay_hook is not None:
            return self._replay_hook(self.dag, dict(self._context), interventions)
        if not interventions:
            return self.dag.execute(self._context)
        return self.dag.execute(self._context, interventions=interventions)

    def baseline(self) -> DagRunObservation:
        if self._baseline is None:
            self._baseline = self._run({})
            self._healthy_cache[frozenset()] = self._baseline
        return self._baseline

    def do_intervene(self, overrides: Mapping[str, Any]) -> DagRunObservation:
        return self._run(overrides)

    def do_healthy(self, node_ids: Iterable[str]) -> DagRunObservation:
        key = frozenset(node_ids)
        if key not in self._healthy_cache:
            if not key:
                self._healthy_cache[key] = self.baseline()
            else:
                self._healthy_cache[key] = self._run({nid: HEALTHY_BASELINE for nid in key})
        return self._healthy_cache[key]

    def is_intrinsic_fault(self, node_id: str) -> bool:
        self.dag.get_node(node_id)
        if node_id not in self._intrinsic_cache:
            ancestors = self.dag.ancestors([node_id])
            obs = self.do_healthy(ancestors)
            self._intrinsic_cache[node_id] = _is_outcome_failed(obs.step_outcomes[node_id])
        return self._intrinsic_cache[node_id]

    def identify_but_for_causes(self) -> list[InterventionResult]:
        return [
            result
            for result in self.identify_actual_causes(max_contingency_size=0)
            if result.cause_type == "but_for"
        ]

    def identify_actual_causes(self, *, max_contingency_size: int | None = None) -> list[InterventionResult]:
        eff_max = self.max_contingency_size if max_contingency_size is None else max_contingency_size
        base = self.baseline()
        order = self.dag.topological_order()
        intrinsic_map = {nid: self.is_intrinsic_fault(nid) for nid in order}
        results: list[InterventionResult] = []

        for node_id in order:
            obs_i = self.do_healthy([node_id])
            cost_delta_usd = base.total_cost_usd - obs_i.total_cost_usd
            latency_delta_ms = base.total_latency_ms - obs_i.total_latency_ms
            intervened_failed = obs_i.failed
            intrinsic = intrinsic_map[node_id]
            ancestors = self.dag.ancestors([node_id])

            if not base.failed:
                results.append(
                    InterventionResult(
                        node_id=node_id,
                        cause_type="non_cause",
                        contingency_set=(),
                        baseline_failed=False,
                        intervened_failed=intervened_failed,
                        failure_delta=0.0,
                        cost_delta_usd=cost_delta_usd,
                        latency_delta_ms=latency_delta_ms,
                        is_intrinsic_fault=intrinsic,
                        explanation="Baseline execution succeeded; no failure to explain.",
                    )
                )
                continue

            if not intervened_failed:
                upstream_root: str | None = None
                if ancestors and not intrinsic:
                    for anc in order:
                        if anc in ancestors and intrinsic_map[anc] and not self.do_healthy([anc]).failed:
                            upstream_root = anc
                            break

                if upstream_root is not None:
                    results.append(
                        InterventionResult(
                            node_id=node_id,
                            cause_type="non_cause",
                            contingency_set=(),
                            baseline_failed=True,
                            intervened_failed=False,
                            failure_delta=1.0,
                            cost_delta_usd=cost_delta_usd,
                            latency_delta_ms=latency_delta_ms,
                            is_intrinsic_fault=False,
                            explanation=(
                                f"Downstream victim of intrinsic upstream root cause {upstream_root!r}."
                            ),
                        )
                    )
                else:
                    results.append(
                        InterventionResult(
                            node_id=node_id,
                            cause_type="but_for",
                            contingency_set=(),
                            baseline_failed=True,
                            intervened_failed=False,
                            failure_delta=1.0,
                            cost_delta_usd=cost_delta_usd,
                            latency_delta_ms=latency_delta_ms,
                            is_intrinsic_fault=intrinsic,
                            explanation=f"Intervening on {node_id!r} alone resolves the DAG failure.",
                        )
                    )
                continue

            # Fixing node_id alone still fails: search minimal contingency sets W.
            intrinsic_candidates = [nid for nid in order if nid != node_id and intrinsic_map[nid]]
            other_candidates = [nid for nid in order if nid != node_id and not intrinsic_map[nid]]
            candidates = intrinsic_candidates + other_candidates

            witness: tuple[str, ...] | None = None
            max_k = min(max(eff_max, 0), len(candidates))
            for k in range(1, max_k + 1):
                for combo in itertools.combinations(candidates, k):
                    w_set = frozenset(combo)
                    if not self.do_healthy(w_set).failed:
                        continue
                    if self.do_healthy(w_set | {node_id}).failed:
                        continue
                    if not intrinsic:
                        is_victim = any(
                            anc not in w_set
                            and intrinsic_map[anc]
                            and not self.do_healthy(w_set | {anc}).failed
                            for anc in ancestors
                        )
                        if is_victim:
                            continue
                    witness = tuple(sorted(w_set))
                    break
                if witness is not None:
                    break

            if witness is not None:
                results.append(
                    InterventionResult(
                        node_id=node_id,
                        cause_type="contingent",
                        contingency_set=witness,
                        baseline_failed=True,
                        intervened_failed=True,
                        failure_delta=1.0,
                        cost_delta_usd=cost_delta_usd,
                        latency_delta_ms=latency_delta_ms,
                        is_intrinsic_fault=intrinsic,
                        explanation=(
                            f"Contingent actual cause: resolves failure under contingency set {list(witness)}."
                        ),
                    )
                )
            else:
                results.append(
                    InterventionResult(
                        node_id=node_id,
                        cause_type="non_cause",
                        contingency_set=(),
                        baseline_failed=True,
                        intervened_failed=True,
                        failure_delta=0.0,
                        cost_delta_usd=cost_delta_usd,
                        latency_delta_ms=latency_delta_ms,
                        is_intrinsic_fault=intrinsic,
                        explanation=f"No counterfactual witness found within contingency size {eff_max}.",
                    )
                )

        return results

    def coalition_value_fn(self, metric: str = "failure") -> Callable[[frozenset[str]], float]:
        if metric not in _VALID_COALITION_METRICS:
            raise ValueError(
                f"Unknown coalition metric {metric!r}; expected one of {sorted(_VALID_COALITION_METRICS)}"
            )
        all_nodes = frozenset(self.dag.node_ids)

        def _value(coalition: frozenset[str]) -> float:
            obs = self.do_healthy(all_nodes - frozenset(coalition))
            if metric == "failure":
                return 1.0 if obs.failed else 0.0
            if metric == "cost_usd":
                return float(obs.total_cost_usd)
            return float(obs.total_latency_ms)

        return _value
