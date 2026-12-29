"""Pure-stdlib MAP-Elites Quality-Diversity Archive & Algebraic DAG Genome Engine."""

from __future__ import annotations

import bisect
import copy
import graphlib
import hashlib
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
)
from smartscript_depot.core.algebra import VALID_EFFECT_ROWS
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.core.verdicts import canonical_json_dumps

__all__ = [
    "ALLOWED_MUTATION_OPS",
    "DEFAULT_COST_BINS",
    "DEFAULT_LATENCY_BINS",
    "DEFAULT_SAFETY_BINS",
    "ArchiveCell",
    "BehaviorDescriptor",
    "DagGenome",
    "EffectBudget",
    "GeneStep",
    "InvariantCheckResult",
    "MapElitesArchive",
    "compute_fitness",
    "dominates",
    "extract_pareto_frontier",
    "mutate_genome",
    "validate_genome_invariants",
]

ALLOWED_MUTATION_OPS: tuple[str, ...] = (
    "insert_speculate",
    "promote_race_quorum",
    "hoist_fence",
    "fuse_s0_steps",
    "tune_s1_threshold",
)
DEFAULT_LATENCY_BINS: tuple[float, ...] = (5.0, 25.0, 100.0)
DEFAULT_COST_BINS: tuple[float, ...] = (0.0005, 0.005, 0.02)
DEFAULT_SAFETY_BINS: tuple[float, ...] = (0.75, 0.90, 0.98)

_VALID_GENE_OPS: frozenset[str] = frozenset(
    {"s0_det", "s1_gate", "s2_reason", "fence", "speculate", "race", "store"}
)
_INTELLIGENCE_OPS: frozenset[str] = frozenset({"s1_gate", "s2_reason", "speculate", "race"})


def _is_real_number(value: Any) -> bool:
    """Return True if *value* is an int or float (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_strict_int(value: Any) -> bool:
    """Return True if *value* is an int (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _topological_order(steps: Sequence[GeneStep]) -> list[GeneStep]:
    """Return *steps* in topological order, raising ValueError on cycles or unknown deps."""
    by_id: dict[str, GeneStep] = {}
    for step in steps:
        if not isinstance(step.step_id, str) or not step.step_id.strip():
            raise ValueError("GeneStep must have a non-empty step_id")
        if step.step_id in by_id:
            raise ValueError(f"Duplicate step_id: {step.step_id!r}")
        by_id[step.step_id] = step

    sorter: graphlib.TopologicalSorter[str] = graphlib.TopologicalSorter()
    for step in steps:
        for dep in step.depends_on:
            if dep not in by_id:
                raise ValueError(f"Step {step.step_id!r} depends on unknown step {dep!r}")
        sorter.add(step.step_id, *step.depends_on)

    try:
        ordered_ids = list(sorter.static_order())
    except graphlib.CycleError as exc:
        raise ValueError(f"Cycle detected in DAG genome: {exc}") from exc

    return [by_id[sid] for sid in ordered_ids]


@dataclass(frozen=True)
class EffectBudget:
    """Constitutional and resource budget governing valid DAG genomes."""

    allowed_effects: frozenset[str] = VALID_EFFECT_ROWS
    require_airlock_fence: bool = True
    max_steps: int = 32
    max_s2_steps: int = 8
    min_s1_threshold: float = 0.50
    max_s1_threshold: float = 0.99
    max_race_quorum: int = 5
    allow_process_shell: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_effects": sorted(self.allowed_effects),
            "require_airlock_fence": self.require_airlock_fence,
            "max_steps": self.max_steps,
            "max_s2_steps": self.max_s2_steps,
            "min_s1_threshold": self.min_s1_threshold,
            "max_s1_threshold": self.max_s1_threshold,
            "max_race_quorum": self.max_race_quorum,
            "allow_process_shell": self.allow_process_shell,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EffectBudget:
        raw_effects = data.get("allowed_effects")
        allowed = (
            frozenset(str(e) for e in raw_effects)
            if raw_effects is not None
            else VALID_EFFECT_ROWS
        )
        return cls(
            allowed_effects=allowed,
            require_airlock_fence=bool(data.get("require_airlock_fence", True)),
            max_steps=int(data.get("max_steps", 32)),
            max_s2_steps=int(data.get("max_s2_steps", 8)),
            min_s1_threshold=float(data.get("min_s1_threshold", 0.50)),
            max_s1_threshold=float(data.get("max_s1_threshold", 0.99)),
            max_race_quorum=int(data.get("max_race_quorum", 5)),
            allow_process_shell=bool(data.get("allow_process_shell", False)),
        )


@dataclass(frozen=True)
class GeneStep:
    """Single algebraic step gene in a DAG genome."""

    step_id: str
    op: str
    effect_row: str = "read_only"
    params: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "op": self.op,
            "effect_row": self.effect_row,
            "params": copy.deepcopy(self.params),
            "depends_on": list(self.depends_on),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GeneStep:
        deps = data.get("depends_on") or ()
        if isinstance(deps, str):
            deps = (deps,)
        return cls(
            step_id=str(data["step_id"]),
            op=str(data["op"]),
            effect_row=str(data.get("effect_row", "read_only")),
            params=copy.deepcopy(dict(data.get("params") or {})),
            depends_on=tuple(str(d) for d in deps),
        )


def _step_to_dag_node_and_expr(step: GeneStep) -> tuple[DagNode, dict[str, Any]]:
    """Map a GeneStep to a (DagNode, algebraic expr dict) pair."""
    node_params = copy.deepcopy(step.params)
    node_params["_gene_op"] = step.op
    node_params["_effect_row"] = step.effect_row

    if step.op == "s0_det":
        kind = "det"
        expr: dict[str, Any] = {
            "op": "invoke",
            "kind": "local",
            "target": step.step_id,
            "effect_row": step.effect_row,
        }
    elif step.op == "s1_gate":
        kind = "jev_s1"
        expr = {
            "op": "judge",
            "wire_type": "score",
            "prompt": step.step_id,
            "schema": "s1_gate",
        }
    elif step.op == "s2_reason":
        kind = "embedded_s2"
        expr = {
            "op": "invoke",
            "kind": "local",
            "target": step.step_id,
            "effect_row": step.effect_row,
        }
    elif step.op == "fence":
        kind = "det"
        expr = {
            "op": "fence",
            "variant": str(step.params.get("variant", "airlock")),
        }
    elif step.op == "speculate":
        kind = "embedded_s2"
        expr = {
            "op": "invoke",
            "kind": "local",
            "target": step.step_id,
            "effect_row": step.effect_row,
        }
    elif step.op == "race":
        kind = "embedded_s2"
        expr = {
            "op": "invoke",
            "kind": "local",
            "target": step.step_id,
            "effect_row": step.effect_row,
        }
    elif step.op == "store":
        kind = "det"
        expr = {
            "op": "store",
            "store_op": "receipt",
            "key": str(step.params.get("key", step.step_id)),
        }
    else:
        raise ValueError(f"Unsupported GeneStep op: {step.op!r}")

    node = DagNode(
        id=step.step_id,
        kind=kind,
        ref=step.step_id,
        params=node_params,
        depends_on=list(step.depends_on),
    )
    return node, expr


def _dag_node_to_gene_step(node: DagNode) -> GeneStep:
    """Reconstruct a GeneStep from a DagNode (round-tripped or arbitrary)."""
    params = copy.deepcopy(dict(node.params))
    raw_op = params.pop("_gene_op", None)
    raw_effect = params.pop("_effect_row", None)

    if isinstance(raw_op, str) and raw_op in _VALID_GENE_OPS:
        op = raw_op
    else:
        kind_lower = node.kind.strip().lower()
        if kind_lower in {"jev_s1", "s1", "s1_gate"}:
            op = "s1_gate"
        elif kind_lower in {"embedded_s2", "s2", "s2_reason"}:
            op = "s2_reason"
        elif kind_lower == "fence":
            op = "fence"
        elif kind_lower == "speculate":
            op = "speculate"
        elif kind_lower == "race":
            op = "race"
        elif kind_lower == "store":
            op = "store"
        else:
            op = "s0_det"

    effect_row = str(raw_effect) if isinstance(raw_effect, str) and raw_effect else "read_only"
    return GeneStep(
        step_id=node.id,
        op=op,
        effect_row=effect_row,
        params=params,
        depends_on=tuple(node.depends_on),
    )


@dataclass(frozen=True)
class DagGenome:
    """Evolvable algebraic DAG genome representing a SmartScript pipeline."""

    genome_id: str
    steps: tuple[GeneStep, ...]
    parent_id: str | None = None
    mutation_history: tuple[str, ...] = ()
    generation: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Compute canonical SHA-256 hex digest over normalized step definitions."""
        normalized = [
            {
                "step_id": step.step_id,
                "op": step.op,
                "effect_row": step.effect_row,
                "params": step.params,
                "depends_on": list(step.depends_on),
            }
            for step in self.steps
        ]
        encoded = canonical_json_dumps(normalized).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def to_dag_manifest(self, manifest_id: str | None = None) -> DagManifest:
        """Compile this genome into an executable smartscript.v2.1 DagManifest."""
        if not self.steps:
            raise ValueError("Cannot compile empty DagGenome to DagManifest")
        ordered = _topological_order(self.steps)
        dag_nodes: list[DagNode] = []
        expr_steps: list[dict[str, Any]] = []
        for step in ordered:
            node, expr = _step_to_dag_node_and_expr(step)
            dag_nodes.append(node)
            expr_steps.append(expr)

        mid = manifest_id or self.genome_id
        manifest_meta = copy.deepcopy(self.metadata)
        manifest_meta.setdefault("genome_id", self.genome_id)
        manifest_meta.setdefault("generation", self.generation)
        if self.parent_id is not None:
            manifest_meta.setdefault("parent_id", self.parent_id)
        if self.mutation_history:
            manifest_meta.setdefault("mutation_history", list(self.mutation_history))

        return DagManifest(
            schema_version="smartscript.v2.1",
            id=mid,
            name=mid,
            steps=dag_nodes,
            metadata=manifest_meta,
            expr={"op": "pipe", "steps": expr_steps},
        )

    @classmethod
    def from_dag_manifest(
        cls,
        manifest: DagManifest,
        *,
        genome_id: str | None = None,
    ) -> DagGenome:
        """Reconstruct a DagGenome from a DagManifest."""
        meta = copy.deepcopy(dict(manifest.metadata))
        gid = genome_id or manifest.id or manifest.name or "genome"
        parent_id_val = meta.get("parent_id")
        parent_id = str(parent_id_val) if parent_id_val is not None else None
        raw_hist = meta.get("mutation_history") or ()
        mutation_history = tuple(str(m) for m in raw_hist)
        generation = int(meta.get("generation", 0))
        steps = tuple(_dag_node_to_gene_step(node) for node in manifest.steps)
        return cls(
            genome_id=gid,
            steps=steps,
            parent_id=parent_id,
            mutation_history=mutation_history,
            generation=generation,
            metadata=meta,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "genome_id": self.genome_id,
            "steps": [step.to_dict() for step in self.steps],
            "parent_id": self.parent_id,
            "mutation_history": list(self.mutation_history),
            "generation": self.generation,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DagGenome:
        raw_steps = data.get("steps") or ()
        steps = tuple(
            s if isinstance(s, GeneStep) else GeneStep.from_dict(s)
            for s in raw_steps
        )
        parent_id = data.get("parent_id")
        return cls(
            genome_id=str(data["genome_id"]),
            steps=steps,
            parent_id=str(parent_id) if parent_id is not None else None,
            mutation_history=tuple(str(m) for m in (data.get("mutation_history") or ())),
            generation=int(data.get("generation", 0)),
            metadata=copy.deepcopy(dict(data.get("metadata") or {})),
        )


@dataclass(frozen=True)
class BehaviorDescriptor:
    """Multi-dimensional behavioral profile for MAP-Elites niche placement."""

    latency_ms: float
    cost_usd: float
    safety_reliability: float
    quality: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "latency_ms": float(self.latency_ms),
            "cost_usd": float(self.cost_usd),
            "safety_reliability": float(self.safety_reliability),
            "quality": float(self.quality),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BehaviorDescriptor:
        return cls(
            latency_ms=float(data["latency_ms"]),
            cost_usd=float(data["cost_usd"]),
            safety_reliability=float(data["safety_reliability"]),
            quality=float(data["quality"]),
        )


@dataclass(frozen=True)
class InvariantCheckResult:
    """Result of fail-closed constitutional and effect-row validation."""

    valid: bool
    reasons: tuple[str, ...] = ()
    effect_union: frozenset[str] = frozenset()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reasons": list(self.reasons),
            "effect_union": sorted(self.effect_union),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InvariantCheckResult:
        return cls(
            valid=bool(data["valid"]),
            reasons=tuple(str(r) for r in (data.get("reasons") or ())),
            effect_union=frozenset(str(e) for e in (data.get("effect_union") or ())),
        )


@dataclass(frozen=True)
class ArchiveCell:
    """Single elite occupant in a MAP-Elites behavioral niche."""

    niche: tuple[int, int, int]
    genome: DagGenome
    descriptor: BehaviorDescriptor
    fitness: float
    inserted_generation: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "niche": list(self.niche),
            "genome": self.genome.to_dict(),
            "descriptor": self.descriptor.to_dict(),
            "fitness": float(self.fitness),
            "inserted_generation": self.inserted_generation,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArchiveCell:
        raw_niche = data["niche"]
        niche = (int(raw_niche[0]), int(raw_niche[1]), int(raw_niche[2]))
        genome_raw = data["genome"]
        genome = genome_raw if isinstance(genome_raw, DagGenome) else DagGenome.from_dict(genome_raw)
        desc_raw = data["descriptor"]
        descriptor = (
            desc_raw
            if isinstance(desc_raw, BehaviorDescriptor)
            else BehaviorDescriptor.from_dict(desc_raw)
        )
        return cls(
            niche=niche,
            genome=genome,
            descriptor=descriptor,
            fitness=float(data["fitness"]),
            inserted_generation=int(data.get("inserted_generation", 0)),
        )


def _check_airlock_and_injection(label: str, payload: Any, reasons: list[str]) -> None:
    """Run fail-closed airlock and prompt-injection checks on canonical JSON."""
    serialized = canonical_json_dumps(payload)
    try:
        check_airlock(serialized)
    except AirlockViolationError as exc:
        reasons.append(f"{label}: airlock violation ({exc.message})")
    hits = detect_prompt_injection(serialized)
    if hits:
        reasons.append(f"{label}: prompt injection detected ({', '.join(hits)})")


def validate_genome_invariants(
    genome: DagGenome,
    budget: EffectBudget | None = None,
) -> InvariantCheckResult:
    """Fail-closed constitutional, structural, and effect-row validation for a DagGenome."""
    active_budget = budget if budget is not None else EffectBudget()
    reasons: list[str] = []
    effects: set[str] = set()

    if not genome.steps:
        reasons.append("genome must contain at least one step")
        return InvariantCheckResult(valid=False, reasons=tuple(reasons), effect_union=frozenset())

    if len(genome.steps) > active_budget.max_steps:
        reasons.append(f"step count {len(genome.steps)} exceeds max_steps {active_budget.max_steps}")

    seen_ids: set[str] = set()
    s2_count = 0
    for step in genome.steps:
        if not isinstance(step.step_id, str) or not step.step_id.strip():
            reasons.append("step has empty or non-string step_id")
        elif step.step_id in seen_ids:
            reasons.append(f"duplicate step_id {step.step_id!r}")
        else:
            seen_ids.add(step.step_id)

        if step.op not in _VALID_GENE_OPS:
            reasons.append(f"step {step.step_id!r} has invalid op {step.op!r}")

        if step.op == "s2_reason":
            s2_count += 1

        effects.add(step.effect_row)
        if step.effect_row not in VALID_EFFECT_ROWS:
            reasons.append(f"step {step.step_id!r} has unknown effect_row {step.effect_row!r}")
        elif step.effect_row not in active_budget.allowed_effects:
            reasons.append(
                f"step {step.step_id!r} effect_row {step.effect_row!r} not permitted by EffectBudget"
            )

        if step.params.get("shell") is True and not active_budget.allow_process_shell:
            reasons.append(f"step {step.step_id!r} requests shell=True which is disallowed by budget")

        if step.op in {"s1_gate", "speculate"}:
            for key in ("threshold", "confidence_threshold"):
                if key in step.params:
                    val = step.params[key]
                    if not _is_real_number(val):
                        reasons.append(f"step {step.step_id!r} {key} must be numeric")
                    elif not (active_budget.min_s1_threshold <= float(val) <= active_budget.max_s1_threshold):
                        reasons.append(
                            f"step {step.step_id!r} {key}={val} outside "
                            f"[{active_budget.min_s1_threshold}, {active_budget.max_s1_threshold}]"
                        )

        if step.op == "race":
            quorum = step.params.get("quorum")
            if not _is_strict_int(quorum) or not (1 <= quorum <= active_budget.max_race_quorum):
                reasons.append(
                    f"step {step.step_id!r} race quorum={quorum!r} must be int in "
                    f"[1, {active_budget.max_race_quorum}]"
                )
            if "arms" in step.params:
                arms = step.params["arms"]
                if not _is_strict_int(arms):
                    reasons.append(f"step {step.step_id!r} race arms={arms!r} must be int")
                elif _is_strict_int(quorum) and arms < quorum:
                    reasons.append(
                        f"step {step.step_id!r} race arms ({arms}) must be >= quorum ({quorum})"
                    )

        _check_airlock_and_injection(f"step[{step.step_id}].params", step.params, reasons)

    if s2_count > active_budget.max_s2_steps:
        reasons.append(f"s2_reason count {s2_count} exceeds max_s2_steps {active_budget.max_s2_steps}")

    _check_airlock_and_injection("genome.metadata", genome.metadata, reasons)

    ordered: list[GeneStep] | None = None
    try:
        ordered = _topological_order(genome.steps)
    except ValueError as exc:
        reasons.append(str(exc))

    if ordered is not None and active_budget.require_airlock_fence:
        seen_airlock = False
        first_intel_before_airlock: str | None = None
        for step in ordered:
            if step.op == "fence" and step.params.get("variant", "airlock") == "airlock":
                seen_airlock = True
            elif step.op in _INTELLIGENCE_OPS and not seen_airlock:
                first_intel_before_airlock = step.step_id
                break
        if first_intel_before_airlock is not None:
            reasons.append(
                f"intelligence step {first_intel_before_airlock!r} appears before an airlock fence"
            )
        elif not seen_airlock:
            reasons.append("budget requires an airlock fence step")

    return InvariantCheckResult(
        valid=len(reasons) == 0,
        reasons=tuple(reasons),
        effect_union=frozenset(effects),
    )


def _replace_step(steps: Sequence[GeneStep], index: int, replacement: GeneStep) -> list[GeneStep]:
    updated = list(steps)
    updated[index] = replacement
    return updated


def _op_insert_speculate(
    steps: list[GeneStep],
    rng: random.Random,
    budget: EffectBudget,
) -> list[GeneStep]:
    s2_indices = [i for i, s in enumerate(steps) if s.op == "s2_reason"]
    target_indices = s2_indices or [i for i, s in enumerate(steps) if s.op != "fence"]
    if not target_indices:
        return steps
    idx = rng.choice(target_indices)
    target = steps[idx]
    default_thresh = min(max(0.80, budget.min_s1_threshold), budget.max_s1_threshold)
    new_params = copy.deepcopy(target.params)
    new_params.update(
        {
            "fast_tier": "s1_gate",
            "deep_tier": "s2_reason",
            "confidence_threshold": round(default_thresh, 4),
            "cancel_losers": True,
        }
    )
    replacement = GeneStep(
        step_id=target.step_id,
        op="speculate",
        effect_row=target.effect_row,
        params=new_params,
        depends_on=target.depends_on,
    )
    return _replace_step(steps, idx, replacement)


def _op_promote_race_quorum(
    steps: list[GeneStep],
    rng: random.Random,
    budget: EffectBudget,
) -> list[GeneStep]:
    candidates = [
        i for i, s in enumerate(steps) if s.op in {"s1_gate", "s2_reason", "speculate", "race"}
    ]
    if not candidates:
        return steps
    idx = rng.choice(candidates)
    target = steps[idx]
    new_params = copy.deepcopy(target.params)
    if target.op == "race":
        cur_quorum = target.params.get("quorum", 1)
        next_quorum = min(
            int(cur_quorum) + 1 if _is_strict_int(cur_quorum) else 2,
            budget.max_race_quorum,
        )
        cur_arms = target.params.get("arms", next_quorum)
        next_arms = max(int(cur_arms) if _is_strict_int(cur_arms) else next_quorum, next_quorum)
        new_params["quorum"] = next_quorum
        new_params["arms"] = next_arms
        new_params.setdefault("cancel_losers", True)
    else:
        quorum = min(2, max(1, budget.max_race_quorum))
        arms = max(3, quorum)
        new_params["quorum"] = quorum
        new_params["arms"] = arms
        new_params["cancel_losers"] = True
    replacement = GeneStep(
        step_id=target.step_id,
        op="race",
        effect_row=target.effect_row,
        params=new_params,
        depends_on=target.depends_on,
    )
    return _replace_step(steps, idx, replacement)


def _op_hoist_fence(steps: list[GeneStep]) -> list[GeneStep]:
    airlock_indices = [
        i
        for i, s in enumerate(steps)
        if s.op == "fence" and s.params.get("variant", "airlock") == "airlock"
    ]
    if not airlock_indices:
        existing_ids = {s.step_id for s in steps}
        fence_id = "airlock_fence"
        suffix = 1
        while fence_id in existing_ids:
            fence_id = f"airlock_fence_{suffix}"
            suffix += 1
        fence_step = GeneStep(
            step_id=fence_id,
            op="fence",
            effect_row="read_only",
            params={"variant": "airlock"},
            depends_on=(),
        )
        if not steps:
            return [fence_step]
        first = steps[0]
        first_deps = first.depends_on if fence_id in first.depends_on else (fence_id, *first.depends_on)
        updated_first = GeneStep(
            step_id=first.step_id,
            op=first.op,
            effect_row=first.effect_row,
            params=copy.deepcopy(first.params),
            depends_on=first_deps,
        )
        return [fence_step, updated_first, *steps[1:]]

    primary_idx = airlock_indices[0]
    primary_orig = steps[primary_idx]
    primary_id = primary_orig.step_id
    duplicate_ids = {steps[i].step_id for i in airlock_indices[1:]}

    primary = GeneStep(
        step_id=primary_id,
        op="fence",
        effect_row=primary_orig.effect_row,
        params=copy.deepcopy(primary_orig.params),
        depends_on=(),
    )

    remaining: list[GeneStep] = []
    for i, step in enumerate(steps):
        if i == primary_idx or step.step_id in duplicate_ids:
            continue
        rewired: list[str] = []
        for dep in step.depends_on:
            mapped = primary_id if dep in duplicate_ids else dep
            if mapped != step.step_id and mapped not in rewired:
                rewired.append(mapped)
        remaining.append(
            GeneStep(
                step_id=step.step_id,
                op=step.op,
                effect_row=step.effect_row,
                params=copy.deepcopy(step.params),
                depends_on=tuple(rewired),
            )
        )

    if remaining and primary_id not in remaining[0].depends_on:
        first = remaining[0]
        remaining[0] = GeneStep(
            step_id=first.step_id,
            op=first.op,
            effect_row=first.effect_row,
            params=copy.deepcopy(first.params),
            depends_on=(primary_id, *first.depends_on),
        )

    return [primary, *remaining]


def _op_fuse_s0_steps(steps: list[GeneStep]) -> list[GeneStep]:
    step_by_id = {s.step_id: s for s in steps}
    for idx_b, step_b in enumerate(steps):
        if step_b.op != "s0_det":
            continue
        for dep_id in step_b.depends_on:
            step_a = step_by_id.get(dep_id)
            if step_a is None or step_a.op != "s0_det" or step_a.effect_row != step_b.effect_row:
                continue
            combined_deps: list[str] = []
            for d in (*step_a.depends_on, *step_b.depends_on):
                if d not in {step_a.step_id, step_b.step_id} and d not in combined_deps:
                    combined_deps.append(d)

            fused_params = copy.deepcopy(step_a.params)
            for k, v in step_b.params.items():
                if k != "fused_from":
                    fused_params[k] = copy.deepcopy(v)
            prev_fused = list(step_a.params.get("fused_from") or [step_a.step_id])
            b_fused = list(step_b.params.get("fused_from") or [step_b.step_id])
            fused_from: list[str] = []
            for fid in (*prev_fused, *b_fused):
                if fid not in fused_from:
                    fused_from.append(fid)
            fused_params["fused_from"] = fused_from

            fused_step = GeneStep(
                step_id=step_a.step_id,
                op="s0_det",
                effect_row=step_a.effect_row,
                params=fused_params,
                depends_on=tuple(combined_deps),
            )

            candidate: list[GeneStep] = []
            for i, s in enumerate(steps):
                if i == idx_b:
                    continue
                if s.step_id == step_a.step_id:
                    candidate.append(fused_step)
                else:
                    rewired: list[str] = []
                    for d in s.depends_on:
                        mapped = step_a.step_id if d == step_b.step_id else d
                        if mapped != s.step_id and mapped not in rewired:
                            rewired.append(mapped)
                    candidate.append(
                        GeneStep(
                            step_id=s.step_id,
                            op=s.op,
                            effect_row=s.effect_row,
                            params=copy.deepcopy(s.params),
                            depends_on=tuple(rewired),
                        )
                    )
            try:
                _topological_order(candidate)
            except ValueError:
                continue
            return candidate
    return steps


def _op_tune_s1_threshold(
    steps: list[GeneStep],
    rng: random.Random,
    budget: EffectBudget,
) -> list[GeneStep]:
    candidates = [i for i, s in enumerate(steps) if s.op in {"s1_gate", "speculate"}]
    if not candidates:
        return steps
    idx = rng.choice(candidates)
    target = steps[idx]
    key = "confidence_threshold" if target.op == "speculate" or "confidence_threshold" in target.params else "threshold"
    raw_cur = target.params.get(key, 0.80)
    cur = float(raw_cur) if _is_real_number(raw_cur) else 0.80
    delta = rng.uniform(-0.08, 0.08)
    if abs(delta) < 1e-4:
        delta = 0.02 if cur < budget.max_s1_threshold else -0.02
    new_val = min(max(cur + delta, budget.min_s1_threshold), budget.max_s1_threshold)
    new_params = copy.deepcopy(target.params)
    new_params[key] = round(new_val, 4)
    replacement = GeneStep(
        step_id=target.step_id,
        op=target.op,
        effect_row=target.effect_row,
        params=new_params,
        depends_on=target.depends_on,
    )
    return _replace_step(steps, idx, replacement)


def mutate_genome(
    genome: DagGenome,
    rng: random.Random,
    *,
    budget: EffectBudget | None = None,
    op: str | None = None,
    generation: int | None = None,
) -> tuple[DagGenome, str]:
    """Apply a semantics-aware algebraic mutation operator to *genome*."""
    active_budget = budget if budget is not None else EffectBudget()
    if op is not None:
        if op not in ALLOWED_MUTATION_OPS:
            raise ValueError(f"Unknown mutation op {op!r}; allowed: {ALLOWED_MUTATION_OPS}")
        chosen_op = op
    else:
        chosen_op = rng.choice(ALLOWED_MUTATION_OPS)

    steps = list(genome.steps)
    if chosen_op == "insert_speculate":
        mutated_steps = _op_insert_speculate(steps, rng, active_budget)
    elif chosen_op == "promote_race_quorum":
        mutated_steps = _op_promote_race_quorum(steps, rng, active_budget)
    elif chosen_op == "hoist_fence":
        mutated_steps = _op_hoist_fence(steps)
    elif chosen_op == "fuse_s0_steps":
        mutated_steps = _op_fuse_s0_steps(steps)
    else:
        mutated_steps = _op_tune_s1_threshold(steps, rng, active_budget)

    next_gen = generation if generation is not None else genome.generation + 1
    provisional = DagGenome(
        genome_id="pending",
        steps=tuple(mutated_steps),
        parent_id=genome.genome_id,
        mutation_history=(*genome.mutation_history, chosen_op),
        generation=next_gen,
        metadata=copy.deepcopy(genome.metadata),
    )
    fp = provisional.fingerprint()
    suffix = rng.randrange(16**4)
    mutated = DagGenome(
        genome_id=f"g{next_gen}_{fp[:12]}_{suffix:04x}",
        steps=provisional.steps,
        parent_id=provisional.parent_id,
        mutation_history=provisional.mutation_history,
        generation=next_gen,
        metadata=provisional.metadata,
    )
    return mutated, chosen_op


def dominates(a: BehaviorDescriptor, b: BehaviorDescriptor) -> bool:
    """Return True if *a* Pareto-dominates *b* (min latency/cost, max quality/safety)."""
    weakly_better = (
        a.latency_ms <= b.latency_ms
        and a.cost_usd <= b.cost_usd
        and a.quality >= b.quality
        and a.safety_reliability >= b.safety_reliability
    )
    if not weakly_better:
        return False
    return (
        a.latency_ms < b.latency_ms
        or a.cost_usd < b.cost_usd
        or a.quality > b.quality
        or a.safety_reliability > b.safety_reliability
    )


def extract_pareto_frontier(cells: Sequence[ArchiveCell]) -> list[ArchiveCell]:
    """Return non-dominated ArchiveCells sorted deterministically."""
    frontier: list[ArchiveCell] = []
    for idx, cell in enumerate(cells):
        is_dominated = False
        for other_idx, other in enumerate(cells):
            if idx != other_idx and dominates(other.descriptor, cell.descriptor):
                is_dominated = True
                break
        if not is_dominated:
            frontier.append(cell)
    frontier.sort(
        key=lambda c: (
            c.descriptor.latency_ms,
            c.descriptor.cost_usd,
            -c.descriptor.quality,
            -c.descriptor.safety_reliability,
            c.genome.genome_id,
        )
    )
    return frontier


def compute_fitness(
    descriptor: BehaviorDescriptor,
    *,
    latency_scale_ms: float = 100.0,
    cost_scale_usd: float = 0.01,
) -> float:
    """Compute a smooth scalar fitness score in [0.0, 1.0]."""
    safety = min(max(float(descriptor.safety_reliability), 0.0), 1.0)
    if safety <= 0.0:
        return 0.0
    quality = min(max(float(descriptor.quality), 0.0), 1.0)
    lat_eff = 1.0 / (1.0 + max(0.0, float(descriptor.latency_ms)) / max(float(latency_scale_ms), 1e-9))
    cost_eff = 1.0 / (1.0 + max(0.0, float(descriptor.cost_usd)) / max(float(cost_scale_usd), 1e-9))
    score = safety * (0.50 * quality + 0.25 * lat_eff + 0.25 * cost_eff)
    return min(max(score, 1e-9), 1.0)


class MapElitesArchive:
    """3D MAP-Elites Quality-Diversity Archive over (latency, cost, safety) niches."""

    def __init__(
        self,
        *,
        latency_bins: Sequence[float] = DEFAULT_LATENCY_BINS,
        cost_bins: Sequence[float] = DEFAULT_COST_BINS,
        safety_bins: Sequence[float] = DEFAULT_SAFETY_BINS,
        budget: EffectBudget | None = None,
    ) -> None:
        self.latency_bins: tuple[float, ...] = tuple(sorted(float(b) for b in latency_bins))
        self.cost_bins: tuple[float, ...] = tuple(sorted(float(b) for b in cost_bins))
        self.safety_bins: tuple[float, ...] = tuple(sorted(float(b) for b in safety_bins))
        self.budget: EffectBudget = budget if budget is not None else EffectBudget()
        self._cells: dict[tuple[int, int, int], ArchiveCell] = {}
        self.total_evaluated: int = 0
        self.total_accepted: int = 0
        self.total_rejected_invariants: int = 0

    def niche_for(self, descriptor: BehaviorDescriptor) -> tuple[int, int, int]:
        """Map a BehaviorDescriptor to its discrete 3D niche coordinate."""
        lat_idx = bisect.bisect_right(self.latency_bins, float(descriptor.latency_ms))
        cost_idx = bisect.bisect_right(self.cost_bins, float(descriptor.cost_usd))
        safety_idx = bisect.bisect_right(self.safety_bins, float(descriptor.safety_reliability))
        return (lat_idx, cost_idx, safety_idx)

    def try_insert(
        self,
        genome: DagGenome,
        descriptor: BehaviorDescriptor,
        *,
        fitness: float | None = None,
        generation: int = 0,
    ) -> tuple[bool, str]:
        """Validate and attempt to insert *genome* into its behavioral niche."""
        self.total_evaluated += 1
        check = validate_genome_invariants(genome, self.budget)
        if not check.valid:
            self.total_rejected_invariants += 1
            return False, f"invariant_violation: {'; '.join(check.reasons)}"

        score = compute_fitness(descriptor) if fitness is None else float(fitness)
        niche = self.niche_for(descriptor)
        existing = self._cells.get(niche)
        if existing is None or score > existing.fitness:
            self._cells[niche] = ArchiveCell(
                niche=niche,
                genome=genome,
                descriptor=descriptor,
                fitness=score,
                inserted_generation=generation,
            )
            self.total_accepted += 1
            return True, "inserted" if existing is None else "replaced"

        return False, "dominated_in_niche"

    def sample_elites(self, rng: random.Random, k: int = 1) -> list[ArchiveCell]:
        """Sample *k* elite cells deterministically given *rng*."""
        cells = self.all_cells()
        if not cells or k <= 0:
            return []
        if k <= len(cells):
            return rng.sample(cells, k)
        return rng.choices(cells, k=k)

    def all_cells(self) -> list[ArchiveCell]:
        """Return all occupied ArchiveCells sorted by niche coordinate."""
        return [self._cells[niche] for niche in sorted(self._cells)]

    def pareto_frontier(self) -> list[ArchiveCell]:
        """Return the Pareto frontier across all occupied archive cells."""
        return extract_pareto_frontier(self.all_cells())

    def coverage(self) -> float:
        """Return fraction of total behavioral niches currently occupied."""
        total = (
            (len(self.latency_bins) + 1)
            * (len(self.cost_bins) + 1)
            * (len(self.safety_bins) + 1)
        )
        return len(self._cells) / total if total > 0 else 0.0

    def qd_score(self) -> float:
        """Return sum of fitness scores across all occupied niches."""
        return sum(cell.fitness for cell in self._cells.values())

    def stats(self) -> dict[str, Any]:
        """Return summary statistics for the archive."""
        total = (
            (len(self.latency_bins) + 1)
            * (len(self.cost_bins) + 1)
            * (len(self.safety_bins) + 1)
        )
        return {
            "occupied_cells": len(self._cells),
            "total_cells": total,
            "coverage": self.coverage(),
            "qd_score": self.qd_score(),
            "total_evaluated": self.total_evaluated,
            "total_accepted": self.total_accepted,
            "total_rejected_invariants": self.total_rejected_invariants,
            "pareto_count": len(self.pareto_frontier()),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "latency_bins": list(self.latency_bins),
            "cost_bins": list(self.cost_bins),
            "safety_bins": list(self.safety_bins),
            "budget": self.budget.to_dict(),
            "cells": [cell.to_dict() for cell in self.all_cells()],
            "total_evaluated": self.total_evaluated,
            "total_accepted": self.total_accepted,
            "total_rejected_invariants": self.total_rejected_invariants,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MapElitesArchive:
        budget_raw = data.get("budget")
        budget = (
            budget_raw
            if isinstance(budget_raw, EffectBudget)
            else EffectBudget.from_dict(budget_raw)
            if isinstance(budget_raw, Mapping)
            else EffectBudget()
        )
        archive = cls(
            latency_bins=data.get("latency_bins", DEFAULT_LATENCY_BINS),
            cost_bins=data.get("cost_bins", DEFAULT_COST_BINS),
            safety_bins=data.get("safety_bins", DEFAULT_SAFETY_BINS),
            budget=budget,
        )
        for raw_cell in data.get("cells") or ():
            cell = raw_cell if isinstance(raw_cell, ArchiveCell) else ArchiveCell.from_dict(raw_cell)
            archive._cells[cell.niche] = cell
        archive.total_evaluated = int(data.get("total_evaluated", 0))
        archive.total_accepted = int(data.get("total_accepted", 0))
        archive.total_rejected_invariants = int(data.get("total_rejected_invariants", 0))
        return archive
