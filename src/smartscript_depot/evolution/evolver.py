"""Evolutionary DAG compiler, receipt attestation, and contextual bandit orchestration."""

from __future__ import annotations

import hashlib
import hmac
import random
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.verdicts import (
    AlignmentVerdict,
    SmartScriptRunReceipt,
    canonical_json_dumps,
)
from smartscript_depot.evolution.bandit_router import (
    BanditArmDecision,
    BanditPolicy,
    ContextualBanditRouter,
)
from smartscript_depot.evolution.map_elites import (
    ArchiveCell,
    BehaviorDescriptor,
    DagGenome,
    EffectBudget,
    GeneStep,
    MapElitesArchive,
    compute_fitness,
    mutate_genome,
    validate_genome_invariants,
)

__all__ = [
    "EvolutionReceiptV1",
    "SmartScriptEvolver",
    "build_default_seed_genome",
    "compute_evolution_digest",
    "evaluate_genome_with_executor",
]


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def compute_evolution_digest(data: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of *data*, excluding ``sha256_digest``."""
    payload = {k: v for k, v in data.items() if k != "sha256_digest"}
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class EvolutionReceiptV1:
    """Tamper-evident receipt summarizing an evolutionary compilation run."""

    schema_version: str = "evolution_receipt.v1"
    seed: int = 42
    generations: int = 0
    population_evaluated: int = 0
    archive_size: int = 0
    archive_coverage: float = 0.0
    qd_score: float = 0.0
    rejected_invariants: int = 0
    pareto_frontier: list[dict[str, Any]] = field(default_factory=list)
    best_genome_id: str | None = None
    bandit_summary: dict[str, Any] = field(default_factory=dict)
    generation_history: list[dict[str, Any]] = field(default_factory=list)
    sha256_digest: str = ""

    def _unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seed": self.seed,
            "generations": self.generations,
            "population_evaluated": self.population_evaluated,
            "archive_size": self.archive_size,
            "archive_coverage": self.archive_coverage,
            "qd_score": self.qd_score,
            "rejected_invariants": self.rejected_invariants,
            "pareto_frontier": list(self.pareto_frontier),
            "best_genome_id": self.best_genome_id,
            "bandit_summary": dict(self.bandit_summary),
            "generation_history": list(self.generation_history),
        }

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            digest = compute_evolution_digest(self._unsigned_dict())
            object.__setattr__(self, "sha256_digest", digest)

    def verify_digest(self) -> bool:
        """Verify that ``sha256_digest`` matches the canonical payload digest."""
        if not self.sha256_digest:
            return False
        expected = compute_evolution_digest(self._unsigned_dict())
        return hmac.compare_digest(self.sha256_digest, expected)

    def to_dict(self) -> dict[str, Any]:
        payload = self._unsigned_dict()
        payload["sha256_digest"] = self.sha256_digest
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvolutionReceiptV1:
        return cls(
            schema_version=str(data.get("schema_version", "evolution_receipt.v1")),
            seed=int(data.get("seed", 42)),
            generations=int(data.get("generations", 0)),
            population_evaluated=int(data.get("population_evaluated", 0)),
            archive_size=int(data.get("archive_size", 0)),
            archive_coverage=float(data.get("archive_coverage", 0.0)),
            qd_score=float(data.get("qd_score", 0.0)),
            rejected_invariants=int(data.get("rejected_invariants", 0)),
            pareto_frontier=list(data.get("pareto_frontier") or []),
            best_genome_id=(
                str(data["best_genome_id"]) if data.get("best_genome_id") is not None else None
            ),
            bandit_summary=dict(data.get("bandit_summary") or {}),
            generation_history=list(data.get("generation_history") or []),
            sha256_digest=str(data.get("sha256_digest", "")),
        )


def build_default_seed_genome(genome_id: str = "seed/3gear-pipeline") -> DagGenome:
    """Build an unoptimized baseline 3-gear DAG genome.

    Structure:
    1. ``parse_input`` (s0_det)
    2. ``normalize_payload`` (s0_det) — sequential S0 step eligible for S0 fusion
    3. ``airlock_fence`` (fence: airlock) — placed after S0 and before S1/S2 so
       invariants pass while ``hoist_fence`` can still hoist it to index 0
    4. ``s1_gate`` (s1_gate) — un-tuned threshold 0.95
    5. ``s2_reason`` (s2_reason) — slow deep reasoning step
    6. ``store_receipt`` (store) — receipt persistence
    """
    steps = (
        GeneStep(
            step_id="parse_input",
            op="s0_det",
            effect_row="read_only",
            params={"action": "parse_input"},
            depends_on=(),
        ),
        GeneStep(
            step_id="normalize_payload",
            op="s0_det",
            effect_row="read_only",
            params={"action": "normalize_payload"},
            depends_on=("parse_input",),
        ),
        GeneStep(
            step_id="airlock_fence",
            op="fence",
            effect_row="read_only",
            params={"variant": "airlock", "label": "untrusted_input"},
            depends_on=("normalize_payload",),
        ),
        GeneStep(
            step_id="s1_gate",
            op="s1_gate",
            effect_row="read_only",
            params={"threshold": 0.95},
            depends_on=("airlock_fence",),
        ),
        GeneStep(
            step_id="s2_reason",
            op="s2_reason",
            effect_row="read_only",
            params={"model": "deep", "max_tokens": 2048},
            depends_on=("s1_gate",),
        ),
        GeneStep(
            step_id="store_receipt",
            op="store",
            effect_row="read_only",
            params={"store_op": "receipt", "key": "run_receipt"},
            depends_on=("s2_reason",),
        ),
    )
    return DagGenome(
        genome_id=genome_id,
        steps=steps,
        parent_id=None,
        mutation_history=(),
        generation=0,
        metadata={"role": "baseline_3gear", "unoptimized": True},
    )


def evaluate_genome_with_executor(
    genome: DagGenome,
    *,
    executor: DagExecutor | None = None,
    context: Mapping[str, Any] | None = None,
) -> tuple[BehaviorDescriptor, SmartScriptRunReceipt]:
    """Compile *genome* to a DagManifest, execute via DagExecutor, and score behavior.

    Returns ``(BehaviorDescriptor, signed SmartScriptRunReceipt)`` with telemetry
    embedded into ``receipt.outputs`` and re-signed so ``receipt.verify_signature()``
    is ``True``.
    """
    exec_inst = executor if executor is not None else DagExecutor()
    ctx = dict(context) if context is not None else {}

    manifest = genome.to_dag_manifest()
    receipt = exec_inst.execute(manifest, context=ctx)

    complexity = _clamp(float(ctx.get("complexity", 0.5)), 0.0, 1.0)
    risk = _clamp(float(ctx.get("risk", 0.3)), 0.0, 1.0)

    steps = list(genome.steps)
    s0_steps = [s for s in steps if s.op == "s0_det"]
    fence_indices = [idx for idx, s in enumerate(steps) if s.op == "fence"]
    s1_steps = [s for s in steps if s.op == "s1_gate"]
    s2_steps = [s for s in steps if s.op == "s2_reason"]
    speculate_steps = [s for s in steps if s.op == "speculate"]
    race_steps = [s for s in steps if s.op == "race"]
    store_steps = [s for s in steps if s.op == "store"]

    # Base deterministic S0 latency and cost; fusing sequential S0 steps saves dispatch overhead.
    s0_count = len(s0_steps)
    s0_fused = any(bool(s.params.get("fused")) for s in s0_steps) or s0_count <= 1
    s0_latency = s0_count * 16.0 + (0.0 if s0_fused else (s0_count - 1) * 14.0)
    s0_cost = s0_count * 0.0002 + (0.0 if s0_fused else (s0_count - 1) * 0.00015)

    # S1 gate threshold controls fast-exit rate vs deep S2 escalation.
    if s1_steps:
        threshold = _clamp(float(s1_steps[0].params.get("threshold", 0.85)), 0.05, 0.99)
        s1_latency = 42.0 * len(s1_steps)
        s1_cost = 0.0012 * len(s1_steps)
        fast_exit_rate = _clamp((1.0 - threshold) * 1.15 + 0.25 * (1.0 - complexity), 0.02, 0.92)
    else:
        threshold = 1.0
        s1_latency = 0.0
        s1_cost = 0.0
        fast_exit_rate = 0.0

    # S2 reasoning latency/cost scaled by escalation rate and task complexity.
    escalation_rate = 1.0 - fast_exit_rate
    s2_scale = 0.6 + 0.8 * complexity
    s2_latency = len(s2_steps) * 420.0 * s2_scale * escalation_rate
    s2_cost = len(s2_steps) * 0.018 * s2_scale * escalation_rate

    # Store & fence overhead.
    misc_latency = len(fence_indices) * 6.0 + len(store_steps) * 10.0
    misc_cost = len(fence_indices) * 0.00005 + len(store_steps) * 0.0001

    latency_ms = s0_latency + s1_latency + s2_latency + misc_latency
    cost_usd = s0_cost + s1_cost + s2_cost + misc_cost

    # Quality & safety baselines.
    quality = 0.62
    if s1_steps:
        quality += 0.08
        # Overly aggressive low threshold hurts quality on complex tasks.
        if threshold < 0.45:
            quality -= (0.45 - threshold) * 0.35 * complexity
        elif 0.55 <= threshold <= 0.85:
            quality += 0.04
    if s2_steps:
        quality += 0.20 * (0.5 + 0.5 * escalation_rate)
    if s0_fused:
        quality += 0.02

    safety_reliability = 0.78 - 0.12 * risk
    if fence_indices:
        if fence_indices[0] == 0:
            # Hoisted fence at index 0 maximizes airlock safety.
            safety_reliability += 0.16
        else:
            safety_reliability += 0.08
    else:
        safety_reliability -= 0.18
    if store_steps:
        safety_reliability += 0.02

    # Algebraic rewrites: speculate and race.
    if speculate_steps:
        spec_factor = 0.62 ** len(speculate_steps)
        latency_ms *= max(0.35, spec_factor)
        cost_usd *= max(0.45, 0.68 ** len(speculate_steps))
        quality += 0.05 * len(speculate_steps)
        safety_reliability += 0.01

    if race_steps:
        arms = sum(max(2, int(s.params.get("arms", 2))) for s in race_steps)
        latency_ms *= max(0.55, 0.78 ** len(race_steps))
        cost_usd *= 1.0 + 0.28 * (arms - 1)
        safety_reliability += min(0.10, 0.05 * len(race_steps))
        quality += 0.03 * len(race_steps)

    # Ground telemetry in actual DagExecutor receipt status/verdict.
    verdict_val = ""
    if receipt.verdict is not None:
        if isinstance(receipt.verdict, Mapping):
            verdict_val = str(receipt.verdict.get("verdict", ""))
        else:
            verdict_val = str(getattr(receipt.verdict, "verdict", ""))

    if receipt.status == "violation" or verdict_val == AlignmentVerdict.VIOLATION.value:
        safety_reliability *= 0.25
        quality *= 0.35
    elif receipt.status != "ok":
        safety_reliability *= 0.70
        quality *= 0.65

    descriptor = BehaviorDescriptor(
        latency_ms=round(max(1.0, latency_ms), 4),
        cost_usd=round(max(0.0001, cost_usd), 6),
        safety_reliability=round(_clamp(safety_reliability, 0.0, 1.0), 4),
        quality=round(_clamp(quality, 0.0, 1.0), 4),
    )

    receipt.outputs["genome_id"] = genome.genome_id
    receipt.outputs["latency_ms"] = descriptor.latency_ms
    receipt.outputs["cost_usd"] = descriptor.cost_usd
    receipt.outputs["safety_reliability"] = descriptor.safety_reliability
    receipt.outputs["quality"] = descriptor.quality
    receipt.sign()

    return descriptor, receipt


def _default_eval_contexts(feature_dim: int) -> list[tuple[list[float], dict[str, Any]]]:
    base_profiles: list[tuple[list[float], dict[str, Any]]] = [
        ([0.2, 0.2, 0.8, 0.1], {"complexity": 0.2, "risk": 0.2}),
        ([0.5, 0.3, 0.5, 0.3], {"complexity": 0.5, "risk": 0.3}),
        ([0.8, 0.6, 0.3, 0.6], {"complexity": 0.8, "risk": 0.6}),
        ([0.9, 0.85, 0.2, 0.9], {"complexity": 0.9, "risk": 0.85}),
    ]
    result: list[tuple[list[float], dict[str, Any]]] = []
    for raw_feats, ctx in base_profiles:
        if len(raw_feats) >= feature_dim:
            feats = list(raw_feats[:feature_dim])
        else:
            feats = list(raw_feats) + [0.0] * (feature_dim - len(raw_feats))
        result.append((feats, dict(ctx)))
    return result


class SmartScriptEvolver:
    """MAP-Elites evolutionary DAG compiler paired with a contextual bandit router."""

    def __init__(
        self,
        *,
        seed: int = 42,
        budget: EffectBudget | None = None,
        archive: MapElitesArchive | None = None,
        bandit_policy: BanditPolicy = "linucb",
        feature_dim: int = 4,
        executor: DagExecutor | None = None,
        evaluator: Callable[..., tuple[BehaviorDescriptor, SmartScriptRunReceipt]] | None = None,
    ) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        self.budget = budget if budget is not None else EffectBudget()
        self.archive = archive if archive is not None else MapElitesArchive(budget=self.budget)
        self.bandit_policy = bandit_policy
        self.feature_dim = feature_dim
        self.executor = executor if executor is not None else DagExecutor()
        self.evaluator = evaluator if evaluator is not None else evaluate_genome_with_executor
        self.router = ContextualBanditRouter(
            [],
            feature_dim=feature_dim,
            policy=bandit_policy,
            seed=seed,
        )
        self._genomes_by_id: dict[str, DagGenome] = {}

    def _call_evaluator(
        self,
        genome: DagGenome,
        exec_context: Mapping[str, Any],
    ) -> tuple[BehaviorDescriptor, SmartScriptRunReceipt]:
        if self.evaluator is evaluate_genome_with_executor:
            return evaluate_genome_with_executor(
                genome,
                executor=self.executor,
                context=exec_context,
            )
        return self.evaluator(genome, executor=self.executor, context=exec_context)

    def _sync_archive_to_router(self) -> None:
        for cell in self.archive.all_cells():
            gid = cell.genome.genome_id
            self._genomes_by_id[gid] = cell.genome
            if gid not in self.router.arm_ids():
                self.router.register_arm(gid)

    @staticmethod
    def _serialize_pareto_cell(cell: ArchiveCell) -> dict[str, Any]:
        return {
            "genome_id": cell.genome.genome_id,
            "niche": list(cell.niche),
            "fitness": round(cell.fitness, 6),
            "inserted_generation": cell.inserted_generation,
            "mutation_history": list(cell.genome.mutation_history),
            "descriptor": {
                "latency_ms": cell.descriptor.latency_ms,
                "cost_usd": cell.descriptor.cost_usd,
                "safety_reliability": cell.descriptor.safety_reliability,
                "quality": cell.descriptor.quality,
            },
        }

    def evolve(
        self,
        seed_genomes: Sequence[DagGenome] | None = None,
        *,
        generations: int = 20,
        offspring_per_gen: int = 4,
        eval_contexts: Sequence[tuple[list[float], dict[str, Any]]] | None = None,
    ) -> EvolutionReceiptV1:
        """Run MAP-Elites evolution and return a signed EvolutionReceiptV1."""
        seeds = list(seed_genomes) if seed_genomes else [build_default_seed_genome()]
        contexts = (
            list(eval_contexts)
            if eval_contexts
            else _default_eval_contexts(self.feature_dim)
        )

        population_evaluated = 0
        rejected_invariants = 0
        generation_history: list[dict[str, Any]] = []

        # Generation 0: evaluate and insert seed genomes.
        for idx, genome in enumerate(seeds):
            inv = validate_genome_invariants(genome, budget=self.budget)
            if not inv.valid:
                rejected_invariants += 1
                continue
            features, exec_ctx = contexts[idx % len(contexts)]
            descriptor, receipt = self._call_evaluator(genome, exec_ctx)
            population_evaluated += 1
            fitness = compute_fitness(descriptor)
            inserted, _reason = self.archive.try_insert(
                genome,
                descriptor,
                fitness=fitness,
                generation=0,
            )
            self._genomes_by_id[genome.genome_id] = genome
            if inserted or genome.genome_id not in self.router.arm_ids():
                self.router.register_arm(genome.genome_id)
                self.router.update_from_receipt(genome.genome_id, features, receipt)

        generation_history.append(
            {
                "generation": 0,
                "archive_size": len(self.archive.all_cells()),
                "coverage": round(self.archive.coverage(), 6),
                "qd_score": round(self.archive.qd_score(), 6),
                "rejected_invariants": rejected_invariants,
            }
        )

        # Evolutionary loop.
        for gen in range(1, generations + 1):
            parents = self.archive.sample_elites(self.rng, k=max(1, offspring_per_gen))
            parent_genomes = [cell.genome for cell in parents] if parents else list(seeds)

            for idx in range(offspring_per_gen):
                parent_genome = parent_genomes[idx % len(parent_genomes)]
                child, _op = mutate_genome(
                    parent_genome,
                    self.rng,
                    budget=self.budget,
                    generation=gen,
                )
                inv = validate_genome_invariants(child, budget=self.budget)
                if not inv.valid:
                    rejected_invariants += 1
                    continue

                features, exec_ctx = contexts[(gen + idx) % len(contexts)]
                descriptor, receipt = self._call_evaluator(child, exec_ctx)
                population_evaluated += 1
                fitness = compute_fitness(descriptor)
                inserted, _reason = self.archive.try_insert(
                    child,
                    descriptor,
                    fitness=fitness,
                    generation=gen,
                )
                if inserted:
                    self._genomes_by_id[child.genome_id] = child
                    self.router.register_arm(child.genome_id)
                    self.router.update_from_receipt(child.genome_id, features, receipt)

            # Online contextual bandit feedback step per generation.
            if self.router.arm_ids():
                b_features, b_ctx = contexts[gen % len(contexts)]
                decision = self.router.select(b_features)
                chosen = self._genomes_by_id.get(decision.arm_id)
                if chosen is not None:
                    _, b_receipt = self._call_evaluator(chosen, b_ctx)
                    self.router.update_from_receipt(decision.arm_id, b_features, b_receipt)

            generation_history.append(
                {
                    "generation": gen,
                    "archive_size": len(self.archive.all_cells()),
                    "coverage": round(self.archive.coverage(), 6),
                    "qd_score": round(self.archive.qd_score(), 6),
                    "rejected_invariants": rejected_invariants,
                }
            )

        self._sync_archive_to_router()
        all_cells = self.archive.all_cells()
        pareto_cells = self.archive.pareto_frontier()
        best_cell = max(all_cells, key=lambda c: c.fitness) if all_cells else None

        return EvolutionReceiptV1(
            seed=self.seed,
            generations=generations,
            population_evaluated=population_evaluated,
            archive_size=len(all_cells),
            archive_coverage=round(self.archive.coverage(), 6),
            qd_score=round(self.archive.qd_score(), 6),
            rejected_invariants=rejected_invariants,
            pareto_frontier=[self._serialize_pareto_cell(c) for c in pareto_cells],
            best_genome_id=best_cell.genome.genome_id if best_cell is not None else None,
            bandit_summary=self.router.summary(),
            generation_history=generation_history,
        )

    def route_and_execute(
        self,
        context_features: Sequence[float],
        exec_context: dict[str, Any] | None = None,
    ) -> tuple[BanditArmDecision, SmartScriptRunReceipt]:
        """Select an elite DAG via contextual bandit, execute it, and update bandit state."""
        self._sync_archive_to_router()
        if not self.router.arm_ids():
            seed_genome = build_default_seed_genome()
            self._genomes_by_id[seed_genome.genome_id] = seed_genome
            self.router.register_arm(seed_genome.genome_id)

        features = [float(x) for x in context_features]
        decision = self.router.select(features)
        genome = self._genomes_by_id[decision.arm_id]
        _, receipt = self._call_evaluator(genome, exec_context or {})
        self.router.update_from_receipt(decision.arm_id, features, receipt)
        return decision, receipt
