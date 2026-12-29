"""GEPA instance-level Pareto pool, dominance pruning, and lineage DAG.

Pure Python 3.11+ stdlib implementation of GEPA Algorithm 1 & Algorithm 2
(instance-level Pareto frontier tracking, dominated-candidate pruning,
dominance-frequency proportional parent sampling, multi-objective frontier
extraction, and acyclic lineage tracking).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "CandidateGenome",
    "InstanceParetoPool",
    "ObjectiveVector",
    "ParetoFrontierSummary",
    "PoolEntry",
    "dominates_objectives",
    "extract_multi_objective_frontier",
]

DEFAULT_OBJECTIVE_TOL: float = 1e-12
DEFAULT_SCORE_TOL: float = 1e-9
MIN_CROSSOVER_CANDIDATES: int = 2
_ALLOWED_CLONE_KEYS: frozenset[str] = frozenset(
    {
        "instructions",
        "parameters",
        "parent_ids",
        "generation",
        "mutation_op",
        "provenance",
        "metadata",
    }
)


def _require_finite(value: float, label: str) -> float:
    numeric = float(value)
    if not math.isfinite(numeric):
        msg = f"{label} must be finite"
        raise ValueError(msg)
    return numeric


def _require_non_negative_finite(value: float, label: str) -> float:
    numeric = _require_finite(value, label)
    if numeric < 0.0:
        msg = f"{label} must be non-negative"
        raise ValueError(msg)
    return numeric


@dataclass
class CandidateGenome:
    """Immutable-by-convention prompt/parameter genome with lineage metadata."""

    candidate_id: str
    instructions: dict[str, str]
    parameters: dict[str, Any] = field(default_factory=dict)
    parent_ids: tuple[str, ...] = ()
    generation: int = 0
    mutation_op: str = "seed"
    provenance: str = "s0_deterministic"
    metadata: dict[str, Any] = field(default_factory=dict)

    def content_sha256(self) -> str:
        """Return canonical deterministic SHA-256 hex digest of instructions and parameters."""
        payload = {
            "instructions": dict(self.instructions),
            "parameters": dict(self.parameters),
        }
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def clone_with(
        self,
        candidate_id: str,
        *,
        updates: Mapping[str, Any] | None = None,
    ) -> CandidateGenome:
        """Return a new genome with shallow-copied mappings and optional field updates."""
        fields: dict[str, Any] = {
            "instructions": dict(self.instructions),
            "parameters": dict(self.parameters),
            "parent_ids": tuple(self.parent_ids),
            "generation": self.generation,
            "mutation_op": self.mutation_op,
            "provenance": self.provenance,
            "metadata": dict(self.metadata),
        }
        if updates is not None:
            for key, value in updates.items():
                if key not in _ALLOWED_CLONE_KEYS:
                    msg = f"Unknown clone field: {key}"
                    raise ValueError(msg)
                if key in {"instructions", "parameters", "metadata"}:
                    fields[key] = dict(value)
                elif key == "parent_ids":
                    fields[key] = tuple(str(pid) for pid in value)
                else:
                    fields[key] = value
        return CandidateGenome(candidate_id=candidate_id, **fields)

    def to_dict(self) -> dict[str, Any]:
        """Serialize genome to a JSON-compatible dictionary."""
        return {
            "candidate_id": self.candidate_id,
            "instructions": dict(self.instructions),
            "parameters": dict(self.parameters),
            "parent_ids": list(self.parent_ids),
            "generation": int(self.generation),
            "mutation_op": self.mutation_op,
            "provenance": self.provenance,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CandidateGenome:
        """Deserialize a genome from a mapping."""
        return cls(
            candidate_id=str(data["candidate_id"]),
            instructions={str(k): str(v) for k, v in dict(data.get("instructions", {})).items()},
            parameters=dict(data.get("parameters", {})),
            parent_ids=tuple(str(pid) for pid in data.get("parent_ids", ())),
            generation=int(data.get("generation", 0)),
            mutation_op=str(data.get("mutation_op", "seed")),
            provenance=str(data.get("provenance", "s0_deterministic")),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(frozen=True)
class ObjectiveVector:
    """Multi-objective vector: maximize accuracy, minimize latency_ms and cost_usd."""

    accuracy: float
    latency_ms: float = 0.0
    cost_usd: float = 0.0

    def __post_init__(self) -> None:
        acc = _require_finite(self.accuracy, "accuracy")
        lat = _require_non_negative_finite(self.latency_ms, "latency_ms")
        cost = _require_non_negative_finite(self.cost_usd, "cost_usd")
        object.__setattr__(self, "accuracy", acc)
        object.__setattr__(self, "latency_ms", lat)
        object.__setattr__(self, "cost_usd", cost)

    def dominates(
        self,
        other: ObjectiveVector,
        *,
        tol: float = DEFAULT_OBJECTIVE_TOL,
    ) -> bool:
        """Return True iff self Pareto-dominates other."""
        no_worse = (
            self.accuracy >= other.accuracy - tol
            and self.latency_ms <= other.latency_ms + tol
            and self.cost_usd <= other.cost_usd + tol
        )
        strictly_better = (
            self.accuracy > other.accuracy + tol
            or self.latency_ms < other.latency_ms - tol
            or self.cost_usd < other.cost_usd - tol
        )
        return no_worse and strictly_better

    def to_dict(self) -> dict[str, float]:
        """Serialize objective vector to a plain dictionary."""
        return {
            "accuracy": self.accuracy,
            "latency_ms": self.latency_ms,
            "cost_usd": self.cost_usd,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ObjectiveVector:
        """Deserialize an objective vector from a mapping."""
        return cls(
            accuracy=float(data["accuracy"]),
            latency_ms=float(data.get("latency_ms", 0.0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
        )


@dataclass
class PoolEntry:
    """Single evaluated candidate stored in an InstanceParetoPool."""

    genome: CandidateGenome
    instance_scores: dict[str, float]
    objectives: ObjectiveVector
    inserted_step: int = 0

    @property
    def candidate_id(self) -> str:
        """Return the candidate's unique identifier."""
        return self.genome.candidate_id

    @property
    def mean_score(self) -> float:
        """Return arithmetic mean of instance scores, or 0.0 if empty."""
        if not self.instance_scores:
            return 0.0
        return sum(self.instance_scores.values()) / len(self.instance_scores)

    @property
    def evaluated_instances(self) -> int:
        """Return number of evaluated instances for this entry."""
        return len(self.instance_scores)

    def to_dict(self) -> dict[str, Any]:
        """Serialize pool entry to a JSON-compatible dictionary."""
        return {
            "genome": self.genome.to_dict(),
            "instance_scores": {k: float(v) for k, v in sorted(self.instance_scores.items())},
            "objectives": self.objectives.to_dict(),
            "inserted_step": int(self.inserted_step),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PoolEntry:
        """Deserialize a pool entry from a mapping."""
        return cls(
            genome=CandidateGenome.from_dict(data["genome"]),
            instance_scores={
                str(k): _require_finite(float(v), f"score[{k}]")
                for k, v in dict(data.get("instance_scores", {})).items()
            },
            objectives=ObjectiveVector.from_dict(data["objectives"]),
            inserted_step=int(data.get("inserted_step", 0)),
        )


@dataclass
class ParetoFrontierSummary:
    """Snapshot of instance-level, pruned, and multi-objective Pareto frontiers."""

    instance_winners: dict[str, list[str]]
    instance_frontier_ids: tuple[str, ...]
    dominance_frequencies: dict[str, int]
    pruned_frontier_ids: tuple[str, ...]
    multi_objective_frontier_ids: tuple[str, ...]
    combined_frontier_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize frontier summary to a JSON-compatible dictionary."""
        return {
            "instance_winners": {k: list(v) for k, v in sorted(self.instance_winners.items())},
            "instance_frontier_ids": list(self.instance_frontier_ids),
            "dominance_frequencies": dict(sorted(self.dominance_frequencies.items())),
            "pruned_frontier_ids": list(self.pruned_frontier_ids),
            "multi_objective_frontier_ids": list(self.multi_objective_frontier_ids),
            "combined_frontier_ids": list(self.combined_frontier_ids),
        }


def dominates_objectives(
    a: ObjectiveVector,
    b: ObjectiveVector,
    *,
    tol: float = DEFAULT_OBJECTIVE_TOL,
) -> bool:
    """Return True iff objective vector a Pareto-dominates b."""
    return a.dominates(b, tol=tol)


def extract_multi_objective_frontier(
    entries: Sequence[PoolEntry],
    *,
    tol: float = DEFAULT_OBJECTIVE_TOL,
) -> list[PoolEntry]:
    """Return non-dominated entries on (accuracy, latency_ms, cost_usd), sorted by candidate_id."""
    frontier: list[PoolEntry] = []
    for candidate in entries:
        dominated = any(
            other.candidate_id != candidate.candidate_id
            and other.objectives.dominates(candidate.objectives, tol=tol)
            for other in entries
        )
        if not dominated:
            frontier.append(candidate)
    frontier.sort(key=lambda entry: entry.candidate_id)
    return frontier


def _strictly_dominates_scores(
    better: PoolEntry,
    worse: PoolEntry,
    tol: float,
) -> bool:
    """Return True iff better >= worse on all known instances and > on at least one."""
    shared_ids = set(better.instance_scores) | set(worse.instance_scores)
    if not shared_ids:
        return False
    strictly_higher = False
    for inst_id in shared_ids:
        if inst_id not in better.instance_scores:
            return False
        if inst_id not in worse.instance_scores:
            strictly_higher = True
            continue
        score_b = better.instance_scores[inst_id]
        score_w = worse.instance_scores[inst_id]
        if score_b < score_w - tol:
            return False
        if score_b > score_w + tol:
            strictly_higher = True
    return strictly_higher


class InstanceParetoPool:
    """GEPA instance-level Pareto pool with dominance pruning and lineage DAG."""

    def __init__(self, *, score_tolerance: float = DEFAULT_SCORE_TOL) -> None:
        self._score_tolerance = _require_non_negative_finite(
            score_tolerance,
            "score_tolerance",
        )
        self._entries: dict[str, PoolEntry] = {}
        self._step: int = 0

    def add(
        self,
        genome: CandidateGenome,
        instance_scores: Mapping[str, float],
        objectives: ObjectiveVector | None = None,
    ) -> PoolEntry:
        """Add an evaluated candidate to the pool, rejecting duplicates, non-finite scores, or cycles."""
        cid = genome.candidate_id
        if not cid:
            msg = "candidate_id must be non-empty"
            raise ValueError(msg)
        if cid in self._entries:
            msg = f"Duplicate candidate_id: {cid}"
            raise ValueError(msg)
        if cid in genome.parent_ids:
            msg = f"Self-parent cycle detected for {cid}"
            raise ValueError(msg)

        cleaned_scores: dict[str, float] = {}
        for inst_id, score in instance_scores.items():
            cleaned_scores[str(inst_id)] = _require_finite(score, f"score[{inst_id}]")

        if self._would_create_cycle(cid, genome.parent_ids):
            msg = f"Lineage cycle detected for {cid}"
            raise ValueError(msg)

        mean = (
            sum(cleaned_scores.values()) / len(cleaned_scores)
            if cleaned_scores
            else 0.0
        )
        resolved_objectives = (
            objectives
            if objectives is not None
            else ObjectiveVector(accuracy=mean, latency_ms=0.0, cost_usd=0.0)
        )
        entry = PoolEntry(
            genome=genome,
            instance_scores=cleaned_scores,
            objectives=resolved_objectives,
            inserted_step=self._step,
        )
        self._entries[cid] = entry
        self._step += 1
        return entry

    def _would_create_cycle(self, candidate_id: str, parent_ids: tuple[str, ...]) -> bool:
        visited: set[str] = set()
        queue: deque[str] = deque(parent_ids)
        while queue:
            current = queue.popleft()
            if current == candidate_id:
                return True
            if current in visited:
                continue
            visited.add(current)
            parent_entry = self._entries.get(current)
            if parent_entry is not None:
                queue.extend(parent_entry.genome.parent_ids)
        return False

    def get(self, candidate_id: str) -> PoolEntry:
        """Return entry for candidate_id or raise KeyError."""
        return self._entries[candidate_id]

    def entries(self) -> list[PoolEntry]:
        """Return all pool entries ordered by insertion step then candidate_id."""
        return sorted(
            self._entries.values(),
            key=lambda entry: (entry.inserted_step, entry.candidate_id),
        )

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, candidate_id: str) -> bool:
        return candidate_id in self._entries

    def instance_ids(self) -> tuple[str, ...]:
        """Return sorted tuple of all evaluated instance IDs in the pool."""
        ids: set[str] = set()
        for entry in self._entries.values():
            ids.update(entry.instance_scores)
        return tuple(sorted(ids))

    def best_score_per_instance(self) -> dict[str, float]:
        """Return mapping from instance_id to highest observed score."""
        best: dict[str, float] = {}
        for entry in self._entries.values():
            for inst_id, score in entry.instance_scores.items():
                if inst_id not in best or score > best[inst_id]:
                    best[inst_id] = score
        return dict(sorted(best.items()))

    def instance_winners(self) -> dict[str, list[str]]:
        """Return mapping from instance_id to sorted candidate_ids tied for best score."""
        best = self.best_score_per_instance()
        winners: dict[str, list[str]] = {inst_id: [] for inst_id in best}
        tol = self._score_tolerance
        for cid in sorted(self._entries):
            scores = self._entries[cid].instance_scores
            for inst_id, score in scores.items():
                if score >= best[inst_id] - tol:
                    winners[inst_id].append(cid)
        return winners

    def pruned_instance_frontier(self) -> tuple[tuple[str, ...], dict[str, int]]:
        """Run GEPA Algorithm 2 dominance pruning and return (pruned_ids, dominance_frequencies)."""
        winners = self.instance_winners()
        win_sets: dict[str, set[str]] = {}
        for inst_id, cids in winners.items():
            for cid in cids:
                win_sets.setdefault(cid, set()).add(inst_id)

        active: set[str] = set(win_sets)
        changed = True
        while changed:
            changed = False
            to_remove = self._find_dominated_candidate(active, win_sets)
            if to_remove is not None:
                active.remove(to_remove)
                changed = True

        pruned_ids = tuple(sorted(active))
        frequencies = {cid: len(win_sets[cid]) for cid in pruned_ids}
        return pruned_ids, frequencies

    def _find_dominated_candidate(
        self,
        active: set[str],
        win_sets: Mapping[str, set[str]],
    ) -> str | None:
        ordered = sorted(active)
        for cand_a in ordered:
            wins_a = win_sets[cand_a]
            for cand_b in ordered:
                if cand_a == cand_b:
                    continue
                wins_b = win_sets[cand_b]
                if wins_a < wins_b:
                    return cand_a
                if wins_a == wins_b and _strictly_dominates_scores(
                    self._entries[cand_b],
                    self._entries[cand_a],
                    self._score_tolerance,
                ):
                    return cand_a
        return None

    def multi_objective_frontier(self) -> list[PoolEntry]:
        """Return entries on the (accuracy, latency_ms, cost_usd) Pareto frontier."""
        return extract_multi_objective_frontier(list(self._entries.values()))

    def frontier_summary(self) -> ParetoFrontierSummary:
        """Compute complete instance-level, pruned, and multi-objective frontier summary."""
        winners = self.instance_winners()
        instance_frontier = tuple(
            sorted({cid for cids in winners.values() for cid in cids})
        )
        pruned_ids, frequencies = self.pruned_instance_frontier()
        mo_ids = tuple(entry.candidate_id for entry in self.multi_objective_frontier())
        combined_ids = tuple(sorted(set(pruned_ids) | set(mo_ids)))
        return ParetoFrontierSummary(
            instance_winners=winners,
            instance_frontier_ids=instance_frontier,
            dominance_frequencies=frequencies,
            pruned_frontier_ids=pruned_ids,
            multi_objective_frontier_ids=mo_ids,
            combined_frontier_ids=combined_ids,
        )

    def sampling_weights(
        self,
        *,
        include_multi_objective: bool = True,
        mo_bonus: float = 1.0,
    ) -> dict[str, float]:
        """Return deterministic sampling weights over frontier candidates."""
        _require_non_negative_finite(mo_bonus, "mo_bonus")
        _, frequencies = self.pruned_instance_frontier()
        weights: dict[str, float] = {
            cid: float(freq) for cid, freq in frequencies.items()
        }
        if include_multi_objective:
            for entry in self.multi_objective_frontier():
                cid = entry.candidate_id
                weights[cid] = weights.get(cid, 0.0) + mo_bonus
        if not weights and self._entries:
            weights = {cid: 1.0 for cid in sorted(self._entries)}
        return dict(sorted(weights.items()))

    def sample_parent(
        self,
        rng: random.Random,
        *,
        include_multi_objective: bool = True,
    ) -> PoolEntry:
        """Deterministically sample a parent proportional to dominance-frequency weights."""
        if not self._entries:
            msg = "Cannot sample from an empty pool"
            raise ValueError(msg)
        weights = self.sampling_weights(include_multi_objective=include_multi_objective)
        ordered_ids = sorted(weights)
        total = sum(weights[cid] for cid in ordered_ids)
        if total <= 0.0:
            chosen_id = ordered_ids[int(rng.random() * len(ordered_ids)) % len(ordered_ids)]
            return self._entries[chosen_id]
        threshold = rng.random() * total
        cumulative = 0.0
        for cid in ordered_ids:
            cumulative += weights[cid]
            if threshold <= cumulative:
                return self._entries[cid]
        return self._entries[ordered_ids[-1]]

    def sample_crossover_pair(
        self,
        rng: random.Random,
    ) -> tuple[PoolEntry, PoolEntry] | None:
        """Sample two distinct frontier parents, preferring complementary specialists."""
        summary = self.frontier_summary()
        frontier_ids = summary.combined_frontier_ids
        if len(frontier_ids) < MIN_CROSSOVER_CANDIDATES:
            return None

        win_sets: dict[str, set[str]] = {cid: set() for cid in frontier_ids}
        for inst_id, cids in summary.instance_winners.items():
            for cid in cids:
                if cid in win_sets:
                    win_sets[cid].add(inst_id)

        mutually_complementary: list[tuple[str, str]] = []
        distinct_winners: list[tuple[str, str]] = []
        all_pairs: list[tuple[str, str]] = []
        for idx, cid_a in enumerate(frontier_ids):
            for cid_b in frontier_ids[idx + 1 :]:
                pair = (cid_a, cid_b)
                all_pairs.append(pair)
                wins_a = win_sets[cid_a]
                wins_b = win_sets[cid_b]
                if (wins_a - wins_b) and (wins_b - wins_a):
                    mutually_complementary.append(pair)
                elif wins_a != wins_b:
                    distinct_winners.append(pair)

        candidates = mutually_complementary or distinct_winners or all_pairs
        chosen_a, chosen_b = rng.choice(candidates)
        return self._entries[chosen_a], self._entries[chosen_b]

    def best_by_mean(self) -> PoolEntry:
        """Return entry with highest mean instance score (tie-broken by candidate_id)."""
        if not self._entries:
            msg = "Pool is empty"
            raise ValueError(msg)
        best_entry: PoolEntry | None = None
        best_score = -math.inf
        for cid in sorted(self._entries):
            entry = self._entries[cid]
            score = entry.mean_score
            if best_entry is None or score > best_score:
                best_entry = entry
                best_score = score
        if best_entry is None:
            msg = "Pool is empty"
            raise ValueError(msg)
        return best_entry

    def best_by_objective(
        self,
        *,
        accuracy_weight: float = 1.0,
        latency_weight: float = 0.0,
        cost_weight: float = 0.0,
    ) -> PoolEntry:
        """Return entry maximizing weighted accuracy minus latency and cost penalties."""
        if not self._entries:
            msg = "Pool is empty"
            raise ValueError(msg)
        acc_w = _require_finite(accuracy_weight, "accuracy_weight")
        lat_w = _require_finite(latency_weight, "latency_weight")
        cost_w = _require_finite(cost_weight, "cost_weight")

        def _scalarize(entry: PoolEntry) -> tuple[float, str]:
            obj = entry.objectives
            score = acc_w * obj.accuracy - lat_w * obj.latency_ms - cost_w * obj.cost_usd
            return (score, entry.candidate_id)

        best_entry: PoolEntry | None = None
        best_score = -math.inf
        for cid in sorted(self._entries):
            entry = self._entries[cid]
            score, _ = _scalarize(entry)
            if best_entry is None or score > best_score:
                best_entry = entry
                best_score = score
        if best_entry is None:
            msg = "Pool is empty"
            raise ValueError(msg)
        return best_entry

    def lineage_ancestors(self, candidate_id: str) -> list[str]:
        """Return sorted list of all ancestor candidate IDs for candidate_id."""
        if candidate_id not in self._entries:
            raise KeyError(candidate_id)
        ancestors: set[str] = set()
        queue: deque[str] = deque(self._entries[candidate_id].genome.parent_ids)
        while queue:
            current = queue.popleft()
            if current in ancestors:
                continue
            ancestors.add(current)
            parent_entry = self._entries.get(current)
            if parent_entry is not None:
                queue.extend(parent_entry.genome.parent_ids)
        return sorted(ancestors)

    def lineage_descendants(self, candidate_id: str) -> list[str]:
        """Return sorted list of all descendant candidate IDs for candidate_id."""
        if candidate_id not in self._entries:
            raise KeyError(candidate_id)
        children_map: dict[str, list[str]] = {}
        for cid, entry in self._entries.items():
            for pid in entry.genome.parent_ids:
                children_map.setdefault(pid, []).append(cid)

        descendants: set[str] = set()
        queue: deque[str] = deque(children_map.get(candidate_id, ()))
        while queue:
            current = queue.popleft()
            if current in descendants:
                continue
            descendants.add(current)
            queue.extend(children_map.get(current, ()))
        return sorted(descendants)

    def lineage_dag(self) -> dict[str, list[str]]:
        """Return mapping from sorted candidate_id to its direct parent_ids."""
        return {
            cid: list(self._entries[cid].genome.parent_ids)
            for cid in sorted(self._entries)
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entire pool to a JSON-compatible dictionary."""
        return {
            "score_tolerance": self._score_tolerance,
            "step": self._step,
            "entries": [entry.to_dict() for entry in self.entries()],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InstanceParetoPool:
        """Deserialize an InstanceParetoPool from a mapping."""
        pool = cls(score_tolerance=float(data.get("score_tolerance", DEFAULT_SCORE_TOL)))
        raw_entries = data.get("entries", ())
        for raw_entry in raw_entries:
            entry = PoolEntry.from_dict(raw_entry)
            pool._entries[entry.candidate_id] = entry
        pool._step = int(data.get("step", len(pool._entries)))
        return pool
