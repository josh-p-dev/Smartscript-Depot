"""Cooperative game theory Shapley value attribution.

Implements exact Shapley values, antithetic Monte Carlo permutation sampling
with confidence intervals, and Shapley axiom verification (Efficiency,
Symmetry, and Dummy/Null Player).
"""

from __future__ import annotations

import math
import random
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any


@dataclass
class ShapleyAttribution:
    """Attribution summary for a single player."""

    player: str
    value: float
    std_error: float = 0.0
    ci_low: float = 0.0
    ci_high: float = 0.0
    rank: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "player": self.player,
            "value": self.value,
            "std_error": self.std_error,
            "ci_low": self.ci_low,
            "ci_high": self.ci_high,
            "rank": self.rank,
        }


@dataclass
class ShapleyResult:
    """Result of an exact or Monte Carlo Shapley value computation."""

    method: str
    players: tuple[str, ...]
    values: dict[str, float]
    std_errors: dict[str, float]
    confidence_intervals: dict[str, tuple[float, float]]
    attributions: list[ShapleyAttribution]
    grand_coalition_value: float
    empty_coalition_value: float
    total_attribution: float
    efficiency_error: float
    n_evaluations: int
    n_samples: int | None = None
    seed: int | None = None
    antithetic: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "players": list(self.players),
            "values": dict(self.values),
            "std_errors": dict(self.std_errors),
            "confidence_intervals": {
                player: [ci[0], ci[1]] for player, ci in self.confidence_intervals.items()
            },
            "attributions": [attr.to_dict() for attr in self.attributions],
            "grand_coalition_value": self.grand_coalition_value,
            "empty_coalition_value": self.empty_coalition_value,
            "total_attribution": self.total_attribution,
            "efficiency_error": self.efficiency_error,
            "n_evaluations": self.n_evaluations,
            "n_samples": self.n_samples,
            "seed": self.seed,
            "antithetic": self.antithetic,
        }


@dataclass
class ShapleyAxiomReport:
    """Verification report for the Shapley axioms."""

    efficiency_holds: bool
    efficiency_error: float
    symmetry_holds: bool
    symmetry_max_diff: float
    dummy_holds: bool
    dummy_max_error: float
    all_hold: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "efficiency_holds": self.efficiency_holds,
            "efficiency_error": self.efficiency_error,
            "symmetry_holds": self.symmetry_holds,
            "symmetry_max_diff": self.symmetry_max_diff,
            "dummy_holds": self.dummy_holds,
            "dummy_max_error": self.dummy_max_error,
            "all_hold": self.all_hold,
        }


class _CoalitionCache:
    """Memoization wrapper for coalition value functions with optional LRU bound."""

    def __init__(
        self,
        value_fn: Callable[[frozenset[str]], float],
        *,
        max_size: int | None = None,
    ) -> None:
        self._value_fn = value_fn
        self._max_size = max_size
        self._cache: OrderedDict[frozenset[str], float] = OrderedDict()
        self.n_evaluations = 0

    def __call__(self, coalition: frozenset[str]) -> float:
        cached = self._cache.get(coalition)
        if cached is not None:
            if self._max_size is not None:
                self._cache.move_to_end(coalition)
            return cached

        val = float(self._value_fn(coalition))
        self.n_evaluations += 1
        self._cache[coalition] = val
        if self._max_size is not None and len(self._cache) > self._max_size:
            self._cache.popitem(last=False)
        return val


def _validate_players(players: Sequence[str]) -> tuple[str, ...]:
    player_tuple = tuple(players)
    if len(set(player_tuple)) != len(player_tuple):
        raise ValueError("Duplicate player IDs are not allowed.")
    return player_tuple


def _build_attributions(
    players: tuple[str, ...],
    values: dict[str, float],
    std_errors: dict[str, float],
    confidence_intervals: dict[str, tuple[float, float]],
) -> list[ShapleyAttribution]:
    attrs = [
        ShapleyAttribution(
            player=player,
            value=values[player],
            std_error=std_errors[player],
            ci_low=confidence_intervals[player][0],
            ci_high=confidence_intervals[player][1],
            rank=1,
        )
        for player in players
    ]
    attrs.sort(key=lambda a: (-abs(a.value), a.player))
    for idx, attr in enumerate(attrs, start=1):
        attr.rank = idx
    return attrs


def _evaluate_all_coalitions(
    players: tuple[str, ...],
    value_fn: Callable[[frozenset[str]], float],
) -> list[float]:
    n = len(players)
    total_masks = 1 << n
    coalition_values = [0.0] * total_masks
    for mask in range(total_masks):
        subset = frozenset(players[i] for i in range(n) if mask & (1 << i))
        coalition_values[mask] = float(value_fn(subset))
    return coalition_values


def exact_shapley_values(
    players: Sequence[str],
    value_fn: Callable[[frozenset[str]], float],
    *,
    max_exact_players: int = 10,
) -> ShapleyResult:
    """Compute exact Shapley values by enumerating all 2**n coalitions."""
    player_tuple = _validate_players(players)
    n = len(player_tuple)
    if n > max_exact_players:
        raise ValueError(
            f"Exact Shapley supports at most {max_exact_players} players, got {n}."
        )

    if n == 0:
        empty_val = float(value_fn(frozenset()))
        return ShapleyResult(
            method="exact",
            players=(),
            values={},
            std_errors={},
            confidence_intervals={},
            attributions=[],
            grand_coalition_value=empty_val,
            empty_coalition_value=empty_val,
            total_attribution=0.0,
            efficiency_error=0.0,
            n_evaluations=1,
            n_samples=None,
            seed=None,
            antithetic=False,
        )

    coalition_values = _evaluate_all_coalitions(player_tuple, value_fn)
    total_masks = 1 << n

    n_fact = math.factorial(n)
    weights = [
        math.factorial(k) * math.factorial(n - k - 1) / n_fact for k in range(n)
    ]

    values: dict[str, float] = {}
    for i, player in enumerate(player_tuple):
        bit = 1 << i
        phi = 0.0
        for mask in range(total_masks):
            if mask & bit:
                continue
            k = mask.bit_count()
            phi += weights[k] * (coalition_values[mask | bit] - coalition_values[mask])
        values[player] = phi

    empty_val = coalition_values[0]
    grand_val = coalition_values[total_masks - 1]
    total_attribution = sum(values.values())
    efficiency_error = abs(total_attribution - (grand_val - empty_val))
    std_errors = {p: 0.0 for p in player_tuple}
    confidence_intervals = {p: (values[p], values[p]) for p in player_tuple}
    attributions = _build_attributions(
        player_tuple, values, std_errors, confidence_intervals
    )

    return ShapleyResult(
        method="exact",
        players=player_tuple,
        values=values,
        std_errors=std_errors,
        confidence_intervals=confidence_intervals,
        attributions=attributions,
        grand_coalition_value=grand_val,
        empty_coalition_value=empty_val,
        total_attribution=total_attribution,
        efficiency_error=efficiency_error,
        n_evaluations=total_masks,
        n_samples=None,
        seed=None,
        antithetic=False,
    )


def monte_carlo_shapley_values(
    players: Sequence[str],
    value_fn: Callable[[frozenset[str]], float],
    *,
    n_samples: int = 512,
    seed: int = 42,
    antithetic: bool = True,
    z_score: float = 1.96,
) -> ShapleyResult:
    """Estimate Shapley values via deterministic (antithetic) permutation sampling."""
    player_tuple = _validate_players(players)
    if n_samples < 1:
        raise ValueError(f"n_samples must be >= 1, got {n_samples}.")

    n = len(player_tuple)
    if n == 0:
        empty_val = float(value_fn(frozenset()))
        return ShapleyResult(
            method="monte_carlo",
            players=(),
            values={},
            std_errors={},
            confidence_intervals={},
            attributions=[],
            grand_coalition_value=empty_val,
            empty_coalition_value=empty_val,
            total_attribution=0.0,
            efficiency_error=0.0,
            n_evaluations=1,
            n_samples=n_samples,
            seed=seed,
            antithetic=antithetic,
        )

    cache = _CoalitionCache(value_fn, max_size=None if n <= 14 else 16_384)
    empty_val = cache(frozenset())
    grand_val = cache(frozenset(player_tuple))

    rng = random.Random(seed)
    means = {p: 0.0 for p in player_tuple}
    m2 = {p: 0.0 for p in player_tuple}

    def _eval_permutation(perm: list[str]) -> dict[str, float]:
        prev_val = empty_val
        current: set[str] = set()
        marginals: dict[str, float] = {}
        for player in perm:
            current.add(player)
            curr_val = grand_val if len(current) == n else cache(frozenset(current))
            marginals[player] = curr_val - prev_val
            prev_val = curr_val
        return marginals

    for step in range(1, n_samples + 1):
        perm = list(player_tuple)
        rng.shuffle(perm)
        forward = _eval_permutation(perm)
        if antithetic:
            backward = _eval_permutation(list(reversed(perm)))
            replicate = {p: 0.5 * (forward[p] + backward[p]) for p in player_tuple}
        else:
            replicate = forward

        for player in player_tuple:
            delta = replicate[player] - means[player]
            means[player] += delta / step
            delta2 = replicate[player] - means[player]
            m2[player] += delta * delta2

    std_errors: dict[str, float] = {}
    confidence_intervals: dict[str, tuple[float, float]] = {}
    for player in player_tuple:
        if n_samples < 2:
            se = 0.0
        else:
            sample_var = m2[player] / (n_samples - 1)
            se = math.sqrt(max(0.0, sample_var) / n_samples)
        std_errors[player] = se
        half_width = z_score * se
        confidence_intervals[player] = (
            means[player] - half_width,
            means[player] + half_width,
        )

    total_attribution = sum(means.values())
    efficiency_error = abs(total_attribution - (grand_val - empty_val))
    attributions = _build_attributions(
        player_tuple, means, std_errors, confidence_intervals
    )

    return ShapleyResult(
        method="monte_carlo",
        players=player_tuple,
        values=means,
        std_errors=std_errors,
        confidence_intervals=confidence_intervals,
        attributions=attributions,
        grand_coalition_value=grand_val,
        empty_coalition_value=empty_val,
        total_attribution=total_attribution,
        efficiency_error=efficiency_error,
        n_evaluations=cache.n_evaluations,
        n_samples=n_samples,
        seed=seed,
        antithetic=antithetic,
    )


def compute_shapley_values(
    players: Sequence[str],
    value_fn: Callable[[frozenset[str]], float],
    *,
    exact_threshold: int = 10,
    n_samples: int = 512,
    seed: int = 42,
    antithetic: bool = True,
    z_score: float = 1.96,
) -> ShapleyResult:
    """Auto-dispatch between exact and Monte Carlo Shapley value computation."""
    if len(players) <= exact_threshold:
        return exact_shapley_values(
            players,
            value_fn,
            max_exact_players=exact_threshold,
        )
    return monte_carlo_shapley_values(
        players,
        value_fn,
        n_samples=n_samples,
        seed=seed,
        antithetic=antithetic,
        z_score=z_score,
    )


def verify_shapley_axioms(
    players: Sequence[str],
    value_fn: Callable[[frozenset[str]], float],
    result: ShapleyResult,
    *,
    tol: float = 1e-6,
    max_exact_check: int = 10,
) -> ShapleyAxiomReport:
    """Verify Efficiency, Symmetry, and Dummy (Null) Player axioms."""
    player_tuple = _validate_players(players)
    n = len(player_tuple)

    efficiency_error = abs(
        sum(result.values.values())
        - (result.grand_coalition_value - result.empty_coalition_value)
    )
    efficiency_holds = efficiency_error <= tol

    symmetry_holds = True
    symmetry_max_diff = 0.0
    dummy_holds = True
    dummy_max_error = 0.0

    if n == 0:
        return ShapleyAxiomReport(
            efficiency_holds=efficiency_holds,
            efficiency_error=efficiency_error,
            symmetry_holds=True,
            symmetry_max_diff=0.0,
            dummy_holds=True,
            dummy_max_error=0.0,
            all_hold=efficiency_holds,
        )

    if n <= max_exact_check:
        coalition_values = _evaluate_all_coalitions(player_tuple, value_fn)
        total_masks = 1 << n

        for i in range(n):
            bit_i = 1 << i
            for j in range(i + 1, n):
                bit_j = 1 << j
                both = bit_i | bit_j
                is_symmetric = True
                for mask in range(total_masks):
                    if mask & both:
                        continue
                    if (
                        abs(coalition_values[mask | bit_i] - coalition_values[mask | bit_j])
                        > tol
                    ):
                        is_symmetric = False
                        break
                if is_symmetric:
                    diff = abs(
                        result.values[player_tuple[i]] - result.values[player_tuple[j]]
                    )
                    symmetry_max_diff = max(symmetry_max_diff, diff)
                    if diff > tol:
                        symmetry_holds = False

        for i in range(n):
            bit_i = 1 << i
            is_dummy = True
            for mask in range(total_masks):
                if mask & bit_i:
                    continue
                if abs(coalition_values[mask | bit_i] - coalition_values[mask]) > tol:
                    is_dummy = False
                    break
            if is_dummy:
                err = abs(result.values[player_tuple[i]])
                dummy_max_error = max(dummy_max_error, err)
                if err > tol:
                    dummy_holds = False
    else:
        cache = _CoalitionCache(value_fn, max_size=16_384)
        rng = random.Random(0)
        n_probes = 64

        for player in player_tuple:
            others = [q for q in player_tuple if q != player]
            probes: list[frozenset[str]] = [frozenset(), frozenset(others)]
            for _ in range(n_probes):
                k = rng.randint(0, len(others))
                probes.append(frozenset(rng.sample(others, k)))

            is_dummy = True
            for subset in probes:
                if abs(cache(subset | {player}) - cache(subset)) > tol:
                    is_dummy = False
                    break
            if is_dummy:
                err = abs(result.values[player])
                dummy_max_error = max(dummy_max_error, err)
                if err > tol:
                    dummy_holds = False

    all_hold = efficiency_holds and symmetry_holds and dummy_holds
    return ShapleyAxiomReport(
        efficiency_holds=efficiency_holds,
        efficiency_error=efficiency_error,
        symmetry_holds=symmetry_holds,
        symmetry_max_diff=symmetry_max_diff,
        dummy_holds=dummy_holds,
        dummy_max_error=dummy_max_error,
        all_hold=all_hold,
    )
