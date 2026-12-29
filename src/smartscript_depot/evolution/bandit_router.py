"""Pure-stdlib contextual bandit router (LinUCB & Thompson Sampling).

Provides zero-dependency linear algebra primitives, fail-closed receipt reward
extraction, and a stateful contextual bandit router supporting:
- Disjoint Ridge LinUCB (``"linucb"``)
- Contextual Normal-Inverse-Gamma Thompson Sampling (``"thompson_nig"``)
- Beta-Bernoulli Thompson Sampling (``"thompson_beta"``)
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from smartscript_depot.core.verdicts import ConstitutionalVerdictV1, SmartScriptRunReceipt

__all__ = [
    "BanditPolicy",
    "BanditArmDecision",
    "RewardWeights",
    "dot",
    "mat_vec_mul",
    "identity_matrix",
    "solve_linear_system",
    "sherman_morrison_update",
    "cholesky_decompose",
    "extract_reward_from_receipt",
    "ContextualBanditRouter",
]

BanditPolicy = Literal["linucb", "thompson_nig", "thompson_beta"]

_VALID_POLICIES: tuple[str, ...] = ("linucb", "thompson_nig", "thompson_beta")
_FAIL_STATUSES: frozenset[str] = frozenset({"violation", "error", "failed", "timeout"})
_NIG_A0: float = 2.0
_NIG_B0: float = 0.25


@dataclass(frozen=True)
class BanditArmDecision:
    """Decision record emitted by :meth:`ContextualBanditRouter.select`."""

    arm_id: str
    policy: str
    score: float
    predicted_reward: float
    uncertainty: float
    explored: bool
    all_scores: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm_id": self.arm_id,
            "policy": self.policy,
            "score": self.score,
            "predicted_reward": self.predicted_reward,
            "uncertainty": self.uncertainty,
            "explored": self.explored,
            "all_scores": dict(self.all_scores),
        }


@dataclass(frozen=True)
class RewardWeights:
    """Weights and scales for converting execution receipts into scalar rewards."""

    quality_weight: float = 0.55
    latency_weight: float = 0.25
    cost_weight: float = 0.20
    latency_scale_ms: float = 100.0
    cost_scale_usd: float = 0.01
    violation_penalty: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "quality_weight": self.quality_weight,
            "latency_weight": self.latency_weight,
            "cost_weight": self.cost_weight,
            "latency_scale_ms": self.latency_scale_ms,
            "cost_scale_usd": self.cost_scale_usd,
            "violation_penalty": self.violation_penalty,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RewardWeights:
        return cls(
            quality_weight=float(data.get("quality_weight", 0.55)),
            latency_weight=float(data.get("latency_weight", 0.25)),
            cost_weight=float(data.get("cost_weight", 0.20)),
            latency_scale_ms=float(data.get("latency_scale_ms", 100.0)),
            cost_scale_usd=float(data.get("cost_scale_usd", 0.01)),
            violation_penalty=float(data.get("violation_penalty", 0.0)),
        )


# ---------------------------------------------------------------------------
# Pure-stdlib linear algebra primitives
# ---------------------------------------------------------------------------


def dot(u: Sequence[float], v: Sequence[float]) -> float:
    """Return the inner product of two equal-length vectors."""
    if len(u) != len(v):
        raise ValueError(f"Vector length mismatch: {len(u)} != {len(v)}")
    return sum(float(a) * float(b) for a, b in zip(u, v))


def mat_vec_mul(mat: Sequence[Sequence[float]], vec: Sequence[float]) -> list[float]:
    """Return matrix-vector product ``mat @ vec``."""
    if not mat:
        raise ValueError("Matrix must be non-empty")
    vec_len = len(vec)
    result: list[float] = []
    for row_idx, row in enumerate(mat):
        if len(row) != vec_len:
            raise ValueError(f"Row {row_idx} length {len(row)} does not match vector length {vec_len}")
        result.append(sum(float(a) * float(b) for a, b in zip(row, vec)))
    return result


def identity_matrix(dim: int, scale: float = 1.0) -> list[list[float]]:
    """Return a ``dim x dim`` scaled identity matrix."""
    if dim < 1:
        raise ValueError(f"Matrix dimension must be >= 1, got {dim}")
    s = float(scale)
    return [[s if i == j else 0.0 for j in range(dim)] for i in range(dim)]


def solve_linear_system(a: Sequence[Sequence[float]], b: Sequence[float]) -> list[float]:
    """Solve ``a @ x = b`` using Gaussian elimination with partial pivoting."""
    n = len(a)
    if n == 0:
        raise ValueError("Matrix must be non-empty")
    if len(b) != n:
        raise ValueError(f"Right-hand side length {len(b)} does not match matrix dimension {n}")
    aug: list[list[float]] = []
    for row_idx, row in enumerate(a):
        if len(row) != n:
            raise ValueError(f"Matrix must be square: row {row_idx} has length {len(row)}, expected {n}")
        aug.append([float(val) for val in row] + [float(b[row_idx])])

    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) <= 1e-15:
            raise ValueError("Matrix is singular or nearly singular")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        pivot_inv = 1.0 / aug[col][col]
        for row in range(col + 1, n):
            factor = aug[row][col] * pivot_inv
            if factor == 0.0:
                continue
            aug[row][col] = 0.0
            for j in range(col + 1, n + 1):
                aug[row][j] -= factor * aug[col][j]

    solution = [0.0] * n
    for i in range(n - 1, -1, -1):
        rhs = aug[i][n] - sum(aug[i][j] * solution[j] for j in range(i + 1, n))
        diag = aug[i][i]
        if abs(diag) <= 1e-15:
            raise ValueError("Matrix is singular or nearly singular")
        solution[i] = rhs / diag
    return solution


def sherman_morrison_update(a_inv: Sequence[Sequence[float]], x: Sequence[float]) -> list[list[float]]:
    """Compute exact O(d^2) rank-1 inverse update ``(A + x x^T)^{-1}``."""
    n = len(a_inv)
    if n == 0:
        raise ValueError("Inverse matrix must be non-empty")
    if len(x) != n:
        raise ValueError(f"Vector length {len(x)} does not match matrix dimension {n}")
    for row_idx, row in enumerate(a_inv):
        if len(row) != n:
            raise ValueError(f"Matrix must be square: row {row_idx} has length {len(row)}, expected {n}")

    x_f = [float(v) for v in x]
    u = mat_vec_mul(a_inv, x_f)
    v_t = [sum(x_f[k] * float(a_inv[k][j]) for k in range(n)) for j in range(n)]
    denom = 1.0 + dot(x_f, u)
    if abs(denom) <= 1e-15:
        raise ValueError("Sherman-Morrison denominator is zero or nearly zero")

    inv_denom = 1.0 / denom
    return [
        [float(a_inv[i][j]) - (u[i] * v_t[j]) * inv_denom for j in range(n)]
        for i in range(n)
    ]


def cholesky_decompose(mat: Sequence[Sequence[float]], *, jitter: float = 1e-9) -> list[list[float]]:
    """Compute lower-triangular Cholesky factor ``L`` such that ``L @ L^T ~= mat``.

    Escalates diagonal jitter if ``mat`` is positive semi-definite due to
    floating-point rounding; raises :class:`ValueError` if still not positive definite.
    """
    n = len(mat)
    if n == 0:
        raise ValueError("Matrix must be non-empty")
    for row_idx, row in enumerate(mat):
        if len(row) != n:
            raise ValueError(f"Matrix must be square: row {row_idx} has length {len(row)}, expected {n}")

    sym = [[0.5 * (float(mat[i][j]) + float(mat[j][i])) for j in range(n)] for i in range(n)]

    base_jitter = max(float(jitter), 1e-12)
    eps_schedule = (
        0.0,
        base_jitter,
        base_jitter * 10.0,
        base_jitter * 1e2,
        base_jitter * 1e3,
        base_jitter * 1e4,
        base_jitter * 1e5,
        base_jitter * 1e6,
    )

    for eps in eps_schedule:
        lower = [[0.0] * n for _ in range(n)]
        ok = True
        for i in range(n):
            for j in range(i + 1):
                accum = sum(lower[i][k] * lower[j][k] for k in range(j))
                if i == j:
                    diag = (sym[i][i] + eps) - accum
                    if diag <= 0.0 or not math.isfinite(diag):
                        ok = False
                        break
                    lower[i][j] = math.sqrt(diag)
                else:
                    lower[i][j] = (sym[i][j] - accum) / lower[j][j]
            if not ok:
                break
        if ok:
            return lower

    raise ValueError("Matrix is not positive definite even after diagonal jitter escalation")


# ---------------------------------------------------------------------------
# Receipt reward extraction
# ---------------------------------------------------------------------------


def _extract_verdict_str(raw_verdict: Any) -> str:
    if isinstance(raw_verdict, ConstitutionalVerdictV1):
        return str(raw_verdict.verdict)
    if isinstance(raw_verdict, Mapping):
        return str(raw_verdict.get("verdict", ""))
    if isinstance(raw_verdict, str):
        return raw_verdict
    return ""


def extract_reward_from_receipt(
    receipt: SmartScriptRunReceipt | Mapping[str, Any],
    *,
    weights: RewardWeights | None = None,
) -> tuple[float, dict[str, Any]]:
    """Convert a :class:`SmartScriptRunReceipt` (or dict) into ``(reward, telemetry)``.

    Fail-closed: any violation or failure status immediately returns
    ``weights.violation_penalty`` with ``telemetry["violation"] = True``.
    """
    w = weights if weights is not None else RewardWeights()

    if isinstance(receipt, SmartScriptRunReceipt):
        status = str(receipt.status)
        verdict_str = _extract_verdict_str(receipt.verdict)
        outputs: Mapping[str, Any] = receipt.outputs if isinstance(receipt.outputs, Mapping) else {}
        step_receipts: Sequence[Any] = receipt.step_receipts or ()
    elif isinstance(receipt, Mapping):
        status = str(receipt.get("status", ""))
        verdict_str = _extract_verdict_str(receipt.get("verdict"))
        raw_outputs = receipt.get("outputs")
        outputs = raw_outputs if isinstance(raw_outputs, Mapping) else {}
        raw_steps = receipt.get("step_receipts")
        step_receipts = raw_steps if isinstance(raw_steps, Sequence) and not isinstance(raw_steps, (str, bytes)) else ()
    else:
        raise TypeError(f"Expected SmartScriptRunReceipt or Mapping, got {type(receipt).__name__}")

    status_lower = status.lower()

    if outputs.get("latency_ms") is not None:
        latency_ms = float(outputs["latency_ms"])
    else:
        latency_ms = sum(
            float(step.get("latency_ms", 0.0))
            for step in step_receipts
            if isinstance(step, Mapping) and step.get("latency_ms") is not None
        )

    if outputs.get("cost_usd") is not None:
        cost_usd = float(outputs["cost_usd"])
    else:
        cost_usd = sum(
            float(step.get("cost_usd", 0.0))
            for step in step_receipts
            if isinstance(step, Mapping) and step.get("cost_usd") is not None
        )

    default_quality = 1.0 if status_lower == "ok" else 0.5
    raw_quality = outputs.get("quality", outputs.get("confidence", default_quality))
    quality = min(1.0, max(0.0, float(default_quality if raw_quality is None else raw_quality)))

    is_violation = status_lower in _FAIL_STATUSES or verdict_str.upper() == "VIOLATION"
    telemetry: dict[str, Any] = {
        "latency_ms": latency_ms,
        "cost_usd": cost_usd,
        "quality": quality,
        "verdict": verdict_str,
        "status": status,
        "violation": is_violation,
    }
    if is_violation:
        return float(w.violation_penalty), telemetry

    latency_scale = w.latency_scale_ms if w.latency_scale_ms > 0.0 else 100.0
    cost_scale = w.cost_scale_usd if w.cost_scale_usd > 0.0 else 0.01
    latency_term = 1.0 / (1.0 + max(0.0, latency_ms) / latency_scale)
    cost_term = 1.0 / (1.0 + max(0.0, cost_usd) / cost_scale)

    total_w = w.quality_weight + w.latency_weight + w.cost_weight
    if total_w <= 0.0:
        reward = quality
    else:
        reward = (
            w.quality_weight * quality
            + w.latency_weight * latency_term
            + w.cost_weight * cost_term
        ) / total_w

    reward = min(1.0, max(0.0, float(reward)))
    return reward, telemetry


# ---------------------------------------------------------------------------
# Contextual Bandit Router
# ---------------------------------------------------------------------------


@dataclass
class _ArmState:
    a_inv: list[list[float]]
    b: list[float]
    sum_y2: float
    n: int
    beta_alpha: float
    beta_beta: float
    total_pulls: int
    total_reward: float
    recent_rewards: list[float]

    @classmethod
    def fresh(cls, feature_dim: int, ridge_lambda: float) -> _ArmState:
        return cls(
            a_inv=identity_matrix(feature_dim, scale=1.0 / ridge_lambda),
            b=[0.0] * feature_dim,
            sum_y2=0.0,
            n=0,
            beta_alpha=1.0,
            beta_beta=1.0,
            total_pulls=0,
            total_reward=0.0,
            recent_rewards=[],
        )

    def reset_posterior(self, feature_dim: int, ridge_lambda: float) -> None:
        self.a_inv = identity_matrix(feature_dim, scale=1.0 / ridge_lambda)
        self.b = [0.0] * feature_dim
        self.sum_y2 = 0.0
        self.n = 0
        self.beta_alpha = 1.0
        self.beta_beta = 1.0
        self.recent_rewards = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "a_inv": [list(row) for row in self.a_inv],
            "b": list(self.b),
            "sum_y2": self.sum_y2,
            "n": self.n,
            "beta_alpha": self.beta_alpha,
            "beta_beta": self.beta_beta,
            "total_pulls": self.total_pulls,
            "total_reward": self.total_reward,
            "recent_rewards": list(self.recent_rewards),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> _ArmState:
        return cls(
            a_inv=[[float(v) for v in row] for row in data["a_inv"]],
            b=[float(v) for v in data["b"]],
            sum_y2=float(data["sum_y2"]),
            n=int(data["n"]),
            beta_alpha=float(data["beta_alpha"]),
            beta_beta=float(data["beta_beta"]),
            total_pulls=int(data["total_pulls"]),
            total_reward=float(data["total_reward"]),
            recent_rewards=[float(v) for v in data.get("recent_rewards", [])],
        )


def _serialize_rng_state(rng: random.Random) -> dict[str, Any]:
    version, internalstate, gauss_next = rng.getstate()
    return {
        "version": int(version),
        "internalstate": [int(v) for v in internalstate],
        "gauss_next": None if gauss_next is None else float(gauss_next),
    }


def _restore_rng_state(rng: random.Random, state: Mapping[str, Any]) -> None:
    version = int(state["version"])
    internalstate = tuple(int(v) for v in state["internalstate"])
    gauss_next = state.get("gauss_next")
    rng.setstate((version, internalstate, None if gauss_next is None else float(gauss_next)))


class ContextualBanditRouter:
    """Contextual multi-armed bandit router with drift detection and JSON serialization."""

    def __init__(
        self,
        arm_ids: Sequence[str],
        *,
        feature_dim: int,
        policy: BanditPolicy = "linucb",
        alpha: float = 1.0,
        ridge_lambda: float = 1.0,
        exploration_floor: float = 0.05,
        drift_window: int = 30,
        drift_drop_threshold: float = 0.25,
        seed: int = 42,
        reward_weights: RewardWeights | None = None,
    ) -> None:
        if feature_dim < 1:
            raise ValueError(f"feature_dim must be >= 1, got {feature_dim}")
        if ridge_lambda <= 0.0:
            raise ValueError(f"ridge_lambda must be > 0, got {ridge_lambda}")
        if not (0.0 <= exploration_floor <= 1.0):
            raise ValueError(f"exploration_floor must be in [0.0, 1.0], got {exploration_floor}")
        if policy not in _VALID_POLICIES:
            raise ValueError(f"Invalid policy {policy!r}; expected one of {_VALID_POLICIES}")
        if drift_window < 4:
            raise ValueError(f"drift_window must be >= 4, got {drift_window}")
        if drift_drop_threshold <= 0.0:
            raise ValueError(f"drift_drop_threshold must be > 0, got {drift_drop_threshold}")

        self.feature_dim: int = int(feature_dim)
        self.policy: BanditPolicy = policy
        self.alpha: float = float(alpha)
        self.ridge_lambda: float = float(ridge_lambda)
        self.exploration_floor: float = float(exploration_floor)
        self.drift_window: int = int(drift_window)
        self.drift_drop_threshold: float = float(drift_drop_threshold)
        self.seed: int = int(seed)
        self.reward_weights: RewardWeights = reward_weights if reward_weights is not None else RewardWeights()

        self._rng: random.Random = random.Random(self.seed)
        self._arms: dict[str, _ArmState] = {}
        self.total_rounds: int = 0
        self.cumulative_reward: float = 0.0
        self.cumulative_regret: float = 0.0
        self._regret_rounds: int = 0
        self.drift_resets: int = 0
        self.drift_events: list[dict[str, Any]] = []

        for arm_id in arm_ids:
            self.register_arm(arm_id)

    def register_arm(self, arm_id: str) -> None:
        """Register an arm idempotently."""
        if arm_id not in self._arms:
            self._arms[arm_id] = _ArmState.fresh(self.feature_dim, self.ridge_lambda)

    def remove_arm(self, arm_id: str) -> None:
        """Remove a registered arm; raises :class:`KeyError` if unknown."""
        if arm_id not in self._arms:
            raise KeyError(f"Unknown arm_id: {arm_id!r}")
        del self._arms[arm_id]

    def arm_ids(self) -> list[str]:
        """Return registered arm IDs in insertion order."""
        return list(self._arms.keys())

    def _validate_context(self, context: Sequence[float]) -> list[float]:
        if len(context) != self.feature_dim:
            raise ValueError(f"Context length {len(context)} does not match feature_dim {self.feature_dim}")
        return [float(v) for v in context]

    def _score_arm(self, arm: _ArmState, x: list[float]) -> tuple[float, float, float]:
        """Return ``(score, predicted_reward, uncertainty)`` for a single arm."""
        if self.policy == "linucb":
            theta = mat_vec_mul(arm.a_inv, arm.b)
            a_inv_x = mat_vec_mul(arm.a_inv, x)
            predicted = dot(theta, x)
            uncertainty = math.sqrt(max(0.0, dot(x, a_inv_x)))
            score = predicted + self.alpha * uncertainty
            return score, predicted, uncertainty

        if self.policy == "thompson_nig":
            mu = mat_vec_mul(arm.a_inv, arm.b)
            a_n = _NIG_A0 + 0.5 * arm.n
            b_n = max(1e-6, _NIG_B0 + 0.5 * max(0.0, arm.sum_y2 - dot(arm.b, mu)))
            gamma_draw = self._rng.gammavariate(a_n, 1.0 / b_n)
            sigma2 = min(1e4, max(1e-6, 1.0 / max(1e-12, gamma_draw)))
            chol = cholesky_decompose(arm.a_inv)
            z = [self._rng.gauss(0.0, 1.0) for _ in range(self.feature_dim)]
            lz = mat_vec_mul(chol, z)
            scale = math.sqrt(sigma2)
            theta_sample = [mu[i] + scale * lz[i] for i in range(self.feature_dim)]
            predicted = dot(mu, x)
            a_inv_x = mat_vec_mul(arm.a_inv, x)
            uncertainty = math.sqrt(max(0.0, sigma2 * dot(x, a_inv_x)))
            score = dot(theta_sample, x)
            return score, predicted, uncertainty

        # thompson_beta
        alpha_p = arm.beta_alpha
        beta_p = arm.beta_beta
        total = alpha_p + beta_p
        predicted = alpha_p / total
        uncertainty = math.sqrt((alpha_p * beta_p) / ((total * total) * (total + 1.0)))
        score = self._rng.betavariate(alpha_p, beta_p)
        return score, predicted, uncertainty

    def select(
        self,
        context: Sequence[float],
        *,
        candidate_arms: Sequence[str] | None = None,
    ) -> BanditArmDecision:
        """Select an arm for the given context vector."""
        x = self._validate_context(context)
        if candidate_arms is None:
            candidates = list(self._arms.keys())
        else:
            candidates = []
            for arm_id in candidate_arms:
                if arm_id not in self._arms:
                    raise KeyError(f"Unknown candidate arm_id: {arm_id!r}")
                candidates.append(arm_id)

        if not candidates:
            raise ValueError("No candidate arms available for selection")

        all_scores: dict[str, float] = {}
        per_arm_stats: dict[str, tuple[float, float]] = {}
        for arm_id in candidates:
            score, predicted, uncertainty = self._score_arm(self._arms[arm_id], x)
            all_scores[arm_id] = score
            per_arm_stats[arm_id] = (predicted, uncertainty)

        explored = False
        if len(candidates) > 1 and self._rng.random() < self.exploration_floor:
            chosen_arm = self._rng.choice(candidates)
            explored = True
        else:
            chosen_arm = max(candidates, key=lambda aid: all_scores[aid])

        chosen_predicted, chosen_uncertainty = per_arm_stats[chosen_arm]
        return BanditArmDecision(
            arm_id=chosen_arm,
            policy=self.policy,
            score=all_scores[chosen_arm],
            predicted_reward=chosen_predicted,
            uncertainty=chosen_uncertainty,
            explored=explored,
            all_scores=all_scores,
        )

    def update(
        self,
        arm_id: str,
        context: Sequence[float],
        reward: float,
        *,
        optimal_reward: float | None = None,
    ) -> dict[str, Any]:
        """Update posterior statistics for ``arm_id`` and check for reward drift."""
        if arm_id not in self._arms:
            raise KeyError(f"Unknown arm_id: {arm_id!r}")
        x = self._validate_context(context)
        r = float(reward)
        arm = self._arms[arm_id]

        arm.a_inv = sherman_morrison_update(arm.a_inv, x)
        arm.b = [arm.b[i] + r * x[i] for i in range(self.feature_dim)]
        arm.sum_y2 += r * r
        arm.n += 1

        r_unit = min(1.0, max(0.0, r))
        arm.beta_alpha += r_unit
        arm.beta_beta += 1.0 - r_unit

        arm.total_pulls += 1
        arm.total_reward += r
        arm.recent_rewards.append(r)

        self.total_rounds += 1
        self.cumulative_reward += r

        regret: float | None = None
        if optimal_reward is not None:
            regret = max(0.0, float(optimal_reward) - r)
            self.cumulative_regret += regret
            self._regret_rounds += 1

        drift_triggered = False
        half = max(2, self.drift_window // 2)
        if len(arm.recent_rewards) >= self.drift_window:
            prior_slice = arm.recent_rewards[:-half]
            recent_slice = arm.recent_rewards[-half:]
            prior_mean = sum(prior_slice) / len(prior_slice)
            recent_mean = sum(recent_slice) / len(recent_slice)
            drop = prior_mean - recent_mean
            if drop >= self.drift_drop_threshold:
                arm.reset_posterior(self.feature_dim, self.ridge_lambda)
                self.drift_resets += 1
                self.drift_events.append(
                    {
                        "arm_id": arm_id,
                        "round": self.total_rounds,
                        "prior_mean": prior_mean,
                        "recent_mean": recent_mean,
                        "drop": drop,
                    }
                )
                drift_triggered = True

        return {
            "arm_id": arm_id,
            "reward": r,
            "round": self.total_rounds,
            "regret": regret,
            "drift_reset": drift_triggered,
        }

    def update_from_receipt(
        self,
        arm_id: str,
        context: Sequence[float],
        receipt: SmartScriptRunReceipt | Mapping[str, Any],
        *,
        optimal_reward: float | None = None,
    ) -> dict[str, Any]:
        """Extract reward from a run receipt and update the specified arm."""
        reward, telemetry = extract_reward_from_receipt(receipt, weights=self.reward_weights)
        result = self.update(arm_id, context, reward, optimal_reward=optimal_reward)
        result["telemetry"] = telemetry
        return result

    def summary(self) -> dict[str, Any]:
        """Return a structured summary of router statistics and per-arm metrics."""
        mean_regret = self.cumulative_regret / self._regret_rounds if self._regret_rounds > 0 else 0.0
        arms_summary: dict[str, dict[str, Any]] = {}
        for arm_id, arm in self._arms.items():
            mean_reward = arm.total_reward / arm.total_pulls if arm.total_pulls > 0 else 0.0
            arms_summary[arm_id] = {
                "pulls": arm.total_pulls,
                "active_n": arm.n,
                "mean_reward": mean_reward,
                "total_reward": arm.total_reward,
            }
        return {
            "policy": self.policy,
            "feature_dim": self.feature_dim,
            "total_rounds": self.total_rounds,
            "cumulative_reward": self.cumulative_reward,
            "cumulative_regret": self.cumulative_regret,
            "mean_regret": mean_regret,
            "drift_resets": self.drift_resets,
            "drift_events": [dict(ev) for ev in self.drift_events],
            "arms": arms_summary,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize full router state (including exact RNG state) to a JSON-safe dict."""
        return {
            "feature_dim": self.feature_dim,
            "policy": self.policy,
            "alpha": self.alpha,
            "ridge_lambda": self.ridge_lambda,
            "exploration_floor": self.exploration_floor,
            "drift_window": self.drift_window,
            "drift_drop_threshold": self.drift_drop_threshold,
            "seed": self.seed,
            "reward_weights": self.reward_weights.to_dict(),
            "total_rounds": self.total_rounds,
            "cumulative_reward": self.cumulative_reward,
            "cumulative_regret": self.cumulative_regret,
            "regret_rounds": self._regret_rounds,
            "drift_resets": self.drift_resets,
            "drift_events": [dict(ev) for ev in self.drift_events],
            "rng_state": _serialize_rng_state(self._rng),
            "arms": {arm_id: arm.to_dict() for arm_id, arm in self._arms.items()},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContextualBanditRouter:
        """Restore a router deterministically from :meth:`to_dict` output."""
        raw_weights = data.get("reward_weights")
        weights = RewardWeights.from_dict(raw_weights) if isinstance(raw_weights, Mapping) else None
        raw_arms = data.get("arms", {})
        router = cls(
            arm_ids=list(raw_arms.keys()) if isinstance(raw_arms, Mapping) else [],
            feature_dim=int(data["feature_dim"]),
            policy=data["policy"],
            alpha=float(data.get("alpha", 1.0)),
            ridge_lambda=float(data.get("ridge_lambda", 1.0)),
            exploration_floor=float(data.get("exploration_floor", 0.05)),
            drift_window=int(data.get("drift_window", 30)),
            drift_drop_threshold=float(data.get("drift_drop_threshold", 0.25)),
            seed=int(data.get("seed", 42)),
            reward_weights=weights,
        )
        router.total_rounds = int(data.get("total_rounds", 0))
        router.cumulative_reward = float(data.get("cumulative_reward", 0.0))
        router.cumulative_regret = float(data.get("cumulative_regret", 0.0))
        router._regret_rounds = int(data.get("regret_rounds", 0))
        router.drift_resets = int(data.get("drift_resets", 0))
        router.drift_events = [dict(ev) for ev in data.get("drift_events", [])]
        if isinstance(raw_arms, Mapping):
            router._arms = {str(aid): _ArmState.from_dict(astate) for aid, astate in raw_arms.items()}
        rng_state = data.get("rng_state")
        if isinstance(rng_state, Mapping):
            _restore_rng_state(router._rng, rng_state)
        return router
