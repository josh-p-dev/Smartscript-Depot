"""Split and Online Adaptive Conformal Prediction (ACI) for calibrated decisioning.

Provides exact finite-sample distribution-free conformal prediction sets and
3-way ACT / HOLD / ESCALATE decisioning using pure Python 3.11+ stdlib.
"""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "DEFAULT_DTACI_GAMMAS",
    "Decision",
    "DtACICalibrator",
    "OnlineAdaptiveConformalCalibrator",
    "PredictionSetResult",
    "SplitConformalCalibrator",
    "binary_nonconformity_score",
    "conformal_quantile",
    "decision_from_binary_set",
    "multiclass_nonconformity_score",
]

DEFAULT_DTACI_GAMMAS: tuple[float, ...] = (0.005, 0.01, 0.05, 0.1, 0.2)

Decision = Literal["ACT", "HOLD", "ESCALATE"]


def _validate_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(  # noqa: TRY004
            f"{name} must be a finite real number, got {type(value).__name__}"
        )
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return result


def _validate_probability(value: Any, name: str = "p_hat") -> float:
    result = _validate_finite_float(value, name)
    if result < 0.0 or result > 1.0:
        raise ValueError(f"{name} must be in [0.0, 1.0], got {result!r}")
    return result


def _validate_open_unit_interval(value: Any, name: str) -> float:
    result = _validate_finite_float(value, name)
    if result <= 0.0 or result >= 1.0:
        raise ValueError(f"{name} must be strictly in (0.0, 1.0), got {result!r}")
    return result


def _validate_binary_label(y_true: Any, name: str = "y_true") -> int:
    if isinstance(y_true, bool) or not isinstance(y_true, int) or y_true not in (0, 1):
        raise ValueError(f"{name} must be 0 or 1, got {y_true!r}")
    return y_true


def _validate_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1, got {value!r}")
    return value


def _validate_multiclass_probs(probs: Mapping[Any, float]) -> dict[Any, float]:
    if not isinstance(probs, Mapping) or len(probs) == 0:
        raise ValueError("probs must be a non-empty mapping of label -> probability")
    validated: dict[Any, float] = {}
    for label, prob in probs.items():
        validated[label] = _validate_probability(prob, f"probs[{label!r}]")
    return validated


def binary_nonconformity_score(p_hat: float, y_true: int) -> float:
    """Compute binary nonconformity score: 1 - p_hat if y_true == 1 else p_hat."""
    p = _validate_probability(p_hat, "p_hat")
    y = _validate_binary_label(y_true, "y_true")
    return 1.0 - p if y == 1 else p


def multiclass_nonconformity_score(probs: Mapping[Any, float], y_true: Any) -> float:
    """Compute multiclass nonconformity score: 1 - probs[y_true]."""
    validated = _validate_multiclass_probs(probs)
    if y_true not in validated:
        raise ValueError(f"y_true={y_true!r} not found in probs keys")
    return 1.0 - validated[y_true]


def conformal_quantile(scores: Sequence[float], alpha: float) -> float:
    """Compute exact finite-sample conformal quantile ceil((n + 1) * (1 - alpha)) / n.

    Returns JSON-safe finite floats for all edge cases:
    - If n == 0 or k > n: returns 1.0 (full prediction set, guaranteed coverage).
    - If k <= 0: returns -1.0 (empty prediction set for ACI feedback).
    - Otherwise: returns the k-th smallest score (1-indexed).
    """
    alpha_val = _validate_probability(alpha, "alpha")
    validated = sorted(_validate_finite_float(s, "score") for s in scores)
    n = len(validated)
    k = math.ceil((n + 1) * (1.0 - alpha_val))
    if n == 0 or k > n:
        return 1.0
    if k <= 0:
        return -1.0
    return float(validated[k - 1])


def decision_from_binary_set(prediction_set: set[int] | frozenset[int]) -> Decision:
    """Map a binary conformal prediction set to ACT, HOLD, or ESCALATE."""
    for elem in prediction_set:
        _validate_binary_label(elem, "prediction_set element")
    if prediction_set == {1}:
        return "ACT"
    if prediction_set == {0}:
        return "HOLD"
    return "ESCALATE"


@dataclass(frozen=True)
class PredictionSetResult:
    """Structured conformal prediction set and 3-way decision output."""

    prediction_set: frozenset[Any]
    decision: Decision
    q_hat: float
    alpha_effective: float
    scores_by_label: dict[Any, float]


class SplitConformalCalibrator:
    """Split conformal predictor with finite-sample marginal coverage guarantees."""

    def __init__(self, alpha: float = 0.10) -> None:
        self._alpha = _validate_open_unit_interval(alpha, "alpha")
        self._scores: tuple[float, ...] = ()
        self._q_hat: float = 1.0

    @property
    def alpha(self) -> float:
        return self._alpha

    @property
    def scores(self) -> tuple[float, ...]:
        return self._scores

    @property
    def n_calibration(self) -> int:
        return len(self._scores)

    @property
    def q_hat(self) -> float:
        return self._q_hat

    def fit(self, p_hats: Sequence[float], y_trues: Sequence[int]) -> SplitConformalCalibrator:
        if len(p_hats) == 0 or len(p_hats) != len(y_trues):
            raise ValueError("p_hats and y_trues must be non-empty sequences of equal length")
        computed = [binary_nonconformity_score(p, y) for p, y in zip(p_hats, y_trues, strict=True)]
        self._scores = tuple(sorted(computed))
        self._q_hat = conformal_quantile(self._scores, self._alpha)
        return self

    def fit_scores(self, scores: Sequence[float]) -> SplitConformalCalibrator:
        if len(scores) == 0:
            raise ValueError("scores must be a non-empty sequence")
        validated = [_validate_finite_float(s, "score") for s in scores]
        self._scores = tuple(sorted(validated))
        self._q_hat = conformal_quantile(self._scores, self._alpha)
        return self

    def fit_multiclass(
        self,
        probs_list: Sequence[Mapping[Any, float]],
        y_trues: Sequence[Any],
    ) -> SplitConformalCalibrator:
        if len(probs_list) == 0 or len(probs_list) != len(y_trues):
            raise ValueError("probs_list and y_trues must be non-empty sequences of equal length")
        computed = [multiclass_nonconformity_score(probs, y) for probs, y in zip(probs_list, y_trues, strict=True)]
        self._scores = tuple(sorted(computed))
        self._q_hat = conformal_quantile(self._scores, self._alpha)
        return self

    def quantile(self, alpha: float | None = None) -> float:
        alpha_eff = self._alpha if alpha is None else _validate_probability(alpha, "alpha")
        return conformal_quantile(self._scores, alpha_eff)

    def predict_set(self, p_hat: float, *, alpha: float | None = None) -> frozenset[int]:
        p = _validate_probability(p_hat, "p_hat")
        q = self.quantile(alpha)
        labels: list[int] = []
        if p <= q:
            labels.append(0)
        if (1.0 - p) <= q:
            labels.append(1)
        return frozenset(labels)

    def predict_multiclass_set(
        self,
        probs: Mapping[Any, float],
        *,
        alpha: float | None = None,
    ) -> frozenset[Any]:
        validated = _validate_multiclass_probs(probs)
        q = self.quantile(alpha)
        return frozenset(label for label, prob in validated.items() if (1.0 - prob) <= q)

    def decide(self, p_hat: float, *, alpha: float | None = None) -> PredictionSetResult:
        p = _validate_probability(p_hat, "p_hat")
        alpha_eff = self._alpha if alpha is None else _validate_probability(alpha, "alpha")
        q = self.quantile(alpha_eff)
        pred_set = self.predict_set(p, alpha=alpha_eff)
        decision = decision_from_binary_set(pred_set)
        return PredictionSetResult(
            prediction_set=pred_set,
            decision=decision,
            q_hat=q,
            alpha_effective=alpha_eff,
            scores_by_label={0: p, 1: 1.0 - p},
        )

    def evaluate_coverage(self, p_hats: Sequence[float], y_trues: Sequence[int]) -> float:
        if len(p_hats) == 0 or len(p_hats) != len(y_trues):
            raise ValueError("p_hats and y_trues must be non-empty sequences of equal length")
        covered = 0
        for p, y in zip(p_hats, y_trues, strict=True):
            y_val = _validate_binary_label(y, "y_true")
            if y_val in self.predict_set(p):
                covered += 1
        return covered / len(p_hats)


class OnlineAdaptiveConformalCalibrator:
    """Online Adaptive Conformal Inference (Gibbs & Candes 2021) for distribution shift."""

    def __init__(
        self,
        alpha: float = 0.10,
        *,
        gamma: float = 0.05,
        window_size: int = 200,
        min_calibration: int = 5,
        initial_scores: Sequence[float] | None = None,
    ) -> None:
        self._target_alpha = _validate_open_unit_interval(alpha, "alpha")
        gamma_val = _validate_finite_float(gamma, "gamma")
        if gamma_val <= 0.0:
            raise ValueError(f"gamma must be > 0.0, got {gamma_val!r}")
        self._gamma = gamma_val
        self._window_size = _validate_positive_int(window_size, "window_size")
        self._min_calibration = _validate_positive_int(min_calibration, "min_calibration")

        self.alpha_t: float = self._target_alpha
        self._scores: deque[float] = deque(maxlen=self._window_size)
        if initial_scores is not None:
            for s in initial_scores:
                self._scores.append(_validate_finite_float(s, "initial_scores element"))

        self._coverage_window: deque[int] = deque(maxlen=self._window_size)
        self._n_observations: int = 0
        self._n_covered: int = 0
        self._n_errors: int = 0

    @property
    def target_alpha(self) -> float:
        return self._target_alpha

    @property
    def gamma(self) -> float:
        return self._gamma

    @property
    def window_size(self) -> int:
        return self._window_size

    @property
    def min_calibration(self) -> int:
        return self._min_calibration

    @property
    def n_observations(self) -> int:
        return self._n_observations

    @property
    def n_covered(self) -> int:
        return self._n_covered

    @property
    def n_errors(self) -> int:
        return self._n_errors

    @property
    def scores(self) -> tuple[float, ...]:
        return tuple(self._scores)

    @property
    def q_hat(self) -> float:
        q, _ = self._effective_quantile(None)
        return q

    @property
    def empirical_coverage(self) -> float:
        if self._n_observations == 0:
            return 1.0
        return self._n_covered / self._n_observations

    @property
    def recent_coverage(self) -> float:
        if not self._coverage_window:
            return 1.0
        return sum(self._coverage_window) / len(self._coverage_window)

    def _effective_quantile(self, alpha_override: float | None) -> tuple[float, float]:
        alpha_eff = (
            _validate_probability(self.alpha_t, "alpha_t")
            if alpha_override is None
            else _validate_probability(alpha_override, "alpha_override")
        )
        if len(self._scores) < self._min_calibration:
            return 1.0, alpha_eff
        return conformal_quantile(tuple(self._scores), alpha_eff), alpha_eff

    def predict_set(self, p_hat: float, *, alpha_override: float | None = None) -> frozenset[int]:
        p = _validate_probability(p_hat, "p_hat")
        q, _ = self._effective_quantile(alpha_override)
        labels: list[int] = []
        if p <= q:
            labels.append(0)
        if (1.0 - p) <= q:
            labels.append(1)
        return frozenset(labels)

    def predict_multiclass_set(
        self,
        probs: Mapping[Any, float],
        *,
        alpha_override: float | None = None,
    ) -> frozenset[Any]:
        validated = _validate_multiclass_probs(probs)
        q, _ = self._effective_quantile(alpha_override)
        return frozenset(label for label, prob in validated.items() if (1.0 - prob) <= q)

    def decide(self, p_hat: float, *, alpha_override: float | None = None) -> PredictionSetResult:
        p = _validate_probability(p_hat, "p_hat")
        q, alpha_eff = self._effective_quantile(alpha_override)
        pred_set = self.predict_set(p, alpha_override=alpha_eff)
        decision = decision_from_binary_set(pred_set)
        return PredictionSetResult(
            prediction_set=pred_set,
            decision=decision,
            q_hat=q,
            alpha_effective=alpha_eff,
            scores_by_label={0: p, 1: 1.0 - p},
        )

    def update(self, p_hat: float, y_true: int) -> dict[str, Any]:
        # Strict causal order: validate first, then predict with current state before mutating.
        score = binary_nonconformity_score(p_hat, y_true)
        q_used = self.q_hat
        pred_set = self.predict_set(p_hat)
        covered = y_true in pred_set
        err_t = 0 if covered else 1

        self._scores.append(score)
        self._n_observations += 1
        if covered:
            self._n_covered += 1
        else:
            self._n_errors += 1
        self._coverage_window.append(1 if covered else 0)

        self.alpha_t = min(1.0, max(0.0, self.alpha_t + self._gamma * (self._target_alpha - err_t)))
        return {
            "covered": covered,
            "err_t": err_t,
            "score": score,
            "q_hat_used": q_used,
            "alpha_t": self.alpha_t,
            "prediction_set": pred_set,
            "n_observations": self._n_observations,
            "empirical_coverage": self.empirical_coverage,
        }

    def update_multiclass(self, probs: Mapping[Any, float], y_true: Any) -> dict[str, Any]:
        # Strict causal order: validate first, then predict with current state before mutating.
        score = multiclass_nonconformity_score(probs, y_true)
        q_used = self.q_hat
        pred_set = self.predict_multiclass_set(probs)
        covered = y_true in pred_set
        err_t = 0 if covered else 1

        self._scores.append(score)
        self._n_observations += 1
        if covered:
            self._n_covered += 1
        else:
            self._n_errors += 1
        self._coverage_window.append(1 if covered else 0)

        self.alpha_t = min(1.0, max(0.0, self.alpha_t + self._gamma * (self._target_alpha - err_t)))
        return {
            "covered": covered,
            "err_t": err_t,
            "score": score,
            "q_hat_used": q_used,
            "alpha_t": self.alpha_t,
            "prediction_set": pred_set,
            "n_observations": self._n_observations,
            "empirical_coverage": self.empirical_coverage,
        }

    def reset(self, *, keep_scores: bool = False) -> None:
        self.alpha_t = self._target_alpha
        self._n_observations = 0
        self._n_covered = 0
        self._n_errors = 0
        self._coverage_window.clear()
        if not keep_scores:
            self._scores.clear()


class DtACICalibrator:
    """Dynamically-Tuned Adaptive Conformal Inference (Gibbs & Candes, JMLR 2024).

    Parameter-free online conformal calibrator maintaining a multi-gamma expert
    grid combined via pinball-loss exponential weights and fixed-share mixing.
    """

    def __init__(
        self,
        alpha: float = 0.10,
        *,
        gammas: Sequence[float] = DEFAULT_DTACI_GAMMAS,
        eta: float = 2.0,
        sigma: float = 0.05,
        window_size: int = 200,
        min_calibration: int = 5,
        initial_scores: Sequence[float] | None = None,
    ) -> None:
        self._target_alpha = _validate_open_unit_interval(alpha, "alpha")

        if isinstance(gammas, (str, bytes)) or not isinstance(gammas, Sequence) or len(gammas) == 0:
            raise ValueError("gammas must be a non-empty sequence of finite floats > 0.0")
        validated_gammas: list[float] = []
        for g in gammas:
            g_val = _validate_finite_float(g, "gammas element")
            if g_val <= 0.0:
                raise ValueError(f"gammas elements must be > 0.0, got {g_val!r}")
            validated_gammas.append(g_val)
        self._gammas: tuple[float, ...] = tuple(validated_gammas)

        eta_val = _validate_finite_float(eta, "eta")
        if eta_val <= 0.0:
            raise ValueError(f"eta must be > 0.0, got {eta_val!r}")
        self._eta = eta_val

        self._sigma = _validate_open_unit_interval(sigma, "sigma")
        self._window_size = _validate_positive_int(window_size, "window_size")
        self._min_calibration = _validate_positive_int(min_calibration, "min_calibration")

        k = len(self._gammas)
        self._expert_alphas: list[float] = [self._target_alpha] * k
        self._expert_weights: list[float] = [1.0 / k] * k

        self._scores: deque[float] = deque(maxlen=self._window_size)
        if initial_scores is not None:
            for s in initial_scores:
                self._scores.append(_validate_finite_float(s, "initial_scores element"))

        self._coverage_window: deque[int] = deque(maxlen=self._window_size)
        self._n_observations: int = 0
        self._n_covered: int = 0
        self._n_errors: int = 0

    @property
    def target_alpha(self) -> float:
        return self._target_alpha

    @property
    def gammas(self) -> tuple[float, ...]:
        return self._gammas

    @property
    def eta(self) -> float:
        return self._eta

    @property
    def sigma(self) -> float:
        return self._sigma

    @property
    def window_size(self) -> int:
        return self._window_size

    @property
    def min_calibration(self) -> int:
        return self._min_calibration

    @property
    def expert_alphas(self) -> tuple[float, ...]:
        return tuple(self._expert_alphas)

    @property
    def expert_weights(self) -> tuple[float, ...]:
        return tuple(self._expert_weights)

    @property
    def alpha_t(self) -> float:
        weighted = sum(
            w * a for w, a in zip(self._expert_weights, self._expert_alphas, strict=True)
        )
        return min(1.0, max(0.0, weighted))

    @property
    def dominant_gamma(self) -> float:
        best_idx = max(range(len(self._gammas)), key=lambda i: self._expert_weights[i])
        return self._gammas[best_idx]

    @property
    def scores(self) -> tuple[float, ...]:
        return tuple(self._scores)

    @property
    def q_hat(self) -> float:
        q, _ = self._effective_quantile(None)
        return q

    @property
    def n_observations(self) -> int:
        return self._n_observations

    @property
    def n_covered(self) -> int:
        return self._n_covered

    @property
    def n_errors(self) -> int:
        return self._n_errors

    @property
    def empirical_coverage(self) -> float:
        if self._n_observations == 0:
            return 1.0
        return self._n_covered / self._n_observations

    @property
    def recent_coverage(self) -> float:
        if not self._coverage_window:
            return 1.0
        return sum(self._coverage_window) / len(self._coverage_window)

    def _effective_quantile(self, alpha_override: float | None) -> tuple[float, float]:
        alpha_eff = (
            self.alpha_t
            if alpha_override is None
            else _validate_probability(alpha_override, "alpha_override")
        )
        if len(self._scores) < self._min_calibration:
            return 1.0, alpha_eff
        return conformal_quantile(tuple(self._scores), alpha_eff), alpha_eff

    def predict_set(self, p_hat: float, *, alpha_override: float | None = None) -> frozenset[int]:
        p = _validate_probability(p_hat, "p_hat")
        q, _ = self._effective_quantile(alpha_override)
        labels: list[int] = []
        if p <= q:
            labels.append(0)
        if (1.0 - p) <= q:
            labels.append(1)
        return frozenset(labels)

    def predict_multiclass_set(
        self,
        probs: Mapping[Any, float],
        *,
        alpha_override: float | None = None,
    ) -> frozenset[Any]:
        validated = _validate_multiclass_probs(probs)
        q, _ = self._effective_quantile(alpha_override)
        return frozenset(label for label, prob in validated.items() if (1.0 - prob) <= q)

    def decide(self, p_hat: float, *, alpha_override: float | None = None) -> PredictionSetResult:
        p = _validate_probability(p_hat, "p_hat")
        q, alpha_eff = self._effective_quantile(alpha_override)
        pred_set = self.predict_set(p, alpha_override=alpha_eff)
        decision = decision_from_binary_set(pred_set)
        return PredictionSetResult(
            prediction_set=pred_set,
            decision=decision,
            q_hat=q,
            alpha_effective=alpha_eff,
            scores_by_label={0: p, 1: 1.0 - p},
        )

    def _apply_update(
        self,
        score: float,
        q_used: float,
        pred_set: frozenset[Any],
        y_true: Any,
    ) -> dict[str, Any]:
        # Strict causal order: capture current_scores BEFORE appending score.
        current_scores = tuple(self._scores)
        covered = y_true in pred_set
        err_t = 0 if covered else 1

        n = len(current_scores)
        if n < self._min_calibration:
            beta_t = self._target_alpha
        else:
            n_greater = sum(1 for s in current_scores if s > score)
            n_equal = sum(1 for s in current_scores if s == score)
            beta_t = min(1.0, max(0.0, (n_greater + 0.5 * n_equal) / (n + 1)))

        k = len(self._gammas)
        losses = [
            self._target_alpha * (beta_t - alpha_i) - min(0.0, beta_t - alpha_i)
            for alpha_i in self._expert_alphas
        ]
        unnorm = [
            w * math.exp(-self._eta * loss)
            for w, loss in zip(self._expert_weights, losses, strict=True)
        ]
        sum_u = sum(unnorm)
        if sum_u > 0.0:
            w_bar = [u / sum_u for u in unnorm]
        else:
            w_bar = [1.0 / k] * k
        self._expert_weights = [(1.0 - self._sigma) * wb + (self._sigma / k) for wb in w_bar]

        next_alphas: list[float] = []
        for alpha_i, gamma_i in zip(self._expert_alphas, self._gammas, strict=True):
            q_i = (
                1.0
                if n < self._min_calibration
                else conformal_quantile(current_scores, alpha_i)
            )
            err_i = 0 if score <= q_i else 1
            alpha_i_next = min(1.0, max(0.0, alpha_i + gamma_i * (self._target_alpha - err_i)))
            next_alphas.append(alpha_i_next)
        self._expert_alphas = next_alphas

        self._scores.append(score)
        self._n_observations += 1
        if covered:
            self._n_covered += 1
        else:
            self._n_errors += 1
        self._coverage_window.append(1 if covered else 0)

        return {
            "covered": covered,
            "err_t": err_t,
            "score": score,
            "q_hat_used": q_used,
            "alpha_t": self.alpha_t,
            "prediction_set": pred_set,
            "n_observations": self._n_observations,
            "empirical_coverage": self.empirical_coverage,
            "beta_t": beta_t,
            "expert_weights": self.expert_weights,
            "dominant_gamma": self.dominant_gamma,
        }

    def update(self, p_hat: float, y_true: int) -> dict[str, Any]:
        score = binary_nonconformity_score(p_hat, y_true)
        q_used = self.q_hat
        pred_set = self.predict_set(p_hat)
        return self._apply_update(score, q_used, pred_set, y_true)

    def update_multiclass(self, probs: Mapping[Any, float], y_true: Any) -> dict[str, Any]:
        score = multiclass_nonconformity_score(probs, y_true)
        q_used = self.q_hat
        pred_set = self.predict_multiclass_set(probs)
        return self._apply_update(score, q_used, pred_set, y_true)

    def reset(self, *, keep_scores: bool = False) -> None:
        k = len(self._gammas)
        self._expert_alphas = [self._target_alpha] * k
        self._expert_weights = [1.0 / k] * k
        self._n_observations = 0
        self._n_covered = 0
        self._n_errors = 0
        self._coverage_window.clear()
        if not keep_scores:
            self._scores.clear()
