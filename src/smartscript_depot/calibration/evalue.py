"""Anytime-valid sequential e-value betting martingale drift monitor."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "BettingStrategy",
    "DriftSide",
    "EValueDriftMonitor",
    "EValueStepResult",
]

DriftSide = Literal["upper", "two_sided"]
BettingStrategy = Literal["ons", "plugin"]

_ONS_STEP_SCALE: float = 2.0 / (2.0 - math.log(3.0))
_MAX_WEALTH: float = 1e300
_PLUGIN_VAR_FLOOR: float = 1e-4


def _validate_real_number(value: object, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(  # noqa: TRY004
            f"{name} must be a finite real number, got {type(value).__name__}"
        )
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return result


def _validate_open_unit_interval(value: object, *, name: str) -> float:
    result = _validate_real_number(value, name=name)
    if not (0.0 < result < 1.0):
        raise ValueError(f"{name} must be strictly between 0.0 and 1.0, got {result!r}")
    return result


def _validate_closed_unit_interval(value: object, *, name: str) -> float:
    result = _validate_real_number(value, name=name)
    if not (0.0 <= result <= 1.0):
        raise ValueError(f"{name} must be in [0.0, 1.0], got {result!r}")
    return result


def _validate_binary_label(value: object, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(  # noqa: TRY004
            f"{name} must be an int in (0, 1), got {type(value).__name__}"
        )
    if value not in (0, 1):
        raise ValueError(f"{name} must be 0 or 1, got {value!r}")
    return value


@dataclass(frozen=True)
class EValueStepResult:
    """Result of a single sequential observation update."""

    observation: float
    e_value: float
    max_e_value: float
    threshold: float
    drift_alarm: bool
    lambda_used: float
    n_observations: int
    epoch: int


class EValueDriftMonitor:
    """Anytime-valid sequential betting martingale test for bounded observations in [0, 1]."""

    def __init__(
        self,
        *,
        mu_0: float = 0.10,
        alpha: float = 0.05,
        side: DriftSide = "upper",
        strategy: BettingStrategy = "ons",
        max_bet_fraction: float = 0.5,
    ) -> None:
        self._mu_0 = _validate_open_unit_interval(mu_0, name="mu_0")
        self._alpha = _validate_open_unit_interval(alpha, name="alpha")
        self._max_bet_fraction = _validate_open_unit_interval(
            max_bet_fraction,
            name="max_bet_fraction",
        )
        if side not in ("upper", "two_sided"):
            raise ValueError(f"side must be 'upper' or 'two_sided', got {side!r}")
        if strategy not in ("ons", "plugin"):
            raise ValueError(f"strategy must be 'ons' or 'plugin', got {strategy!r}")

        self._side: DriftSide = side
        self._strategy: BettingStrategy = strategy
        self._epoch: int = 0
        self._reset_state()

    def _reset_state(self) -> None:
        self._w_upper: float = 1.0
        self._w_lower: float = 1.0
        self._max_e_value: float = 1.0
        self._n_observations: int = 0

        # Predictable betting fractions (F_{t-1}-measurable)
        self._lambda_upper: float = 0.0
        self._lambda_lower: float = 0.0

        # ONS curvature accumulators
        self._a_upper: float = 1.0
        self._a_lower: float = 1.0

        # Welford running mean / variance accumulators for plug-in Empirical-Bernstein
        self._mean: float = 0.0
        self._m2: float = 0.0

    @property
    def mu_0(self) -> float:
        return self._mu_0

    @property
    def alpha(self) -> float:
        return self._alpha

    @property
    def side(self) -> DriftSide:
        return self._side

    @property
    def strategy(self) -> BettingStrategy:
        return self._strategy

    @property
    def threshold(self) -> float:
        return 1.0 / self._alpha

    @property
    def e_value(self) -> float:
        if self._side == "upper":
            return self._w_upper
        return 0.5 * self._w_upper + 0.5 * self._w_lower

    @property
    def max_e_value(self) -> float:
        return self._max_e_value

    @property
    def drift_alarm(self) -> bool:
        return self._max_e_value >= self.threshold

    @property
    def current_alarm(self) -> bool:
        return self.e_value >= self.threshold

    @property
    def n_observations(self) -> int:
        return self._n_observations

    @property
    def epoch(self) -> int:
        return self._epoch

    def update(self, x_t: float) -> EValueStepResult:
        """Ingest a bounded observation x_t in [0.0, 1.0] and update the martingale."""
        x = _validate_closed_unit_interval(x_t, name="x_t")

        mu_0 = self._mu_0
        upper_cap = self._max_bet_fraction / mu_0
        lower_cap = self._max_bet_fraction / (1.0 - mu_0)

        # Use strictly predictable (F_{t-1}-measurable) bets
        lambda_upper_used = self._lambda_upper
        lambda_lower_used = self._lambda_lower

        diff_upper = x - mu_0
        factor_upper = 1.0 + lambda_upper_used * diff_upper
        self._w_upper = min(_MAX_WEALTH, self._w_upper * factor_upper)

        if self._side == "two_sided":
            diff_lower = mu_0 - x
            factor_lower = 1.0 + lambda_lower_used * diff_lower
            self._w_lower = min(_MAX_WEALTH, self._w_lower * factor_lower)

        # Update observation count and Welford statistics
        self._n_observations += 1
        delta = x - self._mean
        self._mean += delta / self._n_observations
        delta2 = x - self._mean
        self._m2 += delta * delta2

        # Compute next predictable bet(s) after observing x_t
        if self._strategy == "ons":
            g_upper = diff_upper / factor_upper
            self._a_upper += g_upper * g_upper
            self._lambda_upper = min(
                upper_cap,
                max(0.0, lambda_upper_used + _ONS_STEP_SCALE * g_upper / self._a_upper),
            )
            if self._side == "two_sided":
                diff_lower = mu_0 - x
                factor_lower = 1.0 + lambda_lower_used * diff_lower
                g_lower = diff_lower / factor_lower
                self._a_lower += g_lower * g_lower
                self._lambda_lower = min(
                    lower_cap,
                    max(0.0, lambda_lower_used + _ONS_STEP_SCALE * g_lower / self._a_lower),
                )
        elif self._n_observations >= 2:
            var_hat = self._m2 / (self._n_observations - 1)
            mean_diff = self._mean - mu_0
            denom = max(var_hat + mean_diff * mean_diff, _PLUGIN_VAR_FLOOR)
            self._lambda_upper = min(upper_cap, max(0.0, mean_diff / denom))
            if self._side == "two_sided":
                self._lambda_lower = min(lower_cap, max(0.0, (-mean_diff) / denom))

        current_e = self.e_value
        self._max_e_value = max(self._max_e_value, current_e)

        lambda_used = (
            lambda_upper_used
            if self._side == "upper"
            else lambda_upper_used - lambda_lower_used
        )
        thresh = self.threshold

        return EValueStepResult(
            observation=x,
            e_value=current_e,
            max_e_value=self._max_e_value,
            threshold=thresh,
            drift_alarm=self._max_e_value >= thresh,
            lambda_used=lambda_used,
            n_observations=self._n_observations,
            epoch=self._epoch,
        )

    def update_brier(self, p_hat: float, y_true: int) -> EValueStepResult:
        """Update monitor with the squared Brier score (p_hat - y_true) ** 2."""
        p = _validate_closed_unit_interval(p_hat, name="p_hat")
        y = _validate_binary_label(y_true, name="y_true")
        brier = (p - float(y)) ** 2
        return self.update(brier)

    def reset_after_recalibration(self, *, new_mu_0: float | None = None) -> int:
        """Start a new monitoring epoch after model recalibration."""
        if new_mu_0 is not None:
            self._mu_0 = _validate_open_unit_interval(new_mu_0, name="new_mu_0")
        self._epoch += 1
        self._reset_state()
        return self._epoch

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the monitor state."""
        var_hat = self._m2 / (self._n_observations - 1) if self._n_observations >= 2 else 0.0
        return {
            "mu_0": self._mu_0,
            "alpha": self._alpha,
            "side": self._side,
            "strategy": self._strategy,
            "max_bet_fraction": self._max_bet_fraction,
            "threshold": self.threshold,
            "e_value": self.e_value,
            "max_e_value": self._max_e_value,
            "drift_alarm": self.drift_alarm,
            "current_alarm": self.current_alarm,
            "n_observations": self._n_observations,
            "epoch": self._epoch,
            "w_upper": self._w_upper,
            "w_lower": self._w_lower,
            "lambda_upper": self._lambda_upper,
            "lambda_lower": self._lambda_lower,
            "a_upper": self._a_upper,
            "a_lower": self._a_lower,
            "running_mean": self._mean,
            "running_variance": var_hat,
        }
