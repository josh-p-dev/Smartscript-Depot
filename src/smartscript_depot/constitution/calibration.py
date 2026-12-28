"""Paired-label calibration ledger and conformal routing gate."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CalibrationOutcome:
    """Single paired probability prediction and binary ground-truth label."""

    p_hat: float
    y_true: int


@dataclass
class PairedLabelCalibrationLedger:
    """Stores paired (p_hat, y_true) outcomes and computes Brier score and ECE."""

    outcomes: list[CalibrationOutcome] = field(default_factory=list)

    def record(self, p_hat: float, y_true: int) -> None:
        """Record a calibrated probability prediction and binary outcome."""
        prob = float(p_hat)
        if not 0.0 <= prob <= 1.0:
            raise ValueError(f"p_hat must be in [0.0, 1.0], got {p_hat!r}")
        if y_true not in (0, 1):
            raise ValueError(f"y_true must be 0 or 1, got {y_true!r}")
        self.outcomes.append(CalibrationOutcome(p_hat=prob, y_true=int(y_true)))

    def __len__(self) -> int:
        return len(self.outcomes)

    def brier_score(self) -> float:
        """Return mean squared probability error (0.0 when empty)."""
        if not self.outcomes:
            return 0.0
        total = sum((outcome.p_hat - outcome.y_true) ** 2 for outcome in self.outcomes)
        return total / len(self.outcomes)

    def ece(self, n_bins: int = 10) -> float:
        """Return Expected Calibration Error across equal-width bins in [0, 1]."""
        if n_bins < 1:
            raise ValueError(f"n_bins must be >= 1, got {n_bins!r}")
        if not self.outcomes:
            return 0.0

        bins: list[list[CalibrationOutcome]] = [[] for _ in range(n_bins)]
        for outcome in self.outcomes:
            idx = min(int(outcome.p_hat * n_bins), n_bins - 1)
            bins[idx].append(outcome)

        total_n = len(self.outcomes)
        error = 0.0
        for bucket in bins:
            if not bucket:
                continue
            avg_conf = sum(o.p_hat for o in bucket) / len(bucket)
            avg_acc = sum(o.y_true for o in bucket) / len(bucket)
            error += (len(bucket) / total_n) * abs(avg_conf - avg_acc)
        return error

    @classmethod
    def from_pairs(cls, pairs: Iterable[tuple[float, int]]) -> PairedLabelCalibrationLedger:
        """Convenience constructor from an iterable of (p_hat, y_true) tuples."""
        ledger = cls()
        for p_hat, y_true in pairs:
            ledger.record(p_hat, y_true)
        return ledger


class ConformalGate:
    """Adaptive routing gate that widens its abstention band when calibration drifts."""

    def __init__(
        self,
        ledger: PairedLabelCalibrationLedger | None = None,
        *,
        act_threshold: float = 0.80,
        hold_threshold: float = 0.40,
        max_ece: float = 0.08,
        max_brier: float = 0.18,
        min_samples: int = 10,
        widened_act_threshold: float = 0.95,
        widened_hold_threshold: float = 0.15,
    ) -> None:
        self.ledger = ledger
        self.act_threshold = float(act_threshold)
        self.hold_threshold = float(hold_threshold)
        self.max_ece = float(max_ece)
        self.max_brier = float(max_brier)
        self.min_samples = int(min_samples)
        self.widened_act_threshold = float(widened_act_threshold)
        self.widened_hold_threshold = float(widened_hold_threshold)

    def effective_thresholds(self) -> tuple[float, float]:
        """Return (act_threshold, hold_threshold), widened if calibration exceeds limits."""
        if (
            self.ledger is not None
            and len(self.ledger) >= self.min_samples
            and (self.ledger.ece() > self.max_ece or self.ledger.brier_score() > self.max_brier)
        ):
            return (self.widened_act_threshold, self.widened_hold_threshold)
        return (self.act_threshold, self.hold_threshold)

    def route(self, p_hat: float) -> str:
        """Route a probability score to ALIGNED, VIOLATION, or ESCALATE_TO_CURIOUS_S2."""
        prob = float(p_hat)
        if not 0.0 <= prob <= 1.0:
            raise ValueError(f"p_hat must be in [0.0, 1.0], got {p_hat!r}")
        act_t, hold_t = self.effective_thresholds()
        if prob >= act_t:
            return "ALIGNED"
        if prob <= hold_t:
            return "VIOLATION"
        return "ESCALATE_TO_CURIOUS_S2"


__all__ = [
    "CalibrationOutcome",
    "ConformalGate",
    "PairedLabelCalibrationLedger",
]
