"""Conformal + E-value drift-monitored algebraic gate combinator.

Composes Online Adaptive Conformal Inference (ACI) with anytime-valid E-value
drift monitoring and a paired-label calibration ledger into a fail-closed
``Comb`` primitive that emits deterministic, SHA-256-signed
``ConformalGateReceiptV1`` receipts.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal

from smartscript_depot.calibration.conformal import (
    Decision,
    DtACICalibrator,
    OnlineAdaptiveConformalCalibrator,
)
from smartscript_depot.calibration.evalue import EValueDriftMonitor
from smartscript_depot.calibration.receipts import ConformalGateReceiptV1
from smartscript_depot.constitution.calibration import PairedLabelCalibrationLedger
from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _call_with_optional_ctx,
    _merge_evidence,
    _record_trace,
)

__all__ = ["ConformalGateComb"]

_VALID_ADAPTIVE_MODES: frozenset[str] = frozenset({"aci", "dtaci"})
_VALID_DRIFT_MODES: frozenset[str] = frozenset({"miscoverage", "brier"})
_VALID_ON_DRIFT: frozenset[str] = frozenset({"ESCALATE", "HOLD"})
_PROBABILITY_KEYS: tuple[str, ...] = ("probability", "p_hat", "score", "noul")
_DEFAULT_GATE_META = MaturityMeta(stage=1, provenance="s1_gate")


def _extract_probability(raw: Any) -> float:
    """Extract a finite probability in [0.0, 1.0] from a scalar, result, or mapping."""
    if isinstance(raw, AlgebraicResult):
        return _extract_probability(raw.value)

    if isinstance(raw, bool):
        return 1.0 if raw else 0.0

    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError(f"probability must be finite, got {raw!r}")
        if val < 0.0 or val > 1.0:
            raise ValueError(f"probability must be in [0.0, 1.0], got {val!r}")
        return val

    if isinstance(raw, Mapping):
        for key in _PROBABILITY_KEYS:
            if key in raw and raw[key] is not None:
                return _extract_probability(raw[key])

        answers = raw.get("answers")
        if isinstance(answers, Mapping) and "q0" in answers and answers["q0"] is not None:
            return _extract_probability(answers["q0"])

        if "q0" in raw and raw["q0"] is not None:
            return _extract_probability(raw["q0"])

        if "raw" in raw and raw["raw"] is not None:
            return _extract_probability(raw["raw"])

    raise ValueError(f"Cannot extract probability in [0.0, 1.0] from {type(raw).__name__}")


class ConformalGateComb(Comb[Any, dict[str, Any]]):
    """Fail-closed conformal decision gate with anytime-valid E-value drift alarm."""

    def __init__(
        self,
        judge: Comb[Any, Any] | Callable[..., Any] | None = None,
        *,
        alpha: float = 0.10,
        gamma: float = 0.05,
        adaptive_mode: Literal["aci", "dtaci"] = "aci",
        window_size: int = 200,
        min_calibration: int = 5,
        drift_alpha: float = 0.05,
        drift_mu_0: float | None = None,
        drift_mode: Literal["miscoverage", "brier"] = "miscoverage",
        drift_side: Literal["upper", "two_sided"] = "upper",
        drift_strategy: Literal["ons", "plugin"] = "ons",
        on_drift: Literal["ESCALATE", "HOLD"] = "ESCALATE",
        max_unlabeled_streak: int | None = None,
        min_label_coverage_ratio: float | None = None,
        min_decisions_for_label_guard: int = 10,
        calibrator: OnlineAdaptiveConformalCalibrator | DtACICalibrator | None = None,
        drift_monitor: EValueDriftMonitor | None = None,
        ledger: PairedLabelCalibrationLedger | None = None,
        initial_scores: Sequence[float] | None = None,
        op: str = "conformal_gate",
        meta: MaturityMeta = _DEFAULT_GATE_META,
    ) -> None:
        if adaptive_mode not in _VALID_ADAPTIVE_MODES:
            raise ValueError(
                f"adaptive_mode must be one of {sorted(_VALID_ADAPTIVE_MODES)}, got {adaptive_mode!r}"
            )
        if drift_mode not in _VALID_DRIFT_MODES:
            raise ValueError(f"drift_mode must be one of {sorted(_VALID_DRIFT_MODES)}, got {drift_mode!r}")
        if on_drift not in _VALID_ON_DRIFT:
            raise ValueError(f"on_drift must be one of {sorted(_VALID_ON_DRIFT)}, got {on_drift!r}")

        if max_unlabeled_streak is not None and (
            isinstance(max_unlabeled_streak, bool)
            or not isinstance(max_unlabeled_streak, int)
            or max_unlabeled_streak < 1
        ):
            raise ValueError(
                f"max_unlabeled_streak must be an int >= 1 or None, got {max_unlabeled_streak!r}"
            )

        if min_label_coverage_ratio is not None:
            if (
                isinstance(min_label_coverage_ratio, bool)
                or not isinstance(min_label_coverage_ratio, (int, float))
                or not math.isfinite(float(min_label_coverage_ratio))
                or float(min_label_coverage_ratio) <= 0.0
                or float(min_label_coverage_ratio) > 1.0
            ):
                raise ValueError(
                    "min_label_coverage_ratio must be a finite float in (0.0, 1.0] or None, "
                    f"got {min_label_coverage_ratio!r}"
                )
            min_label_coverage_ratio = float(min_label_coverage_ratio)

        if (
            isinstance(min_decisions_for_label_guard, bool)
            or not isinstance(min_decisions_for_label_guard, int)
            or min_decisions_for_label_guard < 1
        ):
            raise ValueError(
                "min_decisions_for_label_guard must be an int >= 1, "
                f"got {min_decisions_for_label_guard!r}"
            )

        resolved_mu_0 = (
            (alpha if drift_mode == "miscoverage" else 0.10)
            if drift_mu_0 is None
            else drift_mu_0
        )

        self.judge = judge
        self.adaptive_mode: Literal["aci", "dtaci"] = adaptive_mode
        self.drift_mode: Literal["miscoverage", "brier"] = drift_mode
        self.on_drift: Literal["ESCALATE", "HOLD"] = on_drift
        self.max_unlabeled_streak: int | None = max_unlabeled_streak
        self.min_label_coverage_ratio: float | None = min_label_coverage_ratio
        self.min_decisions_for_label_guard: int = min_decisions_for_label_guard
        self.n_decisions: int = 0
        self.unlabeled_streak: int = 0

        if calibrator is not None:
            self.calibrator: OnlineAdaptiveConformalCalibrator | DtACICalibrator = calibrator
        elif adaptive_mode == "dtaci":
            self.calibrator = DtACICalibrator(
                alpha=alpha,
                window_size=window_size,
                min_calibration=min_calibration,
                initial_scores=initial_scores,
            )
        else:
            self.calibrator = OnlineAdaptiveConformalCalibrator(
                alpha=alpha,
                gamma=gamma,
                window_size=window_size,
                min_calibration=min_calibration,
                initial_scores=initial_scores,
            )
        self.drift_monitor: EValueDriftMonitor = (
            drift_monitor
            if drift_monitor is not None
            else EValueDriftMonitor(
                mu_0=resolved_mu_0,
                alpha=drift_alpha,
                side=drift_side,
                strategy=drift_strategy,
            )
        )
        self.ledger: PairedLabelCalibrationLedger = (
            ledger if ledger is not None else PairedLabelCalibrationLedger()
        )
        self.last_receipt: ConformalGateReceiptV1 | None = None

        super().__init__(self._execute, op=op, meta=meta)

    @property
    def label_coverage_ratio(self) -> float:
        """Ratio of labeled observations to total decisions (1.0 before any decisions)."""
        return self.calibrator.n_observations / self.n_decisions if self.n_decisions > 0 else 1.0

    def _fail_closed(
        self,
        ctx: ExecContext,
        *,
        unavailable: bool,
        error: str,
        t0: float,
        evidence_refs: tuple[str, ...] = (),
        cost_usd: float = 0.0,
    ) -> AlgebraicResult[dict[str, Any]]:
        decision: Decision = "ESCALATE"
        prediction_set: tuple[int, ...] = (0, 1)
        verdict = "INTELLIGENCE_UNAVAILABLE" if unavailable else "VIOLATION"

        receipt = ConformalGateReceiptV1(
            decision=decision,
            prediction_set=prediction_set,
            alpha_target=self.calibrator.target_alpha,
            alpha_t=self.calibrator.alpha_t,
            quantile_q_hat=self.calibrator.q_hat,
            e_value=self.drift_monitor.e_value,
            max_e_value=self.drift_monitor.max_e_value,
            drift_alarm=self.drift_monitor.drift_alarm,
            empirical_coverage=self.calibrator.empirical_coverage,
            n_observations=self.calibrator.n_observations,
            provenance="intelligence_unavailable",
            p_hat=None,
            e_value_threshold=self.drift_monitor.threshold,
            epoch=self.drift_monitor.epoch,
            n_decisions=self.n_decisions,
            unlabeled_streak=self.unlabeled_streak,
            unlabeled_abstain=False,
            abstain_reason="",
        )
        self.last_receipt = receipt

        merged_refs = _merge_evidence(
            evidence_refs,
            (f"conformal_receipt:{receipt.sha256_digest[:16]}",) if receipt.sha256_digest else (),
        )
        result = AlgebraicResult(
            value={
                "decision": decision,
                "p_hat": None,
                "prediction_set": list(receipt.prediction_set),
                "drift_alarm": receipt.drift_alarm,
                "e_value": receipt.e_value,
                "max_e_value": receipt.max_e_value,
                "alpha_t": receipt.alpha_t,
                "quantile_q_hat": receipt.quantile_q_hat,
                "unlabeled_abstain": False,
                "abstain_reason": "",
                "n_decisions": self.n_decisions,
                "unlabeled_streak": self.unlabeled_streak,
                "label_coverage_ratio": self.label_coverage_ratio,
                "receipt": receipt.to_dict(),
            },
            ok=False,
            provenance="intelligence_unavailable",
            verdict=verdict,
            evidence_refs=merged_refs,
            cost_usd=cost_usd,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            error=error,
            meta=self.meta,
        )
        _record_trace(ctx, self.op, result)
        return result

    def _execute(self, inp: Any, ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
        t0 = time.perf_counter()
        evidence_refs: tuple[str, ...] = ()
        cost_usd: float = 0.0

        if self.judge is not None:
            try:
                if isinstance(self.judge, Comb):
                    raw_out = self.judge(inp, ctx)
                else:
                    raw_out = _call_with_optional_ctx(self.judge, inp, ctx)
            except Exception as exc:  # noqa: BLE001
                return self._fail_closed(
                    ctx,
                    unavailable=True,
                    error=f"judge raised {type(exc).__name__}: {exc}",
                    t0=t0,
                )
        else:
            raw_out = inp

        if isinstance(raw_out, AlgebraicResult):
            evidence_refs = raw_out.evidence_refs
            cost_usd = raw_out.cost_usd
            if raw_out.verdict == "INTELLIGENCE_UNAVAILABLE":
                return self._fail_closed(
                    ctx,
                    unavailable=True,
                    error=raw_out.error or "judge returned INTELLIGENCE_UNAVAILABLE",
                    t0=t0,
                    evidence_refs=evidence_refs,
                    cost_usd=cost_usd,
                )
            if not raw_out.ok:
                return self._fail_closed(
                    ctx,
                    unavailable=False,
                    error=raw_out.error or f"judge failed with verdict {raw_out.verdict}",
                    t0=t0,
                    evidence_refs=evidence_refs,
                    cost_usd=cost_usd,
                )
            payload: Any = raw_out.value
        else:
            payload = raw_out

        if isinstance(payload, Mapping) and (
            payload.get("status") == "INTELLIGENCE_UNAVAILABLE"
            or payload.get("verdict") == "INTELLIGENCE_UNAVAILABLE"
        ):
            return self._fail_closed(
                ctx,
                unavailable=True,
                error=str(payload.get("error") or "INTELLIGENCE_UNAVAILABLE"),
                t0=t0,
                evidence_refs=evidence_refs,
                cost_usd=cost_usd,
            )

        try:
            p_hat = _extract_probability(payload)
        except ValueError as exc:
            return self._fail_closed(
                ctx,
                unavailable=False,
                error=str(exc),
                t0=t0,
                evidence_refs=evidence_refs,
                cost_usd=cost_usd,
            )

        self.n_decisions += 1
        self.unlabeled_streak += 1

        streak_tripped = (
            self.max_unlabeled_streak is not None
            and self.unlabeled_streak > self.max_unlabeled_streak
        )
        ratio_tripped = (
            self.min_label_coverage_ratio is not None
            and self.n_decisions >= self.min_decisions_for_label_guard
            and self.label_coverage_ratio < self.min_label_coverage_ratio
        )
        unlabeled_abstain = streak_tripped or ratio_tripped
        abstain_reason = "UNLABELED_ABSTAIN" if unlabeled_abstain else ""

        pred = self.calibrator.decide(p_hat)
        decision: Decision = pred.decision
        prediction_set: tuple[int, ...] = tuple(sorted(int(x) for x in pred.prediction_set))

        if self.drift_monitor.drift_alarm and decision == "ACT":
            decision = self.on_drift
            if self.on_drift == "ESCALATE":
                prediction_set = (0, 1)

        if unlabeled_abstain:
            decision = "ESCALATE"
            prediction_set = (0, 1)
            verdict = "ESCALATE_TO_CURIOUS_S2"
            ok = True
        elif decision == "ACT":
            verdict = "ALIGNED"
            ok = True
        elif decision == "ESCALATE":
            verdict = "ESCALATE_TO_CURIOUS_S2"
            ok = True
        else:
            verdict = "VIOLATION"
            ok = False

        receipt = ConformalGateReceiptV1(
            decision=decision,
            prediction_set=prediction_set,
            alpha_target=self.calibrator.target_alpha,
            alpha_t=pred.alpha_effective,
            quantile_q_hat=pred.q_hat,
            e_value=self.drift_monitor.e_value,
            max_e_value=self.drift_monitor.max_e_value,
            drift_alarm=self.drift_monitor.drift_alarm,
            empirical_coverage=self.calibrator.empirical_coverage,
            n_observations=self.calibrator.n_observations,
            provenance=self.meta.provenance,
            p_hat=p_hat,
            e_value_threshold=self.drift_monitor.threshold,
            epoch=self.drift_monitor.epoch,
            n_decisions=self.n_decisions,
            unlabeled_streak=self.unlabeled_streak,
            unlabeled_abstain=unlabeled_abstain,
            abstain_reason=abstain_reason,
        )
        self.last_receipt = receipt

        merged_refs = _merge_evidence(
            evidence_refs,
            (f"conformal_receipt:{receipt.sha256_digest[:16]}",) if receipt.sha256_digest else (),
        )
        result = AlgebraicResult(
            value={
                "decision": decision,
                "p_hat": p_hat,
                "prediction_set": list(receipt.prediction_set),
                "drift_alarm": receipt.drift_alarm,
                "e_value": receipt.e_value,
                "max_e_value": receipt.max_e_value,
                "alpha_t": receipt.alpha_t,
                "quantile_q_hat": receipt.quantile_q_hat,
                "unlabeled_abstain": unlabeled_abstain,
                "abstain_reason": abstain_reason,
                "n_decisions": self.n_decisions,
                "unlabeled_streak": self.unlabeled_streak,
                "label_coverage_ratio": self.label_coverage_ratio,
                "receipt": receipt.to_dict(),
            },
            ok=ok,
            provenance=self.meta.provenance,
            verdict=verdict,
            evidence_refs=merged_refs,
            cost_usd=cost_usd,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            meta=self.meta,
        )
        _record_trace(ctx, self.op, result)
        return result

    def observe_outcome(self, p_hat: float, y_true: int) -> dict[str, Any]:
        """Record a ground-truth outcome and update ledger, calibrator, and drift monitor."""
        self.ledger.record(p_hat, y_true)
        cal_step = self.calibrator.update(p_hat, y_true)
        if self.drift_mode == "miscoverage":
            drift_step = self.drift_monitor.update(cal_step["err_t"])
        else:
            drift_step = self.drift_monitor.update_brier(p_hat, y_true)
        self.unlabeled_streak = 0

        return {
            "covered": cal_step["covered"],
            "err_t": cal_step["err_t"],
            "alpha_t": cal_step["alpha_t"],
            "q_hat": self.calibrator.q_hat,
            "e_value": drift_step.e_value,
            "max_e_value": drift_step.max_e_value,
            "drift_alarm": drift_step.drift_alarm,
            "empirical_coverage": cal_step["empirical_coverage"],
            "brier_score": self.ledger.brier_score(),
            "ece": self.ledger.ece(),
            "n_observations": cal_step["n_observations"],
            "n_decisions": self.n_decisions,
            "unlabeled_streak": self.unlabeled_streak,
            "label_coverage_ratio": self.label_coverage_ratio,
        }

    def reset_after_recalibration(
        self,
        *,
        initial_scores: Sequence[float] | None = None,
        new_mu_0: float | None = None,
    ) -> int:
        """Reset calibrator and drift monitor after recalibration; return the new epoch."""
        self.calibrator.reset(keep_scores=False)
        if initial_scores is not None:
            if isinstance(self.calibrator, DtACICalibrator):
                self.calibrator = DtACICalibrator(
                    alpha=self.calibrator.target_alpha,
                    gammas=self.calibrator.gammas,
                    eta=self.calibrator.eta,
                    sigma=self.calibrator.sigma,
                    window_size=self.calibrator.window_size,
                    min_calibration=self.calibrator.min_calibration,
                    initial_scores=initial_scores,
                )
            else:
                self.calibrator = OnlineAdaptiveConformalCalibrator(
                    alpha=self.calibrator.target_alpha,
                    gamma=self.calibrator.gamma,
                    window_size=self.calibrator.window_size,
                    min_calibration=self.calibrator.min_calibration,
                    initial_scores=initial_scores,
                )
        self.n_decisions = 0
        self.unlabeled_streak = 0
        new_epoch = self.drift_monitor.reset_after_recalibration(new_mu_0=new_mu_0)
        return int(new_epoch)
