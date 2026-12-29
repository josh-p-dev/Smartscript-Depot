"""Distribution-free conformal prediction, E-value drift monitoring, and receipt signing."""

from __future__ import annotations

from smartscript_depot.calibration.conformal import (
    DEFAULT_DTACI_GAMMAS,
    Decision,
    DtACICalibrator,
    OnlineAdaptiveConformalCalibrator,
    PredictionSetResult,
    SplitConformalCalibrator,
    binary_nonconformity_score,
    conformal_quantile,
    decision_from_binary_set,
    multiclass_nonconformity_score,
)
from smartscript_depot.calibration.drift_gate import ConformalGateComb
from smartscript_depot.calibration.evalue import (
    BettingStrategy,
    DriftSide,
    EValueDriftMonitor,
    EValueStepResult,
)
from smartscript_depot.calibration.receipts import (
    CONFORMAL_RECEIPT_SCHEMA_VERSION,
    ConformalGateReceiptV1,
    compute_conformal_receipt_digest,
)

__all__ = [
    "CONFORMAL_RECEIPT_SCHEMA_VERSION",
    "DEFAULT_DTACI_GAMMAS",
    "BettingStrategy",
    "ConformalGateComb",
    "ConformalGateReceiptV1",
    "Decision",
    "DriftSide",
    "DtACICalibrator",
    "EValueDriftMonitor",
    "EValueStepResult",
    "OnlineAdaptiveConformalCalibrator",
    "PredictionSetResult",
    "SplitConformalCalibrator",
    "binary_nonconformity_score",
    "compute_conformal_receipt_digest",
    "conformal_quantile",
    "decision_from_binary_set",
    "multiclass_nonconformity_score",
]
