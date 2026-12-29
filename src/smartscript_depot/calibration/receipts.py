from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "CONFORMAL_RECEIPT_SCHEMA_VERSION",
    "ConformalGateReceiptV1",
    "compute_conformal_receipt_digest",
]

CONFORMAL_RECEIPT_SCHEMA_VERSION = "conformal_gate_receipt.v1"

_VALID_DECISIONS = ("ACT", "ESCALATE", "HOLD")


def compute_conformal_receipt_digest(payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a conformal receipt payload."""
    filtered = {k: v for k, v in payload.items() if k != "sha256_digest"}
    canonical = json.dumps(
        filtered,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ConformalGateReceiptV1:
    """Tamper-evident receipt for a conformal gate decision."""

    decision: Literal["ACT", "ESCALATE", "HOLD"]
    prediction_set: tuple[Any, ...]
    alpha_target: float
    alpha_t: float
    quantile_q_hat: float
    e_value: float
    max_e_value: float
    drift_alarm: bool
    empirical_coverage: float
    n_observations: int
    provenance: str
    p_hat: float | None = None
    e_value_threshold: float = 20.0
    epoch: int = 0
    n_decisions: int = 0
    unlabeled_streak: int = 0
    unlabeled_abstain: bool = False
    abstain_reason: str = ""
    schema_version: str = CONFORMAL_RECEIPT_SCHEMA_VERSION
    timestamp_utc: str = ""
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if self.decision not in _VALID_DECISIONS:
            raise ValueError(
                f"Invalid decision {self.decision!r}; expected one of {_VALID_DECISIONS}"
            )
        if isinstance(self.prediction_set, (set, frozenset)):
            object.__setattr__(
                self,
                "prediction_set",
                tuple(sorted(self.prediction_set, key=str)),
            )
        elif not isinstance(self.prediction_set, tuple):
            object.__setattr__(self, "prediction_set", tuple(self.prediction_set))

        if not self.sha256_digest:
            digest = compute_conformal_receipt_digest(self.to_dict())
            object.__setattr__(self, "sha256_digest", digest)

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "decision": self.decision,
            "prediction_set": list(self.prediction_set),
            "alpha_target": self.alpha_target,
            "alpha_t": self.alpha_t,
            "quantile_q_hat": self.quantile_q_hat,
            "e_value": self.e_value,
            "max_e_value": self.max_e_value,
            "drift_alarm": self.drift_alarm,
            "empirical_coverage": self.empirical_coverage,
            "n_observations": self.n_observations,
            "provenance": self.provenance,
            "p_hat": self.p_hat,
            "e_value_threshold": self.e_value_threshold,
            "epoch": self.epoch,
            "n_decisions": self.n_decisions,
            "unlabeled_streak": self.unlabeled_streak,
            "unlabeled_abstain": self.unlabeled_abstain,
            "abstain_reason": self.abstain_reason,
            "schema_version": self.schema_version,
            "timestamp_utc": self.timestamp_utc,
            "sha256_digest": self.sha256_digest,
        }

    def verify_digest(self) -> bool:
        """Verify that sha256_digest matches the canonical payload digest."""
        return bool(self.sha256_digest) and hmac.compare_digest(
            compute_conformal_receipt_digest(self.to_dict()),
            self.sha256_digest,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConformalGateReceiptV1:
        """Reconstruct a receipt from a mapping, preserving sha256_digest if supplied."""
        raw_prediction_set = data["prediction_set"]
        if isinstance(raw_prediction_set, (set, frozenset)):
            prediction_set: tuple[Any, ...] = tuple(
                sorted(raw_prediction_set, key=str)
            )
        else:
            prediction_set = tuple(raw_prediction_set)
        return cls(
            decision=data["decision"],
            prediction_set=prediction_set,
            alpha_target=float(data["alpha_target"]),
            alpha_t=float(data["alpha_t"]),
            quantile_q_hat=float(data["quantile_q_hat"]),
            e_value=float(data["e_value"]),
            max_e_value=float(data["max_e_value"]),
            drift_alarm=bool(data["drift_alarm"]),
            empirical_coverage=float(data["empirical_coverage"]),
            n_observations=int(data["n_observations"]),
            provenance=str(data["provenance"]),
            p_hat=None if data.get("p_hat") is None else float(data["p_hat"]),
            e_value_threshold=float(data.get("e_value_threshold", 20.0)),
            epoch=int(data.get("epoch", 0)),
            n_decisions=int(data.get("n_decisions", 0)),
            unlabeled_streak=int(data.get("unlabeled_streak", 0)),
            unlabeled_abstain=bool(data.get("unlabeled_abstain", False)),
            abstain_reason=str(data.get("abstain_reason", "")),
            schema_version=str(
                data.get("schema_version", CONFORMAL_RECEIPT_SCHEMA_VERSION)
            ),
            timestamp_utc=str(data.get("timestamp_utc", "")),
            sha256_digest=str(data.get("sha256_digest", "")),
        )
