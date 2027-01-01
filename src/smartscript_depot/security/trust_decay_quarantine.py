"""Multi-org pack trust-score decay and quarantine policy engine.

Pure Python 3.11+ stdlib implementation providing deterministic, fail-closed
exponential half-life decay over pack audit freshness, optional attestation age,
and incident penalties.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "QuarantineVerdict",
    "TrustSignalRecord",
    "evaluate_trust_decay_quarantine",
]

_SECONDS_PER_DAY = 86400.0
_STATUS_ACTIVE = "active"
_STATUS_QUARANTINED = "quarantined"


@dataclass(frozen=True)
class TrustSignalRecord:
    """Input trust signal metadata for a single pack within an organization."""

    pack_id: str
    org_id: str
    base_trust_score: float
    last_audited_at: str | datetime
    attestation_issued_at: str | datetime | None = None
    incident_penalty: float = 0.0
    severe_incident: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "org_id": self.org_id,
            "base_trust_score": self.base_trust_score,
            "last_audited_at": (
                self.last_audited_at.isoformat()
                if isinstance(self.last_audited_at, datetime)
                else self.last_audited_at
            ),
            "attestation_issued_at": (
                self.attestation_issued_at.isoformat()
                if isinstance(self.attestation_issued_at, datetime)
                else self.attestation_issued_at
            ),
            "incident_penalty": self.incident_penalty,
            "severe_incident": self.severe_incident,
        }


@dataclass(frozen=True)
class QuarantineVerdict:
    """Deterministic verdict from evaluating pack trust decay and quarantine rules."""

    pack_id: str
    org_id: str
    quarantined: bool
    status: str
    decayed_score: float
    threshold: float
    reason: str
    audit_age_days: float | None = None
    attestation_age_days: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "org_id": self.org_id,
            "quarantined": self.quarantined,
            "status": self.status,
            "decayed_score": self.decayed_score,
            "threshold": self.threshold,
            "reason": self.reason,
            "audit_age_days": self.audit_age_days,
            "attestation_age_days": self.attestation_age_days,
        }


def _quarantined_verdict(
    *,
    pack_id: str,
    org_id: str,
    threshold: float,
    reason: str,
    decayed_score: float = 0.0,
    audit_age_days: float | None = None,
    attestation_age_days: float | None = None,
) -> QuarantineVerdict:
    return QuarantineVerdict(
        pack_id=pack_id,
        org_id=org_id,
        quarantined=True,
        status=_STATUS_QUARANTINED,
        decayed_score=decayed_score,
        threshold=threshold,
        reason=reason,
        audit_age_days=audit_age_days,
        attestation_age_days=attestation_age_days,
    )


def _is_valid_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _parse_utc_timestamp(raw: str | datetime, field_name: str) -> tuple[datetime | None, str | None]:
    if isinstance(raw, datetime):
        parsed = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, f"Empty {field_name} timestamp"
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None, f"Malformed {field_name} timestamp: {raw!r}"
    else:
        return None, f"Invalid {field_name} timestamp type: {type(raw).__name__}"

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None, f"Timezone-naive {field_name} timestamp is not allowed"
    return parsed.astimezone(UTC), None


def _validate_parameters(
    *,
    half_life_days: float,
    attestation_half_life_days: float | None,
    quarantine_threshold: float,
) -> str | None:
    if not _is_valid_finite_number(quarantine_threshold) or not (0.0 <= float(quarantine_threshold) <= 1.0):
        return f"Invalid quarantine_threshold: {quarantine_threshold!r} (must be finite in [0.0, 1.0])"
    if not _is_valid_finite_number(half_life_days) or float(half_life_days) <= 0.0:
        return f"Invalid half_life_days: {half_life_days!r} (must be finite and > 0.0)"
    if attestation_half_life_days is not None and (
        not _is_valid_finite_number(attestation_half_life_days)
        or float(attestation_half_life_days) <= 0.0
    ):
        return (
            f"Invalid attestation_half_life_days: {attestation_half_life_days!r} "
            "(must be finite and > 0.0)"
        )
    return None


def _validate_record_fields(record: TrustSignalRecord) -> str | None:
    if not isinstance(record.pack_id, str) or not record.pack_id.strip():
        return "Missing or empty pack_id"
    if not isinstance(record.org_id, str) or not record.org_id.strip():
        return "Missing or empty org_id"
    if not _is_valid_finite_number(record.base_trust_score) or not (
        0.0 <= float(record.base_trust_score) <= 1.0
    ):
        return (
            f"Invalid base_trust_score: {record.base_trust_score!r} "
            "(must be finite in [0.0, 1.0])"
        )
    if not _is_valid_finite_number(record.incident_penalty) or float(record.incident_penalty) < 0.0:
        return (
            f"Invalid incident_penalty: {record.incident_penalty!r} "
            "(must be finite and >= 0.0)"
        )
    return None


def evaluate_trust_decay_quarantine(
    record: TrustSignalRecord,
    *,
    now: datetime | str | None = None,
    half_life_days: float = 30.0,
    attestation_half_life_days: float | None = None,
    quarantine_threshold: float = 0.5,
) -> QuarantineVerdict:
    """Evaluate pack trust-score decay and transition stale or risky packs to quarantine."""
    pack_id = record.pack_id.strip() if isinstance(record.pack_id, str) else ""
    org_id = record.org_id.strip() if isinstance(record.org_id, str) else ""
    safe_threshold = (
        float(quarantine_threshold)
        if _is_valid_finite_number(quarantine_threshold) and 0.0 <= float(quarantine_threshold) <= 1.0
        else 1.0
    )

    param_error = _validate_parameters(
        half_life_days=half_life_days,
        attestation_half_life_days=attestation_half_life_days,
        quarantine_threshold=quarantine_threshold,
    )
    if param_error is not None:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            reason=param_error,
        )

    record_error = _validate_record_fields(record)
    if record_error is not None:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            reason=record_error,
        )

    if record.severe_incident:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            reason="Severe security incident reported; pack quarantined fail-closed",
        )

    if now is None:
        now_dt = datetime.now(UTC)
    else:
        now_dt, now_err = _parse_utc_timestamp(now, "now")
        if now_err is not None or now_dt is None:
            return _quarantined_verdict(
                pack_id=pack_id,
                org_id=org_id,
                threshold=safe_threshold,
                reason=now_err or "Invalid now timestamp",
            )

    audited_dt, audit_err = _parse_utc_timestamp(record.last_audited_at, "last_audited_at")
    if audit_err is not None or audited_dt is None:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            reason=audit_err or "Invalid last_audited_at timestamp",
        )
    if audited_dt > now_dt:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            reason="Future last_audited_at timestamp is not allowed",
        )

    audit_age_days = (now_dt - audited_dt).total_seconds() / _SECONDS_PER_DAY
    decayed_score = float(record.base_trust_score) * (0.5 ** (audit_age_days / float(half_life_days)))

    attestation_age_days: float | None = None
    if record.attestation_issued_at is not None:
        att_dt, att_err = _parse_utc_timestamp(
            record.attestation_issued_at,
            "attestation_issued_at",
        )
        if att_err is not None or att_dt is None:
            return _quarantined_verdict(
                pack_id=pack_id,
                org_id=org_id,
                threshold=safe_threshold,
                reason=att_err or "Invalid attestation_issued_at timestamp",
                audit_age_days=audit_age_days,
            )
        if att_dt > now_dt:
            return _quarantined_verdict(
                pack_id=pack_id,
                org_id=org_id,
                threshold=safe_threshold,
                reason="Future attestation_issued_at timestamp is not allowed",
                audit_age_days=audit_age_days,
            )
        attestation_age_days = (now_dt - att_dt).total_seconds() / _SECONDS_PER_DAY
        att_hl = (
            float(attestation_half_life_days)
            if attestation_half_life_days is not None
            else float(half_life_days)
        )
        decayed_score *= 0.5 ** (attestation_age_days / att_hl)

    decayed_score = max(0.0, decayed_score - float(record.incident_penalty))

    if decayed_score < safe_threshold:
        return _quarantined_verdict(
            pack_id=pack_id,
            org_id=org_id,
            threshold=safe_threshold,
            decayed_score=decayed_score,
            audit_age_days=audit_age_days,
            attestation_age_days=attestation_age_days,
            reason=(
                f"Decayed trust score {decayed_score:.4f} is below quarantine threshold "
                f"{safe_threshold:.4f}"
            ),
        )

    return QuarantineVerdict(
        pack_id=pack_id,
        org_id=org_id,
        quarantined=False,
        status=_STATUS_ACTIVE,
        decayed_score=decayed_score,
        threshold=safe_threshold,
        reason=(
            f"Decayed trust score {decayed_score:.4f} meets quarantine threshold "
            f"{safe_threshold:.4f}"
        ),
        audit_age_days=audit_age_days,
        attestation_age_days=attestation_age_days,
    )
