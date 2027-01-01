"""Offline PQC key-rotation grace-window and revocation-overlap gate.

Pure Python 3.11+ stdlib module (zero third-party runtime dependencies) that
verifies overlapping post-quantum (``ML-DSA-87`` / ``SLH-DSA*`` + ``SHA-384``)
key-rotation grace windows and enforces instant fail-closed revocation
precedence even inside an active grace period.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

GRACE_WINDOW_SCHEMA_VERSION = "depot.pqc.grace_window.v1"
_RECEIPT_DOMAIN = b"smartscript-depot:key-rotation-grace-gate:v1:"
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_SHA384_HEX_LEN = 96

# Reason codes (stable public contract)
REASON_NEW_KEY_ACCEPTED = "new_key_accepted"
REASON_OLD_KEY_ACCEPTED_IN_GRACE = "old_key_accepted_in_grace_window"
REASON_REVOKED_OVERRIDES_GRACE = "revoked_key_overrides_grace_window"
REASON_KEY_REVOKED = "key_revoked"
REASON_KRL_MALFORMED = "krl_unreadable_or_malformed"
REASON_GRACE_EXPIRED = "grace_window_expired"
REASON_GRACE_NOT_YET_ACTIVE = "grace_window_not_yet_active"
REASON_NON_PQC_ALG = "non_pqc_algorithm_rejected"
REASON_ALG_MISMATCH = "algorithm_mismatch"
REASON_INVALID_KEY_ID = "invalid_key_id"
REASON_UNKNOWN_KEY_ID = "unknown_key_id"
REASON_MALFORMED_TIMESTAMP = "malformed_timestamp"
REASON_INVERTED_GRACE_WINDOW = "inverted_grace_window"
REASON_INVALID_GRACE_WINDOW = "invalid_grace_window"
REASON_INVALID_EPOCH_TRANSITION = "invalid_epoch_transition"
REASON_PUBLIC_KEY_DIGEST_MISMATCH = "public_key_digest_mismatch"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_utc_timestamp(value: str | datetime) -> datetime | None:
    """Parse an ISO-8601 timezone-aware timestamp into UTC, or return ``None``."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            return None
        return value.astimezone(UTC)
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def is_approved_pqc_algorithm(alg: str) -> bool:
    """Return ``True`` iff ``alg`` is an approved PQC signature algorithm (ML-DSA-87 or SLH-DSA*)."""
    if not isinstance(alg, str) or not alg.strip():
        return False
    normalized = alg.strip().lower()
    if normalized == "ml-dsa-87":
        return True
    return normalized == "slh-dsa" or normalized.startswith("slh-dsa-")


def _normalize_sha384_hex(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if len(stripped) != _SHA384_HEX_LEN or not all(ch in _HEX_DIGITS for ch in stripped):
        return None
    return stripped.lower()


def _extract_krl_revoked_ids(krl: Mapping[str, Any]) -> tuple[str, ...] | None:
    """Extract revoked key IDs from a ``depot.krl.v1`` mapping, or ``None`` if malformed."""
    schema_version = krl.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        return None

    has_ids = "revoked_key_ids" in krl
    has_keys = "revoked_keys" in krl
    if not has_ids and not has_keys:
        return None

    collected: list[str] = []
    if has_ids:
        raw_ids = krl["revoked_key_ids"]
        if not isinstance(raw_ids, (list, tuple, set, frozenset)):
            return None
        for item in raw_ids:
            if not isinstance(item, str) or not item.strip():
                return None
            collected.append(item.strip())

    if has_keys:
        raw_keys = krl["revoked_keys"]
        if not isinstance(raw_keys, (list, tuple, set, frozenset)):
            return None
        for item in raw_keys:
            if isinstance(item, str):
                if not item.strip():
                    return None
                collected.append(item.strip())
            elif isinstance(item, Mapping):
                kid = item.get("key_id")
                if not isinstance(kid, str) or not kid.strip():
                    return None
                collected.append(kid.strip())
            else:
                return None

    return tuple(collected)


def _load_krl_file(krl_path: str | Path) -> tuple[str, ...] | None:
    try:
        raw_text = Path(krl_path).read_text(encoding="utf-8-sig")
        loaded = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(loaded, Mapping):
        return None
    return _extract_krl_revoked_ids(loaded)


def _compute_receipt_sha384(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha384(_RECEIPT_DOMAIN + canonical).hexdigest()


@dataclass(frozen=True)
class RotationGraceWindow:
    """Immutable overlapping PQC key-rotation grace-window contract."""

    old_key_id: str
    new_key_id: str
    alg: str
    old_epoch: int
    new_epoch: int
    not_before_utc: str
    grace_expires_utc: str
    old_public_key_sha384: str | None = None
    new_public_key_sha384: str | None = None
    schema_version: str = GRACE_WINDOW_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize the grace window to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "old_key_id": self.old_key_id,
            "new_key_id": self.new_key_id,
            "alg": self.alg,
            "old_epoch": self.old_epoch,
            "new_epoch": self.new_epoch,
            "not_before_utc": self.not_before_utc,
            "grace_expires_utc": self.grace_expires_utc,
            "old_public_key_sha384": self.old_public_key_sha384,
            "new_public_key_sha384": self.new_public_key_sha384,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RotationGraceWindow:
        """Construct a ``RotationGraceWindow`` from a mapping."""
        return cls(
            old_key_id=str(data.get("old_key_id", "")),
            new_key_id=str(data.get("new_key_id", "")),
            alg=str(data.get("alg", "")),
            old_epoch=int(data.get("old_epoch", -1)),
            new_epoch=int(data.get("new_epoch", -1)),
            not_before_utc=str(data.get("not_before_utc", "")),
            grace_expires_utc=str(data.get("grace_expires_utc", "")),
            old_public_key_sha384=(
                str(data["old_public_key_sha384"])
                if data.get("old_public_key_sha384") is not None
                else None
            ),
            new_public_key_sha384=(
                str(data["new_public_key_sha384"])
                if data.get("new_public_key_sha384") is not None
                else None
            ),
            schema_version=str(data.get("schema_version", GRACE_WINDOW_SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class GraceGateVerdict:
    """Immutable fail-closed verdict emitted by ``evaluate_key_rotation_grace_gate``."""

    accepted: bool
    key_id: str
    key_role: str
    reason_code: str
    revoked: bool
    in_grace_window: bool
    alg: str
    evaluated_utc: str
    receipt_sha384: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a JSON-compatible dictionary."""
        return {
            "accepted": self.accepted,
            "key_id": self.key_id,
            "key_role": self.key_role,
            "reason_code": self.reason_code,
            "revoked": self.revoked,
            "in_grace_window": self.in_grace_window,
            "alg": self.alg,
            "evaluated_utc": self.evaluated_utc,
            "receipt_sha384": self.receipt_sha384,
        }


def _make_verdict(
    *,
    accepted: bool,
    key_id: str,
    key_role: str,
    reason_code: str,
    revoked: bool,
    in_grace_window: bool,
    alg: str,
    evaluated_utc: str,
) -> GraceGateVerdict:
    body: dict[str, Any] = {
        "accepted": accepted,
        "key_id": key_id,
        "key_role": key_role,
        "reason_code": reason_code,
        "revoked": revoked,
        "in_grace_window": in_grace_window,
        "alg": alg,
        "evaluated_utc": evaluated_utc,
    }
    return GraceGateVerdict(
        accepted=accepted,
        key_id=key_id,
        key_role=key_role,
        reason_code=reason_code,
        revoked=revoked,
        in_grace_window=in_grace_window,
        alg=alg,
        evaluated_utc=evaluated_utc,
        receipt_sha384=_compute_receipt_sha384(body),
    )


def build_rotation_grace_window(
    *,
    old_key_id: str,
    new_key_id: str,
    alg: str,
    old_epoch: int,
    new_epoch: int,
    not_before_utc: str | datetime | None = None,
    grace_expires_utc: str | datetime | None = None,
    grace_seconds: int | None = None,
    old_public_key_sha384: str | None = None,
    new_public_key_sha384: str | None = None,
) -> RotationGraceWindow:
    """Build a ``RotationGraceWindow`` from explicit timestamps or a ``grace_seconds`` duration."""
    start_dt = _utc_now() if not_before_utc is None else _parse_utc_timestamp(not_before_utc)
    if start_dt is None:
        raise ValueError("not_before_utc must be a valid timezone-aware UTC timestamp")

    if grace_expires_utc is not None:
        end_dt = _parse_utc_timestamp(grace_expires_utc)
        if end_dt is None:
            raise ValueError("grace_expires_utc must be a valid timezone-aware UTC timestamp")
    elif grace_seconds is not None:
        if isinstance(grace_seconds, bool) or not isinstance(grace_seconds, int) or grace_seconds < 0:
            raise ValueError("grace_seconds must be a non-negative integer")
        end_dt = start_dt + timedelta(seconds=grace_seconds)
    else:
        raise ValueError("Either grace_expires_utc or grace_seconds must be provided")

    return RotationGraceWindow(
        old_key_id=old_key_id.strip(),
        new_key_id=new_key_id.strip(),
        alg=alg.strip(),
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        not_before_utc=_format_utc(start_dt),
        grace_expires_utc=_format_utc(end_dt),
        old_public_key_sha384=old_public_key_sha384,
        new_public_key_sha384=new_public_key_sha384,
    )


def _collect_revoked_set(
    *,
    revoked_key_ids: Iterable[str] | None,
    krl_path: str | Path | None,
    krl_doc: Mapping[str, Any] | None,
) -> tuple[bool, tuple[str, ...]]:
    """Return ``(ok, revoked_ids)``; ``ok=False`` signals malformed/unreadable KRL."""
    collected: list[str] = []
    if revoked_key_ids is not None:
        for item in revoked_key_ids:
            if not isinstance(item, str) or not item.strip():
                return False, ()
            collected.append(item.strip())

    if krl_path is not None:
        from_file = _load_krl_file(krl_path)
        if from_file is None:
            return False, ()
        collected.extend(from_file)

    if krl_doc is not None:
        from_doc = _extract_krl_revoked_ids(krl_doc)
        if from_doc is None:
            return False, ()
        collected.extend(from_doc)

    return True, tuple(collected)


def _validate_window_structure(
    window: RotationGraceWindow,
) -> tuple[str | None, datetime | None, datetime | None]:
    """Validate structural invariants of ``window``; return ``(error_code, not_before, expires)``."""
    old_id = window.old_key_id.strip() if isinstance(window.old_key_id, str) else ""
    new_id = window.new_key_id.strip() if isinstance(window.new_key_id, str) else ""
    if not old_id or not new_id or hmac.compare_digest(old_id, new_id):
        return REASON_INVALID_GRACE_WINDOW, None, None

    if (
        isinstance(window.old_epoch, bool)
        or isinstance(window.new_epoch, bool)
        or not isinstance(window.old_epoch, int)
        or not isinstance(window.new_epoch, int)
        or window.old_epoch < 0
        or window.new_epoch <= window.old_epoch
    ):
        return REASON_INVALID_EPOCH_TRANSITION, None, None

    not_before = _parse_utc_timestamp(window.not_before_utc)
    grace_expires = _parse_utc_timestamp(window.grace_expires_utc)
    if not_before is None or grace_expires is None:
        return REASON_MALFORMED_TIMESTAMP, None, None

    if grace_expires < not_before:
        return REASON_INVERTED_GRACE_WINDOW, None, None

    return None, not_before, grace_expires


def _check_public_key_digest(
    key_role: str,
    window: RotationGraceWindow,
    public_key_sha384: str | None,
) -> bool:
    if public_key_sha384 is None:
        return True
    expected_digest = (
        window.new_public_key_sha384
        if key_role == "new_active"
        else window.old_public_key_sha384
    )
    norm_actual = _normalize_sha384_hex(public_key_sha384)
    norm_expected = _normalize_sha384_hex(expected_digest)
    return (
        norm_actual is not None
        and norm_expected is not None
        and hmac.compare_digest(norm_actual, norm_expected)
    )


def _evaluate_active_or_grace_outcome(
    *,
    key_role: str,
    now_dt: datetime,
    not_before: datetime,
    grace_expires: datetime,
    in_grace: bool,
) -> tuple[bool, str, bool]:
    if now_dt < not_before:
        return False, REASON_GRACE_NOT_YET_ACTIVE, False
    if key_role == "old_retiring":
        if now_dt > grace_expires:
            return False, REASON_GRACE_EXPIRED, False
        return True, REASON_OLD_KEY_ACCEPTED_IN_GRACE, True
    return True, REASON_NEW_KEY_ACCEPTED, in_grace


def evaluate_key_rotation_grace_gate(
    key_id: str,
    window: RotationGraceWindow,
    *,
    now_utc: str | datetime | None = None,
    revoked_key_ids: Iterable[str] | None = None,
    krl_path: str | Path | None = None,
    krl_doc: Mapping[str, Any] | None = None,
    alg: str | None = None,
    public_key_sha384: str | None = None,
) -> GraceGateVerdict:
    """Evaluate a signing key against an overlapping PQC rotation grace window and KRL.

    Fail-closed invariants:
    - Non-PQC or mismatched algorithms are rejected.
    - Revoked keys (via ``revoked_key_ids``, ``krl_path``, or ``krl_doc``) are
      immediately rejected even inside an active grace window.
    - Unreadable or malformed KRL inputs fail closed.
    - Malformed timestamps, inverted grace windows, expired grace windows, and
      unknown key IDs fail closed.
    """
    raw_alg = alg if alg is not None else window.alg
    resolved_alg = raw_alg.strip() if isinstance(raw_alg, str) else ""
    safe_key_id = key_id.strip() if isinstance(key_id, str) else ""

    now_dt = _utc_now() if now_utc is None else _parse_utc_timestamp(now_utc)
    if now_dt is None:
        return _make_verdict(
            accepted=False,
            key_id=safe_key_id,
            key_role="unknown",
            reason_code=REASON_MALFORMED_TIMESTAMP,
            revoked=False,
            in_grace_window=False,
            alg=resolved_alg,
            evaluated_utc="",
        )
    evaluated_iso = _format_utc(now_dt)

    pre_error: str | None = None
    not_before: datetime | None = None
    grace_expires: datetime | None = None
    if not safe_key_id:
        pre_error = REASON_INVALID_KEY_ID
    elif not is_approved_pqc_algorithm(resolved_alg) or not is_approved_pqc_algorithm(window.alg):
        pre_error = REASON_NON_PQC_ALG
    elif resolved_alg.lower() != window.alg.strip().lower():
        pre_error = REASON_ALG_MISMATCH
    else:
        pre_error, not_before, grace_expires = _validate_window_structure(window)

    if pre_error is not None or not_before is None or grace_expires is None:
        return _make_verdict(
            accepted=False,
            key_id=safe_key_id,
            key_role="unknown",
            reason_code=pre_error or REASON_INVALID_GRACE_WINDOW,
            revoked=False,
            in_grace_window=False,
            alg=resolved_alg,
            evaluated_utc=evaluated_iso,
        )

    in_grace = not_before <= now_dt <= grace_expires
    if hmac.compare_digest(safe_key_id, window.new_key_id.strip()):
        key_role = "new_active"
    elif hmac.compare_digest(safe_key_id, window.old_key_id.strip()):
        key_role = "old_retiring"
    else:
        key_role = "unknown"

    krl_ok, revoked_ids = _collect_revoked_set(
        revoked_key_ids=revoked_key_ids,
        krl_path=krl_path,
        krl_doc=krl_doc,
    )
    if not krl_ok:
        return _make_verdict(
            accepted=False,
            key_id=safe_key_id,
            key_role=key_role,
            reason_code=REASON_KRL_MALFORMED,
            revoked=True,
            in_grace_window=in_grace,
            alg=resolved_alg,
            evaluated_utc=evaluated_iso,
        )

    if any(hmac.compare_digest(safe_key_id, rev_id) for rev_id in revoked_ids):
        reason = (
            REASON_REVOKED_OVERRIDES_GRACE
            if key_role == "old_retiring" and in_grace
            else REASON_KEY_REVOKED
        )
        return _make_verdict(
            accepted=False,
            key_id=safe_key_id,
            key_role=key_role,
            reason_code=reason,
            revoked=True,
            in_grace_window=in_grace,
            alg=resolved_alg,
            evaluated_utc=evaluated_iso,
        )

    if key_role == "unknown":
        accepted, reason_code, final_in_grace = False, REASON_UNKNOWN_KEY_ID, in_grace
    elif not _check_public_key_digest(key_role, window, public_key_sha384):
        accepted, reason_code, final_in_grace = False, REASON_PUBLIC_KEY_DIGEST_MISMATCH, in_grace
    else:
        accepted, reason_code, final_in_grace = _evaluate_active_or_grace_outcome(
            key_role=key_role,
            now_dt=now_dt,
            not_before=not_before,
            grace_expires=grace_expires,
            in_grace=in_grace,
        )

    return _make_verdict(
        accepted=accepted,
        key_id=safe_key_id,
        key_role=key_role,
        reason_code=reason_code,
        revoked=False,
        in_grace_window=final_in_grace,
        alg=resolved_alg,
        evaluated_utc=evaluated_iso,
    )


__all__ = [
    "GRACE_WINDOW_SCHEMA_VERSION",
    "REASON_ALG_MISMATCH",
    "REASON_GRACE_EXPIRED",
    "REASON_GRACE_NOT_YET_ACTIVE",
    "REASON_INVALID_EPOCH_TRANSITION",
    "REASON_INVALID_GRACE_WINDOW",
    "REASON_INVALID_KEY_ID",
    "REASON_INVERTED_GRACE_WINDOW",
    "REASON_KEY_REVOKED",
    "REASON_KRL_MALFORMED",
    "REASON_MALFORMED_TIMESTAMP",
    "REASON_NEW_KEY_ACCEPTED",
    "REASON_NON_PQC_ALG",
    "REASON_OLD_KEY_ACCEPTED_IN_GRACE",
    "REASON_PUBLIC_KEY_DIGEST_MISMATCH",
    "REASON_REVOKED_OVERRIDES_GRACE",
    "REASON_UNKNOWN_KEY_ID",
    "GraceGateVerdict",
    "RotationGraceWindow",
    "build_rotation_grace_window",
    "evaluate_key_rotation_grace_gate",
    "is_approved_pqc_algorithm",
]
