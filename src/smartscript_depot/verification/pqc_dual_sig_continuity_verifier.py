"""Offline PQC ML-DSA-87 + SLH-DSA dual-signature migration continuity verifier.

Audits multi-epoch post-quantum migration transition chains fail-closed using
pure Python 3.11+ standard library primitives. Enforces ``SHA-384`` payload
binding, strict monotonic epoch linkage, dual-PQC family presence
(``ML-DSA-87`` + ``SLH-DSA``), and zero classical-only or policy downgrades.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    compute_payload_digest,
)
from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS

CONTINUITY_SCHEMA_VERSION = "pqc_dual_sig_continuity.v1"
POLICY_DUAL_OPTIONAL = "dual_optional"
POLICY_DUAL_REQUIRED = "dual_required"
POLICY_PQC_ONLY = "pqc_only"
SUPPORTED_MIGRATION_POLICIES: frozenset[str] = frozenset(
    {POLICY_DUAL_OPTIONAL, POLICY_DUAL_REQUIRED, POLICY_PQC_ONLY}
)
ML_DSA_87_ALG = "ml-dsa-87"
APPROVED_PQC_FAMILIES: frozenset[str] = frozenset(
    {ML_DSA_87_ALG, *SUPPORTED_SLH_DSA_PARAMS.keys()}
)
CLASSICAL_ONLY_ALGS: frozenset[str] = frozenset(
    {
        "ed25519",
        "ed448",
        "rsa",
        "rsa-pss",
        "ecdsa",
        "ecdsa-p256",
        "ecdsa-p384",
        "hmac-sha256",
        "hmac-sha384",
    }
)
GENESIS_TRANSITION_DIGEST_SHA384 = "0" * 96

_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")
_POLICY_STRENGTH: dict[str, int] = {
    POLICY_DUAL_OPTIONAL: 0,
    POLICY_DUAL_REQUIRED: 1,
    POLICY_PQC_ONLY: 2,
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_valid_sha384_hex(value: str) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _SHA384_HEX_LEN
        and all(ch in _HEX_CHARS for ch in value)
    )


def _is_valid_b64(raw: str | None) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return False
    try:
        decoded = base64.b64decode(raw.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return False
    return len(decoded) > 0


def _pqc_family_of(norm_alg: str) -> str | None:
    if norm_alg == ML_DSA_87_ALG:
        return "ml-dsa"
    if norm_alg in SUPPORTED_SLH_DSA_PARAMS:
        return "slh-dsa"
    return None


@dataclass(frozen=True)
class DualSigTransitionRecord:
    """Single migration epoch transition binding payload, linkage, and dual-PQC signatures."""

    epoch: int
    transition_id: str
    payload_digest_sha384: str
    previous_transition_digest: str
    policy_mode: str
    primary_pqc_alg: str
    secondary_pqc_alg: str
    primary_signature_b64: str
    secondary_signature_b64: str
    primary_key_id: str = ""
    secondary_key_id: str = ""
    classical_alg: str | None = None
    classical_signature_b64: str | None = None
    recorded_utc: str = ""
    transition_digest_sha384: str = ""

    def compute_digest_sha384(self) -> str:
        """Compute canonical ``SHA-384`` digest over all transition fields except the digest."""
        canonical_body = {
            "schema_version": CONTINUITY_SCHEMA_VERSION,
            "epoch": self.epoch,
            "transition_id": self.transition_id,
            "payload_digest_sha384": self.payload_digest_sha384,
            "previous_transition_digest": self.previous_transition_digest,
            "policy_mode": self.policy_mode,
            "primary_pqc_alg": self.primary_pqc_alg,
            "secondary_pqc_alg": self.secondary_pqc_alg,
            "primary_signature_b64": self.primary_signature_b64,
            "secondary_signature_b64": self.secondary_signature_b64,
            "primary_key_id": self.primary_key_id,
            "secondary_key_id": self.secondary_key_id,
            "classical_alg": self.classical_alg,
            "classical_signature_b64": self.classical_signature_b64,
            "recorded_utc": self.recorded_utc,
        }
        encoded = json.dumps(
            canonical_body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha384(encoded).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize transition record to a JSON-compatible dictionary."""
        return {
            "schema_version": CONTINUITY_SCHEMA_VERSION,
            "epoch": self.epoch,
            "transition_id": self.transition_id,
            "payload_digest_sha384": self.payload_digest_sha384,
            "previous_transition_digest": self.previous_transition_digest,
            "policy_mode": self.policy_mode,
            "primary_pqc_alg": self.primary_pqc_alg,
            "secondary_pqc_alg": self.secondary_pqc_alg,
            "primary_signature_b64": self.primary_signature_b64,
            "secondary_signature_b64": self.secondary_signature_b64,
            "primary_key_id": self.primary_key_id,
            "secondary_key_id": self.secondary_key_id,
            "classical_alg": self.classical_alg,
            "classical_signature_b64": self.classical_signature_b64,
            "recorded_utc": self.recorded_utc,
            "transition_digest_sha384": self.transition_digest_sha384,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DualSigTransitionRecord:
        """Construct a ``DualSigTransitionRecord`` from a mapping."""
        if not isinstance(data, Mapping):
            msg = f"Expected Mapping for DualSigTransitionRecord, got {type(data).__name__}"
            raise TypeError(msg)
        raw_epoch = data.get("epoch")
        if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int):
            msg = "epoch must be an integer"
            raise TypeError(msg)

        def _opt_str(key: str) -> str | None:
            raw = data.get(key)
            return None if raw is None else str(raw)

        return cls(
            epoch=raw_epoch,
            transition_id=str(data.get("transition_id", "")),
            payload_digest_sha384=str(data.get("payload_digest_sha384", "")),
            previous_transition_digest=str(data.get("previous_transition_digest", "")),
            policy_mode=str(data.get("policy_mode", "")),
            primary_pqc_alg=str(data.get("primary_pqc_alg", "")),
            secondary_pqc_alg=str(data.get("secondary_pqc_alg", "")),
            primary_signature_b64=str(data.get("primary_signature_b64", "")),
            secondary_signature_b64=str(data.get("secondary_signature_b64", "")),
            primary_key_id=str(data.get("primary_key_id", "")),
            secondary_key_id=str(data.get("secondary_key_id", "")),
            classical_alg=_opt_str("classical_alg"),
            classical_signature_b64=_opt_str("classical_signature_b64"),
            recorded_utc=str(data.get("recorded_utc", "")),
            transition_digest_sha384=str(data.get("transition_digest_sha384", "")),
        )


def build_dual_sig_transition_record(
    *,
    epoch: int,
    transition_id: str,
    payload: Mapping[str, Any] | bytes | str | None = None,
    payload_digest_sha384: str | None = None,
    previous_transition_digest: str = GENESIS_TRANSITION_DIGEST_SHA384,
    policy_mode: str = POLICY_DUAL_REQUIRED,
    primary_pqc_alg: str = ML_DSA_87_ALG,
    secondary_pqc_alg: str = DEFAULT_PQC_ALG,
    primary_signature_b64: str = "",
    secondary_signature_b64: str = "",
    primary_key_id: str = "",
    secondary_key_id: str = "",
    classical_alg: str | None = None,
    classical_signature_b64: str | None = None,
    recorded_utc: str | None = None,
    dual_sig_bundle: Any = None,
) -> DualSigTransitionRecord:
    """Build a canonical chained ``DualSigTransitionRecord`` with computed ``SHA-384`` digest."""
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        msg = "epoch must be a non-negative integer"
        raise ValueError(msg)

    resolved_digest = payload_digest_sha384
    if resolved_digest is None and payload is not None:
        resolved_digest = compute_payload_digest(payload, digest_alg="sha384")
    if resolved_digest is None and dual_sig_bundle is not None:
        resolved_digest = dual_sig_bundle.payload_digest
    if not resolved_digest:
        msg = "One of payload, payload_digest_sha384, or dual_sig_bundle is required"
        raise ValueError(msg)

    sec_alg = secondary_pqc_alg
    sec_sig = secondary_signature_b64
    sec_kid = secondary_key_id
    cls_alg = classical_alg
    cls_sig = classical_signature_b64

    if dual_sig_bundle is not None:
        if not sec_sig and dual_sig_bundle.slh_dsa_signature_b64:
            sec_sig = dual_sig_bundle.slh_dsa_signature_b64
            sec_alg = dual_sig_bundle.slh_dsa_alg
            if not sec_kid:
                sec_kid = dual_sig_bundle.slh_dsa_key_id
        if cls_sig is None and dual_sig_bundle.ed25519_signature_b64:
            cls_sig = dual_sig_bundle.ed25519_signature_b64
            if cls_alg is None:
                cls_alg = "ed25519"

    timestamp = recorded_utc or _utc_now_iso()
    draft = DualSigTransitionRecord(
        epoch=epoch,
        transition_id=transition_id,
        payload_digest_sha384=resolved_digest,
        previous_transition_digest=previous_transition_digest,
        policy_mode=policy_mode,
        primary_pqc_alg=primary_pqc_alg,
        secondary_pqc_alg=sec_alg,
        primary_signature_b64=primary_signature_b64,
        secondary_signature_b64=sec_sig,
        primary_key_id=primary_key_id,
        secondary_key_id=sec_kid,
        classical_alg=cls_alg,
        classical_signature_b64=cls_sig,
        recorded_utc=timestamp,
        transition_digest_sha384="",
    )
    digest = draft.compute_digest_sha384()
    return DualSigTransitionRecord(
        epoch=draft.epoch,
        transition_id=draft.transition_id,
        payload_digest_sha384=draft.payload_digest_sha384,
        previous_transition_digest=draft.previous_transition_digest,
        policy_mode=draft.policy_mode,
        primary_pqc_alg=draft.primary_pqc_alg,
        secondary_pqc_alg=draft.secondary_pqc_alg,
        primary_signature_b64=draft.primary_signature_b64,
        secondary_signature_b64=draft.secondary_signature_b64,
        primary_key_id=draft.primary_key_id,
        secondary_key_id=draft.secondary_key_id,
        classical_alg=draft.classical_alg,
        classical_signature_b64=draft.classical_signature_b64,
        recorded_utc=draft.recorded_utc,
        transition_digest_sha384=digest,
    )


@dataclass(frozen=True)
class DualSigContinuityReceipt:
    """Structured fail-closed receipt for offline dual-signature continuity verification."""

    continuous: bool
    downgrade_detected: bool
    checked_transitions: int
    failed_transition_index: int | None
    expected_payload_digest_sha384: str
    head_transition_digest_sha384: str
    reason: str
    reasons: tuple[str, ...]
    verified_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize continuity receipt to a JSON-compatible dictionary."""
        return {
            "schema_version": CONTINUITY_SCHEMA_VERSION,
            "continuous": self.continuous,
            "downgrade_detected": self.downgrade_detected,
            "checked_transitions": self.checked_transitions,
            "failed_transition_index": self.failed_transition_index,
            "expected_payload_digest_sha384": self.expected_payload_digest_sha384,
            "head_transition_digest_sha384": self.head_transition_digest_sha384,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "verified_utc": self.verified_utc,
        }


def _fail_continuity(
    *,
    downgrade_detected: bool,
    checked_transitions: int,
    failed_transition_index: int | None,
    expected_payload_digest_sha384: str,
    head_transition_digest_sha384: str,
    reasons: list[str],
) -> DualSigContinuityReceipt:
    return DualSigContinuityReceipt(
        continuous=False,
        downgrade_detected=downgrade_detected,
        checked_transitions=checked_transitions,
        failed_transition_index=failed_transition_index,
        expected_payload_digest_sha384=expected_payload_digest_sha384,
        head_transition_digest_sha384=head_transition_digest_sha384,
        reason=reasons[0] if reasons else "CONTINUITY_VERIFICATION_FAILED",
        reasons=tuple(reasons),
        verified_utc=_utc_now_iso(),
    )


def _resolve_expected_digest(
    expected_payload: Mapping[str, Any] | bytes | str | None,
    expected_payload_digest_sha384: str | None,
) -> tuple[str | None, str | None]:
    computed: str | None = None
    if expected_payload is not None:
        try:
            computed = compute_payload_digest(expected_payload, digest_alg="sha384")
        except (TypeError, ValueError):
            return None, "EXPECTED_PAYLOAD_DIGEST_ERROR"

    provided: str | None = None
    if expected_payload_digest_sha384 is not None:
        candidate = (
            expected_payload_digest_sha384.strip().lower()
            if isinstance(expected_payload_digest_sha384, str)
            else ""
        )
        if not _is_valid_sha384_hex(candidate):
            return None, "INVALID_EXPECTED_PAYLOAD_DIGEST"
        provided = candidate

    if computed is not None and provided is not None:
        if not hmac.compare_digest(computed, provided):
            return None, "EXPECTED_PAYLOAD_DIGEST_CONFLICT"
        return computed, None
    if computed is not None:
        return computed, None
    if provided is not None:
        return provided, None
    return None, "MISSING_EXPECTED_PAYLOAD_DIGEST"


def _resolve_bundle_for_index(
    dual_sig_bundles: Sequence[Any] | Mapping[int | str, Any] | None,
    idx: int,
    rec: DualSigTransitionRecord,
) -> Any:
    if dual_sig_bundles is None:
        return None
    if isinstance(dual_sig_bundles, Mapping):
        for key in (idx, rec.epoch, rec.transition_id):
            if key in dual_sig_bundles:
                return dual_sig_bundles[key]
        return None
    if (
        isinstance(dual_sig_bundles, Sequence)
        and not isinstance(dual_sig_bundles, (str, bytes))
        and idx < len(dual_sig_bundles)
    ):
        return dual_sig_bundles[idx]
    return None


def _resolve_key_for_index(
    keys: bytes | Sequence[bytes | None] | Mapping[str | int, bytes] | None,
    idx: int,
    rec: DualSigTransitionRecord,
    key_id: str,
) -> bytes | None:
    if keys is None:
        return None
    if isinstance(keys, bytes):
        return keys
    if isinstance(keys, Mapping):
        for key in (key_id, rec.transition_id, rec.epoch, idx):
            if key and key in keys:
                return keys[key]
        if idx in keys:
            return keys[idx]
        return None
    if isinstance(keys, Sequence) and not isinstance(keys, str) and idx < len(keys):
        return keys[idx]
    return None


def _check_pqc_signatures_and_downgrade(
    rec: DualSigTransitionRecord,
    *,
    require_dual_pqc: bool,
) -> tuple[bool, list[str]]:
    primary_alg = rec.primary_pqc_alg.strip().lower()
    secondary_alg = rec.secondary_pqc_alg.strip().lower()
    primary_present = bool(rec.primary_signature_b64.strip())
    secondary_present = bool(rec.secondary_signature_b64.strip())
    classical_present = bool(
        (rec.classical_alg and rec.classical_alg.strip())
        or (rec.classical_signature_b64 and rec.classical_signature_b64.strip())
    )

    if primary_alg in CLASSICAL_ONLY_ALGS or secondary_alg in CLASSICAL_ONLY_ALGS:
        return True, ["CLASSICAL_DOWNGRADE_BLOCKED"]
    if classical_present and not (primary_present or secondary_present):
        return True, ["CLASSICAL_DOWNGRADE_BLOCKED"]

    reasons: list[str] = []
    if primary_alg not in APPROVED_PQC_FAMILIES:
        reasons.append("UNAPPROVED_PRIMARY_PQC_ALG")
    if not primary_present:
        reasons.append("MISSING_PRIMARY_PQC_SIGNATURE")
    elif not _is_valid_b64(rec.primary_signature_b64):
        reasons.append("MALFORMED_PRIMARY_PQC_SIGNATURE")

    if require_dual_pqc:
        if secondary_alg not in APPROVED_PQC_FAMILIES:
            reasons.append("UNAPPROVED_SECONDARY_PQC_ALG")
        if not secondary_present:
            reasons.append("MISSING_SECONDARY_PQC_SIGNATURE")
        elif not _is_valid_b64(rec.secondary_signature_b64):
            reasons.append("MALFORMED_SECONDARY_PQC_SIGNATURE")
        if not reasons:
            fam1 = _pqc_family_of(primary_alg)
            fam2 = _pqc_family_of(secondary_alg)
            if fam1 is None or fam2 is None or fam1 == fam2:
                reasons.append("DUAL_PQC_FAMILY_REQUIRED")
    elif secondary_present or secondary_alg:
        if secondary_alg not in APPROVED_PQC_FAMILIES:
            reasons.append("UNAPPROVED_SECONDARY_PQC_ALG")
        if not _is_valid_b64(rec.secondary_signature_b64):
            reasons.append("MALFORMED_SECONDARY_PQC_SIGNATURE")

    return False, reasons


def _verify_single_transition(
    rec: DualSigTransitionRecord,
    *,
    idx: int,
    expected_digest: str,
    prev_digest: str,
    prev_epoch: int | None,
    prev_policy: str | None,
    require_dual_pqc: bool,
    allow_policy_regression: bool,
    expected_payload: Mapping[str, Any] | bytes | str | None,
    bundle: Any,
    ed_pub: bytes | None,
    slh_pub: bytes | None,
) -> tuple[bool, list[str]]:
    if not _is_valid_sha384_hex(rec.payload_digest_sha384) or not hmac.compare_digest(
        rec.payload_digest_sha384, expected_digest
    ):
        return False, ["PAYLOAD_DIGEST_MISMATCH"]

    recomputed = rec.compute_digest_sha384()
    if not _is_valid_sha384_hex(rec.transition_digest_sha384) or not hmac.compare_digest(
        rec.transition_digest_sha384, recomputed
    ):
        return False, ["TRANSITION_DIGEST_TAMPERED"]

    if not _is_valid_sha384_hex(rec.previous_transition_digest) or not hmac.compare_digest(
        rec.previous_transition_digest, prev_digest
    ):
        return False, ["BROKEN_EPOCH_LINK"]

    if isinstance(rec.epoch, bool) or not isinstance(rec.epoch, int) or rec.epoch < 0:
        return False, ["INVALID_EPOCH"]
    if prev_epoch is not None:
        if rec.epoch == prev_epoch:
            return False, ["REPLAYED_EPOCH"]
        if rec.epoch < prev_epoch:
            return False, ["NON_MONOTONIC_EPOCH"]

    norm_policy = rec.policy_mode.strip().lower()
    if norm_policy not in SUPPORTED_MIGRATION_POLICIES:
        return False, ["UNKNOWN_POLICY_MODE"]
    if (
        not allow_policy_regression
        and prev_policy is not None
        and _POLICY_STRENGTH[norm_policy] < _POLICY_STRENGTH[prev_policy]
    ):
        return True, ["POLICY_DOWNGRADE_BLOCKED"]

    downgrade_detected, pqc_reasons = _check_pqc_signatures_and_downgrade(
        rec, require_dual_pqc=require_dual_pqc
    )
    if pqc_reasons:
        return downgrade_detected, pqc_reasons

    if bundle is not None:
        if expected_payload is None:
            return False, ["MISSING_PAYLOAD_FOR_BUNDLE_VERIFICATION"]
        from smartscript_depot.verification.pqc_dual_sig_migrator import (
            verify_dual_sig_migration,
        )

        receipt = verify_dual_sig_migration(
            expected_payload,
            bundle,
            policy_mode=norm_policy,
            ed25519_public_key=ed_pub,
            slh_dsa_public_key=slh_pub,
        )
        if not receipt.valid:
            return receipt.downgrade_blocked, [f"BUNDLE_VERIFICATION_FAILED:{receipt.reason}"]

    return False, []


def verify_pqc_dual_sig_continuity(
    transitions: Sequence[DualSigTransitionRecord | Mapping[str, Any]],
    *,
    expected_payload: Mapping[str, Any] | bytes | str | None = None,
    expected_payload_digest_sha384: str | None = None,
    require_dual_pqc: bool = True,
    allow_policy_regression: bool = False,
    dual_sig_bundles: Sequence[Any] | Mapping[int | str, Any] | None = None,
    ed25519_public_keys: bytes | Sequence[bytes | None] | Mapping[str | int, bytes] | None = None,
    slh_dsa_public_keys: bytes | Sequence[bytes | None] | Mapping[str | int, bytes] | None = None,
) -> DualSigContinuityReceipt:
    """Audit a multi-epoch dual-signature migration transition chain fail-closed."""
    if (
        not isinstance(transitions, Sequence)
        or isinstance(transitions, (str, bytes, bytearray))
        or len(transitions) == 0
    ):
        return _fail_continuity(
            downgrade_detected=False,
            checked_transitions=0,
            failed_transition_index=None,
            expected_payload_digest_sha384="",
            head_transition_digest_sha384="",
            reasons=["EMPTY_TRANSITION_CHAIN"],
        )

    expected_digest, digest_err = _resolve_expected_digest(
        expected_payload, expected_payload_digest_sha384
    )
    if digest_err is not None or expected_digest is None:
        return _fail_continuity(
            downgrade_detected=False,
            checked_transitions=0,
            failed_transition_index=None,
            expected_payload_digest_sha384="",
            head_transition_digest_sha384="",
            reasons=[digest_err or "MISSING_EXPECTED_PAYLOAD_DIGEST"],
        )

    prev_digest = GENESIS_TRANSITION_DIGEST_SHA384
    prev_epoch: int | None = None
    prev_policy: str | None = None
    head_digest = ""

    for idx, raw_item in enumerate(transitions):
        try:
            rec = (
                raw_item
                if isinstance(raw_item, DualSigTransitionRecord)
                else DualSigTransitionRecord.from_dict(raw_item)
            )
        except (TypeError, ValueError):
            return _fail_continuity(
                downgrade_detected=False,
                checked_transitions=idx + 1,
                failed_transition_index=idx,
                expected_payload_digest_sha384=expected_digest,
                head_transition_digest_sha384=head_digest,
                reasons=["MALFORMED_TRANSITION_RECORD"],
            )

        bundle = _resolve_bundle_for_index(dual_sig_bundles, idx, rec)
        ed_pub = _resolve_key_for_index(ed25519_public_keys, idx, rec, rec.primary_key_id)
        slh_pub = _resolve_key_for_index(slh_dsa_public_keys, idx, rec, rec.secondary_key_id)

        downgrade_detected, reasons = _verify_single_transition(
            rec,
            idx=idx,
            expected_digest=expected_digest,
            prev_digest=prev_digest,
            prev_epoch=prev_epoch,
            prev_policy=prev_policy,
            require_dual_pqc=require_dual_pqc,
            allow_policy_regression=allow_policy_regression,
            expected_payload=expected_payload,
            bundle=bundle,
            ed_pub=ed_pub,
            slh_pub=slh_pub,
        )
        if reasons:
            return _fail_continuity(
                downgrade_detected=downgrade_detected,
                checked_transitions=idx + 1,
                failed_transition_index=idx,
                expected_payload_digest_sha384=expected_digest,
                head_transition_digest_sha384=head_digest,
                reasons=reasons,
            )

        prev_digest = rec.transition_digest_sha384
        prev_epoch = rec.epoch
        prev_policy = rec.policy_mode.strip().lower()
        head_digest = rec.transition_digest_sha384

    return DualSigContinuityReceipt(
        continuous=True,
        downgrade_detected=False,
        checked_transitions=len(transitions),
        failed_transition_index=None,
        expected_payload_digest_sha384=expected_digest,
        head_transition_digest_sha384=head_digest,
        reason="OK",
        reasons=(),
        verified_utc=_utc_now_iso(),
    )


__all__ = [
    "APPROVED_PQC_FAMILIES",
    "CLASSICAL_ONLY_ALGS",
    "CONTINUITY_SCHEMA_VERSION",
    "GENESIS_TRANSITION_DIGEST_SHA384",
    "ML_DSA_87_ALG",
    "DualSigContinuityReceipt",
    "DualSigTransitionRecord",
    "build_dual_sig_transition_record",
    "verify_pqc_dual_sig_continuity",
]
