"""Pure-stdlib stateless SLH-DSA (FIPS 205) + SHA-384 archive signature verifier.

Provides offline, fail-closed verification of archive envelopes signed with
approved FIPS 205 stateless hash-based parameter sets (``SLH-DSA-SHA2-256f``,
``SLH-DSA-SHAKE-256f``, and ``SLH-DSA-SHAKE-256s``) bound to ``SHA-384``
archive payload digests.

Zero third-party dependencies: Python 3.11+ standard library only.
"""

from __future__ import annotations

import binascii
import hashlib
import hmac
import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification.pqc_slh_dsa import (
    SUPPORTED_SLH_DSA_PARAMS,
    compute_public_key_fingerprint_sha384,
    resolve_slh_dsa_params,
)
from smartscript_depot.verification.pqc_slh_dsa import sign as slh_dsa_sign
from smartscript_depot.verification.pqc_slh_dsa import verify as slh_dsa_verify

ARCHIVE_ENVELOPE_SCHEMA_VERSION = "1.0"
ARCHIVE_SIGNING_CONTEXT = b"smartscript-depot:slh-dsa-archive:v1"
SHA384_HEX_LENGTH = 96

APPROVED_SLH_DSA_PARAMETER_SETS: frozenset[str] = frozenset(SUPPORTED_SLH_DSA_PARAMS.keys())

REASON_UNAPPROVED_PARAMETER_SET = "UNAPPROVED_PARAMETER_SET"
REASON_MISSING_SIGNATURE = "MISSING_SIGNATURE"
REASON_INVALID_SIGNATURE_ENCODING = "INVALID_SIGNATURE_ENCODING"
REASON_INVALID_SIGNATURE_LENGTH = "INVALID_SIGNATURE_LENGTH"
REASON_MISSING_PUBLIC_KEY = "MISSING_PUBLIC_KEY"
REASON_INVALID_PUBLIC_KEY_LENGTH = "INVALID_PUBLIC_KEY_LENGTH"
REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH = "PUBLIC_KEY_FINGERPRINT_MISMATCH"
REASON_INVALID_PAYLOAD_DIGEST = "INVALID_PAYLOAD_DIGEST"
REASON_PAYLOAD_DIGEST_MISMATCH = "PAYLOAD_DIGEST_MISMATCH"
REASON_SIGNATURE_VERIFICATION_FAILED = "SIGNATURE_VERIFICATION_FAILED"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def compute_archive_sha384(payload: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-384 digest of raw archive bytes."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError(f"Archive payload must be bytes-like, got {type(payload).__name__}")
    return hashlib.sha384(payload).hexdigest()


def _is_valid_sha384_hex(value: str) -> bool:
    if not isinstance(value, str) or len(value) != SHA384_HEX_LENGTH:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _canonical_signing_message(
    *,
    schema_version: str,
    parameter_set: str,
    payload_sha384: str,
    archive_id: str,
) -> bytes:
    body = {
        "archive_id": archive_id,
        "digest_alg": "sha384",
        "parameter_set": parameter_set,
        "payload_sha384": payload_sha384.lower(),
        "schema_version": schema_version,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class SLHDSAArchiveEnvelope:
    """Offline archive signature envelope for FIPS 205 SLH-DSA + SHA-384."""

    parameter_set: str
    payload_sha384: str
    signature_bytes: bytes = b""
    signature_hex: str = ""
    public_key: bytes = b""
    public_key_fingerprint_sha384: str = ""
    context: bytes = ARCHIVE_SIGNING_CONTEXT
    archive_id: str = ""
    schema_version: str = ARCHIVE_ENVELOPE_SCHEMA_VERSION
    metadata: dict[str, Any] = field(default_factory=dict)
    created_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the envelope to a JSON-compatible dictionary."""
        sig_hex = self.signature_bytes.hex() if self.signature_bytes else self.signature_hex
        pk_fp = self.public_key_fingerprint_sha384
        if not pk_fp and self.public_key:
            pk_fp = compute_public_key_fingerprint_sha384(self.public_key)
        return {
            "schema_version": self.schema_version,
            "archive_id": self.archive_id,
            "parameter_set": self.parameter_set,
            "payload_sha384": self.payload_sha384,
            "signature_hex": sig_hex,
            "public_key_hex": self.public_key.hex(),
            "public_key_fingerprint_sha384": pk_fp,
            "metadata": dict(self.metadata),
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SLHDSAArchiveEnvelope:
        """Construct an ``SLHDSAArchiveEnvelope`` from a mapping."""
        raw_pk_hex = str(data.get("public_key_hex", "")).strip()
        pk_bytes = bytes.fromhex(raw_pk_hex) if raw_pk_hex else b""
        raw_sig_bytes = data.get("signature_bytes")
        sig_bytes = bytes(raw_sig_bytes) if isinstance(raw_sig_bytes, (bytes, bytearray)) else b""
        raw_meta = data.get("metadata")
        metadata = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        return cls(
            parameter_set=str(data.get("parameter_set", "")),
            payload_sha384=str(data.get("payload_sha384", "")),
            signature_bytes=sig_bytes,
            signature_hex=str(data.get("signature_hex", "")),
            public_key=pk_bytes,
            public_key_fingerprint_sha384=str(data.get("public_key_fingerprint_sha384", "")),
            archive_id=str(data.get("archive_id", "")),
            schema_version=str(data.get("schema_version", ARCHIVE_ENVELOPE_SCHEMA_VERSION)),
            metadata=metadata,
            created_utc=str(data.get("created_utc", "")),
        )


@dataclass(frozen=True)
class SLHDSAVerificationReceipt:
    """Structured offline verification receipt sealed with a SHA-384 receipt digest."""

    verified: bool
    parameter_set: str
    payload_sha384: str
    reason_codes: tuple[str, ...]
    receipt_sha384: str
    verified_at_utc: str
    archive_id: str = ""
    public_key_fingerprint_sha384: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification receipt to a JSON-compatible dictionary."""
        return {
            "verified": self.verified,
            "parameter_set": self.parameter_set,
            "payload_sha384": self.payload_sha384,
            "reason_codes": list(self.reason_codes),
            "receipt_sha384": self.receipt_sha384,
            "verified_at_utc": self.verified_at_utc,
            "archive_id": self.archive_id,
            "public_key_fingerprint_sha384": self.public_key_fingerprint_sha384,
        }


def compute_receipt_sha384(
    *,
    verified: bool,
    parameter_set: str,
    payload_sha384: str,
    reason_codes: tuple[str, ...],
    verified_at_utc: str,
    archive_id: str = "",
    public_key_fingerprint_sha384: str = "",
) -> str:
    """Compute a deterministic SHA-384 digest over verification receipt fields."""
    body = {
        "archive_id": archive_id,
        "parameter_set": parameter_set,
        "payload_sha384": payload_sha384,
        "public_key_fingerprint_sha384": public_key_fingerprint_sha384,
        "reason_codes": list(reason_codes),
        "verified": verified,
        "verified_at_utc": verified_at_utc,
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def _build_receipt(
    *,
    parameter_set: str,
    payload_sha384: str,
    reason_codes: list[str],
    verified_at_utc: str,
    archive_id: str = "",
    public_key_fingerprint_sha384: str = "",
) -> SLHDSAVerificationReceipt:
    reasons_tuple = tuple(reason_codes)
    verified = len(reasons_tuple) == 0
    receipt_digest = compute_receipt_sha384(
        verified=verified,
        parameter_set=parameter_set,
        payload_sha384=payload_sha384,
        reason_codes=reasons_tuple,
        verified_at_utc=verified_at_utc,
        archive_id=archive_id,
        public_key_fingerprint_sha384=public_key_fingerprint_sha384,
    )
    return SLHDSAVerificationReceipt(
        verified=verified,
        parameter_set=parameter_set,
        payload_sha384=payload_sha384,
        reason_codes=reasons_tuple,
        receipt_sha384=receipt_digest,
        verified_at_utc=verified_at_utc,
        archive_id=archive_id,
        public_key_fingerprint_sha384=public_key_fingerprint_sha384,
    )


def _decode_signature(envelope: SLHDSAArchiveEnvelope) -> tuple[bytes | None, str | None]:
    if envelope.signature_bytes:
        return bytes(envelope.signature_bytes), None
    raw_hex = envelope.signature_hex.strip() if isinstance(envelope.signature_hex, str) else ""
    if not raw_hex:
        return None, REASON_MISSING_SIGNATURE
    try:
        decoded = bytes.fromhex(raw_hex)
    except (ValueError, binascii.Error):
        return None, REASON_INVALID_SIGNATURE_ENCODING
    if not decoded:
        return None, REASON_MISSING_SIGNATURE
    return decoded, None


def sign_slh_dsa_archive(
    payload: bytes,
    *,
    secret_key: bytes,
    public_key: bytes = b"",
    parameter_set: str = "SLH-DSA-SHA2-256f",
    archive_id: str = "",
    metadata: Mapping[str, Any] | None = None,
    context: bytes = ARCHIVE_SIGNING_CONTEXT,
    deterministic: bool = False,
    created_utc: str | None = None,
) -> SLHDSAArchiveEnvelope:
    """Sign raw archive bytes with FIPS 205 SLH-DSA and bind to a SHA-384 digest."""
    params = resolve_slh_dsa_params(parameter_set)
    payload_sha384 = compute_archive_sha384(payload)
    msg = _canonical_signing_message(
        schema_version=ARCHIVE_ENVELOPE_SCHEMA_VERSION,
        parameter_set=params.canonical_alg,
        payload_sha384=payload_sha384,
        archive_id=archive_id,
    )
    sig_bytes = slh_dsa_sign(
        secret_key,
        msg,
        alg=params.canonical_alg,
        context=context,
        deterministic=deterministic,
    )
    pk_fp = compute_public_key_fingerprint_sha384(public_key) if public_key else ""
    return SLHDSAArchiveEnvelope(
        parameter_set=params.name,
        payload_sha384=payload_sha384,
        signature_bytes=sig_bytes,
        signature_hex=sig_bytes.hex(),
        public_key=bytes(public_key),
        public_key_fingerprint_sha384=pk_fp,
        context=context,
        archive_id=archive_id,
        schema_version=ARCHIVE_ENVELOPE_SCHEMA_VERSION,
        metadata=dict(metadata) if metadata is not None else {},
        created_utc=created_utc or _utc_now_iso(),
    )


def verify_slh_dsa_archive(
    payload: bytes,
    envelope: SLHDSAArchiveEnvelope | Mapping[str, Any],
    *,
    public_key: bytes | None = None,
    expected_pk_fingerprint_sha384: str | None = None,
    approved_parameter_sets: Collection[str] | None = None,
    verified_at_utc: str | None = None,
) -> SLHDSAVerificationReceipt:
    """Verify an archive payload against an ``SLHDSAArchiveEnvelope`` offline.

    Fails closed with deterministic reason codes on unapproved parameter sets,
    missing or malformed signatures, tampered archive payloads, public key
    fingerprint mismatches, or cryptographic verification failures.
    """
    env = envelope if isinstance(envelope, SLHDSAArchiveEnvelope) else SLHDSAArchiveEnvelope.from_dict(envelope)
    timestamp = verified_at_utc or _utc_now_iso()
    norm_param = env.parameter_set.strip().lower() if isinstance(env.parameter_set, str) else ""
    actual_payload_sha384 = compute_archive_sha384(payload)

    reasons: list[str] = []

    allowed = (
        {p.strip().lower() for p in approved_parameter_sets}
        if approved_parameter_sets is not None
        else set(APPROVED_SLH_DSA_PARAMETER_SETS)
    )
    params = SUPPORTED_SLH_DSA_PARAMS.get(norm_param) if norm_param in allowed else None
    if params is None:
        reasons.append(REASON_UNAPPROVED_PARAMETER_SET)

    expected_digest = env.payload_sha384.strip().lower() if isinstance(env.payload_sha384, str) else ""
    if not _is_valid_sha384_hex(expected_digest):
        reasons.append(REASON_INVALID_PAYLOAD_DIGEST)
    elif not hmac.compare_digest(actual_payload_sha384, expected_digest):
        reasons.append(REASON_PAYLOAD_DIGEST_MISMATCH)

    sig_bytes, sig_err = _decode_signature(env)
    if sig_err is not None:
        reasons.append(sig_err)
    elif params is not None and sig_bytes is not None and len(sig_bytes) != params.sig_bytes:
        reasons.append(REASON_INVALID_SIGNATURE_LENGTH)

    pk_bytes = bytes(public_key) if public_key is not None else bytes(env.public_key)
    pk_fingerprint = compute_public_key_fingerprint_sha384(pk_bytes) if pk_bytes else ""
    if not pk_bytes:
        reasons.append(REASON_MISSING_PUBLIC_KEY)
    else:
        if params is not None and len(pk_bytes) != params.pk_bytes:
            reasons.append(REASON_INVALID_PUBLIC_KEY_LENGTH)
        env_fp = env.public_key_fingerprint_sha384.strip().lower()
        if env_fp and not hmac.compare_digest(pk_fingerprint, env_fp):
            reasons.append(REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH)
        if expected_pk_fingerprint_sha384 is not None:
            exp_fp = expected_pk_fingerprint_sha384.strip().lower()
            if (
                not exp_fp or not hmac.compare_digest(pk_fingerprint, exp_fp)
            ) and REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH not in reasons:
                reasons.append(REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH)

    if not reasons and params is not None and sig_bytes is not None:
        signing_msg = _canonical_signing_message(
            schema_version=env.schema_version,
            parameter_set=params.canonical_alg,
            payload_sha384=expected_digest,
            archive_id=env.archive_id,
        )
        if not slh_dsa_verify(pk_bytes, signing_msg, sig_bytes, alg=params.canonical_alg, context=env.context):
            reasons.append(REASON_SIGNATURE_VERIFICATION_FAILED)

    canonical_name = params.name if params is not None else env.parameter_set
    return _build_receipt(
        parameter_set=canonical_name,
        payload_sha384=actual_payload_sha384,
        reason_codes=reasons,
        verified_at_utc=timestamp,
        archive_id=env.archive_id,
        public_key_fingerprint_sha384=pk_fingerprint,
    )


__all__ = [
    "APPROVED_SLH_DSA_PARAMETER_SETS",
    "ARCHIVE_ENVELOPE_SCHEMA_VERSION",
    "ARCHIVE_SIGNING_CONTEXT",
    "REASON_INVALID_PAYLOAD_DIGEST",
    "REASON_INVALID_PUBLIC_KEY_LENGTH",
    "REASON_INVALID_SIGNATURE_ENCODING",
    "REASON_INVALID_SIGNATURE_LENGTH",
    "REASON_MISSING_PUBLIC_KEY",
    "REASON_MISSING_SIGNATURE",
    "REASON_PAYLOAD_DIGEST_MISMATCH",
    "REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH",
    "REASON_SIGNATURE_VERIFICATION_FAILED",
    "REASON_UNAPPROVED_PARAMETER_SET",
    "SHA384_HEX_LENGTH",
    "SLHDSAArchiveEnvelope",
    "SLHDSAVerificationReceipt",
    "compute_archive_sha384",
    "compute_receipt_sha384",
    "sign_slh_dsa_archive",
    "verify_slh_dsa_archive",
]
