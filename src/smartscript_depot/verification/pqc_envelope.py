"""Post-quantum Pack Envelope v2 signing and verification (FIPS 205 + SHA-384).

Defaults to ``slh-dsa-shake-256f`` and ``sha384`` with fail-closed crypto-agility:
legacy ``ed25519`` is marked strictly deprecated/read-only and blocked under
``pqc_strict=True`` with ``error="DEPRECATED_ALG_BLOCKED"``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification.attestation_chain_exporter import (
    APPROVED_DIGEST_ALGS,
    APPROVED_SIGNATURE_ALGS,
    ATTESTATION_CHAIN_SCHEMA_VERSION,
    GENESIS_PARENT_DIGEST_SHA384,
    AttestationAuditExport,
    AttestationChainVerificationResult,
    AttestationLink,
    compute_link_digest_sha384,
    export_transparency_audit,
    verify_attestation_chain,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SUPPORTED_SLH_DSA_PARAMS,
    resolve_slh_dsa_params,
)
from smartscript_depot.verification.pqc_slh_dsa import sign as slh_dsa_sign
from smartscript_depot.verification.pqc_slh_dsa import verify as slh_dsa_verify

PACK_ENVELOPE_SCHEMA_VERSION = "2.0"
DEFAULT_PQC_ALG = "slh-dsa-shake-256f"
DEFAULT_DIGEST_ALG = "sha384"
DEPRECATED_ALGS: frozenset[str] = frozenset({"ed25519"})
SUPPORTED_DIGEST_ALGS: frozenset[str] = frozenset({"sha384", "sha512"})
_ENVELOPE_SIGNING_DOMAIN = b"smartscript-depot:pack-envelope:v2"


@dataclass(frozen=True)
class PackEnvelopeV2:
    """Detached post-quantum signature envelope for a SmartScript pack."""

    schema_version: str = PACK_ENVELOPE_SCHEMA_VERSION
    alg: str = DEFAULT_PQC_ALG
    digest_alg: str = DEFAULT_DIGEST_ALG
    payload_digest: str = ""
    key_id: str = ""
    signature_b64: str = ""
    created_utc: str = ""

    def to_dict(self) -> dict[str, str]:
        """Serialize envelope fields to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "alg": self.alg,
            "digest_alg": self.digest_alg,
            "payload_digest": self.payload_digest,
            "key_id": self.key_id,
            "signature_b64": self.signature_b64,
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackEnvelopeV2:
        """Construct a ``PackEnvelopeV2`` from a mapping."""
        return cls(
            schema_version=str(data.get("schema_version", "")),
            alg=str(data.get("alg", "")),
            digest_alg=str(data.get("digest_alg", "")),
            payload_digest=str(data.get("payload_digest", "")),
            key_id=str(data.get("key_id", "")),
            signature_b64=str(data.get("signature_b64", "")),
            created_utc=str(data.get("created_utc", "")),
        )


@dataclass(frozen=True)
class PackEnvelopeVerificationResult:
    """Structured fail-closed verification outcome for ``PackEnvelopeV2``."""

    ok: bool
    error: str | None = None
    alg: str = ""
    digest_alg: str = ""
    key_id: str = ""
    payload_digest: str = ""
    deprecated_alg: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "error": self.error,
            "alg": self.alg,
            "digest_alg": self.digest_alg,
            "key_id": self.key_id,
            "payload_digest": self.payload_digest,
            "deprecated_alg": self.deprecated_alg,
        }


def canonicalize_pack_payload(pack_payload: Mapping[str, Any] | bytes | str) -> bytes:
    """Encode a pack payload deterministically as UTF-8 bytes."""
    if isinstance(pack_payload, bytes):
        return pack_payload
    if isinstance(pack_payload, str):
        return pack_payload.encode("utf-8")
    if isinstance(pack_payload, Mapping):
        return json.dumps(pack_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    raise TypeError(f"Unsupported pack_payload type: {type(pack_payload).__name__}")


def compute_payload_digest(
    pack_payload: Mapping[str, Any] | bytes | str,
    *,
    digest_alg: str = DEFAULT_DIGEST_ALG,
) -> str:
    """Compute a hex digest of ``pack_payload`` using ``digest_alg`` (default ``sha384``)."""
    norm_digest = digest_alg.strip().lower()
    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        raise ValueError(f"Unsupported digest_alg {digest_alg!r}; supported: {sorted(SUPPORTED_DIGEST_ALGS)}")
    raw = canonicalize_pack_payload(pack_payload)
    return hashlib.new(norm_digest, raw).hexdigest()


def _signing_bytes(
    *,
    schema_version: str,
    alg: str,
    digest_alg: str,
    payload_digest: str,
    key_id: str,
    created_utc: str,
) -> bytes:
    """Construct canonical bytes signed by the SLH-DSA key."""
    body = {
        "schema_version": schema_version,
        "alg": alg,
        "digest_alg": digest_alg,
        "payload_digest": payload_digest,
        "key_id": key_id,
        "created_utc": created_utc,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_pack_envelope(
    pack_payload: Mapping[str, Any] | bytes | str,
    *,
    secret_key: bytes,
    key_id: str,
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    created_utc: str | None = None,
    context: bytes = _ENVELOPE_SIGNING_DOMAIN,
    deterministic: bool = False,
) -> PackEnvelopeV2:
    """Sign a SmartScript pack payload and return a ``PackEnvelopeV2``."""
    params = resolve_slh_dsa_params(alg)
    norm_digest = digest_alg.strip().lower()
    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        raise ValueError(f"Unsupported digest_alg {digest_alg!r}; supported: {sorted(SUPPORTED_DIGEST_ALGS)}")
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("key_id must be a non-empty string")

    timestamp = created_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    payload_digest = compute_payload_digest(pack_payload, digest_alg=norm_digest)
    msg = _signing_bytes(
        schema_version=PACK_ENVELOPE_SCHEMA_VERSION,
        alg=params.canonical_alg,
        digest_alg=norm_digest,
        payload_digest=payload_digest,
        key_id=key_id.strip(),
        created_utc=timestamp,
    )
    sig_bytes = slh_dsa_sign(
        secret_key,
        msg,
        alg=params.canonical_alg,
        context=context,
        deterministic=deterministic,
    )
    return PackEnvelopeV2(
        schema_version=PACK_ENVELOPE_SCHEMA_VERSION,
        alg=params.canonical_alg,
        digest_alg=norm_digest,
        payload_digest=payload_digest,
        key_id=key_id.strip(),
        signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
        created_utc=timestamp,
    )


def verify_pack_envelope(
    pack_payload: Mapping[str, Any] | bytes | str,
    envelope: PackEnvelopeV2 | Mapping[str, Any],
    *,
    public_key: bytes,
    pqc_strict: bool = True,
    context: bytes = _ENVELOPE_SIGNING_DOMAIN,
) -> PackEnvelopeVerificationResult:
    """Verify a ``PackEnvelopeV2`` against ``pack_payload`` and ``public_key``.

    Fails closed on deprecated algorithms (when ``pqc_strict=True``), unsupported
    algorithms, digest mismatches, malformed base64, or invalid signatures.
    """
    env = envelope if isinstance(envelope, PackEnvelopeV2) else PackEnvelopeV2.from_dict(envelope)
    norm_alg = env.alg.strip().lower()
    norm_digest = env.digest_alg.strip().lower()

    if norm_alg in DEPRECATED_ALGS:
        if pqc_strict:
            return PackEnvelopeVerificationResult(
                ok=False,
                error="DEPRECATED_ALG_BLOCKED",
                alg=norm_alg,
                digest_alg=norm_digest,
                key_id=env.key_id,
                payload_digest=env.payload_digest,
                deprecated_alg=True,
            )
        return PackEnvelopeVerificationResult(
            ok=False,
            error="LEGACY_VERIFIER_UNAVAILABLE",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=env.payload_digest,
            deprecated_alg=True,
        )

    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS:
        return PackEnvelopeVerificationResult(
            ok=False,
            error="UNSUPPORTED_ALG",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=env.payload_digest,
        )

    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        return PackEnvelopeVerificationResult(
            ok=False,
            error="UNSUPPORTED_DIGEST_ALG",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=env.payload_digest,
        )

    try:
        computed_digest = compute_payload_digest(pack_payload, digest_alg=norm_digest)
    except (TypeError, ValueError):
        return PackEnvelopeVerificationResult(
            ok=False,
            error="SIGNATURE_INVALID",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=env.payload_digest,
        )

    if not hmac.compare_digest(computed_digest, env.payload_digest):
        return PackEnvelopeVerificationResult(
            ok=False,
            error="SIGNATURE_INVALID",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=computed_digest,
        )

    try:
        sig_bytes = base64.b64decode(env.signature_b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return PackEnvelopeVerificationResult(
            ok=False,
            error="SIGNATURE_INVALID",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=computed_digest,
        )

    msg = _signing_bytes(
        schema_version=env.schema_version,
        alg=norm_alg,
        digest_alg=norm_digest,
        payload_digest=env.payload_digest,
        key_id=env.key_id,
        created_utc=env.created_utc,
    )
    if not slh_dsa_verify(public_key, msg, sig_bytes, alg=norm_alg, context=context):
        return PackEnvelopeVerificationResult(
            ok=False,
            error="SIGNATURE_INVALID",
            alg=norm_alg,
            digest_alg=norm_digest,
            key_id=env.key_id,
            payload_digest=computed_digest,
        )

    return PackEnvelopeVerificationResult(
        ok=True,
        error=None,
        alg=norm_alg,
        digest_alg=norm_digest,
        key_id=env.key_id,
        payload_digest=computed_digest,
    )


__all__ = [
    "APPROVED_DIGEST_ALGS",
    "APPROVED_SIGNATURE_ALGS",
    "ATTESTATION_CHAIN_SCHEMA_VERSION",
    "DEFAULT_DIGEST_ALG",
    "DEFAULT_PQC_ALG",
    "DEPRECATED_ALGS",
    "GENESIS_PARENT_DIGEST_SHA384",
    "PACK_ENVELOPE_SCHEMA_VERSION",
    "SUPPORTED_DIGEST_ALGS",
    "AttestationAuditExport",
    "AttestationChainVerificationResult",
    "AttestationLink",
    "PackEnvelopeV2",
    "PackEnvelopeVerificationResult",
    "canonicalize_pack_payload",
    "compute_link_digest_sha384",
    "compute_payload_digest",
    "export_transparency_audit",
    "sign_pack_envelope",
    "verify_attestation_chain",
    "verify_pack_envelope",
]
