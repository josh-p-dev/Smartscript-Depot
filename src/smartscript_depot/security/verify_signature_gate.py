"""Fail-closed FIPS 205 SLH-DSA signature & digest verification gate.

Inspects top-level pack fields, ``metadata`` fields, and detached envelopes
without recursing into ``steps[*].params`` or ``expr`` schemas. Any forged,
tampered, malformed, deprecated, unsupported, or unverifiable signature or
digest claim fails closed.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2

_DEFAULT_DIGEST_ALG = "sha384"
_PACK_ENVELOPE_SCHEMA_VERSION = "2.0"

ENVELOPE_CONTAINER_KEYS: frozenset[str] = frozenset(
    {"envelope", "pack_envelope_v2", "pqc_envelope"}
)
SIGNATURE_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "signature",
        "sig_b64",
        "signature_b64",
        "alg",
        "signature_alg",
        "hmac_signature",
        "public_key",
        "public_key_b64",
    }
)
DIGEST_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "sha384",
        "payload_sha384",
        "digest_sha384",
        "sha256",
        "payload_sha256",
        "digest_sha256",
        "payload_digest",
        "digest_alg",
    }
)
ALL_CRYPTO_CLAIM_KEYS: frozenset[str] = (
    ENVELOPE_CONTAINER_KEYS | SIGNATURE_CLAIM_KEYS | DIGEST_CLAIM_KEYS
)

_SHA384_KEYS: frozenset[str] = frozenset({"sha384", "payload_sha384", "digest_sha384"})
_SHA256_KEYS: frozenset[str] = frozenset({"sha256", "payload_sha256", "digest_sha256"})
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DIGEST_LENGTHS: dict[str, int] = {"sha256": 64, "sha384": 96, "sha512": 128}


@dataclass(frozen=True)
class SignatureGateResult:
    """Structured fail-closed outcome for :func:`verify_signature_gate`."""

    ok: bool
    signature_present: bool
    signature_verified: bool
    digest_present: bool
    digest_verified: bool | None
    reason: str | None
    message: str
    alg: str = ""
    digest_alg: str = ""
    key_id: str = ""
    checked_fields: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gate result to a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "signature_present": self.signature_present,
            "signature_verified": self.signature_verified,
            "digest_present": self.digest_present,
            "digest_verified": self.digest_verified,
            "reason": self.reason,
            "message": self.message,
            "alg": self.alg,
            "digest_alg": self.digest_alg,
            "key_id": self.key_id,
            "checked_fields": list(self.checked_fields),
        }


def extract_signature_claims(pack_mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Extract cryptographic claims from top-level and ``metadata`` keys only.

    Never recurses into ``steps[*].params`` or ``expr`` so JSON schema
    properties like ``{"sha256": {"type": "string"}}`` inside step definitions
    are never misidentified as pack digests.
    """
    checked: list[str] = []
    envelopes: list[tuple[str, Any]] = []
    digests: list[tuple[str, str, Any]] = []
    sig_fields: dict[str, Any] = {}
    malformed: list[tuple[str, str]] = []

    def _scan_scope(scope: Mapping[str, Any], prefix: str) -> None:
        raw_digest_alg = scope.get("digest_alg")
        scope_digest_alg = (
            raw_digest_alg.strip().lower()
            if isinstance(raw_digest_alg, str) and raw_digest_alg.strip()
            else ""
        )
        if "digest_alg" in scope:
            checked.append(f"{prefix}digest_alg")
            if not isinstance(raw_digest_alg, str) or not raw_digest_alg.strip():
                malformed.append((f"{prefix}digest_alg", "digest_alg must be a non-empty string"))

        for key in sorted(scope):
            if key not in ALL_CRYPTO_CLAIM_KEYS or key == "digest_alg":
                continue
            field_path = f"{prefix}{key}"
            val = scope[key]
            checked.append(field_path)

            if key in ENVELOPE_CONTAINER_KEYS:
                envelopes.append((field_path, val))
                continue

            if key == "signature":
                if isinstance(val, Mapping):
                    _scan_signature_mapping(val, f"{field_path}.")
                elif isinstance(val, str):
                    if not val.strip():
                        malformed.append((field_path, "signature must be non-empty"))
                    else:
                        sig_fields.setdefault("signature_b64", val)
                else:
                    malformed.append(
                        (field_path, f"signature must be a mapping or string, got {type(val).__name__}")
                    )
                continue

            if key in SIGNATURE_CLAIM_KEYS:
                if not isinstance(val, str) or not val.strip():
                    malformed.append((field_path, f"{key} must be a non-empty string"))
                else:
                    norm_key = "signature_b64" if key in {"sig_b64", "signature_b64"} else key
                    norm_key = "alg" if norm_key == "signature_alg" else norm_key
                    sig_fields.setdefault(norm_key, val)
                continue

            if key in _SHA384_KEYS:
                digests.append((field_path, "sha384", val))
            elif key in _SHA256_KEYS:
                digests.append((field_path, "sha256", val))
            elif key == "payload_digest":
                inferred = scope_digest_alg or _DEFAULT_DIGEST_ALG
                digests.append((field_path, inferred, val))

    def _scan_signature_mapping(sig_map: Mapping[str, Any], prefix: str) -> None:
        raw_dalg = sig_map.get("digest_alg")
        sig_digest_alg = (
            raw_dalg.strip().lower()
            if isinstance(raw_dalg, str) and raw_dalg.strip()
            else ""
        )
        if "digest_alg" in sig_map:
            checked.append(f"{prefix}digest_alg")
            if not isinstance(raw_dalg, str) or not raw_dalg.strip():
                malformed.append((f"{prefix}digest_alg", "digest_alg must be a non-empty string"))
            else:
                sig_fields.setdefault("digest_alg", sig_digest_alg)

        for key in sorted(sig_map):
            if key == "digest_alg":
                continue
            field_path = f"{prefix}{key}"
            val = sig_map[key]
            checked.append(field_path)
            if key in _SHA384_KEYS:
                digests.append((field_path, "sha384", val))
            elif key in _SHA256_KEYS:
                digests.append((field_path, "sha256", val))
            elif key == "payload_digest":
                digests.append((field_path, sig_digest_alg or _DEFAULT_DIGEST_ALG, val))
                if isinstance(val, str) and val.strip():
                    sig_fields.setdefault("payload_digest", val)
            elif key in {"sig_b64", "signature_b64"}:
                if not isinstance(val, str) or not val.strip():
                    malformed.append((field_path, f"{key} must be a non-empty string"))
                else:
                    sig_fields.setdefault("signature_b64", val)
            elif key in {"alg", "signature_alg"}:
                if not isinstance(val, str) or not val.strip():
                    malformed.append((field_path, f"{key} must be a non-empty string"))
                else:
                    sig_fields.setdefault("alg", val)
            elif key in {"key_id", "schema_version", "created_utc"}:
                if not isinstance(val, str):
                    malformed.append((field_path, f"{key} must be a string"))
                else:
                    sig_fields.setdefault(key, val)

    _scan_scope(pack_mapping, "")
    metadata = pack_mapping.get("metadata")
    if isinstance(metadata, Mapping):
        _scan_scope(metadata, "metadata.")

    return {
        "checked_fields": tuple(checked),
        "envelopes": envelopes,
        "digests": digests,
        "sig_fields": sig_fields,
        "malformed": malformed,
    }


def strip_signature_claims(pack_mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``pack_mapping`` with top-level & ``metadata`` crypto keys removed."""
    cleaned: dict[str, Any] = {}
    for key, val in pack_mapping.items():
        if key in ALL_CRYPTO_CLAIM_KEYS:
            continue
        if key == "metadata" and isinstance(val, Mapping):
            cleaned_meta = {
                mk: mv for mk, mv in val.items() if mk not in ALL_CRYPTO_CLAIM_KEYS
            }
            cleaned[key] = cleaned_meta
        else:
            cleaned[key] = val
    return cleaned


def _load_pack_mapping(
    pack: Mapping[str, Any] | Path | str,
    raw_bytes: bytes | None,
) -> tuple[Mapping[str, Any] | None, bytes | None, str | None]:
    """Normalize pack input into a mapping and optional raw bytes."""
    if isinstance(pack, Mapping):
        return pack, raw_bytes, None
    if isinstance(pack, (Path, str)):
        path = Path(pack)
        try:
            loaded_bytes = raw_bytes if raw_bytes is not None else path.read_bytes()
            parsed = json.loads(loaded_bytes.decode("utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, raw_bytes, f"Failed to load pack JSON: {exc}"
        if not isinstance(parsed, Mapping):
            return None, loaded_bytes, "Pack JSON root must be an object."
        return parsed, loaded_bytes, None
    return None, raw_bytes, f"Unsupported pack type: {type(pack).__name__}"


def _verify_digests(
    digests: list[tuple[str, str, Any]],
    *,
    unsigned_bytes: bytes,
    raw_bytes: bytes | None,
) -> tuple[bool, str | None, str, str]:
    """Validate and verify all declared digest claims against unsigned/raw bytes."""
    last_alg = ""
    for field_path, digest_alg, raw_val in digests:
        norm_alg = digest_alg.strip().lower()
        last_alg = norm_alg
        expected_len = _DIGEST_LENGTHS.get(norm_alg)
        if expected_len is None:
            return (
                False,
                "INVALID_DIGEST_FORMAT",
                f"Unsupported digest algorithm {digest_alg!r} on {field_path}.",
                norm_alg,
            )
        if not isinstance(raw_val, str) or len(raw_val) != expected_len or not _HEX_RE.match(raw_val):
            return (
                False,
                "INVALID_DIGEST_FORMAT",
                f"Digest field {field_path} must be a {expected_len}-char hex {norm_alg} string.",
                norm_alg,
            )
        claimed = raw_val.lower()
        if claimed == "0" * expected_len:
            return (
                False,
                "DIGEST_MISMATCH",
                f"Digest field {field_path} is all-zeroes (forged/placeholder digest).",
                norm_alg,
            )
        expected_unsigned = hashlib.new(norm_alg, unsigned_bytes).hexdigest()
        matches_unsigned = hmac.compare_digest(expected_unsigned, claimed)
        matches_raw = False
        if raw_bytes is not None:
            expected_raw = hashlib.new(norm_alg, raw_bytes).hexdigest()
            matches_raw = hmac.compare_digest(expected_raw, claimed)
        if not (matches_unsigned or matches_raw):
            return (
                False,
                "DIGEST_MISMATCH",
                f"Digest mismatch on {field_path} ({norm_alg}).",
                norm_alg,
            )
    return True, None, "All declared digests verified.", last_alg


def _resolve_public_key(
    key_id: str,
    *,
    public_key: bytes | None,
    trusted_keys: Mapping[str, bytes] | None,
) -> tuple[bytes | None, str | None, str]:
    """Resolve verifying public key, failing closed when missing or untrusted."""
    if public_key is not None:
        return public_key, None, ""
    if trusted_keys is not None and len(trusted_keys) > 0:
        if key_id and key_id in trusted_keys:
            return trusted_keys[key_id], None, ""
        return (
            None,
            "UNTRUSTED_KEY",
            f"Signing key_id {key_id!r} is not present in trusted_keys.",
        )
    return (
        None,
        "MISSING_PUBLIC_KEY",
        "Signature claim present but no verifying public_key or trusted_keys provided.",
    )


def _extract_envelope_candidate(
    envelope: PackEnvelopeV2 | Mapping[str, Any] | None,
    claims: dict[str, Any],
) -> tuple[PackEnvelopeV2 | None, bool, str | None, str]:
    """Extract a ``PackEnvelopeV2`` candidate from explicit envelope, embedded envelope, or sig_fields.

    Returns ``(env_obj, is_detached, error_code, error_message)``.
    """
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2

    if envelope is not None:
        if isinstance(envelope, PackEnvelopeV2):
            return envelope, True, None, ""
        if isinstance(envelope, Mapping):
            return PackEnvelopeV2.from_dict(envelope), True, None, ""
        return (
            None,
            True,
            "MALFORMED_SIGNATURE_FIELD",
            f"Envelope must be PackEnvelopeV2 or mapping, got {type(envelope).__name__}.",
        )

    embedded_envs: list[tuple[str, Any]] = claims["envelopes"]
    if embedded_envs:
        field_path, raw_env = embedded_envs[0]
        if isinstance(raw_env, PackEnvelopeV2):
            return raw_env, False, None, ""
        if isinstance(raw_env, Mapping):
            return PackEnvelopeV2.from_dict(raw_env), False, None, ""
        return (
            None,
            False,
            "MALFORMED_SIGNATURE_FIELD",
            f"Embedded {field_path} must be a mapping, got {type(raw_env).__name__}.",
        )

    sig_fields: dict[str, Any] = claims["sig_fields"]
    if sig_fields:
        return (
            PackEnvelopeV2(
                schema_version=str(sig_fields.get("schema_version", _PACK_ENVELOPE_SCHEMA_VERSION)),
                alg=str(sig_fields.get("alg", "")),
                digest_alg=str(sig_fields.get("digest_alg", _DEFAULT_DIGEST_ALG)),
                payload_digest=str(sig_fields.get("payload_digest", "")),
                key_id=str(sig_fields.get("key_id", "")),
                signature_b64=str(sig_fields.get("signature_b64", "")),
                created_utc=str(sig_fields.get("created_utc", "")),
            ),
            False,
            None,
            "",
        )

    return None, False, None, ""


def verify_signature_gate(
    pack: Mapping[str, Any] | Path | str,
    *,
    raw_bytes: bytes | None = None,
    envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
    public_key: bytes | None = None,
    trusted_keys: Mapping[str, bytes] | None = None,
    require_signature: bool = False,
    pqc_strict: bool = True,
) -> SignatureGateResult:
    """Fail-closed FIPS 205 signature and digest verification gate."""
    pack_map, loaded_bytes, load_err = _load_pack_mapping(pack, raw_bytes)
    if pack_map is None:
        return SignatureGateResult(
            ok=False,
            signature_present=False,
            signature_verified=False,
            digest_present=False,
            digest_verified=None,
            reason="MALFORMED_SIGNATURE_FIELD",
            message=load_err or "Malformed pack input.",
        )

    claims = extract_signature_claims(pack_map)
    checked_fields: tuple[str, ...] = claims["checked_fields"]
    malformed: list[tuple[str, str]] = claims["malformed"]
    digests: list[tuple[str, str, Any]] = claims["digests"]
    has_sig_claims = bool(
        envelope is not None or claims["envelopes"] or claims["sig_fields"]
    )
    has_digest_claims = bool(digests)

    if malformed:
        field_path, err_msg = malformed[0]
        return SignatureGateResult(
            ok=False,
            signature_present=has_sig_claims or True,
            signature_verified=False,
            digest_present=has_digest_claims,
            digest_verified=False if has_digest_claims else None,
            reason="MALFORMED_SIGNATURE_FIELD",
            message=f"Malformed cryptographic field {field_path}: {err_msg}",
            checked_fields=checked_fields,
        )

    if not has_sig_claims and not has_digest_claims:
        if require_signature:
            return SignatureGateResult(
                ok=False,
                signature_present=False,
                signature_verified=False,
                digest_present=False,
                digest_verified=None,
                reason="SIGNATURE_REQUIRED_MISSING",
                message="Signature is required but no signature or envelope was provided.",
                checked_fields=checked_fields,
            )
        return SignatureGateResult(
            ok=True,
            signature_present=False,
            signature_verified=False,
            digest_present=False,
            digest_verified=None,
            reason="UNSIGNED_PACK",
            message="Pack is unsigned (no signature or digest claims present).",
            checked_fields=checked_fields,
        )

    from smartscript_depot.verification.pqc_envelope import (
        DEPRECATED_ALGS,
        canonicalize_pack_payload,
        verify_pack_envelope,
    )
    from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS

    unsigned_map = strip_signature_claims(pack_map)
    unsigned_bytes = canonicalize_pack_payload(unsigned_map)

    digest_verified: bool | None = None
    verified_digest_alg = ""
    if has_digest_claims:
        d_ok, d_reason, d_msg, verified_digest_alg = _verify_digests(
            digests,
            unsigned_bytes=unsigned_bytes,
            raw_bytes=loaded_bytes,
        )
        if not d_ok:
            return SignatureGateResult(
                ok=False,
                signature_present=has_sig_claims,
                signature_verified=False,
                digest_present=True,
                digest_verified=False,
                reason=d_reason,
                message=d_msg,
                digest_alg=verified_digest_alg,
                checked_fields=checked_fields,
            )
        digest_verified = True

    if not has_sig_claims:
        if require_signature:
            return SignatureGateResult(
                ok=False,
                signature_present=False,
                signature_verified=False,
                digest_present=True,
                digest_verified=digest_verified,
                reason="SIGNATURE_REQUIRED_MISSING",
                message="Digest verified, but a FIPS 205 signature is required.",
                digest_alg=verified_digest_alg,
                checked_fields=checked_fields,
            )
        return SignatureGateResult(
            ok=True,
            signature_present=False,
            signature_verified=False,
            digest_present=True,
            digest_verified=True,
            reason="UNSIGNED_PACK",
            message="Declared digest verified; pack has no cryptographic signature.",
            digest_alg=verified_digest_alg,
            checked_fields=checked_fields,
        )

    env_obj, is_detached, env_err, env_msg = _extract_envelope_candidate(envelope, claims)
    if env_obj is None:
        return SignatureGateResult(
            ok=False,
            signature_present=True,
            signature_verified=False,
            digest_present=has_digest_claims,
            digest_verified=digest_verified,
            reason=env_err or "MALFORMED_SIGNATURE_FIELD",
            message=env_msg or "Malformed signature envelope.",
            digest_alg=verified_digest_alg,
            checked_fields=checked_fields,
        )

    norm_alg = env_obj.alg.strip().lower()
    norm_digest_alg = env_obj.digest_alg.strip().lower() or verified_digest_alg
    if norm_alg in DEPRECATED_ALGS:
        return SignatureGateResult(
            ok=False,
            signature_present=True,
            signature_verified=False,
            digest_present=has_digest_claims or bool(env_obj.payload_digest),
            digest_verified=digest_verified,
            reason="DEPRECATED_ALG_BLOCKED",
            message=f"Deprecated signature algorithm {env_obj.alg!r} is blocked.",
            alg=norm_alg,
            digest_alg=norm_digest_alg,
            key_id=env_obj.key_id,
            checked_fields=checked_fields,
        )

    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS:
        return SignatureGateResult(
            ok=False,
            signature_present=True,
            signature_verified=False,
            digest_present=has_digest_claims or bool(env_obj.payload_digest),
            digest_verified=digest_verified,
            reason="UNSUPPORTED_SIGNATURE_ALG",
            message=(
                f"Unsupported signature algorithm {env_obj.alg!r}; "
                f"supported: {sorted(SUPPORTED_SLH_DSA_PARAMS)}."
            ),
            alg=norm_alg,
            digest_alg=norm_digest_alg,
            key_id=env_obj.key_id,
            checked_fields=checked_fields,
        )

    resolved_pk, pk_err, pk_msg = _resolve_public_key(
        env_obj.key_id,
        public_key=public_key,
        trusted_keys=trusted_keys,
    )
    if resolved_pk is None:
        return SignatureGateResult(
            ok=False,
            signature_present=True,
            signature_verified=False,
            digest_present=has_digest_claims or bool(env_obj.payload_digest),
            digest_verified=digest_verified,
            reason=pk_err or "MISSING_PUBLIC_KEY",
            message=pk_msg,
            alg=norm_alg,
            digest_alg=norm_digest_alg,
            key_id=env_obj.key_id,
            checked_fields=checked_fields,
        )

    verify_res = verify_pack_envelope(
        unsigned_bytes,
        env_obj,
        public_key=resolved_pk,
        pqc_strict=pqc_strict,
    )
    if not verify_res.ok and is_detached and loaded_bytes is not None:
        verify_res = verify_pack_envelope(
            loaded_bytes,
            env_obj,
            public_key=resolved_pk,
            pqc_strict=pqc_strict,
        )

    if not verify_res.ok:
        return SignatureGateResult(
            ok=False,
            signature_present=True,
            signature_verified=False,
            digest_present=has_digest_claims or bool(env_obj.payload_digest),
            digest_verified=False if env_obj.payload_digest else digest_verified,
            reason=verify_res.error or "SIGNATURE_INVALID",
            message=f"FIPS 205 signature verification failed: {verify_res.error or 'SIGNATURE_INVALID'}.",
            alg=norm_alg,
            digest_alg=norm_digest_alg,
            key_id=env_obj.key_id,
            checked_fields=checked_fields,
        )

    return SignatureGateResult(
        ok=True,
        signature_present=True,
        signature_verified=True,
        digest_present=True,
        digest_verified=True,
        reason=None,
        message="FIPS 205 SLH-DSA signature and digest verified.",
        alg=verify_res.alg,
        digest_alg=verify_res.digest_alg,
        key_id=verify_res.key_id,
        checked_fields=checked_fields,
    )


__all__ = [
    "ALL_CRYPTO_CLAIM_KEYS",
    "DIGEST_CLAIM_KEYS",
    "ENVELOPE_CONTAINER_KEYS",
    "SIGNATURE_CLAIM_KEYS",
    "SignatureGateResult",
    "extract_signature_claims",
    "strip_signature_claims",
    "verify_signature_gate",
]
