"""PQC dual-signature migration verifier (RFC 8032 Ed25519 + NIST FIPS 205 SLH-DSA).

Enforces staged cryptographic transition policies (``dual_optional``,
``dual_required``, ``pqc_only``) with fail-closed downgrade protection and
canonical payload digest binding. Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification.pqc_dual_sig_continuity_verifier import (
    APPROVED_PQC_FAMILIES,
    CLASSICAL_ONLY_ALGS,
    CONTINUITY_SCHEMA_VERSION,
    GENESIS_TRANSITION_DIGEST_SHA384,
    DualSigContinuityReceipt,
    DualSigTransitionRecord,
    build_dual_sig_transition_record,
    verify_pqc_dual_sig_continuity,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    SUPPORTED_DIGEST_ALGS,
    compute_payload_digest,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SUPPORTED_SLH_DSA_PARAMS,
    resolve_slh_dsa_params,
)
from smartscript_depot.verification.pqc_slh_dsa import sign as slh_dsa_sign
from smartscript_depot.verification.pqc_slh_dsa import verify as slh_dsa_verify

DUAL_SIG_SCHEMA_VERSION = "pqc_dual_sig.v1"
POLICY_DUAL_OPTIONAL = "dual_optional"
POLICY_DUAL_REQUIRED = "dual_required"
POLICY_PQC_ONLY = "pqc_only"
SUPPORTED_MIGRATION_POLICIES: frozenset[str] = frozenset(
    {POLICY_DUAL_OPTIONAL, POLICY_DUAL_REQUIRED, POLICY_PQC_ONLY}
)

_DUAL_SIG_DOMAIN = b"smartscript-depot:pqc-dual-sig:v1"

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (Edwards25519 + SHA-512)
# ---------------------------------------------------------------------------

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_KEY_BYTES = 32
_ED25519_SIG_BYTES = 64

_Point = tuple[int, int, int, int]  # Extended coordinates (X, Y, Z, T)


def _ed_recover_x(y: int, sign_bit: int) -> int | None:
    if y >= _ED25519_P:
        return None
    x2 = ((y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return None if sign_bit else 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if (x & 1) != sign_bit:
        x = _ED25519_P - x
    return x


def _ed_point_add(p1: _Point, p2: _Point) -> _Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed_point_mul(scalar: int, point: _Point) -> _Point:
    acc: _Point = (0, 1, 1, 0)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return acc


def _ed_point_equal(p1: _Point, p2: _Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED25519_P == 0 and (y1 * z2 - y2 * z1) % _ED25519_P == 0


def _ed_point_encode(point: _Point) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED25519_P - 2, _ED25519_P)
    nx = (x * z_inv) % _ED25519_P
    ny = (y * z_inv) % _ED25519_P
    encoded = ny | ((nx & 1) << 255)
    return encoded.to_bytes(_ED25519_KEY_BYTES, "little")


def _ed_point_decode(data: bytes) -> _Point | None:
    if len(data) != _ED25519_KEY_BYTES:
        return None
    raw = int.from_bytes(data, "little")
    y = raw & ((1 << 255) - 1)
    sign_bit = raw >> 255
    x = _ed_recover_x(y, sign_bit)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


_ED25519_GY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_GX = _ed_recover_x(_ED25519_GY, 0)
if _ED25519_GX is None:  # pragma: no cover - mathematical invariant
    raise RuntimeError("Failed to initialize Ed25519 base point")
_ED25519_BASE: _Point = (_ED25519_GX, _ED25519_GY, 1, (_ED25519_GX * _ED25519_GY) % _ED25519_P)


def _ed_expand_seed(seed: bytes) -> tuple[int, bytes]:
    if not isinstance(seed, bytes) or len(seed) != _ED25519_KEY_BYTES:
        raise ValueError(f"Ed25519 secret seed must be {_ED25519_KEY_BYTES} bytes")
    digest = hashlib.sha512(seed).digest()
    clamped = bytearray(digest[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    scalar = int.from_bytes(clamped, "little")
    return scalar, digest[32:]


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed."""
    scalar, _ = _ed_expand_seed(seed)
    return _ed_point_encode(_ed_point_mul(scalar, _ED25519_BASE))


def ed25519_generate_keypair(*, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an Ed25519 ``(public_key, secret_seed)`` 32-byte keypair."""
    secret_seed = secrets.token_bytes(_ED25519_KEY_BYTES) if seed is None else seed
    public_key = ed25519_public_key_from_seed(secret_seed)
    return public_key, secret_seed


def ed25519_sign(secret_seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a 32-byte Ed25519 ``secret_seed`` per RFC 8032."""
    scalar, prefix = _ed_expand_seed(secret_seed)
    pub_bytes = _ed_point_encode(_ed_point_mul(scalar, _ED25519_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_bytes = _ed_point_encode(_ed_point_mul(r, _ED25519_BASE))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _ED25519_L
    s = (r + k * scalar) % _ED25519_L
    return r_bytes + s.to_bytes(_ED25519_KEY_BYTES, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature, failing closed on any invalid input."""
    if (
        not isinstance(public_key, bytes)
        or not isinstance(message, bytes)
        or not isinstance(signature, bytes)
    ):
        return False
    if len(public_key) != _ED25519_KEY_BYTES or len(signature) != _ED25519_SIG_BYTES:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    a_point = _ed_point_decode(public_key)
    r_point = _ed_point_decode(r_bytes)
    if a_point is None or r_point is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _ED25519_L
    lhs = _ed_point_mul(8 * s, _ED25519_BASE)
    rhs = _ed_point_add(_ed_point_mul(8, r_point), _ed_point_mul(8 * k, a_point))
    return _ed_point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Dual-Signature Bundle & Migration Policy Verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DualSigBundle:
    """Detached dual-signature bundle binding Ed25519 and/or SLH-DSA to one payload digest."""

    schema_version: str = DUAL_SIG_SCHEMA_VERSION
    digest_alg: str = DEFAULT_DIGEST_ALG
    payload_digest: str = ""
    ed25519_payload_digest: str | None = None
    slh_dsa_payload_digest: str | None = None
    ed25519_signature_b64: str | None = None
    slh_dsa_signature_b64: str | None = None
    slh_dsa_alg: str = DEFAULT_PQC_ALG
    ed25519_key_id: str = ""
    slh_dsa_key_id: str = ""
    created_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize bundle to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "digest_alg": self.digest_alg,
            "payload_digest": self.payload_digest,
            "ed25519_payload_digest": self.ed25519_payload_digest,
            "slh_dsa_payload_digest": self.slh_dsa_payload_digest,
            "ed25519_signature_b64": self.ed25519_signature_b64,
            "slh_dsa_signature_b64": self.slh_dsa_signature_b64,
            "slh_dsa_alg": self.slh_dsa_alg,
            "ed25519_key_id": self.ed25519_key_id,
            "slh_dsa_key_id": self.slh_dsa_key_id,
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DualSigBundle:
        """Construct a ``DualSigBundle`` from a mapping."""
        if not isinstance(data, Mapping):
            raise TypeError(f"Expected Mapping for DualSigBundle, got {type(data).__name__}")

        def _opt_str(key: str) -> str | None:
            raw = data.get(key)
            if raw is None:
                return None
            return str(raw)

        return cls(
            schema_version=str(data.get("schema_version", "")),
            digest_alg=str(data.get("digest_alg", "")),
            payload_digest=str(data.get("payload_digest", "")),
            ed25519_payload_digest=_opt_str("ed25519_payload_digest"),
            slh_dsa_payload_digest=_opt_str("slh_dsa_payload_digest"),
            ed25519_signature_b64=_opt_str("ed25519_signature_b64"),
            slh_dsa_signature_b64=_opt_str("slh_dsa_signature_b64"),
            slh_dsa_alg=str(data.get("slh_dsa_alg", DEFAULT_PQC_ALG)),
            ed25519_key_id=str(data.get("ed25519_key_id", "")),
            slh_dsa_key_id=str(data.get("slh_dsa_key_id", "")),
            created_utc=str(data.get("created_utc", "")),
        )


@dataclass(frozen=True)
class DualSigMigrationReceipt:
    """Structured fail-closed receipt for dual-signature migration verification."""

    valid: bool
    downgrade_blocked: bool
    policy_mode: str
    payload_digest: str
    digest_alg: str
    ed25519_present: bool
    slh_dsa_present: bool
    ed25519_valid: bool | None
    slh_dsa_valid: bool | None
    reason: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "downgrade_blocked": self.downgrade_blocked,
            "policy_mode": self.policy_mode,
            "payload_digest": self.payload_digest,
            "digest_alg": self.digest_alg,
            "ed25519_present": self.ed25519_present,
            "slh_dsa_present": self.slh_dsa_present,
            "ed25519_valid": self.ed25519_valid,
            "slh_dsa_valid": self.slh_dsa_valid,
            "reason": self.reason,
            "reasons": list(self.reasons),
        }


def _dual_sig_signing_bytes(
    *,
    schema_version: str,
    digest_alg: str,
    payload_digest: str,
    created_utc: str,
) -> bytes:
    """Construct canonical signing bytes shared by both Ed25519 and SLH-DSA."""
    body = {
        "schema_version": schema_version,
        "digest_alg": digest_alg,
        "payload_digest": payload_digest,
        "created_utc": created_utc,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _decode_b64_signature(raw_b64: str) -> bytes | None:
    try:
        return base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return None


def sign_dual_sig_bundle(
    payload: Mapping[str, Any] | bytes | str,
    *,
    ed25519_secret_key: bytes | None = None,
    slh_dsa_secret_key: bytes | None = None,
    slh_dsa_alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    ed25519_key_id: str = "",
    slh_dsa_key_id: str = "",
    created_utc: str | None = None,
    deterministic: bool = False,
) -> DualSigBundle:
    """Sign ``payload`` with Ed25519 and/or SLH-DSA bound to one canonical payload digest."""
    if ed25519_secret_key is None and slh_dsa_secret_key is None:
        raise ValueError("At least one of ed25519_secret_key or slh_dsa_secret_key is required")
    norm_digest = digest_alg.strip().lower()
    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        raise ValueError(
            f"Unsupported digest_alg {digest_alg!r}; supported: {sorted(SUPPORTED_DIGEST_ALGS)}"
        )
    params = resolve_slh_dsa_params(slh_dsa_alg)
    timestamp = created_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    payload_digest = compute_payload_digest(payload, digest_alg=norm_digest)
    msg = _dual_sig_signing_bytes(
        schema_version=DUAL_SIG_SCHEMA_VERSION,
        digest_alg=norm_digest,
        payload_digest=payload_digest,
        created_utc=timestamp,
    )

    ed_sig_b64: str | None = None
    ed_digest: str | None = None
    if ed25519_secret_key is not None:
        ed_sig = ed25519_sign(ed25519_secret_key, _DUAL_SIG_DOMAIN + b"\x00" + msg)
        ed_sig_b64 = base64.b64encode(ed_sig).decode("ascii")
        ed_digest = payload_digest

    slh_sig_b64: str | None = None
    slh_digest: str | None = None
    if slh_dsa_secret_key is not None:
        slh_sig = slh_dsa_sign(
            slh_dsa_secret_key,
            msg,
            alg=params.canonical_alg,
            context=_DUAL_SIG_DOMAIN,
            deterministic=deterministic,
        )
        slh_sig_b64 = base64.b64encode(slh_sig).decode("ascii")
        slh_digest = payload_digest

    return DualSigBundle(
        schema_version=DUAL_SIG_SCHEMA_VERSION,
        digest_alg=norm_digest,
        payload_digest=payload_digest,
        ed25519_payload_digest=ed_digest,
        slh_dsa_payload_digest=slh_digest,
        ed25519_signature_b64=ed_sig_b64,
        slh_dsa_signature_b64=slh_sig_b64,
        slh_dsa_alg=params.canonical_alg,
        ed25519_key_id=ed25519_key_id.strip(),
        slh_dsa_key_id=slh_dsa_key_id.strip(),
        created_utc=timestamp,
    )


def _fail_receipt(
    *,
    policy_mode: str,
    payload_digest: str,
    digest_alg: str,
    ed25519_present: bool,
    slh_dsa_present: bool,
    ed25519_valid: bool | None,
    slh_dsa_valid: bool | None,
    downgrade_blocked: bool,
    reasons: list[str],
) -> DualSigMigrationReceipt:
    return DualSigMigrationReceipt(
        valid=False,
        downgrade_blocked=downgrade_blocked,
        policy_mode=policy_mode,
        payload_digest=payload_digest,
        digest_alg=digest_alg,
        ed25519_present=ed25519_present,
        slh_dsa_present=slh_dsa_present,
        ed25519_valid=ed25519_valid,
        slh_dsa_valid=slh_dsa_valid,
        reason=reasons[0] if reasons else "VERIFICATION_FAILED",
        reasons=tuple(reasons),
    )


def _verify_ed25519_component(
    b: DualSigBundle,
    msg: bytes,
    public_key: bytes | None,
) -> tuple[bool, str | None]:
    if public_key is None:
        return False, "MISSING_ED25519_PUBLIC_KEY"
    sig_bytes = _decode_b64_signature(b.ed25519_signature_b64 or "")
    if sig_bytes is None:
        return False, "ED25519_SIGNATURE_MALFORMED"
    if not ed25519_verify(public_key, _DUAL_SIG_DOMAIN + b"\x00" + msg, sig_bytes):
        return False, "ED25519_SIGNATURE_INVALID"
    return True, None


def _verify_slh_dsa_component(
    b: DualSigBundle,
    msg: bytes,
    public_key: bytes | None,
) -> tuple[bool, str | None]:
    norm_alg = b.slh_dsa_alg.strip().lower()
    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS:
        return False, "UNSUPPORTED_SLH_DSA_ALG"
    if public_key is None:
        return False, "MISSING_SLH_DSA_PUBLIC_KEY"
    sig_bytes = _decode_b64_signature(b.slh_dsa_signature_b64 or "")
    if sig_bytes is None:
        return False, "SLH_DSA_SIGNATURE_MALFORMED"
    if not slh_dsa_verify(public_key, msg, sig_bytes, alg=norm_alg, context=_DUAL_SIG_DOMAIN):
        return False, "SLH_DSA_SIGNATURE_INVALID"
    return True, None


def _check_digest_bindings(
    b: DualSigBundle,
    computed_digest: str,
    ed_present: bool,
    slh_present: bool,
) -> list[str]:
    errors: list[str] = []
    if not b.payload_digest or not hmac.compare_digest(computed_digest, b.payload_digest):
        errors.append("PAYLOAD_DIGEST_MISMATCH")
    if ed_present and b.ed25519_payload_digest is not None and not hmac.compare_digest(
        computed_digest, b.ed25519_payload_digest
    ):
        errors.append("ED25519_PAYLOAD_DIGEST_MISMATCH")
    if slh_present and b.slh_dsa_payload_digest is not None and not hmac.compare_digest(
        computed_digest, b.slh_dsa_payload_digest
    ):
        errors.append("SLH_DSA_PAYLOAD_DIGEST_MISMATCH")
    if (
        ed_present
        and slh_present
        and b.ed25519_payload_digest is not None
        and b.slh_dsa_payload_digest is not None
        and not hmac.compare_digest(b.ed25519_payload_digest, b.slh_dsa_payload_digest)
    ):
        errors.append("DUAL_SIG_DIGEST_BINDING_MISMATCH")
    return errors


def _check_policy_presence(
    norm_policy: str,
    ed_present: bool,
    slh_present: bool,
) -> tuple[bool, list[str]]:
    downgrade_blocked = False
    reasons: list[str] = []
    if norm_policy == POLICY_DUAL_REQUIRED:
        if not slh_present:
            downgrade_blocked = True
            reasons.append("DOWNGRADE_BLOCKED_MISSING_SLH_DSA")
        if not ed_present:
            reasons.append("MISSING_ED25519_SIGNATURE")
    elif norm_policy == POLICY_PQC_ONLY:
        if not slh_present:
            downgrade_blocked = True
            reasons.append(
                "DOWNGRADE_BLOCKED_PQC_ONLY" if ed_present else "DOWNGRADE_BLOCKED_MISSING_SLH_DSA"
            )
    elif norm_policy == POLICY_DUAL_OPTIONAL and not ed_present and not slh_present:
        reasons.append("NO_SIGNATURES_PRESENT")
    return downgrade_blocked, reasons


def verify_dual_sig_migration(
    payload: Mapping[str, Any] | bytes | str,
    bundle: DualSigBundle | Mapping[str, Any],
    *,
    policy_mode: str = POLICY_DUAL_REQUIRED,
    ed25519_public_key: bytes | None = None,
    slh_dsa_public_key: bytes | None = None,
) -> DualSigMigrationReceipt:
    """Verify a dual-signature bundle against ``payload`` under ``policy_mode``.

    Fails closed on unknown policy modes, downgrade stripping attacks, digest
    mismatches, malformed or forged signatures, and missing keys.
    """
    norm_policy = policy_mode.strip().lower() if isinstance(policy_mode, str) else ""
    try:
        b = bundle if isinstance(bundle, DualSigBundle) else DualSigBundle.from_dict(bundle)
    except (TypeError, ValueError):
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest="",
            digest_alg="",
            ed25519_present=False,
            slh_dsa_present=False,
            ed25519_valid=None,
            slh_dsa_valid=None,
            downgrade_blocked=False,
            reasons=["MALFORMED_BUNDLE"],
        )

    ed_present = bool(b.ed25519_signature_b64 and b.ed25519_signature_b64.strip())
    slh_present = bool(b.slh_dsa_signature_b64 and b.slh_dsa_signature_b64.strip())
    norm_digest = b.digest_alg.strip().lower()

    if norm_policy not in SUPPORTED_MIGRATION_POLICIES:
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest=b.payload_digest,
            digest_alg=norm_digest,
            ed25519_present=ed_present,
            slh_dsa_present=slh_present,
            ed25519_valid=None,
            slh_dsa_valid=None,
            downgrade_blocked=False,
            reasons=["UNKNOWN_POLICY_MODE"],
        )

    if b.schema_version != DUAL_SIG_SCHEMA_VERSION:
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest=b.payload_digest,
            digest_alg=norm_digest,
            ed25519_present=ed_present,
            slh_dsa_present=slh_present,
            ed25519_valid=None,
            slh_dsa_valid=None,
            downgrade_blocked=False,
            reasons=["UNSUPPORTED_SCHEMA_VERSION"],
        )

    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest=b.payload_digest,
            digest_alg=norm_digest,
            ed25519_present=ed_present,
            slh_dsa_present=slh_present,
            ed25519_valid=None,
            slh_dsa_valid=None,
            downgrade_blocked=False,
            reasons=["UNSUPPORTED_DIGEST_ALG"],
        )

    try:
        computed_digest = compute_payload_digest(payload, digest_alg=norm_digest)
    except (TypeError, ValueError):
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest="",
            digest_alg=norm_digest,
            ed25519_present=ed_present,
            slh_dsa_present=slh_present,
            ed25519_valid=None,
            slh_dsa_valid=None,
            downgrade_blocked=False,
            reasons=["PAYLOAD_DIGEST_ERROR"],
        )

    downgrade_blocked, reasons = _check_policy_presence(norm_policy, ed_present, slh_present)
    reasons.extend(_check_digest_bindings(b, computed_digest, ed_present, slh_present))

    msg = _dual_sig_signing_bytes(
        schema_version=b.schema_version,
        digest_alg=norm_digest,
        payload_digest=computed_digest,
        created_utc=b.created_utc,
    )

    ed_valid: bool | None = None
    slh_valid: bool | None = None

    if ed_present and (norm_policy != POLICY_PQC_ONLY or ed25519_public_key is not None):
        ed_valid, ed_err = _verify_ed25519_component(b, msg, ed25519_public_key)
        if ed_err is not None:
            reasons.append(ed_err)

    if slh_present:
        slh_valid, slh_err = _verify_slh_dsa_component(b, msg, slh_dsa_public_key)
        if slh_err is not None:
            reasons.append(slh_err)

    if reasons:
        return _fail_receipt(
            policy_mode=norm_policy,
            payload_digest=computed_digest,
            digest_alg=norm_digest,
            ed25519_present=ed_present,
            slh_dsa_present=slh_present,
            ed25519_valid=ed_valid,
            slh_dsa_valid=slh_valid,
            downgrade_blocked=downgrade_blocked,
            reasons=reasons,
        )

    return DualSigMigrationReceipt(
        valid=True,
        downgrade_blocked=False,
        policy_mode=norm_policy,
        payload_digest=computed_digest,
        digest_alg=norm_digest,
        ed25519_present=ed_present,
        slh_dsa_present=slh_present,
        ed25519_valid=ed_valid,
        slh_dsa_valid=slh_valid,
        reason="OK",
        reasons=(),
    )


verify_migration_continuity = verify_pqc_dual_sig_continuity

__all__ = [
    "APPROVED_PQC_FAMILIES",
    "CLASSICAL_ONLY_ALGS",
    "CONTINUITY_SCHEMA_VERSION",
    "DUAL_SIG_SCHEMA_VERSION",
    "GENESIS_TRANSITION_DIGEST_SHA384",
    "POLICY_DUAL_OPTIONAL",
    "POLICY_DUAL_REQUIRED",
    "POLICY_PQC_ONLY",
    "SUPPORTED_MIGRATION_POLICIES",
    "DualSigBundle",
    "DualSigContinuityReceipt",
    "DualSigMigrationReceipt",
    "DualSigTransitionRecord",
    "build_dual_sig_transition_record",
    "ed25519_generate_keypair",
    "ed25519_public_key_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "sign_dual_sig_bundle",
    "verify_dual_sig_migration",
    "verify_migration_continuity",
    "verify_pqc_dual_sig_continuity",
]
