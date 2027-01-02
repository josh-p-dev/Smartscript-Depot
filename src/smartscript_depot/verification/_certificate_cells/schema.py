"""Schema constants, strict field validators, and ``StaticProofCertificateV1`` model."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from smartscript_depot.core.dag import DagManifest
    from smartscript_depot.security.revocation_transparency_log import TransparencyLogCheckpoint
    from smartscript_depot.verification.pqc_dual_sig_migrator import DualSigBundle
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2

CERTIFICATE_SCHEMA_VERSION = "static_proof_certificate.v1"

_REQUIRED_CERT_KEYS: tuple[str, ...] = (
    "schema_version",
    "manifest_id",
    "manifest_sha256",
    "verified",
    "verdict",
    "inferred_effects",
    "declared_effects",
    "effect_ok",
    "taint_ok",
    "bounds_ok",
    "max_depth_bound",
    "max_cost_usd_bound",
    "max_s2_calls_bound",
    "policy_digest",
    "violations",
    "warnings",
    "verification_ms",
    "issued_at_utc",
    "certificate_sha256",
    "hmac_signature",
)


def _require_bool(data: Mapping[str, Any], name: str) -> bool:
    val = data[name]
    if not isinstance(val, bool):
        raise TypeError(f"Certificate field {name!r} must be bool, got {type(val).__name__}")
    return val


def _require_str(data: Mapping[str, Any], name: str) -> str:
    val = data[name]
    if not isinstance(val, str):
        raise TypeError(f"Certificate field {name!r} must be str, got {type(val).__name__}")
    return val


def _require_int(data: Mapping[str, Any], name: str) -> int:
    val = data[name]
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"Certificate field {name!r} must be int, got {type(val).__name__}")
    return val


def _require_finite_float(data: Mapping[str, Any], name: str) -> float:
    val = data[name]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"Certificate field {name!r} must be finite number, got {type(val).__name__}")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"Certificate field {name!r} must be finite, got {val!r}")
    return fval


def _require_str_tuple(data: Mapping[str, Any], name: str) -> tuple[str, ...]:
    val = data[name]
    if not isinstance(val, (list, tuple)) or isinstance(val, (str, bytes)):
        raise TypeError(f"Certificate field {name!r} must be list/tuple of str, got {type(val).__name__}")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str):
            raise TypeError(
                f"Certificate field {name!r} elements must be str, got {type(item).__name__}"
            )
        out.append(item)
    return tuple(out)


def _require_violations_tuple(data: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    val = data["violations"]
    if not isinstance(val, (list, tuple)):
        raise TypeError(f"Certificate field 'violations' must be list/tuple, got {type(val).__name__}")
    out: list[dict[str, Any]] = []
    for item in val:
        if not isinstance(item, Mapping):
            raise TypeError(
                f"Certificate 'violations' elements must be mappings, got {type(item).__name__}"
            )
        out.append(dict(item))
    return tuple(out)


def _get_attr_or_key(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _serialize_violation(item: Any) -> dict[str, Any]:
    if hasattr(item, "to_dict") and callable(item.to_dict):
        return dict(item.to_dict())
    if isinstance(item, Mapping):
        return dict(item)
    return {"message": str(item)}


def _manifest_to_mapping(manifest: Mapping[str, Any] | DagManifest) -> Mapping[str, Any]:
    from smartscript_depot.core.dag import DagManifest as _DagManifest

    if isinstance(manifest, _DagManifest):
        return manifest.to_dict()
    return manifest


@dataclass(frozen=True)
class StaticProofCertificateV1:
    """Immutable, SHA-256 and HMAC-signed static verification proof certificate."""

    schema_version: str = CERTIFICATE_SCHEMA_VERSION
    manifest_id: str = ""
    manifest_sha256: str = ""
    verified: bool = False
    verdict: str = "VIOLATION"
    inferred_effects: tuple[str, ...] = ()
    declared_effects: tuple[str, ...] | None = None
    effect_ok: bool = False
    taint_ok: bool = False
    bounds_ok: bool = False
    max_depth_bound: int = 0
    max_cost_usd_bound: float = 0.0
    max_s2_calls_bound: int = 0
    policy_digest: str = ""
    violations: tuple[dict[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    verification_ms: float = 0.0
    issued_at_utc: str = ""
    certificate_sha256: str = ""
    hmac_signature: str = ""
    signature_verified: bool = False
    signature_reason: str | None = None

    @property
    def static_policy_ok(self) -> bool:
        """Return True when effect, taint, and bounds static checks all passed."""
        return bool(self.effect_ok and self.taint_ok and self.bounds_ok)

    def unsigned_payload(self) -> dict[str, Any]:
        """Return deterministic unsigned payload excluding digest and signature fields."""
        return {
            "schema_version": self.schema_version,
            "manifest_id": self.manifest_id,
            "manifest_sha256": self.manifest_sha256,
            "verified": self.verified,
            "verdict": self.verdict,
            "inferred_effects": list(self.inferred_effects),
            "declared_effects": (
                list(self.declared_effects) if self.declared_effects is not None else None
            ),
            "effect_ok": self.effect_ok,
            "taint_ok": self.taint_ok,
            "bounds_ok": self.bounds_ok,
            "max_depth_bound": self.max_depth_bound,
            "max_cost_usd_bound": self.max_cost_usd_bound,
            "max_s2_calls_bound": self.max_s2_calls_bound,
            "policy_digest": self.policy_digest,
            "violations": [dict(v) for v in self.violations],
            "warnings": list(self.warnings),
            "verification_ms": self.verification_ms,
            "issued_at_utc": self.issued_at_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize certificate to a JSON-compatible dictionary."""
        payload = self.unsigned_payload()
        payload["certificate_sha256"] = self.certificate_sha256
        payload["hmac_signature"] = self.hmac_signature
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StaticProofCertificateV1:
        """Reconstruct a ``StaticProofCertificateV1`` from a serialized mapping strictly."""
        if not isinstance(data, Mapping):
            raise TypeError(f"Expected Mapping for certificate data, got {type(data).__name__}")
        missing = [key for key in _REQUIRED_CERT_KEYS if key not in data]
        if missing:
            raise ValueError(f"Missing required certificate field(s): {', '.join(missing)}")

        raw_declared = data["declared_effects"]
        declared_effects = (
            _require_str_tuple(data, "declared_effects") if raw_declared is not None else None
        )
        violations = _require_violations_tuple(data)
        warnings = _require_str_tuple(data, "warnings")
        return cls(
            schema_version=_require_str(data, "schema_version"),
            manifest_id=_require_str(data, "manifest_id"),
            manifest_sha256=_require_str(data, "manifest_sha256"),
            verified=_require_bool(data, "verified"),
            verdict=_require_str(data, "verdict"),
            inferred_effects=_require_str_tuple(data, "inferred_effects"),
            declared_effects=declared_effects,
            effect_ok=_require_bool(data, "effect_ok"),
            taint_ok=_require_bool(data, "taint_ok"),
            bounds_ok=_require_bool(data, "bounds_ok"),
            max_depth_bound=_require_int(data, "max_depth_bound"),
            max_cost_usd_bound=_require_finite_float(data, "max_cost_usd_bound"),
            max_s2_calls_bound=_require_int(data, "max_s2_calls_bound"),
            policy_digest=_require_str(data, "policy_digest"),
            violations=violations,
            warnings=warnings,
            verification_ms=_require_finite_float(data, "verification_ms"),
            issued_at_utc=_require_str(data, "issued_at_utc"),
            certificate_sha256=_require_str(data, "certificate_sha256"),
            hmac_signature=_require_str(data, "hmac_signature"),
        )

    def verify_integrity(
        self,
        *,
        manifest: Mapping[str, Any] | DagManifest | None = None,
        key: str | bytes | None = None,
        expected_policy_digest: str | None = None,
        allow_insecure_default_key: bool = False,
        krl: Mapping[str, Any] | None = None,
        lockfile: Mapping[str, Any] | None = None,
        key_id: str | None = None,
        pack_sha384: str | None = None,
        quorum_envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]] | None = None,
        quorum_trusted_public_keys: Mapping[str, bytes] | None = None,
        quorum_threshold_m: int | None = None,
        pqc_strict: bool = True,
        key_audit_chain: Any = None,
        dual_sig_bundle: DualSigBundle | Mapping[str, Any] | None = None,
        dual_sig_policy_mode: str | None = None,
        dual_sig_ed25519_public_key: bytes | None = None,
        dual_sig_slh_dsa_public_key: bytes | None = None,
        revocation_log_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any] | None = None,
        revocation_log_previous_checkpoint: (
            TransparencyLogCheckpoint | Mapping[str, Any] | None
        ) = None,
        revocation_log_consistency_proof: Sequence[str] | None = None,
        revocation_log_inclusion_leaf: bytes | str | Mapping[str, Any] | None = None,
        revocation_log_inclusion_index: int | None = None,
        revocation_log_inclusion_proof: Sequence[str] | None = None,
        require_signature: bool = False,
        signature_public_key: bytes | None = None,
        signature_trusted_keys: Mapping[str, bytes] | None = None,
        signature_envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
        raw_pack_bytes: bytes | None = None,
        signature_source_manifest: Mapping[str, Any] | None = None,
    ) -> bool:
        """Verify schema, digests, HMAC signature, internal consistency, and policy/manifest bindings."""
        from smartscript_depot.verification._certificate_cells.chain import (
            verify_certificate_integrity,
        )

        return verify_certificate_integrity(
            self,
            manifest=manifest,
            key=key,
            expected_policy_digest=expected_policy_digest,
            allow_insecure_default_key=allow_insecure_default_key,
            krl=krl,
            lockfile=lockfile,
            key_id=key_id,
            pack_sha384=pack_sha384,
            quorum_envelopes=quorum_envelopes,
            quorum_trusted_public_keys=quorum_trusted_public_keys,
            quorum_threshold_m=quorum_threshold_m,
            pqc_strict=pqc_strict,
            key_audit_chain=key_audit_chain,
            dual_sig_bundle=dual_sig_bundle,
            dual_sig_policy_mode=dual_sig_policy_mode,
            dual_sig_ed25519_public_key=dual_sig_ed25519_public_key,
            dual_sig_slh_dsa_public_key=dual_sig_slh_dsa_public_key,
            revocation_log_checkpoint=revocation_log_checkpoint,
            revocation_log_previous_checkpoint=revocation_log_previous_checkpoint,
            revocation_log_consistency_proof=revocation_log_consistency_proof,
            revocation_log_inclusion_leaf=revocation_log_inclusion_leaf,
            revocation_log_inclusion_index=revocation_log_inclusion_index,
            revocation_log_inclusion_proof=revocation_log_inclusion_proof,
            require_signature=require_signature,
            signature_public_key=signature_public_key,
            signature_trusted_keys=signature_trusted_keys,
            signature_envelope=signature_envelope,
            raw_pack_bytes=raw_pack_bytes,
            signature_source_manifest=signature_source_manifest,
        )
