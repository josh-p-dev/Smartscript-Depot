"""Static verification facade for SmartScript Depot v0.3.0+.

Combines effect-row inference and subtyping, information-flow taint analysis,
termination/acyclicity/cost bounds checking, and canonical SHA-256/HMAC-SHA256
proof certificate sealing into a single pure-stdlib entry point.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.meta.do_router import DoCostLedger
from smartscript_depot.security.verify_signature_gate import (
    SignatureGateResult,
    verify_signature_gate,
)
from smartscript_depot.verification.bounds_checker import (
    BoundsCheckResult,
    BoundsViolation,
    CostModel,
    check_manifest_bounds,
)
from smartscript_depot.verification.certificate import (
    CERTIFICATE_SCHEMA_VERSION,
    StaticProofCertificateV1,
    compute_manifest_sha256,
    compute_policy_digest,
    seal_proof_certificate,
    verify_proof_certificate,
)
from smartscript_depot.verification.effect_checker import (
    CANONICAL_EFFECTS,
    EFFECT_PRIVILEGE_RANK,
    EffectCheckResult,
    EffectViolation,
    check_manifest_effects,
    infer_expr_effects,
    is_effect_subtype,
    join_effects,
    normalize_effect_row,
    normalize_effect_tag,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    PackEnvelopeV2,
    PackEnvelopeVerificationResult,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    SUPPORTED_SLH_DSA_PARAMS,
    SlhDsaParams,
    generate_keypair,
)
from smartscript_depot.verification.pqc_slh_dsa import sign as slh_dsa_sign
from smartscript_depot.verification.pqc_slh_dsa import verify as slh_dsa_verify
from smartscript_depot.verification.taint_analyzer import (
    IFC_CONFIDENTIALITY_PUBLIC,
    IFC_CONFIDENTIALITY_SECRET,
    IFC_INTEGRITY_TRUSTED,
    IFC_INTEGRITY_UNTRUSTED,
    SANITIZING_FENCE_VARIANTS,
    TAINT_PII_SECRET,
    TAINT_SANITIZED,
    TAINT_UNTRUSTED_EXTERNAL,
    VALID_TAINT_LABELS,
    IFCLabel,
    TaintAnalysisResult,
    TaintViolation,
    analyze_manifest_taint,
)


@dataclass(frozen=True)
class VerificationPolicy:
    """Configuration policy for static verification of a SmartScript manifest."""

    allowed_effects: tuple[str, ...] | None = None
    initial_taint: tuple[str, ...] = (TAINT_UNTRUSTED_EXTERNAL,)
    max_depth: int = 32
    max_cost_usd: float | None = None
    max_s2_calls: int | None = None
    require_explicit_recurse_bounds: bool = False
    strict_unknown_effects: bool = False
    cost_model: CostModel | None = None
    hmac_key: str | bytes | None = None
    allow_insecure_default_key: bool = True
    require_signature: bool = False
    public_key: bytes | None = None
    trusted_keys: Mapping[str, bytes] | None = None
    envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None
    pqc_strict: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy parameters for canonical digesting (excluding hmac_key)."""
        return {
            "allowed_effects": list(self.allowed_effects) if self.allowed_effects is not None else None,
            "initial_taint": list(self.initial_taint),
            "max_depth": self.max_depth,
            "max_cost_usd": self.max_cost_usd,
            "max_s2_calls": self.max_s2_calls,
            "require_explicit_recurse_bounds": self.require_explicit_recurse_bounds,
            "strict_unknown_effects": self.strict_unknown_effects,
            "cost_model": asdict(self.cost_model) if self.cost_model is not None else None,
        }


@dataclass(frozen=True)
class StaticVerificationReport:
    """Unified report emitted by :func:`verify_manifest_static`."""

    ok: bool
    manifest_id: str
    effect_result: EffectCheckResult
    taint_result: TaintAnalysisResult
    bounds_result: BoundsCheckResult
    certificate: StaticProofCertificateV1
    elapsed_ms: float
    static_policy_ok: bool = True
    signature_verified: bool = False
    signature_reason: str | None = None
    signature_result: SignatureGateResult | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert the verification report into a JSON-serializable dictionary."""
        return {
            "ok": self.ok,
            "manifest_id": self.manifest_id,
            "static_policy_ok": self.static_policy_ok,
            "signature_verified": self.signature_verified,
            "signature_reason": self.signature_reason,
            "signature_result": (
                self.signature_result.to_dict() if self.signature_result is not None else None
            ),
            "effect_result": self.effect_result.to_dict(),
            "taint_result": self.taint_result.to_dict(),
            "bounds_result": self.bounds_result.to_dict(),
            "certificate": self.certificate.to_dict(),
            "elapsed_ms": self.elapsed_ms,
        }


def _coerce_manifest(
    manifest: Mapping[str, Any] | DagManifest | Path | str,
) -> tuple[Mapping[str, Any], Mapping[str, Any], bytes | None, str | None]:
    """Normalize a manifest input into ``(manifest_dict, raw_manifest, raw_bytes, file_stem)``."""
    if isinstance(manifest, (Path, str)):
        path = Path(manifest)
        raw_bytes = path.read_bytes()
        raw = json.loads(raw_bytes.decode("utf-8-sig"))
        if not isinstance(raw, Mapping):
            raise TypeError(f"Expected JSON object in manifest file: {path}")
        return raw, raw, raw_bytes, path.stem
    if isinstance(manifest, DagManifest):
        manifest_dict = manifest.to_dict()
        source_path = getattr(manifest, "_source_path", None)
        if source_path is not None:
            path = Path(source_path)
            if path.is_file():
                try:
                    raw_bytes = path.read_bytes()
                    raw = json.loads(raw_bytes.decode("utf-8-sig"))
                    if isinstance(raw, Mapping):
                        return manifest_dict, raw, raw_bytes, path.stem
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass
        return manifest_dict, manifest_dict, None, None
    if isinstance(manifest, Mapping):
        return manifest, manifest, None, None
    raise TypeError(f"Unsupported manifest type: {type(manifest).__name__}")


def _resolve_manifest_id(manifest_dict: Mapping[str, Any], file_stem: str | None) -> str:
    """Resolve a human-readable manifest identifier."""
    for key in ("id", "uri", "name"):
        val = manifest_dict.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    if file_stem:
        return file_stem
    return "anonymous"


def verify_manifest_static(
    manifest: Mapping[str, Any] | DagManifest | Path | str,
    *,
    policy: VerificationPolicy | None = None,
    ledger: DoCostLedger | None = None,
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest] | None = None,
    issued_at_utc: str | None = None,
    allow_insecure_default_key: bool | None = None,
    raw_manifest: Mapping[str, Any] | None = None,
    raw_bytes: bytes | None = None,
) -> StaticVerificationReport:
    """Run all static verification passes and seal a ``StaticProofCertificateV1``."""
    start = time.perf_counter()
    manifest_dict, coerced_raw, coerced_bytes, file_stem = _coerce_manifest(manifest)
    effective_raw = raw_manifest if raw_manifest is not None else coerced_raw
    effective_bytes = raw_bytes if raw_bytes is not None else coerced_bytes
    manifest_id = _resolve_manifest_id(manifest_dict, file_stem)
    pol = policy or VerificationPolicy()
    effective_allow_default = (
        pol.allow_insecure_default_key
        if allow_insecure_default_key is None
        else bool(allow_insecure_default_key)
    )

    effect_result = check_manifest_effects(
        manifest_dict,
        allowed_effects=pol.allowed_effects,
        strict_unknown_effects=pol.strict_unknown_effects,
        manifest_loader=manifest_loader,
    )
    taint_result = analyze_manifest_taint(
        manifest_dict,
        initial_taint=pol.initial_taint,
    )
    bounds_result = check_manifest_bounds(
        manifest_dict,
        ledger=ledger,
        max_depth=pol.max_depth,
        max_cost_usd=pol.max_cost_usd,
        max_s2_calls=pol.max_s2_calls,
        require_explicit_recurse_bounds=pol.require_explicit_recurse_bounds,
        cost_model=pol.cost_model,
        manifest_loader=manifest_loader,
    )
    signature_result = verify_signature_gate(
        effective_raw,
        raw_bytes=effective_bytes,
        envelope=pol.envelope,
        public_key=pol.public_key,
        trusted_keys=pol.trusted_keys,
        require_signature=pol.require_signature,
        pqc_strict=pol.pqc_strict,
    )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    certificate = seal_proof_certificate(
        manifest=manifest_dict,
        manifest_id=manifest_id,
        effect_result=effect_result,
        taint_result=taint_result,
        bounds_result=bounds_result,
        policy_dict=pol.to_dict(),
        verification_ms=elapsed_ms,
        key=pol.hmac_key,
        issued_at_utc=issued_at_utc,
        allow_insecure_default_key=effective_allow_default,
        require_signature=pol.require_signature,
        signature_public_key=pol.public_key,
        signature_trusted_keys=pol.trusted_keys,
        signature_envelope=pol.envelope,
        raw_pack_bytes=effective_bytes,
        signature_source_manifest=effective_raw,
        pqc_strict=pol.pqc_strict,
    )
    static_policy_ok = bool(effect_result.ok and taint_result.ok and bounds_result.ok)
    ok = bool(static_policy_ok and signature_result.ok and certificate.verified)

    return StaticVerificationReport(
        ok=ok,
        manifest_id=manifest_id,
        effect_result=effect_result,
        taint_result=taint_result,
        bounds_result=bounds_result,
        certificate=certificate,
        elapsed_ms=elapsed_ms,
        static_policy_ok=static_policy_ok,
        signature_verified=signature_result.signature_verified,
        signature_reason=signature_result.reason,
        signature_result=signature_result,
    )


__all__ = [
    "CANONICAL_EFFECTS",
    "CERTIFICATE_SCHEMA_VERSION",
    "DEFAULT_DIGEST_ALG",
    "DEFAULT_PQC_ALG",
    "EFFECT_PRIVILEGE_RANK",
    "IFC_CONFIDENTIALITY_PUBLIC",
    "IFC_CONFIDENTIALITY_SECRET",
    "IFC_INTEGRITY_TRUSTED",
    "IFC_INTEGRITY_UNTRUSTED",
    "PACK_ENVELOPE_SCHEMA_VERSION",
    "SANITIZING_FENCE_VARIANTS",
    "SLH_DSA_SHA2_256F",
    "SLH_DSA_SHAKE_256F",
    "SUPPORTED_SLH_DSA_PARAMS",
    "TAINT_PII_SECRET",
    "TAINT_SANITIZED",
    "TAINT_UNTRUSTED_EXTERNAL",
    "VALID_TAINT_LABELS",
    "BoundsCheckResult",
    "BoundsViolation",
    "CostModel",
    "EffectCheckResult",
    "EffectViolation",
    "IFCLabel",
    "PackEnvelopeV2",
    "PackEnvelopeVerificationResult",
    "SignatureGateResult",
    "SlhDsaParams",
    "StaticProofCertificateV1",
    "StaticVerificationReport",
    "TaintAnalysisResult",
    "TaintViolation",
    "VerificationPolicy",
    "analyze_manifest_taint",
    "check_manifest_bounds",
    "check_manifest_effects",
    "compute_manifest_sha256",
    "compute_policy_digest",
    "generate_keypair",
    "infer_expr_effects",
    "is_effect_subtype",
    "join_effects",
    "normalize_effect_row",
    "normalize_effect_tag",
    "seal_proof_certificate",
    "sign_pack_envelope",
    "slh_dsa_sign",
    "slh_dsa_verify",
    "verify_manifest_static",
    "verify_pack_envelope",
    "verify_proof_certificate",
    "verify_signature_gate",
]
