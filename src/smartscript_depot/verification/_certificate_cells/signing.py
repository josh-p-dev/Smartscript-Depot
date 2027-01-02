"""Canonical JSON bytes, SHA-256 digesting, HMAC key resolution, and sealing helpers."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from smartscript_depot.core.canonical import (
    DEFAULT_HMAC_KEY,
    HMAC_KEY_ENV_VAR,
    sign_hmac,
)
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.verdicts import canonical_json_dumps
from smartscript_depot.security.verify_signature_gate import verify_signature_gate
from smartscript_depot.verification._certificate_cells.schema import (
    CERTIFICATE_SCHEMA_VERSION,
    StaticProofCertificateV1,
    _get_attr_or_key,
    _manifest_to_mapping,
    _serialize_violation,
)

if TYPE_CHECKING:
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2


def _resolve_cert_hmac_key(
    key: str | bytes | None,
    *,
    allow_insecure_default_key: bool,
) -> str | bytes:
    """Resolve HMAC signing/verification key, failing closed when unconfigured."""
    if key is not None:
        if isinstance(key, bytes):
            if not key.strip():
                raise ValueError("HMAC key must be non-empty")
            return key
        if isinstance(key, str):
            if not key.strip():
                raise ValueError("HMAC key must be non-empty")
            return key
        raise TypeError(f"HMAC key must be str or bytes, got {type(key).__name__}")
    env_key = os.environ.get(HMAC_KEY_ENV_VAR)
    if env_key is not None and env_key.strip():
        return env_key
    if allow_insecure_default_key:
        return DEFAULT_HMAC_KEY
    raise ValueError(
        f"No HMAC key configured. Pass an explicit key, set {HMAC_KEY_ENV_VAR}, "
        "or pass allow_insecure_default_key=True."
    )


def _is_plain_json_tree(value: Any, _depth: int = 0) -> bool:
    if _depth > 64:
        return False
    t = type(value)
    if t is str or t is int or t is float or t is bool or value is None:
        return True
    if t is dict:
        next_d = _depth + 1
        return all(type(k) is str and _is_plain_json_tree(v, next_d) for k, v in value.items())
    if t is list:
        next_d = _depth + 1
        return all(_is_plain_json_tree(item, next_d) for item in value)
    return False


def _fast_canonical_bytes(value: Any) -> bytes:
    """Serialize *value* identically to ``canonical_json_dumps().encode('utf-8')``."""
    if _is_plain_json_tree(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    return canonical_json_dumps(value).encode("utf-8")


def _resolve_signature_source(
    manifest: Mapping[str, Any] | DagManifest,
    signature_source_manifest: Mapping[str, Any] | None,
    raw_pack_bytes: bytes | None,
) -> tuple[Mapping[str, Any], bytes | None]:
    if signature_source_manifest is not None:
        return signature_source_manifest, raw_pack_bytes
    if isinstance(manifest, DagManifest):
        source_path = getattr(manifest, "_source_path", None)
        if source_path is not None:
            path = Path(source_path)
            if path.is_file():
                try:
                    loaded_bytes = raw_pack_bytes if raw_pack_bytes is not None else path.read_bytes()
                    parsed = json.loads(loaded_bytes.decode("utf-8-sig"))
                    if isinstance(parsed, Mapping):
                        return parsed, loaded_bytes
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    pass
    return _manifest_to_mapping(manifest), raw_pack_bytes


def compute_manifest_sha256(manifest: Mapping[str, Any] | DagManifest) -> str:
    """Compute canonical SHA-256 hex digest of a SmartScript manifest."""
    return hashlib.sha256(_fast_canonical_bytes(_manifest_to_mapping(manifest))).hexdigest()


def compute_policy_digest(policy_dict: Mapping[str, Any] | None) -> str:
    """Compute canonical SHA-256 hex digest of a verification policy dictionary."""
    payload = dict(policy_dict) if policy_dict is not None else {}
    return hashlib.sha256(_fast_canonical_bytes(payload)).hexdigest()


def seal_proof_certificate(
    *,
    manifest: Mapping[str, Any] | DagManifest,
    manifest_id: str,
    effect_result: Any,
    taint_result: Any,
    bounds_result: Any,
    policy_dict: Mapping[str, Any] | None = None,
    verification_ms: float = 0.0,
    key: str | bytes | None = None,
    issued_at_utc: str | None = None,
    allow_insecure_default_key: bool = False,
    require_signature: bool = False,
    signature_public_key: bytes | None = None,
    signature_trusted_keys: Mapping[str, bytes] | None = None,
    signature_envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
    raw_pack_bytes: bytes | None = None,
    signature_source_manifest: Mapping[str, Any] | None = None,
    pqc_strict: bool = True,
) -> StaticProofCertificateV1:
    """Seal a ``StaticProofCertificateV1`` from effect, taint, and bounds verification results."""
    resolved_key = _resolve_cert_hmac_key(
        key,
        allow_insecure_default_key=allow_insecure_default_key,
    )
    effect_ok = bool(_get_attr_or_key(effect_result, "ok", False))
    taint_ok = bool(_get_attr_or_key(taint_result, "ok", False))
    bounds_ok = bool(_get_attr_or_key(bounds_result, "ok", False))

    inferred_raw = _get_attr_or_key(effect_result, "inferred_effects", ()) or ()
    inferred_effects = tuple(str(x) for x in inferred_raw)

    declared_raw = _get_attr_or_key(effect_result, "declared_effects", None)
    declared_effects = tuple(str(x) for x in declared_raw) if declared_raw is not None else None

    max_depth_bound = int(_get_attr_or_key(bounds_result, "max_depth_bound", 0) or 0)
    max_cost_usd_bound = float(_get_attr_or_key(bounds_result, "max_cost_usd_bound", 0.0) or 0.0)
    max_s2_calls_bound = int(_get_attr_or_key(bounds_result, "max_s2_calls_bound", 0) or 0)

    all_violations: list[dict[str, Any]] = []
    all_warnings: list[str] = []
    for res in (effect_result, taint_result, bounds_result):
        raw_v = _get_attr_or_key(res, "violations", ()) or ()
        for v in raw_v:
            all_violations.append(_serialize_violation(v))
        raw_w = _get_attr_or_key(res, "warnings", ()) or ()
        for w in raw_w:
            all_warnings.append(str(w))

    sig_source, sig_raw_bytes = _resolve_signature_source(
        manifest,
        signature_source_manifest,
        raw_pack_bytes,
    )
    sig_gate = verify_signature_gate(
        sig_source,
        raw_bytes=sig_raw_bytes,
        envelope=signature_envelope,
        public_key=signature_public_key,
        trusted_keys=signature_trusted_keys,
        require_signature=require_signature,
        pqc_strict=pqc_strict,
    )
    if not sig_gate.ok:
        all_violations.append(
            {
                "gate": "signature",
                "code": sig_gate.reason or "SIGNATURE_VERIFICATION_FAILED",
                "message": sig_gate.message,
            }
        )

    verified = bool(effect_ok and taint_ok and bounds_ok and len(all_violations) == 0)
    verdict = "ALIGNED" if verified else "VIOLATION"
    manifest_sha256 = compute_manifest_sha256(manifest)
    policy_digest = compute_policy_digest(policy_dict)
    timestamp = (
        issued_at_utc
        if issued_at_utc is not None
        else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    draft = StaticProofCertificateV1(
        schema_version=CERTIFICATE_SCHEMA_VERSION,
        manifest_id=manifest_id,
        manifest_sha256=manifest_sha256,
        verified=verified,
        verdict=verdict,
        inferred_effects=inferred_effects,
        declared_effects=declared_effects,
        effect_ok=effect_ok,
        taint_ok=taint_ok,
        bounds_ok=bounds_ok,
        max_depth_bound=max_depth_bound,
        max_cost_usd_bound=max_cost_usd_bound,
        max_s2_calls_bound=max_s2_calls_bound,
        policy_digest=policy_digest,
        violations=tuple(all_violations),
        warnings=tuple(all_warnings),
        verification_ms=float(verification_ms),
        issued_at_utc=timestamp,
    )

    unsigned = draft.unsigned_payload()
    canonical_bytes = _fast_canonical_bytes(unsigned)
    cert_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    sig = sign_hmac(canonical_bytes, key=resolved_key, allow_default=False)

    return StaticProofCertificateV1(
        schema_version=draft.schema_version,
        manifest_id=draft.manifest_id,
        manifest_sha256=draft.manifest_sha256,
        verified=draft.verified,
        verdict=draft.verdict,
        inferred_effects=draft.inferred_effects,
        declared_effects=draft.declared_effects,
        effect_ok=draft.effect_ok,
        taint_ok=draft.taint_ok,
        bounds_ok=draft.bounds_ok,
        max_depth_bound=draft.max_depth_bound,
        max_cost_usd_bound=draft.max_cost_usd_bound,
        max_s2_calls_bound=draft.max_s2_calls_bound,
        policy_digest=draft.policy_digest,
        violations=draft.violations,
        warnings=draft.warnings,
        verification_ms=draft.verification_ms,
        issued_at_utc=draft.issued_at_utc,
        certificate_sha256=cert_sha256,
        hmac_signature=sig,
        signature_verified=sig_gate.signature_verified,
        signature_reason=sig_gate.reason,
    )
