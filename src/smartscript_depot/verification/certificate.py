"""Canonical SHA-256 and HMAC-signed static proof certificates (StaticProofCertificateV1).

Reuses deterministic canonical JSON serialization and HMAC-SHA256 primitives
from ``smartscript_depot.core.verdicts``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import (
    DEFAULT_HMAC_KEY,
    HMAC_KEY_ENV_VAR,
    sign_hmac,
    verify_hmac,
)
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.verdicts import canonical_json_dumps
from smartscript_depot.security.revocation_transparency_log import (
    ConsistencyProofError,
    InclusionProofError,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from smartscript_depot.security.verify_signature_gate import verify_signature_gate
from smartscript_depot.verification.key_rotation_audit_trail import (
    GENESIS_PREV_SHA384,
    KeyAuditVerificationResult,
    KeyLifecycleEvent,
    KeyRotationAuditTrail,
    SecretMaterialError,
    verify_key_audit_chain,
)
from smartscript_depot.verification.krl_lockfile_verifier import verify_krl_and_lockfile
from smartscript_depot.verification.lifecycle_crucible import (
    LifecycleCrucibleReceipt,
    LifecycleStageReceipt,
    run_pqc_krl_lifecycle_crucible,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    POLICY_DUAL_OPTIONAL,
    POLICY_DUAL_REQUIRED,
    POLICY_PQC_ONLY,
    SUPPORTED_MIGRATION_POLICIES,
    DualSigBundle,
    DualSigMigrationReceipt,
    sign_dual_sig_bundle,
    verify_dual_sig_migration,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PackEnvelopeV2,
)
from smartscript_depot.verification.pqc_quorum_verifier import (
    PqcQuorumReport,
    verify_pqc_quorum,
)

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


def _manifest_to_mapping(manifest: Mapping[str, Any] | DagManifest) -> Mapping[str, Any]:
    if isinstance(manifest, DagManifest):
        return manifest.to_dict()
    return manifest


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
        if self.schema_version != CERTIFICATE_SCHEMA_VERSION:
            return False
        if (
            not isinstance(self.manifest_sha256, str)
            or not self.manifest_sha256
            or not isinstance(self.certificate_sha256, str)
            or not self.certificate_sha256
            or not isinstance(self.hmac_signature, str)
            or not self.hmac_signature
        ):
            return False

        if expected_policy_digest is not None:
            if (
                not isinstance(expected_policy_digest, str)
                or not expected_policy_digest
                or not isinstance(self.policy_digest, str)
                or not self.policy_digest
            ):
                return False
            if not hmac.compare_digest(expected_policy_digest, self.policy_digest):
                return False

        try:
            resolved_key = _resolve_cert_hmac_key(
                key,
                allow_insecure_default_key=allow_insecure_default_key,
            )
            unsigned = self.unsigned_payload()
            canonical_bytes = _fast_canonical_bytes(unsigned)
        except (ValueError, TypeError):
            return False

        expected_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
        if not hmac.compare_digest(expected_sha256, self.certificate_sha256):
            return False

        if not verify_hmac(
            canonical_bytes, self.hmac_signature, key=resolved_key, allow_default=False
        ):
            return False

        expected_verified = bool(
            self.effect_ok and self.taint_ok and self.bounds_ok and len(self.violations) == 0
        )
        if self.verified != expected_verified:
            return False

        expected_verdict = "ALIGNED" if self.verified else "VIOLATION"
        if self.verdict != expected_verdict:
            return False

        if manifest is not None:
            try:
                expected_manifest_sha = compute_manifest_sha256(manifest)
            except (ValueError, TypeError):
                return False
            if not hmac.compare_digest(expected_manifest_sha, self.manifest_sha256):
                return False

        if (
            manifest is not None
            or require_signature
            or signature_envelope is not None
            or signature_source_manifest is not None
        ):
            if manifest is None and signature_source_manifest is None:
                return False
            sig_source, sig_raw_bytes = _resolve_signature_source(
                manifest if manifest is not None else signature_source_manifest,  # type: ignore[arg-type]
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
                return False

        quorum_requested = (
            quorum_envelopes is not None
            or quorum_trusted_public_keys is not None
            or quorum_threshold_m is not None
        )
        if quorum_requested:
            if (
                quorum_envelopes is None
                or quorum_trusted_public_keys is None
                or quorum_threshold_m is None
            ):
                return False
            quorum_payload: Mapping[str, Any] = (
                _manifest_to_mapping(manifest) if manifest is not None else self.to_dict()
            )
            quorum_report = verify_pqc_quorum(
                quorum_payload,
                quorum_envelopes,
                quorum_trusted_public_keys,
                quorum_threshold_m,
                krl=krl,
                pqc_strict=pqc_strict,
            )
            if not quorum_report.ok:
                return False

        run_single_krl = krl is not None and (not quorum_requested or key_id is not None)
        if run_single_krl or lockfile is not None:
            krl_lock_result = verify_krl_and_lockfile(
                pack_id=self.manifest_id,
                krl=krl if run_single_krl else None,
                key_id=key_id,
                lockfile=lockfile,
                expected_sha256=self.manifest_sha256 if lockfile is not None else None,
                expected_sha384=pack_sha384,
            )
            if not krl_lock_result.valid:
                return False

        if key_audit_chain is not None:
            audit_result = verify_key_audit_chain(key_audit_chain)
            if not audit_result.chain_valid:
                return False

        dual_sig_requested = (
            dual_sig_bundle is not None
            or dual_sig_policy_mode is not None
            or dual_sig_ed25519_public_key is not None
            or dual_sig_slh_dsa_public_key is not None
        )
        if dual_sig_requested:
            if dual_sig_bundle is None:
                return False
            dual_sig_payload: Mapping[str, Any] = (
                _manifest_to_mapping(manifest) if manifest is not None else self.to_dict()
            )
            dual_sig_receipt = verify_dual_sig_migration(
                dual_sig_payload,
                dual_sig_bundle,
                policy_mode=(
                    dual_sig_policy_mode
                    if dual_sig_policy_mode is not None
                    else POLICY_DUAL_REQUIRED
                ),
                ed25519_public_key=dual_sig_ed25519_public_key,
                slh_dsa_public_key=dual_sig_slh_dsa_public_key,
            )
            if not dual_sig_receipt.valid:
                return False

        if any(
            arg is not None
            for arg in (
                revocation_log_checkpoint,
                revocation_log_previous_checkpoint,
                revocation_log_consistency_proof,
                revocation_log_inclusion_leaf,
                revocation_log_inclusion_index,
                revocation_log_inclusion_proof,
            )
        ):
            return verify_certificate_revocation_transparency(
                revocation_log_checkpoint=revocation_log_checkpoint,
                revocation_log_previous_checkpoint=revocation_log_previous_checkpoint,
                revocation_log_consistency_proof=revocation_log_consistency_proof,
                revocation_log_inclusion_leaf=revocation_log_inclusion_leaf,
                revocation_log_inclusion_index=revocation_log_inclusion_index,
                revocation_log_inclusion_proof=revocation_log_inclusion_proof,
            )

        return True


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


def verify_proof_certificate(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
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
    """Verify a ``StaticProofCertificateV1`` instance or serialized dict, failing closed."""
    if isinstance(cert, StaticProofCertificateV1):
        obj = cert
    else:
        try:
            obj = StaticProofCertificateV1.from_dict(cert)
        except (ValueError, TypeError):
            return False
    return obj.verify_integrity(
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


def verify_certificate_quorum(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]],
    trusted_public_keys: Mapping[str, bytes],
    threshold_m: int,
    manifest: Mapping[str, Any] | DagManifest | None = None,
    krl: Mapping[str, Any] | None = None,
    pqc_strict: bool = True,
) -> PqcQuorumReport:
    """Verify an M-of-N PQC quorum against a certificate or its bound manifest."""
    if manifest is not None:
        payload: Mapping[str, Any] = _manifest_to_mapping(manifest)
    elif isinstance(cert, StaticProofCertificateV1):
        payload = cert.to_dict()
    else:
        payload = cert
    return verify_pqc_quorum(
        payload,
        envelopes,
        trusted_public_keys,
        threshold_m,
        krl=krl,
        pqc_strict=pqc_strict,
    )


def verify_certificate_revocation_transparency(
    *,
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
    """Verify optional revocation transparency log consistency and inclusion proofs."""
    try:
        checkpoint: TransparencyLogCheckpoint | None = None
        if revocation_log_checkpoint is not None:
            if isinstance(revocation_log_checkpoint, TransparencyLogCheckpoint):
                checkpoint = revocation_log_checkpoint
            elif isinstance(revocation_log_checkpoint, Mapping):
                checkpoint = TransparencyLogCheckpoint.from_dict(revocation_log_checkpoint)
            else:
                return False

        consistency_requested = (
            revocation_log_previous_checkpoint is not None
            or revocation_log_consistency_proof is not None
        )
        if consistency_requested:
            if (
                revocation_log_previous_checkpoint is None
                or checkpoint is None
                or revocation_log_consistency_proof is None
            ):
                return False
            verify_consistency_proof(
                revocation_log_previous_checkpoint,
                checkpoint,
                revocation_log_consistency_proof,
                raise_on_error=True,
            )

        inclusion_requested = (
            revocation_log_inclusion_leaf is not None
            or revocation_log_inclusion_index is not None
            or revocation_log_inclusion_proof is not None
        )
        if inclusion_requested:
            if (
                revocation_log_inclusion_leaf is None
                or revocation_log_inclusion_index is None
                or revocation_log_inclusion_proof is None
                or checkpoint is None
            ):
                return False
            verify_inclusion_proof(
                revocation_log_inclusion_leaf,
                revocation_log_inclusion_index,
                checkpoint.tree_size,
                revocation_log_inclusion_proof,
                checkpoint.root_hash,
                raise_on_error=True,
            )
    except (TransparencyLogError, ValueError, TypeError):
        return False
    return True


def verify_certificate_dual_sig_migration(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    bundle: DualSigBundle | Mapping[str, Any],
    policy_mode: str = POLICY_DUAL_REQUIRED,
    ed25519_public_key: bytes | None = None,
    slh_dsa_public_key: bytes | None = None,
    manifest: Mapping[str, Any] | DagManifest | None = None,
) -> DualSigMigrationReceipt:
    """Verify a dual-signature migration bundle against a certificate or its bound manifest."""
    if manifest is not None:
        payload: Mapping[str, Any] = _manifest_to_mapping(manifest)
    elif isinstance(cert, StaticProofCertificateV1):
        payload = cert.to_dict()
    else:
        payload = cert
    return verify_dual_sig_migration(
        payload,
        bundle,
        policy_mode=policy_mode,
        ed25519_public_key=ed25519_public_key,
        slh_dsa_public_key=slh_dsa_public_key,
    )


def certify_lifecycle_crucible(
    *,
    pack_id: str = "demo/lifecycle-crucible",
    key_id: str = "key-crucible-v1",
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    repo_root: Path | str | None = None,
    seed: bytes | None = None,
    deterministic: bool = True,
) -> LifecycleCrucibleReceipt:
    """Run and return the PQC + KRL + lockfile lifecycle crucible certification receipt."""
    return run_pqc_krl_lifecycle_crucible(
        pack_id=pack_id,
        key_id=key_id,
        alg=alg,
        digest_alg=digest_alg,
        repo_root=repo_root,
        seed=seed,
        deterministic=deterministic,
    )


__all__ = [
    "CERTIFICATE_SCHEMA_VERSION",
    "GENESIS_PREV_SHA384",
    "POLICY_DUAL_OPTIONAL",
    "POLICY_DUAL_REQUIRED",
    "POLICY_PQC_ONLY",
    "SUPPORTED_MIGRATION_POLICIES",
    "ConsistencyProofError",
    "DualSigBundle",
    "DualSigMigrationReceipt",
    "InclusionProofError",
    "KeyAuditVerificationResult",
    "KeyLifecycleEvent",
    "KeyRotationAuditTrail",
    "LifecycleCrucibleReceipt",
    "LifecycleStageReceipt",
    "PqcQuorumReport",
    "SecretMaterialError",
    "StaticProofCertificateV1",
    "TransparencyLogCheckpoint",
    "TransparencyLogError",
    "certify_lifecycle_crucible",
    "compute_manifest_sha256",
    "compute_policy_digest",
    "run_pqc_krl_lifecycle_crucible",
    "seal_proof_certificate",
    "sign_dual_sig_bundle",
    "verify_certificate_dual_sig_migration",
    "verify_certificate_quorum",
    "verify_certificate_revocation_transparency",
    "verify_consistency_proof",
    "verify_dual_sig_migration",
    "verify_inclusion_proof",
    "verify_key_audit_chain",
    "verify_pqc_quorum",
    "verify_proof_certificate",
]
