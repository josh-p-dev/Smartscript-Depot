"""Canonical SHA-256 and HMAC-signed static proof certificates (StaticProofCertificateV1).

Reuses deterministic canonical JSON serialization and HMAC-SHA256 primitives
from ``smartscript_depot.core.verdicts``.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.verdicts import (
    canonical_json_dumps,
    compute_hmac_signature,
    verify_hmac_signature,
)

CERTIFICATE_SCHEMA_VERSION = "static_proof_certificate.v1"


def _manifest_to_mapping(manifest: Mapping[str, Any] | DagManifest) -> Mapping[str, Any]:
    if isinstance(manifest, DagManifest):
        return manifest.to_dict()
    return manifest


def compute_manifest_sha256(manifest: Mapping[str, Any] | DagManifest) -> str:
    """Compute canonical SHA-256 hex digest of a SmartScript manifest."""
    canonical = canonical_json_dumps(_manifest_to_mapping(manifest))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_policy_digest(policy_dict: Mapping[str, Any] | None) -> str:
    """Compute canonical SHA-256 hex digest of a verification policy dictionary."""
    canonical = canonical_json_dumps(dict(policy_dict) if policy_dict is not None else {})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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
        """Reconstruct a ``StaticProofCertificateV1`` from a serialized mapping."""
        raw_declared = data.get("declared_effects")
        declared_effects = (
            tuple(str(x) for x in raw_declared) if raw_declared is not None else None
        )
        raw_violations = data.get("violations") or ()
        violations = tuple(_serialize_violation(v) for v in raw_violations)
        raw_warnings = data.get("warnings") or ()
        warnings = tuple(str(w) for w in raw_warnings)
        return cls(
            schema_version=str(data.get("schema_version", CERTIFICATE_SCHEMA_VERSION)),
            manifest_id=str(data.get("manifest_id", "")),
            manifest_sha256=str(data.get("manifest_sha256", "")),
            verified=bool(data.get("verified", False)),
            verdict=str(data.get("verdict", "VIOLATION")),
            inferred_effects=tuple(str(x) for x in (data.get("inferred_effects") or ())),
            declared_effects=declared_effects,
            effect_ok=bool(data.get("effect_ok", False)),
            taint_ok=bool(data.get("taint_ok", False)),
            bounds_ok=bool(data.get("bounds_ok", False)),
            max_depth_bound=int(data.get("max_depth_bound", 0)),
            max_cost_usd_bound=float(data.get("max_cost_usd_bound", 0.0)),
            max_s2_calls_bound=int(data.get("max_s2_calls_bound", 0)),
            policy_digest=str(data.get("policy_digest", "")),
            violations=violations,
            warnings=warnings,
            verification_ms=float(data.get("verification_ms", 0.0)),
            issued_at_utc=str(data.get("issued_at_utc", "")),
            certificate_sha256=str(data.get("certificate_sha256", "")),
            hmac_signature=str(data.get("hmac_signature", "")),
        )

    def verify_integrity(
        self,
        *,
        manifest: Mapping[str, Any] | DagManifest | None = None,
        key: str | bytes | None = None,
    ) -> bool:
        """Verify SHA-256 digest, HMAC signature, internal consistency, and optional manifest hash."""
        if not self.certificate_sha256 or not self.hmac_signature:
            return False

        unsigned = self.unsigned_payload()
        expected_sha256 = hashlib.sha256(
            canonical_json_dumps(unsigned).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(expected_sha256, self.certificate_sha256):
            return False

        if not verify_hmac_signature(unsigned, self.hmac_signature, key=key):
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
            expected_manifest_sha = compute_manifest_sha256(manifest)
            if not hmac.compare_digest(expected_manifest_sha, self.manifest_sha256):
                return False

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
) -> StaticProofCertificateV1:
    """Seal a ``StaticProofCertificateV1`` from effect, taint, and bounds verification results."""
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
    cert_sha256 = hashlib.sha256(canonical_json_dumps(unsigned).encode("utf-8")).hexdigest()
    sig = compute_hmac_signature(unsigned, key=key)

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
    )


def verify_proof_certificate(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    manifest: Mapping[str, Any] | DagManifest | None = None,
    key: str | bytes | None = None,
) -> bool:
    """Verify a ``StaticProofCertificateV1`` instance or serialized dict."""
    obj = cert if isinstance(cert, StaticProofCertificateV1) else StaticProofCertificateV1.from_dict(cert)
    return obj.verify_integrity(manifest=manifest, key=key)
