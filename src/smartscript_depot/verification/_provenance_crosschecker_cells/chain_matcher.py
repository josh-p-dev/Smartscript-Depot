"""Digest, algorithm, and 4-layer chain matching for offline provenance cross-checking.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from typing import Any

from smartscript_depot.verification._provenance_crosschecker_cells.models import (
    _CLASSICAL_ALG_PREFIXES,
    _DEPRECATED_SIG_ALGS,
    _HEX_RE,
    _PER_SIG_DIGEST_KEYS,
    _PQC_ALG_PREFIXES,
    _WEAK_HASH_ALGS,
    CANONICAL_DIGEST_ALG,
    CYCLONEDX_BOM_FORMAT,
    SHA384_HEX_LENGTH,
    SLSA_PROVENANCE_PREDICATE_TYPES,
    ProvenanceCrossCheckInput,
    ProvenanceMismatch,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    DUAL_SIG_SCHEMA_VERSION,
    POLICY_DUAL_REQUIRED,
    DualSigBundle,
    verify_dual_sig_migration,
)


def _compact_alg(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    return raw.strip().upper().replace("-", "").replace("_", "")


def _is_canonical_sha384_alg(raw: Any) -> bool:
    return _compact_alg(raw) == "SHA384"


def _is_weak_hash_alg(raw: Any) -> bool:
    compact = _compact_alg(raw)
    return bool(compact) and compact in _WEAK_HASH_ALGS


def _normalize_sha384_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    lowered = value.strip().lower()
    if len(lowered) != SHA384_HEX_LENGTH or _HEX_RE.match(lowered) is None:
        return None
    return lowered


def _is_non_string_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _check_bundle_layer(
    bundle: ProvenanceCrossCheckInput,
) -> tuple[str, list[ProvenanceMismatch]]:
    """Validate bundle digest algorithm and compute/verify canonical SHA-384."""
    mismatches: list[ProvenanceMismatch] = []
    if not _is_canonical_sha384_alg(bundle.bundle_digest_alg):
        mismatches.append(
            ProvenanceMismatch(
                layer="bundle",
                code="HASH_ALGORITHM_DOWNGRADE",
                message=(
                    f"Bundle digest algorithm {bundle.bundle_digest_alg!r} is weaker than "
                    f"or does not match required {CANONICAL_DIGEST_ALG}."
                ),
                expected=CANONICAL_DIGEST_ALG,
                actual=str(bundle.bundle_digest_alg),
            )
        )

    computed: str | None = None
    if bundle.bundle_bytes is not None:
        if isinstance(bundle.bundle_bytes, (bytes, bytearray)):
            computed = hashlib.sha384(bytes(bundle.bundle_bytes)).hexdigest()
        else:
            mismatches.append(
                ProvenanceMismatch(
                    layer="bundle",
                    code="INVALID_BUNDLE_BYTES",
                    message="bundle_bytes must be bytes or bytearray.",
                    expected="bytes",
                    actual=type(bundle.bundle_bytes).__name__,
                )
            )

    provided: str | None = None
    if bundle.bundle_sha384 is not None:
        provided = _normalize_sha384_hex(bundle.bundle_sha384)
        if provided is None:
            mismatches.append(
                ProvenanceMismatch(
                    layer="bundle",
                    code="INVALID_DIGEST",
                    message="bundle_sha384 is not a valid 96-character lowercase hex SHA-384 digest.",
                    expected=f"{SHA384_HEX_LENGTH}-char hex SHA-384",
                    actual=str(bundle.bundle_sha384),
                )
            )

    if computed is not None and provided is not None:
        if not hmac.compare_digest(computed, provided):
            mismatches.append(
                ProvenanceMismatch(
                    layer="bundle",
                    code="DIGEST_MISMATCH",
                    message="Computed bundle_bytes SHA-384 does not match provided bundle_sha384.",
                    expected=computed,
                    actual=provided,
                )
            )
        return computed, mismatches

    if computed is not None:
        return computed, mismatches
    if provided is not None:
        return provided, mismatches

    mismatches.append(
        ProvenanceMismatch(
            layer="bundle",
            code="MISSING_LAYER",
            message="Neither bundle_bytes nor bundle_sha384 was provided.",
            expected="bundle_bytes or bundle_sha384",
            actual="",
        )
    )
    return "", mismatches


def _extract_slsa_version(
    provenance: Mapping[str, Any],
    subject: Mapping[str, Any],
) -> str | None:
    """Extract optional artifact version from SLSA subject or predicate."""
    subj_ver = subject.get("version")
    if isinstance(subj_ver, str) and subj_ver.strip():
        return subj_ver.strip()
    predicate = provenance.get("predicate")
    if not isinstance(predicate, Mapping):
        return None
    for candidate in (
        predicate.get("version"),
        predicate.get("metadata", {}).get("version")
        if isinstance(predicate.get("metadata"), Mapping)
        else None,
        predicate.get("buildDefinition", {}).get("externalParameters", {}).get("version")
        if isinstance(predicate.get("buildDefinition"), Mapping)
        and isinstance(predicate.get("buildDefinition", {}).get("externalParameters"), Mapping)
        else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _select_slsa_subject(
    subjects: Sequence[Any],
    artifact_name: str | None,
) -> tuple[Mapping[str, Any] | None, ProvenanceMismatch | None]:
    valid_subjects = [s for s in subjects if isinstance(s, Mapping)]
    if not valid_subjects:
        return None, ProvenanceMismatch(
            layer="slsa",
            code="MISSING_SUBJECT",
            message="SLSA provenance 'subject' contains no valid subject objects.",
        )
    if artifact_name is not None:
        target = artifact_name.strip()
        for subj in valid_subjects:
            name = subj.get("name")
            if isinstance(name, str) and name.strip() == target:
                return subj, None
        first_name = str(valid_subjects[0].get("name", ""))
        return None, ProvenanceMismatch(
            layer="slsa",
            code="ARTIFACT_NAME_MISMATCH",
            message=f"SLSA provenance has no subject matching artifact_name '{target}'.",
            expected=target,
            actual=first_name,
        )
    return valid_subjects[0], None


def _check_slsa_layer(
    provenance: Mapping[str, Any] | None,
    canonical_sha384: str,
    artifact_name: str | None,
) -> tuple[str | None, list[ProvenanceMismatch]]:
    """Validate SLSA provenance layer and cross-check SHA-384 digest."""
    if provenance is None:
        return None, [
            ProvenanceMismatch(
                layer="slsa",
                code="MISSING_LAYER",
                message="SLSA provenance statement is missing.",
            )
        ]
    if not isinstance(provenance, Mapping):
        return None, [
            ProvenanceMismatch(
                layer="slsa",
                code="INVALID_LAYER",
                message="SLSA provenance statement must be a mapping.",
                expected="Mapping",
                actual=type(provenance).__name__,
            )
        ]

    mismatches: list[ProvenanceMismatch] = []
    predicate_type = provenance.get("predicateType")
    if not isinstance(predicate_type, str) or predicate_type not in SLSA_PROVENANCE_PREDICATE_TYPES:
        mismatches.append(
            ProvenanceMismatch(
                layer="slsa",
                code="INVALID_PREDICATE_TYPE",
                message=f"Unsupported SLSA predicateType: {predicate_type!r}.",
                expected=", ".join(sorted(SLSA_PROVENANCE_PREDICATE_TYPES)),
                actual=str(predicate_type),
            )
        )

    subjects = provenance.get("subject")
    if not _is_non_string_sequence(subjects) or not subjects:
        mismatches.append(
            ProvenanceMismatch(
                layer="slsa",
                code="MISSING_SUBJECT",
                message="SLSA provenance 'subject' must be a non-empty list.",
            )
        )
        return None, mismatches

    subject, select_err = _select_slsa_subject(subjects, artifact_name)
    if select_err is not None or subject is None:
        if select_err is not None:
            mismatches.append(select_err)
        return None, mismatches

    slsa_version = _extract_slsa_version(provenance, subject)
    digest_map = subject.get("digest")
    if not isinstance(digest_map, Mapping) or not digest_map:
        mismatches.append(
            ProvenanceMismatch(
                layer="slsa",
                code="MISSING_DIGEST",
                message="SLSA subject is missing a non-empty 'digest' mapping.",
            )
        )
        return slsa_version, mismatches

    sha384_raw: Any = None
    weak_algs: list[str] = []
    for raw_alg, raw_val in digest_map.items():
        if _is_canonical_sha384_alg(raw_alg):
            sha384_raw = raw_val
        elif _is_weak_hash_alg(raw_alg):
            weak_algs.append(str(raw_alg))

    if sha384_raw is None:
        if weak_algs:
            mismatches.append(
                ProvenanceMismatch(
                    layer="slsa",
                    code="HASH_ALGORITHM_DOWNGRADE",
                    message=(
                        f"SLSA subject only provides weaker hash algorithm(s) {weak_algs}; "
                        f"{CANONICAL_DIGEST_ALG} is required."
                    ),
                    expected=CANONICAL_DIGEST_ALG,
                    actual=",".join(weak_algs),
                )
            )
        else:
            mismatches.append(
                ProvenanceMismatch(
                    layer="slsa",
                    code="MISSING_SHA384_DIGEST",
                    message=f"SLSA subject is missing required {CANONICAL_DIGEST_ALG} digest.",
                    expected=CANONICAL_DIGEST_ALG,
                    actual=",".join(str(k) for k in digest_map),
                )
            )
        return slsa_version, mismatches

    slsa_sha384 = _normalize_sha384_hex(sha384_raw)
    if slsa_sha384 is None:
        mismatches.append(
            ProvenanceMismatch(
                layer="slsa",
                code="INVALID_DIGEST",
                message="SLSA subject SHA-384 digest is not valid 96-character hex.",
                expected=canonical_sha384,
                actual=str(sha384_raw),
            )
        )
    elif canonical_sha384 and not hmac.compare_digest(canonical_sha384, slsa_sha384):
        mismatches.append(
            ProvenanceMismatch(
                layer="slsa",
                code="DIGEST_MISMATCH",
                message="SLSA subject SHA-384 digest does not match canonical artifact SHA-384.",
                expected=canonical_sha384,
                actual=slsa_sha384,
            )
        )
    return slsa_version, mismatches


def _select_sbom_component(
    sbom: Mapping[str, Any],
    artifact_name: str | None,
) -> tuple[Mapping[str, Any] | None, ProvenanceMismatch | None]:
    candidates: list[Mapping[str, Any]] = []
    components = sbom.get("components")
    if _is_non_string_sequence(components):
        candidates.extend(c for c in components if isinstance(c, Mapping))
    metadata = sbom.get("metadata")
    if isinstance(metadata, Mapping) and isinstance(metadata.get("component"), Mapping):
        candidates.append(metadata["component"])

    if not candidates:
        return None, ProvenanceMismatch(
            layer="sbom",
            code="MISSING_COMPONENT",
            message="CycloneDX SBOM contains no components or metadata.component.",
        )

    if artifact_name is not None:
        target = artifact_name.strip()
        for comp in candidates:
            for key in ("name", "bom-ref"):
                val = comp.get(key)
                if isinstance(val, str) and val.strip() == target:
                    return comp, None
        first_name = str(candidates[0].get("name", ""))
        return None, ProvenanceMismatch(
            layer="sbom",
            code="ARTIFACT_NAME_MISMATCH",
            message=f"CycloneDX SBOM has no component matching artifact_name '{target}'.",
            expected=target,
            actual=first_name,
        )
    return candidates[0], None


def _check_sbom_layer(
    sbom: Mapping[str, Any] | None,
    canonical_sha384: str,
    artifact_name: str | None,
    expected_version: str | None,
    slsa_version: str | None,
) -> list[ProvenanceMismatch]:
    """Validate CycloneDX SBOM layer, SHA-384 hash, and version consistency."""
    if sbom is None:
        return [
            ProvenanceMismatch(
                layer="sbom",
                code="MISSING_LAYER",
                message="CycloneDX SBOM is missing.",
            )
        ]
    if not isinstance(sbom, Mapping):
        return [
            ProvenanceMismatch(
                layer="sbom",
                code="INVALID_LAYER",
                message="CycloneDX SBOM must be a mapping.",
                expected="Mapping",
                actual=type(sbom).__name__,
            )
        ]

    mismatches: list[ProvenanceMismatch] = []
    bom_format = sbom.get("bomFormat")
    if bom_format != CYCLONEDX_BOM_FORMAT:
        mismatches.append(
            ProvenanceMismatch(
                layer="sbom",
                code="INVALID_BOM_FORMAT",
                message=f"SBOM bomFormat must be '{CYCLONEDX_BOM_FORMAT}', got {bom_format!r}.",
                expected=CYCLONEDX_BOM_FORMAT,
                actual=str(bom_format),
            )
        )

    component, select_err = _select_sbom_component(sbom, artifact_name)
    if select_err is not None or component is None:
        if select_err is not None:
            mismatches.append(select_err)
        return mismatches

    raw_hashes = component.get("hashes")
    if not _is_non_string_sequence(raw_hashes) or not raw_hashes:
        mismatches.append(
            ProvenanceMismatch(
                layer="sbom",
                code="MISSING_DIGEST",
                message="Target CycloneDX component is missing required 'hashes'.",
            )
        )
    else:
        sha384_raw: Any = None
        weak_algs: list[str] = []
        for entry in raw_hashes:
            if not isinstance(entry, Mapping):
                continue
            alg = entry.get("alg")
            if _is_canonical_sha384_alg(alg):
                sha384_raw = entry.get("content")
            elif _is_weak_hash_alg(alg):
                weak_algs.append(str(alg))

        if sha384_raw is None:
            if weak_algs:
                mismatches.append(
                    ProvenanceMismatch(
                        layer="sbom",
                        code="HASH_ALGORITHM_DOWNGRADE",
                        message=(
                            f"SBOM component only provides weaker hash algorithm(s) {weak_algs}; "
                            f"{CANONICAL_DIGEST_ALG} is required."
                        ),
                        expected=CANONICAL_DIGEST_ALG,
                        actual=",".join(weak_algs),
                    )
                )
            else:
                mismatches.append(
                    ProvenanceMismatch(
                        layer="sbom",
                        code="MISSING_SHA384_DIGEST",
                        message=f"SBOM component is missing required {CANONICAL_DIGEST_ALG} hash.",
                        expected=CANONICAL_DIGEST_ALG,
                        actual="",
                    )
                )
        else:
            sbom_sha384 = _normalize_sha384_hex(sha384_raw)
            if sbom_sha384 is None:
                mismatches.append(
                    ProvenanceMismatch(
                        layer="sbom",
                        code="INVALID_DIGEST",
                        message="SBOM component SHA-384 hash is not valid 96-character hex.",
                        expected=canonical_sha384,
                        actual=str(sha384_raw),
                    )
                )
            elif canonical_sha384 and not hmac.compare_digest(canonical_sha384, sbom_sha384):
                mismatches.append(
                    ProvenanceMismatch(
                        layer="sbom",
                        code="DIGEST_MISMATCH",
                        message="SBOM component SHA-384 hash does not match canonical artifact SHA-384.",
                        expected=canonical_sha384,
                        actual=sbom_sha384,
                    )
                )

    raw_ver = component.get("version")
    comp_version = raw_ver.strip() if isinstance(raw_ver, str) else ""
    if expected_version is not None and comp_version != expected_version.strip():
        mismatches.append(
            ProvenanceMismatch(
                layer="sbom",
                code="VERSION_MISMATCH",
                message="SBOM component version does not match expected_version.",
                expected=expected_version.strip(),
                actual=comp_version,
            )
        )
    if slsa_version is not None and comp_version != slsa_version:
        mismatches.append(
            ProvenanceMismatch(
                layer="sbom",
                code="VERSION_MISMATCH",
                message="SBOM component version does not match SLSA provenance version.",
                expected=slsa_version,
                actual=comp_version,
            )
        )
    return mismatches


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _alg_has_prefix(alg: str, prefixes: tuple[str, ...]) -> bool:
    upper = alg.strip().upper()
    return any(upper.startswith(p) for p in prefixes)


def _inspect_pqc_signatures(
    env: Mapping[str, Any],
) -> tuple[bool, bool, list[str]]:
    """Inspect envelope for classical sig, PQC sig, and deprecated algorithms."""
    classical_present = any(
        _non_empty_str(env.get(k))
        for k in ("ed25519_signature_b64", "classical_signature_b64", "classical_signature")
    )
    pqc_present = any(
        _non_empty_str(env.get(k))
        for k in (
            "slh_dsa_signature_b64",
            "ml_dsa_signature_b64",
            "pqc_signature_b64",
            "pqc_signature",
        )
    )
    deprecated: list[str] = []

    for alg_key in ("alg", "classical_alg", "pqc_alg", "slh_dsa_alg", "ml_dsa_alg", "scheme"):
        raw_alg = env.get(alg_key)
        if isinstance(raw_alg, str) and raw_alg.strip().upper() in _DEPRECATED_SIG_ALGS:
            deprecated.append(raw_alg.strip())

    sigs = env.get("signatures")
    if _is_non_string_sequence(sigs):
        for item in sigs:
            if not isinstance(item, Mapping):
                continue
            alg = str(item.get("alg", item.get("algorithm", ""))).strip()
            sig_val = item.get("signature_b64", item.get("signature", item.get("sig")))
            if alg.upper() in _DEPRECATED_SIG_ALGS:
                deprecated.append(alg)
            if not _non_empty_str(sig_val):
                continue
            if _alg_has_prefix(alg, _PQC_ALG_PREFIXES):
                pqc_present = True
            elif _alg_has_prefix(alg, _CLASSICAL_ALG_PREFIXES):
                classical_present = True

    return classical_present, pqc_present, deprecated


def _is_dual_sig_bundle_compatible(env: Mapping[str, Any]) -> bool:
    return (
        env.get("schema_version") == DUAL_SIG_SCHEMA_VERSION
        or "ed25519_signature_b64" in env
        or "slh_dsa_signature_b64" in env
    )


def _check_pqc_dual_sig_layer(
    bundle: ProvenanceCrossCheckInput,
    canonical_sha384: str,
) -> list[ProvenanceMismatch]:
    """Validate PQC dual-signature envelope and optional cryptographic verification."""
    raw_env = bundle.pqc_dual_sig_envelope
    if raw_env is None:
        return [
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="MISSING_LAYER",
                message="PQC dual-signature envelope is missing.",
            )
        ]

    if isinstance(raw_env, DualSigBundle):
        env: Mapping[str, Any] = raw_env.to_dict()
        dual_bundle: DualSigBundle | None = raw_env
    elif isinstance(raw_env, Mapping):
        env = raw_env
        dual_bundle = None
    else:
        return [
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="INVALID_LAYER",
                message="PQC dual-signature envelope must be a DualSigBundle or mapping.",
                expected="DualSigBundle | Mapping",
                actual=type(raw_env).__name__,
            )
        ]

    mismatches: list[ProvenanceMismatch] = []
    raw_digest_alg = env.get("digest_alg")
    if not _is_canonical_sha384_alg(raw_digest_alg):
        mismatches.append(
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="HASH_ALGORITHM_DOWNGRADE",
                message=(
                    f"PQC envelope digest_alg {raw_digest_alg!r} is weaker than or does not "
                    f"match required {CANONICAL_DIGEST_ALG}."
                ),
                expected=CANONICAL_DIGEST_ALG,
                actual=str(raw_digest_alg),
            )
        )

    raw_payload_digest = env.get("payload_digest")
    payload_digest = _normalize_sha384_hex(raw_payload_digest)
    if payload_digest is None:
        mismatches.append(
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="INVALID_DIGEST",
                message="PQC envelope payload_digest is missing or not valid 96-character hex.",
                expected=canonical_sha384,
                actual=str(raw_payload_digest),
            )
        )
    elif canonical_sha384 and not hmac.compare_digest(canonical_sha384, payload_digest):
        mismatches.append(
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="DIGEST_MISMATCH",
                message="PQC envelope payload_digest does not match canonical artifact SHA-384.",
                expected=canonical_sha384,
                actual=payload_digest,
            )
        )

    for key in _PER_SIG_DIGEST_KEYS:
        per_sig_raw = env.get(key)
        if per_sig_raw is None:
            continue
        per_sig_hex = _normalize_sha384_hex(per_sig_raw)
        if per_sig_hex is None or (
            canonical_sha384 and not hmac.compare_digest(canonical_sha384, per_sig_hex)
        ):
            mismatches.append(
                ProvenanceMismatch(
                    layer="pqc_dual_sig",
                    code="DIGEST_MISMATCH",
                    message=f"PQC envelope '{key}' does not match canonical artifact SHA-384.",
                    expected=canonical_sha384,
                    actual=str(per_sig_raw),
                )
            )

    classical_present, pqc_present, deprecated = _inspect_pqc_signatures(env)
    if deprecated:
        mismatches.append(
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="DEPRECATED_ALG_BLOCKED",
                message=f"PQC envelope uses deprecated algorithm(s): {deprecated}.",
                expected="Ed25519 + SLH-DSA/ML-DSA-87",
                actual=",".join(deprecated),
            )
        )
    if not (classical_present and pqc_present):
        mismatches.append(
            ProvenanceMismatch(
                layer="pqc_dual_sig",
                code="SINGLE_SIG_DOWNGRADE",
                message=(
                    "PQC envelope must include both a classical signature and a PQC signature "
                    "(single-signature or legacy-only envelopes are rejected)."
                ),
                expected="classical+pqc",
                actual=(
                    "classical-only"
                    if classical_present
                    else "pqc-only"
                    if pqc_present
                    else "none"
                ),
            )
        )

    if (
        (bundle.ed25519_public_key is not None or bundle.slh_dsa_public_key is not None)
        and isinstance(bundle.bundle_bytes, (bytes, bytearray))
        and _is_dual_sig_bundle_compatible(env)
    ):
        target_bundle: DualSigBundle | Mapping[str, Any] = (
            dual_bundle if dual_bundle is not None else env
        )
        crypto_receipt = verify_dual_sig_migration(
            bytes(bundle.bundle_bytes),
            target_bundle,
            policy_mode=POLICY_DUAL_REQUIRED,
            ed25519_public_key=bundle.ed25519_public_key,
            slh_dsa_public_key=bundle.slh_dsa_public_key,
        )
        if not crypto_receipt.valid:
            for reason in crypto_receipt.reasons:
                mismatches.append(
                    ProvenanceMismatch(
                        layer="pqc_dual_sig",
                        code=f"CRYPTO_{reason}",
                        message=f"Dual-signature cryptographic verification failed: {reason}.",
                        expected="valid",
                        actual=reason,
                    )
                )

    return mismatches


__all__ = [
    "_alg_has_prefix",
    "_check_bundle_layer",
    "_check_pqc_dual_sig_layer",
    "_check_sbom_layer",
    "_check_slsa_layer",
    "_compact_alg",
    "_extract_slsa_version",
    "_inspect_pqc_signatures",
    "_is_canonical_sha384_alg",
    "_is_dual_sig_bundle_compatible",
    "_is_non_string_sequence",
    "_is_weak_hash_alg",
    "_non_empty_str",
    "_normalize_sha384_hex",
    "_select_sbom_component",
    "_select_slsa_subject",
]
