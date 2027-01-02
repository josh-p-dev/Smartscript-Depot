"""Constant-time digest evaluation and fail-closed SBOM/SLSA attestation verification.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.verification._sbom_provenance_cells.receipt_models import (
    CYCLONEDX_BOM_FORMAT,
    SLSA_PROVENANCE_PREDICATE_TYPES,
    SupplyChainFinding,
    SupplyChainVerificationReport,
)
from smartscript_depot.verification._sbom_provenance_cells.spdx_parser import (
    _check_dependency_refs,
    _component_is_external,
    _load_json_mapping,
    _parse_component_hashes,
    _parse_subject_digests,
    _resolve_component_bytes,
    _resolve_subject_target,
)
from smartscript_depot.verification.provenance_crosschecker import (
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    crosscheck_offline_provenance,
)


def _compute_digest(alg: str, data: bytes) -> str:
    """Compute lowercase hex digest for a supported hash algorithm."""
    if alg == "SHA-256":
        return hashlib.sha256(data).hexdigest()
    if alg == "SHA-384":
        return hashlib.sha384(data).hexdigest()
    raise ValueError(f"Unsupported hash algorithm: {alg}")


def verify_cyclonedx_sbom(
    sbom: Mapping[str, Any] | Path | str,
    *,
    artifacts_root: Path | str | None = None,
    artifact_bytes: Mapping[str, bytes] | None = None,
    allow_external_deps: bool = False,
) -> tuple[tuple[SupplyChainFinding, ...], tuple[str, ...]]:
    """Verify a CycloneDX SBOM and all declared component artifact digests."""
    data, path_str, findings = _load_json_mapping(
        sbom,
        missing_code="MISSING_SBOM_FILE",
        json_code="INVALID_SBOM_JSON",
        type_code="INVALID_SBOM_TYPE",
        label="SBOM",
    )
    if data is None:
        return tuple(findings), ()

    bom_format = data.get("bomFormat")
    if bom_format != CYCLONEDX_BOM_FORMAT:
        findings.append(
            SupplyChainFinding(
                code="INVALID_BOM_FORMAT",
                message=(
                    f"bomFormat must be '{CYCLONEDX_BOM_FORMAT}', "
                    f"got {bom_format!r}."
                ),
                path=path_str,
            )
        )

    components = data.get("components")
    if not isinstance(components, Sequence) or isinstance(components, (str, bytes)):
        findings.append(
            SupplyChainFinding(
                code="INVALID_COMPONENTS_LIST",
                message="SBOM 'components' must be a list.",
                path=path_str,
            )
        )
        return tuple(findings), ()

    root_path = Path(artifacts_root) if artifacts_root is not None else None
    verified_components: list[str] = []
    declared_refs: set[str] = set()

    for idx, comp in enumerate(components):
        if not isinstance(comp, Mapping):
            findings.append(
                SupplyChainFinding(
                    code="MISSING_COMPONENT_NAME",
                    message=f"Component at index {idx} is not an object.",
                    path=path_str,
                )
            )
            continue
        name = comp.get("name")
        if not isinstance(name, str) or not name.strip():
            findings.append(
                SupplyChainFinding(
                    code="MISSING_COMPONENT_NAME",
                    message=f"Component at index {idx} is missing a non-empty 'name'.",
                    path=path_str,
                )
            )
            continue
        comp_name = name.strip()
        declared_refs.add(comp_name)
        bom_ref = comp.get("bom-ref")
        if isinstance(bom_ref, str) and bom_ref.strip():
            declared_refs.add(bom_ref.strip())

        if not allow_external_deps and _component_is_external(comp):
            findings.append(
                SupplyChainFinding(
                    code="UNDECLARED_EXTERNAL_DEPENDENCY",
                    message=f"External third-party dependency '{comp_name}' is not allowed.",
                    path=path_str,
                    component=comp_name,
                )
            )
            continue

        hashes, hash_findings = _parse_component_hashes(
            comp, comp_name=comp_name, path_str=path_str
        )
        findings.extend(hash_findings)
        if not hashes:
            continue

        raw_bytes = _resolve_component_bytes(
            comp, artifacts_root=root_path, artifact_bytes=artifact_bytes
        )
        if raw_bytes is None:
            findings.append(
                SupplyChainFinding(
                    code="MISSING_COMPONENT_ARTIFACT",
                    message=f"Artifact bytes for component '{comp_name}' could not be resolved.",
                    path=path_str,
                    component=comp_name,
                )
            )
            continue

        all_match = True
        for alg, expected_hex in hashes:
            actual_hex = _compute_digest(alg, raw_bytes)
            if not hmac.compare_digest(actual_hex, expected_hex):
                all_match = False
                findings.append(
                    SupplyChainFinding(
                        code="COMPONENT_HASH_MISMATCH",
                        message=f"Component '{comp_name}' {alg} digest mismatch.",
                        path=path_str,
                        component=comp_name,
                    )
                )
        if all_match and not hash_findings:
            verified_components.append(comp_name)

    if not allow_external_deps:
        findings.extend(_check_dependency_refs(data, declared_refs, path_str))

    return tuple(findings), tuple(verified_components)


def verify_slsa_provenance(
    provenance: Mapping[str, Any] | Path | str,
    *,
    expected_subjects: Mapping[str, bytes | str] | None = None,
    artifacts_root: Path | str | None = None,
    artifact_bytes: Mapping[str, bytes] | None = None,
) -> tuple[tuple[SupplyChainFinding, ...], tuple[str, ...], str]:
    """Verify an SLSA v1 / v0.2 provenance statement and its subject digests."""
    data, path_str, findings = _load_json_mapping(
        provenance,
        missing_code="MISSING_PROVENANCE_FILE",
        json_code="INVALID_PROVENANCE_JSON",
        type_code="INVALID_PROVENANCE_TYPE",
        label="Provenance",
    )
    if data is None:
        return tuple(findings), (), ""

    predicate_raw = data.get("predicateType")
    predicate_type = predicate_raw if isinstance(predicate_raw, str) else ""
    if predicate_type not in SLSA_PROVENANCE_PREDICATE_TYPES:
        findings.append(
            SupplyChainFinding(
                code="INVALID_SLSA_PREDICATE_TYPE",
                message=(
                    f"Unsupported SLSA predicateType {predicate_raw!r}; "
                    f"expected one of {sorted(SLSA_PROVENANCE_PREDICATE_TYPES)}."
                ),
                path=path_str,
            )
        )

    subjects = data.get("subject")
    if not isinstance(subjects, Sequence) or isinstance(subjects, (str, bytes)) or not subjects:
        findings.append(
            SupplyChainFinding(
                code="INVALID_SLSA_SUBJECT",
                message="SLSA provenance 'subject' must be a non-empty list.",
                path=path_str,
            )
        )
        return tuple(findings), (), predicate_type

    root_path = Path(artifacts_root) if artifacts_root is not None else None
    verified_subjects: list[str] = []

    for idx, subj in enumerate(subjects):
        if not isinstance(subj, Mapping):
            findings.append(
                SupplyChainFinding(
                    code="INVALID_SLSA_SUBJECT",
                    message=f"Subject at index {idx} is not an object.",
                    path=path_str,
                )
            )
            continue
        raw_name = subj.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            findings.append(
                SupplyChainFinding(
                    code="MISSING_SUBJECT_NAME",
                    message=f"Subject at index {idx} is missing a non-empty 'name'.",
                    path=path_str,
                )
            )
            continue
        subj_name = raw_name.strip()

        digests, digest_findings = _parse_subject_digests(
            subj, subj_name=subj_name, path_str=path_str
        )
        findings.extend(digest_findings)
        if not digests:
            continue

        target = _resolve_subject_target(
            subj_name,
            expected_subjects=expected_subjects,
            artifact_bytes=artifact_bytes,
            artifacts_root=root_path,
        )
        if target is None:
            findings.append(
                SupplyChainFinding(
                    code="MISSING_SUBJECT_ARTIFACT",
                    message=f"Artifact for SLSA subject '{subj_name}' could not be resolved.",
                    path=path_str,
                    component=subj_name,
                )
            )
            continue

        all_match = True
        for alg, expected_hex in digests:
            if isinstance(target, bytes):
                actual_hex = _compute_digest(alg, target)
            elif alg == "SHA-256":
                actual_hex = target.strip().lower()
            else:
                all_match = False
                findings.append(
                    SupplyChainFinding(
                        code="SUBJECT_DIGEST_MISMATCH",
                        message=(
                            f"Subject '{subj_name}' {alg} cannot be verified "
                            "against a SHA-256 hex string."
                        ),
                        path=path_str,
                        component=subj_name,
                    )
                )
                continue

            if not hmac.compare_digest(actual_hex, expected_hex):
                all_match = False
                findings.append(
                    SupplyChainFinding(
                        code="SUBJECT_DIGEST_MISMATCH",
                        message=f"Subject '{subj_name}' {alg} digest mismatch.",
                        path=path_str,
                        component=subj_name,
                    )
                )
        if all_match and not digest_findings:
            verified_subjects.append(subj_name)

    return tuple(findings), tuple(verified_subjects), predicate_type


def crosscheck_sbom_provenance_bundle(
    sbom: Mapping[str, Any] | Path | str | None,
    provenance: Mapping[str, Any] | Path | str | None,
    *,
    pqc_dual_sig_envelope: Mapping[str, Any] | Any | None = None,
    bundle_bytes: bytes | None = None,
    bundle_sha384: str | None = None,
    bundle_digest_alg: str = "SHA-384",
    artifact_name: str | None = None,
    expected_version: str | None = None,
    ed25519_public_key: bytes | None = None,
    slh_dsa_public_key: bytes | None = None,
) -> ProvenanceCrossCheckReceipt:
    """Run offline 4-layer provenance cross-check on SBOM, SLSA, bundle, and PQC dual-sig."""
    sbom_data: Mapping[str, Any] | None = None
    if sbom is not None:
        sbom_data, _, _ = _load_json_mapping(
            sbom,
            missing_code="MISSING_SBOM_FILE",
            json_code="INVALID_SBOM_JSON",
            type_code="INVALID_SBOM_TYPE",
            label="SBOM",
        )
    prov_data: Mapping[str, Any] | None = None
    if provenance is not None:
        prov_data, _, _ = _load_json_mapping(
            provenance,
            missing_code="MISSING_PROVENANCE_FILE",
            json_code="INVALID_PROVENANCE_JSON",
            type_code="INVALID_PROVENANCE_TYPE",
            label="Provenance",
        )
    return crosscheck_offline_provenance(
        ProvenanceCrossCheckInput(
            slsa_provenance=prov_data,
            cyclonedx_sbom=sbom_data,
            pqc_dual_sig_envelope=pqc_dual_sig_envelope,
            bundle_bytes=bundle_bytes,
            bundle_sha384=bundle_sha384,
            bundle_digest_alg=bundle_digest_alg,
            artifact_name=artifact_name,
            expected_version=expected_version,
            ed25519_public_key=ed25519_public_key,
            slh_dsa_public_key=slh_dsa_public_key,
        )
    )


def verify_sbom_and_provenance(
    sbom: Mapping[str, Any] | Path | str,
    provenance: Mapping[str, Any] | Path | str,
    *,
    artifacts_root: Path | str | None = None,
    artifact_bytes: Mapping[str, bytes] | None = None,
    expected_subjects: Mapping[str, bytes | str] | None = None,
    allow_external_deps: bool = False,
    pqc_dual_sig_envelope: Mapping[str, Any] | Any | None = None,
    bundle_bytes: bytes | None = None,
    bundle_sha384: str | None = None,
    artifact_name: str | None = None,
    expected_version: str | None = None,
    require_crosscheck: bool = False,
) -> SupplyChainVerificationReport:
    """Run both CycloneDX SBOM and SLSA provenance verification."""
    sbom_findings, verified_components = verify_cyclonedx_sbom(
        sbom,
        artifacts_root=artifacts_root,
        artifact_bytes=artifact_bytes,
        allow_external_deps=allow_external_deps,
    )
    prov_findings, verified_subjects, predicate_type = verify_slsa_provenance(
        provenance,
        expected_subjects=expected_subjects,
        artifacts_root=artifacts_root,
        artifact_bytes=artifact_bytes,
    )
    crosscheck_findings: list[SupplyChainFinding] = []
    if require_crosscheck or pqc_dual_sig_envelope is not None:
        receipt = crosscheck_sbom_provenance_bundle(
            sbom,
            provenance,
            pqc_dual_sig_envelope=pqc_dual_sig_envelope,
            bundle_bytes=bundle_bytes,
            bundle_sha384=bundle_sha384,
            artifact_name=artifact_name,
            expected_version=expected_version,
        )
        for mismatch in receipt.mismatches:
            crosscheck_findings.append(
                SupplyChainFinding(
                    code=f"PROVENANCE_CROSSCHECK_{mismatch.code}",
                    message=mismatch.message,
                    component=mismatch.layer,
                )
            )

    all_findings = (*sbom_findings, *prov_findings, *crosscheck_findings)
    bom_format = (
        CYCLONEDX_BOM_FORMAT
        if not any(f.code == "INVALID_BOM_FORMAT" for f in sbom_findings)
        and not any(
            f.code in {"MISSING_SBOM_FILE", "INVALID_SBOM_JSON", "INVALID_SBOM_TYPE"}
            for f in sbom_findings
        )
        else ""
    )
    return SupplyChainVerificationReport(
        valid=len(all_findings) == 0,
        findings=all_findings,
        verified_components=verified_components,
        verified_subjects=verified_subjects,
        bom_format=bom_format,
        predicate_type=predicate_type,
    )


__all__ = [
    "crosscheck_sbom_provenance_bundle",
    "verify_cyclonedx_sbom",
    "verify_sbom_and_provenance",
    "verify_slsa_provenance",
]
