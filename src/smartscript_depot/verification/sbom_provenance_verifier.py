"""Pure-stdlib CycloneDX SBOM and SLSA provenance verifier for SmartScript Depot.

Fail-closed verification of:
1. CycloneDX SBOM structure, undeclared external dependency rejection, and
   constant-time SHA-256 / SHA-384 component artifact digest verification.
2. SLSA v1 / v0.2 provenance statement structure and constant-time SHA-256 /
   SHA-384 subject digest verification.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.verification.provenance_crosschecker import (
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    crosscheck_offline_provenance,
)

CYCLONEDX_BOM_FORMAT = "CycloneDX"
SLSA_PROVENANCE_PREDICATE_TYPES: frozenset[str] = frozenset(
    {
        "https://slsa.dev/provenance/v1",
        "https://slsa.dev/provenance/v0.2",
    }
)
SUPPORTED_HASH_ALGORITHMS: frozenset[str] = frozenset({"SHA-256", "SHA-384"})

_HEX_LENGTH_BY_ALG: dict[str, int] = {
    "SHA-256": 64,
    "SHA-384": 96,
}
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_LOCAL_PURL_ECOSYSTEMS: frozenset[str] = frozenset(
    {"stdlib", "python-stdlib", "generic", "smartscript"}
)
_EXTERNAL_SCOPES: frozenset[str] = frozenset({"required", "optional"})
_PATH_PROPERTY_NAMES: frozenset[str] = frozenset(
    {"smartscript:path", "path", "filename"}
)


@dataclass(frozen=True)
class SupplyChainFinding:
    """Single finding emitted by SBOM or SLSA provenance verification."""

    code: str
    message: str
    path: str = ""
    severity: str = "error"
    component: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "severity": self.severity,
            "component": self.component,
        }


@dataclass(frozen=True)
class SupplyChainVerificationReport:
    """Unified fail-closed report for CycloneDX SBOM and SLSA provenance."""

    valid: bool
    findings: tuple[SupplyChainFinding, ...]
    verified_components: tuple[str, ...]
    verified_subjects: tuple[str, ...]
    bom_format: str = ""
    predicate_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "findings": [f.to_dict() for f in self.findings],
            "verified_components": list(self.verified_components),
            "verified_subjects": list(self.verified_subjects),
            "bom_format": self.bom_format,
            "predicate_type": self.predicate_type,
        }


def _normalize_hash_alg(raw_alg: Any) -> str | None:
    """Normalize algorithm label (e.g. 'sha256', 'SHA-256') to canonical form."""
    if not isinstance(raw_alg, str):
        return None
    compact = raw_alg.strip().upper().replace("-", "").replace("_", "")
    if compact == "SHA256":
        return "SHA-256"
    if compact == "SHA384":
        return "SHA-384"
    return None


def _is_valid_hex_digest(alg: str, value: Any) -> bool:
    """Return True if value is a valid hex digest of expected length for alg."""
    if not isinstance(value, str):
        return False
    expected_len = _HEX_LENGTH_BY_ALG.get(alg)
    if expected_len is None:
        return False
    lowered = value.strip().lower()
    return len(lowered) == expected_len and _HEX_RE.match(lowered) is not None


def _compute_digest(alg: str, data: bytes) -> str:
    """Compute lowercase hex digest for a supported hash algorithm."""
    if alg == "SHA-256":
        return hashlib.sha256(data).hexdigest()
    if alg == "SHA-384":
        return hashlib.sha384(data).hexdigest()
    raise ValueError(f"Unsupported hash algorithm: {alg}")


def _load_json_mapping(
    source: Mapping[str, Any] | Path | str,
    *,
    missing_code: str,
    json_code: str,
    type_code: str,
    label: str,
) -> tuple[Mapping[str, Any] | None, str, list[SupplyChainFinding]]:
    """Load and validate a JSON object from a mapping or file path."""
    if isinstance(source, Mapping):
        return source, "", []
    if not isinstance(source, (Path, str)):
        return (
            None,
            "",
            [
                SupplyChainFinding(
                    code=type_code,
                    message=f"Unsupported {label} type: {type(source).__name__}",
                )
            ],
        )
    path = Path(source)
    path_str = str(source)
    if not path.is_file():
        return (
            None,
            path_str,
            [
                SupplyChainFinding(
                    code=missing_code,
                    message=f"{label} file not found: {path_str}",
                    path=path_str,
                )
            ],
        )
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return (
            None,
            path_str,
            [
                SupplyChainFinding(
                    code=json_code,
                    message=f"{label} is not valid JSON: {exc}",
                    path=path_str,
                )
            ],
        )
    if not isinstance(parsed, Mapping):
        return (
            None,
            path_str,
            [
                SupplyChainFinding(
                    code=type_code,
                    message=f"{label} JSON root must be an object.",
                    path=path_str,
                )
            ],
        )
    return parsed, path_str, []


def _read_safe_artifact(root: Path, rel_name: str) -> bytes | None:
    """Safely read a file inside ``root``, rejecting path traversal."""
    if not rel_name or "\x00" in rel_name:
        return None
    rel_path = Path(rel_name)
    if rel_path.is_absolute():
        return None
    try:
        resolved_root = root.resolve(strict=True)
        candidate = (resolved_root / rel_path).resolve(strict=True)
        candidate.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    if not candidate.is_file():
        return None
    try:
        return candidate.read_bytes()
    except OSError:
        return None


def _purl_is_external(purl: Any) -> bool:
    """Return True if a PURL string references an external third-party ecosystem."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return False
    rest = purl[4:]
    ecosystem = rest.split("/", 1)[0].strip().lower()
    return bool(ecosystem) and ecosystem not in _LOCAL_PURL_ECOSYSTEMS


def _component_is_external(component: Mapping[str, Any]) -> bool:
    """Return True if a CycloneDX component declares an external dependency."""
    if component.get("external") is True:
        return True
    purl = component.get("purl")
    if not _purl_is_external(purl):
        return False
    scope = component.get("scope")
    comp_type = component.get("type")
    return scope in _EXTERNAL_SCOPES or comp_type == "library"


def _extract_component_candidates(component: Mapping[str, Any]) -> list[str]:
    """Return candidate artifact lookup keys/paths for a CycloneDX component."""
    candidates: list[str] = []
    for key in ("name", "bom-ref"):
        val = component.get(key)
        if isinstance(val, str) and val.strip():
            candidates.append(val.strip())
    props = component.get("properties")
    if isinstance(props, Sequence) and not isinstance(props, (str, bytes)):
        for prop in props:
            if not isinstance(prop, Mapping):
                continue
            prop_name = prop.get("name")
            prop_val = prop.get("value")
            if (
                isinstance(prop_name, str)
                and prop_name in _PATH_PROPERTY_NAMES
                and isinstance(prop_val, str)
                and prop_val.strip()
            ):
                candidates.append(prop_val.strip())
    return candidates


def _resolve_component_bytes(
    component: Mapping[str, Any],
    *,
    artifacts_root: Path | None,
    artifact_bytes: Mapping[str, bytes] | None,
) -> bytes | None:
    """Resolve raw bytes for a CycloneDX component."""
    candidates = _extract_component_candidates(component)
    if artifact_bytes is not None:
        for key in candidates:
            if key in artifact_bytes:
                return artifact_bytes[key]
    if artifacts_root is not None:
        for key in candidates:
            data = _read_safe_artifact(artifacts_root, key)
            if data is not None:
                return data
    return None


def _parse_component_hashes(
    component: Mapping[str, Any],
    *,
    comp_name: str,
    path_str: str,
) -> tuple[list[tuple[str, str]], list[SupplyChainFinding]]:
    """Parse and validate supported hashes on a CycloneDX component."""
    raw_hashes = component.get("hashes")
    if not isinstance(raw_hashes, Sequence) or isinstance(raw_hashes, (str, bytes)) or not raw_hashes:
        return (
            [],
            [
                SupplyChainFinding(
                    code="MISSING_COMPONENT_HASH",
                    message=f"Component '{comp_name}' is missing required hashes.",
                    path=path_str,
                    component=comp_name,
                )
            ],
        )

    parsed: list[tuple[str, str]] = []
    findings: list[SupplyChainFinding] = []
    for entry in raw_hashes:
        if not isinstance(entry, Mapping):
            findings.append(
                SupplyChainFinding(
                    code="INVALID_COMPONENT_HASH",
                    message=f"Component '{comp_name}' contains a non-mapping hash entry.",
                    path=path_str,
                    component=comp_name,
                )
            )
            continue
        alg = _normalize_hash_alg(entry.get("alg"))
        if alg is None:
            continue
        content = entry.get("content")
        if not _is_valid_hex_digest(alg, content):
            findings.append(
                SupplyChainFinding(
                    code="INVALID_COMPONENT_HASH",
                    message=f"Component '{comp_name}' has invalid {alg} hex digest.",
                    path=path_str,
                    component=comp_name,
                )
            )
            continue
        parsed.append((alg, str(content).strip().lower()))

    if not parsed and not findings:
        findings.append(
            SupplyChainFinding(
                code="MISSING_COMPONENT_HASH",
                message=f"Component '{comp_name}' has no supported SHA-256/SHA-384 hash.",
                path=path_str,
                component=comp_name,
            )
        )
    return parsed, findings


def _check_dependency_refs(
    data: Mapping[str, Any],
    declared_refs: set[str],
    path_str: str,
) -> list[SupplyChainFinding]:
    """Verify top-level CycloneDX dependencies do not reference undeclared refs."""
    deps = data.get("dependencies")
    if not isinstance(deps, Sequence) or isinstance(deps, (str, bytes)):
        return []
    findings: list[SupplyChainFinding] = []
    for dep in deps:
        if not isinstance(dep, Mapping):
            continue
        ref = dep.get("ref")
        if isinstance(ref, str) and ref and ref not in declared_refs:
            findings.append(
                SupplyChainFinding(
                    code="UNDECLARED_EXTERNAL_DEPENDENCY",
                    message=f"Dependency ref '{ref}' is not declared in components.",
                    path=path_str,
                    component=ref,
                )
            )
        depends_on = dep.get("dependsOn")
        if isinstance(depends_on, Sequence) and not isinstance(depends_on, (str, bytes)):
            for target_ref in depends_on:
                if isinstance(target_ref, str) and target_ref and target_ref not in declared_refs:
                    findings.append(
                        SupplyChainFinding(
                            code="UNDECLARED_EXTERNAL_DEPENDENCY",
                            message=f"Dependency target '{target_ref}' is not declared in components.",
                            path=path_str,
                            component=target_ref,
                        )
                    )
    return findings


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


def _parse_subject_digests(
    subject: Mapping[str, Any],
    *,
    subj_name: str,
    path_str: str,
) -> tuple[list[tuple[str, str]], list[SupplyChainFinding]]:
    """Parse and validate supported digests on an SLSA provenance subject."""
    digest_map = subject.get("digest")
    if not isinstance(digest_map, Mapping) or not digest_map:
        return (
            [],
            [
                SupplyChainFinding(
                    code="MISSING_SUBJECT_DIGEST",
                    message=f"Subject '{subj_name}' is missing required 'digest' mapping.",
                    path=path_str,
                    component=subj_name,
                )
            ],
        )

    parsed: list[tuple[str, str]] = []
    findings: list[SupplyChainFinding] = []
    for raw_alg, raw_val in digest_map.items():
        alg = _normalize_hash_alg(raw_alg)
        if alg is None:
            continue
        if not _is_valid_hex_digest(alg, raw_val):
            findings.append(
                SupplyChainFinding(
                    code="INVALID_SUBJECT_DIGEST",
                    message=f"Subject '{subj_name}' has invalid {alg} hex digest.",
                    path=path_str,
                    component=subj_name,
                )
            )
            continue
        parsed.append((alg, str(raw_val).strip().lower()))

    if not parsed and not findings:
        findings.append(
            SupplyChainFinding(
                code="INVALID_SUBJECT_DIGEST",
                message=f"Subject '{subj_name}' has no supported sha256/sha384 digest.",
                path=path_str,
                component=subj_name,
            )
        )
    return parsed, findings


def _resolve_subject_target(
    subj_name: str,
    *,
    expected_subjects: Mapping[str, bytes | str] | None,
    artifact_bytes: Mapping[str, bytes] | None,
    artifacts_root: Path | None,
) -> bytes | str | None:
    """Resolve expected bytes or hex sha256 string for an SLSA subject."""
    if expected_subjects is not None and subj_name in expected_subjects:
        return expected_subjects[subj_name]
    if artifact_bytes is not None and subj_name in artifact_bytes:
        return artifact_bytes[subj_name]
    if artifacts_root is not None:
        return _read_safe_artifact(artifacts_root, subj_name)
    return None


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
