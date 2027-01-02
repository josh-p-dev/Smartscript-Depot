"""CycloneDX SBOM and SLSA provenance parsing, loading, and safe artifact resolution helpers.

Pure Python 3.11+ stdlib only.
Note: ``sbom_provenance_verifier`` enforces CycloneDX SBOM and SLSA v1/v0.2
provenance schemas; SPDX-format documents are rejected fail-closed at format
validation time.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.verification._sbom_provenance_cells.receipt_models import (
    SupplyChainFinding,
)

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


__all__: list[str] = []
