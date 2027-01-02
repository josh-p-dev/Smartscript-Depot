"""Standalone live pack runtime compatibility matrix CLI.

Audits installed, registered, or directory-discovered SmartScript packs against
Python 3.11+ target runtimes, ``PackEnvelopeV2`` FIPS 205 PQC readiness,
manifest schema versions, and declared vs. inferred capabilities without
executing any pack step, subprocess, or network call.

Usage:
    python -m smartscript_depot.bridge.compat_cli [compat] [target ...] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.effects import CANONICAL_EFFECTS, order_effects
from smartscript_depot.core.registry import (
    _ENVELOPE_SIDECAR_SUFFIXES,
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    validate_entry_point_path,
)
from smartscript_depot.explain import infer_effects
from smartscript_depot.registry.compat_matrix_verifier import (
    CompatibilityIssue,
    CompatMatrixReport,
    PackCompatSpec,
    verify_compatibility_matrix,
)
from smartscript_depot.verification.pqc_envelope import (
    DEPRECATED_ALGS,
    PACK_ENVELOPE_SCHEMA_VERSION,
    SUPPORTED_DIGEST_ALGS,
)
from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS

COMPAT_SCHEMA_VERSION = "depot.compat.v1"
DEFAULT_TARGET_RUNTIMES: tuple[tuple[int, int], ...] = ((3, 11), (3, 12), (3, 13))
DEFAULT_MIN_PYTHON_FLOOR: tuple[int, int] = (3, 11)
ELEVATED_EFFECTS: frozenset[str] = frozenset({"fs_write", "net", "process", "secret_access"})

ENVELOPE_STATUS_V2_PQC = "v2_pqc"
ENVELOPE_STATUS_LEGACY = "legacy_envelope"
ENVELOPE_STATUS_DEPRECATED_ALG = "deprecated_alg"
ENVELOPE_STATUS_UNSIGNED = "unsigned"
ENVELOPE_STATUS_MALFORMED = "malformed"

PACK_STATUS_COMPATIBLE = "compatible"
PACK_STATUS_WARN = "warn"
PACK_STATUS_INCOMPATIBLE = "incompatible"

_SKIP_SUFFIXES: tuple[str, ...] = (
    ".envelope.json",
    ".sig.json",
    ".consent.json",
    ".consensus.json",
    ".pk.json",
    ".sk.json",
    ".lock.json",
)
_SKIP_FILENAMES: frozenset[str] = frozenset({"envelope.json"})
_EXPECTED_MANIFEST_SCHEMA_PREFIX = "smartscript.v2"

__all__ = [
    "COMPAT_SCHEMA_VERSION",
    "DEFAULT_TARGET_RUNTIMES",
    "ENVELOPE_STATUS_DEPRECATED_ALG",
    "ENVELOPE_STATUS_LEGACY",
    "ENVELOPE_STATUS_MALFORMED",
    "ENVELOPE_STATUS_UNSIGNED",
    "ENVELOPE_STATUS_V2_PQC",
    "PACK_STATUS_COMPATIBLE",
    "PACK_STATUS_INCOMPATIBLE",
    "PACK_STATUS_WARN",
    "audit_compatibility",
    "format_compatibility_matrix",
    "main",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _format_runtime(runtime: tuple[int, int]) -> str:
    return f"{runtime[0]}.{runtime[1]}"


def _parse_python_runtime(raw: str) -> tuple[int, int]:
    """Parse a Python runtime version string like ``3.11`` into ``(3, 11)``."""
    parts = raw.strip().split(".")
    min_parts = 2
    if len(parts) < min_parts or not parts[0].isdigit() or not parts[1].isdigit():
        msg = f"Invalid --python runtime {raw!r}; expected X.Y (for example 3.11)"
        raise ValueError(msg)
    return (int(parts[0]), int(parts[1]))


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    """Parse a ``namespace=dir`` CLI flag value."""
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _has_traversal_segments(raw: str) -> bool:
    return ".." in raw.replace("\\", "/").split("/")


def _is_skipped_json(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in _SKIP_FILENAMES:
        return True
    return any(name_lower.endswith(suffix) for suffix in _SKIP_SUFFIXES)


def _build_registry(registry_roots: Sequence[str] | None = None) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def _discover_targets(
    targets: Sequence[str],
    registry: PackRegistry,
) -> list[tuple[Path, str, str]]:
    """Resolve CLI targets into ``(path, namespace_hint, display_uri)`` tuples."""
    discovered: list[tuple[Path, str, str]] = []
    seen_paths: set[Path] = set()

    def _add(path: Path, namespace_hint: str, uri: str) -> None:
        resolved = path.resolve()
        if resolved in seen_paths:
            return
        seen_paths.add(resolved)
        discovered.append((resolved, namespace_hint, uri))

    if not targets:
        for entry in registry.list_packs():
            raw_path = Path(str(entry["path"]))
            if _is_skipped_json(raw_path):
                continue
            _add(raw_path, str(entry.get("namespace", "default")), str(entry.get("uri", raw_path.name)))
        return discovered

    for raw_target in targets:
        target = raw_target.strip()
        if not target:
            msg = "ENTRY_POINT_AIRLOCK: empty target path"
            raise EntryPointAirlockError(msg)
        if target.startswith("depot://"):
            registry._airlock_uri_input(target)
            resolved = registry.resolve_uri(target)
            registry._airlock_resolved_path(target, resolved)
            ns_part = target.removeprefix("depot://").split("/", 1)[0] or "default"
            _add(resolved, ns_part, target.split("#", 1)[0])
            continue

        if _has_traversal_segments(target):
            msg = f"ENTRY_POINT_AIRLOCK: path traversal rejected for {target!r}"
            raise EntryPointAirlockError(msg)

        candidate = Path(target)
        if candidate.is_dir():
            root_resolved = candidate.resolve()
            for child in sorted(root_resolved.rglob("*.json")):
                if not child.is_file() or _is_skipped_json(child):
                    continue
                _add(child, root_resolved.name or "local", child.name)
            continue

        validated = validate_entry_point_path(target)
        if not validated.is_file():
            msg = f"Pack manifest not found: {target!r}"
            raise FileNotFoundError(msg)
        _add(validated, validated.parent.name or "local", validated.name)

    return discovered


def _find_envelope_sidecar(path: Path) -> Path | None:
    """Locate a detached PQC envelope sidecar adjacent to *path*."""
    candidates: list[Path] = []
    for suffix in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(path.with_suffix(path.suffix + suffix))
        candidates.append(path.with_suffix(suffix))
    candidates.append(path.parent / "envelope.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _audit_envelope(
    path: Path,
    manifest_data: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[dict[str, str]], list[str]]:
    """Inspect detached sidecar or embedded PQC envelope without mutating anything."""
    issues: list[dict[str, str]] = []
    hints: list[str] = []
    sidecar = _find_envelope_sidecar(path)
    env_data: Mapping[str, Any] | None = None

    if sidecar is not None:
        try:
            loaded = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            issues.append(
                {
                    "kind": "envelope_malformed",
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": f"Malformed envelope sidecar {sidecar.name!r}: {exc}",
                }
            )
            hints.append(
                f"Fix or regenerate malformed envelope sidecar '{sidecar.name}' as PackEnvelopeV2 (slh-dsa-shake-256f + sha384)."
            )
            return (
                {
                    "envelope_status": ENVELOPE_STATUS_MALFORMED,
                    "envelope_alg": None,
                    "envelope_digest_alg": None,
                    "envelope_schema_version": None,
                },
                issues,
                hints,
            )
        if not isinstance(loaded, Mapping):
            issues.append(
                {
                    "kind": "envelope_malformed",
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": f"Envelope sidecar {sidecar.name!r} must be a JSON object.",
                }
            )
            hints.append(
                f"Fix malformed envelope sidecar '{sidecar.name}' to be a valid PackEnvelopeV2 JSON object."
            )
            return (
                {
                    "envelope_status": ENVELOPE_STATUS_MALFORMED,
                    "envelope_alg": None,
                    "envelope_digest_alg": None,
                    "envelope_schema_version": None,
                },
                issues,
                hints,
            )
        env_data = loaded
    elif manifest_data is not None:
        embedded = manifest_data.get("pqc_envelope")
        if embedded is None:
            embedded = manifest_data.get("envelope")
        if isinstance(embedded, Mapping):
            env_data = embedded
        elif embedded is not None:
            issues.append(
                {
                    "kind": "envelope_malformed",
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": "Embedded envelope field must be a JSON object.",
                }
            )
            hints.append(
                "Replace malformed embedded envelope with a valid PackEnvelopeV2 object (slh-dsa-shake-256f + sha384)."
            )
            return (
                {
                    "envelope_status": ENVELOPE_STATUS_MALFORMED,
                    "envelope_alg": None,
                    "envelope_digest_alg": None,
                    "envelope_schema_version": None,
                },
                issues,
                hints,
            )

    if env_data is None:
        issues.append(
            {
                "kind": "envelope_unsigned",
                "severity": PACK_STATUS_WARN,
                "detail": "No detached sidecar or embedded PackEnvelopeV2 signature found.",
            }
        )
        hints.append(
            "Sign pack with FIPS 205 SLH-DSA (PackEnvelopeV2) to enable pqc_strict verification."
        )
        return (
            {
                "envelope_status": ENVELOPE_STATUS_UNSIGNED,
                "envelope_alg": None,
                "envelope_digest_alg": None,
                "envelope_schema_version": None,
            },
            issues,
            hints,
        )

    schema_ver = str(env_data.get("schema_version") or "").strip()
    alg = str(env_data.get("alg") or env_data.get("pqc_alg") or env_data.get("algorithm") or "").strip().lower()
    digest_alg = str(env_data.get("digest_alg") or env_data.get("digest") or "").strip().lower()

    meta = {
        "envelope_status": ENVELOPE_STATUS_V2_PQC,
        "envelope_alg": alg or None,
        "envelope_digest_alg": digest_alg or None,
        "envelope_schema_version": schema_ver or None,
    }

    if alg in DEPRECATED_ALGS:
        meta["envelope_status"] = ENVELOPE_STATUS_DEPRECATED_ALG
        issues.append(
            {
                "kind": "envelope_deprecated_alg",
                "severity": PACK_STATUS_WARN,
                "detail": f"Envelope uses deprecated algorithm '{alg}'.",
            }
        )
        hints.append(
            f"Migrate legacy {alg} envelope to PackEnvelopeV2 with slh-dsa-shake-256f + sha384."
        )
        return meta, issues, hints

    if digest_alg and digest_alg not in SUPPORTED_DIGEST_ALGS:
        meta["envelope_status"] = ENVELOPE_STATUS_DEPRECATED_ALG
        issues.append(
            {
                "kind": "envelope_unsupported_digest",
                "severity": PACK_STATUS_WARN,
                "detail": f"Envelope uses non-approved digest algorithm '{digest_alg}'.",
            }
        )
        hints.append(
            f"Migrate envelope digest '{digest_alg}' to 'sha384' in PackEnvelopeV2 with slh-dsa-shake-256f."
        )
        return meta, issues, hints

    if schema_ver != PACK_ENVELOPE_SCHEMA_VERSION:
        meta["envelope_status"] = ENVELOPE_STATUS_LEGACY
        issues.append(
            {
                "kind": "envelope_legacy_schema",
                "severity": PACK_STATUS_WARN,
                "detail": f"Envelope schema_version is '{schema_ver or 'missing'}', expected '{PACK_ENVELOPE_SCHEMA_VERSION}'.",
            }
        )
        hints.append(
            f"Migrate legacy envelope schema '{schema_ver or 'missing'}' to PackEnvelopeV2 ('{PACK_ENVELOPE_SCHEMA_VERSION}') with slh-dsa-shake-256f + sha384."
        )
        return meta, issues, hints

    if alg not in SUPPORTED_SLH_DSA_PARAMS:
        meta["envelope_status"] = ENVELOPE_STATUS_DEPRECATED_ALG
        issues.append(
            {
                "kind": "envelope_unsupported_alg",
                "severity": PACK_STATUS_WARN,
                "detail": f"Envelope algorithm '{alg or 'missing'}' is not an approved FIPS 205 SLH-DSA parameter set.",
            }
        )
        hints.append(
            "Re-sign pack with an approved FIPS 205 SLH-DSA algorithm (slh-dsa-shake-256f) and sha384."
        )
        return meta, issues, hints

    if not digest_alg:
        meta["envelope_status"] = ENVELOPE_STATUS_LEGACY
        issues.append(
            {
                "kind": "envelope_missing_digest",
                "severity": PACK_STATUS_WARN,
                "detail": "Envelope is missing digest_alg (expected 'sha384' or 'sha512').",
            }
        )
        hints.append(
            "Set digest_alg='sha384' in PackEnvelopeV2 and re-sign with slh-dsa-shake-256f."
        )
        return meta, issues, hints

    return meta, issues, hints


def _collect_inferred_node_effects(node: Any, collected: set[str]) -> None:
    """Recursively infer effects from step and expression nodes without masking."""
    if isinstance(node, dict):
        own_effects = infer_effects(node)
        collected.update(own_effects)
        for key in ("steps", "branches", "children", "nodes", "args"):
            val = node.get(key)
            if isinstance(val, list):
                for child in val:
                    _collect_inferred_node_effects(child, collected)
        for key in ("body", "expr", "left", "right", "fn", "predicate", "target"):
            val = node.get(key)
            if isinstance(val, dict):
                _collect_inferred_node_effects(val, collected)
    elif isinstance(node, list):
        for item in node:
            _collect_inferred_node_effects(item, collected)


def _extract_declared_capabilities(
    manifest_data: Mapping[str, Any],
) -> tuple[list[str], set[str], list[dict[str, str]], list[str]]:
    """Extract declared capability/effect tokens and flag malformed entries."""
    declared_list: list[str] = []
    declared_effects: set[str] = set()
    issues: list[dict[str, str]] = []
    hints: list[str] = []

    raw_fields = (
        ("capabilities", manifest_data.get("capabilities")),
        ("abilities", manifest_data.get("abilities")),
        ("effect_row", manifest_data.get("effect_row")),
        ("effects", manifest_data.get("effects")),
    )
    bad_syntax: list[str] = []
    for field_name, raw_val in raw_fields:
        if raw_val is None:
            continue
        if isinstance(raw_val, str):
            items: list[Any] = [raw_val]
        elif isinstance(raw_val, list):
            items = raw_val
        else:
            bad_syntax.append(field_name)
            continue
        for item in items:
            if not isinstance(item, str) or not item.strip():
                bad_syntax.append(field_name)
                continue
            token = item.strip().lower()
            if token not in declared_list:
                declared_list.append(token)
            if token in CANONICAL_EFFECTS:
                declared_effects.add(token)
            elif ":" in token:
                prefix = token.split(":", 1)[0]
                if prefix in CANONICAL_EFFECTS:
                    declared_effects.add(prefix)

    if bad_syntax:
        fields_str = ", ".join(sorted(set(bad_syntax)))
        issues.append(
            {
                "kind": "deprecated_capability_syntax",
                "severity": PACK_STATUS_WARN,
                "detail": f"Invalid or non-string capability entries in [{fields_str}].",
            }
        )
        hints.append(
            f"Normalize capability declarations in [{fields_str}] to a list of non-empty strings."
        )

    return sorted(declared_list), declared_effects, issues, hints


def _audit_schema_and_capabilities(
    manifest_data: Mapping[str, Any],
) -> tuple[str, list[str], list[str], list[dict[str, str]], list[str]]:
    """Audit manifest schema version and declared vs. inferred side effects."""
    issues: list[dict[str, str]] = []
    hints: list[str] = []

    schema_ver = str(manifest_data.get("schema_version") or "").strip()
    if not schema_ver.startswith(_EXPECTED_MANIFEST_SCHEMA_PREFIX):
        issues.append(
            {
                "kind": "legacy_manifest_schema",
                "severity": PACK_STATUS_WARN,
                "detail": f"Manifest schema_version '{schema_ver or 'missing'}' is not smartscript.v2.",
            }
        )
        hints.append(
            f"Upgrade manifest schema_version from '{schema_ver or 'missing'}' to 'smartscript.v2'."
        )

    declared_caps, declared_effects, cap_issues, cap_hints = _extract_declared_capabilities(
        manifest_data
    )
    issues.extend(cap_issues)
    hints.extend(cap_hints)

    inferred_set: set[str] = set()
    if isinstance(manifest_data.get("steps"), list):
        _collect_inferred_node_effects(manifest_data["steps"], inferred_set)
    if isinstance(manifest_data.get("expr"), dict):
        _collect_inferred_node_effects(manifest_data["expr"], inferred_set)
    if not inferred_set:
        inferred_set.add("read_only")

    inferred_ordered = list(order_effects(inferred_set))
    elevated_inferred = sorted(eff for eff in inferred_ordered if eff in ELEVATED_EFFECTS)
    missing_elevated = [eff for eff in elevated_inferred if eff not in declared_effects]
    if missing_elevated:
        missing_str = ", ".join(missing_elevated)
        issues.append(
            {
                "kind": "undeclared_elevated_effect",
                "severity": PACK_STATUS_WARN,
                "detail": f"Inferred elevated effects [{missing_str}] are not explicitly declared.",
            }
        )
        hints.append(
            f"Declare elevated effects [{missing_str}] explicitly in manifest capabilities."
        )

    return schema_ver or "missing", declared_caps, inferred_ordered, issues, hints


def _extract_compat_spec(
    manifest_data: Mapping[str, Any],
    path: Path,
    namespace_hint: str,
) -> PackCompatSpec:
    raw_id = str(manifest_data.get("id") or "").strip()
    if "/" in raw_id:
        org, name = raw_id.split("/", 1)
    else:
        org = namespace_hint or "default"
        fallback_name = path.name.removesuffix(".smartscript.json").removesuffix(".json")
        name = raw_id or fallback_name

    version = str(manifest_data.get("version") or "0.0.0").strip()
    raw_req_py = manifest_data.get("requires_python")
    requires_python = ">=3.11" if raw_req_py is None else str(raw_req_py).strip()

    deps: dict[str, str] = {}
    raw_deps = manifest_data.get("dependencies")
    if isinstance(raw_deps, Mapping):
        for dep_key, dep_constraint in raw_deps.items():
            deps[str(dep_key).strip()] = str(dep_constraint).strip()

    return PackCompatSpec(
        org=org.strip(),
        name=name.strip(),
        version=version,
        requires_python=requires_python,
        dependencies=deps,
    )


def _hint_for_matrix_issue(issue: CompatibilityIssue) -> str:
    kind = issue.kind
    if kind in {"python_version_incompatible", "python_version_floor"}:
        return "Upgrade requires_python to '>=3.11' to support Python 3.11-3.13."
    if kind == "invalid_spec":
        return f"Fix invalid pack specification or requires_python constraint ('{issue.constraint}')."
    if kind == "cross_org_version_conflict":
        return f"Align dependency '{issue.target}' constraint ('{issue.constraint}') with the installed version."
    if kind == "missing_dependency":
        return f"Install or remove missing dependency '{issue.target}' ({issue.constraint})."
    if kind == "duplicate_pack":
        return f"Remove or rename duplicate pack entry '{issue.pack}'."
    return f"Resolve compatibility issue '{kind}': {issue.detail}"


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _evaluate_pack_runtimes(
    spec: PackCompatSpec,
    runtimes: tuple[tuple[int, int], ...],
) -> tuple[dict[str, bool], list[dict[str, str]], list[str]]:
    """Evaluate a single pack's Python runtime compatibility across *runtimes*."""
    rt_map: dict[str, bool] = {}
    issues: list[dict[str, str]] = []
    hints: list[str] = []

    single_report: CompatMatrixReport = verify_compatibility_matrix(
        [spec],
        target_runtimes=runtimes,
        min_python_floor=DEFAULT_MIN_PYTHON_FLOOR,
        strict=False,
    )
    bad_runtimes: set[tuple[int, int]] = set()
    invalid_spec = False
    for issue in single_report.issues:
        if issue.kind == "invalid_spec":
            invalid_spec = True
        if issue.runtime is not None and issue.kind in {
            "python_version_incompatible",
            "python_version_floor",
        }:
            bad_runtimes.add(issue.runtime)
        if issue.kind in {
            "python_version_incompatible",
            "python_version_floor",
            "invalid_spec",
        }:
            issues.append(
                {
                    "kind": issue.kind,
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": issue.detail,
                }
            )
            hints.append(_hint_for_matrix_issue(issue))

    for rt in runtimes:
        rt_map[_format_runtime(rt)] = (not invalid_spec) and (rt not in bad_runtimes)

    return rt_map, issues, _dedupe_preserve_order(hints)


def _derive_pack_status(issues: Sequence[Mapping[str, str]]) -> str:
    if any(issue.get("severity") == PACK_STATUS_INCOMPATIBLE for issue in issues):
        return PACK_STATUS_INCOMPATIBLE
    if any(issue.get("severity") == PACK_STATUS_WARN for issue in issues):
        return PACK_STATUS_WARN
    return PACK_STATUS_COMPATIBLE


def audit_compatibility(
    targets: Sequence[str] = (),
    *,
    python_runtimes: Sequence[tuple[int, int]] = DEFAULT_TARGET_RUNTIMES,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Audit discovered packs and return a deterministic compatibility matrix report."""
    runtimes = tuple(dict.fromkeys(python_runtimes)) or DEFAULT_TARGET_RUNTIMES
    registry = _build_registry(registry_roots=registry_roots)
    discovered = _discover_targets(targets, registry)

    pack_records: list[dict[str, Any]] = []
    specs_by_key: list[tuple[PackCompatSpec, dict[str, Any]]] = []

    for path, ns_hint, uri in discovered:
        raw_bytes = path.read_bytes()
        sha384 = hashlib.sha384(raw_bytes).hexdigest()
        issues: list[dict[str, str]] = []
        hints: list[str] = []

        manifest_data: Mapping[str, Any] | None = None
        try:
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            issues.append(
                {
                    "kind": "manifest_malformed",
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": f"Invalid manifest JSON: {exc}",
                }
            )
            hints.append(f"Fix JSON syntax error in '{path.name}' so it parses as a valid manifest object.")
        else:
            if not isinstance(parsed, Mapping):
                issues.append(
                    {
                        "kind": "manifest_malformed",
                        "severity": PACK_STATUS_INCOMPATIBLE,
                        "detail": "Pack manifest must be a JSON object.",
                    }
                )
                hints.append(f"Update '{path.name}' root value to be a valid smartscript.v2 JSON object.")
            else:
                manifest_data = parsed

        env_meta, env_issues, env_hints = _audit_envelope(path, manifest_data)
        issues.extend(env_issues)
        hints.extend(env_hints)

        if manifest_data is not None:
            spec = _extract_compat_spec(manifest_data, path, ns_hint)
            rt_map, rt_issues, rt_hints = _evaluate_pack_runtimes(spec, runtimes)
            issues.extend(rt_issues)
            hints.extend(rt_hints)

            manifest_schema, declared_caps, inferred_effects, cap_issues, cap_hints = (
                _audit_schema_and_capabilities(manifest_data)
            )
            issues.extend(cap_issues)
            hints.extend(cap_hints)

            record: dict[str, Any] = {
                "pack_id": spec.key,
                "version": spec.version,
                "uri": uri,
                "path": str(path),
                "sha384": sha384,
                "schema_version": manifest_schema,
                "requires_python": spec.requires_python,
                "runtimes": rt_map,
                **env_meta,
                "declared_capabilities": declared_caps,
                "inferred_effects": inferred_effects,
                "issues": issues,
                "migration_hints": _dedupe_preserve_order(hints),
            }
            specs_by_key.append((spec, record))
        else:
            record = {
                "pack_id": f"{ns_hint}/{path.stem}".lower(),
                "version": "0.0.0",
                "uri": uri,
                "path": str(path),
                "sha384": sha384,
                "schema_version": "invalid",
                "requires_python": "",
                "runtimes": {_format_runtime(rt): False for rt in runtimes},
                **env_meta,
                "declared_capabilities": [],
                "inferred_effects": [],
                "issues": issues,
                "migration_hints": _dedupe_preserve_order(hints),
            }
        pack_records.append(record)

    specs = [spec for spec, _ in specs_by_key]
    matrix_report = verify_compatibility_matrix(
        specs,
        target_runtimes=runtimes,
        min_python_floor=DEFAULT_MIN_PYTHON_FLOOR,
        strict=False,
    )

    records_by_key: dict[str, list[dict[str, Any]]] = {}
    for spec, rec in specs_by_key:
        records_by_key.setdefault(spec.key, []).append(rec)

    matrix_issues: list[dict[str, Any]] = []
    for issue in matrix_report.issues:
        if issue.kind in {"python_version_incompatible", "python_version_floor", "invalid_spec"}:
            continue
        matrix_issues.append(issue.to_dict())
        hint = _hint_for_matrix_issue(issue)
        for rec in records_by_key.get(issue.pack, []):
            rec["issues"].append(
                {
                    "kind": issue.kind,
                    "severity": PACK_STATUS_INCOMPATIBLE,
                    "detail": issue.detail,
                }
            )
            if hint not in rec["migration_hints"]:
                rec["migration_hints"].append(hint)

    for rec in pack_records:
        rec["status"] = _derive_pack_status(rec["issues"])

    pack_records.sort(key=lambda item: (item["pack_id"], item["version"], item["path"]))

    compat_count = sum(1 for r in pack_records if r["status"] == PACK_STATUS_COMPATIBLE)
    warn_count = sum(1 for r in pack_records if r["status"] == PACK_STATUS_WARN)
    incompat_count = sum(1 for r in pack_records if r["status"] == PACK_STATUS_INCOMPATIBLE)

    return {
        "schema_version": COMPAT_SCHEMA_VERSION,
        "checked_utc": _utc_now_iso(),
        "host_runtime": f"{sys.version_info.major}.{sys.version_info.minor}",
        "target_runtimes": [_format_runtime(rt) for rt in runtimes],
        "overall_compatible": incompat_count == 0 and len(matrix_issues) == 0,
        "summary": {
            "total": len(pack_records),
            "compatible": compat_count,
            "warn": warn_count,
            "incompatible": incompat_count,
            "matrix_issues": len(matrix_issues),
        },
        "packs": pack_records,
        "matrix": pack_records,
        "matrix_issues": matrix_issues,
    }


def _cell_bool(ok: bool | None) -> str:
    if ok is True:
        return "OK"
    if ok is False:
        return "FAIL"
    return "-"


def format_compatibility_matrix(report: Mapping[str, Any]) -> str:
    """Render a plain-English tabular compatibility matrix with 1-line migration hints."""
    runtimes = [str(rt) for rt in report.get("target_runtimes", [])]
    host_rt = str(report.get("host_runtime", ""))
    packs: Sequence[Mapping[str, Any]] = report.get("packs", [])
    summary = report.get("summary", {})
    matrix_issues: Sequence[Mapping[str, Any]] = report.get("matrix_issues", [])

    header_cols = ["Pack", "Version", *runtimes, "Envelope", "Capabilities", "Status"]
    rows: list[list[str]] = []
    for pack in packs:
        rt_map = pack.get("runtimes", {})
        rt_cells = [_cell_bool(rt_map.get(rt)) for rt in runtimes]
        caps = pack.get("declared_capabilities") or []
        inferred = pack.get("inferred_effects") or []
        has_cap_issue = any(
            i.get("kind") in {"undeclared_elevated_effect", "deprecated_capability_syntax"}
            for i in pack.get("issues", [])
        )
        cap_cell = "WARN" if has_cap_issue else (",".join(caps[:2]) if caps else ",".join(inferred[:2]) or "read_only")
        rows.append(
            [
                str(pack.get("pack_id", "")),
                str(pack.get("version", "")),
                *rt_cells,
                str(pack.get("envelope_status", "")),
                cap_cell,
                str(pack.get("status", "")),
            ]
        )

    widths = [len(col) for col in header_cols]
    for row in rows:
        for idx, val in enumerate(row):
            widths[idx] = max(widths[idx], len(val))

    def _fmt_row(cols: Sequence[str]) -> str:
        return " | ".join(col.ljust(widths[idx]) for idx, col in enumerate(cols))

    lines = [
        f"Pack Compatibility Matrix (host: Python {host_rt}, targets: {', '.join(runtimes)})",
        _fmt_row(header_cols),
        "-+-".join("-" * w for w in widths),
    ]
    if rows:
        lines.extend(_fmt_row(row) for row in rows)
    else:
        lines.append("(no packs found)")

    lines.append(
        f"Summary: {summary.get('total', 0)} pack(s) - "
        f"{summary.get('compatible', 0)} compatible, "
        f"{summary.get('warn', 0)} warn, "
        f"{summary.get('incompatible', 0)} incompatible"
    )

    if matrix_issues:
        lines.append("")
        lines.append("Cross-Pack Matrix Issues:")
        for issue in matrix_issues:
            lines.append(f"  - [{issue.get('kind')}] {issue.get('pack')}: {issue.get('detail')}")

    packs_with_hints = [p for p in packs if p.get("migration_hints")]
    if packs_with_hints:
        lines.append("")
        lines.append("Migration Hints:")
        for pack in packs_with_hints:
            for hint in pack["migration_hints"]:
                lines.append(f"  - {pack.get('pack_id')}: {hint}")

    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``compat <target>`` and direct ``<target>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "compat":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-compat",
        description="Live Pack Runtime Compatibility Matrix CLI (zero execution, pure stdlib).",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Pack manifest paths, directories, or depot:// URIs (defaults to PackRegistry discovery).",
    )
    parser.add_argument(
        "--python",
        dest="python_runtimes",
        action="append",
        default=None,
        help="Target Python runtime version X.Y (repeatable; defaults to 3.11, 3.12, 3.13).",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on any warning or incompatible pack (including unsigned/legacy).",
    )
    parser.add_argument(
        "--fail-on-incompatible",
        action="store_true",
        help="Exit non-zero when any pack or cross-pack matrix check is incompatible.",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone Pack Runtime Compatibility Matrix CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        runtimes = (
            tuple(_parse_python_runtime(raw) for raw in args.python_runtimes)
            if args.python_runtimes
            else DEFAULT_TARGET_RUNTIMES
        )
        report = audit_compatibility(
            args.targets,
            python_runtimes=runtimes,
            registry_roots=args.registry_root,
        )
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (ValueError, FileNotFoundError, OSError) as exc:
        return _emit_error("compat_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_compatibility_matrix(report))

    summary = report["summary"]
    has_incompatible = summary["incompatible"] > 0 or summary["matrix_issues"] > 0
    has_warn = summary["warn"] > 0
    if args.strict and (has_incompatible or has_warn):
        return 1
    if args.fail_on_incompatible and has_incompatible:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
