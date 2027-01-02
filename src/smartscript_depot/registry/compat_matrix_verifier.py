"""Cross-org pack compatibility matrix and Python-version constraint verifier.

Thin compatibility facade backed by cohesive pure-stdlib internal cells under
``smartscript_depot.registry._compat_matrix_cells``:
- ``semver_rules``: Python/SemVer constraint parsing and runtime normalization
- ``matrix_eval``: pairwise matrix evaluation, cycle detection, and upgrade diffs
- ``report_io``: report/spec models, SHA-384 manifest loading, and JSON/text output
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from smartscript_depot.core.dependency_resolver import (
    PackSpec,
    parse_pack_ref,
)
from smartscript_depot.registry._compat_matrix_cells import (
    _PY_CLAUSE_RE,
    _PY_PARTIAL_RE,
    _RUNTIME_PARTS,
    CompatibilityIssue,
    CompatMatrixError,
    CompatMatrixReport,
    CompatUpgradeDiff,
    CompatUpgradeIssue,
    PackCompatSpec,
    _canonical_json_sha384,
    _check_python_constraints,
    _compile_python_spec,
    _CompiledPythonSpec,
    _detect_dependency_cycles,
    _diff_dependency_maps,
    _evaluate_runtime_support,
    _format_runtime,
    _load_manifest_specs,
    _normalize_python_clause,
    _normalize_runtimes,
    _resolve_dep_key,
    evaluate_compatibility_matrix,
    evaluate_upgrade_diff,
    format_compat_report_json,
    format_compat_report_text,
    load_manifest_specs_from_target,
)


def pack_compat_spec_from_pack_spec(
    spec: PackSpec,
    *,
    org: str = "default",
    requires_python: str = ">=3.11",
) -> PackCompatSpec:
    """Convert a PackSpec into a PackCompatSpec, splitting 'org/name' if present."""
    clean_name = spec.name.strip()
    if "/" in clean_name:
        parsed_org, parsed_name = clean_name.split("/", 1)
    else:
        parsed_org, parsed_name = org, clean_name
    deps: dict[str, str] = {}
    for target, constraint in spec.dependencies.items():
        deps[str(target).strip()] = str(constraint).strip()
    for raw_ref in (*spec.extends, *spec.uses):
        ref_name, ref_constraint = parse_pack_ref(raw_ref)
        deps.setdefault(ref_name, ref_constraint)
    return PackCompatSpec(
        org=parsed_org.strip(),
        name=parsed_name.strip(),
        version=spec.version.strip(),
        requires_python=requires_python,
        dependencies=deps,
    )


def verify_compatibility_matrix(
    specs: Sequence[PackCompatSpec],
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
) -> CompatMatrixReport:
    """Verify cross-org dependency compatibility and Python runtime constraints."""
    return evaluate_compatibility_matrix(
        specs,
        target_runtimes=target_runtimes,
        min_python_floor=min_python_floor,
        strict=strict,
    )


def verify_compatibility_matrix_from_disk(
    manifest_target: Path | str,
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
    verify_digest: bool = True,
) -> CompatMatrixReport:
    """Load compatibility manifest JSON file(s) from disk and verify the matrix."""
    specs = load_manifest_specs_from_target(manifest_target, verify_digest=verify_digest)
    return evaluate_compatibility_matrix(
        specs,
        target_runtimes=target_runtimes,
        min_python_floor=min_python_floor,
        strict=strict,
    )


def diff_pack_compat_specs(
    old: PackCompatSpec,
    new: PackCompatSpec,
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
) -> CompatUpgradeDiff:
    """Compare upgrade compatibility between two versions of a SmartScript pack."""
    return evaluate_upgrade_diff(
        old,
        new,
        target_runtimes=target_runtimes,
        min_python_floor=min_python_floor,
    )


__all__ = [
    "CompatMatrixError",
    "CompatMatrixReport",
    "CompatUpgradeDiff",
    "CompatUpgradeIssue",
    "CompatibilityIssue",
    "PackCompatSpec",
    "diff_pack_compat_specs",
    "pack_compat_spec_from_pack_spec",
    "verify_compatibility_matrix",
    "verify_compatibility_matrix_from_disk",
]

# Re-exported internal helpers kept for backwards compatibility with callers/tests.
_COMPAT_INTERNAL_REEXPORTS = (
    _PY_CLAUSE_RE,
    _PY_PARTIAL_RE,
    _RUNTIME_PARTS,
    _CompiledPythonSpec,
    _canonical_json_sha384,
    _check_python_constraints,
    _compile_python_spec,
    _detect_dependency_cycles,
    _diff_dependency_maps,
    _evaluate_runtime_support,
    _format_runtime,
    _load_manifest_specs,
    _normalize_python_clause,
    _normalize_runtimes,
    _resolve_dep_key,
    format_compat_report_json,
    format_compat_report_text,
)
