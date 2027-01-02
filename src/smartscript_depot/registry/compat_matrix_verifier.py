"""Cross-org pack compatibility matrix and Python-version constraint verifier."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagValidationError
from smartscript_depot.core.dependency_resolver import (
    PackSpec,
    SemVer,
    VersionConstraint,
    intersect_constraints,
    parse_constraint,
    parse_pack_ref,
)

_PY_CLAUSE_RE = re.compile(r"^(?P<op>>=|<=|!=|==|~=|~=|>|<|=|\^|~)?\s*(?P<ver>.+)$")
_PY_PARTIAL_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)(?:\.(?P<minor>0|[1-9]\d*))?(?:\.(?P<patch>0|[1-9]\d*))?(?P<wild>\.\*)?$"
)
_RUNTIME_PARTS = 2


@dataclass(frozen=True)
class PackCompatSpec:
    """Pack compatibility metadata including Python version and cross-org dependencies."""

    org: str
    name: str
    version: str
    requires_python: str = ">=3.11"
    dependencies: Mapping[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Return canonical lowercase 'org/name' identifier."""
        return f"{self.org.strip().lower()}/{self.name.strip().lower()}"


@dataclass(frozen=True)
class CompatibilityIssue:
    """Structured compatibility failure discovered during matrix verification."""

    kind: str
    pack: str
    target: str | None = None
    runtime: tuple[int, int] | None = None
    constraint: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this issue."""
        return {
            "kind": self.kind,
            "pack": self.pack,
            "target": self.target,
            "runtime": f"{self.runtime[0]}.{self.runtime[1]}" if self.runtime is not None else None,
            "constraint": self.constraint,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CompatMatrixReport:
    """Deterministic compatibility verification report across packs and Python runtimes."""

    compatible: bool
    target_runtimes: tuple[tuple[int, int], ...]
    checked_packs: tuple[str, ...]
    compatible_runtimes: tuple[tuple[int, int], ...]
    incompatible_pairs: tuple[tuple[str, str], ...]
    issues: tuple[CompatibilityIssue, ...]
    generated_at: datetime

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this report."""
        return {
            "compatible": self.compatible,
            "target_runtimes": [f"{maj}.{minor}" for maj, minor in self.target_runtimes],
            "checked_packs": list(self.checked_packs),
            "compatible_runtimes": [f"{maj}.{minor}" for maj, minor in self.compatible_runtimes],
            "incompatible_pairs": [[left, right] for left, right in self.incompatible_pairs],
            "issues": [issue.to_dict() for issue in self.issues],
            "generated_at": self.generated_at.isoformat(),
        }


class CompatMatrixError(DagValidationError):
    """Raised when strict compatibility matrix verification fails."""

    def __init__(self, report: CompatMatrixReport) -> None:
        self.report = report
        summary = ", ".join(f"{issue.kind}({issue.pack})" for issue in report.issues[:5])
        msg = f"Compatibility matrix check failed with {len(report.issues)} issue(s): {summary}"
        super().__init__(msg)


@dataclass(frozen=True)
class _CompiledPythonSpec:
    constraint: VersionConstraint
    excluded_ranges: tuple[tuple[SemVer, SemVer], ...] = ()

    def matches(self, version: SemVer) -> bool:
        if not self.constraint.satisfies(version):
            return False
        return all(not (low <= version < high) for low, high in self.excluded_ranges)


def _format_runtime(runtime: tuple[int, int]) -> str:
    return f"{runtime[0]}.{runtime[1]}"


def _normalize_python_clause(
    raw_clause: str,
) -> tuple[list[str], tuple[SemVer, SemVer] | None]:
    text = raw_clause.strip()
    if not text:
        msg = "Empty Python version constraint clause"
        raise ValueError(msg)
    if text == "*":
        return ["*"], None

    match = _PY_CLAUSE_RE.match(text)
    if match is None:
        msg = f"Invalid Python version clause: '{raw_clause}'"
        raise ValueError(msg)

    op = match.group("op") or "=="
    ver_str = match.group("ver").strip()
    partial = _PY_PARTIAL_RE.match(ver_str)
    if partial is None:
        msg = f"Invalid Python version '{ver_str}' in clause '{raw_clause}'"
        raise ValueError(msg)

    major = int(partial.group("major"))
    minor_raw = partial.group("minor")
    patch_raw = partial.group("patch")
    has_wild = partial.group("wild") is not None

    minor = int(minor_raw) if minor_raw is not None else 0
    patch = int(patch_raw) if patch_raw is not None else 0

    if has_wild:
        low = SemVer(major, minor, 0)
        high = SemVer(major + 1, 0, 0) if minor_raw is None else SemVer(major, minor + 1, 0)
        if op in ("==", "="):
            return [f">={low}", f"<{high}"], None
        if op == "!=":
            return [], (low, high)
        msg = f"Wildcard version '{ver_str}' is only valid with == or !="
        raise ValueError(msg)

    if op == "~=":
        low = SemVer(major, minor, patch)
        high = SemVer(major, minor + 1, 0) if patch_raw is not None else SemVer(major + 1, 0, 0)
        return [f">={low}", f"<{high}"], None

    normalized_op = "==" if op == "=" else op
    if normalized_op in ("~", "^"):
        return [f"{normalized_op}{ver_str}"], None

    return [f"{normalized_op}{major}.{minor}.{patch}"], None


def _compile_python_spec(raw_spec: str) -> _CompiledPythonSpec:
    if not isinstance(raw_spec, str):
        msg = f"requires_python must be a string, got {type(raw_spec).__name__}"
        raise TypeError(msg)
    stripped = raw_spec.strip()
    if not stripped or stripped == "*":
        return _CompiledPythonSpec(constraint=parse_constraint("*"))

    clauses: list[str] = []
    excluded: list[tuple[SemVer, SemVer]] = []
    for token in stripped.split(","):
        norm_clauses, excl = _normalize_python_clause(token)
        clauses.extend(norm_clauses)
        if excl is not None:
            excluded.append(excl)

    compiled = parse_constraint(",".join(clauses)) if clauses else parse_constraint("*")
    return _CompiledPythonSpec(constraint=compiled, excluded_ranges=tuple(excluded))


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


def _normalize_runtimes(
    runtimes: Sequence[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    normalized: list[tuple[int, int]] = []
    for rt in runtimes:
        if len(rt) != _RUNTIME_PARTS:
            msg = f"Invalid runtime tuple: {rt!r}"
            raise ValueError(msg)
        pair = (int(rt[0]), int(rt[1]))
        if pair not in normalized:
            normalized.append(pair)
    return tuple(normalized)


def _resolve_dep_key(
    raw_dep: str,
    owner_org: str,
    catalog: Mapping[str, tuple[PackCompatSpec, SemVer]],
    by_name: Mapping[str, list[str]],
) -> str | None:
    cleaned = raw_dep.strip().lower()
    if "/" in cleaned:
        return cleaned if cleaned in catalog else None
    same_org = f"{owner_org}/{cleaned}"
    if same_org in catalog:
        return same_org
    matches = by_name.get(cleaned, [])
    if len(matches) == 1:
        return matches[0]
    return None


def _check_python_constraints(
    catalog: Mapping[str, tuple[PackCompatSpec, SemVer]],
    compiled_py: Mapping[str, _CompiledPythonSpec],
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
    issues: list[CompatibilityIssue],
    incompat_pairs: list[tuple[str, str]],
) -> tuple[tuple[int, int], ...]:
    floor_semver = SemVer(min_python_floor[0], min_python_floor[1], 0)
    eligible_runtimes = [rt for rt in runtimes if SemVer(rt[0], rt[1], 0) >= floor_semver]
    runtime_ok: dict[tuple[int, int], bool] = {rt: True for rt in eligible_runtimes}

    for key in sorted(catalog):
        spec, _ = catalog[key]
        py_spec = compiled_py[key]
        matched_eligible = False
        for rt in runtimes:
            rt_ver = SemVer(rt[0], rt[1], 0)
            rt_label = _format_runtime(rt)
            if rt_ver < floor_semver:
                if py_spec.matches(rt_ver):
                    issues.append(
                        CompatibilityIssue(
                            kind="python_version_floor",
                            pack=key,
                            runtime=rt,
                            constraint=spec.requires_python,
                            detail=(
                                f"Pack '{key}' allows Python {rt_label} below "
                                f"floor {_format_runtime(min_python_floor)}"
                            ),
                        )
                    )
                    incompat_pairs.append((key, rt_label))
                continue
            if py_spec.matches(rt_ver):
                matched_eligible = True
            else:
                runtime_ok[rt] = False
                issues.append(
                    CompatibilityIssue(
                        kind="python_version_incompatible",
                        pack=key,
                        runtime=rt,
                        constraint=spec.requires_python,
                        detail=f"Pack '{key}' requires Python '{spec.requires_python}', incompatible with {rt_label}",
                    )
                )
                incompat_pairs.append((key, rt_label))

        if not matched_eligible:
            kind = (
                "python_version_floor"
                if all(SemVer(rt[0], rt[1], 0) < floor_semver for rt in runtimes)
                else "python_version_incompatible"
            )
            if not any(i.pack == key and i.kind in ("python_version_floor", "python_version_incompatible") for i in issues):
                issues.append(
                    CompatibilityIssue(
                        kind=kind,
                        pack=key,
                        constraint=spec.requires_python,
                        detail=f"No target runtime satisfies '{spec.requires_python}'",
                    )
                )

    return tuple(rt for rt in eligible_runtimes if runtime_ok[rt])


def verify_compatibility_matrix(
    specs: Sequence[PackCompatSpec],
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
) -> CompatMatrixReport:
    """Verify cross-org dependency compatibility and Python runtime constraints."""
    runtimes = _normalize_runtimes(target_runtimes)
    issues: list[CompatibilityIssue] = []
    incompat_pairs: list[tuple[str, str]] = []
    catalog: dict[str, tuple[PackCompatSpec, SemVer]] = {}
    compiled_py: dict[str, _CompiledPythonSpec] = {}
    by_name: dict[str, list[str]] = defaultdict(list)

    for spec in specs:
        org = spec.org.strip().lower()
        name = spec.name.strip().lower()
        key = f"{org}/{name}"
        if not org or not name:
            issues.append(
                CompatibilityIssue(
                    kind="invalid_spec",
                    pack=key,
                    detail="Pack org and name must be non-empty",
                )
            )
            continue
        if key in catalog:
            issues.append(
                CompatibilityIssue(
                    kind="duplicate_pack",
                    pack=key,
                    detail=f"Duplicate pack definition for '{key}'",
                )
            )
            continue
        try:
            ver = SemVer.parse(spec.version)
        except (TypeError, ValueError) as exc:
            issues.append(
                CompatibilityIssue(
                    kind="invalid_spec",
                    pack=key,
                    constraint=spec.version,
                    detail=str(exc),
                )
            )
            continue
        try:
            py_spec = _compile_python_spec(spec.requires_python)
        except (TypeError, ValueError) as exc:
            issues.append(
                CompatibilityIssue(
                    kind="invalid_spec",
                    pack=key,
                    constraint=spec.requires_python,
                    detail=str(exc),
                )
            )
            continue

        catalog[key] = (spec, ver)
        compiled_py[key] = py_spec
        by_name[name].append(key)

    compatible_runtimes = _check_python_constraints(
        catalog, compiled_py, runtimes, min_python_floor, issues, incompat_pairs
    )

    requirements_by_dep: dict[str, list[tuple[str, str, VersionConstraint]]] = defaultdict(list)
    for key in sorted(catalog):
        spec, _ = catalog[key]
        owner_org = spec.org.strip().lower()
        for raw_dep, raw_constraint in sorted(spec.dependencies.items()):
            dep_name = raw_dep.strip()
            if not dep_name:
                issues.append(
                    CompatibilityIssue(
                        kind="invalid_spec",
                        pack=key,
                        detail="Dependency name must be non-empty",
                    )
                )
                continue
            try:
                parsed_constraint = parse_constraint(raw_constraint)
            except (TypeError, ValueError) as exc:
                issues.append(
                    CompatibilityIssue(
                        kind="invalid_spec",
                        pack=key,
                        target=dep_name.lower(),
                        constraint=str(raw_constraint),
                        detail=str(exc),
                    )
                )
                continue

            resolved = _resolve_dep_key(dep_name, owner_org, catalog, by_name)
            if resolved is None:
                norm_target = dep_name.lower()
                issues.append(
                    CompatibilityIssue(
                        kind="missing_dependency",
                        pack=key,
                        target=norm_target,
                        constraint=raw_constraint,
                        detail=f"Pack '{key}' depends on missing pack '{norm_target}'",
                    )
                )
                incompat_pairs.append((key, norm_target))
                continue

            requirements_by_dep[resolved].append((key, raw_constraint, parsed_constraint))

    for dep_key in sorted(requirements_by_dep):
        _, dep_ver = catalog[dep_key]
        reqs = requirements_by_dep[dep_key]
        intersected = intersect_constraints([item[2] for item in reqs])
        if not intersected.satisfies(dep_ver):
            for req_pack, raw_constraint, _ in reqs:
                issues.append(
                    CompatibilityIssue(
                        kind="cross_org_version_conflict",
                        pack=req_pack,
                        target=dep_key,
                        constraint=raw_constraint,
                        detail=(
                            f"Pack '{req_pack}' requires '{dep_key}' {raw_constraint}, "
                            f"but available version is {dep_ver}"
                        ),
                    )
                )
                incompat_pairs.append((req_pack, dep_key))

    unique_pairs = tuple(dict.fromkeys(incompat_pairs))
    report = CompatMatrixReport(
        compatible=len(issues) == 0,
        target_runtimes=runtimes,
        checked_packs=tuple(sorted(catalog)),
        compatible_runtimes=compatible_runtimes,
        incompatible_pairs=unique_pairs,
        issues=tuple(issues),
        generated_at=datetime.now(UTC),
    )
    if strict and not report.compatible:
        raise CompatMatrixError(report)
    return report


def _canonical_json_sha384(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _load_manifest_specs(
    manifest_path: Path,
    *,
    verify_digest: bool = True,
) -> tuple[list[PackCompatSpec], str]:
    raw_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        msg = f"Compatibility manifest must be a JSON object: {manifest_path.name}"
        raise TypeError(msg)

    recorded_digest = raw_data.get("sha384")
    payload_without_digest = {k: v for k, v in raw_data.items() if k != "sha384"}
    computed_digest = _canonical_json_sha384(payload_without_digest)
    if verify_digest:
        if not isinstance(recorded_digest, str) or not recorded_digest:
            msg = f"Missing SHA-384 digest in compatibility manifest: {manifest_path.name}"
            raise ValueError(msg)
        if recorded_digest != computed_digest:
            msg = f"SHA-384 verification failed for compatibility manifest: {manifest_path.name}"
            raise ValueError(msg)

    raw_packs = raw_data.get("packs")
    if not isinstance(raw_packs, list):
        msg = f"Manifest 'packs' must be a list: {manifest_path.name}"
        raise TypeError(msg)

    default_org = str(raw_data.get("org", "")).strip()
    specs: list[PackCompatSpec] = []
    for entry in raw_packs:
        if not isinstance(entry, dict):
            msg = f"Manifest pack entry must be an object: {manifest_path.name}"
            raise TypeError(msg)
        raw_deps = entry.get("dependencies", {})
        if not isinstance(raw_deps, dict):
            msg = f"Manifest pack dependencies must be an object: {manifest_path.name}"
            raise TypeError(msg)
        specs.append(
            PackCompatSpec(
                org=str(entry.get("org", default_org)),
                name=str(entry.get("name", "")),
                version=str(entry.get("version", "")),
                requires_python=str(entry.get("requires_python", ">=3.11")),
                dependencies={str(k): str(v) for k, v in raw_deps.items()},
            )
        )
    return specs, computed_digest


def verify_compatibility_matrix_from_disk(
    manifest_target: Path | str,
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
    verify_digest: bool = True,
) -> CompatMatrixReport:
    """Load compatibility manifest JSON file(s) from disk and verify the matrix."""
    target_path = Path(manifest_target)
    if target_path.is_dir():
        manifest_files = sorted(path for path in target_path.glob("*.json") if path.is_file())
        if not manifest_files:
            msg = f"No compatibility manifest JSON files found in directory: {target_path.name}"
            raise ValueError(msg)
    elif target_path.is_file():
        manifest_files = [target_path]
    else:
        msg = f"Compatibility manifest path does not exist: {target_path.name}"
        raise FileNotFoundError(msg)

    specs: list[PackCompatSpec] = []
    for manifest_file in manifest_files:
        file_specs, _ = _load_manifest_specs(manifest_file, verify_digest=verify_digest)
        specs.extend(file_specs)

    return verify_compatibility_matrix(
        specs,
        target_runtimes=target_runtimes,
        min_python_floor=min_python_floor,
        strict=strict,
    )


@dataclass(frozen=True)
class CompatUpgradeIssue:
    """Structured compatibility issue detected when diffing two pack versions."""

    kind: str
    severity: str
    field: str
    detail: str
    old_value: str | None = None
    new_value: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this upgrade issue."""
        return {
            "kind": self.kind,
            "severity": self.severity,
            "field": self.field,
            "detail": self.detail,
            "old_value": self.old_value,
            "new_value": self.new_value,
        }


@dataclass(frozen=True)
class CompatUpgradeDiff:
    """Deterministic compatibility diff between a baseline and target pack spec."""

    compatible: bool
    breaking: bool
    old_pack: str
    new_pack: str
    old_version: str
    new_version: str
    python_constraint_changed: bool
    old_requires_python: str
    new_requires_python: str
    dropped_runtimes: tuple[tuple[int, int], ...]
    gained_runtimes: tuple[tuple[int, int], ...]
    added_dependencies: dict[str, str]
    removed_dependencies: dict[str, str]
    changed_dependencies: dict[str, dict[str, str]]
    issues: tuple[CompatUpgradeIssue, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this upgrade diff."""
        return {
            "compatible": self.compatible,
            "breaking": self.breaking,
            "old_pack": self.old_pack,
            "new_pack": self.new_pack,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "python_constraint_changed": self.python_constraint_changed,
            "old_requires_python": self.old_requires_python,
            "new_requires_python": self.new_requires_python,
            "dropped_runtimes": [_format_runtime(rt) for rt in self.dropped_runtimes],
            "gained_runtimes": [_format_runtime(rt) for rt in self.gained_runtimes],
            "added_dependencies": dict(sorted(self.added_dependencies.items())),
            "removed_dependencies": dict(sorted(self.removed_dependencies.items())),
            "changed_dependencies": {
                k: dict(v) for k, v in sorted(self.changed_dependencies.items())
            },
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _evaluate_runtime_support(
    spec: PackCompatSpec,
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
    *,
    field_name: str,
    issues: list[CompatUpgradeIssue],
) -> set[tuple[int, int]] | None:
    try:
        compiled = _compile_python_spec(spec.requires_python)
    except (TypeError, ValueError) as exc:
        issues.append(
            CompatUpgradeIssue(
                kind="invalid_python_spec",
                severity="breaking",
                field=field_name,
                detail=str(exc),
                old_value=spec.requires_python if field_name == "old.requires_python" else None,
                new_value=spec.requires_python if field_name == "new.requires_python" else None,
            )
        )
        return None

    floor_semver = SemVer(min_python_floor[0], min_python_floor[1], 0)
    supported: set[tuple[int, int]] = set()
    for rt in runtimes:
        rt_ver = SemVer(rt[0], rt[1], 0)
        if rt_ver >= floor_semver and compiled.matches(rt_ver):
            supported.add(rt)
    return supported


def _diff_dependency_maps(
    old_deps: Mapping[str, str],
    new_deps: Mapping[str, str],
    issues: list[CompatUpgradeIssue],
) -> tuple[dict[str, str], dict[str, str], dict[str, dict[str, str]]]:
    old_norm = {str(k).strip(): str(v).strip() for k, v in old_deps.items() if str(k).strip()}
    new_norm = {str(k).strip(): str(v).strip() for k, v in new_deps.items() if str(k).strip()}
    all_keys = sorted(set(old_norm) | set(new_norm))
    added: dict[str, str] = {}
    removed: dict[str, str] = {}
    changed: dict[str, dict[str, str]] = {}

    for dep in all_keys:
        in_old = dep in old_norm
        in_new = dep in new_norm
        if in_new and not in_old:
            added[dep] = new_norm[dep]
            issues.append(
                CompatUpgradeIssue(
                    kind="dependency_added",
                    severity="caution",
                    field=f"dependencies.{dep}",
                    detail=f"Added dependency '{dep}' ({new_norm[dep]}).",
                    new_value=new_norm[dep],
                )
            )
        elif in_old and not in_new:
            removed[dep] = old_norm[dep]
            issues.append(
                CompatUpgradeIssue(
                    kind="dependency_removed",
                    severity="caution",
                    field=f"dependencies.{dep}",
                    detail=f"Removed dependency '{dep}' (was {old_norm[dep]}).",
                    old_value=old_norm[dep],
                )
            )
        elif old_norm[dep] != new_norm[dep]:
            changed[dep] = {"old": old_norm[dep], "new": new_norm[dep]}
            issues.append(
                CompatUpgradeIssue(
                    kind="dependency_constraint_changed",
                    severity="breaking",
                    field=f"dependencies.{dep}",
                    detail=(
                        f"Dependency '{dep}' constraint changed from "
                        f"'{old_norm[dep]}' to '{new_norm[dep]}'."
                    ),
                    old_value=old_norm[dep],
                    new_value=new_norm[dep],
                )
            )
    return added, removed, changed


def diff_pack_compat_specs(
    old: PackCompatSpec,
    new: PackCompatSpec,
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
) -> CompatUpgradeDiff:
    """Compare upgrade compatibility between two versions of a SmartScript pack."""
    runtimes = _normalize_runtimes(target_runtimes)
    issues: list[CompatUpgradeIssue] = []

    try:
        old_ver = SemVer.parse(old.version)
        new_ver = SemVer.parse(new.version)
        if new_ver < old_ver:
            issues.append(
                CompatUpgradeIssue(
                    kind="version_downgrade",
                    severity="breaking",
                    field="version",
                    detail=f"Target version '{new.version}' is older than baseline '{old.version}'.",
                    old_value=old.version,
                    new_value=new.version,
                )
            )
    except (TypeError, ValueError) as exc:
        issues.append(
            CompatUpgradeIssue(
                kind="invalid_version",
                severity="breaking",
                field="version",
                detail=str(exc),
                old_value=old.version,
                new_value=new.version,
            )
        )

    old_supported = _evaluate_runtime_support(
        old, runtimes, min_python_floor, field_name="old.requires_python", issues=issues
    )
    new_supported = _evaluate_runtime_support(
        new, runtimes, min_python_floor, field_name="new.requires_python", issues=issues
    )

    dropped: tuple[tuple[int, int], ...] = ()
    gained: tuple[tuple[int, int], ...] = ()
    if old_supported is not None and new_supported is not None:
        dropped = tuple(rt for rt in runtimes if rt in old_supported and rt not in new_supported)
        gained = tuple(rt for rt in runtimes if rt not in old_supported and rt in new_supported)
        if dropped:
            labels = ", ".join(_format_runtime(rt) for rt in dropped)
            issues.append(
                CompatUpgradeIssue(
                    kind="python_runtime_dropped",
                    severity="breaking",
                    field="requires_python",
                    detail=f"Target pack drops support for Python {labels}.",
                    old_value=old.requires_python,
                    new_value=new.requires_python,
                )
            )
        if gained:
            labels = ", ".join(_format_runtime(rt) for rt in gained)
            issues.append(
                CompatUpgradeIssue(
                    kind="python_runtime_gained",
                    severity="info",
                    field="requires_python",
                    detail=f"Target pack adds support for Python {labels}.",
                    old_value=old.requires_python,
                    new_value=new.requires_python,
                )
            )

    added_deps, removed_deps, changed_deps = _diff_dependency_maps(
        old.dependencies, new.dependencies, issues
    )
    has_breaking = any(issue.severity == "breaking" for issue in issues)
    return CompatUpgradeDiff(
        compatible=not has_breaking,
        breaking=has_breaking,
        old_pack=old.key,
        new_pack=new.key,
        old_version=old.version,
        new_version=new.version,
        python_constraint_changed=old.requires_python.strip() != new.requires_python.strip(),
        old_requires_python=old.requires_python,
        new_requires_python=new.requires_python,
        dropped_runtimes=dropped,
        gained_runtimes=gained,
        added_dependencies=added_deps,
        removed_dependencies=removed_deps,
        changed_dependencies=changed_deps,
        issues=tuple(issues),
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
