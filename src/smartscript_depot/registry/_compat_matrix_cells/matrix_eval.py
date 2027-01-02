"""Pairwise dependency matrix evaluation, cycle detection, and upgrade diffing."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from smartscript_depot.core.dependency_resolver import (
    SemVer,
    VersionConstraint,
    intersect_constraints,
    parse_constraint,
)
from smartscript_depot.registry._compat_matrix_cells.report_io import (
    CompatibilityIssue,
    CompatMatrixError,
    CompatMatrixReport,
    CompatUpgradeDiff,
    CompatUpgradeIssue,
    PackCompatSpec,
)
from smartscript_depot.registry._compat_matrix_cells.semver_rules import (
    _compile_python_spec,
    _CompiledPythonSpec,
    _format_runtime,
    _normalize_runtimes,
)


def _resolve_dep_key(
    raw_dep: str,
    owner_org: str,
    catalog: Mapping[str, tuple[PackCompatSpec, SemVer]],
    by_name: Mapping[str, list[str]],
) -> str | None:
    """Resolve a raw dependency name against the catalog using org-first lookup."""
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
    """Validate every pack's ``requires_python`` spec against target runtimes and floor."""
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
            if not any(
                i.pack == key and i.kind in ("python_version_floor", "python_version_incompatible")
                for i in issues
            ):
                issues.append(
                    CompatibilityIssue(
                        kind=kind,
                        pack=key,
                        constraint=spec.requires_python,
                        detail=f"No target runtime satisfies '{spec.requires_python}'",
                    )
                )

    return tuple(rt for rt in eligible_runtimes if runtime_ok[rt])


def _detect_dependency_cycles(
    dep_edges: Mapping[str, Sequence[str]],
    issues: list[CompatibilityIssue],
    incompat_pairs: list[tuple[str, str]],
) -> None:
    """Detect cyclic dependency edges deterministically using iterative 3-color DFS."""
    state: dict[str, int] = {}
    seen_cycles: set[tuple[str, ...]] = set()
    sorted_neighbors: dict[str, tuple[str, ...]] = {
        node: tuple(sorted(dict.fromkeys(neighbors)))
        for node, neighbors in dep_edges.items()
    }

    for start in sorted(sorted_neighbors):
        if state.get(start, 0) != 0:
            continue
        state[start] = 1
        stack: list[str] = [start]
        pos: dict[str, int] = {start: 0}
        frames: list[tuple[str, int]] = [(start, 0)]

        while frames:
            node, idx = frames[-1]
            neighbors = sorted_neighbors.get(node, ())
            if idx >= len(neighbors):
                frames.pop()
                stack.pop()
                pos.pop(node, None)
                state[node] = 2
                continue

            frames[-1] = (node, idx + 1)
            neighbor = neighbors[idx]
            neighbor_state = state.get(neighbor, 0)
            if neighbor_state == 0:
                state[neighbor] = 1
                pos[neighbor] = len(stack)
                stack.append(neighbor)
                frames.append((neighbor, 0))
            elif neighbor_state == 1:
                ring = tuple(stack[pos[neighbor] :])
                min_idx = ring.index(min(ring))
                canonical = (*ring[min_idx:], *ring[:min_idx], ring[min_idx])
                if canonical not in seen_cycles:
                    seen_cycles.add(canonical)
                    cycle_text = " -> ".join(canonical)
                    issues.append(
                        CompatibilityIssue(
                            kind="cyclic_dependency",
                            pack=canonical[0],
                            target=canonical[1],
                            detail=f"Cyclic dependency detected: {cycle_text}",
                        )
                    )
                    for edge_idx in range(len(canonical) - 1):
                        incompat_pairs.append((canonical[edge_idx], canonical[edge_idx + 1]))


def _build_catalog(
    specs: Sequence[PackCompatSpec],
    issues: list[CompatibilityIssue],
) -> tuple[
    dict[str, tuple[PackCompatSpec, SemVer]],
    dict[str, _CompiledPythonSpec],
    dict[str, list[str]],
]:
    """Validate specs and build canonical catalog, compiled Python specs, and name index."""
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

    return catalog, compiled_py, by_name


def evaluate_compatibility_matrix(
    specs: Sequence[PackCompatSpec],
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
) -> CompatMatrixReport:
    """Evaluate cross-org dependency compatibility, cycles, and Python runtime constraints."""
    runtimes = _normalize_runtimes(target_runtimes)
    issues: list[CompatibilityIssue] = []
    incompat_pairs: list[tuple[str, str]] = []
    catalog, compiled_py, by_name = _build_catalog(specs, issues)

    compatible_runtimes = _check_python_constraints(
        catalog, compiled_py, runtimes, min_python_floor, issues, incompat_pairs
    )

    requirements_by_dep: dict[str, list[tuple[str, str, VersionConstraint]]] = defaultdict(list)
    dep_edges: dict[str, list[str]] = defaultdict(list)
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
            dep_edges[key].append(resolved)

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

    _detect_dependency_cycles(dep_edges, issues, incompat_pairs)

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


def _evaluate_runtime_support(
    spec: PackCompatSpec,
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
    *,
    field_name: str,
    issues: list[CompatUpgradeIssue],
) -> set[tuple[int, int]] | None:
    """Return supported eligible runtimes for ``spec`` or append a breaking issue."""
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
    """Diff two dependency constraint mappings and record upgrade issues."""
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


def evaluate_upgrade_diff(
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
    "_check_python_constraints",
    "_detect_dependency_cycles",
    "_diff_dependency_maps",
    "_evaluate_runtime_support",
    "_resolve_dep_key",
    "evaluate_compatibility_matrix",
    "evaluate_upgrade_diff",
]
