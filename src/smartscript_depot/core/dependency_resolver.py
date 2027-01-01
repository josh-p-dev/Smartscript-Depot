"""Deterministic pure-stdlib SemVer dependency resolver and version conflict graph."""

from __future__ import annotations

import heapq
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import total_ordering

from smartscript_depot.core.dag import DagManifest, DagValidationError

_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)"
    r"\.(?P<minor>0|[1-9]\d*)"
    r"\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_PARTIAL_VERSION_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)"
    r"(?:\.(?P<minor>0|[1-9]\d*))?"
    r"(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_CLAUSE_RE = re.compile(r"^(?P<op>>=|<=|!=|==|>|<|=|\^|~)?\s*(?P<ver>.+)$")

_UNVISITED = 0
_VISITING = 1
_VISITED = 2


class DependencyCycleError(DagValidationError):
    """Raised when a pack dependency graph contains a cycle."""

    def __init__(self, cycle: Sequence[str]) -> None:
        self.cycle: tuple[str, ...] = tuple(cycle)
        path = " -> ".join(self.cycle)
        msg = f"Dependency cycle detected: {path}"
        super().__init__(msg)


class VersionConflictError(DagValidationError):
    """Raised when no available version satisfies all constraints for a package."""

    def __init__(
        self,
        package: str,
        requirements: Sequence[tuple[str, str]],
        available_versions: Sequence[str] = (),
    ) -> None:
        self.package = package
        self.requirements: tuple[tuple[str, str], ...] = tuple(
            sorted(requirements, key=lambda item: (item[0], item[1]))
        )
        self.available_versions: tuple[str, ...] = tuple(available_versions)
        req_desc = ", ".join(f"{req} requires '{spec}'" for req, spec in self.requirements)
        avail_desc = ", ".join(self.available_versions) if self.available_versions else "none"
        msg = (
            f"Version conflict for package '{package}': {req_desc} "
            f"(available versions: [{avail_desc}])"
        )
        super().__init__(msg)


def _validate_prerelease_identifiers(raw: str) -> tuple[int | str, ...]:
    parts: list[int | str] = []
    for ident in raw.split("."):
        if not ident:
            msg = f"Invalid empty prerelease identifier in '{raw}'"
            raise ValueError(msg)
        if ident.isdigit():
            if len(ident) > 1 and ident.startswith("0"):
                msg = f"Numeric prerelease identifier must not have leading zeros: '{ident}'"
                raise ValueError(msg)
            parts.append(int(ident))
        else:
            parts.append(ident)
    return tuple(parts)


@total_ordering
@dataclass(frozen=True)
class SemVer:
    """SemVer 2.0.0 version representation with strict parsing and precedence."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()
    build: str = ""

    @classmethod
    def parse(cls, raw: str) -> SemVer:
        """Parse a strict SemVer 2.0.0 string."""
        if not isinstance(raw, str):
            msg = f"SemVer must be a string, got {type(raw).__name__}"
            raise TypeError(msg)
        text = raw.strip()
        match = _SEMVER_RE.match(text)
        if match is None:
            msg = f"Invalid SemVer string: '{raw}'"
            raise ValueError(msg)
        pre_raw = match.group("prerelease")
        pre = _validate_prerelease_identifiers(pre_raw) if pre_raw is not None else ()
        return cls(
            major=int(match.group("major")),
            minor=int(match.group("minor")),
            patch=int(match.group("patch")),
            prerelease=pre,
            build=match.group("build") or "",
        )

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            pre = ".".join(str(part) for part in self.prerelease)
            base = f"{base}-{pre}"
        if self.build:
            base = f"{base}+{self.build}"
        return base

    def _precedence_key(self) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
        is_release = 1 if not self.prerelease else 0
        pre_key = tuple(
            (0, item) if isinstance(item, int) else (1, item) for item in self.prerelease
        )
        return (self.major, self.minor, self.patch, is_release, pre_key)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._precedence_key() == other._precedence_key()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._precedence_key() < other._precedence_key()

    def __hash__(self) -> int:
        return hash(self._precedence_key())


@dataclass(frozen=True)
class ConstraintClause:
    """Single atomic SemVer comparison clause."""

    operator: str
    version: SemVer | None

    def matches(self, candidate: SemVer) -> bool:
        """Return True if *candidate* satisfies this clause."""
        if self.operator == "*":
            return True
        if self.version is None:
            return False
        op = self.operator
        target = self.version
        if op in ("==", "="):
            return candidate == target
        if op == "!=":
            return candidate != target
        if op == ">=":
            return candidate >= target
        if op == ">":
            return candidate > target
        if op == "<=":
            return candidate <= target
        if op == "<":
            return candidate < target
        msg = f"Unsupported constraint operator: '{op}'"
        raise ValueError(msg)


def _expand_caret(
    major: int, minor: int | None, patch: int | None, prerelease: tuple[int | str, ...]
) -> tuple[ConstraintClause, ConstraintClause]:
    low = SemVer(major, minor or 0, patch or 0, prerelease=prerelease)
    if major > 0:
        high = SemVer(major + 1, 0, 0)
    elif minor is not None and minor > 0:
        high = SemVer(0, minor + 1, 0)
    elif minor is None:
        high = SemVer(1, 0, 0)
    elif patch is not None:
        high = SemVer(0, 0, patch + 1)
    else:
        high = SemVer(0, 1, 0)
    return (ConstraintClause(">=", low), ConstraintClause("<", high))


def _expand_tilde(
    major: int, minor: int | None, patch: int | None, prerelease: tuple[int | str, ...]
) -> tuple[ConstraintClause, ConstraintClause]:
    low = SemVer(major, minor or 0, patch or 0, prerelease=prerelease)
    if minor is None:
        high = SemVer(major + 1, 0, 0)
    else:
        high = SemVer(major, minor + 1, 0)
    return (ConstraintClause(">=", low), ConstraintClause("<", high))


def _parse_single_clause(raw_clause: str) -> tuple[ConstraintClause, ...]:
    text = raw_clause.strip()
    if not text:
        msg = "Empty constraint clause is not allowed"
        raise ValueError(msg)
    if text == "*":
        return (ConstraintClause("*", None),)

    match = _CLAUSE_RE.match(text)
    if match is None:
        msg = f"Invalid version constraint clause: '{raw_clause}'"
        raise ValueError(msg)

    op = match.group("op") or "=="
    ver_str = match.group("ver").strip()
    if not ver_str:
        msg = f"Missing version in constraint clause: '{raw_clause}'"
        raise ValueError(msg)

    if op in ("^", "~"):
        partial = _PARTIAL_VERSION_RE.match(ver_str)
        if partial is None:
            msg = f"Invalid version '{ver_str}' in constraint clause: '{raw_clause}'"
            raise ValueError(msg)
        major = int(partial.group("major"))
        minor = int(partial.group("minor")) if partial.group("minor") is not None else None
        patch = int(partial.group("patch")) if partial.group("patch") is not None else None
        pre_raw = partial.group("prerelease")
        pre = _validate_prerelease_identifiers(pre_raw) if pre_raw is not None else ()
        if op == "^":
            return _expand_caret(major, minor, patch, pre)
        return _expand_tilde(major, minor, patch, pre)

    parsed = SemVer.parse(ver_str)
    normalized_op = "==" if op == "=" else op
    return (ConstraintClause(normalized_op, parsed),)


@dataclass(frozen=True)
class VersionConstraint:
    """Compound SemVer constraint composed of AND-ed clauses."""

    raw: str
    clauses: tuple[ConstraintClause, ...]

    @classmethod
    def parse(cls, spec: str) -> VersionConstraint:
        """Parse a SemVer constraint string (supports comma-separated ranges)."""
        if not isinstance(spec, str):
            msg = f"Constraint must be a string, got {type(spec).__name__}"
            raise TypeError(msg)
        stripped = spec.strip()
        if not stripped or stripped == "*":
            return cls(raw=stripped or "*", clauses=(ConstraintClause("*", None),))

        clauses: list[ConstraintClause] = []
        for token in stripped.split(","):
            clauses.extend(_parse_single_clause(token))
        return cls(raw=stripped, clauses=tuple(clauses))

    def satisfies(self, version: SemVer | str) -> bool:
        """Return True if *version* satisfies every clause in this constraint."""
        candidate = version if isinstance(version, SemVer) else SemVer.parse(version)
        return all(clause.matches(candidate) for clause in self.clauses)


def parse_constraint(spec: str | VersionConstraint) -> VersionConstraint:
    """Return a parsed VersionConstraint from *spec*."""
    if isinstance(spec, VersionConstraint):
        return spec
    return VersionConstraint.parse(spec)


def intersect_constraints(constraints: Sequence[str | VersionConstraint]) -> VersionConstraint:
    """Intersect multiple SemVer constraints into a single compound constraint."""
    parsed = [parse_constraint(item) for item in constraints]
    if not parsed:
        return VersionConstraint(raw="*", clauses=(ConstraintClause("*", None),))
    merged_clauses: list[ConstraintClause] = []
    raw_parts: list[str] = []
    for item in parsed:
        raw_parts.append(item.raw)
        for clause in item.clauses:
            if clause.operator != "*":
                merged_clauses.append(clause)
    if not merged_clauses:
        merged_clauses.append(ConstraintClause("*", None))
    return VersionConstraint(raw=",".join(raw_parts), clauses=tuple(merged_clauses))


def parse_pack_ref(ref: str) -> tuple[str, str]:
    """Split a pack reference like 'pkg@>=1.0.0' into (name, constraint)."""
    text = ref.strip()
    if not text:
        msg = "Pack reference must be non-empty"
        raise ValueError(msg)
    if "@" in text:
        name, spec = text.split("@", 1)
        clean_name = name.strip()
        if not clean_name:
            msg = f"Invalid pack reference missing package name: '{ref}'"
            raise ValueError(msg)
        return clean_name, spec.strip() or "*"
    return text, "*"


@dataclass(frozen=True)
class PackSpec:
    """Versioned pack node with extends/uses/dependencies constraints."""

    name: str
    version: str
    dependencies: Mapping[str, str] = field(default_factory=dict)
    extends: tuple[str, ...] = ()
    uses: tuple[str, ...] = ()

    def all_dependency_constraints(self) -> dict[str, str]:
        """Collect all outgoing (target -> constraint) edges from extends, uses, and dependencies."""
        collected: dict[str, list[str]] = defaultdict(list)
        for raw_ref in (*self.extends, *self.uses):
            target, spec = parse_pack_ref(raw_ref)
            collected[target].append(spec)
        for target, spec in self.dependencies.items():
            clean_target = target.strip()
            if not clean_target:
                msg = f"Empty dependency name in pack '{self.name}@{self.version}'"
                raise ValueError(msg)
            collected[clean_target].append(spec.strip() if isinstance(spec, str) else str(spec))
        return {
            target: ",".join(specs) if len(specs) > 1 else specs[0]
            for target, specs in sorted(collected.items())
        }


def pack_spec_from_manifest(manifest: DagManifest) -> PackSpec:
    """Build a PackSpec from a DagManifest's id, version, extends, and uses."""
    name = (manifest.id or manifest.name).strip()
    if not name:
        msg = "DagManifest must have a non-empty 'id' or 'name'"
        raise DagValidationError(msg)
    if isinstance(manifest.extends, str):
        extends: tuple[str, ...] = (manifest.extends,)
    elif isinstance(manifest.extends, list):
        extends = tuple(manifest.extends)
    else:
        extends = ()
    uses = tuple(manifest.uses)
    raw_deps = manifest.metadata.get("dependencies") if isinstance(manifest.metadata, Mapping) else None
    deps: dict[str, str] = {}
    if isinstance(raw_deps, Mapping):
        deps = {str(k): str(v) for k, v in raw_deps.items()}
    return PackSpec(
        name=name,
        version=manifest.version or "0.1.0",
        dependencies=deps,
        extends=extends,
        uses=uses,
    )


@dataclass(frozen=True)
class ResolutionResult:
    """Deterministic resolution output: selected versions, topological order, and constraints."""

    resolved_versions: dict[str, str]
    order: tuple[str, ...]
    constraints_by_package: dict[str, tuple[tuple[str, str], ...]]


def detect_cycles_iterative(adjacency: Mapping[str, Sequence[str]]) -> None:
    """Iteratively detect cycles in *adjacency* (node -> dependencies) and raise DependencyCycleError."""
    all_nodes: set[str] = set(adjacency.keys())
    for neighbors in adjacency.values():
        all_nodes.update(neighbors)

    color: dict[str, int] = dict.fromkeys(all_nodes, _UNVISITED)
    sorted_neighbors: dict[str, tuple[str, ...]] = {
        node: tuple(sorted(set(adjacency.get(node, ())))) for node in all_nodes
    }

    for start in sorted(all_nodes):
        if color[start] != _UNVISITED:
            continue
        color[start] = _VISITING
        path: list[str] = [start]
        path_index: dict[str, int] = {start: 0}
        stack: list[tuple[str, int]] = [(start, 0)]

        while stack:
            node, idx = stack[-1]
            nbrs = sorted_neighbors[node]
            if idx < len(nbrs):
                stack[-1] = (node, idx + 1)
                nxt = nbrs[idx]
                nxt_color = color[nxt]
                if nxt_color == _VISITING:
                    cycle_start = path_index[nxt]
                    raise DependencyCycleError([*path[cycle_start:], nxt])
                if nxt_color == _UNVISITED:
                    color[nxt] = _VISITING
                    path_index[nxt] = len(path)
                    path.append(nxt)
                    stack.append((nxt, 0))
            else:
                stack.pop()
                path.pop()
                del path_index[node]
                color[node] = _VISITED


def deterministic_topological_sort(adjacency: Mapping[str, Sequence[str]]) -> tuple[str, ...]:
    """Return a deterministic topological order (dependencies before dependents) via Kahn + heapq."""
    detect_cycles_iterative(adjacency)

    all_nodes: set[str] = set(adjacency.keys())
    for neighbors in adjacency.values():
        all_nodes.update(neighbors)

    in_degree: dict[str, int] = dict.fromkeys(all_nodes, 0)
    dependents: dict[str, list[str]] = defaultdict(list)

    for node in all_nodes:
        unique_deps = sorted(set(adjacency.get(node, ())))
        in_degree[node] = len(unique_deps)
        for dep in unique_deps:
            dependents[dep].append(node)

    ready: list[str] = [node for node, deg in in_degree.items() if deg == 0]
    heapq.heapify(ready)

    ordered: list[str] = []
    while ready:
        current = heapq.heappop(ready)
        ordered.append(current)
        for dependent in sorted(dependents.get(current, ())):
            in_degree[dependent] -= 1
            if in_degree[dependent] == 0:
                heapq.heappush(ready, dependent)

    return tuple(ordered)


class DependencyResolver:
    """Pure-stdlib deterministic SemVer dependency resolver."""

    def __init__(self, packs: Sequence[PackSpec] = ()) -> None:
        self._catalog: dict[str, list[tuple[SemVer, PackSpec]]] = defaultdict(list)
        for pack in packs:
            self.register(pack)

    def register(self, pack: PackSpec) -> None:
        """Register a versioned PackSpec in the resolver catalog."""
        parsed_ver = SemVer.parse(pack.version)
        self._catalog[pack.name].append((parsed_ver, pack))

    def _sorted_versions(self, package: str) -> list[tuple[SemVer, PackSpec]]:
        entries = self._catalog.get(package, [])
        return sorted(entries, key=lambda item: item[0], reverse=True)

    def _select_highest_compatible(
        self,
        package: str,
        requirements: Sequence[tuple[str, str]],
    ) -> tuple[SemVer, PackSpec]:
        candidates = self._sorted_versions(package)
        constraint = intersect_constraints([spec for _, spec in requirements])
        for ver, spec in candidates:
            if constraint.satisfies(ver):
                return ver, spec
        avail = [str(ver) for ver, _ in candidates]
        raise VersionConflictError(package, requirements, available_versions=avail)

    def resolve(
        self,
        roots: Mapping[str, str] | Sequence[str] | None = None,
    ) -> ResolutionResult:
        """Resolve all reachable packs deterministically, failing closed on cycles or conflicts."""
        root_reqs = self._normalize_roots(roots)
        constraints_map: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for pkg, spec in sorted(root_reqs.items()):
            parse_constraint(spec)
            constraints_map[pkg].append(("<root>", spec))

        selected: dict[str, tuple[SemVer, PackSpec]] = {}
        adjacency: dict[str, set[str]] = defaultdict(set)
        queue: list[str] = sorted(root_reqs.keys())
        heapq.heapify(queue)

        while queue:
            pkg = heapq.heappop(queue)
            reqs = constraints_map[pkg]
            chosen_ver, chosen_spec = self._select_highest_compatible(pkg, reqs)

            prev = selected.get(pkg)
            if prev is not None and prev[0] == chosen_ver:
                continue
            if prev is not None:
                stale_requirer = f"{pkg}@{prev[0]}"
                for old_dep in sorted(adjacency.get(pkg, set())):
                    constraints_map[old_dep] = [
                        item for item in constraints_map[old_dep] if item[0] != stale_requirer
                    ]
                    if constraints_map[old_dep]:
                        heapq.heappush(queue, old_dep)

            selected[pkg] = (chosen_ver, chosen_spec)
            deps = chosen_spec.all_dependency_constraints()
            adjacency[pkg] = set(deps.keys())

            for dep_name, dep_constraint in sorted(deps.items()):
                parse_constraint(dep_constraint)
                edge_req = (f"{pkg}@{chosen_ver}", dep_constraint)
                if edge_req not in constraints_map[dep_name]:
                    constraints_map[dep_name].append(edge_req)
                # Validate immediately so conflicts surface even if dep_name was already visited
                self._select_highest_compatible(dep_name, constraints_map[dep_name])
                heapq.heappush(queue, dep_name)

        reachable = self._collect_reachable(root_reqs.keys(), adjacency)
        graph_view: dict[str, tuple[str, ...]] = {
            node: tuple(sorted(dep for dep in adjacency.get(node, set()) if dep in reachable))
            for node in reachable
        }
        order = deterministic_topological_sort(graph_view)
        resolved_versions = {pkg: str(selected[pkg][0]) for pkg in order}
        frozen_constraints = {
            pkg: tuple(sorted(constraints_map[pkg], key=lambda item: (item[0], item[1])))
            for pkg in order
        }
        return ResolutionResult(
            resolved_versions=resolved_versions,
            order=order,
            constraints_by_package=frozen_constraints,
        )

    def _collect_reachable(
        self,
        roots: Iterable[str],
        adjacency: Mapping[str, set[str]],
    ) -> set[str]:
        reachable: set[str] = set()
        stack: list[str] = sorted(roots)
        while stack:
            node = stack.pop()
            if node in reachable:
                continue
            reachable.add(node)
            for dep in sorted(adjacency.get(node, set())):
                if dep not in reachable:
                    stack.append(dep)
        return reachable

    def _normalize_roots(
        self, roots: Mapping[str, str] | Sequence[str] | None
    ) -> dict[str, str]:
        if roots is None:
            return {name: "*" for name in sorted(self._catalog.keys())}
        if isinstance(roots, Mapping):
            return {str(k).strip(): str(v).strip() or "*" for k, v in roots.items()}
        result: dict[str, str] = {}
        for item in roots:
            name, spec = parse_pack_ref(item)
            if name in result:
                result[name] = f"{result[name]},{spec}"
            else:
                result[name] = spec
        return result


def resolve_dependencies(
    packs: Sequence[PackSpec],
    roots: Mapping[str, str] | Sequence[str] | None = None,
) -> ResolutionResult:
    """Convenience entrypoint to resolve a collection of PackSpecs deterministically."""
    resolver = DependencyResolver(packs)
    return resolver.resolve(roots=roots)


def resolve_manifest_dependencies(
    manifests: Sequence[DagManifest],
    roots: Mapping[str, str] | Sequence[str] | None = None,
) -> ResolutionResult:
    """Resolve dependencies across a sequence of DagManifest objects."""
    specs = [pack_spec_from_manifest(manifest) for manifest in manifests]
    return resolve_dependencies(specs, roots=roots)


def verify_pack_compatibility_matrix(
    specs: Sequence[object],
    target_runtimes: Sequence[tuple[int, int]] = ((3, 11), (3, 12), (3, 13)),
    *,
    min_python_floor: tuple[int, int] = (3, 11),
    strict: bool = False,
) -> object:
    """Lazy wrapper delegating to registry.compat_matrix_verifier.verify_compatibility_matrix."""
    from smartscript_depot.registry.compat_matrix_verifier import (
        verify_compatibility_matrix,
    )

    return verify_compatibility_matrix(
        specs,  # type: ignore[arg-type]
        target_runtimes=target_runtimes,
        min_python_floor=min_python_floor,
        strict=strict,
    )


__all__ = [
    "ConstraintClause",
    "DependencyCycleError",
    "DependencyResolver",
    "PackSpec",
    "ResolutionResult",
    "SemVer",
    "VersionConflictError",
    "VersionConstraint",
    "detect_cycles_iterative",
    "deterministic_topological_sort",
    "intersect_constraints",
    "pack_spec_from_manifest",
    "parse_constraint",
    "parse_pack_ref",
    "resolve_dependencies",
    "resolve_manifest_dependencies",
    "verify_pack_compatibility_matrix",
]
