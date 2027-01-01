"""Federated multi-org pack namespace and SemVer 2.0.0 conflict resolver.

Pure Python 3.11+ stdlib implementation supporting O(1) indexed lookup across
10,000+ multi-org packs with deterministic org precedence, allowlists, and
fail-closed shadowing and SemVer conflict detection.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.dependency_resolver import ConstraintClause, SemVer

_PARTIAL_VER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)"
    r"(?:\.(?P<minor>0|[1-9]\d*))?"
    r"(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_CLAUSE_RE = re.compile(r"^(?P<op>>=|<=|!=|==|>|<|=|\^|~)?\s*(?P<ver>.+)$")
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class FederatedNamespaceError(ValueError):
    """Base exception for federated namespace resolution failures."""


class InvalidDepotUriError(FederatedNamespaceError):
    """Raised when a depot:// URI is malformed or fails safety validation."""


class OrgNotAllowedError(FederatedNamespaceError):
    """Raised when an organization is not permitted by the configured allowlist."""

    def __init__(self, org: str, allowed_orgs: frozenset[str]) -> None:
        self.org = org
        self.allowed_orgs = allowed_orgs
        allowed = ", ".join(sorted(allowed_orgs)) or "none"
        super().__init__(f"Organization '{org}' is not in allowed_orgs: [{allowed}]")


class NamespaceShadowingError(FederatedNamespaceError):
    """Raised on ambiguous cross-org resolution or unauthorized org shadowing."""

    def __init__(self, message: str, *, pack_key: str, orgs: Sequence[str] = ()) -> None:
        self.pack_key = pack_key
        self.orgs: tuple[str, ...] = tuple(orgs)
        super().__init__(message)


class SemVerConflictError(FederatedNamespaceError):
    """Raised when SemVer constraints are unsatisfiable or conflicting."""

    def __init__(
        self,
        pack_key: str,
        constraints: Sequence[str],
        available_versions: Sequence[str] = (),
    ) -> None:
        self.pack_key = pack_key
        self.constraints: tuple[str, ...] = tuple(constraints)
        self.available_versions: tuple[str, ...] = tuple(available_versions)
        cond = ", ".join(self.constraints) if self.constraints else "*"
        avail = ", ".join(self.available_versions[:10]) if self.available_versions else "none"
        super().__init__(
            f"SemVer conflict for '{pack_key}': constraints [{cond}] "
            f"cannot be satisfied by available versions [{avail}]"
        )


class FederatedPackNotFoundError(FederatedNamespaceError):
    """Raised when a requested pack does not exist in the federated index."""


@dataclass(frozen=True)
class ParsedDepotUri:
    """Structured representation of a single-org or federated depot:// URI."""

    org: str | None
    namespace: str
    pack: str
    constraint: str | None
    raw: str

    @property
    def is_federated(self) -> bool:
        """Return True for 3-segment depot://<org>/<namespace>/<pack> URIs."""
        return self.org is not None

    @property
    def unscoped_key(self) -> str:
        """Return '<namespace>/<pack>'."""
        return f"{self.namespace}/{self.pack}"

    @property
    def canonical_key(self) -> str:
        """Return '<org>/<namespace>/<pack>' if federated, else '<namespace>/<pack>'."""
        if self.org is not None:
            return f"{self.org}/{self.namespace}/{self.pack}"
        return self.unscoped_key

    @property
    def base_uri(self) -> str:
        """Return 'depot://<canonical_key>' without any version constraint."""
        return f"depot://{self.canonical_key}"


@dataclass(frozen=True)
class PackRecord:
    """Metadata record for a single version of a pack inside an organization."""

    org: str
    namespace: str
    pack: str
    version: str
    target: Any = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def unscoped_key(self) -> str:
        return f"{self.namespace}/{self.pack}"

    @property
    def canonical_key(self) -> str:
        return f"{self.org}/{self.namespace}/{self.pack}"


@dataclass(frozen=True)
class ResolvedPack:
    """Successful federated resolution result."""

    uri: str
    org: str
    namespace: str
    pack: str
    version: str
    semver: SemVer
    target: Any
    metadata: Mapping[str, Any] = field(default_factory=dict)


def _validate_segment(segment: str, label: str, raw_uri: str) -> str:
    if not segment or segment in (".", "..") or not _SEGMENT_RE.match(segment):
        msg = f"Invalid {label} segment '{segment}' in URI '{raw_uri}'"
        raise InvalidDepotUriError(msg)
    return segment


def parse_depot_uri(uri: str) -> ParsedDepotUri:
    """Parse a federated or single-org depot:// URI.

    Accepted forms:
      - ``depot://<org>/<namespace>/<pack>``
      - ``depot://<org>/<namespace>/<pack>@<semver_constraint>``
      - ``depot://<namespace>/<pack>``
      - ``depot://<namespace>/<pack>@<semver_constraint>``
    """
    if not isinstance(uri, str) or not uri.startswith("depot://"):
        msg = f"URI must start with 'depot://': '{uri}'"
        raise InvalidDepotUriError(msg)

    body = uri[len("depot://") :]
    if "#" in body:
        body = body.split("#", 1)[0]

    constraint: str | None = None
    if "@" in body:
        path_part, raw_constraint = body.split("@", 1)
        constraint = raw_constraint.strip()
        if not constraint:
            msg = f"Empty SemVer constraint after '@' in URI '{uri}'"
            raise InvalidDepotUriError(msg)
    else:
        path_part = body

    segments = [seg for seg in path_part.strip("/").split("/") if seg]
    if len(segments) == 3:
        org = _validate_segment(segments[0], "org", uri)
        namespace = _validate_segment(segments[1], "namespace", uri)
        pack = _validate_segment(segments[2], "pack", uri)
        return ParsedDepotUri(
            org=org,
            namespace=namespace,
            pack=pack,
            constraint=constraint,
            raw=uri,
        )
    if len(segments) == 2:
        namespace = _validate_segment(segments[0], "namespace", uri)
        pack = _validate_segment(segments[1], "pack", uri)
        return ParsedDepotUri(
            org=None,
            namespace=namespace,
            pack=pack,
            constraint=constraint,
            raw=uri,
        )

    msg = (
        f"Unsupported depot:// URI shape '{uri}': expected "
        "depot://<org>/<namespace>/<pack>[@constraint] or "
        "depot://<namespace>/<pack>[@constraint]"
    )
    raise InvalidDepotUriError(msg)


def _parse_prerelease(raw: str) -> tuple[int | str, ...]:
    parts: list[int | str] = []
    for ident in raw.split("."):
        if ident.isdigit():
            if len(ident) > 1 and ident.startswith("0"):
                msg = f"Numeric prerelease identifier must not have leading zeros: '{ident}'"
                raise ValueError(msg)
            parts.append(int(ident))
        else:
            parts.append(ident)
    return tuple(parts)


def _expand_caret_clauses(
    major: int, minor: int | None, patch: int | None, pre: tuple[int | str, ...]
) -> tuple[ConstraintClause, ConstraintClause]:
    low = SemVer(major, minor or 0, patch or 0, prerelease=pre)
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


def _expand_tilde_clauses(
    major: int, minor: int | None, patch: int | None, pre: tuple[int | str, ...]
) -> tuple[ConstraintClause, ConstraintClause]:
    low = SemVer(major, minor or 0, patch or 0, prerelease=pre)
    high = SemVer(major + 1, 0, 0) if minor is None else SemVer(major, minor + 1, 0)
    return (ConstraintClause(">=", low), ConstraintClause("<", high))


def parse_semver_constraint(constraint: str) -> tuple[ConstraintClause, ...]:
    """Parse a SemVer 2.0.0 constraint expression into atomic clauses.

    Supports ``==``, ``=``, ``!=``, ``>=``, ``<=``, ``>``, ``<``, ``^``, ``~``,
    ``*``, exact versions, and comma-separated compound ranges.
    """
    raw = constraint.strip()
    if not raw:
        msg = "Empty SemVer constraint is not allowed"
        raise ValueError(msg)

    clauses: list[ConstraintClause] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            msg = f"Empty clause in SemVer constraint '{constraint}'"
            raise ValueError(msg)
        if token == "*":
            clauses.append(ConstraintClause("*", None))
            continue

        match = _CLAUSE_RE.match(token)
        if match is None:
            msg = f"Invalid SemVer constraint clause '{token}'"
            raise ValueError(msg)

        op = match.group("op") or "=="
        ver_str = match.group("ver").strip()
        ver_match = _PARTIAL_VER_RE.match(ver_str)
        if ver_match is None:
            msg = f"Invalid SemVer version '{ver_str}' in clause '{token}'"
            raise ValueError(msg)

        major = int(ver_match.group("major"))
        minor_s = ver_match.group("minor")
        patch_s = ver_match.group("patch")
        pre_s = ver_match.group("prerelease")
        minor = int(minor_s) if minor_s is not None else None
        patch = int(patch_s) if patch_s is not None else None
        pre = _parse_prerelease(pre_s) if pre_s is not None else ()
        build = ver_match.group("build") or ""

        if op == "^":
            clauses.extend(_expand_caret_clauses(major, minor, patch, pre))
        elif op == "~":
            clauses.extend(_expand_tilde_clauses(major, minor, patch, pre))
        else:
            clauses.append(
                ConstraintClause(
                    op,
                    SemVer(major, minor or 0, patch or 0, prerelease=pre, build=build),
                )
            )
    return tuple(clauses)


def matches_constraints(version: SemVer, clauses: Sequence[ConstraintClause]) -> bool:
    """Return True if *version* satisfies every clause in *clauses*.

    Per SemVer range convention, prerelease candidates only match when at least
    one clause explicitly specifies a prerelease version.
    """
    if version.prerelease and not any(
        clause.version is not None and bool(clause.version.prerelease) for clause in clauses
    ):
        return False
    return all(clause.matches(version) for clause in clauses)


class FederatedNamespaceResolver:
    """O(1)-indexed multi-org pack namespace and SemVer 2.0.0 conflict resolver."""

    def __init__(
        self,
        *,
        allowed_orgs: Iterable[str] | None = None,
        org_precedence: Sequence[str] = (),
        pinned_orgs: Iterable[str] | None = None,
        packs: Iterable[PackRecord] = (),
    ) -> None:
        self.allowed_orgs: frozenset[str] | None = (
            frozenset(allowed_orgs) if allowed_orgs is not None else None
        )
        self.org_precedence: tuple[str, ...] = tuple(org_precedence)
        self._precedence_rank: dict[str, int] = {
            org: idx for idx, org in enumerate(self.org_precedence)
        }
        if pinned_orgs is not None:
            self.pinned_orgs: frozenset[str] = frozenset(pinned_orgs)
        else:
            self.pinned_orgs = frozenset(self.org_precedence)

        # Indexed maps for O(1) lookup across 10K+ packs.
        self._by_fqn: dict[tuple[str, str, str], list[tuple[SemVer, PackRecord]]] = {}
        self._by_unscoped: dict[tuple[str, str], dict[str, list[tuple[SemVer, PackRecord]]]] = {}
        self._dirty_fqn: set[tuple[str, str, str]] = set()

        if packs:
            self.bulk_register(packs)

    def _check_org_allowed(self, org: str) -> None:
        if self.allowed_orgs is not None and org not in self.allowed_orgs:
            raise OrgNotAllowedError(org, self.allowed_orgs)

    def register(self, record: PackRecord) -> None:
        """Register a single pack record into the federated index."""
        self._check_org_allowed(record.org)
        semver = SemVer.parse(record.version)
        fqn = (record.org, record.namespace, record.pack)
        unscoped = (record.namespace, record.pack)

        entries = self._by_fqn.setdefault(fqn, [])
        entries.append((semver, record))
        self._dirty_fqn.add(fqn)

        org_map = self._by_unscoped.setdefault(unscoped, {})
        org_map[record.org] = entries

    def bulk_register(self, records: Iterable[PackRecord]) -> None:
        """Register many pack records and sort version lists once at the end."""
        for record in records:
            self.register(record)
        self._flush_dirty()

    def _flush_dirty(self) -> None:
        for fqn in self._dirty_fqn:
            self._by_fqn[fqn].sort(key=lambda item: item[0], reverse=True)
        self._dirty_fqn.clear()

    def _get_sorted_entries(self, fqn: tuple[str, str, str]) -> list[tuple[SemVer, PackRecord]]:
        if fqn in self._dirty_fqn:
            self._by_fqn[fqn].sort(key=lambda item: item[0], reverse=True)
            self._dirty_fqn.discard(fqn)
        return self._by_fqn.get(fqn, [])

    def _compile_constraints(
        self,
        uri_constraint: str | None,
        extra_constraints: Sequence[str],
    ) -> tuple[list[str], tuple[ConstraintClause, ...]]:
        raw_list: list[str] = []
        if uri_constraint:
            raw_list.append(uri_constraint)
        raw_list.extend(c for c in extra_constraints if c and c.strip())
        if not raw_list:
            return [], ()
        all_clauses: list[ConstraintClause] = []
        for raw in raw_list:
            all_clauses.extend(parse_semver_constraint(raw))
        return raw_list, tuple(all_clauses)

    def _select_version(
        self,
        pack_key: str,
        fqn: tuple[str, str, str],
        raw_constraints: list[str],
        clauses: tuple[ConstraintClause, ...],
        uri: str,
    ) -> ResolvedPack:
        entries = self._get_sorted_entries(fqn)
        if not entries:
            raise FederatedPackNotFoundError(f"Pack not found: '{pack_key}'")

        if not clauses:
            semver, record = entries[0]
            return ResolvedPack(
                uri=uri,
                org=record.org,
                namespace=record.namespace,
                pack=record.pack,
                version=record.version,
                semver=semver,
                target=record.target,
                metadata=record.metadata,
            )

        for semver, record in entries:
            if matches_constraints(semver, clauses):
                return ResolvedPack(
                    uri=uri,
                    org=record.org,
                    namespace=record.namespace,
                    pack=record.pack,
                    version=record.version,
                    semver=semver,
                    target=record.target,
                    metadata=record.metadata,
                )

        available = [rec.version for _, rec in entries]
        raise SemVerConflictError(pack_key, raw_constraints, available)

    def _check_shadowing(self, org: str, unscoped: tuple[str, str], pack_key: str) -> None:
        if org in self.pinned_orgs:
            return
        org_map = self._by_unscoped.get(unscoped)
        if not org_map:
            return
        pinned_owners = sorted(o for o in org_map if o in self.pinned_orgs and o != org)
        if pinned_owners:
            msg = (
                f"External org '{org}' cannot shadow pinned org pack '{pack_key}' "
                f"owned by {pinned_owners}"
            )
            raise NamespaceShadowingError(msg, pack_key=pack_key, orgs=pinned_owners)

    def _select_org_for_unscoped(
        self,
        unscoped: tuple[str, str],
        pack_key: str,
    ) -> str:
        org_map = self._by_unscoped.get(unscoped)
        if not org_map:
            raise FederatedPackNotFoundError(f"Pack not found: '{pack_key}'")

        candidates = [
            org
            for org in org_map
            if self.allowed_orgs is None or org in self.allowed_orgs
        ]
        if not candidates:
            raise OrgNotAllowedError(next(iter(org_map)), self.allowed_orgs or frozenset())

        if len(candidates) == 1:
            return candidates[0]

        ranked = [org for org in candidates if org in self._precedence_rank]
        if ranked:
            ranked.sort(key=lambda org: self._precedence_rank[org])
            return ranked[0]

        sorted_candidates = sorted(candidates)
        msg = (
            f"Ambiguous cross-org reference '{pack_key}' matches multiple orgs "
            f"{sorted_candidates} without explicit org_precedence"
        )
        raise NamespaceShadowingError(msg, pack_key=pack_key, orgs=sorted_candidates)

    def resolve(
        self,
        uri: str,
        *,
        extra_constraints: Sequence[str] = (),
        allow_external_override: bool = False,
    ) -> ResolvedPack:
        """Resolve a federated or single-org ``depot://`` URI fail-closed."""
        parsed = parse_depot_uri(uri)
        raw_constraints, clauses = self._compile_constraints(parsed.constraint, extra_constraints)

        if parsed.is_federated:
            assert parsed.org is not None
            self._check_org_allowed(parsed.org)
            unscoped = (parsed.namespace, parsed.pack)
            if not allow_external_override:
                self._check_shadowing(parsed.org, unscoped, parsed.unscoped_key)
            fqn = (parsed.org, parsed.namespace, parsed.pack)
            return self._select_version(parsed.canonical_key, fqn, raw_constraints, clauses, uri)

        unscoped = (parsed.namespace, parsed.pack)
        chosen_org = self._select_org_for_unscoped(unscoped, parsed.unscoped_key)
        fqn = (chosen_org, parsed.namespace, parsed.pack)
        return self._select_version(
            f"{chosen_org}/{parsed.unscoped_key}",
            fqn,
            raw_constraints,
            clauses,
            uri,
        )

    def resolve_constraints(self, uri: str, constraints: Sequence[str]) -> ResolvedPack:
        """Resolve *uri* against all supplied SemVer constraints simultaneously."""
        return self.resolve(uri, extra_constraints=constraints)

    def __len__(self) -> int:
        return sum(len(entries) for entries in self._by_fqn.values())
