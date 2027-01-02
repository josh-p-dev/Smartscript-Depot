"""SemVer and Python-version constraint parsing rules for compat matrix verification."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from smartscript_depot.core.dependency_resolver import (
    SemVer,
    VersionConstraint,
    parse_constraint,
)

_PY_CLAUSE_RE = re.compile(r"^(?P<op>>=|<=|!=|==|~=|~=|>|<|=|\^|~)?\s*(?P<ver>.+)$")
_PY_PARTIAL_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)(?:\.(?P<minor>0|[1-9]\d*))?(?:\.(?P<patch>0|[1-9]\d*))?(?P<wild>\.\*)?$"
)
_RUNTIME_PARTS = 2


@dataclass(frozen=True)
class _CompiledPythonSpec:
    """Compiled Python version constraint with optional excluded wildcard ranges."""

    constraint: VersionConstraint
    excluded_ranges: tuple[tuple[SemVer, SemVer], ...] = ()

    def matches(self, version: SemVer) -> bool:
        """Return True when ``version`` satisfies the constraint and is not excluded."""
        if not self.constraint.satisfies(version):
            return False
        return all(not (low <= version < high) for low, high in self.excluded_ranges)


def _format_runtime(runtime: tuple[int, int]) -> str:
    """Format a ``(major, minor)`` Python runtime tuple as ``'major.minor'``."""
    return f"{runtime[0]}.{runtime[1]}"


def _normalize_python_clause(
    raw_clause: str,
) -> tuple[list[str], tuple[SemVer, SemVer] | None]:
    """Normalize a single Python version constraint clause into SemVer clauses."""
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
    """Compile a comma-separated Python version specification string."""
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


def _normalize_runtimes(
    runtimes: Sequence[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    """Validate and deduplicate ``(major, minor)`` runtime tuples preserving order."""
    normalized: list[tuple[int, int]] = []
    for rt in runtimes:
        if len(rt) != _RUNTIME_PARTS:
            msg = f"Invalid runtime tuple: {rt!r}"
            raise ValueError(msg)
        pair = (int(rt[0]), int(rt[1]))
        if pair not in normalized:
            normalized.append(pair)
    return tuple(normalized)


__all__ = [
    "_PY_CLAUSE_RE",
    "_PY_PARTIAL_RE",
    "_RUNTIME_PARTS",
    "_CompiledPythonSpec",
    "_compile_python_spec",
    "_format_runtime",
    "_normalize_python_clause",
    "_normalize_runtimes",
]
