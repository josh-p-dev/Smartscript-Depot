"""Algebraic effect lattice constants, result types, and memoized normalization."""

from __future__ import annotations

import functools
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
)
from smartscript_depot.core.effects import (
    is_effect_subtype as _core_is_effect_subtype,
)
from smartscript_depot.core.effects import (
    join_effects as _core_join_effects,
)
from smartscript_depot.core.effects import (
    normalize_effect_row as _core_normalize_effect_row,
)

if TYPE_CHECKING:
    from smartscript_depot.security.capability_policy_engine import CapabilityPolicyVerdict
    from smartscript_depot.security.org_admission_controller import OrgAdmissionDecision
    from smartscript_depot.verification.capability_effect_verifier import CapabilityEffectReport

EFFECT_PRIVILEGE_RANK: dict[str, int] = {
    "read_only": 0,
    "fs_write": 1,
    "net": 2,
    "process": 3,
    "secret_access": 4,
}

_DESCRIPTIVE_READ_ONLY_EXACT: frozenset[str] = frozenset(
    {"store:receipt", "parallel_race", "cooperative_cancel", "receipt_digest"}
)
_DESCRIPTIVE_READ_ONLY_PREFIXES: tuple[str, ...] = ("security:", "emit:")

_LATTICE_READ_ONLY_EXACT: frozenset[str] = frozenset({"read_only", "pure", "read", "io:read"})
_LATTICE_READ_ONLY_PREFIXES: tuple[str, ...] = ("read:",)

_FS_WRITE_EXACT: frozenset[str] = frozenset(
    {"fs_write", "write", "io:write", "file:write", "disk:write"}
)
_FS_WRITE_PREFIXES: tuple[str, ...] = ("fs:",)

_NET_EXACT: frozenset[str] = frozenset({"net", "http", "https", "network", "api", "cloud"})
_NET_PREFIXES: tuple[str, ...] = ("net:",)

_PROCESS_EXACT: frozenset[str] = frozenset({"process", "exec", "shell", "subprocess"})
_PROCESS_PREFIXES: tuple[str, ...] = ("proc:",)

_SECRET_EXACT: frozenset[str] = frozenset(
    {"secret_access", "secret", "secrets", "pii", "pii_secret", "credential", "credentials"}
)
_SECRET_PREFIXES: tuple[str, ...] = ("secret:",)


@dataclass(frozen=True)
class EffectViolation:
    """Single algebraic effect violation detected during static analysis."""

    code: str
    node_path: str
    inferred_effects: tuple[str, ...]
    allowed_effects: tuple[str, ...]
    escalated_effects: tuple[str, ...]
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "node_path": self.node_path,
            "inferred_effects": list(self.inferred_effects),
            "allowed_effects": list(self.allowed_effects),
            "escalated_effects": list(self.escalated_effects),
            "message": self.message,
        }


@dataclass(frozen=True)
class EffectCheckResult:
    """Result of static algebraic effect-row inference and subtyping check."""

    ok: bool
    inferred_effects: tuple[str, ...]
    declared_effects: tuple[str, ...] | None
    allowed_effects: tuple[str, ...]
    node_effects: dict[str, tuple[str, ...]]
    violations: tuple[EffectViolation, ...]
    elapsed_ms: float
    policy_verdict: CapabilityPolicyVerdict | None = None
    org_admission_decision: OrgAdmissionDecision | None = None
    capability_effect_report: CapabilityEffectReport | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "inferred_effects": list(self.inferred_effects),
            "declared_effects": (
                list(self.declared_effects) if self.declared_effects is not None else None
            ),
            "allowed_effects": list(self.allowed_effects),
            "node_effects": {k: list(v) for k, v in self.node_effects.items()},
            "violations": [v.to_dict() for v in self.violations],
            "elapsed_ms": self.elapsed_ms,
        }
        if self.policy_verdict is not None:
            payload["policy_verdict"] = self.policy_verdict.to_dict()
        if self.org_admission_decision is not None:
            payload["org_admission_decision"] = self.org_admission_decision.to_dict()
        if self.capability_effect_report is not None:
            payload["capability_effect_report"] = self.capability_effect_report.to_dict()
        return payload


def _sorted_effects(effects: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(effects))


def _is_explicit_lattice_tag(tag: str) -> bool:
    """Return True if *tag* is an explicit canonical/domain lattice token (not descriptive metadata)."""
    if not isinstance(tag, str):
        return False
    norm = tag.strip().lower()
    if not norm:
        return False
    if norm in _LATTICE_READ_ONLY_EXACT or norm.startswith(_LATTICE_READ_ONLY_PREFIXES):
        return True
    if norm in _FS_WRITE_EXACT or norm.startswith(_FS_WRITE_PREFIXES):
        return True
    if norm in _NET_EXACT or norm.startswith(_NET_PREFIXES):
        return True
    if norm in _PROCESS_EXACT or norm.startswith(_PROCESS_PREFIXES):
        return True
    return norm in _SECRET_EXACT or norm.startswith(_SECRET_PREFIXES)


@functools.lru_cache(maxsize=512)
def normalize_effect_tag(tag: str) -> str | None:
    """Normalize a single effect tag into one of ``CANONICAL_EFFECTS`` or ``None``."""
    if not isinstance(tag, str):
        return None
    norm = tag.strip().lower()
    if not norm:
        return None
    if (
        norm in _LATTICE_READ_ONLY_EXACT
        or norm.startswith(_LATTICE_READ_ONLY_PREFIXES)
        or norm in _DESCRIPTIVE_READ_ONLY_EXACT
        or norm.startswith(_DESCRIPTIVE_READ_ONLY_PREFIXES)
    ):
        return "read_only"
    if norm in _FS_WRITE_EXACT or norm.startswith(_FS_WRITE_PREFIXES):
        return "fs_write"
    if norm in _NET_EXACT or norm.startswith(_NET_PREFIXES):
        return "net"
    if norm in _PROCESS_EXACT or norm.startswith(_PROCESS_PREFIXES):
        return "process"
    if norm in _SECRET_EXACT or norm.startswith(_SECRET_PREFIXES):
        return "secret_access"
    return None


def _iter_raw_tags(effects: Iterable[str] | str | None) -> list[str]:
    if effects is None:
        return []
    if isinstance(effects, str):
        return [effects]
    return [item for item in effects if isinstance(item, str)]


def normalize_effect_row(effects: Iterable[str] | str | None) -> frozenset[str]:
    """Normalize a string or iterable of effect tags into a canonical effect row."""
    mapped = [
        tag
        for raw in _iter_raw_tags(effects)
        if (tag := normalize_effect_tag(raw)) is not None
    ]
    return _core_normalize_effect_row(mapped)


def join_effects(*rows: Iterable[str]) -> frozenset[str]:
    """Lattice join over one or more effect rows."""
    normalized_rows = [normalize_effect_row(row) for row in rows if row is not None]
    return _core_join_effects(*normalized_rows)


def is_effect_subtype(inferred: Iterable[str], allowed: Iterable[str]) -> bool:
    """Return True iff *inferred* is a sound subtype of *allowed* in the effect lattice."""
    return _core_is_effect_subtype(
        normalize_effect_row(inferred),
        normalize_effect_row(allowed),
    )


def _escalated_effects(inferred: frozenset[str], allowed: frozenset[str]) -> tuple[str, ...]:
    return _sorted_effects((inferred - {"read_only"}) - allowed)


def _extract_raw_declared_tags(node: Mapping[str, Any]) -> list[str]:
    raw_val = node.get("effect_row")
    if raw_val is None:
        raw_val = node.get("effects")
    return _iter_raw_tags(raw_val)


def _extract_lattice_declared_row(
    node: Mapping[str, Any],
    *,
    path: str,
    strict_unknown_effects: bool,
    violations: list[EffectViolation],
) -> tuple[frozenset[str] | None, frozenset[str]]:
    """Inspect explicit ``effect_row``/``effects`` on *node*.

    Returns ``(lattice_declared_row_or_none, normalized_declared_for_union)``.
    ``lattice_declared_row_or_none`` is non-None only when at least one explicit
    canonical/domain lattice token is present (so descriptive metadata tags like
    ``parallel_race`` never restrict a node to ``read_only``).
    """
    raw_tags = _extract_raw_declared_tags(node)
    if not raw_tags:
        return None, frozenset()

    has_lattice_token = False
    recognized: set[str] = set()
    unknown: list[str] = []

    for tag in raw_tags:
        mapped = normalize_effect_tag(tag)
        if mapped is None:
            unknown.append(tag)
        else:
            recognized.add(mapped)
            if _is_explicit_lattice_tag(tag):
                has_lattice_token = True

    if strict_unknown_effects and unknown:
        violations.append(
            EffectViolation(
                code="UNKNOWN_EFFECT",
                node_path=path,
                inferred_effects=_sorted_effects(unknown),
                allowed_effects=_sorted_effects(CANONICAL_EFFECTS),
                escalated_effects=_sorted_effects(unknown),
                message=f"Unknown effect tag(s) at {path}: {', '.join(unknown)}",
            )
        )

    if not recognized:
        return None, frozenset()

    normalized = normalize_effect_row(recognized)
    return (normalized if has_lattice_token else None), normalized
