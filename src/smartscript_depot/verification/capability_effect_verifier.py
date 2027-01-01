"""Strict fail-closed capability-effect verifier for SmartScript steps.

Pure Python 3.11+ stdlib implementation verifying that every step's declared
effects are known canonical/alias tokens and form a strict subset of the pack's
authorized capability policy.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.effects import CANONICAL_EFFECTS

__all__ = [
    "CANONICAL_CAPABILITY_EFFECTS",
    "KNOWN_CAPABILITY_EFFECTS",
    "CapabilityEffectReport",
    "StepEffectSpec",
    "StepEffectViolation",
    "verify_capability_effects",
]

CANONICAL_CAPABILITY_EFFECTS: frozenset[str] = frozenset(CANONICAL_EFFECTS)

_CAPABILITY_EFFECT_ALIASES: dict[str, str] = {
    "read_only": "read_only",
    "pure": "read_only",
    "read": "read_only",
    "fs_write": "fs_write",
    "write": "fs_write",
    "net": "net",
    "network": "net",
    "http": "net",
    "https": "net",
    "process": "process",
    "subprocess": "process",
    "exec": "process",
    "shell": "process",
    "secret_access": "secret_access",
    "secret": "secret_access",
    "secrets": "secret_access",
}

KNOWN_CAPABILITY_EFFECTS: frozenset[str] = frozenset(_CAPABILITY_EFFECT_ALIASES)


@dataclass(frozen=True)
class StepEffectSpec:
    """Declared capability-effect specification for a single step."""

    step_id: str
    declared_effects: tuple[str, ...] = ()
    description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "declared_effects": list(self.declared_effects),
            "description": self.description,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class StepEffectViolation:
    """Single step-level capability-effect verification failure."""

    step_id: str
    unauthorized_effects: tuple[str, ...]
    unknown_effects: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "unauthorized_effects": list(self.unauthorized_effects),
            "unknown_effects": list(self.unknown_effects),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class CapabilityEffectReport:
    """Aggregated fail-closed report produced by ``verify_capability_effects``."""

    authorized: bool
    pack_policy_effects: tuple[str, ...]
    checked_steps: int
    violations: tuple[StepEffectViolation, ...]
    offending_step_ids: tuple[str, ...]
    unauthorized_effects: tuple[str, ...]
    unknown_effects: tuple[str, ...]
    verified_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "authorized": self.authorized,
            "pack_policy_effects": list(self.pack_policy_effects),
            "checked_steps": self.checked_steps,
            "violations": [violation.to_dict() for violation in self.violations],
            "offending_step_ids": list(self.offending_step_ids),
            "unauthorized_effects": list(self.unauthorized_effects),
            "unknown_effects": list(self.unknown_effects),
            "verified_at": self.verified_at,
        }


def _classify_effect_token(raw: Any) -> tuple[str | None, str]:
    """Return ``(canonical_effect_or_none, preserved_token)`` for a single entry."""
    if not isinstance(raw, str):
        return None, repr(raw)
    token = raw.strip()
    if not token:
        return None, "<empty>"
    canonical = _CAPABILITY_EFFECT_ALIASES.get(token.lower())
    return canonical, token


def _coerce_effect_items(raw: Any) -> list[Any]:
    """Normalize a raw effects field without iterating characters of a string."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, Iterable):
        return list(raw)
    return [raw]


def _extract_step_fields(
    step: StepEffectSpec | Mapping[str, Any],
    idx: int,
) -> tuple[str, list[Any]]:
    if isinstance(step, StepEffectSpec):
        return step.step_id, list(step.declared_effects)
    raw_id = step.get("id")
    if raw_id is None or (isinstance(raw_id, str) and not raw_id.strip()):
        raw_id = step.get("step_id")
    step_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else f"step_{idx}"
    raw_effects = step.get("declared_effects")
    if raw_effects is None:
        raw_effects = step.get("effect_row")
    if raw_effects is None:
        raw_effects = step.get("effects")
    return step_id, _coerce_effect_items(raw_effects)


def _parse_policy_effects(
    allowed_capabilities: Iterable[str],
) -> tuple[frozenset[str], tuple[str, ...], list[str]]:
    allowed_canonical: set[str] = set()
    policy_unknown: list[str] = []
    for raw in _coerce_effect_items(allowed_capabilities):
        canonical, token = _classify_effect_token(raw)
        if canonical is None:
            policy_unknown.append(token)
        else:
            allowed_canonical.add(canonical)
    return frozenset(allowed_canonical), tuple(sorted(allowed_canonical)), policy_unknown


def _format_violation_reason(
    step_id: str,
    unauthorized: tuple[str, ...],
    unknown: tuple[str, ...],
) -> str:
    parts: list[str] = []
    if unauthorized:
        parts.append(f"unauthorized effect(s): {', '.join(unauthorized)}")
    if unknown:
        parts.append(f"unknown effect(s): {', '.join(unknown)}")
    return f"Step '{step_id}' failed capability verification: {'; '.join(parts)}"


def _check_single_step(
    step_id: str,
    raw_effects: list[Any],
    allowed_canonical: frozenset[str],
) -> StepEffectViolation | None:
    unauthorized: list[str] = []
    unknown: list[str] = []
    for raw in raw_effects:
        canonical, token = _classify_effect_token(raw)
        if canonical is None:
            unknown.append(token)
        elif canonical not in allowed_canonical:
            unauthorized.append(token)
    if not unauthorized and not unknown:
        return None
    unauth_tuple = tuple(dict.fromkeys(unauthorized))
    unknown_tuple = tuple(dict.fromkeys(unknown))
    return StepEffectViolation(
        step_id=step_id,
        unauthorized_effects=unauth_tuple,
        unknown_effects=unknown_tuple,
        reason=_format_violation_reason(step_id, unauth_tuple, unknown_tuple),
    )


def verify_capability_effects(
    steps: Iterable[StepEffectSpec | Mapping[str, Any]],
    allowed_capabilities: Iterable[str],
) -> CapabilityEffectReport:
    """Strictly verify that every step's declared effects are known and authorized."""
    allowed_canonical, pack_policy_effects, policy_unknown = _parse_policy_effects(
        allowed_capabilities
    )

    step_list = list(steps)
    violations: list[StepEffectViolation] = []
    for idx, step in enumerate(step_list):
        step_id, raw_effects = _extract_step_fields(step, idx)
        violation = _check_single_step(step_id, raw_effects, allowed_canonical)
        if violation is not None:
            violations.append(violation)

    offending_step_ids = tuple(dict.fromkeys(v.step_id for v in violations))
    all_unauthorized = tuple(
        sorted({eff for v in violations for eff in v.unauthorized_effects})
    )
    all_unknown = tuple(
        sorted({*policy_unknown, *(eff for v in violations for eff in v.unknown_effects)})
    )
    authorized = not violations and not policy_unknown

    return CapabilityEffectReport(
        authorized=authorized,
        pack_policy_effects=pack_policy_effects,
        checked_steps=len(step_list),
        violations=tuple(violations),
        offending_step_ids=offending_step_ids,
        unauthorized_effects=all_unauthorized,
        unknown_effects=all_unknown,
        verified_at=datetime.now(UTC).isoformat(),
    )
