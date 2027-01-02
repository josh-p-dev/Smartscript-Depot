"""Pure-stdlib algebraic effect-lattice composition and least-privilege verifier."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
    EFFECT_ORDER,
    normalize_effect_row,
    order_effects,
)

__all__ = [
    "EFFECT_LATTICE_SCHEMA_VERSION",
    "EffectLatticePolicy",
    "EffectLatticeReceipt",
    "EffectStepEscalation",
    "compose_effect_join",
    "verify_effect_lattice_bounds",
    "verify_lattice_laws",
]

EFFECT_LATTICE_SCHEMA_VERSION = "effect_lattice.v1"

_EFFECT_RANK: dict[str, int] = {
    name: idx for idx, name in enumerate(EFFECT_ORDER)
}
_BOTTOM_EFFECT = "read_only"
_BOTTOM_SET: frozenset[str] = frozenset({_BOTTOM_EFFECT})
_STEP_PAIR_LEN = 2


def _sort_effect_names(names: Iterable[str]) -> tuple[str, ...]:
    """Sort effect names in canonical lattice order, then lexicographically."""
    return tuple(
        sorted(
            set(names),
            key=lambda name: (_EFFECT_RANK.get(name, len(EFFECT_ORDER)), name),
        )
    )


def _extract_raw_tags(effects: str | Iterable[str] | None) -> tuple[str, ...]:
    """Extract normalized lowercase tags without dropping ``read_only``."""
    if effects is None:
        return ()
    if isinstance(effects, str):
        raw_items: Iterable[str] = (effects,)
    elif isinstance(effects, bytes | bytearray):
        msg = "Effect specification must be str, Iterable[str], or None, not bytes"
        raise TypeError(msg)
    elif isinstance(effects, Iterable):
        raw_items = effects
    else:
        msg = f"Effect specification must be str, Iterable[str], or None, got {type(effects).__name__}"
        raise TypeError(msg)

    tags: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            msg = f"Effect tag must be str, got {type(item).__name__}"
            raise TypeError(msg)
        for part in item.split(","):
            tag = part.strip().lower()
            if not tag:
                continue
            if tag == "pure":
                tag = _BOTTOM_EFFECT
            tags.add(tag)
    return _sort_effect_names(tags)


def _collect_unknown_tags(tags: Iterable[str]) -> tuple[str, ...]:
    """Return sorted tags not present in ``CANONICAL_EFFECTS``."""
    return tuple(sorted({tag for tag in tags if tag not in CANONICAL_EFFECTS}))


def _is_lattice_le(left: frozenset[str], right: frozenset[str]) -> bool:
    """Return True iff ``left <= right`` in the effect join-semilattice."""
    if left == _BOTTOM_SET:
        return True
    return (left - _BOTTOM_SET) <= (right - _BOTTOM_SET)


def _parse_bool(value: Any, *, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    msg = f"Policy field {field_name!r} must be a bool"
    raise TypeError(msg)


def _parse_effect_tuple(
    value: Any,
    *,
    field_name: str,
    default_if_none: tuple[str, ...],
) -> tuple[str, ...]:
    if value is None:
        return default_if_none
    if isinstance(value, str | Iterable) and not isinstance(
        value, bytes | bytearray | Mapping
    ):
        return _extract_raw_tags(value)
    msg = f"Policy field {field_name!r} must be a string or iterable of strings"
    raise TypeError(msg)


@dataclass(frozen=True)
class EffectLatticePolicy:
    """Least-privilege upper-bound policy for composed effect rows."""

    policy_id: str = "default"
    max_allowed_effects: tuple[str, ...] = (_BOTTOM_EFFECT,)
    forbidden_effects: tuple[str, ...] = ()
    strict_canonical: bool = True
    require_monotonic_join: bool = True

    def allowed_set(self) -> frozenset[str]:
        """Return the canonical normalized ceiling minus explicit forbidden effects."""
        ceiling = normalize_effect_row(
            self.max_allowed_effects,
            strict=self.strict_canonical,
        )
        forbidden_tags = _extract_raw_tags(self.forbidden_effects)
        if self.strict_canonical:
            unknown_forbidden = _collect_unknown_tags(forbidden_tags)
            if unknown_forbidden:
                msg = f"Unknown forbidden effect tag(s): {', '.join(unknown_forbidden)}"
                raise ValueError(msg)
        return ceiling - set(forbidden_tags)

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy to a deterministic JSON-compatible dict."""
        return {
            "policy_id": self.policy_id,
            "max_allowed_effects": list(
                _sort_effect_names(_extract_raw_tags(self.max_allowed_effects))
                or (_BOTTOM_EFFECT,)
            ),
            "forbidden_effects": list(
                _sort_effect_names(_extract_raw_tags(self.forbidden_effects))
            ),
            "strict_canonical": self.strict_canonical,
            "require_monotonic_join": self.require_monotonic_join,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EffectLatticePolicy:
        """Construct an ``EffectLatticePolicy`` from a mapping, failing on bad types."""
        if not isinstance(data, Mapping):
            msg = f"Policy data must be a mapping, got {type(data).__name__}"
            raise TypeError(msg)

        policy_id = data.get("policy_id", "default")
        if not isinstance(policy_id, str) or not policy_id.strip():
            msg = "Policy field 'policy_id' must be a non-empty string"
            raise ValueError(msg)

        max_allowed = _parse_effect_tuple(
            data.get("max_allowed_effects"),
            field_name="max_allowed_effects",
            default_if_none=(_BOTTOM_EFFECT,),
        )
        if not max_allowed:
            max_allowed = (_BOTTOM_EFFECT,)

        forbidden = _parse_effect_tuple(
            data.get("forbidden_effects"),
            field_name="forbidden_effects",
            default_if_none=(),
        )
        strict_canonical = _parse_bool(
            data.get("strict_canonical", True),
            field_name="strict_canonical",
        )
        require_monotonic_join = _parse_bool(
            data.get("require_monotonic_join", True),
            field_name="require_monotonic_join",
        )

        return cls(
            policy_id=policy_id.strip(),
            max_allowed_effects=max_allowed,
            forbidden_effects=forbidden,
            strict_canonical=strict_canonical,
            require_monotonic_join=require_monotonic_join,
        )


@dataclass(frozen=True)
class EffectStepEscalation:
    """Step-level violation record when a step escalates above policy bounds."""

    step_id: str
    step_index: int
    step_effects: tuple[str, ...]
    joined_effects: tuple[str, ...]
    escalated_effects: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize violation metadata to a JSON-compatible dict."""
        return {
            "step_id": self.step_id,
            "step_index": self.step_index,
            "step_effects": list(self.step_effects),
            "joined_effects": list(self.joined_effects),
            "escalated_effects": list(self.escalated_effects),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class EffectLatticeReceipt:
    """Deterministic verification receipt for an effect-lattice bounds check."""

    within_bounds: bool
    policy_id: str
    allowed_ceiling: tuple[str, ...]
    composed_effects: tuple[str, ...]
    escalated_effects: tuple[str, ...]
    unknown_effects: tuple[str, ...]
    step_violations: tuple[EffectStepEscalation, ...]
    lattice_laws_verified: bool
    receipt_digest_sha384: str
    reason: str
    reasons: tuple[str, ...]
    verified_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dict."""
        return {
            "schema_version": EFFECT_LATTICE_SCHEMA_VERSION,
            "within_bounds": self.within_bounds,
            "policy_id": self.policy_id,
            "allowed_ceiling": list(self.allowed_ceiling),
            "composed_effects": list(self.composed_effects),
            "escalated_effects": list(self.escalated_effects),
            "unknown_effects": list(self.unknown_effects),
            "step_violations": [v.to_dict() for v in self.step_violations],
            "lattice_laws_verified": self.lattice_laws_verified,
            "receipt_digest_sha384": self.receipt_digest_sha384,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "verified_utc": self.verified_utc,
        }


def compose_effect_join(
    *effect_sets: str | Iterable[str] | None,
    strict: bool = True,
) -> tuple[str, ...]:
    """Compute the canonical ordered lattice join across all effect inputs.

    When ``strict=True``, raises ``ValueError`` for any tag not in ``CANONICAL_EFFECTS``.
    ``"read_only"`` acts as the bottom element (``read_only ⊔ x = x``).
    """
    combined: set[str] = set()
    for effect_set in effect_sets:
        raw_tags = _extract_raw_tags(effect_set)
        if strict:
            unknown = _collect_unknown_tags(raw_tags)
            if unknown:
                msg = f"Unknown effect row tag(s): {', '.join(unknown)}"
                raise ValueError(msg)
        combined.update(normalize_effect_row(raw_tags, strict=strict))

    if not combined:
        return (_BOTTOM_EFFECT,)

    if len(combined) > 1 and _BOTTOM_EFFECT in combined:
        combined.discard(_BOTTOM_EFFECT)

    return order_effects(combined)


def verify_lattice_laws(
    effect_sets: Sequence[str | Iterable[str] | None],
    *,
    strict: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Verify join-semilattice laws over the given effect operands.

    Checks idempotence, bottom identity (``read_only``), commutativity,
    associativity, and monotonicity. Returns ``(passed, violations)``.
    """
    if isinstance(effect_sets, str | bytes | bytearray) or not isinstance(
        effect_sets, Sequence
    ):
        return (False, ("INVALID_EFFECT_SEQUENCE",))

    operands: list[tuple[str, ...]] = []
    for idx, effect_set in enumerate(effect_sets):
        try:
            operands.append(compose_effect_join(effect_set, strict=strict))
        except (TypeError, ValueError) as exc:
            return (False, (f"INVALID_OPERAND[{idx}]:{exc}",))

    violations: list[str] = []

    for idx, op in enumerate(operands):
        op_set = frozenset(op)
        if compose_effect_join(op, op, strict=strict) != op:
            violations.append(f"IDEMPOTENCE_VIOLATION[{idx}]")
        if compose_effect_join(_BOTTOM_EFFECT, op, strict=strict) != op:
            violations.append(f"BOTTOM_IDENTITY_VIOLATION[{idx}]")
        if compose_effect_join(op, _BOTTOM_EFFECT, strict=strict) != op:
            violations.append(f"BOTTOM_RIGHT_IDENTITY_VIOLATION[{idx}]")
        for jdx, other in enumerate(operands):
            ab = compose_effect_join(op, other, strict=strict)
            ba = compose_effect_join(other, op, strict=strict)
            if ab != ba:
                violations.append(f"COMMUTATIVITY_VIOLATION[{idx},{jdx}]")
            ab_set = frozenset(ab)
            other_set = frozenset(other)
            if not _is_lattice_le(op_set, ab_set) or not _is_lattice_le(
                other_set, ab_set
            ):
                violations.append(f"MONOTONICITY_VIOLATION[{idx},{jdx}]")
            for kdx, third in enumerate(operands):
                lhs = compose_effect_join(ab, third, strict=strict)
                rhs = compose_effect_join(
                    op,
                    compose_effect_join(other, third, strict=strict),
                    strict=strict,
                )
                if lhs != rhs:
                    violations.append(f"ASSOCIATIVITY_VIOLATION[{idx},{jdx},{kdx}]")

    return (len(violations) == 0, tuple(violations))


def _compute_receipt_digest(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-384 hex digest of canonical JSON payload."""
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


def _coerce_policy(
    policy: EffectLatticePolicy | Mapping[str, Any],
) -> tuple[EffectLatticePolicy | None, tuple[str, ...], str | None]:
    """Validate and coerce policy input, returning ``(policy, unknown_tags, error)``."""
    try:
        resolved = (
            policy
            if isinstance(policy, EffectLatticePolicy)
            else EffectLatticePolicy.from_dict(policy)
        )
    except (TypeError, ValueError):
        return (None, (), "INVALID_POLICY")

    if not isinstance(resolved.policy_id, str) or not resolved.policy_id.strip():
        return (None, (), "INVALID_POLICY")
    if not isinstance(resolved.strict_canonical, bool) or not isinstance(
        resolved.require_monotonic_join, bool
    ):
        return (None, (), "INVALID_POLICY")

    try:
        ceiling_tags = _extract_raw_tags(resolved.max_allowed_effects)
        forbidden_tags = _extract_raw_tags(resolved.forbidden_effects)
    except (TypeError, ValueError):
        return (None, (), "INVALID_POLICY")

    if resolved.strict_canonical:
        unknown = _collect_unknown_tags((*ceiling_tags, *forbidden_tags))
        if unknown:
            return (resolved, unknown, "UNKNOWN_EFFECT_TAG")

    return (resolved, (), None)


def _unpack_step(
    step: Mapping[str, Any] | tuple[str, str | Iterable[str] | None] | str | Iterable[str] | None,
    index: int,
) -> tuple[str, str | Iterable[str] | None, str | None]:
    """Extract ``(step_id, raw_effects, error_code)`` from a flexible step descriptor."""
    default_id = f"step_{index}"
    if isinstance(step, Mapping):
        raw_id = step.get("step_id", default_id)
        if not isinstance(raw_id, str) or not raw_id.strip():
            return (default_id, None, "MALFORMED_STEP")
        if "effects" not in step:
            return (raw_id.strip(), None, "MALFORMED_STEP")
        return (raw_id.strip(), step["effects"], None)

    if isinstance(step, tuple) and len(step) == _STEP_PAIR_LEN and isinstance(step[0], str):
        step_id = step[0].strip() or default_id
        effects_val = step[1]
        if effects_val is None or (
            isinstance(effects_val, str | Iterable)
            and not isinstance(effects_val, bytes | bytearray | Mapping)
        ):
            return (step_id, effects_val, None)
        return (step_id, None, "MALFORMED_STEP")

    if step is None or (
        isinstance(step, str | Iterable)
        and not isinstance(step, bytes | bytearray | Mapping)
    ):
        return (default_id, step, None)

    return (default_id, None, "MALFORMED_STEP")


def _build_receipt(
    *,
    within_bounds: bool,
    policy_id: str,
    policy_payload: Mapping[str, Any],
    step_digest_entries: Sequence[Mapping[str, Any]],
    allowed_ceiling: tuple[str, ...],
    composed_effects: tuple[str, ...],
    escalated_effects: tuple[str, ...],
    unknown_effects: tuple[str, ...],
    step_violations: tuple[EffectStepEscalation, ...],
    lattice_laws_verified: bool,
    reasons: Sequence[str],
) -> EffectLatticeReceipt:
    reason_tuple = tuple(dict.fromkeys(reasons))
    primary_reason = "OK" if within_bounds else (reason_tuple[0] if reason_tuple else "LATTICE_POLICY_VIOLATION")
    digest_payload: dict[str, Any] = {
        "schema_version": EFFECT_LATTICE_SCHEMA_VERSION,
        "policy": dict(policy_payload),
        "steps": list(step_digest_entries),
        "within_bounds": within_bounds,
        "allowed_ceiling": list(allowed_ceiling),
        "composed_effects": list(composed_effects),
        "escalated_effects": list(escalated_effects),
        "unknown_effects": list(unknown_effects),
        "step_violations": [v.to_dict() for v in step_violations],
        "lattice_laws_verified": lattice_laws_verified,
        "reason": primary_reason,
        "reasons": list(reason_tuple),
    }
    return EffectLatticeReceipt(
        within_bounds=within_bounds,
        policy_id=policy_id,
        allowed_ceiling=allowed_ceiling,
        composed_effects=composed_effects,
        escalated_effects=escalated_effects,
        unknown_effects=unknown_effects,
        step_violations=step_violations,
        lattice_laws_verified=lattice_laws_verified,
        receipt_digest_sha384=_compute_receipt_digest(digest_payload),
        reason=primary_reason,
        reasons=reason_tuple,
        verified_utc=datetime.now(UTC).isoformat(),
    )


def _evaluate_step(
    *,
    step_id: str,
    step_index: int,
    raw_effects: str | Iterable[str] | None,
    strict_canonical: bool,
    require_monotonic_join: bool,
    allowed: frozenset[str],
    forbidden: frozenset[str],
    cumulative: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...], list[str], list[str], EffectStepEscalation | None, list[str]]:
    """Evaluate one unpacked step against the running join and policy bounds."""
    raw_tags = _extract_raw_tags(raw_effects)
    unknown = list(_collect_unknown_tags(raw_tags)) if strict_canonical else []
    if unknown:
        return (
            raw_tags,
            cumulative,
            [],
            unknown,
            EffectStepEscalation(
                step_id=step_id,
                step_index=step_index,
                step_effects=raw_tags,
                joined_effects=cumulative,
                escalated_effects=(),
                reason="UNKNOWN_EFFECT_TAG",
            ),
            ["UNKNOWN_EFFECT_TAG"],
        )

    step_canonical = compose_effect_join(raw_tags, strict=strict_canonical)
    prev_set = frozenset(cumulative)
    next_join = compose_effect_join(cumulative, step_canonical, strict=strict_canonical)
    next_set = frozenset(next_join)
    step_set = frozenset(step_canonical)

    step_reasons: list[str] = []
    if require_monotonic_join and (
        not _is_lattice_le(prev_set, next_set)
        or not _is_lattice_le(step_set, next_set)
    ):
        step_reasons.append("MONOTONICITY_VIOLATION")

    forbidden_hits = step_set & forbidden
    step_non_bottom = step_set - _BOTTOM_SET
    over_ceiling = step_non_bottom - allowed
    if _BOTTOM_EFFECT in forbidden and _BOTTOM_EFFECT in step_set:
        forbidden_hits = forbidden_hits | _BOTTOM_SET

    step_escalated = _sort_effect_names(forbidden_hits | over_ceiling)
    if forbidden_hits:
        step_reasons.append("FORBIDDEN_EFFECT_ESCALATION")
    if over_ceiling:
        step_reasons.append("LATTICE_UPPER_BOUND_BREACH")

    violation: EffectStepEscalation | None = None
    if step_reasons:
        violation = EffectStepEscalation(
            step_id=step_id,
            step_index=step_index,
            step_effects=step_canonical,
            joined_effects=next_join,
            escalated_effects=step_escalated,
            reason=step_reasons[0],
        )

    return (
        step_canonical,
        next_join,
        list(step_escalated),
        unknown,
        violation,
        step_reasons,
    )


def verify_effect_lattice_bounds(
    steps: Sequence[
        Mapping[str, Any]
        | tuple[str, str | Iterable[str] | None]
        | str
        | Iterable[str]
        | None
    ],
    policy: EffectLatticePolicy | Mapping[str, Any],
) -> EffectLatticeReceipt:
    """Verify composed workflow step effects against an ``EffectLatticePolicy``.

    Fails closed on malformed policy or steps, unknown tags (when
    ``strict_canonical=True``), forbidden effect escalations, upper-bound
    breaches, and algebraic lattice law violations.
    """
    resolved_policy, policy_unknown, policy_err = _coerce_policy(policy)
    if resolved_policy is None:
        return _build_receipt(
            within_bounds=False,
            policy_id="invalid",
            policy_payload={"error": policy_err or "INVALID_POLICY"},
            step_digest_entries=(),
            allowed_ceiling=(),
            composed_effects=(_BOTTOM_EFFECT,),
            escalated_effects=(),
            unknown_effects=policy_unknown,
            step_violations=(),
            lattice_laws_verified=False,
            reasons=[policy_err or "INVALID_POLICY"],
        )

    policy_payload = resolved_policy.to_dict()
    if policy_err is not None:
        return _build_receipt(
            within_bounds=False,
            policy_id=resolved_policy.policy_id,
            policy_payload=policy_payload,
            step_digest_entries=(),
            allowed_ceiling=(),
            composed_effects=(_BOTTOM_EFFECT,),
            escalated_effects=(),
            unknown_effects=policy_unknown,
            step_violations=(),
            lattice_laws_verified=False,
            reasons=[policy_err],
        )

    if isinstance(steps, str | bytes | bytearray | Mapping) or not isinstance(
        steps, Sequence
    ):
        return _build_receipt(
            within_bounds=False,
            policy_id=resolved_policy.policy_id,
            policy_payload=policy_payload,
            step_digest_entries=(),
            allowed_ceiling=_sort_effect_names(resolved_policy.allowed_set()),
            composed_effects=(_BOTTOM_EFFECT,),
            escalated_effects=(),
            unknown_effects=(),
            step_violations=(),
            lattice_laws_verified=False,
            reasons=["MALFORMED_STEP"],
        )

    allowed = resolved_policy.allowed_set()
    forbidden = frozenset(_extract_raw_tags(resolved_policy.forbidden_effects))
    allowed_ceiling = _sort_effect_names(allowed)

    cumulative: tuple[str, ...] = (_BOTTOM_EFFECT,)
    normalized_operands: list[tuple[str, ...]] = []
    all_escalated: set[str] = set()
    all_unknown: set[str] = set()
    step_violations: list[EffectStepEscalation] = []
    reasons: list[str] = []
    step_digest_entries: list[dict[str, Any]] = []

    for idx, step in enumerate(steps):
        step_id, raw_effects, unpack_err = _unpack_step(step, idx)
        if unpack_err is not None:
            reasons.append(unpack_err)
            step_violations.append(
                EffectStepEscalation(
                    step_id=step_id,
                    step_index=idx,
                    step_effects=(),
                    joined_effects=cumulative,
                    escalated_effects=(),
                    reason=unpack_err,
                )
            )
            step_digest_entries.append(
                {"step_id": step_id, "step_index": idx, "error": unpack_err}
            )
            continue

        try:
            (
                step_effects,
                next_join,
                escalated,
                unknown,
                violation,
                step_reasons,
            ) = _evaluate_step(
                step_id=step_id,
                step_index=idx,
                raw_effects=raw_effects,
                strict_canonical=resolved_policy.strict_canonical,
                require_monotonic_join=resolved_policy.require_monotonic_join,
                allowed=allowed,
                forbidden=forbidden,
                cumulative=cumulative,
            )
        except (TypeError, ValueError):
            reasons.append("MALFORMED_STEP")
            step_violations.append(
                EffectStepEscalation(
                    step_id=step_id,
                    step_index=idx,
                    step_effects=(),
                    joined_effects=cumulative,
                    escalated_effects=(),
                    reason="MALFORMED_STEP",
                )
            )
            step_digest_entries.append(
                {"step_id": step_id, "step_index": idx, "error": "MALFORMED_STEP"}
            )
            continue

        step_digest_entries.append(
            {"step_id": step_id, "step_index": idx, "effects": list(step_effects)}
        )
        all_unknown.update(unknown)
        all_escalated.update(escalated)
        reasons.extend(step_reasons)
        if violation is not None:
            step_violations.append(violation)
        if not unknown:
            normalized_operands.append(step_effects)
            cumulative = next_join

    laws_ok, law_violations = verify_lattice_laws(
        normalized_operands,
        strict=resolved_policy.strict_canonical,
    )
    if not laws_ok:
        reasons.extend(law_violations)

    within_bounds = (
        laws_ok
        and not all_unknown
        and not all_escalated
        and not step_violations
        and not reasons
    )

    return _build_receipt(
        within_bounds=within_bounds,
        policy_id=resolved_policy.policy_id,
        policy_payload=policy_payload,
        step_digest_entries=step_digest_entries,
        allowed_ceiling=allowed_ceiling,
        composed_effects=cumulative,
        escalated_effects=_sort_effect_names(all_escalated),
        unknown_effects=tuple(sorted(all_unknown)),
        step_violations=tuple(step_violations),
        lattice_laws_verified=laws_ok,
        reasons=reasons,
    )
