"""Canonical effect-row lattice and normalization helpers."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from smartscript_depot.core.effect_lattice_verifier import (
        EffectLatticePolicy,
        EffectLatticeReceipt,
        EffectStepEscalation,
        compose_effect_join,
        verify_effect_lattice_bounds,
        verify_lattice_laws,
    )

__all__ = [
    "CANONICAL_EFFECTS",
    "EFFECT_ORDER",
    "SIDE_EFFECT_ROWS",
    "VALID_EFFECT_ROWS",
    "EffectLatticePolicy",
    "EffectLatticeReceipt",
    "EffectRow",
    "EffectStepEscalation",
    "compose_effect_join",
    "is_effect_subtype",
    "is_pure_read_only",
    "join_effects",
    "normalize_effect_row",
    "order_effects",
    "verify_effect_lattice_bounds",
    "verify_lattice_laws",
]

CANONICAL_EFFECTS: frozenset[str] = frozenset(
    {"read_only", "fs_write", "net", "process", "secret_access"}
)
VALID_EFFECT_ROWS: frozenset[str] = CANONICAL_EFFECTS
SIDE_EFFECT_ROWS: frozenset[str] = frozenset(
    {"fs_write", "net", "process", "secret_access"}
)
EFFECT_ORDER: tuple[str, ...] = (
    "read_only",
    "fs_write",
    "net",
    "process",
    "secret_access",
)
EffectRow = Literal["read_only", "fs_write", "net", "process", "secret_access"]

_EFFECT_RANK: dict[str, int] = {
    name: idx for idx, name in enumerate(EFFECT_ORDER)
}


def normalize_effect_row(
    effects: str | Iterable[str] | None,
    *,
    strict: bool = False,
) -> frozenset[str]:
    """Normalize an effect-row specification into a canonical frozenset.

    - Accepts ``None``, a single or comma-separated string, or an iterable of strings.
    - Maps ``"pure"`` to ``"read_only"``.
    - If ``strict=True``, raises ``ValueError`` for any token not in ``CANONICAL_EFFECTS``.
    - Empty input normalizes to ``frozenset({"read_only"})``.
    - ``"read_only"`` is the bottom element and is dropped when any other effect is present.
    """
    if effects is None:
        return frozenset({"read_only"})

    raw_items: Iterable[str] = (effects,) if isinstance(effects, str) else effects
    tags: set[str] = set()
    for item in raw_items:
        for part in item.split(","):
            tag = part.strip().lower()
            if not tag:
                continue
            if tag == "pure":
                tag = "read_only"
            if strict and tag not in CANONICAL_EFFECTS:
                msg = f"Unknown effect row tag: {tag!r}"
                raise ValueError(msg)
            tags.add(tag)

    if not tags:
        return frozenset({"read_only"})

    if len(tags) > 1 and "read_only" in tags:
        tags.discard("read_only")

    return frozenset(tags)


def order_effects(effects: str | Iterable[str] | None) -> tuple[str, ...]:
    """Return normalized effects in deterministic canonical order."""
    normalized = normalize_effect_row(effects)
    return tuple(
        sorted(
            normalized,
            key=lambda name: (_EFFECT_RANK.get(name, len(EFFECT_ORDER)), name),
        )
    )


def is_pure_read_only(effects: str | Iterable[str] | None) -> bool:
    """Return True iff normalized effects contain no side effects and equal read_only."""
    normalized = normalize_effect_row(effects)
    return not (normalized & SIDE_EFFECT_ROWS) and normalized == frozenset(
        {"read_only"}
    )


def is_effect_subtype(
    actual: str | Iterable[str] | None,
    allowed: str | Iterable[str] | None,
) -> bool:
    """Return True iff ``actual`` is a subtype of ``allowed`` in the effect lattice."""
    norm_actual = normalize_effect_row(actual)
    if norm_actual == frozenset({"read_only"}):
        return True
    norm_allowed = normalize_effect_row(allowed)
    return (norm_actual - {"read_only"}) <= (norm_allowed - {"read_only"})


def join_effects(*effect_sets: str | Iterable[str] | None) -> frozenset[str]:
    """Compute the lattice join (least upper bound) across all effect inputs."""
    combined: set[str] = set()
    for effect_set in effect_sets:
        combined.update(normalize_effect_row(effect_set))

    if not combined:
        return frozenset({"read_only"})

    if len(combined) > 1 and "read_only" in combined:
        combined.discard("read_only")

    return frozenset(combined)


_LATTICE_VERIFIER_EXPORTS = frozenset(
    {
        "EffectLatticePolicy",
        "EffectLatticeReceipt",
        "EffectStepEscalation",
        "compose_effect_join",
        "verify_effect_lattice_bounds",
        "verify_lattice_laws",
    }
)


def __getattr__(name: str) -> Any:
    """Lazily re-export effect-lattice verifier symbols to avoid import cycles."""
    if name in _LATTICE_VERIFIER_EXPORTS:
        from smartscript_depot.core import (
            effect_lattice_verifier as _elv,
        )

        return getattr(_elv, name)
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
