"""Temporal constitution schema, validation, and sunset detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

MAX_BINDING_TTL_DAYS = 90

_HARDCODED_MODEL_RE = re.compile(
    r"(?:jev-\d+\.\d+(?:\.\d+)?|deepseek|gpt-|gemini-|claude-)",
    re.IGNORECASE,
)
_LATENCY_MS_RE = re.compile(r"\b\d+(?:\.\d+)?\s*ms\b", re.IGNORECASE)


class TemporalConstitutionError(ValueError):
    """Raised when a temporal constitution axiom, binding, or document is invalid."""


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_iso_utc(value: str, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise TemporalConstitutionError(f"{field_name} must be a non-empty ISO-8601 string")
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise TemporalConstitutionError(f"Invalid ISO-8601 timestamp for {field_name}: {value!r}") from exc
    return _normalize_utc(parsed)


def _require_non_empty(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise TemporalConstitutionError(f"{field_name} must be a non-empty string")


def _reject_volatile_literals(text: str, field_name: str) -> None:
    model_match = _HARDCODED_MODEL_RE.search(text)
    if model_match:
        raise TemporalConstitutionError(
            f"{field_name} contains hardcoded model slug {model_match.group(0)!r}"
        )
    latency_match = _LATENCY_MS_RE.search(text)
    if latency_match:
        raise TemporalConstitutionError(
            f"{field_name} contains hardcoded latency literal {latency_match.group(0)!r}"
        )


@dataclass(frozen=True)
class ConstitutionalAxiomV2:
    """Substrate-independent constitutional axiom."""

    axiom_id: str
    title: str
    statement: str
    armor_modes: tuple[str, ...] = ()

    def validate(self) -> None:
        """Validate that the axiom has no empty fields, model slugs, or latency literals."""
        _require_non_empty(self.axiom_id, "axiom_id")
        _require_non_empty(self.title, "title")
        _require_non_empty(self.statement, "statement")

        _reject_volatile_literals(self.axiom_id, "axiom_id")
        _reject_volatile_literals(self.title, "title")
        _reject_volatile_literals(self.statement, "statement")
        for idx, mode in enumerate(self.armor_modes):
            _require_non_empty(mode, f"armor_modes[{idx}]")
            _reject_volatile_literals(mode, f"armor_modes[{idx}]")


@dataclass(frozen=True)
class MechanismBindingV2:
    """Time-bounded binding linking a constitutional axiom to a substrate mechanism."""

    binding_id: str
    axiom_id: str
    mechanism: str
    assumed_substrate_constraints: tuple[str, ...]
    last_verified_substrate: str
    supersession_triggers: tuple[str, ...]
    reason: str
    expiry_utc: str
    live_fire_count: int = 0
    created_utc: str | None = None

    def validate(
        self,
        known_axiom_ids: set[str] | None = None,
        *,
        now_utc: datetime | None = None,
    ) -> None:
        """Validate required fields, axiom reference, ISO timestamps, and TTL cap."""
        _require_non_empty(self.binding_id, "binding_id")
        _require_non_empty(self.axiom_id, "axiom_id")
        _require_non_empty(self.mechanism, "mechanism")
        _require_non_empty(self.reason, "reason")
        _require_non_empty(self.expiry_utc, "expiry_utc")

        if known_axiom_ids is not None and self.axiom_id not in known_axiom_ids:
            raise TemporalConstitutionError(
                f"Binding {self.binding_id!r} references unknown axiom_id {self.axiom_id!r}"
            )
        if self.live_fire_count < 0:
            raise TemporalConstitutionError(
                f"Binding {self.binding_id!r} live_fire_count must be non-negative, got {self.live_fire_count!r}"
            )

        expiry_dt = _parse_iso_utc(self.expiry_utc, "expiry_utc")
        if self.created_utc is not None:
            ref_dt = _parse_iso_utc(self.created_utc, "created_utc")
        else:
            ref_dt = _normalize_utc(now_utc) if now_utc is not None else datetime.now(UTC)

        if expiry_dt <= ref_dt:
            raise TemporalConstitutionError(
                f"Binding {self.binding_id!r} expiry_utc must be after reference time"
            )
        if expiry_dt - ref_dt > timedelta(days=MAX_BINDING_TTL_DAYS):
            raise TemporalConstitutionError(
                f"Binding {self.binding_id!r} TTL exceeds {MAX_BINDING_TTL_DAYS} days"
            )


@dataclass
class TemporalConstitutionV2:
    """Versioned collection of axioms and time-bounded mechanism bindings."""

    version: str
    axioms: list[ConstitutionalAxiomV2]
    bindings: list[MechanismBindingV2]

    def validate(self, *, now_utc: datetime | None = None) -> None:
        """Validate all axioms, bindings, uniqueness invariants, and references."""
        _require_non_empty(self.version, "version")

        known_axiom_ids: set[str] = set()
        for axiom in self.axioms:
            axiom.validate()
            if axiom.axiom_id in known_axiom_ids:
                raise TemporalConstitutionError(f"Duplicate axiom_id: {axiom.axiom_id!r}")
            known_axiom_ids.add(axiom.axiom_id)

        seen_binding_ids: set[str] = set()
        seen_pairs: set[tuple[str, str]] = set()
        for binding in self.bindings:
            binding.validate(known_axiom_ids, now_utc=now_utc)
            if binding.binding_id in seen_binding_ids:
                raise TemporalConstitutionError(f"Duplicate binding_id: {binding.binding_id!r}")
            seen_binding_ids.add(binding.binding_id)

            pair = (binding.axiom_id, binding.mechanism)
            if pair in seen_pairs:
                raise TemporalConstitutionError(
                    f"Duplicate (axiom_id, mechanism) conflict for {pair!r}"
                )
            seen_pairs.add(pair)

    def detect_sunset_candidates(
        self,
        now_utc: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return expired bindings formatted as sunset candidates."""
        now = _normalize_utc(now_utc) if now_utc is not None else datetime.now(UTC)
        candidates: list[dict[str, Any]] = []
        for binding in self.bindings:
            expiry_dt = _parse_iso_utc(binding.expiry_utc, "expiry_utc")
            if expiry_dt <= now:
                candidates.append(
                    {
                        "status": "SUNSET_CANDIDATE",
                        "binding_id": binding.binding_id,
                        "axiom_id": binding.axiom_id,
                        "reason": "ZERO_FIRE_EXPIRED" if binding.live_fire_count == 0 else "EXPIRED",
                        "live_fire_count": binding.live_fire_count,
                        "expiry_utc": binding.expiry_utc,
                    }
                )
        return candidates


__all__ = [
    "MAX_BINDING_TTL_DAYS",
    "ConstitutionalAxiomV2",
    "MechanismBindingV2",
    "TemporalConstitutionError",
    "TemporalConstitutionV2",
]
