"""Strict Context Need / Slice / Grant contracts for SmartScript Depot.

Pure Python 3.11+ standard library implementation matching the
``Jif-Contracts.schema.json`` invariants with narrowing-only grant intersection.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

CONTEXT_NEED_KIND = "context.need.v1"
CONTEXT_SLICE_KIND = "context.slice.v1"

NEED_MODES: frozenset[str] = frozenset({"required", "optional", "forbidden"})
PROCESSING_MODES: frozenset[str] = frozenset({"local_only", "approved_destinations"})
SIGNAL_BASES: frozenset[str] = frozenset({"declared", "observed", "inferred"})
SLICE_STATUSES: frozenset[str] = frozenset(
    {"ready", "partial", "empty", "denied", "unavailable", "stale"}
)
EMPTY_SIGNAL_STATUSES: frozenset[str] = frozenset(
    {"empty", "denied", "unavailable", "stale"}
)
STOP_REASONS: frozenset[str] = frozenset(
    {"sufficient", "exhausted", "budget", "policy", "unavailable", "stale"}
)

_BUDGET_KEYS: frozenset[str] = frozenset(
    {"max_nodes", "max_depth", "max_model_calls", "max_tokens", "deadline_ms"}
)
_NEED_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "slot",
        "mode",
        "purpose",
        "decision",
        "scopes",
        "fields",
        "may_influence",
        "processing",
        "budget",
    }
)
_SIGNAL_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"field", "value", "basis", "source_ref", "as_of"}
)
_SIGNAL_ALLOWED_KEYS: frozenset[str] = _SIGNAL_REQUIRED_KEYS | {"qualifier"}
_SLICE_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "slot",
        "status",
        "signals",
        "may_influence",
        "processing",
        "revision",
        "stop_reason",
    }
)


class ContractValidationError(ValueError):
    """Raised when a context contract object violates schema invariants."""


def _require_dict(data: Any, name: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ContractValidationError(f"{name} must be a JSON object")
    return data


def _reject_unknown_keys(
    data: dict[str, Any],
    allowed: frozenset[str],
    name: str,
) -> None:
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ContractValidationError(f"{name} contains unknown keys: {unknown}")


def _require_keys(
    data: dict[str, Any],
    required: frozenset[str],
    name: str,
) -> None:
    missing = sorted(required - set(data.keys()))
    if missing:
        raise ContractValidationError(f"{name} is missing required keys: {missing}")


def _require_int(value: Any, name: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError(f"{name} must be an integer (not bool)")
    if value < minimum:
        raise ContractValidationError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_str(
    value: Any,
    name: str,
    *,
    min_len: int = 1,
    max_len: int | None = None,
) -> str:
    if not isinstance(value, str):
        raise ContractValidationError(f"{name} must be a string")
    length = len(value)
    if length < min_len:
        raise ContractValidationError(
            f"{name} must have length >= {min_len}, got {length}"
        )
    if max_len is not None and length > max_len:
        raise ContractValidationError(
            f"{name} must have length <= {max_len}, got {length}"
        )
    if min_len >= 1 and not value.strip():
        raise ContractValidationError(f"{name} must not be whitespace-only")
    return value


def _require_enum(value: Any, name: str, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ContractValidationError(
            f"{name} must be one of {sorted(allowed)}, got {value!r}"
        )
    return value


def _require_unique_str_tuple(
    value: Any,
    name: str,
    *,
    min_items: int,
    max_items: int,
    item_min_len: int = 1,
    item_max_len: int = 100,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ContractValidationError(f"{name} must be a list or tuple of strings")
    items = tuple(value)
    if len(items) < min_items or len(items) > max_items:
        raise ContractValidationError(
            f"{name} must have between {min_items} and {max_items} items, "
            f"got {len(items)}"
        )
    seen: set[str] = set()
    for idx, item in enumerate(items):
        s = _require_str(
            item,
            f"{name}[{idx}]",
            min_len=item_min_len,
            max_len=item_max_len,
        )
        if s in seen:
            raise ContractValidationError(f"{name} contains duplicate entry: {s!r}")
        seen.add(s)
    return items


def _parse_iso_datetime(value: str, name: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    if "T" not in normalized and "t" not in normalized and " " not in normalized:
        raise ContractValidationError(
            f"{name} must be a valid ISO-8601 date-time string, got {value!r}"
        )
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ContractValidationError(
            f"{name} must be a valid ISO-8601 date-time string, got {value!r}"
        ) from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _require_iso_datetime(
    value: Any,
    name: str,
    *,
    max_len: int = 50,
) -> str:
    s = _require_str(value, name, min_len=1, max_len=max_len)
    _parse_iso_datetime(s, name)
    return s


def _require_signal_value(value: Any, name: str) -> str | int | float | bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ContractValidationError(f"{name} float value must be finite")
        return value
    if isinstance(value, str):
        return _require_str(value, name, min_len=1, max_len=320)
    raise ContractValidationError(
        f"{name} must be str, int, float, or bool, got {type(value).__name__}"
    )


def _validate_frozenset_of_str(value: Any, name: str) -> frozenset[str]:
    if not isinstance(value, frozenset):
        raise ContractValidationError(f"{name} must be a frozenset of strings")
    for item in value:
        _require_str(item, f"{name}[]", min_len=1)
    return value


@dataclass(frozen=True)
class ContextBudget:
    """Resource bounds for a single context retrieval descent."""

    max_nodes: int
    max_depth: int
    max_model_calls: int
    max_tokens: int
    deadline_ms: int

    def __post_init__(self) -> None:
        _require_int(self.max_nodes, "ContextBudget.max_nodes", minimum=1)
        _require_int(self.max_depth, "ContextBudget.max_depth", minimum=0)
        _require_int(self.max_model_calls, "ContextBudget.max_model_calls", minimum=0)
        _require_int(self.max_tokens, "ContextBudget.max_tokens", minimum=1)
        _require_int(self.deadline_ms, "ContextBudget.deadline_ms", minimum=1)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextBudget:
        obj = _require_dict(data, "ContextBudget")
        _reject_unknown_keys(obj, _BUDGET_KEYS, "ContextBudget")
        _require_keys(obj, _BUDGET_KEYS, "ContextBudget")
        return cls(
            max_nodes=obj["max_nodes"],
            max_depth=obj["max_depth"],
            max_model_calls=obj["max_model_calls"],
            max_tokens=obj["max_tokens"],
            deadline_ms=obj["deadline_ms"],
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "max_nodes": self.max_nodes,
            "max_depth": self.max_depth,
            "max_model_calls": self.max_model_calls,
            "max_tokens": self.max_tokens,
            "deadline_ms": self.deadline_ms,
        }


@dataclass(frozen=True)
class ContextNeed:
    """Validated request describing what context an app slot needs."""

    slot: str
    mode: str
    purpose: str
    decision: str
    scopes: tuple[str, ...]
    fields: tuple[str, ...]
    may_influence: tuple[str, ...]
    processing: str
    budget: ContextBudget
    kind: str = CONTEXT_NEED_KIND

    def __post_init__(self) -> None:
        if self.kind != CONTEXT_NEED_KIND:
            raise ContractValidationError(
                f"ContextNeed.kind must equal {CONTEXT_NEED_KIND!r}, got {self.kind!r}"
            )
        _require_str(self.slot, "ContextNeed.slot", min_len=1, max_len=80)
        _require_enum(self.mode, "ContextNeed.mode", NEED_MODES)
        _require_str(self.purpose, "ContextNeed.purpose", min_len=1, max_len=140)
        _require_str(self.decision, "ContextNeed.decision", min_len=1, max_len=420)
        _require_unique_str_tuple(
            self.scopes,
            "ContextNeed.scopes",
            min_items=1,
            max_items=20,
            item_min_len=1,
            item_max_len=100,
        )
        _require_unique_str_tuple(
            self.fields,
            "ContextNeed.fields",
            min_items=1,
            max_items=20,
            item_min_len=1,
            item_max_len=100,
        )
        _require_unique_str_tuple(
            self.may_influence,
            "ContextNeed.may_influence",
            min_items=1,
            max_items=12,
            item_min_len=1,
            item_max_len=100,
        )
        _require_enum(self.processing, "ContextNeed.processing", PROCESSING_MODES)
        if not isinstance(self.budget, ContextBudget):
            raise ContractValidationError(
                "ContextNeed.budget must be a ContextBudget instance"
            )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextNeed:
        obj = _require_dict(data, "ContextNeed")
        _reject_unknown_keys(obj, _NEED_KEYS, "ContextNeed")
        _require_keys(obj, _NEED_KEYS, "ContextNeed")
        scopes = _require_unique_str_tuple(
            obj["scopes"],
            "ContextNeed.scopes",
            min_items=1,
            max_items=20,
            item_min_len=1,
            item_max_len=100,
        )
        fields = _require_unique_str_tuple(
            obj["fields"],
            "ContextNeed.fields",
            min_items=1,
            max_items=20,
            item_min_len=1,
            item_max_len=100,
        )
        may_influence = _require_unique_str_tuple(
            obj["may_influence"],
            "ContextNeed.may_influence",
            min_items=1,
            max_items=12,
            item_min_len=1,
            item_max_len=100,
        )
        budget = ContextBudget.from_dict(obj["budget"])
        return cls(
            kind=obj["kind"],
            slot=obj["slot"],
            mode=obj["mode"],
            purpose=obj["purpose"],
            decision=obj["decision"],
            scopes=scopes,
            fields=fields,
            may_influence=may_influence,
            processing=obj["processing"],
            budget=budget,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "slot": self.slot,
            "mode": self.mode,
            "purpose": self.purpose,
            "decision": self.decision,
            "scopes": list(self.scopes),
            "fields": list(self.fields),
            "may_influence": list(self.may_influence),
            "processing": self.processing,
            "budget": self.budget.to_dict(),
        }


@dataclass(frozen=True)
class ContextSignal:
    """Single provenance-tagged signal returned inside a ContextSlice."""

    field: str
    value: str | int | float | bool
    basis: str
    source_ref: str
    as_of: str
    qualifier: str | None = None

    def __post_init__(self) -> None:
        _require_str(self.field, "ContextSignal.field", min_len=1, max_len=100)
        _require_signal_value(self.value, "ContextSignal.value")
        _require_enum(self.basis, "ContextSignal.basis", SIGNAL_BASES)
        _require_str(self.source_ref, "ContextSignal.source_ref", min_len=1, max_len=140)
        _require_iso_datetime(self.as_of, "ContextSignal.as_of", max_len=50)
        if self.qualifier is not None:
            _require_str(
                self.qualifier,
                "ContextSignal.qualifier",
                min_len=1,
                max_len=180,
            )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextSignal:
        obj = _require_dict(data, "ContextSignal")
        _reject_unknown_keys(obj, _SIGNAL_ALLOWED_KEYS, "ContextSignal")
        _require_keys(obj, _SIGNAL_REQUIRED_KEYS, "ContextSignal")
        return cls(
            field=obj["field"],
            value=obj["value"],
            basis=obj["basis"],
            source_ref=obj["source_ref"],
            as_of=obj["as_of"],
            qualifier=obj.get("qualifier"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "value": self.value,
            "basis": self.basis,
            "source_ref": self.source_ref,
            "as_of": self.as_of,
            "qualifier": self.qualifier,
        }


@dataclass(frozen=True)
class ContextSlice:
    """Validated response slice emitted by a context descent pipeline."""

    slot: str
    status: str
    signals: tuple[ContextSignal, ...]
    may_influence: tuple[str, ...]
    processing: str
    revision: str
    stop_reason: str
    kind: str = CONTEXT_SLICE_KIND

    def __post_init__(self) -> None:
        if self.kind != CONTEXT_SLICE_KIND:
            raise ContractValidationError(
                f"ContextSlice.kind must equal {CONTEXT_SLICE_KIND!r}, got {self.kind!r}"
            )
        _require_str(self.slot, "ContextSlice.slot", min_len=1, max_len=80)
        _require_enum(self.status, "ContextSlice.status", SLICE_STATUSES)
        if not isinstance(self.signals, tuple):
            raise ContractValidationError(
                "ContextSlice.signals must be a tuple of ContextSignal"
            )
        if len(self.signals) > 40:
            raise ContractValidationError(
                f"ContextSlice.signals must have <= 40 items, got {len(self.signals)}"
            )
        for idx, sig in enumerate(self.signals):
            if not isinstance(sig, ContextSignal):
                raise ContractValidationError(
                    f"ContextSlice.signals[{idx}] must be a ContextSignal instance"
                )
        _require_unique_str_tuple(
            self.may_influence,
            "ContextSlice.may_influence",
            min_items=0,
            max_items=12,
            item_min_len=1,
            item_max_len=100,
        )
        _require_enum(self.processing, "ContextSlice.processing", PROCESSING_MODES)
        _require_str(self.revision, "ContextSlice.revision", min_len=1, max_len=120)
        _require_enum(self.stop_reason, "ContextSlice.stop_reason", STOP_REASONS)

        if self.status in EMPTY_SIGNAL_STATUSES and len(self.signals) != 0:
            raise ContractValidationError(
                f"ContextSlice with status={self.status!r} must have 0 signals, "
                f"got {len(self.signals)}"
            )
        if self.status == "ready" and len(self.signals) < 1:
            raise ContractValidationError(
                "ContextSlice with status='ready' must have at least 1 signal"
            )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextSlice:
        obj = _require_dict(data, "ContextSlice")
        _reject_unknown_keys(obj, _SLICE_KEYS, "ContextSlice")
        _require_keys(obj, _SLICE_KEYS, "ContextSlice")
        raw_signals = obj["signals"]
        if not isinstance(raw_signals, (list, tuple)):
            raise ContractValidationError("ContextSlice.signals must be a list or tuple")
        signals = tuple(ContextSignal.from_dict(item) for item in raw_signals)
        may_influence = _require_unique_str_tuple(
            obj["may_influence"],
            "ContextSlice.may_influence",
            min_items=0,
            max_items=12,
            item_min_len=1,
            item_max_len=100,
        )
        return cls(
            kind=obj["kind"],
            slot=obj["slot"],
            status=obj["status"],
            signals=signals,
            may_influence=may_influence,
            processing=obj["processing"],
            revision=obj["revision"],
            stop_reason=obj["stop_reason"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "slot": self.slot,
            "status": self.status,
            "signals": [sig.to_dict() for sig in self.signals],
            "may_influence": list(self.may_influence),
            "processing": self.processing,
            "revision": self.revision,
            "stop_reason": self.stop_reason,
        }


@dataclass(frozen=True)
class ContextGrant:
    """Out-of-band host authorization grant capping a ContextNeed."""

    app_id: str
    person_id: str
    allowed_scopes: frozenset[str]
    allowed_fields: frozenset[str]
    allowed_influences: frozenset[str]
    allowed_processing: frozenset[str]
    max_budget: ContextBudget
    expires_at: str | None = None
    approved_destinations: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        _require_str(self.app_id, "ContextGrant.app_id", min_len=1)
        _require_str(self.person_id, "ContextGrant.person_id", min_len=1)
        _validate_frozenset_of_str(self.allowed_scopes, "ContextGrant.allowed_scopes")
        _validate_frozenset_of_str(self.allowed_fields, "ContextGrant.allowed_fields")
        _validate_frozenset_of_str(
            self.allowed_influences, "ContextGrant.allowed_influences"
        )
        _validate_frozenset_of_str(
            self.allowed_processing, "ContextGrant.allowed_processing"
        )
        if not self.allowed_processing.issubset(PROCESSING_MODES):
            invalid = sorted(self.allowed_processing - PROCESSING_MODES)
            raise ContractValidationError(
                f"ContextGrant.allowed_processing contains invalid modes: {invalid}"
            )
        if not isinstance(self.max_budget, ContextBudget):
            raise ContractValidationError(
                "ContextGrant.max_budget must be a ContextBudget instance"
            )
        if self.expires_at is not None:
            _require_iso_datetime(
                self.expires_at,
                "ContextGrant.expires_at",
                max_len=50,
            )
        _validate_frozenset_of_str(
            self.approved_destinations, "ContextGrant.approved_destinations"
        )

    def is_expired(self, now: datetime | None = None) -> bool:
        """Return True when expires_at is set and has passed relative to *now*."""
        if self.expires_at is None:
            return False
        expiry = _parse_iso_datetime(self.expires_at, "ContextGrant.expires_at")
        if now is None:
            current = datetime.now(timezone.utc)
        elif now.tzinfo is None:
            current = now.replace(tzinfo=timezone.utc)
        else:
            current = now.astimezone(timezone.utc)
        return current >= expiry

    def grant_digest(self) -> str:
        """Return a deterministic SHA-256 hex digest over all grant fields."""
        payload = {
            "app_id": self.app_id,
            "person_id": self.person_id,
            "allowed_scopes": sorted(self.allowed_scopes),
            "allowed_fields": sorted(self.allowed_fields),
            "allowed_influences": sorted(self.allowed_influences),
            "allowed_processing": sorted(self.allowed_processing),
            "max_budget": self.max_budget.to_dict(),
            "expires_at": self.expires_at,
            "approved_destinations": sorted(self.approved_destinations),
        }
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def narrow_need(
    need: ContextNeed,
    grant: ContextGrant,
) -> tuple[ContextNeed | None, str | None]:
    """Intersect *need* with *grant* without ever widening permissions or budget.

    Returns ``(narrowed_need, None)`` when authorized, or ``(None, "policy")``
    when the intersection cannot satisfy a valid need.
    """
    scopes = tuple(s for s in need.scopes if s in grant.allowed_scopes)
    fields = tuple(f for f in need.fields if f in grant.allowed_fields)
    may_influence = tuple(
        i for i in need.may_influence if i in grant.allowed_influences
    )

    if not scopes or not fields or not may_influence:
        return None, "policy"

    if need.processing == "approved_destinations":
        if "approved_destinations" in grant.allowed_processing:
            processing = "approved_destinations"
        elif "local_only" in grant.allowed_processing:
            processing = "local_only"
        else:
            return None, "policy"
    else:
        if "local_only" in grant.allowed_processing:
            processing = "local_only"
        else:
            return None, "policy"

    budget = ContextBudget(
        max_nodes=min(need.budget.max_nodes, grant.max_budget.max_nodes),
        max_depth=min(need.budget.max_depth, grant.max_budget.max_depth),
        max_model_calls=min(
            need.budget.max_model_calls, grant.max_budget.max_model_calls
        ),
        max_tokens=min(need.budget.max_tokens, grant.max_budget.max_tokens),
        deadline_ms=min(need.budget.deadline_ms, grant.max_budget.deadline_ms),
    )

    narrowed = ContextNeed(
        kind=need.kind,
        slot=need.slot,
        mode=need.mode,
        purpose=need.purpose,
        decision=need.decision,
        scopes=scopes,
        fields=fields,
        may_influence=may_influence,
        processing=processing,
        budget=budget,
    )
    return narrowed, None


__all__ = [
    "CONTEXT_NEED_KIND",
    "CONTEXT_SLICE_KIND",
    "ContractValidationError",
    "ContextBudget",
    "ContextGrant",
    "ContextNeed",
    "ContextSignal",
    "ContextSlice",
    "EMPTY_SIGNAL_STATUSES",
    "NEED_MODES",
    "PROCESSING_MODES",
    "SIGNAL_BASES",
    "SLICE_STATUSES",
    "STOP_REASONS",
    "narrow_need",
]
