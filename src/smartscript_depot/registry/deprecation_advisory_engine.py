"""Pack deprecation, sunset, and yank advisory engine.

Pure Python 3.11+ stdlib implementation providing lifecycle state evaluation,
sunset date enforcement, and cycle-safe replacement URI resolution.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class PackLifecycleState(StrEnum):
    """Lifecycle states for a depot pack."""

    ACTIVE = "active"
    DEPRECATED = "deprecated"
    SUNSET = "sunset"
    YANKED = "yanked"


class AdvisorySeverity(StrEnum):
    """Severity levels emitted by advisory evaluation."""

    NONE = "none"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class AdvisoryError(ValueError):
    """Base exception for pack advisory errors."""


class AdvisoryBlockedError(AdvisoryError):
    """Raised when an advisory evaluation blocks pack resolution."""

    def __init__(self, evaluation: AdvisoryEvaluation) -> None:
        self.evaluation = evaluation
        super().__init__(evaluation.message)


class ReplacementCycleError(AdvisoryError):
    """Raised when replacement URI pointers form a cycle."""

    def __init__(self, pack_uri: str, cycle_path: Iterable[str]) -> None:
        self.pack_uri = pack_uri
        self.cycle_path: tuple[str, ...] = tuple(cycle_path)
        chain = " -> ".join(self.cycle_path)
        super().__init__(f"Replacement URI cycle detected for '{pack_uri}': {chain}")


@dataclass(frozen=True)
class DeprecationAdvisory:
    """Lifecycle advisory record for a depot pack."""

    pack_uri: str
    state: PackLifecycleState | str = PackLifecycleState.ACTIVE
    replacement_uri: str | None = None
    sunset_at: datetime | str | None = None
    reason: str = ""
    migration_guide: str | None = None
    advisory_id: str | None = None
    org: str | None = None


@dataclass(frozen=True)
class AdvisoryEvaluation:
    """Result of evaluating lifecycle advisories for a pack URI."""

    pack_uri: str
    state: PackLifecycleState
    allowed: bool
    severity: AdvisorySeverity
    message: str
    replacement_uri: str | None = None
    resolved_replacement_uri: str | None = None
    replacement_chain: tuple[str, ...] = ()
    sunset_at: datetime | None = None
    is_past_sunset: bool = False
    cycle_detected: bool = False
    cycle_path: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    advisory: DeprecationAdvisory | None = None


def normalize_pack_uri(uri: str) -> str:
    """Strip ``#fragment``, ``@constraint``, and trailing ``/`` from *uri*."""
    if not isinstance(uri, str) or not uri.strip():
        msg = f"Pack URI must be a non-empty string: {uri!r}"
        raise AdvisoryError(msg)
    cleaned = uri.strip()
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0]
    cleaned = cleaned.rstrip("/")
    if not cleaned:
        msg = f"Pack URI resolved to empty string after normalization: {uri!r}"
        raise AdvisoryError(msg)
    return cleaned


def _coerce_state(state: PackLifecycleState | str) -> PackLifecycleState:
    if isinstance(state, PackLifecycleState):
        return state
    try:
        return PackLifecycleState(state.strip().lower())
    except ValueError as exc:
        msg = f"Unsupported pack lifecycle state: {state!r}"
        raise AdvisoryError(msg) from exc


def _coerce_datetime(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    raw = value.strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        msg = f"Invalid ISO-8601 timestamp for sunset_at: {value!r}"
        raise AdvisoryError(msg) from exc
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _index_advisories(
    advisories: Iterable[DeprecationAdvisory] | Mapping[str, DeprecationAdvisory],
) -> dict[str, DeprecationAdvisory]:
    index: dict[str, DeprecationAdvisory] = {}
    if isinstance(advisories, Mapping):
        for key, adv in advisories.items():
            index[normalize_pack_uri(key)] = adv
            index[normalize_pack_uri(adv.pack_uri)] = adv
    else:
        for adv in advisories:
            index[normalize_pack_uri(adv.pack_uri)] = adv
    return index


def _resolve_replacement_chain(
    start_uri: str,
    first_replacement: str | None,
    index: Mapping[str, DeprecationAdvisory],
) -> tuple[str | None, str | None, tuple[str, ...], bool, tuple[str, ...]]:
    if not first_replacement:
        return None, None, (), False, ()

    norm_first = normalize_pack_uri(first_replacement)
    visited: list[str] = [start_uri]
    visited_set: set[str] = {start_uri}
    current: str | None = norm_first

    while current is not None:
        if current in visited_set:
            cycle_path = (*visited, current)
            return norm_first, None, (), True, cycle_path
        visited.append(current)
        visited_set.add(current)
        next_adv = index.get(current)
        current = (
            normalize_pack_uri(next_adv.replacement_uri)
            if next_adv is not None and next_adv.replacement_uri
            else None
        )

    chain_tuple = tuple(visited)
    return norm_first, chain_tuple[-1], chain_tuple, False, ()


def _format_guidance(
    advisory: DeprecationAdvisory,
    replacement_uri: str | None,
    resolved_replacement_uri: str | None,
    sunset_dt: datetime | None,
) -> tuple[str, ...]:
    parts: list[str] = []
    if advisory.reason:
        parts.append(f"Reason: {advisory.reason}")
    if replacement_uri:
        if resolved_replacement_uri and resolved_replacement_uri != replacement_uri:
            parts.append(
                f"Use replacement '{resolved_replacement_uri}' (via '{replacement_uri}')"
            )
        else:
            parts.append(f"Use replacement '{replacement_uri}'")
    if sunset_dt is not None:
        parts.append(f"Sunset at: {sunset_dt.isoformat()}")
    if advisory.migration_guide:
        parts.append(f"Migration guide: {advisory.migration_guide}")
    return tuple(parts)


def _evaluate_state(
    norm_uri: str,
    state: PackLifecycleState,
    sunset_dt: datetime | None,
    ref_now: datetime,
    guidance: tuple[str, ...],
) -> tuple[bool, AdvisorySeverity, bool, str, tuple[str, ...]]:
    suffix = f" ({'; '.join(guidance)})" if guidance else ""
    past_sunset = sunset_dt is not None and ref_now >= sunset_dt

    if state is PackLifecycleState.ACTIVE:
        return True, AdvisorySeverity.NONE, past_sunset, f"Pack '{norm_uri}' is active.", ()

    if state is PackLifecycleState.DEPRECATED:
        if past_sunset:
            msg = f"Pack '{norm_uri}' is deprecated and past its sunset date.{suffix}"
            return False, AdvisorySeverity.ERROR, True, msg, (msg, *guidance)
        msg = f"Pack '{norm_uri}' is deprecated.{suffix}"
        return True, AdvisorySeverity.WARNING, False, msg, (msg, *guidance)

    if state is PackLifecycleState.SUNSET:
        if sunset_dt is not None and ref_now < sunset_dt:
            msg = f"Pack '{norm_uri}' is scheduled for sunset.{suffix}"
            return True, AdvisorySeverity.WARNING, False, msg, (msg, *guidance)
        msg = f"Pack '{norm_uri}' has reached sunset and is blocked.{suffix}"
        return False, AdvisorySeverity.ERROR, True, msg, (msg, *guidance)

    msg = f"Pack '{norm_uri}' has been yanked and is blocked.{suffix}"
    return False, AdvisorySeverity.ERROR, past_sunset, msg, (msg, *guidance)


def evaluate_pack_advisories(
    pack_uri: str,
    advisories: Iterable[DeprecationAdvisory] | Mapping[str, DeprecationAdvisory],
    *,
    now: datetime | None = None,
) -> AdvisoryEvaluation:
    """Evaluate lifecycle advisories for *pack_uri* with cycle-safe replacement resolution."""
    norm_uri = normalize_pack_uri(pack_uri)
    index = _index_advisories(advisories)
    advisory = index.get(norm_uri)

    if advisory is None:
        return AdvisoryEvaluation(
            pack_uri=norm_uri,
            state=PackLifecycleState.ACTIVE,
            allowed=True,
            severity=AdvisorySeverity.NONE,
            message=f"Pack '{norm_uri}' is active with no advisories.",
        )

    state = _coerce_state(advisory.state)
    sunset_dt = _coerce_datetime(advisory.sunset_at) if advisory.sunset_at is not None else None
    ref_now = _coerce_datetime(now) if now is not None else datetime.now(UTC)

    repl_uri, resolved_repl, repl_chain, cycle_detected, cycle_path = _resolve_replacement_chain(
        norm_uri, advisory.replacement_uri, index
    )
    if cycle_detected:
        cycle_msg = (
            f"Replacement URI cycle detected for '{norm_uri}': {' -> '.join(cycle_path)}"
        )
        return AdvisoryEvaluation(
            pack_uri=norm_uri,
            state=state,
            allowed=False,
            severity=AdvisorySeverity.ERROR,
            message=cycle_msg,
            replacement_uri=repl_uri,
            resolved_replacement_uri=None,
            replacement_chain=(),
            sunset_at=sunset_dt,
            is_past_sunset=sunset_dt is not None and ref_now >= sunset_dt,
            cycle_detected=True,
            cycle_path=cycle_path,
            warnings=(cycle_msg,),
            advisory=advisory,
        )

    guidance = _format_guidance(advisory, repl_uri, resolved_repl, sunset_dt)
    allowed, severity, is_past_sunset, message, warnings = _evaluate_state(
        norm_uri, state, sunset_dt, ref_now, guidance
    )
    return AdvisoryEvaluation(
        pack_uri=norm_uri,
        state=state,
        allowed=allowed,
        severity=severity,
        message=message,
        replacement_uri=repl_uri,
        resolved_replacement_uri=resolved_repl,
        replacement_chain=repl_chain,
        sunset_at=sunset_dt,
        is_past_sunset=is_past_sunset,
        cycle_detected=False,
        cycle_path=(),
        warnings=warnings,
        advisory=advisory,
    )
