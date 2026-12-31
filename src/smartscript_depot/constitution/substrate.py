"""Substrate manifest snapshotting, hysteresis diffing, and cooldown deduplication."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

COOLDOWN_DAYS = 14
LATENCY_HYSTERESIS_FACTOR = 3.0
COST_HYSTERESIS_FACTOR = 5.0
MIN_HYSTERESIS_CALLS = 20
MIN_HYSTERESIS_HOURS = 24.0


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_iso_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _normalize_utc(parsed)


@dataclass(frozen=True)
class SubstrateManifestV1:
    """Canonical snapshot of model routing, performance, cost, and active organs."""

    models: dict[str, str]
    latency_p95_ms: dict[str, float]
    cost_per_1m_usd: dict[str, float]
    effective_organs: tuple[str, ...]
    manifest_sha256: str


def _canonical_digest(
    models: Mapping[str, str],
    latency_p95_ms: Mapping[str, float],
    cost_per_1m_usd: Mapping[str, float],
    effective_organs: Iterable[str],
) -> str:
    """Compute canonical JSON SHA-256 with strict non-NaN enforcement."""
    payload = {
        "models": {str(k): str(v) for k, v in sorted(models.items())},
        "latency_p95_ms": {str(k): float(v) for k, v in sorted(latency_p95_ms.items())},
        "cost_per_1m_usd": {str(k): float(v) for k, v in sorted(cost_per_1m_usd.items())},
        "effective_organs": sorted({str(o) for o in effective_organs}),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def capture_substrate_manifest(
    models: Mapping[str, str],
    latency_p95_ms: Mapping[str, float],
    cost_per_1m_usd: Mapping[str, float],
    effective_organs: Iterable[str] = (),
) -> SubstrateManifestV1:
    """Build a deterministic SubstrateManifestV1 with canonical sorted JSON SHA-256."""
    norm_models = {str(k): str(v) for k, v in sorted(models.items())}
    norm_latency = {str(k): float(v) for k, v in sorted(latency_p95_ms.items())}
    norm_cost = {str(k): float(v) for k, v in sorted(cost_per_1m_usd.items())}
    norm_organs = tuple(sorted({str(o) for o in effective_organs}))

    digest = _canonical_digest(norm_models, norm_latency, norm_cost, norm_organs)

    return SubstrateManifestV1(
        models=norm_models,
        latency_p95_ms=norm_latency,
        cost_per_1m_usd=norm_cost,
        effective_organs=norm_organs,
        manifest_sha256=digest,
    )


def dedup_fingerprint(binding_id: str, trigger_id: str, target_manifest_sha256: str) -> str:
    """Compute a deterministic SHA-256 deduplication fingerprint for a trigger."""
    raw = f"{binding_id}:{trigger_id}:{target_manifest_sha256}".encode()
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class SubstrateDiffResult:
    """Result of comparing two substrate manifests with hysteresis and cooldown checks."""

    changed: bool
    should_evolve: bool
    short_circuited: bool
    reasons: tuple[str, ...]
    suppressed_by_cooldown: tuple[str, ...]
    trigger_fingerprints: tuple[str, ...]


def _exceeds_factor(old: float, new: float, factor: float) -> bool:
    if old <= 0.0 or new <= 0.0:
        return old != new
    return max(new / old, old / new) >= factor


def diff_substrate_manifests(
    prev: SubstrateManifestV1,
    curr: SubstrateManifestV1,
    *,
    history_calls: int = 0,
    sustained_hours: float = 0.0,
    cooldown_ledger: Mapping[str, str] | None = None,
    binding_id: str = "global",
    now_utc: datetime | None = None,
) -> SubstrateDiffResult:
    """Compare previous and current substrate manifests under hysteresis and cooldown rules."""
    prev_digest = _canonical_digest(
        prev.models, prev.latency_p95_ms, prev.cost_per_1m_usd, prev.effective_organs
    )
    curr_digest = _canonical_digest(
        curr.models, curr.latency_p95_ms, curr.cost_per_1m_usd, curr.effective_organs
    )
    if prev.manifest_sha256 != prev_digest:
        raise ValueError("prev.manifest_sha256 does not match canonical manifest content")
    if curr.manifest_sha256 != curr_digest:
        raise ValueError("curr.manifest_sha256 does not match canonical manifest content")

    if prev_digest == curr_digest:
        return SubstrateDiffResult(
            changed=False,
            should_evolve=False,
            short_circuited=True,
            reasons=(),
            suppressed_by_cooldown=(),
            trigger_fingerprints=(),
        )

    triggers: list[tuple[str, str]] = []

    for key in sorted(set(prev.models) | set(curr.models)):
        old_model = prev.models.get(key)
        new_model = curr.models.get(key)
        if old_model != new_model:
            triggers.append(
                (f"model_change:{key}", f"model_change:{key}:{old_model}->{new_model}")
            )

    for organ in sorted(set(curr.effective_organs) - set(prev.effective_organs)):
        triggers.append((f"new_organ:{organ}", f"new_organ:{organ}"))

    hysteresis_satisfied = (
        history_calls >= MIN_HYSTERESIS_CALLS and sustained_hours >= MIN_HYSTERESIS_HOURS
    )
    if hysteresis_satisfied:
        for key in sorted(set(prev.latency_p95_ms) & set(curr.latency_p95_ms)):
            old_lat = float(prev.latency_p95_ms[key])
            new_lat = float(curr.latency_p95_ms[key])
            if _exceeds_factor(old_lat, new_lat, LATENCY_HYSTERESIS_FACTOR):
                triggers.append(
                    (f"latency_shift:{key}", f"latency_shift:{key}:{old_lat}->{new_lat}")
                )

        for key in sorted(set(prev.cost_per_1m_usd) & set(curr.cost_per_1m_usd)):
            old_cost = float(prev.cost_per_1m_usd[key])
            new_cost = float(curr.cost_per_1m_usd[key])
            if _exceeds_factor(old_cost, new_cost, COST_HYSTERESIS_FACTOR):
                triggers.append(
                    (f"cost_shift:{key}", f"cost_shift:{key}:{old_cost}->{new_cost}")
                )

    now = _normalize_utc(now_utc) if now_utc is not None else datetime.now(UTC)
    cooldown_window = timedelta(days=COOLDOWN_DAYS)
    ledger = cooldown_ledger or {}

    active_reasons: list[str] = []
    suppressed: list[str] = []
    active_fingerprints: list[str] = []

    for trigger_id, reason in triggers:
        fp = dedup_fingerprint(binding_id, trigger_id, curr.manifest_sha256)
        last_seen_raw = ledger.get(fp)
        last_seen = _parse_iso_utc(last_seen_raw) if last_seen_raw is not None else None
        if last_seen is not None and (now - last_seen) < cooldown_window:
            suppressed.append(reason)
        else:
            active_reasons.append(reason)
            active_fingerprints.append(fp)
            if isinstance(cooldown_ledger, dict):
                cooldown_ledger[fp] = now.isoformat()

    return SubstrateDiffResult(
        changed=True,
        should_evolve=bool(active_reasons),
        short_circuited=False,
        reasons=tuple(active_reasons),
        suppressed_by_cooldown=tuple(suppressed),
        trigger_fingerprints=tuple(active_fingerprints),
    )


__all__ = [
    "COOLDOWN_DAYS",
    "COST_HYSTERESIS_FACTOR",
    "LATENCY_HYSTERESIS_FACTOR",
    "MIN_HYSTERESIS_CALLS",
    "MIN_HYSTERESIS_HOURS",
    "SubstrateDiffResult",
    "SubstrateManifestV1",
    "capture_substrate_manifest",
    "dedup_fingerprint",
    "diff_substrate_manifests",
]
