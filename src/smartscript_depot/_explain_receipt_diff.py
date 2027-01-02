"""Deterministic structural diff and gear-escalation summary for execution receipts.

Pure Python 3.11+ stdlib module re-exported through ``smartscript_depot.explain``.
"""

from __future__ import annotations

from typing import Any

from smartscript_depot._explain_trace import (
    _extract_first_float,
    _extract_float,
    _extract_verdict_text,
    _normalize_gear_tier,
    _normalize_receipt_dict,
    trace_to_dict,
)
from smartscript_depot.core.canonical import sha384_canonical

RECEIPT_DIFF_SCHEMA_VERSION = "depot.receipt_diff.v1"

_GEAR_RANK: dict[str, int] = {"S0": 0, "S1": 1, "S2": 2}

_OK_STATUSES: frozenset[str] = frozenset(
    {"ok", "succeeded", "success", "passed", "pass", "aligned", "completed", "complete"}
)
_WARN_STATUSES: frozenset[str] = frozenset({"warn", "warning", "partial"})
_BAD_STATUSES: frozenset[str] = frozenset(
    {
        "error",
        "failed",
        "failure",
        "blocked",
        "violation",
        "denied",
        "timed_out",
        "timeout",
        "aborted",
        "cancelled",
        "canceled",
        "rejected",
    }
)

_TIMESTAMP_KEYS: frozenset[str] = frozenset(
    {
        "timestamp_utc",
        "started_utc",
        "completed_utc",
        "created_utc",
        "updated_utc",
        "finished_utc",
    }
)

_DIGEST_KEYS: tuple[str, ...] = (
    "receipt_sha384",
    "receipt_digest_sha384",
    "chain_provenance_sha384",
)

_STRIP_FOR_STRUCTURAL_DIGEST: frozenset[str] = (
    _TIMESTAMP_KEYS | frozenset(_DIGEST_KEYS) | frozenset({"hmac_signature"})
)


def _strip_volatile_fields(value: Any) -> Any:
    """Recursively remove wall-clock timestamps and envelope digests for canonical comparison."""
    if isinstance(value, dict):
        return {
            str(k): _strip_volatile_fields(v)
            for k, v in sorted(value.items(), key=lambda pair: str(pair[0]))
            if str(k) not in _STRIP_FOR_STRUCTURAL_DIGEST
        }
    if isinstance(value, list):
        return [_strip_volatile_fields(item) for item in value]
    if isinstance(value, tuple):
        return [_strip_volatile_fields(item) for item in value]
    return value


def _extract_explicit_digest(data: dict[str, Any]) -> str | None:
    """Return the first non-empty explicit SHA-384 digest field on *data*."""
    for key in _DIGEST_KEYS:
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _is_status_regression(before: str | None, after: str | None) -> bool:
    """Return True when status transitions from healthy/warn to an error/blocked state."""
    if not before or not after:
        return False
    b = before.strip().lower()
    a = after.strip().lower()
    if b == a:
        return False
    return a in _BAD_STATUSES and (b in _OK_STATUSES or b in _WARN_STATUSES)


def _classify_gear_transition(before: str | None, after: str | None) -> tuple[bool, str | None]:
    """Return ``(escalated, direction)`` for a gear transition pair."""
    if before == after:
        return False, None
    b_rank = _GEAR_RANK.get(before) if before is not None else None
    a_rank = _GEAR_RANK.get(after) if after is not None else None
    if b_rank is not None and a_rank is not None:
        if a_rank > b_rank:
            return True, "escalated"
        if a_rank < b_rank:
            return False, "de-escalated"
    return False, "changed"


def _compute_delta(before: float | None, after: float | None, ndigits: int) -> float | None:
    """Return rounded ``after - before`` when both values are present."""
    if before is None or after is None:
        return None
    return round(after - before, ndigits)


def _total_latency_ms(data: dict[str, Any], entries: list[dict[str, Any]]) -> float | None:
    """Extract top-level receipt latency or sum top-level step latencies."""
    direct = _extract_first_float(data.get("latency_ms"), data.get("elapsed_ms"))
    if direct is not None:
        return direct
    top_values = [
        val
        for entry in entries
        if entry.get("depth", 0) == 0
        and (val := _extract_float(entry.get("latency_ms"))) is not None
    ]
    if not top_values:
        return None
    return round(sum(top_values), 3)


def _index_entries(entries: list[dict[str, Any]]) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Index flattened trace entries deterministically by step ID."""
    counts: dict[str, int] = {}
    order: list[str] = []
    indexed: dict[str, dict[str, Any]] = {}
    for entry in entries:
        base = str(entry.get("step") or "unnamed")
        seen = counts.get(base, 0) + 1
        counts[base] = seen
        key = base if seen == 1 else f"{base}#{seen}"
        order.append(key)
        indexed[key] = entry
    return order, indexed


def _step_snapshot(entry: dict[str, Any]) -> dict[str, Any]:
    """Return a compact normalized snapshot for added/removed step reporting."""
    gear = entry.get("gear_tier") or _normalize_gear_tier(entry.get("provenance"), entry.get("kind"))
    return {
        "step": str(entry.get("step") or "unnamed"),
        "status": str(entry.get("status") or "unknown"),
        "gear": gear,
        "latency_ms": _extract_float(entry.get("latency_ms")),
        "cost_usd": _extract_float(entry.get("cost_usd")),
        "error": entry.get("error"),
        "verdict": entry.get("verdict"),
    }


def _diff_step_pair(step_key: str, base: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any] | None:
    """Compare two matched normalized step entries; return None when identical."""
    status_before = str(base.get("status") or "unknown")
    status_after = str(cand.get("status") or "unknown")
    gear_before = base.get("gear_tier") or _normalize_gear_tier(base.get("provenance"), base.get("kind"))
    gear_after = cand.get("gear_tier") or _normalize_gear_tier(cand.get("provenance"), cand.get("kind"))
    latency_before = _extract_float(base.get("latency_ms"))
    latency_after = _extract_float(cand.get("latency_ms"))
    cost_before = _extract_float(base.get("cost_usd"))
    cost_after = _extract_float(cand.get("cost_usd"))
    error_before = base.get("error")
    error_after = cand.get("error")
    verdict_before = base.get("verdict")
    verdict_after = cand.get("verdict")

    no_change = (
        status_before == status_after
        and gear_before == gear_after
        and latency_before == latency_after
        and cost_before == cost_after
        and error_before == error_after
        and verdict_before == verdict_after
    )
    if no_change:
        return None

    status_regressed = _is_status_regression(status_before, status_after)
    gear_escalated, gear_direction = _classify_gear_transition(gear_before, gear_after)

    return {
        "step": str(base.get("step") or step_key),
        "status_before": status_before,
        "status_after": status_after,
        "status_regressed": status_regressed,
        "gear_before": gear_before,
        "gear_after": gear_after,
        "gear_escalated": gear_escalated,
        "gear_direction": gear_direction,
        "latency_ms_before": latency_before,
        "latency_ms_after": latency_after,
        "latency_delta_ms": _compute_delta(latency_before, latency_after, 3),
        "cost_usd_delta": _compute_delta(cost_before, cost_after, 6),
        "error_before": error_before,
        "error_after": error_after,
        "verdict_before": verdict_before,
        "verdict_after": verdict_after,
    }


def _build_digest_drift(base_data: dict[str, Any], cand_data: dict[str, Any]) -> dict[str, Any]:
    """Compare explicit SHA-384 receipt digests alongside canonical structural digests."""
    base_structural = sha384_canonical(_strip_volatile_fields(base_data))
    cand_structural = sha384_canonical(_strip_volatile_fields(cand_data))
    base_explicit = _extract_explicit_digest(base_data)
    cand_explicit = _extract_explicit_digest(cand_data)
    base_sha384 = base_explicit or base_structural
    cand_sha384 = cand_explicit or cand_structural
    drifted = (base_sha384 != cand_sha384) or (base_structural != cand_structural)
    return {
        "baseline_sha384": base_sha384,
        "candidate_sha384": cand_sha384,
        "baseline_structural_sha384": base_structural,
        "candidate_structural_sha384": cand_structural,
        "drifted": drifted,
    }


def diff_execution_receipts(
    baseline: dict[str, Any] | Any,
    candidate: dict[str, Any] | Any,
) -> dict[str, Any]:
    """Structurally diff two execution receipts without timestamp or key-order noise."""
    base_data = _normalize_receipt_dict(baseline)
    cand_data = _normalize_receipt_dict(candidate)

    base_status = str(base_data.get("status") or "unknown")
    cand_status = str(cand_data.get("status") or "unknown")
    status_regressed = _is_status_regression(base_status, cand_status)

    digest_drift = _build_digest_drift(base_data, cand_data)

    base_entries = trace_to_dict(base_data)
    cand_entries = trace_to_dict(cand_data)
    base_order, base_map = _index_entries(base_entries)
    cand_order, cand_map = _index_entries(cand_entries)

    added_steps = [_step_snapshot(cand_map[k]) for k in cand_order if k not in base_map]
    removed_steps = [_step_snapshot(base_map[k]) for k in base_order if k not in cand_map]

    changed_steps: list[dict[str, Any]] = []
    gear_transitions: list[dict[str, Any]] = []
    status_regressions: list[dict[str, Any]] = []

    for key in base_order:
        if key not in cand_map:
            continue
        step_diff = _diff_step_pair(key, base_map[key], cand_map[key])
        if step_diff is None:
            continue
        changed_steps.append(step_diff)
        if step_diff["gear_direction"] is not None:
            gear_transitions.append(
                {
                    "step": step_diff["step"],
                    "from": step_diff["gear_before"],
                    "to": step_diff["gear_after"],
                    "direction": step_diff["gear_direction"],
                    "escalated": step_diff["gear_escalated"],
                }
            )
        if step_diff["status_regressed"]:
            status_regressions.append(
                {
                    "step": step_diff["step"],
                    "from": step_diff["status_before"],
                    "to": step_diff["status_after"],
                    "error": step_diff["error_after"],
                }
            )

    total_latency_delta_ms = _compute_delta(
        _total_latency_ms(base_data, base_entries),
        _total_latency_ms(cand_data, cand_entries),
        3,
    )

    base_verdict = _extract_verdict_text(base_data.get("verdict"))
    cand_verdict = _extract_verdict_text(cand_data.get("verdict"))
    has_changes = bool(
        base_status != cand_status
        or base_verdict != cand_verdict
        or digest_drift["drifted"]
        or added_steps
        or removed_steps
        or changed_steps
    )

    gear_escalations = sum(1 for item in gear_transitions if item["escalated"])
    return {
        "schema_version": RECEIPT_DIFF_SCHEMA_VERSION,
        "has_changes": has_changes,
        "status_change": {
            "before": base_status,
            "after": cand_status,
            "regressed": status_regressed,
        },
        "digest_drift": digest_drift,
        "added_steps": added_steps,
        "removed_steps": removed_steps,
        "changed_steps": changed_steps,
        "gear_transitions": gear_transitions,
        "status_regressions": status_regressions,
        "total_latency_delta_ms": total_latency_delta_ms,
        "summary": {
            "added": len(added_steps),
            "removed": len(removed_steps),
            "changed": len(changed_steps),
            "gear_escalations": gear_escalations,
            "status_regressions": len(status_regressions),
        },
    }


def _short_digest(digest: Any) -> str:
    text = str(digest or "")
    return text[:12] if len(text) > 12 else (text or "none")


def _format_latency_delta(delta_ms: float | None) -> str:
    if delta_ms is None:
        return ""
    sign = "+" if delta_ms >= 0 else ""
    return f"{sign}{delta_ms:.3f}ms"


def format_receipt_diff(diff: dict[str, Any]) -> str:
    """Render a deterministic, plain-English summary of a receipt diff dict."""
    status_change = diff.get("status_change") if isinstance(diff.get("status_change"), dict) else {}
    digest_drift = diff.get("digest_drift") if isinstance(diff.get("digest_drift"), dict) else {}
    summary = diff.get("summary") if isinstance(diff.get("summary"), dict) else {}

    before_status = str(status_change.get("before") or "unknown")
    after_status = str(status_change.get("after") or "unknown")
    has_changes = bool(diff.get("has_changes"))

    lines = [
        (
            f"Receipt Diff ({diff.get('schema_version', RECEIPT_DIFF_SCHEMA_VERSION)}): "
            f"{'CHANGES DETECTED' if has_changes else 'NO STRUCTURAL CHANGES'}"
        ),
    ]

    if before_status != after_status:
        marker = " [REGRESSED]" if status_change.get("regressed") else ""
        lines.append(f"Status: {before_status} -> {after_status}{marker}")
    else:
        lines.append(f"Status: {before_status} (unchanged)")

    base_sha = _short_digest(digest_drift.get("baseline_sha384"))
    cand_sha = _short_digest(digest_drift.get("candidate_sha384"))
    if digest_drift.get("drifted"):
        lines.append(f"SHA-384 Digest: DRIFTED ({base_sha} -> {cand_sha})")
    else:
        lines.append(f"SHA-384 Digest: unchanged ({base_sha})")

    total_latency_delta = _extract_float(diff.get("total_latency_delta_ms"))
    if total_latency_delta is not None:
        lines.append(f"Total Latency Delta: {_format_latency_delta(total_latency_delta)}")

    regressions = diff.get("status_regressions") or []
    if regressions:
        lines.append("Status Regressions:")
        for item in regressions:
            err = f" (error={item['error']})" if item.get("error") else ""
            lines.append(f"  - {item['step']}: {item['from']} -> {item['to']}{err}")

    transitions = diff.get("gear_transitions") or []
    if transitions:
        lines.append("Gear Transitions:")
        for item in transitions:
            label = str(item.get("direction") or "changed")
            lines.append(f"  - {item['step']}: {item['from']} -> {item['to']} ({label})")

    added = diff.get("added_steps") or []
    if added:
        lines.append("Added Steps:")
        for item in added:
            step_id = item["step"] if isinstance(item, dict) else str(item)
            status = item.get("status", "unknown") if isinstance(item, dict) else "unknown"
            lines.append(f"  + {step_id} ({status})")

    removed = diff.get("removed_steps") or []
    if removed:
        lines.append("Removed Steps:")
        for item in removed:
            step_id = item["step"] if isinstance(item, dict) else str(item)
            status = item.get("status", "unknown") if isinstance(item, dict) else "unknown"
            lines.append(f"  - {step_id} ({status})")

    changed = diff.get("changed_steps") or []
    if changed:
        lines.append("Changed Steps:")
        for item in changed:
            details: list[str] = []
            if item.get("status_before") != item.get("status_after"):
                details.append(f"{item['status_before']} -> {item['status_after']}")
            if item.get("gear_before") != item.get("gear_after"):
                details.append(f"gear {item['gear_before']} -> {item['gear_after']}")
            lat_delta = _extract_float(item.get("latency_delta_ms"))
            if lat_delta is not None and lat_delta != 0:
                details.append(f"latency {_format_latency_delta(lat_delta)}")
            if item.get("error_before") != item.get("error_after") and item.get("error_after"):
                details.append(f"error={item['error_after']}")
            detail_str = ", ".join(details) if details else "metadata changed"
            lines.append(f"  * {item['step']}: {detail_str}")

    lines.append(
        "Summary: "
        f"added={summary.get('added', len(added))}, "
        f"removed={summary.get('removed', len(removed))}, "
        f"changed={summary.get('changed', len(changed))}, "
        f"gear_escalations={summary.get('gear_escalations', 0)}, "
        f"status_regressions={summary.get('status_regressions', len(regressions))}"
    )
    return "\n".join(lines)
