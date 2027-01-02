"""Manifest and gear-response helpers shared with StepRefResolver."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult


def load_raw_manifest_json(manifest: Any, registry: Any = None) -> dict[str, Any]:
    """Load the underlying raw manifest JSON dict when a backing file exists."""
    source_path = getattr(manifest, "_source_path", "")
    path: Path | None = Path(str(source_path)) if source_path else None
    if (path is None or not path.is_file()) and registry is not None:
        manifest_id = str(getattr(manifest, "id", "") or "").strip()
        if manifest_id and hasattr(registry, "resolve_uri"):
            try:
                uri = manifest_id if manifest_id.startswith("depot://") else f"depot://{manifest_id}"
                path = Path(registry.resolve_uri(uri))
            except Exception:  # noqa: BLE001
                path = None
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def is_unavailable_response(out: Any) -> bool:
    """Return True when a router response indicates missing/failed intelligence."""
    if not isinstance(out, Mapping):
        return True
    return (
        out.get("ok") is False
        or str(out.get("status", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
        or str(out.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
    )


def unavailable_result(status_key: str, error: str, value: Any = None) -> AlgebraicResult[Any]:
    """Build an honest fail-closed INTELLIGENCE_UNAVAILABLE AlgebraicResult."""
    payload = (
        value
        if value is not None
        else {status_key: "skipped_no_key", "provenance": "intelligence_unavailable", "reason": error}
    )
    return AlgebraicResult(
        value=payload,
        ok=False,
        provenance="intelligence_unavailable",
        verdict="INTELLIGENCE_UNAVAILABLE",
        error=error,
    )


def unavailable_msg(out: Any, default_msg: str) -> str:
    """Extract a readable unavailability message from a router output."""
    if isinstance(out, Mapping):
        return str(out.get("error") or out.get("reason") or default_msg)
    return f"Invalid response type: {type(out).__name__}"


def extract_jev_call_id(out: Mapping[str, Any]) -> str:
    """Extract ``jev_call_id`` from a top-level or nested ``raw`` router response."""
    call_id = out.get("jev_call_id")
    if isinstance(call_id, str) and call_id:
        return call_id
    raw = out.get("raw")
    if isinstance(raw, Mapping):
        nested = raw.get("jev_call_id")
        if isinstance(nested, str) and nested:
            return nested
    return ""


def extract_s1_options(step: Any, raw_json: Mapping[str, Any]) -> Any:
    """Extract choice options for an S1 gate from step params or manifest output_schema."""
    if step is not None and "options" in step.params:
        return step.params["options"]
    schema = raw_json.get("output_schema")
    props = schema.get("properties") if isinstance(schema, Mapping) else None
    cat = props.get("category") if isinstance(props, Mapping) else None
    if isinstance(cat, Mapping) and isinstance(cat.get("enum"), list):
        return list(cat["enum"])
    return None


def pack_declares_gear(raw_json: Mapping[str, Any], gear_names: set[str]) -> bool:
    """Return True if raw manifest JSON declares any gear in *gear_names*."""
    gears = raw_json.get("gears")
    if isinstance(gears, Mapping):
        return any(str(k).lower() in gear_names for k in gears)
    if isinstance(gears, list):
        return any(str(item).lower() in gear_names for item in gears)
    return False


def manifest_has_step_kind(manifest: Any, kinds: frozenset[str]) -> bool:
    """Return True if any declared step in *manifest* has a kind in *kinds*."""
    return any(str(getattr(step, "kind", "")).lower() in kinds for step in (getattr(manifest, "steps", None) or ()))


def match_manifest_step(manifest: Any, ref: str, suffix: str) -> Any:
    """Find a manifest step matching *ref* or trailing *suffix*."""
    for step in getattr(manifest, "steps", None) or ():
        if ref in (getattr(step, "id", ""), getattr(step, "ref", "")) or getattr(step, "id", "") == suffix:
            return step
    return None


def is_self_manifest_uri(base_uri: str, manifest: Any) -> bool:
    """Return True when *base_uri* points at *manifest* itself."""
    normalized = base_uri.strip().rstrip("/")
    if not normalized:
        return False
    candidates: set[str] = set()
    manifest_uri = getattr(manifest, "uri", None)
    if isinstance(manifest_uri, str) and manifest_uri.strip():
        candidates.add(manifest_uri.strip().rstrip("/"))
    manifest_id = getattr(manifest, "id", None)
    if isinstance(manifest_id, str) and manifest_id.strip():
        clean_id = manifest_id.strip().rstrip("/")
        candidates.add(clean_id if clean_id.startswith("depot://") else f"depot://{clean_id}")
    return normalized in candidates


def wrap_receipt_as_result(receipt: Any, ref: str) -> AlgebraicResult[Any]:
    """Convert a SmartScriptRunReceipt (or AlgebraicResult) into an AlgebraicResult."""
    if isinstance(receipt, AlgebraicResult):
        return receipt
    verdict_obj = getattr(receipt, "final_verdict", None)
    verdict = str(
        (verdict_obj.get("verdict") if isinstance(verdict_obj, Mapping) else getattr(verdict_obj, "verdict", None))
        or "ALIGNED"
    )
    ok = str(getattr(receipt, "status", "ok")).lower() == "ok" and verdict not in (
        "VIOLATION",
        "INTELLIGENCE_UNAVAILABLE",
    )
    error = getattr(receipt, "error", None)
    return AlgebraicResult(
        value=getattr(receipt, "outputs", receipt),
        ok=ok,
        provenance=str(getattr(receipt, "provenance", "s0_deterministic")),  # type: ignore[arg-type]
        verdict=verdict,
        evidence_refs=(f"depot:{ref}",),
        error=str(error) if error else None,
    )


__all__ = [
    "extract_jev_call_id",
    "extract_s1_options",
    "is_self_manifest_uri",
    "is_unavailable_response",
    "load_raw_manifest_json",
    "manifest_has_step_kind",
    "match_manifest_step",
    "pack_declares_gear",
    "unavailable_msg",
    "unavailable_result",
    "wrap_receipt_as_result",
]
