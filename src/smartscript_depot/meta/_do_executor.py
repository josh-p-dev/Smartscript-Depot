"""Live pack execution helper for `DoRouter.dispatch()` (`ROUTE_TO_EXISTING` / `AUTO_COMPOSE_NOW`)."""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from typing import Any

from smartscript_depot.core.dag import DagManifest, DagValidationError
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_NON_OK_RECEIPT_STATUSES = frozenset({"error", "violation"})


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _is_consent_sidecar(entry: Mapping[str, Any]) -> bool:
    uri = str(entry.get("uri") or "").lower()
    path = str(entry.get("path") or "").lower()
    return uri.endswith(".consent") or path.endswith(".consent.json")


def _resolve_existing_pack_uri(
    intent: str,
    context: Mapping[str, Any],
    decision: Mapping[str, Any],
    registry: PackRegistry,
) -> str | None:
    """Resolve the target pack URI for `ROUTE_TO_EXISTING`, or None if no pack matches."""
    explicit = context.get("pack_uri") or decision.get("pack_uri")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    raw_intent = intent.strip().lower()
    if not raw_intent:
        return None

    packs = [p for p in registry.list_packs() if not _is_consent_sidecar(p)]
    if not packs:
        return None

    for entry in packs:
        uri = str(entry.get("uri") or "")
        pack_id = str(entry.get("id") or "")
        rel = uri.removeprefix("depot://").lower()
        if raw_intent in {uri.lower(), pack_id.lower(), rel}:
            return uri

    intent_tokens = _tokenize(raw_intent)
    if not intent_tokens:
        return None

    best_uri: str | None = None
    best_overlap = 0
    for entry in packs:
        uri = str(entry.get("uri") or "")
        haystack = " ".join(
            (
                uri.removeprefix("depot://"),
                str(entry.get("id") or ""),
                str(entry.get("ability") or ""),
            )
        )
        overlap = len(intent_tokens & _tokenize(haystack))
        if overlap > best_overlap:
            best_overlap = overlap
            best_uri = uri
    return best_uri if best_overlap > 0 else None


def _steps_from_expr_string(expr: str) -> list[dict[str, Any]]:
    parts = [part.strip() for part in expr.split("|") if part.strip()]
    if not parts:
        parts = ["noop"]
    steps: list[dict[str, Any]] = []
    prev_id: str | None = None
    for idx, part in enumerate(parts):
        step_id = f"s0_{idx}"
        node: dict[str, Any] = {
            "id": step_id,
            "kind": "s0",
            "params": {"action": "echo", "op": part},
        }
        if prev_id is not None:
            node["depends_on"] = [prev_id]
        steps.append(node)
        prev_id = step_id
    return steps


def _manifest_from_composed(
    composed: Mapping[str, Any],
    intent: str,
) -> DagManifest | None:
    """Convert a `SmartScriptComposer.compose()` result into an executable `DagManifest`."""
    record = composed.get("record")
    record_map = record if isinstance(record, Mapping) else {}
    raw_manifest = composed.get("manifest") or record_map.get("manifest")
    if not isinstance(raw_manifest, Mapping):
        return None

    data: dict[str, Any] = dict(raw_manifest)
    script_id = str(record_map.get("script_id") or data.get("id") or "composed-ephemeral")
    data.setdefault("id", script_id)
    data.setdefault("name", intent or script_id)

    raw_expr = data.get("expr")
    raw_steps = data.get("steps")
    if isinstance(raw_expr, str):
        data["expr"] = None
        if not isinstance(raw_steps, list) or not raw_steps:
            data["steps"] = _steps_from_expr_string(raw_expr)
    elif raw_expr is None and (not isinstance(raw_steps, list) or not raw_steps):
        data["steps"] = _steps_from_expr_string("noop")

    try:
        return DagManifest.from_dict(data)
    except DagValidationError:
        return None


def _run_target(
    active_executor: DagExecutor,
    target: str | DagManifest,
    context: Mapping[str, Any],
    *,
    pack_uri: str,
) -> tuple[dict[str, Any], float, str | None]:
    t_start = time.perf_counter()
    try:
        receipt = active_executor.execute(target, context=dict(context))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        LookupError,
        PackNotFoundError,
    ) as exc:
        execute_ms = (time.perf_counter() - t_start) * 1000.0
        return (
            {
                "status": "error",
                "pack_uri": pack_uri,
                "error": f"{type(exc).__name__}: {exc}",
            },
            execute_ms,
            "error",
        )

    execute_ms = (time.perf_counter() - t_start) * 1000.0
    receipt_dict = receipt.to_dict() if hasattr(receipt, "to_dict") else dict(receipt)
    receipt_status = str(receipt_dict.get("status") or "ok")
    payload: dict[str, Any] = {
        "status": receipt_status,
        "pack_uri": pack_uri,
        "script_id": receipt_dict.get("script_id"),
        "run_id": receipt_dict.get("run_id"),
        "provenance": receipt_dict.get("provenance"),
        "outputs": receipt_dict.get("outputs", {}),
        "step_receipts": receipt_dict.get("step_receipts", []),
        "run_receipt": receipt_dict,
    }
    error_status = "error" if receipt_status in _NON_OK_RECEIPT_STATUSES else None
    return payload, execute_ms, error_status


def execute_routed_pack(
    *,
    route: str,
    intent: str,
    context: Mapping[str, Any],
    decision: Mapping[str, Any],
    registry: PackRegistry,
    executor: DagExecutor | None = None,
    composed: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, float, str | None]:
    """Execute a routed or auto-composed pack via `DagExecutor`, returning `(result, ms, err)`."""
    active_executor = executor if executor is not None else DagExecutor(registry=registry)

    if route == "ROUTE_TO_EXISTING":
        pack_uri = _resolve_existing_pack_uri(intent, context, decision, registry)
        if pack_uri is None:
            return {"status": "skipped", "reason": "no_matching_pack"}, 0.0, None
        return _run_target(active_executor, pack_uri, context, pack_uri=pack_uri)

    if route == "AUTO_COMPOSE_NOW":
        if not isinstance(composed, Mapping):
            return None, 0.0, None
        composed_uri = composed.get("pack_uri")
        if isinstance(composed_uri, str) and composed_uri.strip():
            uri = composed_uri.strip()
            return _run_target(active_executor, uri, context, pack_uri=uri)
        manifest = _manifest_from_composed(composed, intent)
        if manifest is None:
            return {"status": "skipped", "reason": "no_runnable_manifest"}, 0.0, None
        record = composed.get("record")
        record_map = record if isinstance(record, Mapping) else {}
        pack_uri = f"depot://ephemeral/{record_map.get('script_id') or manifest.id}"
        return _run_target(active_executor, manifest, context, pack_uri=pack_uri)

    return None, 0.0, None
