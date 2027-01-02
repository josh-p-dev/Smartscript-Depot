"""Human-readable tree explainer and static effect inference for SmartScript packs."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from smartscript_depot.core.registry import PackRegistry

try:
    from smartscript_depot.core.effects import (
        CANONICAL_EFFECTS,
        EFFECT_ORDER,
        join_effects,
        normalize_effect_row,
        order_effects,
    )
except ImportError:  # pragma: no cover - fallback during parallel bootstrap
    CANONICAL_EFFECTS = frozenset({"read_only", "fs_write", "net", "process", "secret_access"})
    EFFECT_ORDER = ("read_only", "fs_write", "net", "process", "secret_access")
    _EFFECT_RANK: dict[str, int] = {name: idx for idx, name in enumerate(EFFECT_ORDER)}

    def normalize_effect_row(
        effects: str | Iterable[str] | None,
        *,
        strict: bool = False,
    ) -> frozenset[str]:
        if effects is None:
            return frozenset({"read_only"})
        raw_items: Iterable[str] = (effects,) if isinstance(effects, str) else effects
        tokens: set[str] = set()
        for item in raw_items:
            for part in item.split(","):
                effect_name = part.strip().lower()
                if not effect_name:
                    continue
                if effect_name == "pure":
                    effect_name = "read_only"
                if strict and effect_name not in CANONICAL_EFFECTS:
                    msg = f"Unknown effect row token: {effect_name!r}"
                    raise ValueError(msg)
                tokens.add(effect_name)
        if not tokens:
            return frozenset({"read_only"})
        if len(tokens) > 1 and "read_only" in tokens:
            tokens.discard("read_only")
        return frozenset(tokens)

    def order_effects(effects: str | Iterable[str] | None) -> tuple[str, ...]:
        normalized = normalize_effect_row(effects)
        return tuple(sorted(normalized, key=lambda name: (_EFFECT_RANK.get(name, len(EFFECT_ORDER)), name)))

    def join_effects(*effect_sets: str | Iterable[str] | None) -> frozenset[str]:
        combined: set[str] = set()
        for effect_set in effect_sets:
            combined.update(normalize_effect_row(effect_set))
        if not combined:
            return frozenset({"read_only"})
        if len(combined) > 1 and "read_only" in combined:
            combined.discard("read_only")
        return frozenset(combined)


__all__ = [
    "build_dry_run_plan",
    "explain_dict",
    "explain_pack",
    "explain_pack_dict",
    "explain_to_dict",
    "extract_input_requirements",
    "format_dry_run_plan",
    "format_execution_trace",
    "format_rich_dry_run_plan",
    "infer_effects",
    "trace_to_dict",
]

_EXTRA_NAMESPACES: tuple[str, ...] = ("org", "meta")

_TOKEN_RE = re.compile(r"[a-z0-9]+")

_FS_WRITE_COMPOUNDS: frozenset[str] = frozenset({"file_write", "fs_write", "write_file", "save_file"})
_FS_WRITE_TOKENS: frozenset[str] = frozenset({"write", "save", "edit", "patch", "fwrite"})

_NET_COMPOUNDS: frozenset[str] = frozenset({"jev_s1", "embedded_s2", "http_get", "http_post"})
_NET_TOKENS: frozenset[str] = frozenset({"llm", "http", "https", "api", "remote", "fetch", "net", "network"})

_PROCESS_TOKENS: frozenset[str] = frozenset({"shell", "exec", "subprocess", "command", "cmd", "proc", "process"})

_SECRET_ACCESS_COMPOUNDS: frozenset[str] = frozenset({"vault_secret", "token_store", "secret_access"})
_SECRET_ACCESS_TOKENS: frozenset[str] = frozenset({"secret", "credential", "keychain"})

_OP_ALIASES: dict[str, str] = {
    "pipe": "Pipe",
    ">>": "Pipe",
    "fanout": "FanOut",
    "fan_out": "FanOut",
    "|": "FanOut",
    "map": "Map",
    "filter": "Filter",
    "recurse": "Recurse",
    "partial": "Partial",
    "fence": "Fence",
    "structurize": "Structurize",
    "ref": "Ref",
    "call": "Call",
}


def _merge_effects(collected: list[tuple[str, ...]]) -> tuple[str, ...]:
    """Compute the aggregate canonical effect union across node effect tuples."""
    return order_effects(join_effects(*collected))


def _format_effects(effects: tuple[str, ...]) -> str:
    """Format an effect tuple as a bracketed annotation row."""
    return f"[effects: {', '.join(effects)}]"


def _collect_strings(value: Any) -> list[str]:
    """Recursively extract lowercase string fragments from a node field."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.lower()]
    if isinstance(value, dict):
        fragments: list[str] = []
        for k, v in value.items():
            if isinstance(k, str):
                fragments.append(k.lower())
            fragments.extend(_collect_strings(v))
        return fragments
    if isinstance(value, (list, tuple, set)):
        fragments = []
        for item in value:
            fragments.extend(_collect_strings(item))
        return fragments
    return []


def infer_effects(node: dict[str, Any]) -> tuple[str, ...]:
    """Infer or normalize canonical side-effect labels for a pack step or expression node.

    Canonical effects are ``"read_only"``, ``"fs_write"``, ``"net"``, ``"process"``,
    and ``"secret_access"``. When *node* declares an ``"effect_row"`` or ``"effects"``
    field (string, list, or tuple), it is normalized and returned directly. Otherwise
    effects are inferred from ``kind``, ``op``, ``type``, ``ref``, and ``params``.
    """
    if not isinstance(node, dict):
        return ("read_only",)

    raw_effects = node.get("effect_row") if node.get("effect_row") is not None else node.get("effects")
    if raw_effects is not None:
        if isinstance(raw_effects, str):
            return order_effects(normalize_effect_row(raw_effects))
        if isinstance(raw_effects, (list, tuple, set)):
            items = [item for item in raw_effects if isinstance(item, str)]
            return order_effects(normalize_effect_row(items))
        return ("read_only",)

    fragments: list[str] = []
    for field in ("kind", "op", "type", "ref", "uri", "target", "fn", "params"):
        if field in node:
            fragments.extend(_collect_strings(node[field]))

    tokens: set[str] = set()
    for frag in fragments:
        tokens.update(_TOKEN_RE.findall(frag))

    joined = " ".join(fragments)
    found: set[str] = set()

    if any(comp in joined for comp in _FS_WRITE_COMPOUNDS) or (tokens & _FS_WRITE_TOKENS):
        found.add("fs_write")
    if any(comp in joined for comp in _NET_COMPOUNDS) or (tokens & _NET_TOKENS):
        found.add("net")
    if tokens & _PROCESS_TOKENS:
        found.add("process")
    if any(comp in joined for comp in _SECRET_ACCESS_COMPOUNDS) or (tokens & _SECRET_ACCESS_TOKENS):
        found.add("secret_access")

    if not found:
        return ("read_only",)
    return order_effects(found)


def _node_op(node: dict[str, Any]) -> str:
    """Resolve the canonical operator name for an expression dict node."""
    raw = node.get("op") or node.get("kind") or node.get("type") or ""
    if not isinstance(raw, str):
        return "Node"
    key = raw.strip().lower()
    if key in _OP_ALIASES:
        return _OP_ALIASES[key]
    return raw.strip() or "Node"


def _extract_children(node: dict[str, Any], keys: tuple[str, ...]) -> list[Any]:
    """Extract child expression nodes from common list or left/right fields."""
    children: list[Any] = []
    for key in keys:
        if key not in node or node[key] is None:
            continue
        val = node[key]
        if isinstance(val, (list, tuple)):
            children.extend(val)
        else:
            children.append(val)
        return children
    if "left" in node and node["left"] is not None:
        children.append(node["left"])
    if "right" in node and node["right"] is not None:
        children.append(node["right"])
    return children


def _format_value(value: Any) -> str:
    """Render a compact single-line representation for node metadata values."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return json.dumps(value, sort_keys=True)


def _infer_string_expr_effects(expr_text: str) -> tuple[str, ...]:
    """Infer effects from a raw string expression."""
    return infer_effects({"ref": expr_text})


def _render_recurse_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    meta: list[str] = []
    depth = node.get("max_depth") if node.get("max_depth") is not None else node.get("depth")
    if depth is not None:
        meta.append(f"max_depth={_format_value(depth)}")
    if node.get("budget") is not None:
        meta.append(f"budget={_format_value(node['budget'])}")
    guard = node.get("cycle_guard") if node.get("cycle_guard") is not None else node.get("visited")
    if guard is not None:
        meta.append(f"cycle_guard={_format_value(guard)}")
    suffix = f" ({', '.join(meta)})" if meta else ""
    body = node.get("body") or node.get("fn") or node.get("step") or node.get("expr")
    return f"Recurse{suffix}", [body] if body is not None else []


def _render_partial_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    target = node.get("fn") or node.get("ref") or node.get("target")
    target_label = f" {target}" if isinstance(target, str) else ""
    bindings: list[str] = []
    for key in ("args", "kwargs", "params"):
        if node.get(key) is not None:
            bindings.append(f"{key}={_format_value(node[key])}")
    suffix = f" ({', '.join(bindings)})" if bindings else ""
    children = [target] if isinstance(target, dict) else []
    return f"Partial{target_label}{suffix}", children


def _render_fence_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    meta = [
        f"{field}={_format_value(node[field])}"
        for field in ("variant", "guard", "mode", "policy", "boundary", "name", "label")
        if node.get(field) is not None
    ]
    suffix = f" ({', '.join(meta)})" if meta else ""
    body = node.get("body") or node.get("expr")
    return f"Fence{suffix}", [body] if body is not None else []


def _render_structurize_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    meta: list[str] = []
    schema = node.get("schema") if node.get("schema") is not None else node.get("output_schema")
    if schema is not None:
        meta.append(f"schema={_format_value(schema)}")
    target = node.get("target")
    if isinstance(target, str):
        meta.append(f"target={target}")
    suffix = f" ({', '.join(meta)})" if meta else ""
    body = node.get("body") or node.get("expr")
    if body is not None:
        children = [body]
    elif isinstance(target, dict):
        children = [target]
    else:
        children = []
    return f"Structurize{suffix}", children


def _render_pipe_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    return "Pipe (>>)", _extract_children(node, ("steps", "children", "nodes", "args"))


def _render_fanout_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    return "FanOut (|)", _extract_children(node, ("branches", "children", "nodes", "args"))


def _render_map_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    target = node.get("fn") or node.get("body") or node.get("expr") or node.get("target")
    return "Map", [target] if target is not None else []


def _render_filter_node(node: dict[str, Any]) -> tuple[str, list[Any]]:
    target = node.get("predicate") or node.get("fn") or node.get("body") or node.get("expr")
    return "Filter", [target] if target is not None else []


_OP_DESCRIBERS = {
    "Pipe": _render_pipe_node,
    "FanOut": _render_fanout_node,
    "Map": _render_map_node,
    "Filter": _render_filter_node,
    "Recurse": _render_recurse_node,
    "Partial": _render_partial_node,
    "Fence": _render_fence_node,
    "Structurize": _render_structurize_node,
}


def _describe_expr_node(op: str, node: dict[str, Any]) -> tuple[str, list[Any]]:
    """Return the header label and child expression nodes for a dict expression node."""
    describer = _OP_DESCRIBERS.get(op)
    if describer is not None:
        return describer(node)
    if op in ("Ref", "Call"):
        target = node.get("ref") or node.get("uri") or node.get("target") or "unknown"
        return f"{op}({target})", []

    ref = node.get("ref") or node.get("uri")
    label = f"{op}({ref})" if ref else op
    children = _extract_children(node, ("steps", "children", "nodes", "branches", "args"))
    for single_key in ("body", "fn", "expr"):
        if single_key in node and node[single_key] is not None:
            children.append(node[single_key])
    return label, children


def _render_expr_node(
    node: Any,
    indent: int,
    lines: list[str],
    all_effects: list[tuple[str, ...]],
) -> tuple[str, ...]:
    """Recursively render an algebraic expression node into *lines*."""
    pad = "  " * indent

    if isinstance(node, str):
        eff = _infer_string_expr_effects(node)
        all_effects.append(eff)
        lines.append(f"{pad}- {node} {_format_effects(eff)}")
        return eff

    if not isinstance(node, dict):
        eff = ("read_only",)
        all_effects.append(eff)
        lines.append(f"{pad}- {_format_value(node)} {_format_effects(eff)}")
        return eff

    op = _node_op(node)
    own_eff = infer_effects(node)
    header, children = _describe_expr_node(op, node)

    child_effects: list[tuple[str, ...]] = []
    child_lines: list[str] = []
    for child in children:
        child_effects.append(_render_expr_node(child, indent + 1, child_lines, all_effects))

    has_declared_effects = (
        ("effect_row" in node and node["effect_row"] is not None)
        or ("effects" in node and node["effects"] is not None)
    )
    node_eff = own_eff if has_declared_effects else _merge_effects([own_eff, *child_effects])
    all_effects.append(node_eff)

    lines.append(f"{pad}- {header} {_format_effects(node_eff)}")
    lines.extend(child_lines)
    return node_eff


def _render_steps(
    steps: list[Any],
    heading: str,
    lines: list[str],
    all_effects: list[tuple[str, ...]],
) -> None:
    """Render a DAG steps list into *lines*."""
    lines.append(f"{heading}:")
    for raw_step in steps:
        if not isinstance(raw_step, dict):
            eff = ("read_only",)
            all_effects.append(eff)
            lines.append(f"  - {_format_value(raw_step)} {_format_effects(eff)}")
            continue
        step_id = str(raw_step.get("id") or "unnamed")
        kind = str(raw_step.get("kind") or raw_step.get("op") or raw_step.get("type") or "step")
        ref = raw_step.get("ref") or raw_step.get("uri")
        deps = raw_step.get("depends_on") or []
        eff = infer_effects(raw_step)
        all_effects.append(eff)

        parts = [f"{step_id} [{kind}]"]
        if ref:
            parts.append(f"ref={ref}")
        if deps:
            dep_str = ", ".join(str(d) for d in deps) if isinstance(deps, (list, tuple)) else str(deps)
            parts.append(f"depends_on=[{dep_str}]")
        lines.append(f"  - {' '.join(parts)} {_format_effects(eff)}")


def _render_explanation(data: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Build the readable tree text and aggregate effect tuple for a manifest dict."""
    pack_id = str(data.get("id") or "unknown")
    uri = str(data.get("uri") or f"depot://{pack_id}")
    name = str(data.get("name") or pack_id)
    version = str(data.get("version") or "0.0.0")
    schema_version = str(data.get("schema_version") or "unknown")

    lines: list[str] = [
        f"Pack: {uri}",
        f"  id: {pack_id}",
        f"  name: {name}",
        f"  version: {version}",
        f"  schema_version: {schema_version}",
    ]

    maturity = data.get("maturity") if data.get("maturity") is not None else data.get("maturity_meta")
    if isinstance(maturity, dict):
        lines.append("Maturity:")
        for field in (
            "stage",
            "provenance",
            "fallback_ref",
            "usage_count",
            "expiry",
            "created_utc",
            "expiry_utc",
            "gc_policy",
            "reason",
        ):
            if field in maturity and maturity[field] is not None:
                lines.append(f"  {field}: {maturity[field]}")

    all_effects: list[tuple[str, ...]] = []
    root_effects = data.get("effect_row") if data.get("effect_row") is not None else data.get("effects")
    if root_effects is not None:
        all_effects.append(infer_effects({"effect_row": root_effects}))

    has_expr = "expr" in data and data["expr"] is not None
    if has_expr:
        lines.append("Expression:")
        _render_expr_node(data["expr"], 1, lines, all_effects)

    steps = data.get("steps")
    if isinstance(steps, list) and steps:
        heading = "Execution Steps" if has_expr else "Steps"
        _render_steps(steps, heading, lines, all_effects)

    aggregate = _merge_effects(all_effects)
    lines.append(f"Aggregate Effects: {', '.join(aggregate)}")

    return "\n".join(lines), aggregate


def explain_dict(data: dict[str, Any]) -> str:
    """Render a SmartScript pack manifest dictionary as a readable text tree."""
    explanation, _ = _render_explanation(data)
    return explanation


def _structure_step(raw_step: Any) -> dict[str, Any]:
    """Normalize a raw manifest step into a structured dictionary."""
    if not isinstance(raw_step, dict):
        return {
            "id": _format_value(raw_step),
            "kind": "step",
            "ref": None,
            "depends_on": [],
            "effects": ["read_only"],
        }
    deps = raw_step.get("depends_on") or []
    if isinstance(deps, (list, tuple)):
        depends_on = [str(d) for d in deps]
    elif deps:
        depends_on = [str(deps)]
    else:
        depends_on = []
    ref = raw_step.get("ref") or raw_step.get("uri")
    return {
        "id": str(raw_step.get("id") or "unnamed"),
        "kind": str(raw_step.get("kind") or raw_step.get("op") or raw_step.get("type") or "step"),
        "ref": str(ref) if ref is not None else None,
        "depends_on": depends_on,
        "effects": list(infer_effects(raw_step)),
    }


def explain_to_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Return a structured explanation dictionary with parity to :func:`explain_dict`."""
    pack_id = str(data.get("id") or "unknown")
    uri = str(data.get("uri") or f"depot://{pack_id}")
    name = str(data.get("name") or pack_id)
    version = str(data.get("version") or "0.0.0")
    schema_version = str(data.get("schema_version") or "unknown")
    maturity = data.get("maturity") if data.get("maturity") is not None else data.get("maturity_meta")
    raw_steps = data.get("steps")
    steps = [_structure_step(step) for step in raw_steps] if isinstance(raw_steps, list) else []
    explanation, aggregate = _render_explanation(data)
    return {
        "id": pack_id,
        "uri": uri,
        "name": name,
        "version": version,
        "schema_version": schema_version,
        "maturity": dict(maturity) if isinstance(maturity, dict) else None,
        "has_expr": "expr" in data and data["expr"] is not None,
        "steps": steps,
        "aggregate_effects": list(aggregate),
        "explanation": explanation,
    }


def _build_default_registry() -> PackRegistry:
    """Build a default PackRegistry including org and meta namespaces when present."""
    registry = PackRegistry()
    packs_dir = Path(__file__).resolve().parent / "packs"
    for ns in _EXTRA_NAMESPACES:
        ns_dir = packs_dir / ns
        if ns_dir.is_dir():
            registry.register_root(ns, ns_dir)
    return registry


def _load_pack_dict(
    pack_uri_or_path: str | Path,
    registry: PackRegistry | None = None,
) -> dict[str, Any]:
    """Resolve a SmartScript pack URI or filesystem path and load its JSON object."""
    active_registry = registry if registry is not None else _build_default_registry()
    path = active_registry.resolve_uri(str(pack_uri_or_path))
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        msg = f"Expected JSON object in pack manifest: {pack_uri_or_path!r}"
        raise TypeError(msg)
    return data


def explain_pack(pack_uri_or_path: str | Path, registry: PackRegistry | None = None) -> str:
    """Resolve a SmartScript pack URI or filesystem path and return its explained tree."""
    return explain_dict(_load_pack_dict(pack_uri_or_path, registry))


def explain_pack_dict(
    pack_uri_or_path: str | Path,
    registry: PackRegistry | None = None,
) -> dict[str, Any]:
    """Resolve a SmartScript pack URI or filesystem path and return its structured explanation."""
    return explain_to_dict(_load_pack_dict(pack_uri_or_path, registry))


def _normalize_receipt_dict(receipt: dict[str, Any] | Any) -> dict[str, Any]:
    """Convert a receipt object with ``to_dict()`` or a mapping into a plain dict."""
    if hasattr(receipt, "to_dict") and callable(receipt.to_dict):
        raw = receipt.to_dict()
        return raw if isinstance(raw, dict) else {}
    return receipt if isinstance(receipt, dict) else {}


def _extract_float(value: Any) -> float | None:
    """Return *value* as a float when it is a non-boolean numeric value."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _extract_verdict_text(raw_verdict: Any) -> str | None:
    """Extract a concise verdict string from a verdict dict or scalar."""
    if isinstance(raw_verdict, dict):
        text = raw_verdict.get("verdict")
        return str(text) if text else None
    if raw_verdict:
        return str(raw_verdict)
    return None


def _summarize_trace_step(
    step: str,
    kind: str,
    status: str,
    ref: str | None,
    verdict: str | None,
    error: str | None,
) -> str:
    """Build a crisp plain-English one-line summary for a traced step."""
    parts = [f"{step} ({kind}): {status}"]
    if ref:
        parts.append(f"ref={ref}")
    if verdict:
        parts.append(f"verdict={verdict}")
    if error:
        parts.append(f"error={error}")
    return ", ".join(parts)


def _flatten_expr_trace(
    trace_items: list[Any],
    depth: int,
    entries: list[dict[str, Any]],
) -> None:
    """Flatten inner expression trace entries at *depth*."""
    for t_item in trace_items:
        if isinstance(t_item, dict):
            step = str(
                t_item.get("step")
                or t_item.get("node")
                or t_item.get("op")
                or t_item.get("label")
                or "expr_node"
            )
            kind = str(t_item.get("kind") or t_item.get("op") or "expr")
            status = str(t_item.get("status") or ("error" if t_item.get("error") else "ok"))
            ref_raw = t_item.get("ref") or t_item.get("uri")
            ref = str(ref_raw) if ref_raw else None
            prov_raw = t_item.get("provenance")
            provenance = str(prov_raw) if prov_raw else None
            verdict = _extract_verdict_text(t_item.get("verdict"))
            error = str(t_item["error"]) if t_item.get("error") else None
            latency_ms = _extract_float(t_item.get("latency_ms"))
            cost_usd = _extract_float(t_item.get("cost_usd"))
        else:
            step = str(t_item)
            kind = "expr"
            status = "ok"
            ref = None
            provenance = None
            verdict = None
            error = None
            latency_ms = None
            cost_usd = None

        entries.append(
            {
                "index": len(entries) + 1,
                "depth": depth,
                "step": step,
                "kind": kind,
                "status": status,
                "ref": ref,
                "provenance": provenance,
                "summary": _summarize_trace_step(step, kind, status, ref, verdict, error),
                "latency_ms": latency_ms,
                "cost_usd": cost_usd,
            }
        )


def _flatten_step_receipts(
    step_receipts: list[Any],
    depth: int,
    entries: list[dict[str, Any]],
) -> None:
    """Recursively flatten DAG step receipts, nested sub-receipts, and expr traces."""
    for item in step_receipts:
        if not isinstance(item, dict):
            step = _format_value(item)
            entries.append(
                {
                    "index": len(entries) + 1,
                    "depth": depth,
                    "step": step,
                    "kind": "step",
                    "status": "unknown",
                    "ref": None,
                    "provenance": None,
                    "summary": _summarize_trace_step(step, "step", "unknown", None, None, None),
                    "latency_ms": None,
                    "cost_usd": None,
                }
            )
            continue

        output = item.get("output") if isinstance(item.get("output"), dict) else {}
        step = str(item.get("step") or item.get("id") or "unnamed")
        kind = str(item.get("kind") or item.get("op") or "step")
        status = str(item.get("status") or "unknown")
        ref_raw = item.get("ref") or item.get("uri")
        ref = str(ref_raw) if ref_raw else None
        prov_raw = item.get("provenance") or output.get("provenance") or output.get("backend")
        provenance = str(prov_raw) if prov_raw else None
        raw_verdict = item.get("verdict") if item.get("verdict") is not None else output.get("verdict")
        verdict = _extract_verdict_text(raw_verdict)
        raw_error = item.get("error") if item.get("error") is not None else output.get("error")
        error = str(raw_error) if raw_error else None
        raw_latency = item.get("latency_ms") if item.get("latency_ms") is not None else output.get("latency_ms")
        raw_cost = item.get("cost_usd") if item.get("cost_usd") is not None else output.get("cost_usd")

        entries.append(
            {
                "index": len(entries) + 1,
                "depth": depth,
                "step": step,
                "kind": kind,
                "status": status,
                "ref": ref,
                "provenance": provenance,
                "summary": _summarize_trace_step(step, kind, status, ref, verdict, error),
                "latency_ms": _extract_float(raw_latency),
                "cost_usd": _extract_float(raw_cost),
            }
        )

        sub_receipt = item.get("sub_receipt")
        if isinstance(sub_receipt, dict):
            sub_steps = sub_receipt.get("step_receipts")
            if isinstance(sub_steps, list):
                _flatten_step_receipts(sub_steps, depth + 1, entries)

        expr_trace = item.get("trace")
        if isinstance(expr_trace, list):
            _flatten_expr_trace(expr_trace, depth + 1, entries)


def trace_to_dict(receipt: dict[str, Any] | Any) -> list[dict[str, Any]]:
    """Flatten a run receipt (dict or object with ``to_dict()``) into structured trace entries."""
    data = _normalize_receipt_dict(receipt)
    step_receipts = data.get("step_receipts")
    if not isinstance(step_receipts, list):
        return []
    entries: list[dict[str, Any]] = []
    _flatten_step_receipts(step_receipts, 0, entries)
    return entries


def format_execution_trace(receipt: dict[str, Any] | Any) -> str:
    """Render a plain-English execution timeline from a SmartScript run receipt."""
    data = _normalize_receipt_dict(receipt)
    script_id = str(data.get("script_id") or "unknown")
    status = str(data.get("status") or "unknown")
    entries = trace_to_dict(data)

    lines = [f"Execution Trace ({script_id}, status={status}):"]
    if not entries:
        lines.append("  (no steps executed)")
    else:
        for entry in entries:
            indent = "  " * entry["depth"]
            lines.append(f"{indent}{entry['index']}. {entry['summary']}")
    lines.append(f"Summary: {len(entries)} step(s) traced, final status={status}")
    return "\n".join(lines)


def format_dry_run_plan(
    manifest_dict: dict[str, Any],
    ordered_steps: list[dict[str, Any]],
) -> str:
    """Render a plain-English dry-run execution plan for a manifest and ordered steps."""
    pack_id = str(manifest_dict.get("id") or "unknown")
    uri = str(manifest_dict.get("uri") or f"depot://{pack_id}")

    lines: list[str] = [
        f"Dry Run Plan: {uri} (id={pack_id})",
        "Dry Run: 0 steps executed",
    ]

    uses = manifest_dict.get("uses")
    if isinstance(uses, (list, tuple)) and uses:
        lines.append(f"Uses: {', '.join(str(u) for u in uses)}")
    elif isinstance(uses, str) and uses:
        lines.append(f"Uses: {uses}")

    has_expr = "expr" in manifest_dict and manifest_dict["expr"] is not None
    if has_expr:
        lines.append("Expression: present")

    all_effects: list[tuple[str, ...]] = []
    root_effects = (
        manifest_dict.get("effect_row")
        if manifest_dict.get("effect_row") is not None
        else manifest_dict.get("effects")
    )
    if root_effects is not None:
        all_effects.append(infer_effects({"effect_row": root_effects}))
    if has_expr:
        _render_expr_node(manifest_dict["expr"], 1, [], all_effects)

    lines.append("Steps:")
    if not ordered_steps:
        lines.append("  (none)")
    else:
        for idx, raw_step in enumerate(ordered_steps, start=1):
            if not isinstance(raw_step, dict):
                eff = ("read_only",)
                all_effects.append(eff)
                lines.append(f"  {idx}. {_format_value(raw_step)} {_format_effects(eff)}")
                continue
            step_id = str(raw_step.get("id") or "unnamed")
            kind = str(raw_step.get("kind") or raw_step.get("op") or raw_step.get("type") or "step")
            ref = raw_step.get("ref") or raw_step.get("uri")
            deps = raw_step.get("depends_on") or []
            eff = infer_effects(raw_step)
            all_effects.append(eff)

            parts = [f"{step_id} [{kind}]"]
            if ref:
                parts.append(f"ref={ref}")
            if deps:
                dep_str = (
                    ", ".join(str(d) for d in deps)
                    if isinstance(deps, (list, tuple))
                    else str(deps)
                )
                parts.append(f"depends_on=[{dep_str}]")
            lines.append(f"  {idx}. {' '.join(parts)} {_format_effects(eff)}")

    aggregate = _merge_effects(all_effects)
    lines.append(f"Aggregate Effects: {', '.join(aggregate)}")
    return "\n".join(lines)


_EFFECT_RISK_DESCRIPTIONS: dict[str, str] = {
    "read_only": "Read-only inspection; no filesystem, network, process, or secret mutations.",
    "fs_write": "May write, modify, or create files on the local filesystem.",
    "net": "May make outbound network or remote API/LLM calls.",
    "process": "May spawn local subprocesses or shell commands.",
    "secret_access": "May read secrets, credentials, tokens, or keychain entries.",
}

_TEMPLATE_REF_RE = re.compile(r"(?:\{\{|\$\{)\s*(?:input\.|params\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\}\}|\})")


def _collect_template_params(value: Any, found: list[str]) -> None:
    """Recursively collect referenced input parameter names from template placeholders."""
    if isinstance(value, str):
        for match in _TEMPLATE_REF_RE.finditer(value):
            name = match.group(1)
            if name not in found:
                found.append(name)
        return
    if isinstance(value, dict):
        for item in value.values():
            _collect_template_params(item, found)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _collect_template_params(item, found)


def _normalize_schema_property(name: str, spec: Any, *, required: bool) -> dict[str, Any]:
    """Normalize a single JSON-Schema property entry for dry-run plan output."""
    if not isinstance(spec, dict):
        return {
            "name": name,
            "type": "any",
            "required": required,
            "enum": None,
            "default": None,
            "description": None,
        }
    raw_type = spec.get("type")
    if isinstance(raw_type, list):
        prop_type = "|".join(str(item) for item in raw_type)
    elif raw_type is not None:
        prop_type = str(raw_type)
    else:
        prop_type = "any"
    raw_enum = spec.get("enum")
    enum_vals = list(raw_enum) if isinstance(raw_enum, (list, tuple)) else None
    desc = str(spec["description"]) if spec.get("description") is not None else None
    return {
        "name": name,
        "type": prop_type,
        "required": required,
        "enum": enum_vals,
        "default": spec.get("default"),
        "description": desc,
    }


def extract_input_requirements(manifest_dict: dict[str, Any]) -> dict[str, Any]:
    """Extract required and optional input specifications from a pack manifest.

    Uses ``input_schema`` when present. Otherwise infers referenced input parameters
    from manifest ``params`` and template placeholders inside ``steps`` and ``expr``.
    """
    schema = manifest_dict.get("input_schema")
    if isinstance(schema, dict):
        raw_required = schema.get("required") or []
        required_names: list[str] = []
        if isinstance(raw_required, (list, tuple)):
            for item in raw_required:
                name = str(item).strip()
                if name and name not in required_names:
                    required_names.append(name)

        properties = schema.get("properties")
        prop_map = properties if isinstance(properties, dict) else {}

        required_inputs: list[dict[str, Any]] = []
        optional_inputs: list[dict[str, Any]] = []
        seen: set[str] = set()

        for name in required_names:
            seen.add(name)
            required_inputs.append(_normalize_schema_property(name, prop_map.get(name), required=True))

        for name, spec in prop_map.items():
            key = str(name)
            if key in seen:
                continue
            seen.add(key)
            is_req = isinstance(spec, dict) and spec.get("required") is True
            entry = _normalize_schema_property(key, spec, required=is_req)
            if is_req:
                required_inputs.append(entry)
            else:
                optional_inputs.append(entry)

        return {
            "source": "input_schema",
            "required": required_inputs,
            "optional": optional_inputs,
            "all": [*required_inputs, *optional_inputs],
        }

    inferred_required: list[dict[str, Any]] = []
    inferred_optional: list[dict[str, Any]] = []
    seen_inferred: set[str] = set()

    params = manifest_dict.get("params")
    if isinstance(params, dict):
        for key, value in params.items():
            name = str(key).strip()
            if not name or name in seen_inferred:
                continue
            seen_inferred.add(name)
            inferred_optional.append(
                {
                    "name": name,
                    "type": type(value).__name__ if value is not None else "any",
                    "required": False,
                    "enum": None,
                    "default": value,
                    "description": None,
                }
            )

    template_names: list[str] = []
    if "steps" in manifest_dict:
        _collect_template_params(manifest_dict["steps"], template_names)
    if "expr" in manifest_dict:
        _collect_template_params(manifest_dict["expr"], template_names)

    for name in template_names:
        if name in seen_inferred:
            continue
        seen_inferred.add(name)
        inferred_required.append(
            {
                "name": name,
                "type": "any",
                "required": True,
                "enum": None,
                "default": None,
                "description": "Inferred from manifest template reference.",
            }
        )

    source = "inferred" if (inferred_required or inferred_optional) else "none"
    return {
        "source": source,
        "required": inferred_required,
        "optional": inferred_optional,
        "all": [*inferred_required, *inferred_optional],
    }


def _extract_abilities(manifest_dict: dict[str, Any]) -> list[str]:
    """Extract declared pack ability identifiers as a deduplicated list."""
    raw = manifest_dict.get("abilities")
    abilities: list[str] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            token = str(item).strip()
            if token and token not in abilities:
                abilities.append(token)
    elif isinstance(raw, str) and raw.strip():
        abilities.append(raw.strip())
    single = manifest_dict.get("ability")
    if isinstance(single, str) and single.strip() and single.strip() not in abilities:
        abilities.append(single.strip())
    return abilities


def _normalize_uses(raw_uses: Any) -> list[str]:
    if isinstance(raw_uses, (list, tuple)):
        return [str(item) for item in raw_uses if str(item).strip()]
    if isinstance(raw_uses, str) and raw_uses.strip():
        return [raw_uses.strip()]
    return []


def build_dry_run_plan(
    manifest_dict: dict[str, Any],
    ordered_steps: list[dict[str, Any]],
    *,
    trust_summary: dict[str, Any] | None = None,
    source_path: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic structured dry-run execution plan dictionary."""
    pack_id = str(manifest_dict.get("id") or "unknown")
    uri = str(manifest_dict.get("uri") or f"depot://{pack_id}")
    name = str(manifest_dict.get("name") or pack_id)
    version = str(manifest_dict.get("version") or "0.0.0")
    schema_version = str(manifest_dict.get("schema_version") or "unknown")
    description = (
        str(manifest_dict["description"])
        if manifest_dict.get("description") is not None
        else None
    )
    extends = manifest_dict.get("extends")

    all_effects: list[tuple[str, ...]] = []
    root_effects_raw = (
        manifest_dict.get("effect_row")
        if manifest_dict.get("effect_row") is not None
        else manifest_dict.get("effects")
    )
    declared_effect_row: list[str] = []
    if root_effects_raw is not None:
        declared = infer_effects({"effect_row": root_effects_raw})
        declared_effect_row = list(declared)
        all_effects.append(declared)

    has_expr = "expr" in manifest_dict and manifest_dict["expr"] is not None
    expr_lines: list[str] = []
    if has_expr:
        _render_expr_node(manifest_dict["expr"], 1, expr_lines, all_effects)

    structured_steps: list[dict[str, Any]] = []
    for idx, raw_step in enumerate(ordered_steps, start=1):
        step_info = _structure_step(raw_step)
        all_effects.append(tuple(step_info["effects"]))
        structured_steps.append({"index": idx, **step_info})

    aggregate = _merge_effects(all_effects)
    risk_descriptions = [
        {
            "effect": eff,
            "description": _EFFECT_RISK_DESCRIPTIONS.get(
                eff,
                f"Declares or infers effect '{eff}'.",
            ),
        }
        for eff in aggregate
    ]

    default_trust: dict[str, Any] = {
        "status": "unsigned",
        "algorithm": None,
        "key_id": None,
        "payload_sha384": None,
        "source_path": source_path,
        "envelope_path": None,
        "revoked": False,
        "reason": "No signature or trust envelope evaluated.",
    }
    trust_block = dict(default_trust)
    if isinstance(trust_summary, dict):
        trust_block.update(trust_summary)

    return {
        "schema_version": "depot.plan.v1",
        "dry_run": True,
        "steps_executed": 0,
        "pack": {
            "id": pack_id,
            "uri": uri,
            "name": name,
            "version": version,
            "schema_version": schema_version,
            "description": description,
            "source_path": source_path,
            "extends": extends,
        },
        "uses": _normalize_uses(manifest_dict.get("uses")),
        "inputs": extract_input_requirements(manifest_dict),
        "capabilities": {
            "abilities": _extract_abilities(manifest_dict),
            "declared_effect_row": declared_effect_row,
            "aggregate_effects": list(aggregate),
            "risk_descriptions": risk_descriptions,
        },
        "trust": trust_block,
        "has_expr": has_expr,
        "expr_summary": expr_lines,
        "steps": structured_steps,
    }


def _format_input_entry(entry: dict[str, Any]) -> str:
    """Format a single input specification line for plain-English plan output."""
    parts = [f"{entry.get('name', 'unknown')} ({entry.get('type', 'any')})"]
    enum_vals = entry.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        parts.append(f"enum={enum_vals}")
    if entry.get("default") is not None:
        parts.append(f"default={_format_value(entry['default'])}")
    if entry.get("description"):
        parts.append(f"- {entry['description']}")
    return " ".join(parts)


def format_rich_dry_run_plan(plan: dict[str, Any]) -> str:
    """Render a structured dry-run plan dictionary as plain-English text."""
    pack = plan.get("pack") if isinstance(plan.get("pack"), dict) else {}
    uri = str(pack.get("uri") or "depot://unknown")
    pack_id = str(pack.get("id") or "unknown")
    version = str(pack.get("version") or "0.0.0")

    lines: list[str] = [
        f"Dry Run Plan: {uri} (id={pack_id}, version={version})",
        "Dry Run: 0 steps executed",
    ]
    if pack.get("source_path"):
        lines.append(f"Source: {pack['source_path']}")
    if pack.get("extends"):
        ext = pack["extends"]
        ext_text = ", ".join(str(item) for item in ext) if isinstance(ext, list) else str(ext)
        lines.append(f"Extends: {ext_text}")
    uses = plan.get("uses") or []
    if uses:
        lines.append(f"Uses: {', '.join(str(item) for item in uses)}")

    trust = plan.get("trust") if isinstance(plan.get("trust"), dict) else {}
    lines.append("Trust:")
    lines.append(f"  status: {trust.get('status', 'unsigned')}")
    if trust.get("algorithm"):
        lines.append(f"  algorithm: {trust['algorithm']}")
    if trust.get("key_id"):
        lines.append(f"  key_id: {trust['key_id']}")
    if trust.get("payload_sha384"):
        lines.append(f"  payload_sha384: {trust['payload_sha384']}")
    lines.append(f"  revoked: {bool(trust.get('revoked', False))}")
    if trust.get("reason"):
        lines.append(f"  reason: {trust['reason']}")

    inputs = plan.get("inputs") if isinstance(plan.get("inputs"), dict) else {}
    req_inputs = inputs.get("required") or []
    opt_inputs = inputs.get("optional") or []
    lines.append(f"Inputs (source={inputs.get('source', 'none')}):")
    if not req_inputs and not opt_inputs:
        lines.append("  (none)")
    else:
        for entry in req_inputs:
            lines.append(f"  - [required] {_format_input_entry(entry)}")
        for entry in opt_inputs:
            lines.append(f"  - [optional] {_format_input_entry(entry)}")

    caps = plan.get("capabilities") if isinstance(plan.get("capabilities"), dict) else {}
    abilities = caps.get("abilities") or []
    agg_effects = caps.get("aggregate_effects") or ["read_only"]
    lines.append("Capabilities & Permissions:")
    lines.append(f"  abilities: {', '.join(abilities) if abilities else '(none)'}")
    lines.append(f"  aggregate_effects: {', '.join(agg_effects)}")
    for risk in caps.get("risk_descriptions") or []:
        if isinstance(risk, dict):
            lines.append(f"  - {risk.get('effect', 'unknown')}: {risk.get('description', '')}")

    expr_summary = plan.get("expr_summary") or []
    if expr_summary:
        lines.append("Expression:")
        lines.extend(expr_summary)

    steps = plan.get("steps") or []
    lines.append("Steps:")
    if not steps:
        lines.append("  (none)")
    else:
        for step in steps:
            if not isinstance(step, dict):
                continue
            idx = step.get("index", "?")
            step_id = str(step.get("id") or "unnamed")
            kind = str(step.get("kind") or "step")
            parts = [f"{step_id} [{kind}]"]
            if step.get("ref"):
                parts.append(f"ref={step['ref']}")
            deps = step.get("depends_on") or []
            if deps:
                parts.append(f"depends_on=[{', '.join(str(d) for d in deps)}]")
            eff = tuple(step.get("effects") or ("read_only",))
            lines.append(f"  {idx}. {' '.join(parts)} {_format_effects(eff)}")

    lines.append(f"Aggregate Effects: {', '.join(agg_effects)}")
    return "\n".join(lines)
