"""Human-readable tree explainer and static effect inference for SmartScript packs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from smartscript_depot.core.registry import PackRegistry

__all__ = ["explain_pack", "explain_dict", "infer_effects"]

_CANONICAL_EFFECTS: tuple[str, ...] = ("read_only", "fs_write", "net", "process")
_EFFECT_ORDER: dict[str, int] = {name: idx for idx, name in enumerate(_CANONICAL_EFFECTS)}

_EXTRA_NAMESPACES: tuple[str, ...] = ("org", "meta")

_TOKEN_RE = re.compile(r"[a-z0-9]+")

_FS_WRITE_COMPOUNDS: frozenset[str] = frozenset({"file_write", "fs_write", "write_file", "save_file"})
_FS_WRITE_TOKENS: frozenset[str] = frozenset({"write", "save", "edit", "patch", "fwrite"})

_NET_COMPOUNDS: frozenset[str] = frozenset({"jev_s1", "embedded_s2", "http_get", "http_post"})
_NET_TOKENS: frozenset[str] = frozenset({"llm", "http", "https", "api", "remote", "fetch", "net", "network"})

_PROCESS_TOKENS: frozenset[str] = frozenset({"shell", "exec", "subprocess", "command", "cmd", "proc", "process"})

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


def _order_effects(effects: set[str]) -> tuple[str, ...]:
    """Return a deterministic tuple ordered by canonical effect precedence."""
    cleaned = {eff.strip().lower() for eff in effects if eff and eff.strip()}
    if not cleaned:
        return ("read_only",)
    side_effects = {eff for eff in cleaned if eff != "read_only"}
    ordered_pool = side_effects if side_effects else {"read_only"}
    return tuple(sorted(ordered_pool, key=lambda eff: (_EFFECT_ORDER.get(eff, len(_CANONICAL_EFFECTS)), eff)))


def _merge_effects(collected: list[tuple[str, ...]]) -> tuple[str, ...]:
    """Compute the aggregate canonical effect union across node effect tuples."""
    merged: set[str] = set()
    for group in collected:
        merged.update(group)
    return _order_effects(merged)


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

    Canonical effects are ``"read_only"``, ``"fs_write"``, ``"net"``, and ``"process"``.
    When *node* declares an ``"effects"`` field (string, list, or tuple), it is normalized
    and returned directly. Otherwise effects are inferred from ``kind``, ``op``, ``type``,
    ``ref``, and ``params``.
    """
    if not isinstance(node, dict):
        return ("read_only",)

    if "effects" in node and node["effects"] is not None:
        raw_effects = node["effects"]
        declared: set[str] = set()
        if isinstance(raw_effects, str):
            for part in raw_effects.split(","):
                if part.strip():
                    declared.add(part.strip().lower())
        elif isinstance(raw_effects, (list, tuple, set)):
            for item in raw_effects:
                if isinstance(item, str) and item.strip():
                    declared.add(item.strip().lower())
        return _order_effects(declared)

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

    if not found:
        return ("read_only",)
    return _order_effects(found)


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
        if isinstance(val, list):
            children.extend(val)
        elif isinstance(val, tuple):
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
    child_effects: list[tuple[str, ...]] = []
    child_lines: list[str] = []

    header_parts: list[str] = []
    if op == "Pipe":
        header_parts.append("Pipe (>>)")
        children = _extract_children(node, ("steps", "nodes", "args"))
        for child in children:
            child_effects.append(_render_expr_node(child, indent + 1, child_lines, all_effects))
    elif op == "FanOut":
        header_parts.append("FanOut (|)")
        children = _extract_children(node, ("branches", "nodes", "args"))
        for child in children:
            child_effects.append(_render_expr_node(child, indent + 1, child_lines, all_effects))
    elif op == "Map":
        header_parts.append("Map")
        target = node.get("fn") or node.get("body") or node.get("expr") or node.get("target")
        if target is not None:
            child_effects.append(_render_expr_node(target, indent + 1, child_lines, all_effects))
    elif op == "Filter":
        header_parts.append("Filter")
        target = node.get("predicate") or node.get("fn") or node.get("body") or node.get("expr")
        if target is not None:
            child_effects.append(_render_expr_node(target, indent + 1, child_lines, all_effects))
    elif op == "Recurse":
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
        header_parts.append(f"Recurse{suffix}")
        body = node.get("body") or node.get("fn") or node.get("step") or node.get("expr")
        if body is not None:
            child_effects.append(_render_expr_node(body, indent + 1, child_lines, all_effects))
    elif op == "Partial":
        target = node.get("fn") or node.get("ref") or node.get("target")
        target_label = f" {target}" if isinstance(target, str) else ""
        bindings: list[str] = []
        if node.get("args") is not None:
            bindings.append(f"args={_format_value(node['args'])}")
        if node.get("kwargs") is not None:
            bindings.append(f"kwargs={_format_value(node['kwargs'])}")
        if node.get("params") is not None:
            bindings.append(f"params={_format_value(node['params'])}")
        suffix = f" ({', '.join(bindings)})" if bindings else ""
        header_parts.append(f"Partial{target_label}{suffix}")
        if isinstance(target, dict):
            child_effects.append(_render_expr_node(target, indent + 1, child_lines, all_effects))
    elif op == "Fence":
        meta = []
        for field in ("mode", "policy", "boundary", "name"):
            if node.get(field) is not None:
                meta.append(f"{field}={_format_value(node[field])}")
        suffix = f" ({', '.join(meta)})" if meta else ""
        header_parts.append(f"Fence{suffix}")
        body = node.get("body") or node.get("expr")
        if body is not None:
            child_effects.append(_render_expr_node(body, indent + 1, child_lines, all_effects))
    elif op == "Structurize":
        meta = []
        schema = node.get("schema") if node.get("schema") is not None else node.get("output_schema")
        if schema is not None:
            meta.append(f"schema={_format_value(schema)}")
        target = node.get("target")
        if isinstance(target, str):
            meta.append(f"target={target}")
        suffix = f" ({', '.join(meta)})" if meta else ""
        header_parts.append(f"Structurize{suffix}")
        body = node.get("body") or node.get("expr")
        if body is not None:
            child_effects.append(_render_expr_node(body, indent + 1, child_lines, all_effects))
        elif isinstance(target, dict):
            child_effects.append(_render_expr_node(target, indent + 1, child_lines, all_effects))
    elif op in ("Ref", "Call"):
        target = node.get("ref") or node.get("uri") or node.get("target") or "unknown"
        header_parts.append(f"{op}({target})")
    else:
        ref = node.get("ref") or node.get("uri")
        label = f"{op}({ref})" if ref else op
        header_parts.append(label)
        for child in _extract_children(node, ("steps", "nodes", "branches", "args")):
            child_effects.append(_render_expr_node(child, indent + 1, child_lines, all_effects))
        for single_key in ("body", "fn", "expr"):
            if single_key in node and node[single_key] is not None:
                child_effects.append(_render_expr_node(node[single_key], indent + 1, child_lines, all_effects))

    node_eff = own_eff if "effects" in node and node["effects"] is not None else _merge_effects([own_eff, *child_effects])
    all_effects.append(node_eff)

    lines.append(f"{pad}- {''.join(header_parts)} {_format_effects(node_eff)}")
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


def explain_dict(data: dict[str, Any]) -> str:
    """Render a SmartScript pack manifest dictionary as a readable text tree."""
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

    maturity = data.get("maturity")
    if isinstance(maturity, dict):
        lines.append("Maturity:")
        for field in ("stage", "provenance", "fallback_ref", "usage_count", "expiry", "reason"):
            if field in maturity and maturity[field] is not None:
                lines.append(f"  {field}: {maturity[field]}")

    all_effects: list[tuple[str, ...]] = []
    if "effects" in data and data["effects"] is not None:
        all_effects.append(infer_effects({"effects": data["effects"]}))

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

    return "\n".join(lines)


def _build_default_registry() -> PackRegistry:
    """Build a default PackRegistry including org and meta namespaces when present."""
    registry = PackRegistry()
    packs_dir = Path(__file__).resolve().parent / "packs"
    for ns in _EXTRA_NAMESPACES:
        ns_dir = packs_dir / ns
        if ns_dir.is_dir():
            registry.register_root(ns, ns_dir)
    return registry


def explain_pack(pack_uri_or_path: str | Path, registry: PackRegistry | None = None) -> str:
    """Resolve a SmartScript pack URI or filesystem path and return its explained tree."""
    active_registry = registry if registry is not None else _build_default_registry()
    path = active_registry.resolve_uri(str(pack_uri_or_path))
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in pack manifest: {pack_uri_or_path!r}")
    return explain_dict(data)
