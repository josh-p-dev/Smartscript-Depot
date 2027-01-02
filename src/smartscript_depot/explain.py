"""Human-readable tree explainer and static effect inference for SmartScript packs.

Runtime trace flattening and dry-run plan formatting live in
``smartscript_depot._explain_trace`` and are re-exported here for 100%
backward compatibility.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from smartscript_depot._explain_receipt_diff import (
    diff_execution_receipts,
    format_receipt_diff,
)
from smartscript_depot._explain_trace import (
    _EFFECT_RISK_DESCRIPTIONS,
    _TEMPLATE_REF_RE,
    _collect_template_params,
    _extract_abilities,
    _extract_float,
    _extract_verdict_text,
    _flatten_expr_trace,
    _flatten_step_receipts,
    _format_effects,
    _format_input_entry,
    _format_value,
    _normalize_receipt_dict,
    _normalize_schema_property,
    _normalize_uses,
    _structure_step,
    _summarize_trace_step,
    build_dry_run_plan,
    extract_input_requirements,
    format_dry_run_plan,
    format_execution_trace,
    format_rich_dry_run_plan,
    trace_to_dict,
)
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
    "diff_execution_receipts",
    "explain_dict",
    "explain_pack",
    "explain_pack_dict",
    "explain_to_dict",
    "extract_input_requirements",
    "format_dry_run_plan",
    "format_execution_trace",
    "format_receipt_diff",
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

_REEXPORTED_TRACE_INTERNALS = (
    _EFFECT_RISK_DESCRIPTIONS,
    _TEMPLATE_REF_RE,
    _collect_template_params,
    _extract_abilities,
    _extract_float,
    _extract_verdict_text,
    _flatten_expr_trace,
    _flatten_step_receipts,
    _format_input_entry,
    _normalize_receipt_dict,
    _normalize_schema_property,
    _normalize_uses,
    _structure_step,
    _summarize_trace_step,
)


def _merge_effects(collected: list[tuple[str, ...]]) -> tuple[str, ...]:
    """Compute the aggregate canonical effect union across node effect tuples."""
    return order_effects(join_effects(*collected))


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
