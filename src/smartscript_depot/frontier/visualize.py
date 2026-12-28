from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_COMBINATOR_CANONICAL: dict[str, str] = {
    "pipe": "Pipe",
    ">>": "Pipe",
    "seq": "Pipe",
    "sequence": "Pipe",
    "compose": "Pipe",
    "fanout": "FanOut",
    "fan_out": "FanOut",
    "fan-out": "FanOut",
    "|": "FanOut",
    "parallel": "FanOut",
    "par": "FanOut",
    "recurse": "Recurse",
    "rec": "Recurse",
    "loop": "Recurse",
    "fix": "Recurse",
    "fence": "Fence",
    "barrier": "Fence",
    "sync": "Fence",
    "store": "Store",
    "memo": "Store",
    "cache": "Store",
    "race": "Race",
    "any": "Race",
    "tournament": "Race",
    "speculate": "Speculate",
    "spec": "Speculate",
    "speculative": "Speculate",
}

_COMBINATOR_DISPLAY: dict[str, str] = {
    "Pipe": "Pipe >>",
    "FanOut": "FanOut |",
    "Recurse": "Recurse",
    "Fence": "Fence",
    "Store": "Store",
    "Race": "Race",
    "Speculate": "Speculate",
}

_VALID_STAGES = ("S0", "S1", "S2", "S3")

_HTML_TAG_RE = re.compile(r"<[^>]*>")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass
class _VizNode:
    node_id: str
    label: str
    combinator: str = ""
    kind: str = ""
    ref: str = ""
    stage: str = ""
    fallback_ref: str = ""
    effect_row: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    on_error: str = ""
    description: str = ""
    latency_ms: float | None = None
    cost_usd: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    children: list[_VizNode] = field(default_factory=list)
    edge_kind: str = "flow"


@dataclass
class _VizGraph:
    manifest_id: str
    name: str
    version: str
    schema_version: str
    stage: str
    fallback_ref: str
    effect_row: tuple[str, ...]
    root: _VizNode | None
    nodes: list[_VizNode]
    edges: list[tuple[str, str, str]]  # (src_id, dst_id, kind: "flow" | "fallback")
    mode: str  # "tree" | "dag" | "empty"


def _load_obj(source: Any) -> dict[str, Any]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError(f"Expected JSON object in manifest file: {path.name}")
        return data
    if isinstance(source, Mapping):
        return dict(source)
    to_dict = getattr(source, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, Mapping):
            return dict(data)
    raise TypeError(f"Unsupported manifest type: {type(source).__name__}")


def _load_receipt(source: Any) -> dict[str, Any]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        raise ValueError(f"Expected JSON object in receipt file: {path.name}")
    if isinstance(source, Mapping):
        return dict(source)
    to_dict = getattr(source, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, Mapping):
            return dict(data)
    return {"raw": str(source)}


def _normalize_stage(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().upper()
    if text in _VALID_STAGES:
        return text
    for stage in _VALID_STAGES:
        if text.startswith(stage) and (len(text) == 2 or not text[2].isdigit()):
            return stage
    return ""


def _normalize_effects(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return ()
        parts = [p.strip() for p in re.split(r"[,;\s]+", cleaned) if p.strip()]
        return tuple(dict.fromkeys(parts))
    if isinstance(value, (set, frozenset)):
        return tuple(sorted(str(x).strip() for x in value if str(x).strip()))
    if isinstance(value, Mapping):
        return tuple(sorted(str(k).strip() for k in value if str(k).strip()))
    if isinstance(value, Iterable):
        items: list[str] = []
        for x in value:
            s = str(x).strip()
            if s and s not in items:
                items.append(s)
        return tuple(items)
    s = str(value).strip()
    return (s,) if s else ()


def _normalize_combinator(raw: Any) -> str:
    if raw is None:
        return ""
    key = str(raw).strip().lower()
    return _COMBINATOR_CANONICAL.get(key, "")


def _extract_maturity(data: Mapping[str, Any]) -> tuple[str, str]:
    stage = ""
    fallback_ref = ""

    sources: list[Mapping[str, Any]] = [data]
    for container_key in ("maturity", "maturity_meta", "meta", "metadata", "params"):
        sub = data.get(container_key)
        if isinstance(sub, Mapping):
            sources.append(sub)
            for inner_key in ("maturity", "maturity_meta"):
                inner = sub.get(inner_key)
                if isinstance(inner, Mapping):
                    sources.append(inner)

    for src in sources:
        if not stage:
            for key in ("stage", "maturity_stage", "ratchet_stage"):
                if src.get(key) is not None:
                    candidate = _normalize_stage(src.get(key))
                    if candidate:
                        stage = candidate
                        break
        if not fallback_ref:
            for key in ("fallback_ref", "fallback"):
                val = src.get(key)
                if isinstance(val, str) and val.strip():
                    fallback_ref = val.strip()
                    break

    return stage, fallback_ref


def _extract_effect_row(data: Mapping[str, Any]) -> tuple[str, ...]:
    for key in ("effect_row", "effects"):
        if key in data and data[key] is not None:
            eff = _normalize_effects(data[key])
            if eff:
                return eff
    for container_key in ("metadata", "meta", "params"):
        sub = data.get(container_key)
        if isinstance(sub, Mapping):
            for key in ("effect_row", "effects"):
                if key in sub and sub[key] is not None:
                    eff = _normalize_effects(sub[key])
                    if eff:
                        return eff
    return ()


def _to_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _is_expr_dict(data: Mapping[str, Any]) -> bool:
    for key in ("op", "combinator", "operator", "expr_type"):
        if key in data and _normalize_combinator(data[key]):
            return True
    for key in ("type", "kind"):
        if key in data and _normalize_combinator(data[key]):
            return True
    return any(k in data for k in ("children", "branches", "left", "right", "candidates", "operands"))


def _combinator_display(combinator: str) -> str:
    return _COMBINATOR_DISPLAY.get(combinator, combinator)


def _node_label_text(data: Mapping[str, Any], fallback: str) -> str:
    for key in ("label", "name", "id", "ref", "fn", "action", "uri"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return fallback


class _IdCounter:
    def __init__(self) -> None:
        self._n = 0

    def next_id(self) -> str:
        nid = f"n{self._n}"
        self._n += 1
        return nid


def _parse_expr(raw: Any, counter: _IdCounter, edge_kind: str = "flow") -> _VizNode:
    if isinstance(raw, str):
        label = raw.strip() or "leaf"
        return _VizNode(
            node_id=counter.next_id(),
            label=label,
            kind="leaf",
            ref=label,
            edge_kind=edge_kind,
        )
    if not isinstance(raw, Mapping):
        label = str(raw).strip() or "leaf"
        return _VizNode(node_id=counter.next_id(), label=label, kind="leaf", edge_kind=edge_kind)

    combinator = ""
    for key in ("op", "combinator", "operator", "expr_type", "type", "kind"):
        if key in raw:
            comb = _normalize_combinator(raw.get(key))
            if comb:
                combinator = comb
                break

    stage, fallback_ref = _extract_maturity(raw)
    effect_row = _extract_effect_row(raw)
    raw_kind = str(raw.get("kind") or raw.get("type") or "").strip()
    raw_ref = str(raw.get("ref") or "").strip()
    desc = str(raw.get("description") or raw.get("purpose") or "").strip()
    latency_ms = _to_float(raw.get("latency_ms") or raw.get("duration_ms") or raw.get("max_latency_ms"))
    cost_usd = _to_float(raw.get("cost_usd") or raw.get("usd"))

    default_label = _combinator_display(combinator) if combinator else (raw_kind or "node")
    label = _node_label_text(raw, default_label)

    extra: dict[str, Any] = {}
    for k in ("max_depth", "iters", "iterations", "key", "timeout_ms", "quorum", "on_error", "params"):
        if k in raw and raw[k] is not None:
            extra[k] = raw[k]

    node = _VizNode(
        node_id=counter.next_id(),
        label=label,
        combinator=combinator,
        kind=raw_kind,
        ref=raw_ref,
        stage=stage,
        fallback_ref=fallback_ref,
        effect_row=effect_row,
        on_error=str(raw.get("on_error") or "").strip(),
        description=desc,
        latency_ms=latency_ms,
        cost_usd=cost_usd,
        extra=extra,
        edge_kind=edge_kind,
    )

    child_items: list[tuple[Any, str]] = []
    for list_key in ("children", "stages", "branches", "operands", "nodes", "steps", "args", "items", "candidates", "contestants", "arms", "competitors"):
        val = raw.get(list_key)
        if isinstance(val, list):
            for item in val:
                child_items.append((item, "flow"))

    for pair_key in ("left", "right"):
        if pair_key in raw and raw[pair_key] is not None:
            child_items.append((raw[pair_key], "flow"))

    for single_key in ("body", "inner", "expr", "target", "primary", "child", "subexpr", "fast", "slow", "draft", "verify", "verifier", "speculative"):
        val = raw.get(single_key)
        if isinstance(val, Mapping):
            child_items.append((val, "flow"))

    fb_val = raw.get("fallback")
    if isinstance(fb_val, Mapping):
        child_items.append((fb_val, "fallback"))

    for child_raw, c_edge_kind in child_items:
        node.children.append(_parse_expr(child_raw, counter, edge_kind=c_edge_kind))

    return node


def _flatten_tree(
    root: _VizNode,
) -> tuple[list[_VizNode], list[tuple[str, str, str]]]:
    nodes: list[_VizNode] = []
    edges: list[tuple[str, str, str]] = []
    fallback_node_ids: dict[str, str] = {}
    label_to_id: dict[str, str] = {}

    def _collect(node: _VizNode) -> None:
        nodes.append(node)
        if node.label and node.label not in label_to_id:
            label_to_id[node.label] = node.node_id
        if node.ref and node.ref not in label_to_id:
            label_to_id[node.ref] = node.node_id
        for child in node.children:
            edges.append((node.node_id, child.node_id, child.edge_kind))
            _collect(child)

    _collect(root)

    # Wire dashed edges for fallback_ref metadata
    for node in list(nodes):
        fb = node.fallback_ref
        if not fb:
            continue
        target_id = label_to_id.get(fb) or fallback_node_ids.get(fb)
        if target_id is None:
            target_id = f"fb_{len(fallback_node_ids)}"
            fallback_node_ids[fb] = target_id
            fb_node = _VizNode(
                node_id=target_id,
                label=f"Fallback: {fb}",
                kind="fallback",
                ref=fb,
                edge_kind="fallback",
            )
            nodes.append(fb_node)
        edges.append((node.node_id, target_id, "fallback"))

    return nodes, edges


def _parse_steps_dag(
    raw_steps: list[Any],
    counter: _IdCounter,
) -> tuple[list[_VizNode], list[tuple[str, str, str]], _VizNode | None]:
    by_raw_id: dict[str, _VizNode] = {}
    nodes: list[_VizNode] = []
    raw_deps: list[tuple[str, str]] = []

    for idx, step in enumerate(raw_steps):
        if isinstance(step, str):
            raw_id = step.strip() or f"step_{idx}"
            node = _VizNode(
                node_id=counter.next_id(),
                label=raw_id,
                kind="step",
                ref=raw_id,
            )
            by_raw_id[raw_id] = node
            nodes.append(node)
            continue
        if not isinstance(step, Mapping):
            continue

        raw_id = str(step.get("id") or step.get("name") or f"step_{idx}").strip()
        combinator = ""
        for key in ("op", "combinator", "operator", "type", "kind"):
            comb = _normalize_combinator(step.get(key))
            if comb:
                combinator = comb
                break
        stage, fallback_ref = _extract_maturity(step)
        effect_row = _extract_effect_row(step)
        deps_raw = step.get("depends_on") or step.get("deps") or ()
        if isinstance(deps_raw, str):
            deps = (deps_raw.strip(),) if deps_raw.strip() else ()
        elif isinstance(deps_raw, Iterable):
            deps = tuple(str(d).strip() for d in deps_raw if str(d).strip())
        else:
            deps = ()

        label = str(step.get("name") or raw_id).strip()
        node = _VizNode(
            node_id=counter.next_id(),
            label=label,
            combinator=combinator,
            kind=str(step.get("kind") or step.get("type") or "step").strip(),
            ref=str(step.get("ref") or "").strip(),
            stage=stage,
            fallback_ref=fallback_ref,
            effect_row=effect_row,
            depends_on=deps,
            on_error=str(step.get("on_error") or "").strip(),
            description=str(step.get("description") or step.get("purpose") or "").strip(),
            latency_ms=_to_float(step.get("latency_ms") or step.get("duration_ms") or step.get("max_latency_ms")),
            cost_usd=_to_float(step.get("cost_usd") or step.get("usd")),
            extra={"params": step.get("params")} if step.get("params") else {},
        )
        by_raw_id[raw_id] = node
        nodes.append(node)
        for dep in deps:
            raw_deps.append((dep, raw_id))

    edges: list[tuple[str, str, str]] = []
    children_map: dict[str, list[str]] = {n.node_id: [] for n in nodes}
    has_parent: set[str] = set()

    for dep_raw_id, dst_raw_id in raw_deps:
        src_node = by_raw_id.get(dep_raw_id)
        dst_node = by_raw_id.get(dst_raw_id)
        if src_node is not None and dst_node is not None:
            edges.append((src_node.node_id, dst_node.node_id, "flow"))
            children_map[src_node.node_id].append(dst_node.node_id)
            has_parent.add(dst_node.node_id)

    # Wire fallback_ref dashed edges
    fallback_node_ids: dict[str, str] = {}
    for node in list(nodes):
        fb = node.fallback_ref
        if not fb:
            continue
        target = by_raw_id.get(fb)
        if target is not None:
            edges.append((node.node_id, target.node_id, "fallback"))
        else:
            target_id = fallback_node_ids.get(fb)
            if target_id is None:
                target_id = f"fb_{len(fallback_node_ids)}"
                fallback_node_ids[fb] = target_id
                nodes.append(
                    _VizNode(
                        node_id=target_id,
                        label=f"Fallback: {fb}",
                        kind="fallback",
                        ref=fb,
                        edge_kind="fallback",
                    )
                )
            edges.append((node.node_id, target_id, "fallback"))

    # Build a synthetic root only for convenience; ASCII renderer handles DAG directly
    root = next((n for n in nodes if n.node_id not in has_parent), nodes[0] if nodes else None)
    return nodes, edges, root


def _parse_gears_dict(gears: Mapping[str, Any], counter: _IdCounter) -> _VizNode:
    pipe = _VizNode(
        node_id=counter.next_id(),
        label="Pipe >>",
        combinator="Pipe",
        kind="gears",
    )
    for gear_name, gear_data in gears.items():
        if not isinstance(gear_data, Mapping):
            continue
        stage = _normalize_stage(gear_name)
        g_node = _VizNode(
            node_id=counter.next_id(),
            label=str(gear_name),
            kind=str(gear_data.get("ability") or "gear"),
            stage=stage,
            effect_row=_extract_effect_row(gear_data),
            description=str(gear_data.get("purpose") or "").strip(),
            latency_ms=_to_float(gear_data.get("max_latency_ms")),
        )
        pipe.children.append(g_node)
    return pipe


def _parse_manifest(source: Any) -> _VizGraph:
    data = _load_obj(source)
    counter = _IdCounter()

    manifest_id = str(data.get("id") or data.get("uri") or data.get("name") or "manifest").strip()
    name = str(data.get("name") or manifest_id).strip()
    version = str(data.get("version") or "").strip()
    schema_version = str(data.get("schema_version") or "").strip()
    stage, fallback_ref = _extract_maturity(data)
    effect_row = _extract_effect_row(data)

    if isinstance(data.get("expr"), Mapping):
        root = _parse_expr(data["expr"], counter)
        if not root.stage and stage:
            root.stage = stage
        if not root.fallback_ref and fallback_ref:
            root.fallback_ref = fallback_ref
        if not root.effect_row and effect_row:
            root.effect_row = effect_row
        nodes, edges = _flatten_tree(root)
        return _VizGraph(
            manifest_id=manifest_id,
            name=name,
            version=version,
            schema_version=schema_version,
            stage=stage,
            fallback_ref=fallback_ref,
            effect_row=effect_row,
            root=root,
            nodes=nodes,
            edges=edges,
            mode="tree",
        )

    if _is_expr_dict(data):
        root = _parse_expr(data, counter)
        nodes, edges = _flatten_tree(root)
        return _VizGraph(
            manifest_id=manifest_id,
            name=name,
            version=version,
            schema_version=schema_version,
            stage=stage or root.stage,
            fallback_ref=fallback_ref or root.fallback_ref,
            effect_row=effect_row or root.effect_row,
            root=root,
            nodes=nodes,
            edges=edges,
            mode="tree",
        )

    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list):
        raw_steps = data.get("nodes")
    if isinstance(raw_steps, list) and raw_steps:
        nodes, edges, root = _parse_steps_dag(raw_steps, counter)
        return _VizGraph(
            manifest_id=manifest_id,
            name=name,
            version=version,
            schema_version=schema_version,
            stage=stage,
            fallback_ref=fallback_ref,
            effect_row=effect_row,
            root=root,
            nodes=nodes,
            edges=edges,
            mode="dag",
        )

    gears = data.get("gears")
    if isinstance(gears, Mapping) and gears:
        root = _parse_gears_dict(gears, counter)
        nodes, edges = _flatten_tree(root)
        return _VizGraph(
            manifest_id=manifest_id,
            name=name,
            version=version,
            schema_version=schema_version,
            stage=stage,
            fallback_ref=fallback_ref,
            effect_row=effect_row,
            root=root,
            nodes=nodes,
            edges=edges,
            mode="tree",
        )

    empty_root = _VizNode(
        node_id=counter.next_id(),
        label=name,
        kind="manifest",
        stage=stage,
        fallback_ref=fallback_ref,
        effect_row=effect_row,
    )
    return _VizGraph(
        manifest_id=manifest_id,
        name=name,
        version=version,
        schema_version=schema_version,
        stage=stage,
        fallback_ref=fallback_ref,
        effect_row=effect_row,
        root=empty_root,
        nodes=[empty_root],
        edges=[],
        mode="empty",
    )


def _format_node_badges(node: _VizNode) -> str:
    parts: list[str] = []
    if node.combinator:
        parts.append(f"[{_combinator_display(node.combinator)}]")
    elif node.kind:
        parts.append(f"[{node.kind}]")
    parts.append(node.label)
    if node.ref and node.ref != node.label:
        parts.append(f"ref={node.ref}")
    if node.stage:
        parts.append(f"stage={node.stage}")
    if node.fallback_ref:
        parts.append(f"fallback={node.fallback_ref}")
    if node.effect_row:
        parts.append("effects={" + ",".join(node.effect_row) + "}")
    if node.depends_on:
        parts.append("depends_on=[" + ",".join(node.depends_on) + "]")
    if node.edge_kind == "fallback":
        parts.append("(fallback)")
    return " ".join(parts)


def render_ascii_tree(manifest: Any) -> str:
    """Render a SmartScript manifest or expr dict as a crisp Unicode ASCII tree."""
    graph = _parse_manifest(manifest)

    header_parts = [graph.name]
    if graph.version:
        header_parts.append(f"v{graph.version}")
    if graph.schema_version:
        header_parts.append(f"({graph.schema_version})")
    if graph.stage:
        header_parts.append(f"stage={graph.stage}")
    if graph.fallback_ref:
        header_parts.append(f"fallback={graph.fallback_ref}")
    if graph.effect_row:
        header_parts.append("effects={" + ",".join(graph.effect_row) + "}")

    lines: list[str] = [" ".join(header_parts)]

    if graph.mode == "dag":
        flow_children: dict[str, list[str]] = {n.node_id: [] for n in graph.nodes}
        fb_targets: dict[str, list[str]] = {n.node_id: [] for n in graph.nodes}
        has_parent: set[str] = set()
        node_by_id = {n.node_id: n for n in graph.nodes}

        for src, dst, kind in graph.edges:
            if kind == "fallback":
                fb_targets.setdefault(src, []).append(dst)
            else:
                flow_children.setdefault(src, []).append(dst)
                has_parent.add(dst)

        roots = [
            n
            for n in graph.nodes
            if n.kind != "fallback" and n.node_id not in has_parent
        ]
        if not roots and graph.nodes:
            roots = [graph.nodes[0]]

        def _render_dag_node(nid: str, prefix: str, is_last: bool, stack: frozenset[str]) -> None:
            node = node_by_id[nid]
            connector = "└── " if is_last else "├── "
            if nid in stack:
                lines.append(f"{prefix}{connector}{node.label} (cycle)")
                return
            lines.append(f"{prefix}{connector}{_format_node_badges(node)}")
            next_prefix = prefix + ("    " if is_last else "│   ")
            next_stack = stack | {nid}
            children = [(cid, "flow") for cid in flow_children.get(nid, [])]
            for fid in fb_targets.get(nid, []):
                if fid not in flow_children.get(nid, []):
                    children.append((fid, "fallback"))
            for idx, (cid, c_kind) in enumerate(children):
                child_last = idx == len(children) - 1
                if c_kind == "fallback":
                    c_node = node_by_id[cid]
                    c_conn = "└── " if child_last else "├── "
                    lines.append(f"{next_prefix}{c_conn}⋯ fallback → {c_node.label}")
                else:
                    _render_dag_node(cid, next_prefix, child_last, next_stack)

        for idx, root_node in enumerate(roots):
            _render_dag_node(root_node.node_id, "", idx == len(roots) - 1, frozenset())
        return "\n".join(lines)

    if graph.root is not None:
        def _render_tree_node(node: _VizNode, prefix: str, is_last: bool) -> None:
            connector = "└── " if is_last else "├── "
            lines.append(f"{prefix}{connector}{_format_node_badges(node)}")
            next_prefix = prefix + ("    " if is_last else "│   ")
            for idx, child in enumerate(node.children):
                _render_tree_node(child, next_prefix, idx == len(node.children) - 1)

        _render_tree_node(graph.root, "", True)

    return "\n".join(lines)


def _sanitize_mermaid_label(text: str) -> str:
    """Strip HTML tags and sanitize quotes/brackets for safe Mermaid quoted labels."""
    cleaned = _HTML_TAG_RE.sub("", text)
    cleaned = cleaned.replace("<", "‹")
    cleaned = cleaned.replace('"', "'")
    cleaned = cleaned.replace("[", "(").replace("]", ")")
    cleaned = cleaned.replace("{", "(").replace("}", ")")
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned or "node"


def _mermaid_node_label(node: _VizNode) -> str:
    title = node.label
    details: list[str] = []
    if node.combinator:
        comb_disp = _combinator_display(node.combinator)
        if comb_disp.lower() != title.lower():
            details.append(comb_disp)
    elif node.kind and node.kind not in ("leaf", "step", "manifest"):
        details.append(node.kind)
    if node.stage:
        details.append(node.stage)
    if node.effect_row:
        details.append("fx: " + ",".join(node.effect_row))
    if node.fallback_ref:
        details.append(f"fb: {node.fallback_ref}")
    if details:
        raw = f"{title} ({'; '.join(details)})"
    else:
        raw = title
    return _sanitize_mermaid_label(raw)


def render_mermaid(manifest: Any) -> str:
    """Render a SmartScript manifest or expr dict as a valid Mermaid `flowchart LR` graph."""
    graph = _parse_manifest(manifest)
    lines: list[str] = ["flowchart LR"]

    for node in graph.nodes:
        safe_label = _mermaid_node_label(node)
        lines.append(f'    {node.node_id}["{safe_label}"]')

    seen_edges: set[tuple[str, str, str]] = set()
    for src, dst, kind in graph.edges:
        key = (src, dst, kind)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        if kind == "fallback":
            lines.append(f"    {src} -.->|fallback| {dst}")
        else:
            lines.append(f"    {src} --> {dst}")

    return "\n".join(lines)


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _normalize_manifests(manifests: Any) -> list[_VizGraph]:
    if isinstance(manifests, (Mapping, str, Path)) or hasattr(manifests, "to_dict"):
        return [_parse_manifest(manifests)]
    if isinstance(manifests, Iterable):
        return [_parse_manifest(m) for m in manifests]
    return [_parse_manifest(manifests)]


def _normalize_receipts(receipts: Any) -> list[dict[str, Any]]:
    if receipts is None:
        return []
    if isinstance(receipts, (Mapping, str, Path)) or hasattr(receipts, "to_dict"):
        return [_load_receipt(receipts)]
    if isinstance(receipts, Iterable):
        return [_load_receipt(r) for r in receipts]
    return [_load_receipt(receipts)]


def _extract_telemetry(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    latencies: dict[str, list[float]] = {"s0": [], "s1": [], "s2": []}
    costs: list[dict[str, Any]] = []
    verdict_counts: dict[str, int] = {}
    deltas: list[dict[str, Any]] = []

    def _add_latency(stage_key: str, val: Any) -> None:
        num = _to_float(val)
        if num is None or num < 0:
            return
        sk = stage_key.strip().lower()
        if sk.startswith("s0") or sk in ("det", "extract"):
            latencies["s0"].append(num)
        elif sk.startswith("s1") or sk in ("jev_s1", "gate"):
            latencies["s1"].append(num)
        elif sk.startswith("s2") or sk in ("embedded_s2", "reason", "escalate_s2", "agentic_explore"):
            latencies["s2"].append(num)

    for idx, rec in enumerate(receipts):
        label = str(rec.get("script_id") or rec.get("manifest_id") or rec.get("run_id") or f"run-{idx + 1}")

        # Latencies from stage maps
        for map_key in ("stage_latencies_ms", "latencies_ms", "timings_ms", "timings"):
            stage_map = rec.get(map_key)
            if isinstance(stage_map, Mapping):
                for sk, sv in stage_map.items():
                    _add_latency(str(sk), sv)

        for stage_key in ("s0", "s1", "s2"):
            for suffix in ("_ms", "_latency_ms", "_duration_ms"):
                if f"{stage_key}{suffix}" in rec:
                    _add_latency(stage_key, rec.get(f"{stage_key}{suffix}"))

        # Step receipts
        step_receipts = rec.get("step_receipts")
        if isinstance(step_receipts, list):
            for sr in step_receipts:
                if not isinstance(sr, Mapping):
                    continue
                step_name = str(sr.get("step") or sr.get("stage") or sr.get("kind") or "")
                for lk in ("latency_ms", "duration_ms", "elapsed_ms"):
                    if lk in sr:
                        _add_latency(step_name, sr.get(lk))
                        break
                else:
                    out = sr.get("output")
                    if isinstance(out, Mapping):
                        for lk in ("latency_ms", "duration_ms", "elapsed_ms"):
                            if lk in out:
                                _add_latency(step_name, out.get(lk))
                                break

        # Cost breakdown
        s0_cost = _to_float(rec.get("s0_cost_usd"))
        s1_cost = _to_float(rec.get("s1_cost_usd"))
        s2_cost = _to_float(rec.get("s2_cost_usd"))
        total_cost = _to_float(rec.get("total_cost_usd") or rec.get("cost_usd") or rec.get("usd"))
        if isinstance(rec.get("cost_breakdown"), Mapping):
            cb = rec["cost_breakdown"]
            s0_cost = s0_cost if s0_cost is not None else _to_float(cb.get("s0"))
            s1_cost = s1_cost if s1_cost is not None else _to_float(cb.get("s1"))
            s2_cost = s2_cost if s2_cost is not None else _to_float(cb.get("s2"))
            total_cost = total_cost if total_cost is not None else _to_float(cb.get("total") or cb.get("total_usd"))
        if isinstance(rec.get("cost"), Mapping):
            cb = rec["cost"]
            s0_cost = s0_cost if s0_cost is not None else _to_float(cb.get("s0") or cb.get("s0_usd"))
            s1_cost = s1_cost if s1_cost is not None else _to_float(cb.get("s1") or cb.get("s1_usd"))
            s2_cost = s2_cost if s2_cost is not None else _to_float(cb.get("s2") or cb.get("s2_usd"))
            total_cost = total_cost if total_cost is not None else _to_float(cb.get("total") or cb.get("total_usd") or cb.get("usd"))

        if total_cost is None and any(x is not None for x in (s0_cost, s1_cost, s2_cost)):
            total_cost = (s0_cost or 0.0) + (s1_cost or 0.0) + (s2_cost or 0.0)
        if total_cost is not None or any(x is not None for x in (s0_cost, s1_cost, s2_cost)):
            costs.append(
                {
                    "label": label,
                    "s0": round(s0_cost or 0.0, 6),
                    "s1": round(s1_cost or 0.0, 6),
                    "s2": round(s2_cost or 0.0, 6),
                    "total": round(total_cost or 0.0, 6),
                }
            )

        # Verdict counts
        verdict_raw = rec.get("verdict")
        verdict_str = ""
        if isinstance(verdict_raw, Mapping):
            verdict_str = str(verdict_raw.get("verdict") or "").strip()
        elif isinstance(verdict_raw, str):
            verdict_str = verdict_raw.strip()
        if verdict_str:
            verdict_counts[verdict_str] = verdict_counts.get(verdict_str, 0) + 1

        # Behavioral delta summary
        bd = rec.get("behavioral_delta")
        if bd is None:
            bd = rec.get("delta")
        status = str(rec.get("status") or "").strip()
        if isinstance(bd, Mapping):
            deltas.append(
                {
                    "label": label,
                    "status": status or str(bd.get("status") or "observed"),
                    "verdict": verdict_str,
                    "summary": str(bd.get("summary") or bd.get("description") or "").strip(),
                    "score": _to_float(bd.get("score") or bd.get("drift") or bd.get("delta")),
                    "regression": bool(bd.get("regression", False)),
                }
            )
        elif isinstance(bd, (int, float)):
            deltas.append(
                {
                    "label": label,
                    "status": status or "observed",
                    "verdict": verdict_str,
                    "summary": f"delta={bd}",
                    "score": float(bd),
                    "regression": float(bd) < 0,
                }
            )
        elif isinstance(bd, str) and bd.strip():
            deltas.append(
                {
                    "label": label,
                    "status": status or "observed",
                    "verdict": verdict_str,
                    "summary": bd.strip(),
                    "score": None,
                    "regression": False,
                }
            )
        elif verdict_str or status:
            deltas.append(
                {
                    "label": label,
                    "status": status or "ok",
                    "verdict": verdict_str,
                    "summary": str(rec.get("provenance") or ""),
                    "score": None,
                    "regression": verdict_str == "VIOLATION" or status == "violation",
                }
            )

    return {
        "latencies": latencies,
        "costs": costs,
        "verdict_counts": verdict_counts,
        "deltas": deltas,
    }


def _graph_to_payload(graph: _VizGraph, ascii_tree: str) -> dict[str, Any]:
    return {
        "id": graph.manifest_id,
        "name": graph.name,
        "version": graph.version,
        "schema_version": graph.schema_version,
        "stage": graph.stage,
        "fallback_ref": graph.fallback_ref,
        "effect_row": list(graph.effect_row),
        "mode": graph.mode,
        "ascii": ascii_tree,
        "nodes": [
            {
                "id": n.node_id,
                "label": n.label,
                "combinator": n.combinator,
                "combinator_display": _combinator_display(n.combinator) if n.combinator else "",
                "kind": n.kind,
                "ref": n.ref,
                "stage": n.stage,
                "fallback_ref": n.fallback_ref,
                "effect_row": list(n.effect_row),
                "depends_on": list(n.depends_on),
                "on_error": n.on_error,
                "description": n.description,
                "latency_ms": n.latency_ms,
                "cost_usd": n.cost_usd,
            }
            for n in graph.nodes
        ],
        "edges": [
            {"src": s, "dst": d, "kind": k}
            for s, d, k in graph.edges
        ],
    }


def render_html_report(manifests: Any, receipts: Any = None) -> str:
    """Render a self-contained dark-mode interactive HTML dashboard (zero external CDNs)."""
    graphs = _normalize_manifests(manifests)
    rec_list = _normalize_receipts(receipts)

    stage_counts: dict[str, int] = {"S0": 0, "S1": 0, "S2": 0, "S3": 0, "unset": 0}
    manifest_payloads: list[dict[str, Any]] = []
    for g in graphs:
        ascii_tree = render_ascii_tree(
            {
                "id": g.manifest_id,
                "name": g.name,
                "version": g.version,
                "schema_version": g.schema_version,
                "steps": [
                    {
                        "id": n.node_id,
                        "name": n.label,
                        "kind": n.kind,
                        "ref": n.ref,
                        "combinator": n.combinator,
                        "maturity": {"stage": n.stage, "fallback_ref": n.fallback_ref},
                        "effect_row": list(n.effect_row),
                        "depends_on": [
                            src for src, dst, kind in g.edges if dst == n.node_id and kind == "flow"
                        ],
                    }
                    for n in g.nodes
                    if n.kind != "fallback"
                ],
            }
            if g.mode == "dag"
            else {}
        )
        if g.mode != "dag":
            # Build crisp ASCII tree directly from parsed _VizGraph without re-parsing
            ascii_lines = [g.name + (f" v{g.version}" if g.version else "")]
            if g.root is not None:
                def _walk(node: _VizNode, prefix: str, is_last: bool, lines: list[str] = ascii_lines) -> None:
                    conn = "└── " if is_last else "├── "
                    lines.append(f"{prefix}{conn}{_format_node_badges(node)}")
                    np = prefix + ("    " if is_last else "│   ")
                    for i, ch in enumerate(node.children):
                        _walk(ch, np, i == len(node.children) - 1, lines)
                _walk(g.root, "", True, ascii_lines)
            ascii_tree = "\n".join(ascii_lines)

        manifest_payloads.append(_graph_to_payload(g, ascii_tree))
        for n in g.nodes:
            if n.kind == "fallback":
                continue
            if n.stage in ("S0", "S1", "S2", "S3"):
                stage_counts[n.stage] += 1
            else:
                stage_counts["unset"] += 1

    telemetry = _extract_telemetry(rec_list)
    payload = {
        "manifests": manifest_payloads,
        "stage_counts": stage_counts,
        "receipt_count": len(rec_list),
        "telemetry": telemetry,
    }
    safe_json = _safe_json_for_script(payload)

    title_text = html.escape(
        f"SmartScript Frontier Report ({len(graphs)} manifest{'s' if len(graphs) != 1 else ''})",
        quote=True,
    )
    fallback_summary = html.escape(
        ", ".join(g.name for g in graphs[:6]) or "No manifests provided",
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title_text}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #121826;
    --panel-alt: #182133;
    --border: #253047;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --s0: #22d3ee;
    --s1: #a78bfa;
    --s2: #34d399;
    --s3: #fbbf24;
    --danger: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.45;
  }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 1.4rem; letter-spacing: -0.02em; }}
  h2 {{ margin: 0 0 12px; font-size: 1rem; color: var(--text); }}
  .subtitle {{ color: var(--muted); font-size: 0.85rem; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
  }}
  .kpi-label {{ font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi-value {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; font-family: var(--mono); }}
  .grid-2 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
    gap: 16px;
    margin-bottom: 16px;
  }}
  .dag-layout {{
    display: grid;
    grid-template-columns: minmax(0, 2.3fr) minmax(250px, 1fr);
    gap: 14px;
  }}
  @media (max-width: 900px) {{
    .dag-layout {{ grid-template-columns: 1fr; }}
  }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
    margin-bottom: 12px;
  }}
  select, button {{
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 0.85rem;
    cursor: pointer;
  }}
  button.active {{ border-color: var(--accent); color: var(--accent); }}
  .svg-wrap {{
    background: #0d1320;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: auto;
    min-height: 240px;
    max-height: 460px;
    padding: 8px;
  }}
  pre.ascii-view {{
    margin: 0;
    background: #0d1320;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    font-family: var(--mono);
    font-size: 0.8rem;
    overflow: auto;
    max-height: 440px;
    white-space: pre;
    color: #cbd5e1;
  }}
  .inspector {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    font-size: 0.84rem;
  }}
  .inspector dt {{ color: var(--muted); font-size: 0.72rem; text-transform: uppercase; margin-top: 8px; }}
  .inspector dd {{ margin: 2px 0 0; font-family: var(--mono); word-break: break-word; }}
  .badge {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-family: var(--mono);
    border: 1px solid var(--border);
    background: var(--panel-alt);
    margin-right: 4px;
  }}
  .badge.s0 {{ color: var(--s0); border-color: rgba(34,211,238,0.4); }}
  .badge.s1 {{ color: var(--s1); border-color: rgba(167,139,250,0.4); }}
  .badge.s2 {{ color: var(--s2); border-color: rgba(52,211,153,0.4); }}
  .badge.s3 {{ color: var(--s3); border-color: rgba(251,191,36,0.4); }}
  .badge.danger {{ color: var(--danger); border-color: rgba(248,113,113,0.4); }}
  .ratchet-bar {{
    display: flex;
    height: 18px;
    border-radius: 6px;
    overflow: hidden;
    background: #0d1320;
    border: 1px solid var(--border);
    margin-bottom: 12px;
  }}
  .stage-legend {{ display: flex; flex-wrap: wrap; gap: 10px; font-size: 0.82rem; font-family: var(--mono); }}
  .hist-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }}
  @media (max-width: 780px) {{ .hist-grid {{ grid-template-columns: 1fr; }} }}
  .hist-box {{ background: #0d1320; border: 1px solid var(--border); border-radius: 8px; padding: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.74rem; text-transform: uppercase; }}
  .empty {{ color: var(--muted); font-size: 0.84rem; font-style: italic; padding: 12px 0; }}
  .node-box {{ cursor: pointer; }}
  .node-box:hover rect {{ stroke: var(--accent); stroke-width: 2; }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>{title_text}</h1>
    <div class="subtitle">Self-contained SmartScript Frontier DAG &amp; Telemetry Dashboard</div>
  </div>
  <div class="subtitle" id="header-meta"></div>
</header>

<noscript><div class="card">Manifests: {fallback_summary}</div></noscript>

<section class="kpi-grid" id="kpi-grid"></section>

<section class="card" style="margin-bottom:16px;">
  <h2>Interactive DAG Explorer</h2>
  <div class="toolbar">
    <label class="subtitle" for="manifest-select">Manifest:</label>
    <select id="manifest-select"></select>
    <button id="btn-svg" class="active" type="button">DAG Graph</button>
    <button id="btn-ascii" type="button">ASCII Tree</button>
  </div>
  <div class="dag-layout">
    <div>
      <div class="svg-wrap" id="svg-wrap"></div>
      <pre class="ascii-view hidden" id="ascii-view"></pre>
    </div>
    <div class="inspector" id="node-inspector">
      <div class="subtitle">Click any node in the graph to inspect combinator, maturity stage, fallback target, and effect row.</div>
    </div>
  </div>
</section>

<div class="grid-2">
  <section class="card">
    <h2>Per-Stage Latency Histograms (ms)</h2>
    <div class="hist-grid" id="latency-grid"></div>
  </section>
  <section class="card">
    <h2>USD Cost Breakdown</h2>
    <div id="cost-panel"></div>
  </section>
</div>

<div class="grid-2">
  <section class="card">
    <h2>Stage Ratchet Distribution (S0..S3)</h2>
    <div id="ratchet-panel"></div>
  </section>
  <section class="card">
    <h2>Behavioral Delta Summary</h2>
    <div id="delta-panel"></div>
  </section>
</div>

<script type="application/json" id="ssd-report-data">{safe_json}</script>
<script>
(function() {{
  "use strict";
  const dataEl = document.getElementById("ssd-report-data");
  const DATA = JSON.parse(dataEl.textContent || "{{}}");
  const manifests = DATA.manifests || [];
  const stageCounts = DATA.stage_counts || {{}};
  const telemetry = DATA.telemetry || {{ latencies: {{}}, costs: [], verdict_counts: {{}}, deltas: [] }};

  const STAGE_COLORS = {{
    S0: "#22d3ee",
    S1: "#a78bfa",
    S2: "#34d399",
    S3: "#fbbf24",
    unset: "#64748b"
  }};

  function el(tag, attrs, text) {{
    const node = document.createElement(tag);
    if (attrs) {{
      Object.keys(attrs).forEach(function(k) {{
        node.setAttribute(k, String(attrs[k]));
      }});
    }}
    if (text !== undefined && text !== null) {{
      node.textContent = String(text);
    }}
    return node;
  }}

  function svgEl(tag, attrs, text) {{
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {{
      Object.keys(attrs).forEach(function(k) {{
        node.setAttribute(k, String(attrs[k]));
      }});
    }}
    if (text !== undefined && text !== null) {{
      node.textContent = String(text);
    }}
    return node;
  }}

  function totalCostUsd() {{
    return (telemetry.costs || []).reduce(function(acc, c) {{ return acc + (Number(c.total) || 0); }}, 0);
  }}

  function allLatencies() {{
    const l = telemetry.latencies || {{}};
    return [].concat(l.s0 || [], l.s1 || [], l.s2 || []);
  }}

  function renderKpis() {{
    const grid = document.getElementById("kpi-grid");
    const lats = allLatencies();
    const avgLat = lats.length ? (lats.reduce(function(a, b) {{ return a + b; }}, 0) / lats.length).toFixed(1) + " ms" : "—";
    const cost = telemetry.costs && telemetry.costs.length ? "$" + totalCostUsd().toFixed(4) : "—";
    const regressions = (telemetry.deltas || []).filter(function(d) {{ return d.regression; }}).length;
    const totalNodes = manifests.reduce(function(a, m) {{ return a + (m.nodes ? m.nodes.length : 0); }}, 0);

    const kpis = [
      ["Manifests", String(manifests.length)],
      ["Total Nodes", String(totalNodes)],
      ["Receipts", String(DATA.receipt_count || 0)],
      ["Avg Latency", avgLat],
      ["Total Cost", cost],
      ["Regressions", String(regressions)]
    ];
    kpis.forEach(function(pair) {{
      const card = el("div", {{ class: "card" }});
      card.appendChild(el("div", {{ class: "kpi-label" }}, pair[0]));
      card.appendChild(el("div", {{ class: "kpi-value" }}, pair[1]));
      grid.appendChild(card);
    }});
    document.getElementById("header-meta").textContent = "Zero-CDN Offline Bundle";
  }}

  function renderInspector(node) {{
    const box = document.getElementById("node-inspector");
    box.textContent = "";
    const header = el("div", null);
    if (node.stage) {{
      header.appendChild(el("span", {{ class: "badge " + node.stage.toLowerCase() }}, node.stage));
    }}
    if (node.combinator_display) {{
      header.appendChild(el("span", {{ class: "badge" }}, node.combinator_display));
    }}
    box.appendChild(header);
    box.appendChild(el("h2", {{ style: "margin-top:8px;" }}, node.label || node.id));

    const dl = el("dl");
    const fields = [
      ["Node ID", node.id],
      ["Kind", node.kind || "—"],
      ["Ref", node.ref || "—"],
      ["Maturity Stage", node.stage || "unset"],
      ["Fallback Ref", node.fallback_ref || "none"],
      ["Effect Row", (node.effect_row && node.effect_row.length) ? node.effect_row.join(", ") : "none"],
      ["Depends On", (node.depends_on && node.depends_on.length) ? node.depends_on.join(", ") : "none"],
      ["Latency (ms)", node.latency_ms !== null && node.latency_ms !== undefined ? String(node.latency_ms) : "—"],
      ["Cost (USD)", node.cost_usd !== null && node.cost_usd !== undefined ? "$" + Number(node.cost_usd).toFixed(4) : "—"],
      ["Description", node.description || "—"]
    ];
    fields.forEach(function(f) {{
      dl.appendChild(el("dt", null, f[0]));
      dl.appendChild(el("dd", null, f[1]));
    }});
    box.appendChild(dl);
  }}

  function renderDag(manifest) {{
    const wrap = document.getElementById("svg-wrap");
    wrap.textContent = "";
    const ascii = document.getElementById("ascii-view");
    ascii.textContent = manifest.ascii || "";

    const nodes = manifest.nodes || [];
    const edges = manifest.edges || [];
    if (!nodes.length) {{
      wrap.appendChild(el("div", {{ class: "empty" }}, "No nodes in manifest."));
      return;
    }}

    const childrenMap = {{}};
    const indeg = {{}};
    nodes.forEach(function(n) {{
      childrenMap[n.id] = [];
      indeg[n.id] = 0;
    }});
    edges.forEach(function(e) {{
      if (e.kind === "flow" && childrenMap[e.src] && indeg[e.dst] !== undefined) {{
        childrenMap[e.src].push(e.dst);
        indeg[e.dst] += 1;
      }}
    }});

    const depth = {{}};
    const queue = [];
    nodes.forEach(function(n) {{
      if (indeg[n.id] === 0) {{
        depth[n.id] = 0;
        queue.push(n.id);
      }}
    }});
    let qi = 0;
    while (qi < queue.length && qi < nodes.length * 4) {{
      const u = queue[qi++];
      (childrenMap[u] || []).forEach(function(v) {{
        const nextD = (depth[u] || 0) + 1;
        if (depth[v] === undefined || nextD > depth[v]) {{
          depth[v] = nextD;
          queue.push(v);
        }}
      }});
    }}
    let maxDepth = 0;
    nodes.forEach(function(n) {{
      if (depth[n.id] === undefined) depth[n.id] = 0;
      if (depth[n.id] > maxDepth) maxDepth = depth[n.id];
    }});

    const cols = {{}};
    nodes.forEach(function(n) {{
      const d = depth[n.id];
      if (!cols[d]) cols[d] = [];
      cols[d].push(n);
    }});

    const boxW = 164, boxH = 54, gapX = 56, gapY = 24, pad = 24;
    const pos = {{}};
    let maxRows = 1;
    Object.keys(cols).forEach(function(dk) {{
      const col = cols[dk];
      if (col.length > maxRows) maxRows = col.length;
      const d = Number(dk);
      col.forEach(function(n, ri) {{
        pos[n.id] = {{
          x: pad + d * (boxW + gapX),
          y: pad + ri * (boxH + gapY)
        }};
      }});
    }});

    const svgW = Math.max(420, pad * 2 + (maxDepth + 1) * (boxW + gapX) - gapX);
    const svgH = Math.max(200, pad * 2 + maxRows * (boxH + gapY) - gapY);
    const svg = svgEl("svg", {{ width: svgW, height: svgH, viewBox: "0 0 " + svgW + " " + svgH }});

    const defs = svgEl("defs");
    const marker = svgEl("marker", {{ id: "arrow", markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: "auto" }});
    marker.appendChild(svgEl("path", {{ d: "M0,0 L0,6 L7,3 z", fill: "#64748b" }}));
    defs.appendChild(marker);
    const markerFb = svgEl("marker", {{ id: "arrow-fb", markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: "auto" }});
    markerFb.appendChild(svgEl("path", {{ d: "M0,0 L0,6 L7,3 z", fill: "#f59e0b" }}));
    defs.appendChild(markerFb);
    svg.appendChild(defs);

    edges.forEach(function(e) {{
      const a = pos[e.src], b = pos[e.dst];
      if (!a || !b) return;
      const x1 = a.x + boxW, y1 = a.y + boxH / 2;
      const x2 = b.x, y2 = b.y + boxH / 2;
      const mx = (x1 + x2) / 2;
      const isFb = e.kind === "fallback";
      svg.appendChild(svgEl("path", {{
        d: "M" + x1 + "," + y1 + " C" + mx + "," + y1 + " " + mx + "," + y2 + " " + x2 + "," + y2,
        fill: "none",
        stroke: isFb ? "#f59e0b" : "#475569",
        "stroke-width": isFb ? "1.6" : "1.8",
        "stroke-dasharray": isFb ? "5,4" : "none",
        "marker-end": isFb ? "url(#arrow-fb)" : "url(#arrow)"
      }}));
    }});

    nodes.forEach(function(n) {{
      const p = pos[n.id];
      const stroke = STAGE_COLORS[n.stage] || (n.kind === "fallback" ? "#f59e0b" : "#334155");
      const g = svgEl("g", {{ class: "node-box", transform: "translate(" + p.x + "," + p.y + ")" }});
      g.appendChild(svgEl("rect", {{
        width: boxW, height: boxH, rx: 8,
        fill: n.kind === "fallback" ? "#1f1910" : "#151d2e",
        stroke: stroke, "stroke-width": "1.5"
      }}));
      const titleText = (n.label || n.id).slice(0, 22);
      g.appendChild(svgEl("text", {{
        x: 10, y: 21, fill: "#e6edf7", "font-size": "12", "font-weight": "600", "font-family": "ui-monospace, monospace"
      }}, titleText));
      const subParts = [];
      if (n.combinator_display) subParts.push(n.combinator_display);
      else if (n.kind) subParts.push(n.kind);
      if (n.stage) subParts.push(n.stage);
      if (n.effect_row && n.effect_row.length) subParts.push("fx:" + n.effect_row.length);
      g.appendChild(svgEl("text", {{
        x: 10, y: 40, fill: "#94a3b8", "font-size": "10", "font-family": "ui-monospace, monospace"
      }}, subParts.join(" | ").slice(0, 26)));
      g.addEventListener("click", function() {{ renderInspector(n); }});
      svg.appendChild(g);
    }});

    wrap.appendChild(svg);
    renderInspector(nodes[0]);
  }}

  function renderLatencies() {{
    const grid = document.getElementById("latency-grid");
    ["s0", "s1", "s2"].forEach(function(stage) {{
      const box = el("div", {{ class: "hist-box" }});
      const vals = (telemetry.latencies && telemetry.latencies[stage]) ? telemetry.latencies[stage].slice().sort(function(a, b) {{ return a - b; }}) : [];
      box.appendChild(el("div", {{ class: "kpi-label", style: "margin-bottom:6px;" }}, stage.toUpperCase() + " (" + vals.length + ")"));
      if (!vals.length) {{
        box.appendChild(el("div", {{ class: "empty" }}, "No samples"));
        grid.appendChild(box);
        return;
      }}
      const maxV = Math.max.apply(null, vals) || 1;
      const svg = svgEl("svg", {{ width: "100%", height: "90", viewBox: "0 0 180 90" }});
      const bins = [0, 0, 0, 0, 0, 0];
      vals.forEach(function(v) {{
        const bi = Math.min(bins.length - 1, Math.floor((v / maxV) * bins.length));
        bins[bi] += 1;
      }});
      const maxB = Math.max.apply(null, bins) || 1;
      const color = STAGE_COLORS[stage.toUpperCase()] || "#38bdf8";
      bins.forEach(function(c, i) {{
        const bh = Math.round((c / maxB) * 68);
        svg.appendChild(svgEl("rect", {{
          x: 6 + i * 28, y: 78 - bh, width: 22, height: Math.max(bh, c ? 3 : 0),
          rx: 3, fill: color
        }}));
      }});
      box.appendChild(svg);
      const p50 = vals[Math.floor((vals.length - 1) * 0.5)].toFixed(1);
      const p95 = vals[Math.floor((vals.length - 1) * 0.95)].toFixed(1);
      box.appendChild(el("div", {{ class: "subtitle", style: "font-family:var(--mono);font-size:0.75rem;" }}, "p50=" + p50 + "ms p95=" + p95 + "ms"));
      grid.appendChild(box);
    }});
  }}

  function renderCosts() {{
    const panel = document.getElementById("cost-panel");
    const costs = telemetry.costs || [];
    if (!costs.length) {{
      panel.appendChild(el("div", {{ class: "empty" }}, "No USD cost telemetry in receipts."));
      return;
    }}
    const maxTotal = Math.max.apply(null, costs.map(function(c) {{ return c.total; }})) || 1;
    const table = el("table");
    const thead = el("thead");
    const hr = el("tr");
    ["Script", "S0", "S1", "S2", "Total"].forEach(function(h) {{ hr.appendChild(el("th", null, h)); }});
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = el("tbody");
    costs.forEach(function(c) {{
      const tr = el("tr");
      tr.appendChild(el("td", null, c.label));
      tr.appendChild(el("td", null, "$" + c.s0.toFixed(4)));
      tr.appendChild(el("td", null, "$" + c.s1.toFixed(4)));
      tr.appendChild(el("td", null, "$" + c.s2.toFixed(4)));
      const td = el("td");
      td.appendChild(el("div", {{ style: "font-family:var(--mono);" }}, "$" + c.total.toFixed(4)));
      const bar = el("div", {{ style: "height:5px;border-radius:3px;background:#34d399;width:" + Math.max(4, Math.round((c.total / maxTotal) * 100)) + "%;" }});
      td.appendChild(bar);
      tr.appendChild(td);
      tbody.appendChild(tr);
    }});
    table.appendChild(tbody);
    panel.appendChild(table);
  }}

  function renderRatchet() {{
    const panel = document.getElementById("ratchet-panel");
    const keys = ["S0", "S1", "S2", "S3", "unset"];
    const total = keys.reduce(function(a, k) {{ return a + (stageCounts[k] || 0); }}, 0) || 1;
    const bar = el("div", {{ class: "ratchet-bar" }});
    keys.forEach(function(k) {{
      const c = stageCounts[k] || 0;
      if (!c) return;
      const pct = (c / total) * 100;
      bar.appendChild(el("div", {{
        style: "width:" + pct.toFixed(2) + "%;background:" + STAGE_COLORS[k] + ";",
        title: k + ": " + c
      }}));
    }});
    panel.appendChild(bar);
    const legend = el("div", {{ class: "stage-legend" }});
    keys.forEach(function(k) {{
      const item = el("span", {{ class: "badge " + (k !== "unset" ? k.toLowerCase() : "") }}, k + ": " + (stageCounts[k] || 0));
      legend.appendChild(item);
    }});
    panel.appendChild(legend);
  }}

  function renderDeltas() {{
    const panel = document.getElementById("delta-panel");
    const deltas = telemetry.deltas || [];
    const vc = telemetry.verdict_counts || {{}};
    const vKeys = Object.keys(vc);
    if (vKeys.length) {{
      const vRow = el("div", {{ style: "margin-bottom:10px;" }});
      vKeys.forEach(function(k) {{
        vRow.appendChild(el("span", {{ class: "badge" + (k === "VIOLATION" ? " danger" : "") }}, k + ": " + vc[k]));
      }});
      panel.appendChild(vRow);
    }}
    if (!deltas.length) {{
      panel.appendChild(el("div", {{ class: "empty" }}, "No behavioral delta entries recorded."));
      return;
    }}
    const table = el("table");
    const thead = el("thead");
    const hr = el("tr");
    ["Run", "Status", "Verdict", "Summary"].forEach(function(h) {{ hr.appendChild(el("th", null, h)); }});
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = el("tbody");
    deltas.forEach(function(d) {{
      const tr = el("tr");
      tr.appendChild(el("td", null, d.label));
      tr.appendChild(el("td", null, d.status));
      tr.appendChild(el("td", null, d.verdict || "—"));
      tr.appendChild(el("td", null, d.summary || (d.score !== null && d.score !== undefined ? String(d.score) : "—")));
      tbody.appendChild(tr);
    }});
    table.appendChild(tbody);
    panel.appendChild(table);
  }}

  renderKpis();
  renderLatencies();
  renderCosts();
  renderRatchet();
  renderDeltas();

  const select = document.getElementById("manifest-select");
  manifests.forEach(function(m, idx) {{
    select.appendChild(el("option", {{ value: String(idx) }}, m.name || m.id || ("Manifest " + (idx + 1))));
  }});
  select.addEventListener("change", function() {{
    const idx = Number(select.value) || 0;
    if (manifests[idx]) renderDag(manifests[idx]);
  }});

  const btnSvg = document.getElementById("btn-svg");
  const btnAscii = document.getElementById("btn-ascii");
  const svgWrap = document.getElementById("svg-wrap");
  const asciiView = document.getElementById("ascii-view");
  btnSvg.addEventListener("click", function() {{
    btnSvg.classList.add("active");
    btnAscii.classList.remove("active");
    svgWrap.classList.remove("hidden");
    asciiView.classList.add("hidden");
  }});
  btnAscii.addEventListener("click", function() {{
    btnAscii.classList.add("active");
    btnSvg.classList.remove("active");
    asciiView.classList.remove("hidden");
    svgWrap.classList.add("hidden");
  }});

  if (manifests.length) {{
    renderDag(manifests[0]);
  }}
}})();
</script>
</body>
</html>
"""
