"""Standalone live pack dependency graph visualizer CLI.

Pure Python 3.11+ stdlib CLI that inspects SmartScript pack manifests, URIs,
or pack directories without executing any step, subprocess, or network call.
Renders pack dependency DAGs (``extends``, ``uses``, ``mixins``,
``dependencies``, and step-level ``depends_on`` / pack ``ref`` edges) as:
  1. Deterministic ASCII tree output (default)
  2. Valid Mermaid ``flowchart TD`` diagram (``--mermaid``)
  3. Deterministic JSON report (``--json``, ``depot.graph.v1``)

Detects cycles explicitly via 3-color DFS (diamond DAGs are never misclassified
as cycles) and supports ``--fail-on-cycle`` for fail-closed CI checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    validate_entry_point_path,
)

GRAPH_SCHEMA_VERSION = "depot.graph.v1"

EDGE_EXTENDS = "extends"
EDGE_USES = "uses"
EDGE_MIXINS = "mixins"
EDGE_DEPENDENCY = "dependency"
EDGE_STEP_REF = "step_ref"
EDGE_DEPENDS_ON = "depends_on"

NODE_STATUS_RESOLVED = "resolved"
NODE_STATUS_MISSING = "missing"
NODE_STATUS_STEP = "step"

_SIDECAR_SUFFIXES: tuple[str, ...] = (
    ".consent.json",
    ".envelope.json",
    ".sig.json",
)
_MERMAID_SAFE_RE = re.compile(r"[^A-Za-z0-9_]+")
_COLOR_WHITE = 0
_COLOR_GRAY = 1
_COLOR_BLACK = 2

__all__ = [
    "GRAPH_SCHEMA_VERSION",
    "build_pack_graph",
    "format_ascii_tree",
    "format_mermaid",
    "main",
]


@dataclass
class _RawEdge:
    kind: str
    raw_ref: str
    source_id: str
    target_path: Path | None = None
    target_id: str = ""
    missing_reason: str = ""


@dataclass
class _GraphState:
    registry: PackRegistry
    include_steps: bool
    nodes_by_id: dict[str, dict[str, Any]] = field(default_factory=dict)
    path_to_id: dict[Path, str] = field(default_factory=dict)
    visited_paths: set[Path] = field(default_factory=set)
    edges: list[dict[str, Any]] = field(default_factory=list)
    missing_refs: list[dict[str, str]] = field(default_factory=list)
    edge_keys: set[tuple[str, str, str, str]] = field(default_factory=set)
    missing_keys: set[tuple[str, str, str]] = field(default_factory=set)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _build_registry(registry_roots: Sequence[str] | None = None) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def _has_traversal(raw: str) -> bool:
    return ".." in raw.replace("\\", "/").split("/")


def _is_sidecar_json(path: Path) -> bool:
    name = path.name.lower()
    if name == "envelope.json":
        return True
    return any(name.endswith(suf) for suf in _SIDECAR_SUFFIXES)


def _discover_directory_manifests(directory: Path) -> list[Path]:
    manifests: list[Path] = []
    for candidate in sorted(directory.rglob("*.json")):
        if not candidate.is_file() or _is_sidecar_json(candidate):
            continue
        manifests.append(candidate.resolve())
    return manifests


def _resolve_root_targets(target: str, registry: PackRegistry) -> list[tuple[str, Path]]:
    raw = str(target).strip()
    registry._airlock_uri_input(raw)

    if raw.startswith("depot://"):
        resolved = registry.resolve_uri(raw)
        registry._airlock_resolved_path(raw, resolved)
        return [(raw.split("#", 1)[0], resolved.resolve())]

    path = Path(raw)
    if path.is_dir():
        found = _discover_directory_manifests(path)
        if not found:
            msg = f"No pack manifest JSON files found in directory: {raw!r}"
            raise PackNotFoundError(msg)
        return [(str(item), item) for item in found]

    validate_entry_point_path(raw)
    resolved = registry.resolve_uri(raw)
    registry._airlock_resolved_path(raw, resolved)
    return [(raw, resolved.resolve())]


def _normalize_string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        item = value.strip()
        return [item] if item else []
    if isinstance(value, list):
        return [str(entry).strip() for entry in value if str(entry).strip()]
    return []


def _extract_dependency_refs(raw_manifest: Mapping[str, Any]) -> list[str]:
    raw_deps = raw_manifest.get("dependencies")
    if isinstance(raw_deps, Mapping):
        return [str(key).strip() for key in sorted(raw_deps) if str(key).strip()]
    return _normalize_string_list(raw_deps)


def _is_pack_step_ref(ref: str) -> bool:
    clean = ref.strip()
    if not clean:
        return False
    if clean.startswith("depot://"):
        return True
    lower = clean.lower()
    return lower.endswith((".smartscript.json", ".json"))


def _extract_manifest_refs(manifest: DagManifest, raw_manifest: Mapping[str, Any]) -> list[tuple[str, str]]:
    refs: list[tuple[str, str]] = []
    for item in _normalize_string_list(manifest.extends):
        refs.append((EDGE_EXTENDS, item))
    for item in manifest.uses:
        clean = item.strip()
        if clean:
            refs.append((EDGE_USES, clean))
    for item in manifest.mixins:
        clean = item.strip()
        if clean:
            refs.append((EDGE_MIXINS, clean))
    for item in _extract_dependency_refs(raw_manifest):
        refs.append((EDGE_DEPENDENCY, item))
    for step in manifest.steps:
        if _is_pack_step_ref(step.ref):
            refs.append((EDGE_STEP_REF, step.ref.strip()))
    return refs


def _try_resolve_dependency(
    raw_ref: str,
    *,
    kind: str,
    source_path: Path,
    registry: PackRegistry,
) -> tuple[Path | None, str]:
    clean = raw_ref.strip()
    if _has_traversal(clean):
        msg = f"ENTRY_POINT_AIRLOCK: path traversal rejected in {kind} reference {raw_ref!r}"
        raise EntryPointAirlockError(msg)

    if clean.startswith("depot://"):
        registry._airlock_uri_input(clean)
        try:
            resolved = registry.resolve_uri(clean)
        except PackNotFoundError as exc:
            return None, str(exc)
        registry._airlock_resolved_path(clean, resolved)
        return resolved.resolve(), ""

    candidate_names = [clean]
    if not clean.lower().endswith(".json"):
        candidate_names.extend([f"{clean}.smartscript.json", f"{clean}.json"])

    if Path(clean).is_absolute():
        validated = validate_entry_point_path(clean)
        if validated.is_file():
            return validated.resolve(), ""
        return None, f"Pack file not found: {raw_ref!r}"

    for cand in candidate_names:
        if cand.lower().endswith(".json"):
            validated = validate_entry_point_path(cand, pack_root=source_path.parent)
            if validated.is_file():
                return validated.resolve(), ""

    try:
        resolved = registry.resolve_uri(f"depot://{clean}")
    except PackNotFoundError:
        return None, f"Unresolved {kind} reference: {raw_ref!r}"
    registry._airlock_resolved_path(f"depot://{clean}", resolved)
    return resolved.resolve(), ""


def _derive_node_id(
    manifest: DagManifest,
    raw_manifest: Mapping[str, Any],
    pack_path: Path,
    source_uri: str,
    sha384: str,
    existing_ids: set[str],
) -> str:
    candidate = (
        manifest.id.strip()
        or str(raw_manifest.get("uri") or "").strip()
        or (source_uri if source_uri.startswith("depot://") else "")
        or manifest.name.strip()
        or pack_path.name.removesuffix(".smartscript.json").removesuffix(".json")
    )
    if candidate not in existing_ids:
        return candidate
    return f"{candidate}#{sha384[:8]}"


def _register_pack_node(
    state: _GraphState,
    pack_path: Path,
    source_uri: str,
) -> tuple[str, DagManifest, dict[str, Any]]:
    resolved = pack_path.resolve()
    raw_bytes = resolved.read_bytes()
    sha384 = hashlib.sha384(raw_bytes).hexdigest()

    parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    if not isinstance(parsed, dict):
        msg = f"Expected JSON object in pack manifest: {resolved}"
        raise DagValidationError(msg)
    manifest = load_manifest_from_file(resolved)

    node_id = state.path_to_id.get(resolved)
    if node_id is None:
        node_id = _derive_node_id(
            manifest,
            parsed,
            resolved,
            source_uri,
            sha384,
            set(state.nodes_by_id),
        )
        state.path_to_id[resolved] = node_id
        state.nodes_by_id[node_id] = {
            "id": node_id,
            "kind": "pack",
            "label": manifest.name or node_id,
            "version": manifest.version or "0.0.0",
            "sha384": sha384,
            "path": str(resolved),
            "uri": str(parsed.get("uri") or (source_uri if source_uri.startswith("depot://") else "")),
            "status": NODE_STATUS_RESOLVED,
        }
    return node_id, manifest, parsed


def _add_edge(
    state: _GraphState,
    *,
    source: str,
    target: str,
    kind: str,
    raw_ref: str,
    resolved: bool,
) -> None:
    key = (source, target, kind, raw_ref)
    if key in state.edge_keys:
        return
    state.edge_keys.add(key)
    state.edges.append(
        {
            "source": source,
            "target": target,
            "kind": kind,
            "raw_ref": raw_ref,
            "resolved": resolved,
            "is_cycle": False,
        }
    )


def _add_missing_node_and_ref(
    state: _GraphState,
    *,
    source_id: str,
    kind: str,
    raw_ref: str,
    reason: str,
) -> str:
    missing_id = f"missing:{raw_ref}"
    if missing_id not in state.nodes_by_id:
        state.nodes_by_id[missing_id] = {
            "id": missing_id,
            "kind": "missing",
            "label": raw_ref,
            "version": "",
            "sha384": "",
            "path": "",
            "uri": raw_ref if raw_ref.startswith("depot://") else "",
            "status": NODE_STATUS_MISSING,
            "error": reason,
        }
    miss_key = (source_id, raw_ref, kind)
    if miss_key not in state.missing_keys:
        state.missing_keys.add(miss_key)
        state.missing_refs.append(
            {
                "source": source_id,
                "raw_ref": raw_ref,
                "kind": kind,
                "reason": reason,
            }
        )
    return missing_id


def _expand_steps(state: _GraphState, pack_id: str, manifest: DagManifest) -> None:
    for step in manifest.steps:
        step_node_id = f"{pack_id}::step:{step.id}"
        if step_node_id not in state.nodes_by_id:
            state.nodes_by_id[step_node_id] = {
                "id": step_node_id,
                "kind": "step",
                "label": step.id,
                "version": "",
                "sha384": "",
                "path": "",
                "uri": step.ref,
                "status": NODE_STATUS_STEP,
            }
        _add_edge(
            state,
            source=pack_id,
            target=step_node_id,
            kind=EDGE_DEPENDS_ON,
            raw_ref=step.id,
            resolved=True,
        )
        for dep in step.depends_on:
            dep_clean = dep.strip()
            if not dep_clean:
                continue
            dep_node_id = f"{pack_id}::step:{dep_clean}"
            if dep_node_id not in state.nodes_by_id:
                state.nodes_by_id[dep_node_id] = {
                    "id": dep_node_id,
                    "kind": "step",
                    "label": dep_clean,
                    "version": "",
                    "sha384": "",
                    "path": "",
                    "uri": "",
                    "status": NODE_STATUS_MISSING,
                    "error": f"Unknown intra-pack step dependency: {dep_clean!r}",
                }
            _add_edge(
                state,
                source=step_node_id,
                target=dep_node_id,
                kind=EDGE_DEPENDS_ON,
                raw_ref=dep_clean,
                resolved=dep_node_id in state.nodes_by_id
                and state.nodes_by_id[dep_node_id]["status"] == NODE_STATUS_STEP,
            )


def _walk_pack(state: _GraphState, pack_path: Path, source_uri: str) -> str:
    resolved = pack_path.resolve()
    node_id, manifest, raw_manifest = _register_pack_node(state, resolved, source_uri)
    if resolved in state.visited_paths:
        return node_id
    state.visited_paths.add(resolved)

    for kind, raw_ref in _extract_manifest_refs(manifest, raw_manifest):
        target_path, reason = _try_resolve_dependency(
            raw_ref,
            kind=kind,
            source_path=resolved,
            registry=state.registry,
        )
        if target_path is None:
            missing_id = _add_missing_node_and_ref(
                state,
                source_id=node_id,
                kind=kind,
                raw_ref=raw_ref,
                reason=reason,
            )
            _add_edge(
                state,
                source=node_id,
                target=missing_id,
                kind=kind,
                raw_ref=raw_ref,
                resolved=False,
            )
            continue

        child_id = _walk_pack(state, target_path, raw_ref)
        _add_edge(
            state,
            source=node_id,
            target=child_id,
            kind=kind,
            raw_ref=raw_ref,
            resolved=True,
        )

    if state.include_steps:
        _expand_steps(state, node_id, manifest)
    return node_id


def _canonicalize_cycle(cycle: list[str]) -> tuple[str, ...]:
    body = cycle[:-1] if len(cycle) > 1 and cycle[0] == cycle[-1] else cycle
    if not body:
        return ()
    min_node = min(body)
    best: tuple[str, ...] | None = None
    for idx, node in enumerate(body):
        if node != min_node:
            continue
        rotated = (*body[idx:], *body[:idx], node)
        if best is None or rotated < best:
            best = rotated
    return best or (*body, body[0])


def _detect_cycles(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
) -> tuple[list[list[str]], set[tuple[str, str]]]:
    adjacency: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        src = str(edge["source"])
        dst = str(edge["target"])
        adjacency[src].append(dst)
    for src, targets in adjacency.items():
        adjacency[src] = sorted(set(targets))

    color: dict[str, int] = {str(n["id"]): _COLOR_WHITE for n in nodes}
    stack: list[str] = []
    stack_pos: dict[str, int] = {}
    found_cycles: set[tuple[str, ...]] = set()
    cycle_edges: set[tuple[str, str]] = set()

    def _dfs(node_id: str) -> None:
        color[node_id] = _COLOR_GRAY
        stack_pos[node_id] = len(stack)
        stack.append(node_id)
        for neighbor in adjacency.get(node_id, ()):
            state = color.get(neighbor, _COLOR_WHITE)
            if state == _COLOR_WHITE:
                _dfs(neighbor)
            elif state == _COLOR_GRAY:
                start = stack_pos[neighbor]
                raw_cycle = [*stack[start:], neighbor]
                canonical = _canonicalize_cycle(raw_cycle)
                if canonical:
                    found_cycles.add(canonical)
                    for idx in range(len(raw_cycle) - 1):
                        cycle_edges.add((raw_cycle[idx], raw_cycle[idx + 1]))
        stack.pop()
        stack_pos.pop(node_id, None)
        color[node_id] = _COLOR_BLACK

    for node_id in sorted(color):
        if color[node_id] == _COLOR_WHITE:
            _dfs(node_id)

    sorted_cycles = [list(c) for c in sorted(found_cycles)]
    return sorted_cycles, cycle_edges


def build_pack_graph(
    targets: Sequence[str],
    *,
    registry_roots: Sequence[str] | None = None,
    include_steps: bool = False,
) -> dict[str, Any]:
    """Build a deterministic pack dependency graph report without executing any pack."""
    if not targets:
        msg = "At least one pack URI, manifest path, or directory is required."
        raise ValueError(msg)

    registry = _build_registry(registry_roots=registry_roots)
    state = _GraphState(registry=registry, include_steps=include_steps)
    root_ids: list[str] = []
    root_seen: set[str] = set()

    for target in targets:
        for source_uri, resolved_path in _resolve_root_targets(target, registry):
            root_id = _walk_pack(state, resolved_path, source_uri)
            if root_id not in root_seen:
                root_seen.add(root_id)
                root_ids.append(root_id)

    sorted_nodes = sorted(state.nodes_by_id.values(), key=lambda n: str(n["id"]))
    cycles, cycle_edges = _detect_cycles(sorted_nodes, state.edges)

    sorted_edges = sorted(
        state.edges,
        key=lambda e: (str(e["source"]), str(e["target"]), str(e["kind"]), str(e["raw_ref"])),
    )
    for edge in sorted_edges:
        if (str(edge["source"]), str(edge["target"])) in cycle_edges:
            edge["is_cycle"] = True

    sorted_missing = sorted(
        state.missing_refs,
        key=lambda m: (str(m["source"]), str(m["kind"]), str(m["raw_ref"])),
    )

    resolved_pack_count = sum(
        1 for n in sorted_nodes if n["kind"] == "pack" and n["status"] == NODE_STATUS_RESOLVED
    )
    step_count = sum(1 for n in sorted_nodes if n["kind"] == "step")

    return {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "generated_at_utc": _utc_now_iso(),
        "roots": root_ids,
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        "cycles": cycles,
        "missing_refs": sorted_missing,
        "has_cycles": bool(cycles),
        "summary": {
            "root_count": len(root_ids),
            "node_count": len(sorted_nodes),
            "resolved_pack_count": resolved_pack_count,
            "missing_count": len(sorted_missing),
            "edge_count": len(sorted_edges),
            "cycle_count": len(cycles),
            "step_count": step_count,
        },
    }


def _format_node_label(node: Mapping[str, Any]) -> str:
    node_id = str(node["id"])
    status = str(node["status"])
    if status == NODE_STATUS_MISSING:
        return f"{node_id} [MISSING]"
    if node.get("kind") == "step":
        return f"step:{node['label']}"
    version = str(node.get("version") or "0.0.0")
    digest = str(node.get("sha384") or "")
    short_digest = f" sha384:{digest[:12]}" if digest else ""
    return f"{node_id}@{version}{short_digest}"


def format_ascii_tree(report: Mapping[str, Any]) -> str:
    """Render a deterministic ASCII dependency tree from a graph report."""
    nodes_by_id = {str(n["id"]): n for n in report["nodes"]}
    outgoing: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for edge in report["edges"]:
        outgoing[str(edge["source"])].append(edge)
    for items in outgoing.values():
        items.sort(key=lambda e: (str(e["kind"]), str(e["target"])))

    lines: list[str] = [
        f"Smartscript-Depot Pack Dependency Graph ({report['schema_version']})",
        f"Generated (UTC): {report['generated_at_utc']}",
    ]
    summary = report["summary"]
    lines.append(
        f"Summary: roots={summary['root_count']}, nodes={summary['node_count']}, "
        f"edges={summary['edge_count']}, missing={summary['missing_count']}, "
        f"cycles={summary['cycle_count']}"
    )
    if report["has_cycles"]:
        lines.append("WARNING: Dependency cycle(s) detected:")
        for cycle in report["cycles"]:
            lines.append(f"  - CYCLE: {' -> '.join(cycle)}")
    lines.append("")

    def _render(node_id: str, prefix: str, active_stack: list[str]) -> None:
        children = outgoing.get(node_id, [])
        for idx, edge in enumerate(children):
            is_last = idx == len(children) - 1
            branch = "`-- " if is_last else "|-- "
            next_prefix = prefix + ("    " if is_last else "|   ")
            target_id = str(edge["target"])
            edge_kind = str(edge["kind"])
            target_node = nodes_by_id.get(target_id, {"id": target_id, "status": NODE_STATUS_MISSING})
            label = _format_node_label(target_node)

            if target_id in active_stack:
                cycle_start = active_stack.index(target_id)
                cycle_path = " -> ".join([*active_stack[cycle_start:], target_id])
                lines.append(f"{prefix}{branch}[{edge_kind}] {label} [CYCLE: {cycle_path}]")
                continue

            lines.append(f"{prefix}{branch}[{edge_kind}] {label}")
            _render(target_id, next_prefix, [*active_stack, target_id])

    for root_id in report["roots"]:
        root_node = nodes_by_id.get(root_id, {"id": root_id, "status": NODE_STATUS_MISSING})
        lines.append(_format_node_label(root_node))
        _render(root_id, "", [root_id])

    return "\n".join(lines)


def _mermaid_node_id(raw_id: str) -> str:
    slug = _MERMAID_SAFE_RE.sub("_", raw_id).strip("_")[:24] or "node"
    digest = hashlib.sha384(raw_id.encode("utf-8")).hexdigest()[:8]
    return f"n_{slug}_{digest}"


def _escape_mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ").replace("\r", " ")


def format_mermaid(report: Mapping[str, Any]) -> str:
    """Render a deterministic Mermaid ``flowchart TD`` block from a graph report."""
    lines: list[str] = ["flowchart TD"]
    if report["has_cycles"]:
        for cycle in report["cycles"]:
            lines.append(f"    %% CYCLE: {' -> '.join(cycle)}")

    id_map: dict[str, str] = {}
    missing_mids: list[str] = []
    step_mids: list[str] = []

    for node in report["nodes"]:
        raw_id = str(node["id"])
        mid = _mermaid_node_id(raw_id)
        id_map[raw_id] = mid
        status = str(node["status"])
        if status == NODE_STATUS_MISSING:
            label = _escape_mermaid_label(f"{node['label']} (MISSING)")
            lines.append(f'    {mid}[/"{label}"/]')
            missing_mids.append(mid)
        elif node.get("kind") == "step":
            label = _escape_mermaid_label(f"step: {node['label']}")
            lines.append(f'    {mid}(("{label}"))')
            step_mids.append(mid)
        else:
            ver = str(node.get("version") or "0.0.0")
            sha_short = str(node.get("sha384") or "")[:8]
            suffix = f" ({sha_short})" if sha_short else ""
            label = _escape_mermaid_label(f"{raw_id}@{ver}{suffix}")
            lines.append(f'    {mid}["{label}"]')

    cycle_link_indices: list[int] = []
    for edge_idx, edge in enumerate(report["edges"]):
        src_mid = id_map.get(str(edge["source"]), _mermaid_node_id(str(edge["source"])))
        dst_mid = id_map.get(str(edge["target"]), _mermaid_node_id(str(edge["target"])))
        kind = _escape_mermaid_label(str(edge["kind"]))
        if edge.get("is_cycle"):
            lines.append(f"    {src_mid} -.->|{kind} CYCLE| {dst_mid}")
            cycle_link_indices.append(edge_idx)
        elif not edge.get("resolved", True):
            lines.append(f"    {src_mid} -.->|{kind} MISSING| {dst_mid}")
        else:
            lines.append(f"    {src_mid} -->|{kind}| {dst_mid}")

    if missing_mids:
        lines.append("    classDef missing fill:#fee2e2,stroke:#b91c1c,stroke-dasharray: 4 4")
        lines.append(f"    class {','.join(missing_mids)} missing")
    if step_mids:
        lines.append("    classDef step fill:#e0f2fe,stroke:#0369a1")
        lines.append(f"    class {','.join(step_mids)} step")
    for link_idx in cycle_link_indices:
        lines.append(f"    linkStyle {link_idx} stroke:#dc2626,stroke-width:2px")

    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``graph <pack>`` and direct ``<pack>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "graph":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-graph",
        description="Visualize SmartScript pack dependency DAGs without executing any pack.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more pack URIs, manifest JSON paths, or pack directories.",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON report.",
    )
    output_group.add_argument(
        "--mermaid",
        action="store_true",
        help="Emit deterministic Mermaid flowchart TD diagram.",
    )
    parser.add_argument(
        "--include-steps",
        action="store_true",
        help="Expand intra-pack step nodes and depends_on edges.",
    )
    parser.add_argument(
        "--fail-on-cycle",
        action="store_true",
        help="Exit non-zero when any dependency cycle is detected.",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {
            "schema_version": GRAPH_SCHEMA_VERSION,
            "generated_at_utc": _utc_now_iso(),
            "ok": False,
            "error_code": error_code,
            "error": message,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript pack dependency graph CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        report = build_pack_graph(
            args.targets,
            registry_roots=args.registry_root,
            include_steps=bool(args.include_steps),
        )
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _emit_error("graph_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    elif args.mermaid:
        print(format_mermaid(report))
    else:
        print(format_ascii_tree(report))

    if args.fail_on_cycle and report["has_cycles"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
