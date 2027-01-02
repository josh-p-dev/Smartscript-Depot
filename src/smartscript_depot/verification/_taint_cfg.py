"""Taint CFG builder, IFC result datatypes, and pure graph algorithms.

Cohesive cell extracted from ``smartscript_depot.verification.taint_analyzer``.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.verification._taint_flow import (
    _ENTRY_NODE,
    IFC_CONFIDENTIALITY_PUBLIC,
    IFC_CONFIDENTIALITY_SECRET,
    IFC_INTEGRITY_TRUSTED,
    IFC_INTEGRITY_UNTRUSTED,
    _classify_sink,
    _extract_fence_sanitizes,
    _extract_introduced_taint,
    _extract_step_fence_sanitizes,
    _is_mapping,
)


@dataclass(frozen=True)
class IFCLabel:
    """2-axis (Confidentiality, Integrity) IFC lattice label (CaMeL + Fides)."""

    confidentiality: str = IFC_CONFIDENTIALITY_PUBLIC
    integrity: str = IFC_INTEGRITY_TRUSTED

    def join(self, other: IFCLabel) -> IFCLabel:
        conf = (
            IFC_CONFIDENTIALITY_SECRET
            if (
                self.confidentiality == IFC_CONFIDENTIALITY_SECRET
                or other.confidentiality == IFC_CONFIDENTIALITY_SECRET
            )
            else IFC_CONFIDENTIALITY_PUBLIC
        )
        integ = (
            IFC_INTEGRITY_UNTRUSTED
            if (self.integrity == IFC_INTEGRITY_UNTRUSTED or other.integrity == IFC_INTEGRITY_UNTRUSTED)
            else IFC_INTEGRITY_TRUSTED
        )
        return IFCLabel(confidentiality=conf, integrity=integ)

    def as_tuple(self) -> tuple[str, str]:
        return (self.confidentiality, self.integrity)

    def to_dict(self) -> dict[str, str]:
        return {
            "confidentiality": self.confidentiality,
            "integrity": self.integrity,
        }


@dataclass(frozen=True)
class TaintViolation:
    """Single information-flow taint violation with shortest counterexample path."""

    code: str
    taint_label: str
    source_node: str
    sink_node: str
    sink_kind: str
    counterexample_path: tuple[str, ...]
    required_fences: tuple[str, ...]
    message: str
    ifc_axis: str = "integrity"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "taint_label": self.taint_label,
            "source_node": self.source_node,
            "sink_node": self.sink_node,
            "sink_kind": self.sink_kind,
            "counterexample_path": list(self.counterexample_path),
            "required_fences": list(self.required_fences),
            "message": self.message,
            "ifc_axis": self.ifc_axis,
        }


@dataclass(frozen=True)
class TaintAnalysisResult:
    """Complete result of dominator-based taint & non-interference analysis."""

    ok: bool
    non_interference_proved: bool
    node_taints: dict[str, tuple[str, ...]]
    dominating_fences: dict[str, tuple[str, ...]]
    sinks_checked: tuple[str, ...]
    violations: tuple[TaintViolation, ...]
    elapsed_ms: float
    node_ifc_labels: dict[str, tuple[str, str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "non_interference_proved": self.non_interference_proved,
            "node_taints": {k: list(v) for k, v in self.node_taints.items()},
            "dominating_fences": {k: list(v) for k, v in self.dominating_fences.items()},
            "sinks_checked": list(self.sinks_checked),
            "violations": [v.to_dict() for v in self.violations],
            "elapsed_ms": self.elapsed_ms,
            "node_ifc_labels": {k: list(v) for k, v in self.node_ifc_labels.items()},
        }


def _first_present(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _first_list(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> list[Any]:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, list):
            return val
    return []


def _node_label(node: Mapping[str, Any], fallback: str) -> str:
    for key in ("id", "name", "label"):
        val = node.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return fallback


class _CFGBuilder:
    """Mutable builder for lowering expr trees and step DAGs into a CFG."""

    __slots__ = (
        "_id_counts",
        "duplicate_ids",
        "edges",
        "introduces",
        "nodes",
        "preds",
        "sanitizes",
        "sinks",
    )

    def __init__(self) -> None:
        self.nodes: set[str] = {_ENTRY_NODE}
        self.edges: dict[str, list[str]] = {_ENTRY_NODE: []}
        self.preds: dict[str, list[str]] = {_ENTRY_NODE: []}
        self.sanitizes: dict[str, int] = {}
        self.introduces: dict[str, int] = {}
        self.sinks: dict[str, str] = {}
        self.duplicate_ids: list[str] = []
        self._id_counts: dict[str, int] = {_ENTRY_NODE: 1}

    def alloc_id(self, preferred: str) -> str:
        base = preferred.strip() if preferred and preferred.strip() else "node"
        count = self._id_counts.get(base, 0)
        self._id_counts[base] = count + 1
        nid = base if count == 0 else f"{base}#{count + 1}"
        while nid in self.nodes:
            self._id_counts[base] += 1
            nid = f"{base}#{self._id_counts[base]}"
        self.nodes.add(nid)
        self.edges[nid] = []
        self.preds[nid] = []
        return nid

    def add_node(self, nid: str) -> None:
        if nid not in self.nodes:
            self.nodes.add(nid)
            self.edges[nid] = []
            self.preds[nid] = []

    def add_edge(self, src: str, dst: str) -> None:
        if src not in self.nodes:
            self.add_node(src)
        if dst not in self.nodes:
            self.add_node(dst)
        src_edges = self.edges[src]
        if dst not in src_edges:
            src_edges.append(dst)
            self.preds[dst].append(src)

    def lower_expr(self, node: Any, path_hint: str = "expr") -> tuple[str, str] | None:
        if not _is_mapping(node):
            return None

        raw_op = node.get("op") or node.get("combinator") or node.get("operator") or ""
        op = str(raw_op).strip().lower()

        if op == "pipe":
            items = _first_list(node, ("steps", "stages", "items", "children"))
            if not items:
                nid = self.alloc_id(_node_label(node, f"{path_hint}.pipe"))
                self._annotate_expr_node(nid, node, op)
                return nid, nid
            first_in: str | None = None
            prev_out: str | None = None
            for idx, item in enumerate(items):
                sub = self.lower_expr(item, f"{path_hint}.pipe[{idx}]")
                if sub is None:
                    continue
                sub_in, sub_out = sub
                if first_in is None:
                    first_in = sub_in
                if prev_out is not None:
                    self.add_edge(prev_out, sub_in)
                prev_out = sub_out
            if first_in is None or prev_out is None:
                nid = self.alloc_id(_node_label(node, f"{path_hint}.pipe"))
                return nid, nid
            return first_in, prev_out

        if op in ("fanout", "race"):
            branches = _first_list(node, ("branches", "arms", "children", "steps"))
            fork_id = self.alloc_id(_node_label(node, f"{path_hint}.{op}_fork"))
            join_id = self.alloc_id(f"{fork_id}_join")
            if not branches:
                self.add_edge(fork_id, join_id)
                return fork_id, join_id
            for idx, br in enumerate(branches):
                sub = self.lower_expr(br, f"{path_hint}.{op}[{idx}]")
                if sub is None:
                    self.add_edge(fork_id, join_id)
                else:
                    self.add_edge(fork_id, sub[0])
                    self.add_edge(sub[1], join_id)
            return fork_id, join_id

        if op == "speculate":
            arms: list[Any] = []
            fast = _first_present(node, ("fast_arm", "fast"))
            deep = _first_present(node, ("deep_arm", "deep"))
            if fast is not None:
                arms.append(fast)
            if deep is not None:
                arms.append(deep)
            if not arms:
                arms = _first_list(node, ("arms", "branches", "children", "steps"))
            fork_id = self.alloc_id(_node_label(node, f"{path_hint}.speculate_fork"))
            join_id = self.alloc_id(f"{fork_id}_join")
            if not arms:
                self.add_edge(fork_id, join_id)
                return fork_id, join_id
            for idx, arm in enumerate(arms):
                sub = self.lower_expr(arm, f"{path_hint}.speculate[{idx}]")
                if sub is None:
                    self.add_edge(fork_id, join_id)
                else:
                    self.add_edge(fork_id, sub[0])
                    self.add_edge(sub[1], join_id)
            return fork_id, join_id

        if op == "branch":
            pred_expr = _first_present(node, ("pred", "predicate", "cond", "condition"))
            true_expr = _first_present(node, ("on_true", "then", "true_branch"))
            false_expr = _first_present(node, ("on_false", "else", "else_branch", "false_branch"))

            pred_sub = (
                self.lower_expr(pred_expr, f"{path_hint}.branch_pred") if isinstance(pred_expr, Mapping) else None
            )
            if pred_sub is None:
                pred_id = self.alloc_id(_node_label(node, f"{path_hint}.branch"))
                pred_in, pred_out = pred_id, pred_id
            else:
                pred_in, pred_out = pred_sub

            join_id = self.alloc_id(f"{pred_in}_join")

            true_sub = (
                self.lower_expr(true_expr, f"{path_hint}.branch_true") if isinstance(true_expr, Mapping) else None
            )
            if true_sub is None:
                true_id = self.alloc_id(f"{path_hint}.branch_true_identity")
                self.add_edge(pred_out, true_id)
                self.add_edge(true_id, join_id)
            else:
                self.add_edge(pred_out, true_sub[0])
                self.add_edge(true_sub[1], join_id)

            false_sub = (
                self.lower_expr(false_expr, f"{path_hint}.branch_false") if isinstance(false_expr, Mapping) else None
            )
            if false_sub is None:
                else_id = self.alloc_id(f"{path_hint}.branch_else_identity")
                self.add_edge(pred_out, else_id)
                self.add_edge(else_id, join_id)
            else:
                self.add_edge(pred_out, false_sub[0])
                self.add_edge(false_sub[1], join_id)

            return pred_in, join_id

        if op == "fence":
            fence_id = self.alloc_id(_node_label(node, f"{path_hint}.fence"))
            self._annotate_expr_node(fence_id, node, op)
            inner_expr = _first_present(node, ("body", "step", "fn", "inner", "target"))
            if isinstance(inner_expr, Mapping):
                sub = self.lower_expr(inner_expr, f"{path_hint}.fence_body")
                if sub is not None:
                    self.add_edge(fence_id, sub[0])
                    return fence_id, sub[1]
            return fence_id, fence_id

        if op == "recurse":
            inner_expr = _first_present(node, ("step", "body", "fn", "inner", "target"))
            if isinstance(inner_expr, Mapping):
                sub = self.lower_expr(inner_expr, f"{path_hint}.recurse_body")
                if sub is not None:
                    self.add_edge(sub[1], sub[0])
                    return sub[0], sub[1]
            rec_id = self.alloc_id(_node_label(node, f"{path_hint}.recurse"))
            self._annotate_expr_node(rec_id, node, op)
            self.add_edge(rec_id, rec_id)
            return rec_id, rec_id

        if op in ("map", "filter", "partial", "adapt"):
            inner_expr = _first_present(node, ("body", "step", "fn", "inner", "target", "pred", "predicate"))
            if isinstance(inner_expr, Mapping):
                wrap_id = self.alloc_id(_node_label(node, f"{path_hint}.{op}"))
                self._annotate_expr_node(wrap_id, node, op)
                sub = self.lower_expr(inner_expr, f"{path_hint}.{op}_inner")
                if sub is not None:
                    self.add_edge(wrap_id, sub[0])
                    return wrap_id, sub[1]
                return wrap_id, wrap_id
            nid = self.alloc_id(_node_label(node, f"{path_hint}.{op}"))
            self._annotate_expr_node(nid, node, op)
            return nid, nid

        # Leaf node (Invoke, Store, Ref, Structurize, etc.)
        default_name = f"{path_hint}.{op}" if op else path_hint
        nid = self.alloc_id(_node_label(node, default_name))
        self._annotate_expr_node(nid, node, op)
        return nid, nid

    def lower_steps(self, steps: list[Mapping[str, Any]]) -> None:
        step_ids: list[str] = []
        step_map: dict[str, Mapping[str, Any]] = {}
        for idx, step in enumerate(steps):
            if not isinstance(step, Mapping):
                continue
            sid = str(step.get("id") or f"step_{idx}").strip()
            if not sid:
                sid = f"step_{idx}"
            if sid in step_map:
                self.duplicate_ids.append(sid)
                continue
            self.add_node(sid)
            self._annotate_step_node(sid, step)
            step_ids.append(sid)
            step_map[sid] = step

        step_id_set = set(step_ids)
        for sid in step_ids:
            step = step_map[sid]
            raw_deps = step.get("depends_on") or []
            if isinstance(raw_deps, str):
                deps = [raw_deps]
            elif isinstance(raw_deps, Iterable):
                deps = [str(d) for d in raw_deps if str(d)]
            else:
                deps = []
            valid_deps = [d for d in deps if d in step_id_set]
            if not valid_deps:
                self.add_edge(_ENTRY_NODE, sid)
            else:
                for dep in valid_deps:
                    self.add_edge(dep, sid)

    def _annotate_expr_node(self, nid: str, node: Mapping[str, Any], op: str) -> None:
        if op == "fence":
            s_bits = _extract_fence_sanitizes(node)
            if s_bits:
                self.sanitizes[nid] = self.sanitizes.get(nid, 0) | s_bits

        i_bits = _extract_introduced_taint(node, op=op)
        if i_bits:
            self.introduces[nid] = self.introduces.get(nid, 0) | i_bits

        sink_kind = _classify_sink(node, op=op)
        if sink_kind is not None:
            self.sinks[nid] = sink_kind

    def _annotate_step_node(self, nid: str, step: Mapping[str, Any]) -> None:
        kind = str(step.get("kind", "det")).strip().lower()
        raw_params = step.get("params")
        params = raw_params if _is_mapping(raw_params) else {}

        if kind == "det":
            s_bits = _extract_step_fence_sanitizes(nid, params)
            if s_bits:
                self.sanitizes[nid] = self.sanitizes.get(nid, 0) | s_bits

        i_bits = _extract_introduced_taint(step, op=kind)
        if i_bits:
            self.introduces[nid] = self.introduces.get(nid, 0) | i_bits

        sink_kind = _classify_sink(step, op=kind)
        if sink_kind is not None:
            self.sinks[nid] = sink_kind


def _compute_reachable(edges: Mapping[str, list[str]], start: str) -> set[str]:
    visited: set[str] = {start}
    queue: deque[str] = deque([start])
    while queue:
        cur = queue.popleft()
        for nxt in edges.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def _compute_dominators(
    sorted_reachable: list[str],
    reachable: set[str],
    preds: Mapping[str, list[str]],
    entry: str,
) -> dict[str, int]:
    """Compute dominators as integer bitmasks indexed by ``sorted_reachable``."""
    n_count = len(sorted_reachable)
    idx_of = {node: idx for idx, node in enumerate(sorted_reachable)}
    full_mask = (1 << n_count) - 1
    entry_idx = idx_of[entry]

    dom = [full_mask] * n_count
    dom[entry_idx] = 1 << entry_idx

    pred_indices: list[list[int]] = [
        [idx_of[p] for p in preds.get(node, ()) if p in reachable]
        for node in sorted_reachable
    ]

    non_entry_indices = [i for i in range(n_count) if i != entry_idx]
    changed = True
    while changed:
        changed = False
        for i in non_entry_indices:
            p_list = pred_indices[i]
            if not p_list:
                new_mask = 1 << i
            else:
                inter = dom[p_list[0]]
                for p_idx in p_list[1:]:
                    inter &= dom[p_idx]
                new_mask = inter | (1 << i)
            if new_mask != dom[i]:
                dom[i] = new_mask
                changed = True

    return {sorted_reachable[i]: dom[i] for i in range(n_count)}


def _bfs_unsanitized_paths(
    source: str,
    label_bit: int,
    edges: Mapping[str, list[str]],
    sanitizes: Mapping[str, int],
    sinks: Mapping[str, str],
) -> dict[str, tuple[str, ...]]:
    """Find shortest unsanitized paths from ``source`` to every reachable sink.

    Edges leaving any node ``u != source`` that sanitizes ``label_bit`` are cut.
    Starting from ``source``'s outgoing neighbors ensures a source node that is
    also a sink is only flagged via a non-trivial cycle (e.g. ``Recurse``).
    """
    found: dict[str, tuple[str, ...]] = {}
    visited: set[str] = set()
    queue: deque[tuple[str, tuple[str, ...]]] = deque()
    edges_get = edges.get
    san_get = sanitizes.get

    for nxt in edges_get(source, ()):
        if nxt not in visited:
            visited.add(nxt)
            queue.append((nxt, (source, nxt)))

    while queue:
        cur, path = queue.popleft()
        if cur in sinks and cur not in found:
            found[cur] = path
        if san_get(cur, 0) & label_bit:
            continue
        for nxt in edges_get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, (*path, nxt)))

    return found
