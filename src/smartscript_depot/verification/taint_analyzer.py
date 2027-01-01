"""Dominator-based information-flow taint and non-interference analyzer.

Performs fast (<1ms), pure-Python compile-time static analysis over
``smartscript.v2`` / ``smartscript.v2.1`` manifests (both algebraic ``expr``
trees and ``steps`` DAGs) to verify that untrusted external inputs and
PII/secrets cannot reach privileged sinks without passing through a dominating
sanitizing fence.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.verification.taint_policy_gate import (  # noqa: F401
    TaintFlowEdge,
    TaintGateVerdict,
    evaluate_taint_policy_gate,
)

TAINT_UNTRUSTED_EXTERNAL = "untrusted_external"
TAINT_PII_SECRET = "pii_secret"
TAINT_SANITIZED = "sanitized"

IFC_CONFIDENTIALITY_PUBLIC = "PUBLIC"
IFC_CONFIDENTIALITY_SECRET = "SECRET"
IFC_INTEGRITY_TRUSTED = "TRUSTED"
IFC_INTEGRITY_UNTRUSTED = "UNTRUSTED"

VALID_TAINT_LABELS: frozenset[str] = frozenset(
    {TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET, TAINT_SANITIZED}
)
ACTIVE_TAINT_LABELS: tuple[str, ...] = (TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET)
SANITIZING_FENCE_VARIANTS: frozenset[str] = frozenset({"airlock", "inject_scan", "redact"})

_BIT_UNTRUSTED = 1
_BIT_PII = 2

_LLM_NODE_KINDS: frozenset[str] = frozenset(
    {"judge", "embedded_s2", "s2", "s2_fast", "s2_deep", "jev_s1", "s1"}
)
_LLM_TIERS: frozenset[str] = frozenset(
    {"s1_gate", "s2", "s2_fast", "s2_deep", "s2_curious"}
)

_ENTRY_NODE = "ENTRY"

_SECRET_REF_TOKENS: tuple[str, ...] = (
    "read_secret",
    "get_secret",
    "load_credentials",
    "vault_secret",
    "pii_",
)

_RECEIPT_TOKENS: tuple[str, ...] = (
    "receipt",
    "do.receipt",
    "receipt_store",
)

_FS_WRITE_ACTIONS: frozenset[str] = frozenset({"fs_write", "write_file", "delete_file"})
_PROCESS_KINDS: frozenset[str] = frozenset({"process", "shell", "exec"})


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


def _is_mapping(val: Any) -> bool:
    return type(val) is dict or isinstance(val, Mapping)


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


def _collect_strings(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val.lower()]
    if isinstance(val, (list, tuple, set, frozenset)):
        out: list[str] = []
        for item in val:
            if isinstance(item, str):
                out.append(item.lower())
        return out
    return []


def _sanitizes_from_tokens(tokens: Iterable[str]) -> int:
    bits = 0
    for raw_tok in tokens:
        tok = raw_tok.strip().lower()
        if tok == "airlock":
            bits |= _BIT_UNTRUSTED | _BIT_PII
        elif tok == "redact":
            bits |= _BIT_PII
        elif tok == "inject_scan":
            bits |= _BIT_UNTRUSTED
    return bits


def _extract_fence_sanitizes(node: Mapping[str, Any]) -> int:
    tokens: list[str] = []
    for key in ("variant", "guard", "mode", "role", "guards", "checks"):
        val = node.get(key)
        if val is not None:
            tokens.extend(_collect_strings(val))
    params = node.get("params")
    if _is_mapping(params):
        for key in ("variant", "guard", "mode", "role", "action", "guards", "checks"):
            val = params.get(key)
            if val is not None:
                tokens.extend(_collect_strings(val))
    return _sanitizes_from_tokens(tokens)


def _extract_step_fence_sanitizes(step_id: str, params: Mapping[str, Any]) -> int:
    del step_id
    tokens: list[str] = []
    if params:
        for key in ("action", "mode", "guards", "checks", "guard", "variant"):
            val = params.get(key)
            if val is not None:
                tokens.extend(_collect_strings(val))
    return _sanitizes_from_tokens(tokens)


def _extract_effects(node: Mapping[str, Any], params: Mapping[str, Any]) -> set[str]:
    effects: set[str] = set()
    for key in ("effect_row", "effects"):
        val = node.get(key)
        if val is not None:
            effects.update(_collect_strings(val))
        if params:
            pval = params.get(key)
            if pval is not None:
                effects.update(_collect_strings(pval))
    return effects


def _extract_introduced_taint(node: Mapping[str, Any], *, op: str) -> int:
    bits = 0
    raw_kind = node.get("kind")
    kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
    raw_params = node.get("params")
    params = raw_params if _is_mapping(raw_params) else {}

    # Explicit taint / source declarations
    for key in ("taint", "source", "introduces_taint"):
        val = node.get(key)
        if val is not None:
            for tok in _collect_strings(val):
                if tok == TAINT_UNTRUSTED_EXTERNAL:
                    bits |= _BIT_UNTRUSTED
                elif tok == TAINT_PII_SECRET:
                    bits |= _BIT_PII
        if params:
            pval = params.get(key)
            if pval is not None:
                for tok in _collect_strings(pval):
                    if tok == TAINT_UNTRUSTED_EXTERNAL:
                        bits |= _BIT_UNTRUSTED
                    elif tok == TAINT_PII_SECRET:
                        bits |= _BIT_PII

    if (
        node.get("pii") is True
        or node.get("secret") is True
        or (params and (params.get("pii") is True or params.get("secret") is True))
    ):
        bits |= _BIT_PII

    # External invocation outputs introduce untrusted_external
    if kind in ("http", "process") or op in ("http", "process"):
        bits |= _BIT_UNTRUSTED

    # LLM / Judge / S1 / S2 outputs join integrity to UNTRUSTED
    raw_tier = node.get("tier") or (params.get("tier") if params else None)
    tier = raw_tier.strip().lower() if isinstance(raw_tier, str) else ""
    if op in _LLM_NODE_KINDS or kind in _LLM_NODE_KINDS or tier in _LLM_TIERS:
        bits |= _BIT_UNTRUSTED

    # Secret / PII access introduces pii_secret
    if not (bits & _BIT_PII):
        if kind in ("secret", "secret_access") or op in ("secret", "secret_access"):
            bits |= _BIT_PII
        else:
            effects = _extract_effects(node, params)
            if "secret_access" in effects:
                bits |= _BIT_PII
            else:
                for key in ("target", "ref", "name", "id"):
                    val = node.get(key)
                    if isinstance(val, str):
                        low = val.lower()
                        if any(tok in low for tok in _SECRET_REF_TOKENS):
                            bits |= _BIT_PII
                            break

    return bits


def _classify_sink(node: Mapping[str, Any], *, op: str) -> str | None:
    raw_kind = node.get("kind")
    kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
    raw_params = node.get("params")
    params = raw_params if _is_mapping(raw_params) else {}

    if node.get("privileged_sink") is True or node.get("sink") is True:
        return "privileged_sink"
    if params and (params.get("privileged_sink") is True or params.get("sink") is True):
        return "privileged_sink"

    # Process invocation sinks
    if node.get("shell") is True or params.get("shell") is True:
        return "invoke:process"
    if op == "invoke" and (kind in _PROCESS_KINDS or "argv" in node or (params and "argv" in params)):
        return "invoke:process"
    if kind in _PROCESS_KINDS or op in _PROCESS_KINDS:
        return "invoke:process"

    # HTTP invocation sinks
    if op == "invoke" and (kind == "http" or "url" in node or (params and "url" in params)):
        return "invoke:http"
    if kind == "http" or op == "http":
        return "invoke:http"

    # Filesystem write sinks
    raw_action = params.get("action") if params else None
    action = raw_action.strip().lower() if isinstance(raw_action, str) else ""
    if kind in ("fs_write", "write_file") or action in _FS_WRITE_ACTIONS:
        return "fs_write"
    if (
        "effect_row" in node
        or "effects" in node
        or (params and ("effect_row" in params or "effects" in params))
    ) and "fs_write" in _extract_effects(node, params):
        return "fs_write"

    # Store sinks
    if op == "store" or kind == "store":
        store_op = str(node.get("store_op") or node.get("variant") or params.get("store_op") or "").strip().lower()
        if store_op in ("put", "cas"):
            return f"store:{store_op}"
        if store_op in ("get", "receipt"):
            return None

        # Check for filesystem-backed persistent store
        backend = str(node.get("backend") or params.get("backend") or "").strip().lower()
        has_fs_target = (
            backend in ("fs", "file", "disk")
            or "path" in node
            or "file_path" in node
            or "path" in params
            or "file_path" in params
            or node.get("persist") is True
            or params.get("persist") is True
        )
        if has_fs_target:
            return "fs_write"

        # Receipt storage without explicit put/cas is not a privileged sink
        for key in ("target", "label", "key", "name"):
            val = node.get(key)
            if isinstance(val, str) and any(tok in val.lower() for tok in _RECEIPT_TOKENS):
                return None

    return None


def _resolve_initial_taint(
    manifest_dict: Mapping[str, Any],
    initial_taint: Iterable[str] | None,
) -> set[str]:
    if initial_taint is None:
        taints: set[str] = {TAINT_UNTRUSTED_EXTERNAL}
    else:
        taints = {str(lbl).strip().lower() for lbl in initial_taint if str(lbl).strip().lower() in ACTIVE_TAINT_LABELS}

    metadata = manifest_dict.get("metadata") if isinstance(manifest_dict.get("metadata"), Mapping) else {}
    params = manifest_dict.get("params") if isinstance(manifest_dict.get("params"), Mapping) else {}
    for container in (manifest_dict, metadata, params):
        for key in ("taint_sources", "input_taint"):
            for tok in _collect_strings(container.get(key)):
                if tok in ACTIVE_TAINT_LABELS:
                    taints.add(tok)
        if container.get("pii_inputs") is True:
            taints.add(TAINT_PII_SECRET)
    return taints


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


def _compute_forward_taints(
    sorted_reachable: list[str],
    reachable: set[str],
    edges: Mapping[str, list[str]],
    entry_bits: int,
    sanitizes: Mapping[str, int],
    introduces: Mapping[str, int],
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, str]]]:
    in_mask: dict[str, int] = {n: 0 for n in sorted_reachable}
    out_mask: dict[str, int] = {n: 0 for n in sorted_reachable}
    in_mask[_ENTRY_NODE] = entry_bits

    worklist: deque[str] = deque(sorted_reachable)
    in_queue: set[str] = set(reachable)
    san_get = sanitizes.get
    intro_get = introduces.get
    edges_get = edges.get

    while worklist:
        node = worklist.popleft()
        in_queue.discard(node)
        new_out = (in_mask[node] & ~san_get(node, 0)) | intro_get(node, 0)
        if new_out != out_mask[node]:
            out_mask[node] = new_out
            for nxt in edges_get(node, ()):
                if nxt not in reachable:
                    continue
                prev_in = in_mask[nxt]
                merged = prev_in | new_out
                if merged != prev_in:
                    in_mask[nxt] = merged
                    if nxt not in in_queue:
                        worklist.append(nxt)
                        in_queue.add(nxt)

    taint_result: dict[str, tuple[str, ...]] = {}
    ifc_result: dict[str, tuple[str, str]] = {}
    for node in sorted_reachable:
        bits = out_mask[node]
        if bits == 0:
            taint_result[node] = (TAINT_SANITIZED,)
            ifc_result[node] = (IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_TRUSTED)
        elif bits == _BIT_UNTRUSTED:
            taint_result[node] = (TAINT_UNTRUSTED_EXTERNAL,)
            ifc_result[node] = (IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_UNTRUSTED)
        elif bits == _BIT_PII:
            taint_result[node] = (TAINT_PII_SECRET,)
            ifc_result[node] = (IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_TRUSTED)
        else:
            taint_result[node] = (TAINT_PII_SECRET, TAINT_UNTRUSTED_EXTERNAL)
            ifc_result[node] = (IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_UNTRUSTED)

    return taint_result, ifc_result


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


def analyze_manifest_taint(
    manifest: Mapping[str, Any] | DagManifest,
    *,
    initial_taint: Iterable[str] | None = None,
    strict_steps: bool = True,
) -> TaintAnalysisResult:
    """Run dominator-based information-flow taint analysis on a SmartScript manifest."""
    t0 = time.perf_counter()

    if isinstance(manifest, DagManifest):
        manifest_dict: Mapping[str, Any] = manifest.to_dict()
    elif isinstance(manifest, Mapping):
        manifest_dict = manifest
    else:
        raise TypeError(f"Expected Mapping or DagManifest, got {type(manifest).__name__}")

    builder = _CFGBuilder()
    entry_taints = _resolve_initial_taint(manifest_dict, initial_taint)

    # Lower algebraic expr tree if present
    expr = manifest_dict.get("expr")
    if isinstance(expr, Mapping) and (expr.get("op") or expr.get("combinator") or expr.get("operator")):
        expr_bounds = builder.lower_expr(expr, "expr")
        if expr_bounds is not None:
            builder.add_edge(_ENTRY_NODE, expr_bounds[0])

    # Lower steps DAG if present and strict_steps is enabled
    if strict_steps:
        steps = manifest_dict.get("steps")
        if isinstance(steps, list) and steps:
            builder.lower_steps(steps)

    reachable = _compute_reachable(builder.edges, _ENTRY_NODE)
    sorted_reachable = sorted(reachable)

    # Dominating sanitizing fences per reachable node (skip dominator pass if no fences)
    sanitizing_indices = [i for i, n in enumerate(sorted_reachable) if builder.sanitizes.get(n)]
    if sanitizing_indices:
        dom_masks = _compute_dominators(sorted_reachable, reachable, builder.preds, _ENTRY_NODE)
        san_bitmask = 0
        for i in sanitizing_indices:
            san_bitmask |= 1 << i
        dominating_fences: dict[str, tuple[str, ...]] = {}
        for idx, n in enumerate(sorted_reachable):
            mask = (dom_masks[n] & san_bitmask) & ~(1 << idx)
            if mask == 0:
                dominating_fences[n] = ()
            else:
                dominating_fences[n] = tuple(
                    sorted_reachable[i] for i in sanitizing_indices if mask & (1 << i)
                )
    else:
        dominating_fences = {n: () for n in sorted_reachable}

    entry_bits = 0
    if TAINT_UNTRUSTED_EXTERNAL in entry_taints:
        entry_bits |= _BIT_UNTRUSTED
    if TAINT_PII_SECRET in entry_taints:
        entry_bits |= _BIT_PII

    node_taints, node_ifc_labels = _compute_forward_taints(
        sorted_reachable=sorted_reachable,
        reachable=reachable,
        edges=builder.edges,
        entry_bits=entry_bits,
        sanitizes=builder.sanitizes,
        introduces=builder.introduces,
    )

    reachable_sinks = {n: kind for n, kind in builder.sinks.items() if n in reachable}
    sinks_checked = tuple(sorted(reachable_sinks))

    violations: list[TaintViolation] = []
    for dup_id in builder.duplicate_ids:
        violations.append(
            TaintViolation(
                code="DUPLICATE_STEP_ID",
                taint_label=TAINT_UNTRUSTED_EXTERNAL,
                source_node=dup_id,
                sink_node=dup_id,
                sink_kind="structural",
                counterexample_path=(dup_id,),
                required_fences=(),
                message=f"Duplicate step id '{dup_id}' in steps DAG; taint graph is ambiguous.",
                ifc_axis="integrity",
            )
        )
    if reachable_sinks:
        for label, label_bit in (
            (TAINT_UNTRUSTED_EXTERNAL, _BIT_UNTRUSTED),
            (TAINT_PII_SECRET, _BIT_PII),
        ):
            sources: list[str] = []
            if entry_bits & label_bit:
                sources.append(_ENTRY_NODE)
            for node in sorted_reachable:
                if node != _ENTRY_NODE and (builder.introduces.get(node, 0) & label_bit):
                    sources.append(node)

            if not sources:
                continue

            has_fence_for_label = any(builder.sanitizes.get(n, 0) & label_bit for n in sorted_reachable)
            if label == TAINT_PII_SECRET:
                required_fences: tuple[str, ...] = ("airlock", "redact")
                ifc_axis = "confidentiality"
            else:
                required_fences = ("airlock", "inject_scan")
                ifc_axis = "integrity"

            for src in sources:
                unsanitized_sinks = _bfs_unsanitized_paths(
                    source=src,
                    label_bit=label_bit,
                    edges=builder.edges,
                    sanitizes=builder.sanitizes,
                    sinks=reachable_sinks,
                )
                for sink_node in sorted(unsanitized_sinks):
                    path = unsanitized_sinks[sink_node]
                    sink_kind = reachable_sinks[sink_node]
                    if label == TAINT_PII_SECRET:
                        code = "PII_EXFILTRATION"
                    elif has_fence_for_label:
                        code = "BYPASSED_FENCE"
                    else:
                        code = "TAINT_SINK_UNSANITIZED"

                    msg = (
                        f"{label} taint from '{src}' reaches privileged sink '{sink_node}' "
                        f"({sink_kind}) via {' -> '.join(path)} without a dominating "
                        f"sanitizing fence ({', '.join(required_fences)})."
                    )
                    violations.append(
                        TaintViolation(
                            code=code,
                            taint_label=label,
                            source_node=src,
                            sink_node=sink_node,
                            sink_kind=sink_kind,
                            counterexample_path=path,
                            required_fences=required_fences,
                            message=msg,
                            ifc_axis=ifc_axis,
                        )
                    )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    ok = len(violations) == 0
    return TaintAnalysisResult(
        ok=ok,
        non_interference_proved=ok,
        node_taints=node_taints,
        dominating_fences=dominating_fences,
        sinks_checked=sinks_checked,
        violations=tuple(violations),
        elapsed_ms=elapsed_ms,
        node_ifc_labels=node_ifc_labels,
    )

