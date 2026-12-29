"""Pure stdlib E-Graph & Equality Saturation engine for SmartScript-Depot.

Implements hashconsed E-Nodes, Union-Find with iterative path compression and
union-by-rank, egg-style upward congruence closure (`rebuild`), full pattern
e-matching (`ematch`), effect-row lattice inference, bi-directional conversion
with `smartscript.v2.1` expression dicts, and resource-bounded equality
saturation (`saturate`).
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
    VALID_EFFECT_ROWS,
    join_effects,
    normalize_effect_row,
)
from smartscript_depot.core.effects import (
    is_pure_read_only as _core_is_pure_read_only,
)

EClassId = int
Subst = dict[str, EClassId]

_READ_ONLY_OPS: frozenset[str] = frozenset(
    {"encode", "decode", "structurize", "identity", "cse_ref", "fence", "resolve"}
)
_COMBINATOR_OPS: frozenset[str] = frozenset(
    {
        "pipe",
        "fanout",
        "map",
        "filter",
        "branch",
        "recurse",
        "compose",
        "partial",
        "fallback",
        "race",
        "speculate",
    }
)


# ---------------------------------------------------------------------------
# Freezing / Unfreezing Utilities
# ---------------------------------------------------------------------------


def freeze_value(value: Any) -> Any:
    """Losslessly convert JSON-compatible nested structures into hashable canonical tuples.

    Preserves `bool` distinct from `int` so `True`/`1` and `False`/`0` never collide
    in hashconsing or sorting.
    """
    if isinstance(value, bool):
        return ("__bool__", value)
    if value is None or isinstance(value, (int, float, str, bytes)):
        return value
    if isinstance(value, Mapping):
        sorted_items = sorted(value.items(), key=lambda kv: (type(kv[0]).__name__, str(kv[0])))
        return ("__dict__", tuple((freeze_value(k), freeze_value(v)) for k, v in sorted_items))
    if isinstance(value, list):
        return ("__list__", tuple(freeze_value(x) for x in value))
    if isinstance(value, tuple):
        return ("__tuple__", tuple(freeze_value(x) for x in value))
    if isinstance(value, set):
        sorted_elems = sorted(value, key=lambda x: (type(x).__name__, repr(x)))
        return ("__set__", tuple(freeze_value(x) for x in sorted_elems))
    if isinstance(value, frozenset):
        sorted_elems = sorted(value, key=lambda x: (type(x).__name__, repr(x)))
        return ("__frozenset__", tuple(freeze_value(x) for x in sorted_elems))
    try:
        hash(value)
        return value
    except TypeError:
        return ("__repr__", type(value).__name__, repr(value))


def unfreeze_value(value: Any) -> Any:
    """Exact inverse of `freeze_value`."""
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        tag, payload = value
        if tag == "__bool__":
            return bool(payload)
        if tag == "__dict__":
            return {unfreeze_value(k): unfreeze_value(v) for k, v in payload}
        if tag == "__list__":
            return [unfreeze_value(x) for x in payload]
        if tag == "__tuple__":
            return tuple(unfreeze_value(x) for x in payload)
        if tag == "__set__":
            return {unfreeze_value(x) for x in payload}
        if tag == "__frozenset__":
            return frozenset(unfreeze_value(x) for x in payload)
    return value


def freeze_attrs(mapping: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    """Convert an attribute mapping into a sorted, hashable tuple of `(key, frozen_val)`."""
    return tuple(
        (str(k), freeze_value(v))
        for k, v in sorted(mapping.items(), key=lambda kv: str(kv[0]))
    )


def unfreeze_attrs(attrs: tuple[tuple[str, Any], ...]) -> dict[str, Any]:
    """Exact inverse of `freeze_attrs`."""
    return {k: unfreeze_value(v) for k, v in attrs}


# ---------------------------------------------------------------------------
# Core E-Graph Data Structures
# ---------------------------------------------------------------------------


class UnionFind:
    """Disjoint-Set Union with iterative path compression and union-by-rank."""

    __slots__ = ("_parents", "_ranks")

    def __init__(self) -> None:
        self._parents: list[EClassId] = []
        self._ranks: list[int] = []

    def make_set(self) -> EClassId:
        eid = len(self._parents)
        self._parents.append(eid)
        self._ranks.append(0)
        return eid

    def find(self, eid: EClassId) -> EClassId:
        root = eid
        parents = self._parents
        while parents[root] != root:
            root = parents[root]
        curr = eid
        while parents[curr] != root:
            nxt = parents[curr]
            parents[curr] = root
            curr = nxt
        return root

    def union(self, a: EClassId, b: EClassId) -> EClassId:
        ra = self.find(a)
        rb = self.find(b)
        if ra == rb:
            return ra
        ranks = self._ranks
        if ranks[ra] < ranks[rb]:
            self._parents[ra] = rb
            return rb
        if ranks[ra] > ranks[rb]:
            self._parents[rb] = ra
            return ra
        self._parents[rb] = ra
        ranks[ra] += 1
        return ra

    def same(self, a: EClassId, b: EClassId) -> bool:
        return self.find(a) == self.find(b)

    def __len__(self) -> int:
        return len(self._parents)


@dataclass(frozen=True)
class ENode:
    """Hashconsed operator node referencing child e-classes by canonical ID."""

    op: str
    children: tuple[EClassId, ...] = ()
    attrs: tuple[tuple[str, Any], ...] = ()

    def attr_dict(self) -> dict[str, Any]:
        return unfreeze_attrs(self.attrs)

    def canonicalize(self, uf: UnionFind) -> ENode:
        if not self.children:
            return self
        return ENode(self.op, tuple(uf.find(c) for c in self.children), self.attrs)


@dataclass
class EClass:
    """Equivalence class of semantically equivalent E-Nodes."""

    id: EClassId
    nodes: list[ENode] = field(default_factory=list)
    parents: list[tuple[ENode, EClassId]] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Pattern Matching DSL & Rewrite Definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Var:
    """Pattern variable binding to an E-Class ID."""

    name: str


@dataclass(frozen=True)
class PatNode:
    """Structural pattern node (`op="*"` matches any operator)."""

    op: str
    children: tuple[Pattern, ...] = ()
    attrs: dict[str, Any] | None = None


Pattern = Var | PatNode


@dataclass(frozen=True)
class RewriteMatch:
    """Result of matching a rewrite searcher against an E-Class."""

    eclass_id: EClassId
    subst: Subst
    matched_node: ENode | None = None


@dataclass
class Rewrite:
    """Equivalence-preserving rewrite rule for equality saturation."""

    name: str
    searcher: Pattern | Callable[[EGraph], list[RewriteMatch]]
    applier: Pattern | Callable[[EGraph, RewriteMatch], EClassId | None]
    condition: Callable[[EGraph, RewriteMatch], bool] | None = None
    description: str = ""
    soundness_note: str = ""


@dataclass(frozen=True)
class SaturationReport:
    """Structured telemetry report from `EGraph.saturate`."""

    saturated: bool
    iterations: int
    stop_reason: Literal[
        "saturated",
        "fuel_exhausted",
        "memory_budget_exceeded",
        "time_budget_exceeded",
    ]
    eclass_count: int
    enode_count: int
    total_matches: int
    total_unions: int
    applied_rules: tuple[str, ...]
    rule_applications: dict[str, int]
    elapsed_ms: float
    estimated_memory_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "saturated": self.saturated,
            "iterations": self.iterations,
            "stop_reason": self.stop_reason,
            "eclass_count": self.eclass_count,
            "enode_count": self.enode_count,
            "total_matches": self.total_matches,
            "total_unions": self.total_unions,
            "applied_rules": list(self.applied_rules),
            "rule_applications": dict(self.rule_applications),
            "elapsed_ms": self.elapsed_ms,
            "estimated_memory_bytes": self.estimated_memory_bytes,
        }


# ---------------------------------------------------------------------------
# Effect-Row Inference Lattice
# ---------------------------------------------------------------------------


def is_pure_read_only(effects: frozenset[str]) -> bool:
    """Return True iff the effect row contains at most `read_only` effects."""
    return _core_is_pure_read_only(effects)


def _effect_rank(effects: frozenset[str]) -> tuple[int, int, tuple[str, ...]]:
    """Deterministic ordering preferring pure read-only, then fewer effects."""
    return (0 if is_pure_read_only(effects) else 1, len(effects), tuple(sorted(effects)))


def _choose_minimal_effect_row(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    return a if _effect_rank(a) <= _effect_rank(b) else b


def _has_secret_access_attr(attrs: Mapping[str, Any]) -> bool:
    return (
        attrs.get("secret_access") is True
        or attrs.get("secret") is True
        or bool(attrs.get("secret_key"))
        or bool(attrs.get("secret_ref"))
    )


def infer_node_effect_row(
    node: ENode,
    child_effects: Sequence[frozenset[str]] = (),
) -> frozenset[str]:
    """Infer the effect row of an E-Node given its children's effect rows."""
    attrs = node.attr_dict()
    has_secret = _has_secret_access_attr(attrs)
    explicit = attrs.get("effect_row")
    if explicit is not None:
        if isinstance(explicit, str):
            cleaned = explicit.strip()
            if cleaned:
                eff = normalize_effect_row(cleaned)
                return join_effects(eff, "secret_access") if has_secret else eff
        elif isinstance(explicit, Iterable) and not isinstance(explicit, (bytes, bytearray)):
            parsed = [str(x).strip() for x in explicit if str(x).strip()]
            if parsed:
                eff = normalize_effect_row(parsed)
                return join_effects(eff, "secret_access") if has_secret else eff

    op = node.op.strip().lower()

    if op in _READ_ONLY_OPS:
        base_eff: frozenset[str] = frozenset({"read_only"})
    elif op == "fused_s0":
        base_eff = join_effects("read_only", *child_effects)
    elif op == "store":
        default_store_op = "put" if "target" in attrs and "key" not in attrs else "get"
        store_op = str(attrs.get("store_op") or attrs.get("variant") or default_store_op).strip().lower()
        if store_op == "get" or attrs.get("scope") == "cse_ephemeral":
            base_eff = frozenset({"read_only"})
        else:
            base_eff = frozenset({"fs_write"})
    elif op == "judge":
        base_eff = frozenset({"read_only"}) if attrs.get("local_only") else frozenset({"net"})
    elif op == "invoke":
        kind = str(attrs.get("kind", "local")).strip().lower()
        if kind == "process":
            base_eff = frozenset({"process"})
        elif kind == "http":
            base_eff = frozenset({"net"})
        elif kind == "local":
            base_eff = frozenset({"read_only"}) if attrs.get("pure") is True else frozenset({"fs_write"})
        else:
            base_eff = frozenset({"fs_write"})
    elif op in _COMBINATOR_OPS:
        base_eff = join_effects(*child_effects) if child_effects else frozenset({"read_only"})
    else:
        base_eff = frozenset({"fs_write"})

    return join_effects(base_eff, "secret_access") if has_secret else base_eff


def _is_expr_mapping(obj: Any) -> bool:
    return isinstance(obj, Mapping) and "op" in obj


def infer_expr_effect_row(expr: Mapping[str, Any]) -> frozenset[str]:
    """Recursively infer the effect row of a `smartscript.v2.1` expression dict."""
    op = str(expr.get("op", "")).strip().lower()
    child_exprs: list[Mapping[str, Any]] = []

    if op in ("pipe", "fused_s0"):
        steps = expr.get("steps") or expr.get("args") or expr.get("children")
        if isinstance(steps, list) and steps:
            child_exprs.extend(s for s in steps if isinstance(s, Mapping))
        else:
            if isinstance(expr.get("left"), Mapping):
                child_exprs.append(expr["left"])
            if isinstance(expr.get("right"), Mapping):
                child_exprs.append(expr["right"])
    elif op == "fanout":
        branches = expr.get("branches") or expr.get("args") or expr.get("children")
        if isinstance(branches, list) and branches:
            child_exprs.extend(b for b in branches if isinstance(b, Mapping))
        else:
            if isinstance(expr.get("left"), Mapping):
                child_exprs.append(expr["left"])
            if isinstance(expr.get("right"), Mapping):
                child_exprs.append(expr["right"])
    elif op == "map":
        inner = expr.get("inner") or expr.get("body")
        if isinstance(inner, Mapping):
            child_exprs.append(inner)
    elif op == "filter":
        pred = expr.get("pred") or expr.get("predicate")
        if _is_expr_mapping(pred):
            child_exprs.append(pred)
    elif op == "branch":
        pred = expr.get("pred") or expr.get("predicate") or expr.get("condition")
        on_true = expr.get("on_true") or expr.get("then")
        on_false = expr.get("on_false") or expr.get("else")
        if _is_expr_mapping(pred):
            child_exprs.append(pred)
        if isinstance(on_true, Mapping):
            child_exprs.append(on_true)
        if isinstance(on_false, Mapping):
            child_exprs.append(on_false)
    elif op == "recurse":
        step = expr.get("step") or expr.get("body")
        stop_when = expr.get("stop_when")
        if isinstance(step, Mapping):
            child_exprs.append(step)
        if _is_expr_mapping(stop_when):
            child_exprs.append(stop_when)
    elif op == "compose":
        target = expr.get("target")
        if _is_expr_mapping(target):
            child_exprs.append(target)
    elif op == "partial":
        target = expr.get("fn") or expr.get("target") or expr.get("body")
        if _is_expr_mapping(target):
            child_exprs.append(target)
    elif op == "fallback":
        primary = expr.get("primary") or expr.get("left")
        fb = expr.get("fallback") or expr.get("right")
        if isinstance(primary, Mapping):
            child_exprs.append(primary)
        if isinstance(fb, Mapping):
            child_exprs.append(fb)
        if not child_exprs:
            arms = expr.get("arms") or expr.get("steps") or expr.get("children")
            if isinstance(arms, list):
                child_exprs.extend(a for a in arms if isinstance(a, Mapping))
    elif op == "race":
        arms = (
            expr.get("arms")
            or expr.get("branches")
            or expr.get("candidates")
            or expr.get("children")
        )
        if isinstance(arms, list) and arms:
            child_exprs.extend(a for a in arms if isinstance(a, Mapping))
        else:
            if isinstance(expr.get("left"), Mapping):
                child_exprs.append(expr["left"])
            if isinstance(expr.get("right"), Mapping):
                child_exprs.append(expr["right"])
    elif op == "speculate":
        fast_arm = expr.get("fast_arm") or expr.get("fast")
        deep_arm = expr.get("deep_arm") or expr.get("deep")
        if isinstance(fast_arm, Mapping):
            child_exprs.append(fast_arm)
        if isinstance(deep_arm, Mapping):
            child_exprs.append(deep_arm)

    child_effects = [infer_expr_effect_row(c) for c in child_exprs]
    node_attrs = {k: v for k, v in expr.items() if k != "op"}
    synth_node = ENode(op=op, children=(), attrs=freeze_attrs(node_attrs))
    return infer_node_effect_row(synth_node, child_effects)


# ---------------------------------------------------------------------------
# E-Graph Implementation
# ---------------------------------------------------------------------------


class EGraph:
    """Hashconsed E-Graph with upward congruence closure and equality saturation."""

    def __init__(self) -> None:
        self.uf: UnionFind = UnionFind()
        self.hashcons: dict[ENode, EClassId] = {}
        self.classes: dict[EClassId, EClass] = {}
        self.worklist: list[EClassId] = []
        self.clean: bool = True

    def find(self, eid: EClassId) -> EClassId:
        return self.uf.find(eid)

    def eclass(self, eid: EClassId) -> EClass:
        return self.classes[self.find(eid)]

    def eclass_effect_row(self, eid: EClassId) -> frozenset[str]:
        ecls = self.classes[self.find(eid)]
        cached = ecls.data.get("effect_row")
        if isinstance(cached, frozenset):
            return cached
        eff = self._compute_eclass_effect_row(ecls)
        ecls.data["effect_row"] = eff
        return eff

    def _compute_eclass_effect_row(self, ecls: EClass) -> frozenset[str]:
        best: frozenset[str] | None = None
        for node in ecls.nodes:
            child_effs: list[frozenset[str]] = []
            for c in node.children:
                canon_c = self.find(c)
                if canon_c == ecls.id:
                    child_effs.append(frozenset({"read_only"}))
                else:
                    c_cls = self.classes.get(canon_c)
                    c_eff = c_cls.data.get("effect_row") if c_cls is not None else None
                    child_effs.append(c_eff if isinstance(c_eff, frozenset) else frozenset({"read_only"}))
            eff = infer_node_effect_row(node, child_effs)
            best = eff if best is None else _choose_minimal_effect_row(best, eff)
        return best if best is not None else frozenset({"read_only"})

    def add(self, node: ENode) -> EClassId:
        canonical = node.canonicalize(self.uf)
        existing = self.hashcons.get(canonical)
        if existing is not None:
            return self.find(existing)

        cid = self.uf.make_set()
        child_effs = [self.eclass_effect_row(c) for c in canonical.children]
        effect_row = infer_node_effect_row(canonical, child_effs)
        ecls = EClass(id=cid, nodes=[canonical], parents=[], data={"effect_row": effect_row})
        self.classes[cid] = ecls
        self.hashcons[canonical] = cid

        for c in canonical.children:
            self.classes[self.find(c)].parents.append((canonical, cid))

        return cid

    def union(self, a: EClassId, b: EClassId) -> EClassId:
        ra = self.find(a)
        rb = self.find(b)
        if ra == rb:
            return ra

        root = self.uf.union(ra, rb)
        other = rb if root == ra else ra

        root_cls = self.classes[root]
        other_cls = self.classes.pop(other)

        root_cls.nodes.extend(other_cls.nodes)
        root_cls.parents.extend(other_cls.parents)

        eff_root = root_cls.data.get("effect_row")
        eff_other = other_cls.data.get("effect_row")
        if isinstance(eff_root, frozenset) and isinstance(eff_other, frozenset):
            root_cls.data["effect_row"] = _choose_minimal_effect_row(eff_root, eff_other)
        elif isinstance(eff_other, frozenset):
            root_cls.data["effect_row"] = eff_other

        for k, v in other_cls.data.items():
            if k not in root_cls.data:
                root_cls.data[k] = v

        self.worklist.append(root)
        self.clean = False
        return root

    def _repair(self, cid: EClassId) -> int:
        canon_id = self.find(cid)
        ecls = self.classes.get(canon_id)
        if ecls is None:
            return 0

        old_parents = ecls.parents
        ecls.parents = []

        for p_node, p_class in old_parents:
            self.hashcons.pop(p_node, None)
            new_node = p_node.canonicalize(self.uf)
            self.hashcons[new_node] = self.find(p_class)

        new_parents: dict[ENode, EClassId] = {}
        congruence_unions = 0
        for p_node, p_class in old_parents:
            canon_node = p_node.canonicalize(self.uf)
            canon_class = self.find(p_class)
            prev_class = new_parents.get(canon_node)
            if prev_class is not None:
                prev_canon = self.find(prev_class)
                if prev_canon != canon_class:
                    self.union(prev_canon, canon_class)
                    congruence_unions += 1
                    canon_class = self.find(canon_class)
            new_parents[canon_node] = canon_class

        target_cls = self.classes[self.find(canon_id)]
        target_cls.parents.extend(new_parents.items())
        return congruence_unions

    def rebuild(self) -> int:
        """Restore hashconsing and congruence invariants via upward congruence closure."""
        total_congruence_unions = 0

        while self.worklist:
            todo = list(dict.fromkeys(self.find(cid) for cid in self.worklist))
            self.worklist.clear()
            for cid in todo:
                total_congruence_unions += self._repair(cid)

        # Canonicalize & deduplicate nodes in every live EClass and rebuild hashcons
        new_hashcons: dict[ENode, EClassId] = {}
        for cid, ecls in self.classes.items():
            seen_nodes: dict[ENode, None] = {}
            for node in ecls.nodes:
                c_node = node.canonicalize(self.uf)
                seen_nodes[c_node] = None
                new_hashcons[c_node] = cid
            ecls.nodes = list(seen_nodes.keys())

            # Deduplicate parents as well
            dedup_parents: dict[ENode, EClassId] = {}
            for p_node, p_class in ecls.parents:
                dedup_parents[p_node.canonicalize(self.uf)] = self.find(p_class)
            ecls.parents = list(dedup_parents.items())

        self.hashcons = new_hashcons

        for ecls in self.classes.values():
            ecls.data["effect_row"] = self._compute_eclass_effect_row(ecls)

        self.clean = True
        return total_congruence_unions

    # -----------------------------------------------------------------------
    # Pattern E-Matching & Instantiation
    # -----------------------------------------------------------------------

    def _match_pattern(
        self,
        pattern: Pattern,
        eclass_id: EClassId,
        subst: Subst,
    ) -> list[tuple[Subst, ENode | None]]:
        canon_id = self.find(eclass_id)
        if isinstance(pattern, Var):
            bound = subst.get(pattern.name)
            if bound is not None:
                if self.find(bound) == canon_id:
                    return [(subst, None)]
                return []
            next_subst = dict(subst)
            next_subst[pattern.name] = canon_id
            return [(next_subst, None)]

        ecls = self.classes.get(canon_id)
        if ecls is None:
            return []

        results: list[tuple[Subst, ENode | None]] = []
        for node in ecls.nodes:
            if pattern.op != "*" and node.op != pattern.op:
                continue
            if len(node.children) != len(pattern.children):
                continue
            if pattern.attrs is not None:
                node_attrs = node.attr_dict()
                if any(k not in node_attrs or node_attrs[k] != v for k, v in pattern.attrs.items()):
                    continue

            partial_substs: list[Subst] = [subst]
            for child_pat, child_id in zip(pattern.children, node.children, strict=True):
                next_partial: list[Subst] = []
                for s in partial_substs:
                    for matched_s, _ in self._match_pattern(child_pat, child_id, s):
                        next_partial.append(matched_s)
                partial_substs = next_partial
                if not partial_substs:
                    break

            for final_s in partial_substs:
                results.append((final_s, node))

        return results

    def ematch(
        self,
        pattern: Pattern,
        eclass_id: EClassId | None = None,
    ) -> list[RewriteMatch]:
        """Match a pattern against all live e-classes (or a specific e-class)."""
        target_ids = [self.find(eclass_id)] if eclass_id is not None else list(self.classes.keys())

        matches: list[RewriteMatch] = []
        seen: set[tuple[EClassId, tuple[tuple[str, EClassId], ...], ENode | None]] = set()

        for cid in target_ids:
            for subst, matched_node in self._match_pattern(pattern, cid, {}):
                key = (cid, tuple(sorted(subst.items())), matched_node)
                if key not in seen:
                    seen.add(key)
                    matches.append(
                        RewriteMatch(eclass_id=cid, subst=subst, matched_node=matched_node)
                    )

        return matches

    def instantiate(self, pattern: Pattern, subst: Subst) -> EClassId:
        """Instantiate a pattern into the E-Graph using a substitution map."""
        if isinstance(pattern, Var):
            return self.find(subst[pattern.name])
        child_ids = tuple(self.instantiate(child, subst) for child in pattern.children)
        attrs = freeze_attrs(pattern.attrs) if pattern.attrs else ()
        return self.add(ENode(op=pattern.op, children=child_ids, attrs=attrs))

    # -----------------------------------------------------------------------
    # Expression Dict <-> E-Graph IR Conversion
    # -----------------------------------------------------------------------

    def add_expr(self, expr_dict: Mapping[str, Any]) -> EClassId:
        """Ingest a `smartscript.v2.1` expression dict into the E-Graph."""
        if not isinstance(expr_dict, Mapping):
            raise TypeError(f"expr_dict must be a mapping, got {type(expr_dict).__name__}")

        op = str(expr_dict.get("op", "")).strip().lower()

        if op in ("pipe", "fused_s0"):
            is_fused = op == "fused_s0" or expr_dict.get("fused_s0") is True
            node_op = "fused_s0" if is_fused else "pipe"
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "left", "right", "steps", "args", "children", "fused_s0")
            }
            frozen_extra = freeze_attrs(extra)

            steps = expr_dict.get("steps") or expr_dict.get("args") or expr_dict.get("children")
            if isinstance(steps, list) and steps:
                if len(steps) == 1:
                    return self.add_expr(steps[0])
                acc = self.add_expr(steps[0])
                for step in steps[1:]:
                    rhs = self.add_expr(step)
                    acc = self.add(ENode(node_op, (acc, rhs), frozen_extra))
                return acc

            if "left" in expr_dict and "right" in expr_dict:
                lhs = self.add_expr(expr_dict["left"])
                rhs = self.add_expr(expr_dict["right"])
                return self.add(ENode(node_op, (lhs, rhs), frozen_extra))

            raise ValueError(f"{op} expression requires 'steps', 'args', 'children', or 'left'/'right'")

        if op == "fanout":
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "left", "right", "branches", "args", "children")
            }
            frozen_extra = freeze_attrs(extra)
            branches = expr_dict.get("branches") or expr_dict.get("args") or expr_dict.get("children")
            if isinstance(branches, list) and len(branches) >= 2:
                acc = self.add_expr(branches[0])
                for br in branches[1:]:
                    rhs = self.add_expr(br)
                    acc = self.add(ENode("fanout", (acc, rhs), frozen_extra))
                return acc
            if "left" in expr_dict and "right" in expr_dict:
                lhs = self.add_expr(expr_dict["left"])
                rhs = self.add_expr(expr_dict["right"])
                return self.add(ENode("fanout", (lhs, rhs), frozen_extra))
            raise ValueError("fanout expression requires 'left'/'right' or >=2 'branches'/'args'/'children'")

        if op == "map":
            inner = expr_dict.get("inner") or expr_dict.get("body")
            if not isinstance(inner, Mapping):
                raise ValueError("map expression requires 'inner' or 'body' mapping")
            extra = {k: v for k, v in expr_dict.items() if k not in ("op", "inner", "body")}
            child_id = self.add_expr(inner)
            return self.add(ENode("map", (child_id,), freeze_attrs(extra)))

        if op == "filter":
            pred = expr_dict.get("pred")
            if pred is None:
                pred = expr_dict.get("predicate")
            if pred is None:
                raise ValueError("filter expression requires 'pred' or 'predicate'")
            extra = {k: v for k, v in expr_dict.items() if k not in ("op", "pred", "predicate")}
            if _is_expr_mapping(pred):
                child_id = self.add_expr(pred)
                return self.add(ENode("filter", (child_id,), freeze_attrs(extra)))
            extra["pred"] = pred
            return self.add(ENode("filter", (), freeze_attrs(extra)))

        if op == "branch":
            pred = expr_dict.get("pred")
            if pred is None:
                pred = expr_dict.get("predicate")
            if pred is None:
                pred = expr_dict.get("condition")
            on_true = expr_dict.get("on_true") or expr_dict.get("then")
            on_false = expr_dict.get("on_false") or expr_dict.get("else")
            if pred is None or not isinstance(on_true, Mapping):
                raise ValueError("branch expression requires 'pred'/'condition' and 'on_true'/'then'")
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "pred", "predicate", "condition", "on_true", "then", "on_false", "else")
            }
            children: list[EClassId] = []
            if _is_expr_mapping(pred):
                extra["_has_expr_pred"] = True
                children.append(self.add_expr(pred))
            else:
                extra["_has_expr_pred"] = False
                extra["pred"] = pred
            children.append(self.add_expr(on_true))
            if isinstance(on_false, Mapping):
                extra["_has_on_false"] = True
                children.append(self.add_expr(on_false))
            else:
                extra["_has_on_false"] = False
            return self.add(ENode("branch", tuple(children), freeze_attrs(extra)))

        if op == "recurse":
            step = expr_dict.get("step") or expr_dict.get("body")
            stop_when = expr_dict.get("stop_when")
            if not isinstance(step, Mapping) or stop_when is None:
                raise ValueError("recurse expression requires 'step' and 'stop_when'")
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "step", "body", "stop_when")
            }
            children_rec: list[EClassId] = [self.add_expr(step)]
            if _is_expr_mapping(stop_when):
                children_rec.append(self.add_expr(stop_when))
            else:
                extra["stop_when"] = stop_when
            return self.add(ENode("recurse", tuple(children_rec), freeze_attrs(extra)))

        if op == "compose":
            target = expr_dict.get("target")
            extra = {k: v for k, v in expr_dict.items() if k not in ("op", "target")}
            if _is_expr_mapping(target):
                child_id = self.add_expr(target)
                return self.add(ENode("compose", (child_id,), freeze_attrs(extra)))
            if target is not None:
                extra["target"] = target
            return self.add(ENode("compose", (), freeze_attrs(extra)))

        if op == "partial":
            target = expr_dict.get("fn") or expr_dict.get("target") or expr_dict.get("body")
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "fn", "target", "body")
            }
            if _is_expr_mapping(target):
                child_id = self.add_expr(target)
                return self.add(ENode("partial", (child_id,), freeze_attrs(extra)))
            if target is not None:
                extra["target"] = target
            return self.add(ENode("partial", (), freeze_attrs(extra)))

        if op == "fallback":
            primary = expr_dict.get("primary") or expr_dict.get("left")
            fb = expr_dict.get("fallback") or expr_dict.get("right")
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "primary", "fallback", "left", "right")
            }
            if isinstance(primary, Mapping) and isinstance(fb, Mapping):
                lhs = self.add_expr(primary)
                rhs = self.add_expr(fb)
                return self.add(ENode("fallback", (lhs, rhs), freeze_attrs(extra)))
            raise ValueError("fallback expression requires 'primary'/'fallback' or 'left'/'right'")

        if op == "race":
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "arms", "branches", "candidates", "children", "left", "right")
            }
            arms = (
                expr_dict.get("arms")
                or expr_dict.get("branches")
                or expr_dict.get("candidates")
                or expr_dict.get("children")
            )
            if isinstance(arms, list) and arms:
                child_ids = tuple(self.add_expr(a) for a in arms)
                return self.add(ENode("race", child_ids, freeze_attrs(extra)))
            if "left" in expr_dict and "right" in expr_dict:
                lhs = self.add_expr(expr_dict["left"])
                rhs = self.add_expr(expr_dict["right"])
                return self.add(ENode("race", (lhs, rhs), freeze_attrs(extra)))
            raise ValueError("race expression requires 'arms'/'branches'/'candidates' or 'left'/'right'")

        if op == "speculate":
            fast_arm = expr_dict.get("fast_arm") or expr_dict.get("fast")
            deep_arm = expr_dict.get("deep_arm") or expr_dict.get("deep")
            extra = {
                k: v
                for k, v in expr_dict.items()
                if k not in ("op", "fast_arm", "fast", "deep_arm", "deep")
            }
            if isinstance(fast_arm, Mapping) and isinstance(deep_arm, Mapping):
                fast_id = self.add_expr(fast_arm)
                deep_id = self.add_expr(deep_arm)
                return self.add(ENode("speculate", (fast_id, deep_id), freeze_attrs(extra)))
            raise ValueError("speculate expression requires 'fast_arm'/'fast' and 'deep_arm'/'deep'")

        # Leaf ops: invoke, resolve, encode, decode, judge, structurize, store, fence, identity, etc.
        leaf_attrs = {k: v for k, v in expr_dict.items() if k != "op"}
        return self.add(ENode(op, (), freeze_attrs(leaf_attrs)))

    def to_expr(
        self,
        eclass_id: EClassId,
        best_nodes: Mapping[EClassId, ENode] | None = None,
    ) -> dict[str, Any]:
        """Reconstruct a `compile_expr`-compatible `smartscript.v2.1` expression dict."""
        return self._to_expr_rec(eclass_id, best_nodes, set())

    def _select_node(
        self,
        cid: EClassId,
        best_nodes: Mapping[EClassId, ENode] | None,
        visiting: set[EClassId],
    ) -> ENode:
        ecls = self.classes[cid]
        if best_nodes is not None:
            preferred = best_nodes.get(cid)
            if preferred is not None and all(self.find(c) not in visiting for c in preferred.children):
                return preferred
        for node in ecls.nodes:
            if all(self.find(c) not in visiting for c in node.children):
                return node
        if best_nodes is not None and cid in best_nodes:
            return best_nodes[cid]
        return ecls.nodes[0]

    def _to_expr_rec(
        self,
        eclass_id: EClassId,
        best_nodes: Mapping[EClassId, ENode] | None,
        visiting: set[EClassId],
    ) -> dict[str, Any]:
        cid = self.find(eclass_id)
        if cid in visiting:
            return {"op": "encode", "codec": "passthrough"}

        visiting.add(cid)
        try:
            node = self._select_node(cid, best_nodes, visiting)
            attrs = node.attr_dict()
            clean_attrs = {k: v for k, v in attrs.items() if not k.startswith("_")}
            op = node.op

            if op == "identity":
                return {"op": "encode", "codec": "passthrough"}

            if op == "fused_s0":
                left_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                right_expr = self._to_expr_rec(node.children[1], best_nodes, visiting)
                return {
                    "op": "pipe",
                    "left": left_expr,
                    "right": right_expr,
                    "fused_s0": True,
                    "meta": {
                        "stage": 0,
                        "provenance": "s0_deterministic",
                        "reason": "fused_s0",
                    },
                }

            if op == "pipe":
                left_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                right_expr = self._to_expr_rec(node.children[1], best_nodes, visiting)
                out: dict[str, Any] = {"op": "pipe", "left": left_expr, "right": right_expr}
                out.update(clean_attrs)
                return out

            if op == "fanout":
                left_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                right_expr = self._to_expr_rec(node.children[1], best_nodes, visiting)
                out = {"op": "fanout", "left": left_expr, "right": right_expr}
                out.update(clean_attrs)
                return out

            if op == "map":
                inner_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                out = {"op": "map", "inner": inner_expr}
                out.update(clean_attrs)
                return out

            if op == "filter":
                out = {"op": "filter"}
                out.update(clean_attrs)
                if node.children:
                    out["pred"] = self._to_expr_rec(node.children[0], best_nodes, visiting)
                return out

            if op == "branch":
                has_expr_pred = bool(attrs.get("_has_expr_pred", False))
                has_on_false = bool(attrs.get("_has_on_false", False))
                out = {"op": "branch"}
                out.update(clean_attrs)
                idx = 0
                if has_expr_pred:
                    out["pred"] = self._to_expr_rec(node.children[idx], best_nodes, visiting)
                    idx += 1
                out["on_true"] = self._to_expr_rec(node.children[idx], best_nodes, visiting)
                idx += 1
                if has_on_false and idx < len(node.children):
                    out["on_false"] = self._to_expr_rec(node.children[idx], best_nodes, visiting)
                return out

            if op == "recurse":
                out = {"op": "recurse", "step": self._to_expr_rec(node.children[0], best_nodes, visiting)}
                out.update(clean_attrs)
                if len(node.children) >= 2:
                    out["stop_when"] = self._to_expr_rec(node.children[1], best_nodes, visiting)
                return out

            if op == "compose":
                out = {"op": "compose"}
                out.update(clean_attrs)
                if node.children:
                    out["target"] = self._to_expr_rec(node.children[0], best_nodes, visiting)
                return out

            if op == "partial":
                out = {"op": "partial"}
                out.update(clean_attrs)
                if node.children:
                    out["target"] = self._to_expr_rec(node.children[0], best_nodes, visiting)
                return out

            if op == "fallback":
                primary_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                fb_expr = self._to_expr_rec(node.children[1], best_nodes, visiting)
                out = {"op": "fallback", "primary": primary_expr, "fallback": fb_expr}
                out.update(clean_attrs)
                return out

            if op == "race":
                arms_expr = [self._to_expr_rec(c, best_nodes, visiting) for c in node.children]
                out = {"op": "race", "arms": arms_expr}
                out.update(clean_attrs)
                return out

            if op == "speculate":
                fast_expr = self._to_expr_rec(node.children[0], best_nodes, visiting)
                deep_expr = self._to_expr_rec(node.children[1], best_nodes, visiting)
                out = {"op": "speculate", "fast_arm": fast_expr, "deep_arm": deep_expr}
                out.update(clean_attrs)
                return out

            out = {"op": op}
            out.update(clean_attrs)
            return out
        finally:
            visiting.discard(cid)

    def from_comb(self, comb: Any) -> EClassId:
        """Ingest a `Comb` object into the E-Graph."""
        if isinstance(comb, Mapping) and "op" in comb:
            return self.add_expr(comb)
        expr_dict = getattr(comb, "_expr_dict", None)
        if isinstance(expr_dict, Mapping) and "op" in expr_dict:
            return self.add_expr(expr_dict)
        to_expr_fn = getattr(comb, "to_expr", None)
        if callable(to_expr_fn):
            candidate = to_expr_fn()
            if isinstance(candidate, Mapping) and "op" in candidate:
                cand_op = str(candidate.get("op", "")).strip().lower()
                if len(candidate) > 1 or cand_op not in _COMBINATOR_OPS:
                    return self.add_expr(candidate)
        op = str(getattr(comb, "op", "invoke"))
        meta = getattr(comb, "meta", None)
        attrs: dict[str, Any] = {}
        if meta is not None:
            to_dict = getattr(meta, "to_dict", None)
            attrs["meta"] = to_dict() if callable(to_dict) else meta
        return self.add(ENode(op=op, children=(), attrs=freeze_attrs(attrs)))

    # -----------------------------------------------------------------------
    # Memory Accounting & Equality Saturation
    # -----------------------------------------------------------------------

    def estimated_memory_bytes(self) -> int:
        """Honest runtime memory estimate of the E-Graph using `sys.getsizeof`."""
        total = sys.getsizeof(self)
        total += sys.getsizeof(self.uf)
        total += sys.getsizeof(self.uf._parents) + sys.getsizeof(self.uf._ranks)
        total += sys.getsizeof(self.hashcons)
        total += sys.getsizeof(self.classes)
        total += sys.getsizeof(self.worklist)

        for ecls in self.classes.values():
            total += sys.getsizeof(ecls)
            total += sys.getsizeof(ecls.nodes)
            total += sys.getsizeof(ecls.parents)
            total += sys.getsizeof(ecls.data)
            for node in ecls.nodes:
                total += sys.getsizeof(node) + sys.getsizeof(node.children) + sys.getsizeof(node.attrs)
                for k, v in node.attrs:
                    total += sys.getsizeof(k) + sys.getsizeof(v)
            for p_node, _ in ecls.parents:
                total += sys.getsizeof(p_node)

        return total

    def saturate(
        self,
        rules: Sequence[Rewrite],
        *,
        fuel: int | None = 1000,
        max_iterations: int | None = None,
        memory_budget_bytes: int | None = None,
        time_budget_s: float | None = None,
    ) -> SaturationReport:
        """Run equality saturation until fixpoint or resource budget exhaustion."""
        t0 = time.perf_counter()

        if fuel is not None and max_iterations is not None:
            iter_limit: int | None = min(fuel, max_iterations)
        elif max_iterations is not None:
            iter_limit = max_iterations
        else:
            iter_limit = fuel

        iterations = 0
        total_matches = 0
        total_unions = 0
        rule_applications: dict[str, int] = {}
        applied_rules_order: list[str] = []
        applied_rules_set: set[str] = set()

        stop_reason: Literal[
            "saturated",
            "fuel_exhausted",
            "memory_budget_exceeded",
            "time_budget_exceeded",
        ] = "saturated"
        saturated = False

        while True:
            if time_budget_s is not None and (time.perf_counter() - t0) >= time_budget_s:
                stop_reason = "time_budget_exceeded"
                saturated = False
                break

            mem_now = self.estimated_memory_bytes()
            if memory_budget_bytes is not None and mem_now >= memory_budget_bytes:
                stop_reason = "memory_budget_exceeded"
                saturated = False
                break

            if iter_limit is not None and iterations >= iter_limit:
                stop_reason = "fuel_exhausted"
                saturated = False
                break

            if not self.clean:
                self.rebuild()

            enodes_before = len(self.hashcons)
            iterations += 1

            # Read phase: match all rules against current clean E-Graph
            collected: list[tuple[Rewrite, RewriteMatch]] = []
            for rule in rules:
                matches = rule.searcher(self) if callable(rule.searcher) else self.ematch(rule.searcher)

                for m in matches:
                    if rule.condition is not None and not rule.condition(self, m):
                        continue
                    collected.append((rule, m))

            total_matches += len(collected)

            # Write phase: apply all collected matches
            unions_this_iter = 0
            for rule, m in collected:
                rhs_id = rule.applier(self, m) if callable(rule.applier) else self.instantiate(rule.applier, m.subst)

                if rhs_id is not None and not self.uf.same(m.eclass_id, rhs_id):
                    self.union(m.eclass_id, rhs_id)
                    unions_this_iter += 1
                    total_unions += 1
                    rule_applications[rule.name] = rule_applications.get(rule.name, 0) + 1
                    if rule.name not in applied_rules_set:
                        applied_rules_set.add(rule.name)
                        applied_rules_order.append(rule.name)

            # Rebuild phase: restore congruence closure
            congruence_unions = self.rebuild()
            unions_this_iter += congruence_unions
            total_unions += congruence_unions

            enodes_after = len(self.hashcons)

            if time_budget_s is not None and (time.perf_counter() - t0) >= time_budget_s:
                stop_reason = "time_budget_exceeded"
                saturated = False
                break

            if memory_budget_bytes is not None and self.estimated_memory_bytes() >= memory_budget_bytes:
                stop_reason = "memory_budget_exceeded"
                saturated = False
                break

            if unions_this_iter == 0 and enodes_after == enodes_before:
                saturated = True
                stop_reason = "saturated"
                break

            if iter_limit is not None and iterations >= iter_limit:
                saturated = False
                stop_reason = "fuel_exhausted"
                break

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        enode_count = sum(len(c.nodes) for c in self.classes.values())

        return SaturationReport(
            saturated=saturated,
            iterations=iterations,
            stop_reason=stop_reason,
            eclass_count=len(self.classes),
            enode_count=enode_count,
            total_matches=total_matches,
            total_unions=total_unions,
            applied_rules=tuple(applied_rules_order),
            rule_applications=rule_applications,
            elapsed_ms=elapsed_ms,
            estimated_memory_bytes=self.estimated_memory_bytes(),
        )


__all__ = [
    "CANONICAL_EFFECTS",
    "VALID_EFFECT_ROWS",
    "EClass",
    "EClassId",
    "EGraph",
    "ENode",
    "PatNode",
    "Pattern",
    "Rewrite",
    "RewriteMatch",
    "SaturationReport",
    "Subst",
    "UnionFind",
    "Var",
    "freeze_attrs",
    "freeze_value",
    "infer_expr_effect_row",
    "infer_node_effect_row",
    "is_pure_read_only",
    "unfreeze_attrs",
    "unfreeze_value",
]
