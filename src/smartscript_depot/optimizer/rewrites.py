from __future__ import annotations

from typing import Any

from smartscript_depot.optimizer.egraph import (
    EClassId,
    EGraph,
    ENode,
    PatNode,
    Rewrite,
    RewriteMatch,
    Var,
    freeze_attrs,
    infer_expr_effect_row,
    infer_node_effect_row,
    is_pure_read_only,
    unfreeze_attrs,
)

__all__ = [
    "cancel_encode_decode",
    "cse_fanout_duplicate",
    "cse_fanout_shared_prefix",
    "default_rewrite_rules",
    "elim_identity_left",
    "elim_identity_right",
    "fuse_pure_s0",
    "hoist_fence_before_expensive",
    "hoist_fence_before_pure_s0",
    "idempotent_query_norm",
    "infer_expr_effect_row",
    "infer_node_effect_row",
    "is_data_independent",
    "is_pure_read_only",
    "parallelize_independent_pipe",
    "passthrough_to_identity",
    "pipe_assoc_left",
    "pipe_assoc_right",
]

_CANCELLABLE_CODECS: frozenset[str] = frozenset({"json", "b64", "image_b64", "passthrough"})
_FENCE_HOIST_VARIANTS: frozenset[str] = frozenset({"airlock", "inject_scan"})
_FENCE_VARIANT_KEYS: tuple[str, ...] = ("variant", "kind", "mode", "policy", "fence_type", "guard", "name")
_INVOKE_KIND_KEYS: tuple[str, ...] = ("kind", "variant", "transport", "runtime", "mode", "target")
_NON_S0_OPS: frozenset[str] = frozenset({"judge", "fence", "pipe", "fanout", "identity"})
_PREV_READ_SENTINELS: frozenset[str] = frozenset({"prev", "$prev", "*"})


def _node_attrs(node: ENode) -> dict[str, Any]:
    return unfreeze_attrs(node.attrs)


def _extract_attr_str(attrs: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = attrs.get(key)
        if isinstance(val, str):
            lowered = val.strip().lower()
            if lowered:
                return lowered
    return ""


def _invoke_kind(attrs: dict[str, Any]) -> str:
    return _extract_attr_str(attrs, _INVOKE_KIND_KEYS) or "local"


def _is_hoistable_fence_node(
    node: ENode,
    allowed: frozenset[str] = _FENCE_HOIST_VARIANTS,
) -> bool:
    if node.op != "fence":
        return False
    return _extract_attr_str(_node_attrs(node), _FENCE_VARIANT_KEYS) in allowed


def _is_split_hoist_or_egress_node(node: ENode | None) -> bool:
    if node is None:
        return False
    attrs = _node_attrs(node)
    return attrs.get("egress_fenced") is True or attrs.get("split_hoist") is True


def _is_passthrough_codec(node: ENode) -> bool:
    return node.op in ("encode", "decode") and _node_attrs(node).get("codec") == "passthrough"


def _has_concrete_pure_s0_node(eg: EGraph, cid: EClassId) -> bool:
    canon = eg.find(cid)
    for node in eg.eclass(canon).nodes:
        if node.op in _NON_S0_OPS:
            continue
        attrs = _node_attrs(node)
        if node.op == "invoke" and attrs.get("kind") in ("http", "process"):
            continue
        if node.op == "fused_s0":
            if any(eg.find(child) == canon for child in node.children):
                continue
            if len(node.children) == 2 and eg.find(node.children[0]) == eg.find(node.children[1]):
                continue
        meta = attrs.get("meta")
        if isinstance(meta, dict) and "stage" in meta and meta["stage"] != 0:
            continue
        return True
    return False


def _has_non_parallelizable_node(eg: EGraph, cid: EClassId) -> bool:
    for node in eg.eclass(eg.find(cid)).nodes:
        if node.op in ("identity", "fence") or _is_passthrough_codec(node):
            return True
    return False


def _is_cse_eligible(eg: EGraph, cid: EClassId) -> bool:
    canon = eg.find(cid)
    if not is_pure_read_only(eg.eclass_effect_row(canon)):
        return False
    nodes = list(eg.eclass(canon).nodes)
    if not nodes:
        return False
    return all(not (node.op in ("identity", "store") or _is_passthrough_codec(node)) for node in nodes)


def _extract_key_set(value: Any) -> set[Any] | None:
    if isinstance(value, (list, tuple, set, frozenset)):
        return set(value)
    return None


def _iter_eclasses(eg: EGraph) -> list[tuple[EClassId, Any]]:
    raw = getattr(eg, "classes", None)
    if raw is None:
        raw = getattr(eg, "eclasses", {})
    if isinstance(raw, dict):
        return [(eg.find(cid), eclass) for cid, eclass in raw.items()]
    result: list[tuple[EClassId, Any]] = []
    for item in raw:
        if isinstance(item, int):
            cid = eg.find(item)
            result.append((cid, eg.eclass(cid)))
        else:
            cid = eg.find(getattr(item, "id", item))
            result.append((cid, item))
    return result


def is_data_independent(eg: EGraph, a_cid: EClassId, b_cid: EClassId) -> bool:
    """Return True only when b is provably data-independent of a (fail-closed)."""
    a_nodes = list(eg.eclass(eg.find(a_cid)).nodes)
    b_nodes = list(eg.eclass(eg.find(b_cid)).nodes)

    for b_node in b_nodes:
        b_attrs = _node_attrs(b_node)
        if b_attrs.get("independent") is True or b_attrs.get("depends_on_prev") is False:
            return True
        if b_node.op == "resolve" and b_attrs.get("variant") == "context":
            return True

    for b_node in b_nodes:
        b_reads = _extract_key_set(_node_attrs(b_node).get("reads"))
        if b_reads is None:
            continue
        if any(key in _PREV_READ_SENTINELS for key in b_reads):
            continue
        for a_node in a_nodes:
            a_writes = _extract_key_set(_node_attrs(a_node).get("writes"))
            if a_writes is None:
                continue
            if b_reads.isdisjoint(a_writes):
                return True

    return False


# ---------------------------------------------------------------------------
# 1. Pipe Associativity Normalization
# ---------------------------------------------------------------------------


def pipe_assoc_right() -> Rewrite:
    """Pipe(Pipe(?a, ?b), ?c) => Pipe(?a, Pipe(?b, ?c))."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        if _is_split_hoist_or_egress_node(match.matched_node):
            return False
        if match.matched_node is not None and len(match.matched_node.children) >= 1:
            left_cid = eg.find(match.matched_node.children[0])
            a_cid = eg.find(match.subst["a"])
            b_cid = eg.find(match.subst["b"])
            has_plain_left_pipe = any(
                node.op == "pipe"
                and len(node.children) == 2
                and eg.find(node.children[0]) == a_cid
                and eg.find(node.children[1]) == b_cid
                and not _is_split_hoist_or_egress_node(node)
                for node in eg.eclass(left_cid).nodes
            )
            if not has_plain_left_pipe:
                return False
        return True

    return Rewrite(
        name="pipe_assoc_right",
        searcher=PatNode("pipe", (PatNode("pipe", (Var("a"), Var("b"))), Var("c"))),
        applier=PatNode("pipe", (Var("a"), PatNode("pipe", (Var("b"), Var("c"))))),
        condition=_cond,
    )


def pipe_assoc_left() -> Rewrite:
    """Pipe(?a, Pipe(?b, ?c)) => Pipe(Pipe(?a, ?b), ?c)."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        if _is_split_hoist_or_egress_node(match.matched_node):
            return False
        if match.matched_node is not None and len(match.matched_node.children) >= 2:
            right_cid = eg.find(match.matched_node.children[1])
            b_cid = eg.find(match.subst["b"])
            c_cid = eg.find(match.subst["c"])
            has_plain_right_pipe = any(
                node.op == "pipe"
                and len(node.children) == 2
                and eg.find(node.children[0]) == b_cid
                and eg.find(node.children[1]) == c_cid
                and not _is_split_hoist_or_egress_node(node)
                for node in eg.eclass(right_cid).nodes
            )
            if not has_plain_right_pipe:
                return False
        return True

    return Rewrite(
        name="pipe_assoc_left",
        searcher=PatNode("pipe", (Var("a"), PatNode("pipe", (Var("b"), Var("c"))))),
        applier=PatNode("pipe", (PatNode("pipe", (Var("a"), Var("b"))), Var("c"))),
        condition=_cond,
    )


# ---------------------------------------------------------------------------
# 2. Pure Adjacent S0 Fusion
# ---------------------------------------------------------------------------


def fuse_pure_s0() -> Rewrite:
    """Pipe(?a, ?b) => FusedS0(?a, ?b) for adjacent pure read-only S0 nodes."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        a_cid = eg.find(match.subst["a"])
        b_cid = eg.find(match.subst["b"])
        if not (
            is_pure_read_only(eg.eclass_effect_row(a_cid))
            and is_pure_read_only(eg.eclass_effect_row(b_cid))
        ):
            return False
        return _has_concrete_pure_s0_node(eg, a_cid) and _has_concrete_pure_s0_node(eg, b_cid)

    return Rewrite(
        name="fuse_pure_s0",
        searcher=PatNode("pipe", (Var("a"), Var("b"))),
        applier=PatNode("fused_s0", (Var("a"), Var("b"))),
        condition=_cond,
    )


# ---------------------------------------------------------------------------
# 3. Pure Fence Hoisting
# ---------------------------------------------------------------------------


def hoist_fence_before_expensive() -> Rewrite:
    """Pipe(?exp, ?fence) => Split-Hoist Pipe(?fence, Pipe(?exp, ?fence, egress_fenced=True), split_hoist=True)."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        if _is_split_hoist_or_egress_node(match.matched_node):
            return False

        exp_cid = eg.find(match.subst["exp"])
        fence_cid = eg.find(match.subst["fence"])

        has_hoistable_fence = any(
            _is_hoistable_fence_node(node, _FENCE_HOIST_VARIANTS)
            for node in eg.eclass(fence_cid).nodes
        )
        if not has_hoistable_fence:
            return False

        return any(
            node.op == "judge" or (node.op == "invoke" and _invoke_kind(_node_attrs(node)) == "http")
            for node in eg.eclass(exp_cid).nodes
        )

    def _applier(eg: EGraph, match: RewriteMatch) -> EClassId | None:
        exp_cid = eg.find(match.subst["exp"])
        fence_cid = eg.find(match.subst["fence"])
        egress_pipe_cid = eg.add(
            ENode(op="pipe", children=(exp_cid, fence_cid), attrs=freeze_attrs({"egress_fenced": True}))
        )
        split_hoist_cid = eg.add(
            ENode(op="pipe", children=(fence_cid, egress_pipe_cid), attrs=freeze_attrs({"split_hoist": True}))
        )
        return eg.union(match.eclass_id, split_hoist_cid)

    return Rewrite(
        name="hoist_fence_before_expensive",
        searcher=PatNode("pipe", (Var("exp"), Var("fence"))),
        applier=_applier,
        condition=_cond,
    )


def hoist_fence_before_pure_s0() -> Rewrite:
    """Pipe(?s0, ?fence) => Pipe(?fence, ?s0) for pure deterministic S0 transforms and airlock fences."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        if _is_split_hoist_or_egress_node(match.matched_node):
            return False

        s0_cid = eg.find(match.subst["s0"])
        fence_cid = eg.find(match.subst["fence"])

        has_airlock_fence = any(
            _is_hoistable_fence_node(node, frozenset({"airlock"}))
            for node in eg.eclass(fence_cid).nodes
        )
        if not has_airlock_fence:
            return False

        if not is_pure_read_only(eg.eclass_effect_row(s0_cid)):
            return False
        if not _has_concrete_pure_s0_node(eg, s0_cid):
            return False

        for node in eg.eclass(s0_cid).nodes:
            if node.op in ("judge", "fence", "pipe", "fanout"):
                return False
            if node.op == "invoke":
                attrs = _node_attrs(node)
                if _invoke_kind(attrs) != "local" or attrs.get("pure") is not True:
                    return False

        return True

    return Rewrite(
        name="hoist_fence_before_pure_s0",
        searcher=PatNode("pipe", (Var("s0"), Var("fence"))),
        applier=PatNode("pipe", (Var("fence"), Var("s0"))),
        condition=_cond,
    )


# ---------------------------------------------------------------------------
# 4. Automatic Independence Parallelization
# ---------------------------------------------------------------------------


def parallelize_independent_pipe() -> Rewrite:
    """Pipe(?a, ?b) => FanOut(?a, ?b) when pure read-only and provably data-independent."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        a_cid = eg.find(match.subst["a"])
        b_cid = eg.find(match.subst["b"])
        if not (
            is_pure_read_only(eg.eclass_effect_row(a_cid))
            and is_pure_read_only(eg.eclass_effect_row(b_cid))
        ):
            return False
        if _has_non_parallelizable_node(eg, a_cid) or _has_non_parallelizable_node(eg, b_cid):
            return False
        return is_data_independent(eg, a_cid, b_cid)

    return Rewrite(
        name="parallelize_independent_pipe",
        searcher=PatNode("pipe", (Var("a"), Var("b"))),
        applier=PatNode("fanout", (Var("a"), Var("b"))),
        condition=_cond,
    )


# ---------------------------------------------------------------------------
# 5. Codec Round-Trip Cancellation & Identity Elimination
# ---------------------------------------------------------------------------


def cancel_encode_decode() -> Rewrite:
    """Pipe(Encode(codec, schema), Decode(codec, schema)) => Identity."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        enc_cid = eg.find(match.subst["enc"])
        dec_cid = eg.find(match.subst["dec"])
        enc_nodes = [node for node in eg.eclass(enc_cid).nodes if node.op == "encode"]
        dec_nodes = [node for node in eg.eclass(dec_cid).nodes if node.op == "decode"]
        for enc_node in enc_nodes:
            enc_attrs = _node_attrs(enc_node)
            codec = enc_attrs.get("codec")
            if codec not in _CANCELLABLE_CODECS:
                continue
            enc_schema = enc_attrs.get("schema")
            for dec_node in dec_nodes:
                dec_attrs = _node_attrs(dec_node)
                if dec_attrs.get("codec") == codec and dec_attrs.get("schema") == enc_schema:
                    return True
        return False

    return Rewrite(
        name="cancel_encode_decode",
        searcher=PatNode("pipe", (Var("enc"), Var("dec"))),
        applier=PatNode("identity", ()),
        condition=_cond,
    )


def idempotent_query_norm() -> Rewrite:
    """Pipe(Encode(codec='query_norm'), Encode(codec='query_norm')) => Encode(codec='query_norm')."""

    def _is_query_norm_eclass(eg: EGraph, cid: EClassId) -> bool:
        return any(
            node.op == "encode" and _node_attrs(node).get("codec") == "query_norm"
            for node in eg.eclass(eg.find(cid)).nodes
        )

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        return _is_query_norm_eclass(eg, match.subst["a"]) and _is_query_norm_eclass(eg, match.subst["b"])

    return Rewrite(
        name="idempotent_query_norm",
        searcher=PatNode("pipe", (Var("a"), Var("b"))),
        applier=Var("a"),
        condition=_cond,
    )


def passthrough_to_identity() -> Rewrite:
    """Encode(codec='passthrough') => Identity and Decode(codec='passthrough') => Identity."""

    def _searcher(eg: EGraph) -> list[RewriteMatch]:
        matches: list[RewriteMatch] = []
        seen: set[EClassId] = set()
        for cid, eclass in _iter_eclasses(eg):
            if cid in seen:
                continue
            if any(_is_passthrough_codec(node) for node in eclass.nodes):
                seen.add(cid)
                matches.append(RewriteMatch(eclass_id=cid, subst={}))
        return matches

    def _applier(eg: EGraph, match: RewriteMatch) -> EClassId | None:
        id_cid = eg.add(ENode(op="identity"))
        return eg.union(match.eclass_id, id_cid)

    return Rewrite(
        name="passthrough_to_identity",
        searcher=_searcher,
        applier=_applier,
    )


def elim_identity_left() -> Rewrite:
    """Pipe(Identity, ?a) => ?a."""
    return Rewrite(
        name="elim_identity_left",
        searcher=PatNode("pipe", (PatNode("identity", ()), Var("a"))),
        applier=Var("a"),
    )


def elim_identity_right() -> Rewrite:
    """Pipe(?a, Identity) => ?a."""
    return Rewrite(
        name="elim_identity_right",
        searcher=PatNode("pipe", (Var("a"), PatNode("identity", ()))),
        applier=Var("a"),
    )


# ---------------------------------------------------------------------------
# 6. Common Subexpression Elimination
# ---------------------------------------------------------------------------


def cse_fanout_duplicate() -> Rewrite:
    """FanOut(?x, ?x) => Pipe(?x, Pipe(Store(put), FanOut(Encode(passthrough), Store(get))))."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        x_cid = eg.find(match.subst["x"])
        y_cid = eg.find(match.subst["y"])
        return x_cid == y_cid and _is_cse_eligible(eg, x_cid)

    def _applier(eg: EGraph, match: RewriteMatch) -> EClassId | None:
        x_cid = eg.find(match.subst["x"])
        cse_key = f"__cse_{x_cid}"
        put_cid = eg.add(
            ENode(
                op="store",
                attrs=freeze_attrs({"store_op": "put", "key": cse_key, "scope": "cse_ephemeral"}),
            )
        )
        get_cid = eg.add(
            ENode(
                op="store",
                attrs=freeze_attrs({"store_op": "get", "key": cse_key, "scope": "cse_ephemeral"}),
            )
        )
        pass_cid = eg.add(
            ENode(
                op="encode",
                attrs=freeze_attrs({"codec": "passthrough"}),
            )
        )
        fanout_cid = eg.add(ENode(op="fanout", children=(pass_cid, get_cid)))
        inner_pipe_cid = eg.add(ENode(op="pipe", children=(put_cid, fanout_cid)))
        outer_pipe_cid = eg.add(ENode(op="pipe", children=(x_cid, inner_pipe_cid)))
        return eg.union(match.eclass_id, outer_pipe_cid)

    return Rewrite(
        name="cse_fanout_duplicate",
        searcher=PatNode("fanout", (Var("x"), Var("y"))),
        condition=_cond,
        applier=_applier,
    )


def cse_fanout_shared_prefix() -> Rewrite:
    """FanOut(Pipe(?x, ?a), Pipe(?x, ?b)) => Pipe(?x, Pipe(Store(put), FanOut(?a, Pipe(Store(get), ?b))))."""

    def _cond(eg: EGraph, match: RewriteMatch) -> bool:
        x_cid = eg.find(match.subst["x"])
        y_cid = eg.find(match.subst["y"])
        return x_cid == y_cid and _is_cse_eligible(eg, x_cid)

    def _applier(eg: EGraph, match: RewriteMatch) -> EClassId | None:
        x_cid = eg.find(match.subst["x"])
        a_cid = eg.find(match.subst["a"])
        b_cid = eg.find(match.subst["b"])
        cse_key = f"__cse_{x_cid}"
        put_cid = eg.add(
            ENode(
                op="store",
                attrs=freeze_attrs({"store_op": "put", "key": cse_key, "scope": "cse_ephemeral"}),
            )
        )
        get_cid = eg.add(
            ENode(
                op="store",
                attrs=freeze_attrs({"store_op": "get", "key": cse_key, "scope": "cse_ephemeral"}),
            )
        )
        get_b_pipe_cid = eg.add(ENode(op="pipe", children=(get_cid, b_cid)))
        fanout_cid = eg.add(ENode(op="fanout", children=(a_cid, get_b_pipe_cid)))
        inner_pipe_cid = eg.add(ENode(op="pipe", children=(put_cid, fanout_cid)))
        outer_pipe_cid = eg.add(ENode(op="pipe", children=(x_cid, inner_pipe_cid)))
        return eg.union(match.eclass_id, outer_pipe_cid)

    return Rewrite(
        name="cse_fanout_shared_prefix",
        searcher=PatNode(
            "fanout",
            (
                PatNode("pipe", (Var("x"), Var("a"))),
                PatNode("pipe", (Var("y"), Var("b"))),
            ),
        ),
        condition=_cond,
        applier=_applier,
    )


# ---------------------------------------------------------------------------
# Default Rule Bundle
# ---------------------------------------------------------------------------


def default_rewrite_rules(
    *,
    include_parallelization: bool = True,
    include_cse: bool = True,
) -> list[Rewrite]:
    """Return the default soundness-preserving algebraic rewrite ruleset."""
    rules: list[Rewrite] = [
        pipe_assoc_right(),
        pipe_assoc_left(),
        fuse_pure_s0(),
        hoist_fence_before_expensive(),
        hoist_fence_before_pure_s0(),
        cancel_encode_decode(),
        idempotent_query_norm(),
        passthrough_to_identity(),
        elim_identity_left(),
        elim_identity_right(),
    ]
    if include_parallelization:
        rules.append(parallelize_independent_pipe())
    if include_cse:
        rules.extend([cse_fanout_duplicate(), cse_fanout_shared_prefix()])
    return rules
