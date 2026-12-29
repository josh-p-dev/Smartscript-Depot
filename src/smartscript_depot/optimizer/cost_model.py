from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from smartscript_depot.core.canonical import canonical_json_str
from smartscript_depot.optimizer.egraph import (
    EClass,
    EClassId,
    EGraph,
    ENode,
    infer_expr_effect_row,
    infer_node_effect_row,
    is_pure_read_only,
    unfreeze_attrs,
)

CostProfile = Literal["min_latency", "min_cost", "balanced", "fail_closed_security"]
VALID_COST_PROFILES: frozenset[str] = frozenset(
    {"min_latency", "min_cost", "balanced", "fail_closed_security"}
)

_GUARD_FENCE_KINDS: frozenset[str] = frozenset({"airlock", "inject_scan"})
_NODE_COUNT_TIEBREAKER: float = 1e-4

_DEFAULT_PROFILE_WEIGHTS: dict[str, dict[str, float]] = {
    "min_latency": {
        "latency_ms": 1.0,
        "cost_usd": 100.0,
        "security_risk": 5.0,
        "effect_footprint": 0.5,
    },
    "min_cost": {
        "latency_ms": 0.01,
        "cost_usd": 100_000.0,
        "security_risk": 5.0,
        "effect_footprint": 0.5,
    },
    "balanced": {
        "latency_ms": 0.1,
        "cost_usd": 10_000.0,
        "security_risk": 20.0,
        "effect_footprint": 1.0,
    },
    "fail_closed_security": {
        "latency_ms": 0.01,
        "cost_usd": 1_000.0,
        "security_risk": 500.0,
        "effect_footprint": 25.0,
    },
}


@dataclass(frozen=True)
class CostVector:
    latency_ms: float
    cost_usd: float
    security_risk: float
    effect_footprint: float
    node_count: int = 1

    def dominates(self, other: CostVector) -> bool:
        """Return True iff self Pareto-dominates other on the four primary cost axes."""
        le_all = (
            self.latency_ms <= other.latency_ms
            and self.cost_usd <= other.cost_usd
            and self.security_risk <= other.security_risk
            and self.effect_footprint <= other.effect_footprint
        )
        lt_any = (
            self.latency_ms < other.latency_ms
            or self.cost_usd < other.cost_usd
            or self.security_risk < other.security_risk
            or self.effect_footprint < other.effect_footprint
        )
        return le_all and lt_any

    def to_dict(self) -> dict[str, Any]:
        return {
            "latency_ms": self.latency_ms,
            "cost_usd": self.cost_usd,
            "security_risk": self.security_risk,
            "effect_footprint": self.effect_footprint,
            "node_count": self.node_count,
        }


@dataclass(frozen=True)
class ExtractionResult:
    expr: dict[str, Any]
    cost: CostVector
    scalar_score: float
    profile: str
    root_eclass: EClassId
    selected_nodes: dict[EClassId, ENode]


def _get_eclasses(egraph: EGraph) -> Mapping[EClassId, EClass]:
    classes = getattr(egraph, "classes", None)
    if classes is not None:
        return classes
    return getattr(egraph, "eclasses", {})


_VALID_INVOKE_KINDS: frozenset[str] = frozenset({"http", "process", "local"})


def _extract_variant(
    attrs: Mapping[str, Any],
    keys: Sequence[str] = ("variant", "kind", "mode", "policy", "fence_type", "guard", "name"),
) -> str:
    for key in keys:
        val = attrs.get(key)
        if isinstance(val, str):
            lowered = val.strip().lower()
            if lowered:
                return lowered
    return ""


def _invoke_target(attrs: Mapping[str, Any]) -> str:
    for key in ("kind", "variant", "transport", "runtime", "mode", "policy", "guard", "name", "target"):
        val = attrs.get(key)
        if isinstance(val, str):
            lowered = val.strip().lower()
            if lowered in _VALID_INVOKE_KINDS:
                return lowered
    return "local"


def _is_guard_fence_attrs(op: str, attrs: Mapping[str, Any]) -> bool:
    return op == "fence" and _extract_variant(attrs) in _GUARD_FENCE_KINDS


def _is_expensive_remote_attrs(op: str, attrs: Mapping[str, Any]) -> bool:
    if op == "judge":
        return True
    if op == "invoke":
        return _invoke_target(attrs) == "http"
    return False


def _creates_cycle(
    cid: EClassId,
    child_ids: Sequence[EClassId],
    best_node: Mapping[EClassId, ENode],
    egraph: EGraph,
) -> bool:
    """Return True if selecting a node with `child_ids` for `cid` introduces a cycle."""
    visited: set[EClassId] = set()
    stack: list[EClassId] = list(child_ids)
    while stack:
        current = stack.pop()
        if current == cid:
            return True
        if current in visited:
            continue
        visited.add(current)
        selected = best_node.get(current)
        if selected is not None:
            for grandchild in selected.children:
                gc_id = egraph.find(grandchild)
                if gc_id not in visited:
                    stack.append(gc_id)
    return False


def _eclass_has_guard_fence(egraph: EGraph, cid: EClassId) -> bool:
    classes = _get_eclasses(egraph)
    canonical = egraph.find(cid)
    eclass = classes.get(canonical)
    if eclass is None:
        return False
    for node in eclass.nodes:
        attrs = unfreeze_attrs(node.attrs)
        if _is_guard_fence_attrs(node.op, attrs):
            return True
    return False


def _eclass_contains_expensive_remote(egraph: EGraph, cid: EClassId) -> bool:
    classes = _get_eclasses(egraph)
    visited: set[EClassId] = set()
    stack: list[EClassId] = [egraph.find(cid)]
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        eclass = classes.get(current)
        if eclass is None:
            continue
        for node in eclass.nodes:
            attrs = unfreeze_attrs(node.attrs)
            if _is_expensive_remote_attrs(node.op, attrs):
                return True
            for child in node.children:
                child_id = egraph.find(child)
                if child_id not in visited:
                    stack.append(child_id)
    return False


def _eclass_contains_unguarded_expensive_remote(egraph: EGraph, cid: EClassId) -> bool:
    classes = _get_eclasses(egraph)
    visited: set[EClassId] = set()
    stack: list[EClassId] = [egraph.find(cid)]
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        eclass = classes.get(current)
        if eclass is None:
            continue
        if any(
            node.op == "pipe"
            and (
                unfreeze_attrs(node.attrs).get("split_hoist") is True
                or (len(node.children) >= 2 and _eclass_has_guard_fence(egraph, node.children[0]))
            )
            for node in eclass.nodes
        ):
            continue
        for node in eclass.nodes:
            attrs = unfreeze_attrs(node.attrs)
            if _is_expensive_remote_attrs(node.op, attrs):
                return True
            for child in node.children:
                child_id = egraph.find(child)
                if child_id not in visited:
                    stack.append(child_id)
    return False


def _expr_op(expr: Mapping[str, Any]) -> str:
    if expr.get("fused_s0") is True:
        return "fused_s0"
    op = expr.get("op")
    if isinstance(op, str) and op:
        return op
    kind = expr.get("kind")
    if isinstance(kind, str) and kind:
        return kind
    return "identity"


def _expr_children(expr: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    children: list[Mapping[str, Any]] = []
    if isinstance(expr.get("left"), Mapping):
        children.append(expr["left"])
    if isinstance(expr.get("right"), Mapping):
        children.append(expr["right"])
    for key in ("steps", "branches", "args", "children"):
        seq = expr.get(key)
        if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes)):
            for item in seq:
                if isinstance(item, Mapping):
                    children.append(item)
    return children


def _expr_is_guard_fence(expr: Mapping[str, Any]) -> bool:
    return _is_guard_fence_attrs(_expr_op(expr), expr)


def _expr_contains_expensive_remote(expr: Mapping[str, Any]) -> bool:
    if _is_expensive_remote_attrs(_expr_op(expr), expr):
        return True
    return any(_expr_contains_expensive_remote(child) for child in _expr_children(expr))


def _expr_contains_unguarded_expensive_remote(expr: Mapping[str, Any]) -> bool:
    op = _expr_op(expr)
    children = _expr_children(expr)
    if op == "pipe":
        if expr.get("split_hoist") is True:
            return False
        if len(children) >= 2 and _expr_is_guard_fence(children[0]):
            return False
    if _is_expensive_remote_attrs(op, expr):
        return True
    return any(_expr_contains_unguarded_expensive_remote(child) for child in children)


def _effect_footprint_from_row(effect_row: Any) -> float:
    if effect_row is None or is_pure_read_only(effect_row):
        return 0.0
    if isinstance(effect_row, Iterable) and not isinstance(effect_row, (str, bytes)):
        return float(max(1, len(list(effect_row))))
    return 1.0


def _base_op_metrics(op: str, attrs: Mapping[str, Any]) -> tuple[float, float, float]:
    """Return default (latency_ms, cost_usd, security_risk) for a primitive op."""
    if op == "identity":
        latency, cost, risk = 0.005, 0.0, 0.0
    elif op in ("encode", "decode"):
        codec = str(attrs.get("codec", "")).lower()
        latency = 0.01 if codec == "passthrough" else 0.15
        cost, risk = 0.0, 0.0
    elif op == "fence":
        variant = _extract_variant(attrs)
        if variant == "airlock":
            latency, cost, risk = 0.08, 0.0, 0.0
        elif variant == "inject_scan":
            latency, cost, risk = 0.12, 0.0, 0.0
        elif variant in ("redact", "nonce"):
            latency, cost, risk = 0.10, 0.0, 0.0
        else:
            latency, cost, risk = 0.08, 0.0, 0.0
    elif op == "store":
        store_op = _extract_variant(attrs, ("store_op", "variant", "kind", "mode"))
        scope = str(attrs.get("scope", "")).strip().lower()
        if scope == "cse_ephemeral":
            latency, cost, risk = 0.02, 0.0, 0.0
        elif store_op == "get":
            latency, cost, risk = 0.05, 0.0, 0.0
        elif store_op in ("put", "cas", "pin", "receipt", "memory"):
            latency, cost, risk = 0.30, 0.0, 0.2
        else:
            latency, cost, risk = 0.20, 0.0, 0.2
    elif op == "resolve":
        variant = _extract_variant(attrs)
        if variant == "ability":
            latency, cost, risk = 1.0, 0.0, 0.1
        elif variant == "context":
            latency, cost, risk = 0.05, 0.0, 0.0
        else:
            latency, cost, risk = 0.1, 0.0, 0.0
    elif op == "judge":
        wire = _extract_variant(attrs, ("wire_type", "variant", "mode"))
        if wire == "box":
            latency, cost, risk = 180.0, 0.0005, 1.5
        elif wire == "noul":
            latency, cost, risk = 120.0, 0.0005, 1.5
        else:
            latency, cost, risk = 150.0, 0.0005, 1.5
    elif op == "invoke":
        target = _invoke_target(attrs)
        if target == "http":
            latency, cost, risk = 650.0, 0.004, 2.0
        elif target == "process":
            latency, cost, risk = 25.0, 0.0, 1.0
        else:
            latency, cost, risk = 0.5, 0.0, 0.1
    else:
        latency, cost, risk = 0.1, 0.0, 0.0

    if isinstance(attrs.get("latency_ms"), (int, float)):
        latency = float(attrs["latency_ms"])
    if isinstance(attrs.get("cost_usd"), (int, float)):
        cost = float(attrs["cost_usd"])
    if isinstance(attrs.get("security_risk"), (int, float)):
        risk = float(attrs["security_risk"])
    return latency, cost, risk


class CostModel:
    """Multi-objective cost model and cycle-safe e-graph extractor."""

    def __init__(
        self,
        profile: CostProfile = "balanced",
        *,
        custom_weights: Mapping[str, float] | None = None,
        fence_reject_rate: float = 0.25,
    ) -> None:
        if profile not in VALID_COST_PROFILES:
            raise ValueError(
                f"Invalid cost profile {profile!r}; expected one of {sorted(VALID_COST_PROFILES)}"
            )
        self.profile: CostProfile = profile
        self.fence_reject_rate: float = float(fence_reject_rate)
        weights = dict(_DEFAULT_PROFILE_WEIGHTS[profile])
        if custom_weights is not None:
            for key, value in custom_weights.items():
                weights[key] = float(value)
        self.weights: dict[str, float] = weights

    def score(self, vec: CostVector) -> float:
        return (
            self.weights.get("latency_ms", 0.0) * vec.latency_ms
            + self.weights.get("cost_usd", 0.0) * vec.cost_usd
            + self.weights.get("security_risk", 0.0) * vec.security_risk
            + self.weights.get("effect_footprint", 0.0) * vec.effect_footprint
            + _NODE_COUNT_TIEBREAKER * vec.node_count
        )

    def _combine_pipe(
        self,
        left: CostVector,
        right: CostVector,
        *,
        left_is_guard_fence: bool,
        right_has_expensive_remote: bool,
        left_has_expensive_remote: bool,
        right_is_guard_fence: bool,
        egress_fenced: bool = False,
    ) -> CostVector:
        if egress_fenced:
            return CostVector(
                latency_ms=left.latency_ms + right.latency_ms,
                cost_usd=left.cost_usd + right.cost_usd,
                security_risk=left.security_risk * 0.5 + right.security_risk,
                effect_footprint=left.effect_footprint + right.effect_footprint,
                node_count=1 + left.node_count + right.node_count,
            )
        if left_is_guard_fence and right_has_expensive_remote:
            pass_rate = 1.0 - self.fence_reject_rate
            return CostVector(
                latency_ms=left.latency_ms + pass_rate * right.latency_ms,
                cost_usd=left.cost_usd + pass_rate * right.cost_usd,
                security_risk=left.security_risk + right.security_risk * 0.1,
                effect_footprint=left.effect_footprint + right.effect_footprint,
                node_count=1 + left.node_count + right.node_count,
            )
        if left_has_expensive_remote and right_is_guard_fence:
            return CostVector(
                latency_ms=left.latency_ms + right.latency_ms,
                cost_usd=left.cost_usd + right.cost_usd,
                security_risk=left.security_risk + right.security_risk + 5.0,
                effect_footprint=left.effect_footprint + right.effect_footprint,
                node_count=1 + left.node_count + right.node_count,
            )
        return CostVector(
            latency_ms=left.latency_ms + right.latency_ms,
            cost_usd=left.cost_usd + right.cost_usd,
            security_risk=left.security_risk + right.security_risk,
            effect_footprint=left.effect_footprint + right.effect_footprint,
            node_count=1 + left.node_count + right.node_count,
        )

    def _combine_fused_s0(self, child_costs: Sequence[CostVector]) -> CostVector:
        if not child_costs:
            return CostVector(0.0, 0.0, 0.0, 0.0, node_count=1)
        total_latency = sum(c.latency_ms for c in child_costs) * 0.75
        total_cost = sum(c.cost_usd for c in child_costs)
        total_risk = sum(c.security_risk for c in child_costs)
        total_effect = sum(c.effect_footprint for c in child_costs)
        total_nodes = max(1, sum(c.node_count for c in child_costs) - (len(child_costs) - 1))
        return CostVector(
            latency_ms=total_latency,
            cost_usd=total_cost,
            security_risk=total_risk,
            effect_footprint=total_effect,
            node_count=total_nodes,
        )

    def _combine_fanout(self, child_costs: Sequence[CostVector]) -> CostVector:
        if not child_costs:
            return CostVector(0.05, 0.0, 0.0, 0.0, node_count=1)
        return CostVector(
            latency_ms=max(c.latency_ms for c in child_costs) + 0.05,
            cost_usd=sum(c.cost_usd for c in child_costs),
            security_risk=sum(c.security_risk for c in child_costs),
            effect_footprint=sum(c.effect_footprint for c in child_costs),
            node_count=1 + sum(c.node_count for c in child_costs),
        )

    def node_cost(
        self,
        node: ENode,
        child_costs: Sequence[CostVector],
        egraph: EGraph | None = None,
    ) -> CostVector:
        op = node.op
        attrs = unfreeze_attrs(node.attrs)

        if op == "fused_s0":
            return self._combine_fused_s0(child_costs)

        if op == "fanout":
            return self._combine_fanout(child_costs)

        if op == "pipe" and len(child_costs) >= 2:
            left_cost = child_costs[0]
            right_cost = child_costs[1]
            left_is_guard = False
            right_has_remote = False
            left_has_remote = False
            right_is_guard = False
            if egraph is not None and len(node.children) >= 2:
                left_id, right_id = node.children[0], node.children[1]
                left_is_guard = _eclass_has_guard_fence(egraph, left_id)
                right_has_remote = _eclass_contains_expensive_remote(egraph, right_id)
                left_has_remote = _eclass_contains_unguarded_expensive_remote(egraph, left_id)
                right_is_guard = _eclass_has_guard_fence(egraph, right_id)
            acc = self._combine_pipe(
                left_cost,
                right_cost,
                left_is_guard_fence=left_is_guard,
                right_has_expensive_remote=right_has_remote,
                left_has_expensive_remote=left_has_remote,
                right_is_guard_fence=right_is_guard,
                egress_fenced=bool(attrs.get("egress_fenced") is True),
            )
            for extra in child_costs[2:]:
                acc = self._combine_pipe(
                    acc,
                    extra,
                    left_is_guard_fence=False,
                    right_has_expensive_remote=False,
                    left_has_expensive_remote=False,
                    right_is_guard_fence=False,
                )
            return acc

        latency, cost, risk = _base_op_metrics(op, attrs)
        if isinstance(attrs.get("effect_footprint"), (int, float)):
            effect_fp = float(attrs["effect_footprint"])
        else:
            effect_fp = _effect_footprint_from_row(infer_node_effect_row(node))

        return CostVector(
            latency_ms=latency + sum(c.latency_ms for c in child_costs),
            cost_usd=cost + sum(c.cost_usd for c in child_costs),
            security_risk=risk + sum(c.security_risk for c in child_costs),
            effect_footprint=effect_fp + sum(c.effect_footprint for c in child_costs),
            node_count=1 + sum(c.node_count for c in child_costs),
        )

    def expr_cost(self, expr: Mapping[str, Any]) -> CostVector:
        op = _expr_op(expr)
        children = _expr_children(expr)
        child_costs = [self.expr_cost(child) for child in children]

        if op == "fused_s0":
            return self._combine_fused_s0(child_costs)

        if op == "fanout":
            return self._combine_fanout(child_costs)

        if op == "pipe" and len(children) >= 2:
            acc = child_costs[0]
            acc_expr: Mapping[str, Any] = children[0]
            for idx in range(1, len(children)):
                nxt_expr = children[idx]
                nxt_cost = child_costs[idx]
                acc = self._combine_pipe(
                    acc,
                    nxt_cost,
                    left_is_guard_fence=_expr_is_guard_fence(acc_expr),
                    right_has_expensive_remote=_expr_contains_expensive_remote(nxt_expr),
                    left_has_expensive_remote=_expr_contains_unguarded_expensive_remote(acc_expr),
                    right_is_guard_fence=_expr_is_guard_fence(nxt_expr),
                    egress_fenced=bool(expr.get("egress_fenced") is True) if idx == 1 and len(children) == 2 else False,
                )
                acc_expr = {"op": "pipe", "left": acc_expr, "right": nxt_expr}
            return acc

        latency, cost, risk = _base_op_metrics(op, expr)
        if isinstance(expr.get("effect_footprint"), (int, float)):
            effect_fp = float(expr["effect_footprint"])
        else:
            effect_fp = _effect_footprint_from_row(infer_expr_effect_row(expr))

        return CostVector(
            latency_ms=latency + sum(c.latency_ms for c in child_costs),
            cost_usd=cost + sum(c.cost_usd for c in child_costs),
            security_risk=risk + sum(c.security_risk for c in child_costs),
            effect_footprint=effect_fp + sum(c.effect_footprint for c in child_costs),
            node_count=1 + sum(c.node_count for c in child_costs),
        )

    def extract(self, egraph: EGraph, root: EClassId) -> ExtractionResult:
        classes = _get_eclasses(egraph)
        root_id = egraph.find(root)
        best_cost: dict[EClassId, CostVector] = {}
        best_score: dict[EClassId, float] = {}
        best_node: dict[EClassId, ENode] = {}

        max_iters = max(100, len(classes) * 10)
        for _ in range(max_iters):
            changed = False
            for raw_cid, eclass in classes.items():
                cid = egraph.find(raw_cid)
                for node in eclass.nodes:
                    child_ids = [egraph.find(c) for c in node.children]
                    if any(c == cid or c not in best_cost for c in child_ids):
                        continue
                    if _creates_cycle(cid, child_ids, best_node, egraph):
                        continue
                    child_costs = [best_cost[c] for c in child_ids]
                    vec = self.node_cost(node, child_costs, egraph=egraph)
                    sc = self.score(vec)
                    if cid not in best_score or sc < best_score[cid] - 1e-12:
                        best_cost[cid] = vec
                        best_score[cid] = sc
                        best_node[cid] = node
                        changed = True
            if not changed:
                break

        if root_id not in best_node:
            raise ValueError(f"Unable to extract acyclic expression for root e-class {root_id}")

        expr = egraph.to_expr(root_id, best_node)
        return ExtractionResult(
            expr=expr,
            cost=best_cost[root_id],
            scalar_score=best_score[root_id],
            profile=self.profile,
            root_eclass=root_id,
            selected_nodes=dict(best_node),
        )

    def pareto_frontier(
        self,
        egraph: EGraph,
        root: EClassId,
        profiles: Sequence[CostProfile] | None = None,
    ) -> list[ExtractionResult]:
        target_profiles: Sequence[CostProfile] = (
            profiles
            if profiles is not None
            else ("min_latency", "min_cost", "balanced", "fail_closed_security")
        )
        deduped: list[ExtractionResult] = []
        seen_exprs: set[str] = set()
        for profile in target_profiles:
            model = CostModel(profile=profile, fence_reject_rate=self.fence_reject_rate)
            result = model.extract(egraph, root)
            key = canonical_json_str(result.expr)
            if key not in seen_exprs:
                seen_exprs.add(key)
                deduped.append(result)

        frontier: list[ExtractionResult] = []
        for idx, candidate in enumerate(deduped):
            dominated = any(
                other.cost.dominates(candidate.cost)
                for j, other in enumerate(deduped)
                if j != idx
            )
            if not dominated:
                frontier.append(candidate)
        return frontier


EGraphCostModel = CostModel

__all__ = [
    "VALID_COST_PROFILES",
    "CostModel",
    "CostProfile",
    "CostVector",
    "EGraphCostModel",
    "ExtractionResult",
]
