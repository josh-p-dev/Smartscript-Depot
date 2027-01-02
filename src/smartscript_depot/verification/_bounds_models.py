"""Data models, constants, and normalization helpers for static bounds checking.

Pure-Python 3.11+ cell split from `bounds_checker.py` (SS-SING-30C, #538).
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.dag import DagManifest

_S2_TIERS = frozenset({"s2_deep", "s2_fast", "s2", "s2_curious", "embedded_s2"})
_S1_TIERS = frozenset({"s1_gate", "s1", "jev_s1"})
_PIPE_CHILD_KEYS = ("steps", "stages", "items", "children")
_FANOUT_CHILD_KEYS = ("branches", "arms", "children", "steps")
_UNARY_CHILD_KEYS = ("body", "step", "fn", "inner", "target", "pred", "predicate")
_PRED_KEYS = ("pred", "predicate", "cond", "condition")
_TRUE_BRANCH_KEYS = ("on_true", "then", "true_branch")
_FALSE_BRANCH_KEYS = ("on_false", "else", "else_branch", "false_branch")


@dataclass(frozen=True)
class CostModel:
    """Static upper-bound cost and default-factor parameters."""

    s0_call_cost_usd: float = 0.0
    s1_call_cost_usd: float = 0.0005
    s2_call_cost_usd: float = 0.01
    http_call_cost_usd: float = 0.002
    process_call_cost_usd: float = 0.001
    default_recurse_depth: int = 16
    default_map_factor: int = 1


@dataclass(frozen=True)
class BoundsViolation:
    """Single static bounds, acyclicity, or termination violation."""

    code: str
    node_path: str
    measured: Any
    limit: Any
    cycle_path: tuple[str, ...] = ()
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "node_path": self.node_path,
            "measured": self.measured,
            "limit": self.limit,
            "cycle_path": list(self.cycle_path),
            "message": self.message,
        }


@dataclass(frozen=True)
class BoundsCheckResult:
    """Aggregate result of static bounds, acyclicity, and termination verification."""

    ok: bool
    acyclic: bool
    termination_proved: bool
    max_depth_bound: int
    max_cost_usd_bound: float
    max_s2_calls_bound: int
    recurse_nodes_checked: int
    violations: tuple[BoundsViolation, ...]
    warnings: tuple[str, ...]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "acyclic": self.acyclic,
            "termination_proved": self.termination_proved,
            "max_depth_bound": self.max_depth_bound,
            "max_cost_usd_bound": self.max_cost_usd_bound,
            "max_s2_calls_bound": self.max_s2_calls_bound,
            "recurse_nodes_checked": self.recurse_nodes_checked,
            "violations": [v.to_dict() for v in self.violations],
            "warnings": list(self.warnings),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class _EvalState:
    cost_model: CostModel
    require_explicit_recurse_bounds: bool
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest] | None
    violations: list[BoundsViolation]
    warnings: list[str]
    acyclic: bool = True
    termination_proved: bool = True
    recurse_nodes_checked: int = 0


def _as_dict(manifest: Mapping[str, Any] | DagManifest) -> dict[str, Any]:
    if isinstance(manifest, DagManifest):
        return manifest.to_dict()
    return dict(manifest)


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_valid_positive_float(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval > 0.0


def _is_valid_nonneg_float(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    fval = float(value)
    return math.isfinite(fval) and fval >= 0.0


def _manifest_self_ids(data: Mapping[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in ("id", "uri"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            ids.add(val.strip())
    meta = data.get("metadata")
    if isinstance(meta, Mapping):
        for key in ("uri", "id"):
            val = meta.get(key)
            if isinstance(val, str) and val.strip():
                ids.add(val.strip())
    return ids


def _first_present(node: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in node and node[key] is not None:
            return node[key]
    return None


def _get_child_list(node: Mapping[str, Any], keys: tuple[str, ...]) -> list[Any]:
    for key in keys:
        val = node.get(key)
        if isinstance(val, list):
            return val
    return []


def _normalize_extends(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []


def _normalize_uses(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []
