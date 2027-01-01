"""Sound bottom-up algebraic effect-row inference and subtyping for SmartScript manifests.

Pure Python 3.11+ stdlib implementation designed for sub-millisecond compile-time
static verification of ``smartscript.v2`` and ``smartscript.v2.1`` manifests.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
)
from smartscript_depot.core.effects import (
    is_effect_subtype as _core_is_effect_subtype,
)
from smartscript_depot.core.effects import (
    join_effects as _core_join_effects,
)
from smartscript_depot.core.effects import (
    normalize_effect_row as _core_normalize_effect_row,
)
from smartscript_depot.security.capability_policy_engine import (
    CapabilityFinding,
    CapabilityPolicy,
    CapabilityPolicyVerdict,
    PolicyAction,
    evaluate_capability_policy,
)
from smartscript_depot.security.org_admission_controller import (
    OrgAdmissionDecision,
    OrgAdmissionPolicy,
    PackAdmissionRequest,
    evaluate_org_admission,
)
from smartscript_depot.verification.capability_effect_verifier import (
    CapabilityEffectReport,
    StepEffectSpec,
    verify_capability_effects,
)
from smartscript_depot.verification.sandbox_capability_analyzer import (
    analyze_pack_capabilities,
)

EFFECT_PRIVILEGE_RANK: dict[str, int] = {
    "read_only": 0,
    "fs_write": 1,
    "net": 2,
    "process": 3,
    "secret_access": 4,
}

_DESCRIPTIVE_READ_ONLY_EXACT: frozenset[str] = frozenset(
    {"store:receipt", "parallel_race", "cooperative_cancel", "receipt_digest"}
)
_DESCRIPTIVE_READ_ONLY_PREFIXES: tuple[str, ...] = ("security:", "emit:")

_LATTICE_READ_ONLY_EXACT: frozenset[str] = frozenset({"read_only", "pure", "read", "io:read"})
_LATTICE_READ_ONLY_PREFIXES: tuple[str, ...] = ("read:",)

_FS_WRITE_EXACT: frozenset[str] = frozenset(
    {"fs_write", "write", "io:write", "file:write", "disk:write"}
)
_FS_WRITE_PREFIXES: tuple[str, ...] = ("fs:",)

_NET_EXACT: frozenset[str] = frozenset({"net", "http", "https", "network", "api", "cloud"})
_NET_PREFIXES: tuple[str, ...] = ("net:",)

_PROCESS_EXACT: frozenset[str] = frozenset({"process", "exec", "shell", "subprocess"})
_PROCESS_PREFIXES: tuple[str, ...] = ("proc:",)

_SECRET_EXACT: frozenset[str] = frozenset(
    {"secret_access", "secret", "secrets", "pii", "pii_secret", "credential", "credentials"}
)
_SECRET_PREFIXES: tuple[str, ...] = ("secret:",)

_COMBINATOR_OPS: frozenset[str] = frozenset(
    {
        "pipe",
        "fanout",
        "race",
        "speculate",
        "map",
        "filter",
        "branch",
        "recurse",
        "partial",
        "adapt",
        "compose",
    }
)

_CHILD_LIST_KEYS: tuple[str, ...] = ("steps", "args", "children", "branches", "arms", "candidates")
_CHILD_MAPPING_KEYS: tuple[str, ...] = (
    "left",
    "right",
    "body",
    "inner",
    "step",
    "fast_arm",
    "deep_arm",
    "then",
    "else",
    "on_true",
    "on_false",
    "pred",
    "predicate",
    "target",
)

_REMOTE_TIERS: frozenset[str] = frozenset({"s1_gate", "s2_deep", "s2_fast", "remote", "cloud"})
_STEP_NET_KINDS: frozenset[str] = frozenset(
    {"http", "net", "jev_s1", "s1", "embedded_s2", "s2", "s2_fast", "s2_deep"}
)
_STEP_PROCESS_KINDS: frozenset[str] = frozenset({"process", "shell", "exec"})
_STEP_FS_WRITE_KINDS: frozenset[str] = frozenset({"fs_write", "write_file"})
_STEP_SECRET_KINDS: frozenset[str] = frozenset({"secret", "secret_access"})

_ACTION_FS_WRITE_TOKENS: tuple[str, ...] = (
    "write_file",
    "fs_write",
    "delete_file",
    "unlink",
    "rm_file",
    "mkdir",
    "rmdir",
    "append_file",
    "overwrite_file",
)
_ACTION_PROCESS_TOKENS: tuple[str, ...] = (
    "exec_cmd",
    "subprocess",
    "shell",
    "run_cmd",
    "spawn_process",
    "popen",
)
_ACTION_NET_TOKENS: tuple[str, ...] = (
    "http_post",
    "http_get",
    "http_put",
    "http_delete",
    "http_request",
    "fetch_url",
    "webhook",
)
_ACTION_SECRET_TOKENS: tuple[str, ...] = (
    "read_secret",
    "get_secret",
    "load_credentials",
    "vault_secret",
    "api_key",
    "credential",
    "secrets",
)


@dataclass(frozen=True)
class EffectViolation:
    """Single algebraic effect violation detected during static analysis."""

    code: str
    node_path: str
    inferred_effects: tuple[str, ...]
    allowed_effects: tuple[str, ...]
    escalated_effects: tuple[str, ...]
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "node_path": self.node_path,
            "inferred_effects": list(self.inferred_effects),
            "allowed_effects": list(self.allowed_effects),
            "escalated_effects": list(self.escalated_effects),
            "message": self.message,
        }


@dataclass(frozen=True)
class EffectCheckResult:
    """Result of static algebraic effect-row inference and subtyping check."""

    ok: bool
    inferred_effects: tuple[str, ...]
    declared_effects: tuple[str, ...] | None
    allowed_effects: tuple[str, ...]
    node_effects: dict[str, tuple[str, ...]]
    violations: tuple[EffectViolation, ...]
    elapsed_ms: float
    policy_verdict: CapabilityPolicyVerdict | None = None
    org_admission_decision: OrgAdmissionDecision | None = None
    capability_effect_report: CapabilityEffectReport | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "inferred_effects": list(self.inferred_effects),
            "declared_effects": (
                list(self.declared_effects) if self.declared_effects is not None else None
            ),
            "allowed_effects": list(self.allowed_effects),
            "node_effects": {k: list(v) for k, v in self.node_effects.items()},
            "violations": [v.to_dict() for v in self.violations],
            "elapsed_ms": self.elapsed_ms,
        }
        if self.policy_verdict is not None:
            payload["policy_verdict"] = self.policy_verdict.to_dict()
        if self.org_admission_decision is not None:
            payload["org_admission_decision"] = self.org_admission_decision.to_dict()
        if self.capability_effect_report is not None:
            payload["capability_effect_report"] = self.capability_effect_report.to_dict()
        return payload


def _sorted_effects(effects: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(effects))


def _is_explicit_lattice_tag(tag: str) -> bool:
    """Return True if *tag* is an explicit canonical/domain lattice token (not descriptive metadata)."""
    if not isinstance(tag, str):
        return False
    norm = tag.strip().lower()
    if not norm:
        return False
    if norm in _LATTICE_READ_ONLY_EXACT or norm.startswith(_LATTICE_READ_ONLY_PREFIXES):
        return True
    if norm in _FS_WRITE_EXACT or norm.startswith(_FS_WRITE_PREFIXES):
        return True
    if norm in _NET_EXACT or norm.startswith(_NET_PREFIXES):
        return True
    if norm in _PROCESS_EXACT or norm.startswith(_PROCESS_PREFIXES):
        return True
    return norm in _SECRET_EXACT or norm.startswith(_SECRET_PREFIXES)


def normalize_effect_tag(tag: str) -> str | None:
    """Normalize a single effect tag into one of ``CANONICAL_EFFECTS`` or ``None``."""
    if not isinstance(tag, str):
        return None
    norm = tag.strip().lower()
    if not norm:
        return None
    if (
        norm in _LATTICE_READ_ONLY_EXACT
        or norm.startswith(_LATTICE_READ_ONLY_PREFIXES)
        or norm in _DESCRIPTIVE_READ_ONLY_EXACT
        or norm.startswith(_DESCRIPTIVE_READ_ONLY_PREFIXES)
    ):
        return "read_only"
    if norm in _FS_WRITE_EXACT or norm.startswith(_FS_WRITE_PREFIXES):
        return "fs_write"
    if norm in _NET_EXACT or norm.startswith(_NET_PREFIXES):
        return "net"
    if norm in _PROCESS_EXACT or norm.startswith(_PROCESS_PREFIXES):
        return "process"
    if norm in _SECRET_EXACT or norm.startswith(_SECRET_PREFIXES):
        return "secret_access"
    return None


def _iter_raw_tags(effects: Iterable[str] | str | None) -> list[str]:
    if effects is None:
        return []
    if isinstance(effects, str):
        return [effects]
    return [item for item in effects if isinstance(item, str)]


def normalize_effect_row(effects: Iterable[str] | str | None) -> frozenset[str]:
    """Normalize a string or iterable of effect tags into a canonical effect row."""
    mapped = [
        tag
        for raw in _iter_raw_tags(effects)
        if (tag := normalize_effect_tag(raw)) is not None
    ]
    return _core_normalize_effect_row(mapped)


def join_effects(*rows: Iterable[str]) -> frozenset[str]:
    """Lattice join over one or more effect rows."""
    normalized_rows = [normalize_effect_row(row) for row in rows if row is not None]
    return _core_join_effects(*normalized_rows)


def is_effect_subtype(inferred: Iterable[str], allowed: Iterable[str]) -> bool:
    """Return True iff *inferred* is a sound subtype of *allowed* in the effect lattice."""
    return _core_is_effect_subtype(
        normalize_effect_row(inferred),
        normalize_effect_row(allowed),
    )


def _escalated_effects(inferred: frozenset[str], allowed: frozenset[str]) -> tuple[str, ...]:
    return _sorted_effects((inferred - {"read_only"}) - allowed)


def _extract_raw_declared_tags(node: Mapping[str, Any]) -> list[str]:
    raw_val = node.get("effect_row")
    if raw_val is None:
        raw_val = node.get("effects")
    return _iter_raw_tags(raw_val)


def _extract_lattice_declared_row(
    node: Mapping[str, Any],
    *,
    path: str,
    strict_unknown_effects: bool,
    violations: list[EffectViolation],
) -> tuple[frozenset[str] | None, frozenset[str]]:
    """Inspect explicit ``effect_row``/``effects`` on *node*.

    Returns ``(lattice_declared_row_or_none, normalized_declared_for_union)``.
    ``lattice_declared_row_or_none`` is non-None only when at least one explicit
    canonical/domain lattice token is present (so descriptive metadata tags like
    ``parallel_race`` never restrict a node to ``read_only``).
    """
    raw_tags = _extract_raw_declared_tags(node)
    if not raw_tags:
        return None, frozenset()

    has_lattice_token = False
    recognized: set[str] = set()
    unknown: list[str] = []

    for tag in raw_tags:
        mapped = normalize_effect_tag(tag)
        if mapped is None:
            unknown.append(tag)
        else:
            recognized.add(mapped)
            if _is_explicit_lattice_tag(tag):
                has_lattice_token = True

    if strict_unknown_effects and unknown:
        violations.append(
            EffectViolation(
                code="UNKNOWN_EFFECT",
                node_path=path,
                inferred_effects=_sorted_effects(unknown),
                allowed_effects=_sorted_effects(CANONICAL_EFFECTS),
                escalated_effects=_sorted_effects(unknown),
                message=f"Unknown effect tag(s) at {path}: {', '.join(unknown)}",
            )
        )

    if not recognized:
        return None, frozenset()

    normalized = normalize_effect_row(recognized)
    return (normalized if has_lattice_token else None), normalized


def _infer_action_heuristics(*values: Any) -> frozenset[str]:
    effects: set[str] = set()
    for val in values:
        if not isinstance(val, str) or not val.strip():
            continue
        lower = val.strip().lower()
        if any(tok in lower for tok in _ACTION_FS_WRITE_TOKENS):
            effects.add("fs_write")
        if any(tok in lower for tok in _ACTION_PROCESS_TOKENS):
            effects.add("process")
        if any(tok in lower for tok in _ACTION_NET_TOKENS):
            effects.add("net")
        if any(tok in lower for tok in _ACTION_SECRET_TOKENS):
            effects.add("secret_access")
    return frozenset(effects)


def _get_op_name(node: Mapping[str, Any]) -> str:
    raw = node.get("op") or node.get("combinator") or node.get("operator") or ""
    return str(raw).strip().lower() if isinstance(raw, str) else ""


def _infer_arm_descriptor_effects(
    arm: Mapping[str, Any],
    *,
    path: str,
    strict_unknown_effects: bool,
    node_effects: dict[str, tuple[str, ...]],
    violations: list[EffectViolation],
) -> frozenset[str]:
    if _get_op_name(arm):
        return _infer_expr_node(
            arm,
            path=path,
            strict_unknown_effects=strict_unknown_effects,
            node_effects=node_effects,
            violations=violations,
        )
    effects: set[str] = {"read_only"}
    tier = str(arm.get("tier", "")).strip().lower()
    if tier in _REMOTE_TIERS:
        effects.add("net")
    _, declared_union = _extract_lattice_declared_row(
        arm,
        path=path,
        strict_unknown_effects=strict_unknown_effects,
        violations=violations,
    )
    row = join_effects(effects, declared_union)
    node_effects[path] = _sorted_effects(row)
    return row


def _infer_expr_node(
    node: Mapping[str, Any],
    *,
    path: str,
    strict_unknown_effects: bool,
    node_effects: dict[str, tuple[str, ...]],
    violations: list[EffectViolation],
) -> frozenset[str]:
    op = _get_op_name(node)
    lattice_declared, declared_union = _extract_lattice_declared_row(
        node,
        path=path,
        strict_unknown_effects=strict_unknown_effects,
        violations=violations,
    )

    if not op:
        # Non-algebraic predicate dict (e.g. smartscript.expr.v1) or plain descriptor
        row = join_effects({"read_only"}, declared_union)
        node_effects[path] = _sorted_effects(row)
        return row

    if op in _COMBINATOR_OPS:
        child_rows: list[frozenset[str]] = []
        for list_key in _CHILD_LIST_KEYS:
            items = node.get(list_key)
            if isinstance(items, list):
                for idx, item in enumerate(items):
                    if isinstance(item, Mapping):
                        child_path = f"{path}.{list_key}[{idx}]"
                        if list_key == "arms" and op in ("race", "speculate"):
                            child_rows.append(
                                _infer_arm_descriptor_effects(
                                    item,
                                    path=child_path,
                                    strict_unknown_effects=strict_unknown_effects,
                                    node_effects=node_effects,
                                    violations=violations,
                                )
                            )
                        else:
                            child_rows.append(
                                _infer_expr_node(
                                    item,
                                    path=child_path,
                                    strict_unknown_effects=strict_unknown_effects,
                                    node_effects=node_effects,
                                    violations=violations,
                                )
                            )
        for map_key in _CHILD_MAPPING_KEYS:
            sub = node.get(map_key)
            if isinstance(sub, Mapping):
                child_path = f"{path}.{map_key}"
                child_rows.append(
                    _infer_expr_node(
                        sub,
                        path=child_path,
                        strict_unknown_effects=strict_unknown_effects,
                        node_effects=node_effects,
                        violations=violations,
                    )
                )

        inferred_children = join_effects(*child_rows) if child_rows else frozenset({"read_only"})
        if lattice_declared is not None and not is_effect_subtype(
            inferred_children, lattice_declared
        ):
            esc = _escalated_effects(inferred_children, lattice_declared)
            violations.append(
                EffectViolation(
                    code="UNDECLARED_EFFECT_ESCALATION",
                    node_path=path,
                    inferred_effects=_sorted_effects(inferred_children),
                    allowed_effects=_sorted_effects(lattice_declared),
                    escalated_effects=esc,
                    message=(
                        f"Composite node '{op}' at {path} inferred effects "
                        f"{list(_sorted_effects(inferred_children))} exceeding declared "
                        f"{list(_sorted_effects(lattice_declared))}"
                    ),
                )
            )
        # Always propagate the true sound union bottom-up
        sound_row = join_effects(inferred_children, declared_union)
        node_effects[path] = _sorted_effects(sound_row)
        return sound_row

    # Leaf and primitive ops
    leaf_effects: set[str] = {"read_only"}

    if op == "invoke":
        kind = str(node.get("kind", "")).strip().lower()
        if kind == "process" or node.get("argv") or node.get("shell") is True:
            leaf_effects.add("process")
        if kind == "http" or node.get("url"):
            leaf_effects.add("net")
        leaf_effects.update(
            _infer_action_heuristics(
                node.get("target"),
                node.get("route"),
                node.get("ref"),
            )
        )
        if node.get("opaque_s0_leaf") and not declared_union:
            violations.append(
                EffectViolation(
                    code="OPAQUE_LEAF_MISSING_EFFECT",
                    node_path=path,
                    inferred_effects=_sorted_effects(join_effects(leaf_effects)),
                    allowed_effects=(),
                    escalated_effects=(),
                    message=(
                        f"Opaque S0 leaf Invoke at {path} must explicitly declare "
                        "effect_row or effects"
                    ),
                )
            )
    elif op == "judge":
        tier = str(node.get("tier", "")).strip().lower()
        mode = str(node.get("mode", "")).strip().lower()
        if (
            node.get("require_intelligence") is True
            or tier in _REMOTE_TIERS
            or mode == "remote"
            or node.get("url")
        ):
            leaf_effects.add("net")
    elif op == "store":
        backend = str(node.get("backend", "")).strip().lower()
        store_op = str(node.get("store_op", "")).strip().lower()
        if (
            backend in ("fs", "file", "disk")
            or node.get("path")
            or node.get("file_path")
            or node.get("persist") is True
            or store_op == "fs_write"
        ):
            leaf_effects.add("fs_write")
        if node.get("secret_key") or node.get("secret_ref") or node.get("secret") is True:
            leaf_effects.add("secret_access")
    elif op == "resolve":
        leaf_effects.update(_infer_action_heuristics(node.get("ref"), node.get("need")))
    elif op in ("fence", "encode", "decode", "structurize", "ref", "directleafsearch", "call"):
        if node.get("secret_access") is True or node.get("secret") is True:
            leaf_effects.add("secret_access")
        leaf_effects.update(_infer_action_heuristics(node.get("target"), node.get("ref")))

    sound_row = join_effects(leaf_effects, declared_union)
    node_effects[path] = _sorted_effects(sound_row)
    return sound_row


def infer_expr_effects(
    expr: Mapping[str, Any],
    *,
    path: str = "expr",
    strict_unknown_effects: bool = False,
) -> tuple[frozenset[str], dict[str, tuple[str, ...]], list[EffectViolation]]:
    """Bottom-up effect inference over a ``smartscript.v2.1`` expression AST."""
    node_effects: dict[str, tuple[str, ...]] = {}
    violations: list[EffectViolation] = []
    if not isinstance(expr, Mapping):
        return frozenset({"read_only"}), node_effects, violations
    inferred = _infer_expr_node(
        expr,
        path=path,
        strict_unknown_effects=strict_unknown_effects,
        node_effects=node_effects,
        violations=violations,
    )
    return inferred, node_effects, violations


def _infer_step_effects(
    step: Mapping[str, Any],
    *,
    path: str,
    strict_unknown_effects: bool,
    node_effects: dict[str, tuple[str, ...]],
    violations: list[EffectViolation],
) -> frozenset[str]:
    kind = str(step.get("kind", "det")).strip().lower()
    params = step.get("params") if isinstance(step.get("params"), Mapping) else {}

    step_effects: set[str] = {"read_only"}
    if kind in _STEP_NET_KINDS:
        step_effects.add("net")
    elif kind in _STEP_PROCESS_KINDS:
        step_effects.add("process")
    elif kind in _STEP_FS_WRITE_KINDS:
        step_effects.add("fs_write")
    elif kind in _STEP_SECRET_KINDS:
        step_effects.add("secret_access")
    else:
        # det / fanout / recurse / call / unknown
        step_effects.update(
            _infer_action_heuristics(
                step.get("ref"),
                params.get("action"),
                params.get("target"),
                params.get("command"),
            )
        )
        if params.get("shell") is True or params.get("argv"):
            step_effects.add("process")
        if params.get("url"):
            step_effects.add("net")
        if (params.get("path") or params.get("file_path")) and params.get("persist") is True:
            step_effects.add("fs_write")
        if params.get("secret_key") or params.get("secret_ref") or params.get("secret") is True:
            step_effects.add("secret_access")

    _, declared_union = _extract_lattice_declared_row(
        step,
        path=path,
        strict_unknown_effects=strict_unknown_effects,
        violations=violations,
    )
    row = join_effects(step_effects, declared_union)
    node_effects[path] = _sorted_effects(row)
    return row


def _normalize_ref_list(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [item.strip() for item in raw if isinstance(item, str) and item.strip()]
    return []


def _collect_manifest_direct_effects(
    data: Mapping[str, Any],
    *,
    path_prefix: str,
    strict_unknown_effects: bool,
    node_effects: dict[str, tuple[str, ...]],
    violations: list[EffectViolation],
) -> list[frozenset[str]]:
    inferred_parts: list[frozenset[str]] = []
    expr = data.get("expr")
    if isinstance(expr, Mapping):
        expr_path = "expr" if not path_prefix else f"{path_prefix}.expr"
        expr_row, expr_nodes, expr_violations = infer_expr_effects(
            expr,
            path=expr_path,
            strict_unknown_effects=strict_unknown_effects,
        )
        inferred_parts.append(expr_row)
        node_effects.update(expr_nodes)
        violations.extend(expr_violations)

    steps = data.get("steps")
    if isinstance(steps, list):
        for idx, step in enumerate(steps):
            if isinstance(step, Mapping):
                step_id = str(step.get("id") or idx)
                step_path = (
                    f"steps[{step_id}]" if not path_prefix else f"{path_prefix}.steps[{step_id}]"
                )
                step_row = _infer_step_effects(
                    step,
                    path=step_path,
                    strict_unknown_effects=strict_unknown_effects,
                    node_effects=node_effects,
                    violations=violations,
                )
                inferred_parts.append(step_row)
    return inferred_parts


def _inspect_transitive_effects(
    data: Mapping[str, Any],
    *,
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest],
    active_stack: tuple[str, ...],
    strict_unknown_effects: bool,
    node_effects: dict[str, tuple[str, ...]],
    violations: list[EffectViolation],
) -> list[frozenset[str]]:
    parts: list[frozenset[str]] = []
    refs = [*_normalize_ref_list(data.get("extends")), *_normalize_ref_list(data.get("uses"))]
    for ref in refs:
        if ref in active_stack:
            cycle = (*active_stack[active_stack.index(ref) :], ref)
            violations.append(
                EffectViolation(
                    code="EFFECT_REF_CYCLE",
                    node_path=f"ref:{ref}",
                    inferred_effects=(),
                    allowed_effects=(),
                    escalated_effects=(),
                    message=f"Cycle detected while inspecting transitive effects: {' -> '.join(cycle)}",
                )
            )
            continue
        try:
            loaded = manifest_loader(ref)
        except (KeyError, LookupError, ValueError, TypeError, OSError, RuntimeError) as exc:
            violations.append(
                EffectViolation(
                    code="REF_LOAD_FAILED",
                    node_path=f"ref:{ref}",
                    inferred_effects=(),
                    allowed_effects=(),
                    escalated_effects=(),
                    message=f"Failed to load referenced manifest {ref!r} for effect checking: {exc}",
                )
            )
            continue
        if loaded is None:
            violations.append(
                EffectViolation(
                    code="REF_LOAD_FAILED",
                    node_path=f"ref:{ref}",
                    inferred_effects=(),
                    allowed_effects=(),
                    escalated_effects=(),
                    message=f"Referenced manifest {ref!r} resolved to None during effect checking",
                )
            )
            continue
        ref_data: Mapping[str, Any] = loaded.to_dict() if isinstance(loaded, DagManifest) else loaded
        ref_parts = _collect_manifest_direct_effects(
            ref_data,
            path_prefix=f"ref:{ref}",
            strict_unknown_effects=strict_unknown_effects,
            node_effects=node_effects,
            violations=violations,
        )
        ref_parts.extend(
            _inspect_transitive_effects(
                ref_data,
                manifest_loader=manifest_loader,
                active_stack=(*active_stack, ref),
                strict_unknown_effects=strict_unknown_effects,
                node_effects=node_effects,
                violations=violations,
            )
        )
        ref_row = join_effects(*ref_parts) if ref_parts else frozenset({"read_only"})
        node_effects[f"ref:{ref}"] = _sorted_effects(ref_row)
        parts.append(ref_row)
    return parts


def check_manifest_effects(
    manifest: Mapping[str, Any] | DagManifest,
    *,
    allowed_effects: Iterable[str] | None = None,
    strict_unknown_effects: bool = False,
    manifest_loader: Callable[[str], Mapping[str, Any] | DagManifest] | None = None,
    source_code: Mapping[str, str] | str | None = None,
    capability_policy: CapabilityPolicy | None = None,
    pack_id: str | None = None,
    org_scope: str | None = None,
    risk_level: str | None = None,
    org_admission_policy: OrgAdmissionPolicy | None = None,
    org_admission_request: PackAdmissionRequest | None = None,
    step_capability_policy: Iterable[str] | None = None,
) -> EffectCheckResult:
    """Infer and subtype-check algebraic effects for a SmartScript manifest."""
    start = time.perf_counter()
    data: Mapping[str, Any] = manifest.to_dict() if isinstance(manifest, DagManifest) else manifest

    node_effects: dict[str, tuple[str, ...]] = {}
    violations: list[EffectViolation] = []
    inferred_parts = _collect_manifest_direct_effects(
        data,
        path_prefix="",
        strict_unknown_effects=strict_unknown_effects,
        node_effects=node_effects,
        violations=violations,
    )

    if manifest_loader is not None:
        primary_id = str(data.get("id") or data.get("uri") or "").strip()
        active_stack = (primary_id,) if primary_id else ()
        inferred_parts.extend(
            _inspect_transitive_effects(
                data,
                manifest_loader=manifest_loader,
                active_stack=active_stack,
                strict_unknown_effects=strict_unknown_effects,
                node_effects=node_effects,
                violations=violations,
            )
        )

    lattice_declared, _ = _extract_lattice_declared_row(
        data,
        path="manifest",
        strict_unknown_effects=strict_unknown_effects,
        violations=violations,
    )
    declared_tuple = _sorted_effects(lattice_declared) if lattice_declared is not None else None

    sandbox_sources: Mapping[str, str] | None
    if isinstance(source_code, str):
        sandbox_sources = {"source_code": source_code}
    else:
        sandbox_sources = source_code
    sandbox_declared = (
        lattice_declared
        if lattice_declared is not None
        else (normalize_effect_row(allowed_effects) if allowed_effects is not None else None)
    )
    sandbox_result = analyze_pack_capabilities(
        data,
        sources=sandbox_sources,
        declared_effects=sandbox_declared,
    )
    if sandbox_result.detected_capabilities:
        canonical_detected = frozenset(
            cap for cap in sandbox_result.detected_capabilities if cap in CANONICAL_EFFECTS
        )
        if canonical_detected:
            inferred_parts.append(canonical_detected)
    for cap_v in sandbox_result.violations:
        inferred_cap = (cap_v.capability,) if cap_v.capability in CANONICAL_EFFECTS else ()
        escalated_cap = (
            (cap_v.capability,)
            if cap_v.capability not in sandbox_result.declared_effects
            else ()
        )
        violations.append(
            EffectViolation(
                code=cap_v.rule_id,
                node_path=cap_v.node_path,
                inferred_effects=inferred_cap,
                allowed_effects=sandbox_result.declared_effects,
                escalated_effects=escalated_cap,
                message=cap_v.message,
            )
        )

    inferred_row = join_effects(*inferred_parts) if inferred_parts else frozenset({"read_only"})

    if lattice_declared is not None and not is_effect_subtype(inferred_row, lattice_declared):
        esc = _escalated_effects(inferred_row, lattice_declared)
        violations.append(
            EffectViolation(
                code="UNDECLARED_EFFECT_ESCALATION",
                node_path="manifest",
                inferred_effects=_sorted_effects(inferred_row),
                allowed_effects=declared_tuple or (),
                escalated_effects=esc,
                message=(
                    f"Manifest inferred effects {list(_sorted_effects(inferred_row))} "
                    f"exceed declared effects {list(declared_tuple or ())}"
                ),
            )
        )

    if allowed_effects is not None:
        policy_allowed = normalize_effect_row(allowed_effects)
        effective_allowed = _sorted_effects(policy_allowed)
        if not is_effect_subtype(inferred_row, policy_allowed):
            esc = _escalated_effects(inferred_row, policy_allowed)
            violations.append(
                EffectViolation(
                    code="POLICY_EFFECT_FORBIDDEN",
                    node_path="manifest",
                    inferred_effects=_sorted_effects(inferred_row),
                    allowed_effects=effective_allowed,
                    escalated_effects=esc,
                    message=(
                        f"Manifest inferred effects {list(_sorted_effects(inferred_row))} "
                        f"forbidden by policy allowed_effects {list(effective_allowed)}"
                    ),
                )
            )
    elif declared_tuple is not None:
        effective_allowed = declared_tuple
    else:
        effective_allowed = _sorted_effects(CANONICAL_EFFECTS)

    policy_verdict: CapabilityPolicyVerdict | None = None
    if capability_policy is not None:
        effective_pack_id = (
            pack_id if pack_id is not None else str(data.get("id") or data.get("uri") or "").strip()
        )
        effective_org_scope = org_scope if org_scope is not None else "*"
        effective_risk_level = risk_level if risk_level is not None else "*"
        policy_findings: list[Any] = [
            CapabilityFinding(
                capability=eff,
                source="effect_inferred",
                node_path="manifest",
            )
            for eff in _sorted_effects(inferred_row)
        ]
        if sandbox_result.detected_capabilities or sandbox_result.violations:
            policy_findings.append(sandbox_result)
        policy_verdict = evaluate_capability_policy(
            policy_findings,
            capability_policy,
            pack_id=effective_pack_id,
            org_scope=effective_org_scope,
            risk_level=effective_risk_level,
        )
        if policy_verdict.verdict == PolicyAction.DENY:
            denied_caps = _sorted_effects(
                {
                    decision.capability
                    for decision in policy_verdict.decisions
                    if decision.action == PolicyAction.DENY and decision.capability
                }
            )
            reason_summary = "; ".join(policy_verdict.denied_reasons) or (
                f"Capability policy '{capability_policy.policy_id}' denied manifest capabilities"
            )
            violations.append(
                EffectViolation(
                    code="CAPABILITY_POLICY_DENIED",
                    node_path="manifest",
                    inferred_effects=_sorted_effects(inferred_row),
                    allowed_effects=effective_allowed,
                    escalated_effects=denied_caps,
                    message=reason_summary,
                )
            )

    org_admission_decision: OrgAdmissionDecision | None = None
    if org_admission_policy is not None:
        inferred_caps = _sorted_effects(inferred_row)
        if org_admission_request is None:
            effective_admission_req = PackAdmissionRequest(
                pack_id=(
                    pack_id
                    if pack_id is not None
                    else str(data.get("id") or data.get("uri") or "").strip()
                ),
                org_namespace=org_scope if org_scope is not None else "",
                capabilities=inferred_caps,
                risk_level=risk_level if risk_level is not None else "*",
            )
        else:
            merged_caps = tuple(dict.fromkeys((*org_admission_request.capabilities, *inferred_caps)))
            effective_admission_req = PackAdmissionRequest(
                pack_id=org_admission_request.pack_id,
                org_namespace=org_admission_request.org_namespace,
                pqc_signatures=org_admission_request.pqc_signatures,
                capabilities=merged_caps,
                sbom=org_admission_request.sbom,
                risk_level=org_admission_request.risk_level,
            )
        org_admission_decision = evaluate_org_admission(
            effective_admission_req,
            org_admission_policy,
        )
        if not org_admission_decision.admitted:
            violations.append(
                EffectViolation(
                    code="ORG_ADMISSION_REJECTED",
                    node_path="manifest",
                    inferred_effects=inferred_caps,
                    allowed_effects=effective_allowed,
                    escalated_effects=(),
                    message="; ".join(org_admission_decision.failed_rules),
                )
            )

    capability_effect_report: CapabilityEffectReport | None = None
    if step_capability_policy is not None:
        raw_steps = data.get("steps")
        step_specs: list[StepEffectSpec | Mapping[str, Any]] = []
        if isinstance(raw_steps, list):
            for idx, step in enumerate(raw_steps):
                if isinstance(step, Mapping):
                    raw_id = step.get("id") or step.get("step_id")
                    step_id = str(raw_id).strip() if raw_id is not None else f"step_{idx}"
                    raw_eff = step.get("declared_effects")
                    if raw_eff is None:
                        raw_eff = step.get("effect_row")
                    if raw_eff is None:
                        raw_eff = step.get("effects")
                    if isinstance(raw_eff, str):
                        declared = (raw_eff,)
                    elif isinstance(raw_eff, Iterable):
                        declared = tuple(raw_eff)
                    else:
                        declared = () if raw_eff is None else (raw_eff,)
                    step_specs.append(
                        StepEffectSpec(
                            step_id=step_id or f"step_{idx}",
                            declared_effects=declared,
                        )
                    )
        capability_effect_report = verify_capability_effects(
            step_specs,
            step_capability_policy,
        )
        for v in capability_effect_report.violations:
            offending = tuple(dict.fromkeys((*v.unauthorized_effects, *v.unknown_effects)))
            violations.append(
                EffectViolation(
                    code="CAPABILITY_EFFECT_UNAUTHORIZED",
                    node_path=f"steps[{v.step_id}]",
                    inferred_effects=offending,
                    allowed_effects=capability_effect_report.pack_policy_effects,
                    escalated_effects=offending,
                    message=v.reason,
                )
            )
        if not capability_effect_report.authorized and not capability_effect_report.violations:
            unknown = capability_effect_report.unknown_effects
            violations.append(
                EffectViolation(
                    code="CAPABILITY_EFFECT_UNAUTHORIZED",
                    node_path="manifest",
                    inferred_effects=unknown,
                    allowed_effects=capability_effect_report.pack_policy_effects,
                    escalated_effects=unknown,
                    message=(
                        "Capability policy contains unknown effect(s): "
                        f"{', '.join(unknown)}"
                    ),
                )
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return EffectCheckResult(
        ok=len(violations) == 0,
        inferred_effects=_sorted_effects(inferred_row),
        declared_effects=declared_tuple,
        allowed_effects=effective_allowed,
        node_effects=node_effects,
        violations=tuple(violations),
        elapsed_ms=elapsed_ms,
        policy_verdict=policy_verdict,
        org_admission_decision=org_admission_decision,
        capability_effect_report=capability_effect_report,
    )
