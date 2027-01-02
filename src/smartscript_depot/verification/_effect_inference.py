"""Bottom-up algebraic effect inference for SmartScript expressions and steps."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from smartscript_depot.verification._effect_lattice import (
    EffectViolation,
    _escalated_effects,
    _extract_lattice_declared_row,
    _sorted_effects,
    is_effect_subtype,
    join_effects,
)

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
