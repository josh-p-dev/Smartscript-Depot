"""Taint introduction, sanitizer extraction, sink classification, and forward flow.

Cohesive cell extracted from ``smartscript_depot.verification.taint_analyzer``.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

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


def _is_mapping(val: Any) -> bool:
    return type(val) is dict or isinstance(val, Mapping)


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
