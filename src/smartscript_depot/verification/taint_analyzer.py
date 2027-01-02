"""Dominator-based information-flow taint and non-interference analyzer.

Performs fast (<1ms), pure-Python compile-time static analysis over
``smartscript.v2`` / ``smartscript.v2.1`` manifests (both algebraic ``expr``
trees and ``steps`` DAGs) to verify that untrusted external inputs and
PII/secrets cannot reach privileged sinks without passing through a dominating
sanitizing fence.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.verification._taint_cfg import (  # noqa: F401
    IFCLabel,
    TaintAnalysisResult,
    TaintViolation,
    _bfs_unsanitized_paths,
    _CFGBuilder,
    _compute_dominators,
    _compute_reachable,
    _first_list,
    _first_present,
    _node_label,
)
from smartscript_depot.verification._taint_flow import (  # noqa: F401
    _BIT_PII,
    _BIT_UNTRUSTED,
    _ENTRY_NODE,
    _FS_WRITE_ACTIONS,
    _LLM_NODE_KINDS,
    _LLM_TIERS,
    _PROCESS_KINDS,
    _RECEIPT_TOKENS,
    _SECRET_REF_TOKENS,
    ACTIVE_TAINT_LABELS,
    IFC_CONFIDENTIALITY_PUBLIC,
    IFC_CONFIDENTIALITY_SECRET,
    IFC_INTEGRITY_TRUSTED,
    IFC_INTEGRITY_UNTRUSTED,
    SANITIZING_FENCE_VARIANTS,
    TAINT_PII_SECRET,
    TAINT_SANITIZED,
    TAINT_UNTRUSTED_EXTERNAL,
    VALID_TAINT_LABELS,
    _classify_sink,
    _collect_strings,
    _compute_forward_taints,
    _extract_effects,
    _extract_fence_sanitizes,
    _extract_introduced_taint,
    _extract_step_fence_sanitizes,
    _is_mapping,
    _resolve_initial_taint,
    _sanitizes_from_tokens,
)
from smartscript_depot.verification.taint_policy_gate import (  # noqa: F401
    TaintFlowEdge,
    TaintGateVerdict,
    evaluate_taint_policy_gate,
)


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
