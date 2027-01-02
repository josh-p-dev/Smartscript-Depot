"""Sound bottom-up algebraic effect-row inference and subtyping for SmartScript manifests.

Pure Python 3.11+ stdlib implementation designed for sub-millisecond compile-time
static verification of ``smartscript.v2`` and ``smartscript.v2.1`` manifests.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.effects import CANONICAL_EFFECTS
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
from smartscript_depot.verification._effect_inference import (
    _infer_step_effects,
    infer_expr_effects,
)
from smartscript_depot.verification._effect_lattice import (
    EFFECT_PRIVILEGE_RANK,
    EffectCheckResult,
    EffectViolation,
    _escalated_effects,
    _extract_lattice_declared_row,
    _sorted_effects,
    is_effect_subtype,
    join_effects,
    normalize_effect_row,
    normalize_effect_tag,
)
from smartscript_depot.verification.capability_effect_verifier import (
    CapabilityEffectReport,
    StepEffectSpec,
    verify_capability_effects,
)
from smartscript_depot.verification.sandbox_capability_analyzer import (
    analyze_pack_capabilities,
)

__all__ = [
    "CANONICAL_EFFECTS",
    "EFFECT_PRIVILEGE_RANK",
    "EffectCheckResult",
    "EffectViolation",
    "check_manifest_effects",
    "infer_expr_effects",
    "is_effect_subtype",
    "join_effects",
    "normalize_effect_row",
    "normalize_effect_tag",
]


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
