"""Standalone fail-closed pack permission policy enforcer CLI.

Pure Python 3.11+ stdlib CLI backed by ``CapabilityPolicyEngine``. Evaluates
declared and inferred filesystem, network, subprocess, and capability
permissions in SmartScript packs against a zero-trust policy using
``DENY > AUDIT > ALLOW`` precedence and default-deny semantics.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    SubparserSpec,
    airlock_and_resolve,
    build_cli_parser,
    build_registry,
    emit_error,
    emit_json_or_text,
    resolve_raw_metadata,
    sha384_bytes,
    utc_now_iso,
)
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
)
from smartscript_depot.core.registry import EntryPointAirlockError, PackNotFoundError
from smartscript_depot.security.capability_policy_engine import (
    CapabilityFinding,
    CapabilityPolicy,
    CapabilityPolicyVerdict,
    PolicyAction,
    PolicyLoadError,
    evaluate_manifest_permissions,
    load_capability_policy,
)
from smartscript_depot.verification.effect_checker import check_manifest_effects

POLICY_SCHEMA_VERSION = "depot.policy.v1"
PRECEDENCE_RULE = "DENY > AUDIT > ALLOW"
DEFAULT_ZERO_TRUST_POLICY = CapabilityPolicy(
    policy_id="zero-trust-default-deny",
    rules=(),
    default_action=PolicyAction.DENY,
)

__all__ = [
    "DEFAULT_ZERO_TRUST_POLICY",
    "POLICY_SCHEMA_VERSION",
    "PRECEDENCE_RULE",
    "evaluate_pack_policy",
    "format_policy_check",
    "format_policy_explanation",
    "main",
]


def _extract_effect_checker_findings(manifest: DagManifest) -> list[CapabilityFinding]:
    effect_result = check_manifest_effects(manifest)
    findings = [
        CapabilityFinding(capability=token, source="effect_checker_inferred", node_path="manifest", message="Inferred by static effect checker")
        for eff in effect_result.inferred_effects
        if (token := str(eff).strip())
    ]
    for violation in effect_result.violations:
        findings.extend(
            CapabilityFinding(
                capability=token,
                source="effect_checker_violation",
                node_path=str(getattr(violation, "node_path", "manifest")),
                message=str(getattr(violation, "message", "")),
            )
            for esc in getattr(violation, "escalated_effects", ())
            if (token := str(esc).strip())
        )
    return findings


def _build_remediation(verdict: CapabilityPolicyVerdict, *, org_scope: str) -> list[str]:
    if verdict.verdict == PolicyAction.ALLOW:
        return ["No remediation required; all pack permissions are explicitly allowed by policy."]
    unmatched = [d.capability for d in verdict.decisions if d.action == PolicyAction.DENY and not d.matched_rule_ids]
    denied = [d.capability for d in verdict.decisions if d.action == PolicyAction.DENY and d.matched_rule_ids]
    audited = [d.capability for d in verdict.decisions if d.action == PolicyAction.AUDIT]
    steps: list[str] = []
    if unmatched:
        steps.append(f"Default-deny blocked unmatched capability(ies): {', '.join(dict.fromkeys(unmatched))}. Add an explicit ALLOW rule for pack '{verdict.pack_id}' (org '{org_scope}') or remove the steps requiring these capabilities.")
    if denied:
        steps.append(f"Explicit DENY rule(s) blocked capability(ies): {', '.join(dict.fromkeys(denied))}. DENY always overrides AUDIT and ALLOW; remove the prohibited capability from the pack or update the governing DENY rule with security approval.")
    if audited:
        steps.append(f"AUDIT verdict is fail-closed in `check` mode for capability(ies): {', '.join(dict.fromkeys(audited))}. Review the audit trail and promote the rule to ALLOW if this pack is approved to run.")
    return steps or ["Inspect the policy verdict and pack manifest permissions before retrying."]


def evaluate_pack_policy(
    target: str,
    *,
    policy_path: str | Path | None = None,
    org_scope: str = "*",
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Resolve *target* without executing it and evaluate its permissions against policy."""
    policy = load_capability_policy(policy_path) if policy_path is not None else DEFAULT_ZERO_TRUST_POLICY
    registry = build_registry(registry_roots)
    pack_path = airlock_and_resolve(target, registry)
    pack_sha384 = sha384_bytes(pack_path.read_bytes())
    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            p = airlock_and_resolve(ref, registry)
            pm = load_manifest_from_file(p)
            registry._airlock_manifest_refs(pm, pack_root=p.parent)
            return pm

        manifest = resolve_manifest_inheritance(manifest, _load_parent)
    merged_raw = resolve_raw_metadata(pack_path, registry)
    pack_id = str(merged_raw.get("uri") or (target.split("#", 1)[0] if target.startswith("depot://") else "") or manifest.name or pack_path.stem)
    risk_level = str(merged_raw.get("risk_level") or "*")
    verdict = evaluate_manifest_permissions(merged_raw, policy, pack_id=pack_id, org_scope=org_scope, risk_level=risk_level, extra_findings=_extract_effect_checker_findings(manifest))
    fail_closed_allowed = verdict.verdict == PolicyAction.ALLOW
    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "checked_utc": utc_now_iso(),
        "pack_id": pack_id,
        "source_path": str(pack_path),
        "pack_sha384": pack_sha384,
        "policy_id": policy.policy_id,
        "policy_digest": verdict.policy_digest,
        "policy_source": str(policy_path) if policy_path is not None else "builtin:zero-trust-default-deny",
        "org_scope": org_scope,
        "risk_level": risk_level,
        "precedence": PRECEDENCE_RULE,
        "verdict": verdict.verdict.value,
        "allowed": fail_closed_allowed,
        "engine_allowed": verdict.allowed,
        "exit_code": 0 if fail_closed_allowed else 1,
        "decisions": [d.to_dict() for d in verdict.decisions],
        "audit_trail": [a.to_dict() for a in verdict.audit_trail],
        "denied_reasons": list(verdict.denied_reasons),
        "remediation": _build_remediation(verdict, org_scope=org_scope),
    }


def format_policy_check(report: Mapping[str, Any]) -> str:
    """Format a concise human-readable summary for ``policy check``."""
    lines = [
        f"Policy Check: {'ALLOWED' if report['allowed'] else 'BLOCKED (FAIL-CLOSED)'} [{report['verdict']}]",
        f"  Pack:       {report['pack_id']}",
        f"  SHA-384:    {report['pack_sha384']}",
        f"  Policy:     {report['policy_id']} (precedence: {report['precedence']})",
        f"  Org Scope:  {report['org_scope']}",
        f"  Findings:   {len(report['decisions'])}",
    ]
    if report["denied_reasons"]:
        lines.extend(["  Denied Reasons:", *(f"    - {r}" for r in report["denied_reasons"])])
    if report["audit_trail"]:
        lines.extend(["  Audit Trail (fail-closed in check):", *(f"    - {e['capability']}: {e['reason']}" for e in report["audit_trail"])])
    return "\n".join(lines)


def format_policy_explanation(report: Mapping[str, Any]) -> str:
    """Format a detailed plain-English explanation for ``policy explain``."""
    lines = [
        f"Smartscript-Depot Policy Explanation ({report['schema_version']})",
        f"Checked (UTC): {report['checked_utc']}",
        f"Pack:          {report['pack_id']}",
        f"Source:        {report['source_path']}",
        f"Pack SHA-384:  {report['pack_sha384']}",
        f"Policy:        {report['policy_id']} ({report['policy_source']})",
        f"Org Scope:     {report['org_scope']}",
        f"Precedence:    {report['precedence']}",
        f"Verdict:       {report['verdict']} ({'ALLOWED' if report['allowed'] else 'FAIL-CLOSED'})",
        "",
        "Permissions & Rule Decisions:",
    ]
    if not report["decisions"]:
        lines.append("  (No capabilities or permissions detected in pack manifest.)")
    else:
        for dec in report["decisions"]:
            matched = ", ".join(dec["matched_rule_ids"]) if dec["matched_rule_ids"] else "default-deny (no rule matched)"
            finding = dec["finding"]
            lines.append(f"  - [{dec['action']}] {dec['capability']} (source={finding.get('source') or 'unknown'}, node={finding.get('node_path') or 'manifest'}, matched={matched})")
            lines.append(f"      Reason: {dec['reason']}")
    lines.extend(["", "Remediation:", *(f"  - {step}" for step in report["remediation"])])
    return "\n".join(lines)


def _emit_policy_error(error_code: str, message: str, *, as_json: bool) -> int:
    return emit_error(
        error_code,
        message,
        as_json=as_json,
        extra_fields={"schema_version": POLICY_SCHEMA_VERSION, "checked_utc": utc_now_iso(), "allowed": False, "verdict": PolicyAction.DENY.value},
        indent=2,
    )


def _handle_policy(args: argparse.Namespace) -> int:
    as_json = bool(args.json)
    try:
        report = evaluate_pack_policy(args.pack, policy_path=args.policy, org_scope=args.org, registry_roots=args.registry_root)
    except PolicyLoadError as exc:
        return _emit_policy_error("policy_error", str(exc), as_json=as_json)
    except EntryPointAirlockError as exc:
        return _emit_policy_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_policy_error("pack_not_found", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _emit_policy_error("pack_error", str(exc), as_json=as_json)
    formatter = format_policy_check if args.command == "check" else format_policy_explanation
    emit_json_or_text(report, as_json=as_json, plain_formatter=formatter)
    return (0 if report["allowed"] else 1) if args.command == "check" else 0


_COMMON_ARGS: tuple[ArgDef, ...] = (
    (("pack",), {"help": "Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path."}),
    (("--policy",), {"default": None, "help": "Path to a JSON capability policy file. Defaults to zero-trust default-deny."}),
    (("--org",), {"default": "*", "help": "Organization scope for policy rule matching (default: '*')."}),
)
_CLI_SPEC = CliSpec(
    prog="smartscript-depot-policy",
    description="Zero-trust fail-closed pack permission policy enforcer CLI.",
    handler=_handle_policy,
    subparsers=(
        SubparserSpec(name="check", help="Evaluate pack permissions against policy (exit 0 ONLY on ALLOW).", args=_COMMON_ARGS, add_registry_root=True, add_json=True),
        SubparserSpec(name="explain", help="Explain every permission, matched rule, SHA-384 digest, and remediation.", args=_COMMON_ARGS, add_registry_root=True, add_json=True),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone fail-closed pack permission policy CLI."""
    return _handle_policy(build_cli_parser(_CLI_SPEC).parse_args(None if argv is None else list(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
