"""Standalone fail-closed pack permission policy enforcer CLI.

Pure Python 3.11+ stdlib CLI backed by ``CapabilityPolicyEngine``. Evaluates
declared and inferred filesystem, network, subprocess, and capability
permissions in SmartScript packs against a zero-trust policy using
``DENY > AUDIT > ALLOW`` precedence and default-deny semantics.

Subcommands:
    check <pack> [--policy <file>] [--org <org>] [--json] [--registry-root <ns=dir> ...]
    explain <pack> [--policy <file>] [--org <org>] [--json] [--registry-root <ns=dir> ...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    validate_entry_point_path,
)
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


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: UP017


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _build_registry(registry_roots: Sequence[str] | None = None) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def _airlock_and_resolve(target: str, registry: PackRegistry) -> Path:
    registry._airlock_uri_input(target)
    if not target.startswith("depot://"):
        validate_entry_point_path(target)
    resolved = registry.resolve_uri(target)
    registry._airlock_resolved_path(target, resolved)
    return resolved


def _merge_raw_manifests(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if value is not None:
            merged[key] = value
    return merged


def _resolve_raw_metadata(
    pack_path: Path,
    registry: PackRegistry,
    visited: set[Path] | None = None,
) -> dict[str, Any]:
    seen = visited if visited is not None else set()
    resolved_path = pack_path.resolve()
    if resolved_path in seen:
        return {}
    seen.add(resolved_path)

    raw = json.loads(resolved_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        msg = f"Expected JSON object in pack manifest: {resolved_path}"
        raise DagValidationError(msg)

    extends = raw.get("extends")
    parents: list[str] = []
    if isinstance(extends, str) and extends.strip():
        parents = [extends.strip()]
    elif isinstance(extends, list):
        parents = [str(item).strip() for item in extends if str(item).strip()]

    merged_parent: dict[str, Any] = {}
    for parent_ref in parents:
        parent_path = _airlock_and_resolve(parent_ref, registry)
        parent_raw = _resolve_raw_metadata(parent_path, registry, seen)
        merged_parent = _merge_raw_manifests(merged_parent, parent_raw)

    return _merge_raw_manifests(merged_parent, raw)


def _extract_effect_checker_findings(manifest: DagManifest) -> list[CapabilityFinding]:
    effect_result = check_manifest_effects(manifest)
    findings: list[CapabilityFinding] = []
    for eff in effect_result.inferred_effects:
        token = str(eff).strip()
        if token:
            findings.append(
                CapabilityFinding(
                    capability=token,
                    source="effect_checker_inferred",
                    node_path="manifest",
                    message="Inferred by static effect checker",
                )
            )
    for violation in effect_result.violations:
        for esc in getattr(violation, "escalated_effects", ()):
            token = str(esc).strip()
            if token:
                findings.append(
                    CapabilityFinding(
                        capability=token,
                        source="effect_checker_violation",
                        node_path=str(getattr(violation, "node_path", "manifest")),
                        message=str(getattr(violation, "message", "")),
                    )
                )
    return findings


def _build_remediation(
    verdict: CapabilityPolicyVerdict,
    *,
    org_scope: str,
) -> list[str]:
    steps: list[str] = []
    if verdict.verdict == PolicyAction.ALLOW:
        return ["No remediation required; all pack permissions are explicitly allowed by policy."]

    unmatched_caps: list[str] = []
    explicit_denied_caps: list[str] = []
    audited_caps: list[str] = []

    for decision in verdict.decisions:
        if decision.action == PolicyAction.DENY:
            if not decision.matched_rule_ids:
                unmatched_caps.append(decision.capability)
            else:
                explicit_denied_caps.append(decision.capability)
        elif decision.action == PolicyAction.AUDIT:
            audited_caps.append(decision.capability)

    if unmatched_caps:
        caps_csv = ", ".join(dict.fromkeys(unmatched_caps))
        steps.append(
            f"Default-deny blocked unmatched capability(ies): {caps_csv}. "
            f"Add an explicit ALLOW rule for pack '{verdict.pack_id}' (org '{org_scope}') "
            "or remove the steps requiring these capabilities."
        )
    if explicit_denied_caps:
        caps_csv = ", ".join(dict.fromkeys(explicit_denied_caps))
        steps.append(
            f"Explicit DENY rule(s) blocked capability(ies): {caps_csv}. "
            "DENY always overrides AUDIT and ALLOW; remove the prohibited capability from the pack "
            "or update the governing DENY rule with security approval."
        )
    if audited_caps:
        caps_csv = ", ".join(dict.fromkeys(audited_caps))
        steps.append(
            f"AUDIT verdict is fail-closed in `check` mode for capability(ies): {caps_csv}. "
            "Review the audit trail and promote the rule to ALLOW if this pack is approved to run."
        )

    if not steps:
        steps.append("Inspect the policy verdict and pack manifest permissions before retrying.")
    return steps


def evaluate_pack_policy(
    target: str,
    *,
    policy_path: str | Path | None = None,
    org_scope: str = "*",
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Resolve *target* without executing it and evaluate its permissions against policy."""
    policy = (
        load_capability_policy(policy_path)
        if policy_path is not None
        else DEFAULT_ZERO_TRUST_POLICY
    )
    registry = _build_registry(registry_roots=registry_roots)
    pack_path = _airlock_and_resolve(target, registry)

    raw_bytes = pack_path.read_bytes()
    pack_sha384 = hashlib.sha384(raw_bytes).hexdigest()

    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            parent_path = _airlock_and_resolve(ref, registry)
            parent_manifest = load_manifest_from_file(parent_path)
            registry._airlock_manifest_refs(parent_manifest, pack_root=parent_path.parent)
            return parent_manifest

        manifest = resolve_manifest_inheritance(manifest, _load_parent)

    merged_raw = _resolve_raw_metadata(pack_path, registry)
    pack_id = str(
        merged_raw.get("uri")
        or (target.split("#", 1)[0] if target.startswith("depot://") else "")
        or manifest.name
        or pack_path.stem
    )
    risk_level = str(merged_raw.get("risk_level") or "*")

    extra_findings = _extract_effect_checker_findings(manifest)
    verdict = evaluate_manifest_permissions(
        merged_raw,
        policy,
        pack_id=pack_id,
        org_scope=org_scope,
        risk_level=risk_level,
        extra_findings=extra_findings,
    )

    fail_closed_allowed = verdict.verdict == PolicyAction.ALLOW
    remediation = _build_remediation(verdict, org_scope=org_scope)

    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "checked_utc": _utc_now_iso(),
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
        "remediation": remediation,
    }


def format_policy_check(report: Mapping[str, Any]) -> str:
    """Format a concise human-readable summary for ``policy check``."""
    status_label = "ALLOWED" if report["allowed"] else "BLOCKED (FAIL-CLOSED)"
    lines = [
        f"Policy Check: {status_label} [{report['verdict']}]",
        f"  Pack:       {report['pack_id']}",
        f"  SHA-384:    {report['pack_sha384']}",
        f"  Policy:     {report['policy_id']} (precedence: {report['precedence']})",
        f"  Org Scope:  {report['org_scope']}",
        f"  Findings:   {len(report['decisions'])}",
    ]
    if report["denied_reasons"]:
        lines.append("  Denied Reasons:")
        for reason in report["denied_reasons"]:
            lines.append(f"    - {reason}")
    if report["audit_trail"]:
        lines.append("  Audit Trail (fail-closed in check):")
        for entry in report["audit_trail"]:
            lines.append(f"    - {entry['capability']}: {entry['reason']}")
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
    decisions = report["decisions"]
    if not decisions:
        lines.append("  (No capabilities or permissions detected in pack manifest.)")
    else:
        for dec in decisions:
            matched = ", ".join(dec["matched_rule_ids"]) if dec["matched_rule_ids"] else "default-deny (no rule matched)"
            finding = dec["finding"]
            source = finding.get("source") or "unknown"
            node_path = finding.get("node_path") or "manifest"
            lines.append(
                f"  - [{dec['action']}] {dec['capability']} "
                f"(source={source}, node={node_path}, matched={matched})"
            )
            lines.append(f"      Reason: {dec['reason']}")

    lines.append("")
    lines.append("Remediation:")
    for step in report["remediation"]:
        lines.append(f"  - {step}")

    return "\n".join(lines)


def _add_common_flags(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "pack",
        help="Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path.",
    )
    subparser.add_argument(
        "--policy",
        default=None,
        help="Path to a JSON capability policy file. Defaults to zero-trust default-deny.",
    )
    subparser.add_argument(
        "--org",
        default="*",
        help="Organization scope for policy rule matching (default: '*').",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON output.",
    )
    subparser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-policy",
        description="Zero-trust fail-closed pack permission policy enforcer CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Evaluate pack permissions against policy (exit 0 ONLY on ALLOW).",
    )
    _add_common_flags(check_parser)

    explain_parser = subparsers.add_parser(
        "explain",
        help="Explain every permission, matched rule, SHA-384 digest, and remediation.",
    )
    _add_common_flags(explain_parser)

    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {
            "schema_version": POLICY_SCHEMA_VERSION,
            "checked_utc": _utc_now_iso(),
            "ok": False,
            "allowed": False,
            "verdict": PolicyAction.DENY.value,
            "error_code": error_code,
            "error": message,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone fail-closed pack permission policy CLI."""
    parser = _build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    as_json = bool(args.json)

    try:
        report = evaluate_pack_policy(
            args.pack,
            policy_path=args.policy,
            org_scope=args.org,
            registry_roots=args.registry_root,
        )
    except PolicyLoadError as exc:
        return _emit_error("policy_error", str(exc), as_json=as_json)
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _emit_error("pack_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    elif args.command == "check":
        print(format_policy_check(report))
    else:
        print(format_policy_explanation(report))

    if args.command == "check":
        return 0 if report["allowed"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
