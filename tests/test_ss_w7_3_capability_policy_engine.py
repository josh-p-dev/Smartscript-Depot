"""Behavioral, adversarial, and architectural-guard tests for SS-W7-3 #174."""

from __future__ import annotations

import ast
from pathlib import Path

from smartscript_depot.security import (
    CapabilityFinding,
    CapabilityPolicy,
    CapabilityPolicyEngine,
    CapabilityPolicyRule,
    PolicyAction,
    evaluate_capability_policy,
)
from smartscript_depot.verification.effect_checker import check_manifest_effects
from smartscript_depot.verification.sandbox_capability_analyzer import (
    analyze_python_source,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"


def test_undeclared_unmatched_capability_fails_closed() -> None:
    policy = CapabilityPolicy(
        policy_id="zero-trust-default",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-read-only",
                action=PolicyAction.ALLOW,
                capabilities=("read_only",),
                reason="Read-only operations are permitted",
            ),
        ),
    )
    verdict = evaluate_capability_policy(["read_only", "process"], policy, pack_id="pack.alpha")
    assert verdict.verdict == PolicyAction.DENY
    assert verdict.verdict.value == "DENY"
    assert verdict.allowed is False
    assert verdict.pack_id == "pack.alpha"
    assert verdict.policy_digest == policy.digest
    assert len(verdict.denied_reasons) == 1
    assert "process" in verdict.denied_reasons[0]


def test_empty_policy_fails_closed_for_any_capability() -> None:
    policy = CapabilityPolicy(policy_id="empty-deny-all", rules=())
    verdict = CapabilityPolicyEngine(policy).evaluate("net", pack_id="pack.unknown")
    assert verdict.verdict == PolicyAction.DENY
    assert verdict.allowed is False
    assert len(verdict.decisions) == 1
    assert verdict.decisions[0].matched_rule_ids == ()


def test_audit_records_trail_without_blocking() -> None:
    policy = CapabilityPolicy(
        policy_id="audit-net",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-ro",
                action=PolicyAction.ALLOW,
                capabilities=("read_only",),
            ),
            CapabilityPolicyRule(
                rule_id="audit-net-calls",
                action=PolicyAction.AUDIT,
                capabilities=("net",),
                reason="Audit outbound network calls",
            ),
        ),
    )
    verdict = evaluate_capability_policy(
        ["read_only", "net"],
        policy,
        pack_id="acme.net.fetcher",
        org_scope="org:acme",
        risk_level="medium",
    )
    assert verdict.verdict == PolicyAction.AUDIT
    assert verdict.verdict.value == "AUDIT"
    assert verdict.allowed is True
    assert len(verdict.audit_trail) == 1
    entry = verdict.audit_trail[0]
    assert entry.capability == "net"
    assert entry.rule_ids == ("audit-net-calls",)
    assert entry.pack_id == "acme.net.fetcher"
    assert entry.org_scope == "org:acme"
    assert entry.risk_level == "medium"
    assert verdict.denied_reasons == ()


def test_explicit_allow_passes() -> None:
    policy = CapabilityPolicy(
        policy_id="explicit-allow",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-fs-wildcard",
                action=PolicyAction.ALLOW,
                capabilities=("read_only", "fs_*"),
                reason="Allow read-only and filesystem capabilities",
            ),
        ),
    )
    verdict = evaluate_capability_policy(["read_only", "fs_write"], policy, pack_id="core.writer")
    assert verdict.verdict == PolicyAction.ALLOW
    assert verdict.verdict.value == "ALLOW"
    assert verdict.allowed is True
    assert verdict.audit_trail == ()
    assert verdict.denied_reasons == ()


def test_precedence_deny_overrides_allow_and_audit() -> None:
    policy = CapabilityPolicy(
        policy_id="precedence-deny",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-all",
                action=PolicyAction.ALLOW,
                capabilities=("*",),
            ),
            CapabilityPolicyRule(
                rule_id="audit-process",
                action=PolicyAction.AUDIT,
                capabilities=("process",),
                reason="Audit process execution",
            ),
            CapabilityPolicyRule(
                rule_id="deny-process",
                action=PolicyAction.DENY,
                capabilities=("process",),
                reason="Process execution is strictly forbidden",
            ),
        ),
    )
    verdict = evaluate_capability_policy("process", policy, pack_id="pack.exec")
    assert verdict.verdict == PolicyAction.DENY
    assert verdict.allowed is False
    assert verdict.decisions[0].matched_rule_ids == ("deny-process",)
    assert "strictly forbidden" in verdict.denied_reasons[0]


def test_precedence_audit_overrides_allow() -> None:
    policy = CapabilityPolicy(
        policy_id="precedence-audit",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-all",
                action=PolicyAction.ALLOW,
                capabilities=("*",),
            ),
            CapabilityPolicyRule(
                rule_id="audit-fs",
                action=PolicyAction.AUDIT,
                capabilities=("fs_*",),
                reason="Audit all filesystem mutations",
            ),
        ),
    )
    verdict = evaluate_capability_policy(["read_only", "fs_write"], policy, pack_id="pack.fs")
    assert verdict.verdict == PolicyAction.AUDIT
    assert verdict.allowed is True
    assert len(verdict.audit_trail) == 1
    assert verdict.audit_trail[0].capability == "fs_write"


def test_pack_org_and_risk_scoping() -> None:
    policy = CapabilityPolicy(
        policy_id="scoped-policy",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-trusted-low-risk-net",
                action=PolicyAction.ALLOW,
                capabilities=("net",),
                pack_patterns=("trusted.*",),
                org_scopes=("org:platform",),
                risk_levels=("low", "medium"),
                reason="Trusted platform packs may access network at low/medium risk",
            ),
        ),
    )
    ok_verdict = evaluate_capability_policy(
        "net",
        policy,
        pack_id="trusted.sync",
        org_scope="org:platform",
        risk_level="low",
    )
    assert ok_verdict.verdict == PolicyAction.ALLOW
    assert ok_verdict.allowed is True

    wrong_pack = evaluate_capability_policy(
        "net",
        policy,
        pack_id="untrusted.sync",
        org_scope="org:platform",
        risk_level="low",
    )
    assert wrong_pack.verdict == PolicyAction.DENY
    assert wrong_pack.allowed is False

    wrong_org = evaluate_capability_policy(
        "net",
        policy,
        pack_id="trusted.sync",
        org_scope="org:external",
        risk_level="low",
    )
    assert wrong_org.verdict == PolicyAction.DENY
    assert wrong_org.allowed is False

    wrong_risk = evaluate_capability_policy(
        "net",
        policy,
        pack_id="trusted.sync",
        org_scope="org:platform",
        risk_level="critical",
    )
    assert wrong_risk.verdict == PolicyAction.DENY
    assert wrong_risk.allowed is False


def test_policy_serialization_and_deterministic_digest() -> None:
    policy = CapabilityPolicy(
        policy_id="ser-test",
        rules=(
            CapabilityPolicyRule(
                rule_id="r1",
                action=PolicyAction.ALLOW,
                capabilities=("read_only",),
                pack_patterns=("core.*",),
                org_scopes=("*",),
                risk_levels=("low",),
                reason="baseline",
            ),
        ),
    )
    roundtrip = CapabilityPolicy.from_dict(policy.to_dict())
    assert roundtrip == policy
    assert roundtrip.digest == policy.digest
    assert len(policy.digest) == 64


def test_e2e_sandbox_ast_findings_subprocess_net_fs() -> None:
    policy = CapabilityPolicy(
        policy_id="e2e-sandbox-policy",
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-ro",
                action=PolicyAction.ALLOW,
                capabilities=("read_only",),
            ),
            CapabilityPolicyRule(
                rule_id="audit-net",
                action=PolicyAction.AUDIT,
                capabilities=("net",),
                reason="Audit network imports",
            ),
            CapabilityPolicyRule(
                rule_id="allow-fs-write",
                action=PolicyAction.ALLOW,
                capabilities=("fs_write",),
            ),
            CapabilityPolicyRule(
                rule_id="deny-process",
                action=PolicyAction.DENY,
                capabilities=("process",),
                reason="Subprocess forbidden",
            ),
        ),
    )

    proc_ast = analyze_python_source("import subprocess\nsubprocess.run(['echo', 'hi'])\n", declared_effects=["process"])
    proc_verdict = evaluate_capability_policy(proc_ast, policy, pack_id="pack.proc")
    assert proc_verdict.verdict == PolicyAction.DENY
    assert proc_verdict.allowed is False

    net_ast = analyze_python_source("import urllib.request\n", declared_effects=["net"])
    net_verdict = evaluate_capability_policy(net_ast, policy, pack_id="pack.net")
    assert net_verdict.verdict == PolicyAction.AUDIT
    assert net_verdict.allowed is True
    assert len(net_verdict.audit_trail) == 1

    fs_ast = analyze_python_source("open('out.txt', 'w').write('x')\n", declared_effects=["fs_write"])
    fs_verdict = evaluate_capability_policy(fs_ast, policy, pack_id="pack.fs")
    assert fs_verdict.verdict == PolicyAction.ALLOW
    assert fs_verdict.allowed is True


def test_e2e_effect_checker_policy_deny_and_audit_and_backwards_compat() -> None:
    manifest_net = {
        "id": "pack.http.client",
        "effects": ["read_only", "net"],
        "steps": [
            {"id": "fetch", "kind": "http", "params": {"url": "https://example.com"}},
        ],
    }

    # Backwards compatibility: no policy_verdict key when capability_policy is omitted
    plain_result = check_manifest_effects(manifest_net)
    assert plain_result.ok is True
    assert plain_result.policy_verdict is None
    assert "policy_verdict" not in plain_result.to_dict()

    # AUDIT verdict: records audit_trail without blocking
    audit_policy = CapabilityPolicy(
        policy_id="audit-http",
        rules=(
            CapabilityPolicyRule(rule_id="allow-ro", action=PolicyAction.ALLOW, capabilities=("read_only",)),
            CapabilityPolicyRule(
                rule_id="audit-net",
                action=PolicyAction.AUDIT,
                capabilities=("net",),
                reason="Audit outbound HTTP",
            ),
        ),
    )
    audit_result = check_manifest_effects(
        manifest_net,
        capability_policy=audit_policy,
        org_scope="org:sec",
        risk_level="medium",
    )
    assert audit_result.ok is True
    assert audit_result.policy_verdict is not None
    assert audit_result.policy_verdict.verdict == PolicyAction.AUDIT
    assert len(audit_result.policy_verdict.audit_trail) == 1
    assert "policy_verdict" in audit_result.to_dict()

    # DENY verdict: appends CAPABILITY_POLICY_DENIED and sets ok=False
    deny_policy = CapabilityPolicy(
        policy_id="deny-net",
        rules=(
            CapabilityPolicyRule(rule_id="allow-ro", action=PolicyAction.ALLOW, capabilities=("read_only",)),
        ),
    )
    deny_result = check_manifest_effects(
        manifest_net,
        capability_policy=deny_policy,
        source_code="import subprocess\nsubprocess.run(['ls'])\n",
    )
    assert deny_result.ok is False
    assert deny_result.policy_verdict is not None
    assert deny_result.policy_verdict.verdict == PolicyAction.DENY
    assert any(v.code == "CAPABILITY_POLICY_DENIED" for v in deny_result.violations)


def test_empty_capability_finding_fails_closed() -> None:
    policy = CapabilityPolicy(
        policy_id="allow-star",
        rules=(CapabilityPolicyRule(rule_id="allow-all", action=PolicyAction.ALLOW, capabilities=("*",)),),
    )
    verdict = evaluate_capability_policy([CapabilityFinding(capability="")], policy)
    assert verdict.verdict == PolicyAction.DENY
    assert verdict.allowed is False


def test_guard_do_router_loc_ceiling() -> None:
    """Mandatory Architectural Guard: do_router.py must remain <= 250 LOC."""
    do_router_path = SRC_ROOT / "meta" / "do_router.py"
    assert do_router_path.is_file(), f"Missing {do_router_path}"
    line_count = len(do_router_path.read_text(encoding="utf-8").splitlines())
    assert line_count <= 250, f"do_router.py exceeded 250 LOC ceiling: {line_count} lines"


def test_guard_zero_fractalpus_imports_in_src() -> None:
    """Mandatory Architectural Guard: 0 fractalpus imports anywhere inside src/smartscript_depot/."""
    offending: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                        offending.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "fractalpus" or mod.startswith("fractalpus."):
                    offending.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}:{mod}")
    assert offending == [], f"Forbidden fractalpus imports found: {offending}"
