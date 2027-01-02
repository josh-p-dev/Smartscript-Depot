"""Tests for BH-SS5-3 (#392): Live Fail-Closed Pack Permission Policy Enforcer CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.policy_cli import (
    POLICY_SCHEMA_VERSION,
    PRECEDENCE_RULE,
    evaluate_pack_policy,
    main,
)
from smartscript_depot.security.capability_policy_engine import (
    CapabilityPolicy,
    PolicyAction,
    PolicyLoadError,
    extract_manifest_permission_findings,
    load_capability_policy,
    load_capability_policy_from_dict,
)


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _sample_pack(
    *,
    name: str = "demo_pack",
    capabilities: list[str] | None = None,
    steps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2",
        "name": name,
        "version": "1.0.0",
        "steps": steps
        if steps is not None
        else [
            {
                "id": "fetch",
                "kind": "http",
                "params": {"url": "https://example.invalid/api"},
            }
        ],
    }
    if capabilities is not None:
        manifest["capabilities"] = capabilities
    return manifest


def test_load_capability_policy_valid_and_invalid(tmp_path: Path) -> None:
    policy_file = _write_json(
        tmp_path / "policy.json",
        {
            "policy_id": "corp-zero-trust",
            "default_action": "DENY",
            "rules": [
                {
                    "rule_id": "allow-ro",
                    "action": "ALLOW",
                    "capabilities": ["read_only"],
                    "org_scopes": ["acme"],
                    "reason": "Allow read-only for acme",
                }
            ],
        },
    )
    policy = load_capability_policy(policy_file)
    assert isinstance(policy, CapabilityPolicy)
    assert policy.policy_id == "corp-zero-trust"
    assert policy.default_action == PolicyAction.DENY
    assert len(policy.rules) == 1
    assert policy.rules[0].rule_id == "allow-ro"

    with pytest.raises(PolicyLoadError, match="not found"):
        load_capability_policy(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="Malformed JSON"):
        load_capability_policy(bad_json)

    with pytest.raises(PolicyLoadError, match="Invalid action"):
        load_capability_policy_from_dict(
            {
                "policy_id": "bad-action",
                "rules": [{"rule_id": "r1", "action": "MAYBE", "capabilities": ["net"]}],
            }
        )


def test_extract_manifest_permission_findings_fs_net_subprocess() -> None:
    manifest = {
        "name": "multi_cap",
        "permissions": {"fs": ["write"], "network": ["outbound"]},
        "steps": [
            {"id": "run_cmd", "kind": "shell", "params": {"command": "echo hi"}},
            {"id": "save", "kind": "fs_write", "params": {"output_path": "out.txt"}},
            {"id": "call", "kind": "http", "params": {"url": "https://example.invalid"}},
        ],
    }
    findings = extract_manifest_permission_findings(manifest)
    caps = {f.capability for f in findings}
    assert "fs:write" in caps
    assert "net:outbound" in caps
    assert "process" in caps
    assert "fs_write" in caps
    assert "net" in caps


def test_cli_check_default_deny_blocks_without_policy(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(tmp_path / "net_pack.json", _sample_pack())
    rc = main(["check", str(pack_path), "--json"])
    assert rc == 1

    out = json.loads(capsys.readouterr().out)
    assert out["schema_version"] == POLICY_SCHEMA_VERSION
    assert out["verdict"] == "DENY"
    assert out["allowed"] is False
    assert out["precedence"] == PRECEDENCE_RULE
    assert out["pack_sha384"] == hashlib.sha384(pack_path.read_bytes()).hexdigest()
    assert out["checked_utc"].endswith("Z")


def test_cli_check_allows_only_when_explicitly_allowed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "ro_pack.json",
        _sample_pack(
            name="ro_pack",
            capabilities=["read_only"],
            steps=[{"id": "s1", "kind": "read_file", "params": {"input_path": "in.txt"}}],
        ),
    )
    policy_path = _write_json(
        tmp_path / "allow_ro.json",
        {
            "policy_id": "allow-ro-policy",
            "default_action": "DENY",
            "rules": [
                {
                    "rule_id": "allow-read-only",
                    "action": "ALLOW",
                    "capabilities": ["read_only"],
                    "org_scopes": ["acme"],
                    "reason": "Read-only allowed for acme",
                }
            ],
        },
    )

    rc_ok = main(["check", str(pack_path), "--policy", str(policy_path), "--org", "acme", "--json"])
    assert rc_ok == 0
    payload_ok = json.loads(capsys.readouterr().out)
    assert payload_ok["verdict"] == "ALLOW"
    assert payload_ok["allowed"] is True

    # Different org does not match -> default-deny
    rc_wrong_org = main(["check", str(pack_path), "--policy", str(policy_path), "--org", "other"])
    assert rc_wrong_org == 1
    assert "BLOCKED" in capsys.readouterr().out


def test_cli_check_audit_is_fail_closed_and_deny_overrides_allow(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(tmp_path / "net_pack.json", _sample_pack(name="net_pack"))
    audit_policy = _write_json(
        tmp_path / "audit.json",
        {
            "policy_id": "audit-net",
            "rules": [
                {"rule_id": "audit-net-rule", "action": "AUDIT", "capabilities": ["net"]},
                {"rule_id": "allow-ro-rule", "action": "ALLOW", "capabilities": ["read_only"]},
            ],
        },
    )
    rc_audit = main(["check", str(pack_path), "--policy", str(audit_policy), "--json"])
    assert rc_audit == 1
    audit_out = json.loads(capsys.readouterr().out)
    assert audit_out["verdict"] == "AUDIT"
    assert audit_out["allowed"] is False

    deny_overrides_policy = _write_json(
        tmp_path / "deny_override.json",
        {
            "policy_id": "deny-wins",
            "rules": [
                {"rule_id": "allow-all", "action": "ALLOW", "capabilities": ["*"]},
                {"rule_id": "audit-net", "action": "AUDIT", "capabilities": ["net"]},
                {"rule_id": "deny-net", "action": "DENY", "capabilities": ["net"], "reason": "No outbound net"},
            ],
        },
    )
    rc_deny = main(["check", str(pack_path), "--policy", str(deny_overrides_policy), "--json"])
    assert rc_deny == 1
    deny_out = json.loads(capsys.readouterr().out)
    assert deny_out["verdict"] == "DENY"
    assert deny_out["allowed"] is False
    assert any("No outbound net" in r for r in deny_out["denied_reasons"])


def test_cli_explain_plain_english_and_json_with_registry_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ns_dir = tmp_path / "custom_ns"
    pack_path = _write_json(ns_dir / "fetcher.json", _sample_pack(name="fetcher"))
    expected_sha384 = hashlib.sha384(pack_path.read_bytes()).hexdigest()

    rc_text = main(
        [
            "explain",
            "depot://custom/fetcher",
            "--registry-root",
            f"custom={ns_dir}",
            "--org",
            "acme",
        ]
    )
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "DENY > AUDIT > ALLOW" in text_out
    assert expected_sha384 in text_out
    assert "default-deny" in text_out
    assert "Remediation:" in text_out

    rc_json = main(
        [
            "explain",
            "depot://custom/fetcher",
            "--registry-root",
            f"custom={ns_dir}",
            "--org",
            "acme",
            "--json",
        ]
    )
    assert rc_json == 0
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["schema_version"] == POLICY_SCHEMA_VERSION
    assert json_out["pack_sha384"] == expected_sha384
    assert json_out["verdict"] == "DENY"
    assert json_out["remediation"]


def test_cli_fails_closed_on_missing_policy_or_unreadable_pack(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(tmp_path / "ok.json", _sample_pack())

    rc_missing_policy = main(["check", str(pack_path), "--policy", str(tmp_path / "nope.json"), "--json"])
    assert rc_missing_policy == 1
    err_policy = json.loads(capsys.readouterr().err)
    assert err_policy["error_code"] == "policy_error"
    assert err_policy["allowed"] is False

    rc_missing_pack = main(["check", str(tmp_path / "missing_pack.json"), "--json"])
    assert rc_missing_pack == 1
    err_pack = json.loads(capsys.readouterr().err)
    assert err_pack["allowed"] is False


def test_evaluate_pack_policy_returns_utc_timestamp(tmp_path: Path) -> None:
    pack_path = _write_json(tmp_path / "p.json", _sample_pack())
    report = evaluate_pack_policy(str(pack_path))
    assert report["schema_version"] == POLICY_SCHEMA_VERSION
    assert report["checked_utc"].endswith("Z")
