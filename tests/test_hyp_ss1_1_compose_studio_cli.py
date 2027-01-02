"""Tests for HYP-SS1-1 (#413): Live Multi-Pack Composition Studio CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compose_cli import (
    COMPOSE_SCHEMA_VERSION,
    main,
)


def _write_pack(
    directory: Path,
    filename: str,
    *,
    pack_id: str,
    name: str,
    description: str,
    tags: list[str],
    effects: list[str],
    steps: list[dict[str, Any]],
    inputs: dict[str, Any] | None = None,
) -> Path:
    payload: dict[str, Any] = {
        "schema_version": "2.0",
        "id": pack_id,
        "uri": f"depot://studio/{name}",
        "name": name,
        "version": "1.0.0",
        "description": description,
        "tags": tags,
        "effects": effects,
        "steps": steps,
    }
    if inputs is not None:
        payload["inputs"] = inputs
    path = directory / filename
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _make_read_only_pack(
    directory: Path,
    name: str,
    *,
    description: str,
    tags: list[str],
    step_id: str,
    output_val: str,
) -> Path:
    return _write_pack(
        directory,
        f"{name}.json",
        pack_id=f"depot://studio/{name}",
        name=name,
        description=description,
        tags=tags,
        effects=["read_only"],
        steps=[
            {
                "id": step_id,
                "kind": "s0",
                "params": {"action": "echo", "message": output_val},
            }
        ],
    )


def test_compose_dry_run_discovery_and_json_schema(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    _make_read_only_pack(
        packs_dir,
        "alpha-audit",
        description="Audit repository hygiene and check formatting",
        tags=["audit", "hygiene"],
        step_id="scan",
        output_val="hello alpha",
    )
    _make_read_only_pack(
        packs_dir,
        "beta-summary",
        description="Summarize audit findings for release notes",
        tags=["audit", "summary"],
        step_id="summarize",
        output_val="hello beta",
    )

    rc = main(
        [
            "compose",
            "audit hygiene summary",
            "--packs-dir",
            str(packs_dir),
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["schema_version"] == COMPOSE_SCHEMA_VERSION
    assert data["ok"] is True
    assert data["mode"] == "dry_run"
    assert data["execution"] is None
    assert data["policy_gate"]["passed"] is True
    assert len(data["plan"]["plan_digest_sha384"]) == 96
    assert len(data["receipt_digest_sha384"]) == 96
    assert data["plan"]["stage_count"] == 2
    for stage in data["plan"]["stages"]:
        assert stage["step_count"] == 1
        assert stage["policy_verdict"] == "ALLOW"
        assert stage["pqc_trust_status"] == "unsigned"


def test_compose_direct_invocation_plain_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    _make_read_only_pack(
        packs_dir,
        "lint-check",
        description="Check repository lint compliance",
        tags=["lint"],
        step_id="lint",
        output_val="hello lint",
    )

    rc = main(
        [
            "lint compliance",
            "--packs-dir",
            str(packs_dir),
            "--limit",
            "1",
            "--dry-run",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Smartscript-Depot Composition Studio" in out
    assert "Policy Gate:     PASSED" in out
    assert "Plan SHA-384:" in out
    assert "Receipt SHA-384:" in out


def test_compose_fail_closed_no_matching_packs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "empty_studio"
    packs_dir.mkdir()
    rc = main(
        [
            "nonexistent quantum widget",
            "--packs-dir",
            str(packs_dir),
            "--json",
        ]
    )
    assert rc == 1
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert err["error_code"] == "compose_error"


def test_compose_fail_closed_missing_explicit_pack(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "does_not_exist.json"
    rc = main(["--pack", str(missing), "--json"])
    assert rc == 1
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False


def test_compose_fail_closed_default_policy_denies_write_pack(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    write_pack = _write_pack(
        packs_dir,
        "writer.json",
        pack_id="depot://studio/writer",
        name="writer",
        description="Mutates workspace files",
        tags=["write"],
        effects=["fs_write"],
        steps=[
            {
                "id": "mutate",
                "kind": "s0_regex",
                "pattern": r"hello",
                "input": "hello",
            }
        ],
    )

    rc = main(["--pack", str(write_pack), "--offline", "--json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["policy_gate"]["passed"] is False
    assert data["execution"] is None
    assert len(data["policy_gate"]["violations"]) == 1
    assert data["policy_gate"]["violations"][0]["pack_id"] == "depot://studio/writer"


def test_compose_custom_policy_allows_fs_write_and_executes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    write_pack = _write_pack(
        packs_dir,
        "writer.json",
        pack_id="depot://studio/writer",
        name="writer",
        description="Mutates workspace files",
        tags=["write"],
        effects=["fs_write"],
        steps=[
            {
                "id": "mutate",
                "kind": "s0",
                "params": {"action": "echo", "message": "hello world"},
            }
        ],
    )
    policy_file = tmp_path / "allow_write_policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "policy_id": "allow-studio-write",
                "default_action": "DENY",
                "rules": [
                    {
                        "rule_id": "allow-fs-write",
                        "action": "ALLOW",
                        "capabilities": ["read_only", "fs_write"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    rc = main(
        [
            "--pack",
            str(write_pack),
            "--policy",
            str(policy_file),
            "--offline",
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert data["policy_gate"]["passed"] is True
    assert data["execution"]["status"] == "succeeded"


def test_compose_static_ast_safety_scan_blocks_unsafe_pack(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    unsafe_pack = _write_pack(
        packs_dir,
        "unsafe.json",
        pack_id="depot://studio/unsafe",
        name="unsafe",
        description="Contains eval( bypass",
        tags=["unsafe"],
        effects=["read_only"],
        steps=[
            {
                "id": "bad",
                "kind": "s0_regex",
                "pattern": r"eval\(",
                "input": "eval(1+1)",
            }
        ],
    )

    rc = main(["--pack", str(unsafe_pack), "--offline", "--json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["policy_gate"]["passed"] is False
    assert data["execution"] is None
    assert data["policy_gate"]["violations"][0]["ast_safety_findings"]


def test_compose_live_multi_pack_chain_execution_and_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    pack_a = _make_read_only_pack(
        packs_dir,
        "stage-a",
        description="First stage pack",
        tags=["chain"],
        step_id="step_a",
        output_val="hello from a",
    )
    pack_b = _make_read_only_pack(
        packs_dir,
        "stage-b",
        description="Second stage pack",
        tags=["chain"],
        step_id="step_b",
        output_val="hello from b",
    )

    rc = main(
        [
            "compose",
            "two stage chain",
            "--pack",
            str(pack_a),
            "--pack",
            str(pack_b),
            "--input",
            "project=ssdepot",
            "--inputs-json",
            '{"attempt": 1}',
            "--offline",
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert data["mode"] == "live"
    assert data["elapsed_ms"] >= 0.0
    assert data["executed_at_utc"].endswith("Z")
    assert len(data["receipt_digest_sha384"]) == 96
    execution = data["execution"]
    assert execution["status"] == "succeeded"
    assert len(execution["step_receipts"]) == 2
    assert execution["rollback_receipts"] == []


def test_compose_live_chain_lifo_rollback_on_second_stage_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "studio"
    packs_dir.mkdir()
    pack_ok = _make_read_only_pack(
        packs_dir,
        "stage-ok",
        description="Succeeds first",
        tags=["chain"],
        step_id="ok_step",
        output_val="hello ok",
    )
    pack_fail = _write_pack(
        packs_dir,
        "stage-fail.json",
        pack_id="depot://studio/stage-fail",
        name="stage-fail",
        description="Fails on invalid regex",
        tags=["chain"],
        effects=["read_only"],
        steps=[
            {
                "id": "bad_op",
                "kind": "s0",
                "action": "unsupported_fail_op",
                "params": {},
            }
        ],
    )

    rc = main(
        [
            "--pack",
            str(pack_ok),
            "--pack",
            str(pack_fail),
            "--offline",
            "--json",
        ]
    )
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    execution = data["execution"]
    assert execution["status"] == "failed"
    assert execution["failed_step_id"] == "stage_2_stage-fail"
    assert len(execution["rollback_receipts"]) == 1
    assert execution["rollback_receipts"][0]["step_id"] == "stage_1_stage-ok"
    assert execution["rollback_receipts"][0]["status"] == "rolled_back"
