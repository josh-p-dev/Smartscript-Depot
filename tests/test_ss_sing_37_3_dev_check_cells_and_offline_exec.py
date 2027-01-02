"""Behavioral and adversarial tests for SS-SING-37-3 (#598): _dev_check_cells & --offline-exec."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import dev_check_cli
from smartscript_depot.bridge._dev_check_cells import (
    plan_probe,
    schema_probe,
    trust_probe,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
BRIDGE_DIR = SRC_DIR / "smartscript_depot" / "bridge"
DEV_CHECK_CLI_PATH = BRIDGE_DIR / "dev_check_cli.py"
CELLS_DIR = BRIDGE_DIR / "_dev_check_cells"

_BASE_CHECK_IDS = (
    "manifest_schema",
    "bucket_a_hygiene",
    "pqc_trust",
    "dry_run_plan",
)
_EXPECTED_CHECK_KEYS = {
    "id",
    "title",
    "status",
    "message",
    "fix_hint",
    "elapsed_ms",
    "sha384",
    "evidence",
}
_EXPECTED_RECEIPT_KEYS = {
    "schema_version",
    "checked_utc",
    "target",
    "manifest_path",
    "passed",
    "overall_status",
    "elapsed_ms",
    "sha384",
    "summary",
    "checks",
}


def _make_manifest(
    pack_id: str,
    *,
    steps: list[dict[str, Any]] | None = None,
    expr: dict[str, Any] | None = None,
    uses: list[str] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": "Offline Exec Test Pack",
        "version": "0.1.0",
        "steps": steps if steps is not None else [],
    }
    if expr is not None:
        data["expr"] = expr
    if uses is not None:
        data["uses"] = uses
    return data


def _write_pack(tmp_path: Path, folder: str, manifest: dict[str, Any]) -> Path:
    pack_dir = tmp_path / folder
    pack_dir.mkdir()
    (pack_dir / "pack.smartscript.json").write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    return pack_dir


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    return env


def test_dev_check_cli_loc_ceiling_and_cell_delegation() -> None:
    lines = DEV_CHECK_CLI_PATH.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 450, f"dev_check_cli.py exceeded 450 LOC: {len(lines)}"

    expected_cells = {"__init__.py", "schema_probe.py", "trust_probe.py", "plan_probe.py"}
    actual_cells = {p.name for p in CELLS_DIR.glob("*.py")}
    assert expected_cells.issubset(actual_cells)

    assert callable(schema_probe.check_manifest_schema)
    assert callable(schema_probe.check_bucket_a_hygiene)
    assert callable(trust_probe.check_pqc_trust)
    assert callable(plan_probe.check_dry_run_plan)
    assert callable(plan_probe.check_offline_exec)

    cli_source = DEV_CHECK_CLI_PATH.read_text(encoding="utf-8")
    assert "smartscript_depot.bridge._dev_check_cells" in cli_source
    assert "smartscript_depot.bridge._cli_shared" in cli_source

    for py_file in (DEV_CHECK_CLI_PATH, *CELLS_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "fractalpus" not in alias.name, py_file.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert "fractalpus" not in node.module, py_file.name


def test_default_four_probe_receipt_shape_unchanged(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = _write_pack(
        tmp_path,
        "compat_pack",
        _make_manifest(
            "demo/compat",
            steps=[
                {"id": "echo_step", "kind": "det", "params": {"action": "echo"}},
                {
                    "id": "hash_step",
                    "kind": "det",
                    "depends_on": ["echo_step"],
                    "params": {"action": "hash_check"},
                },
            ],
        ),
    )

    rc = dev_check_cli.main(["dev-check", str(pack_dir), "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert set(receipt.keys()) == _EXPECTED_RECEIPT_KEYS
    assert receipt["summary"]["total"] == 4
    assert [c["id"] for c in receipt["checks"]] == list(_BASE_CHECK_IDS)
    for check in receipt["checks"]:
        assert set(check.keys()) == _EXPECTED_CHECK_KEYS


def test_offline_exec_valid_pack_passes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = _write_pack(
        tmp_path,
        "valid_offline",
        _make_manifest(
            "demo/valid-offline",
            steps=[
                {"id": "step_echo", "kind": "det", "params": {"action": "echo"}},
                {
                    "id": "step_hash",
                    "kind": "det",
                    "depends_on": ["step_echo"],
                    "params": {"action": "hash_check"},
                },
            ],
        ),
    )

    rc = dev_check_cli.main([str(pack_dir), "--offline-exec", "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["passed"] is True
    assert receipt["summary"]["total"] == 5
    assert [c["id"] for c in receipt["checks"]] == [*_BASE_CHECK_IDS, "offline_exec"]

    offline_check = receipt["checks"][-1]
    assert offline_check["id"] == "offline_exec"
    assert offline_check["status"] == "pass"
    assert offline_check["fix_hint"] == ""
    assert offline_check["evidence"]["ok"] is True
    assert offline_check["evidence"]["offline"] is True
    assert offline_check["evidence"]["exec_status"] == "ok"
    assert offline_check["evidence"]["unresolved_refs"] == []
    assert len(offline_check["sha384"]) == 96

    second = dev_check_cli.run_dev_check(pack_dir, offline_exec=True)
    second_offline = next(c for c in second["checks"] if c["id"] == "offline_exec")
    assert offline_check["sha384"] == second_offline["sha384"]


def test_offline_exec_adversarial_unresolved_ref_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = _write_pack(
        tmp_path,
        "unresolved_ref_pack",
        _make_manifest(
            "demo/unresolved-ref",
            expr={"op": "compose", "ref": "nonexistent/missing_step"},
        ),
    )

    # Static 4-probe dev-check passes JSON/schema/dry-run validation (only unsigned warn).
    rc_static = dev_check_cli.main([str(pack_dir), "--json"])
    assert rc_static == 0
    static_receipt = json.loads(capsys.readouterr().out)
    static_by_id = {c["id"]: c for c in static_receipt["checks"]}
    assert static_by_id["manifest_schema"]["status"] == "pass"
    assert static_by_id["dry_run_plan"]["status"] == "pass"
    assert "offline_exec" not in static_by_id

    # Enabling --offline-exec catches UNRESOLVED_REF and fails closed with exit code 1.
    rc_offline = dev_check_cli.main([str(pack_dir), "--offline-exec", "--json"])
    assert rc_offline == 1
    offline_receipt = json.loads(capsys.readouterr().out)
    assert offline_receipt["passed"] is False
    assert offline_receipt["overall_status"] == "fail"
    assert offline_receipt["summary"]["total"] == 5

    offline_check = next(c for c in offline_receipt["checks"] if c["id"] == "offline_exec")
    assert offline_check["status"] == "fail"
    assert offline_check["evidence"]["ok"] is False
    assert offline_check["evidence"]["error_code"] == "UNRESOLVED_REF"
    assert "UNRESOLVED_REF" in offline_check["message"]
    assert offline_check["evidence"]["unresolved_refs"]
    assert "nonexistent/missing_step" in " ".join(offline_check["evidence"]["unresolved_refs"])
    assert offline_check["fix_hint"].strip() != ""


def test_offline_exec_adversarial_missing_call_and_uses_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    call_dir = _write_pack(
        tmp_path,
        "missing_call",
        _make_manifest(
            "demo/missing-call",
            steps=[{"id": "invoke_missing", "kind": "call", "ref": "nonexistent/missing_pack"}],
        ),
    )
    rc_call = dev_check_cli.main([str(call_dir), "--offline-exec", "--json"])
    assert rc_call == 1
    call_receipt = json.loads(capsys.readouterr().out)
    call_probe = next(c for c in call_receipt["checks"] if c["id"] == "offline_exec")
    assert call_probe["status"] == "fail"
    assert call_probe["evidence"]["ok"] is False
    assert call_probe["evidence"]["error_code"] == "PackNotFoundError"
    assert "nonexistent/missing_pack" in call_probe["message"]

    uses_dir = _write_pack(
        tmp_path,
        "missing_uses",
        _make_manifest(
            "demo/missing-uses",
            uses=["nonexistent/missing_dep"],
        ),
    )
    rc_uses = dev_check_cli.main([str(uses_dir), "--offline-exec", "--json"])
    assert rc_uses == 1
    uses_receipt = json.loads(capsys.readouterr().out)
    uses_probe = next(c for c in uses_receipt["checks"] if c["id"] == "offline_exec")
    assert uses_probe["status"] == "fail"
    assert uses_probe["evidence"]["ok"] is False
    assert uses_probe["evidence"]["error_code"] == "PackNotFoundError"


def test_offline_exec_degraded_s1_warns_and_invalid_manifest_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    s1_dir = _write_pack(
        tmp_path,
        "s1_offline",
        _make_manifest(
            "demo/s1-offline",
            steps=[{"id": "gate", "kind": "jev_s1", "params": {"prompt": "check"}}],
        ),
    )
    rc_s1 = dev_check_cli.main([str(s1_dir), "--offline-exec", "--json"])
    assert rc_s1 == 0
    s1_receipt = json.loads(capsys.readouterr().out)
    s1_probe = next(c for c in s1_receipt["checks"] if c["id"] == "offline_exec")
    assert s1_probe["status"] == "warn"
    assert s1_probe["evidence"]["exec_status"] == "degraded"
    assert s1_probe["evidence"]["unresolved_refs"] == []

    rc_s1_strict = dev_check_cli.main([str(s1_dir), "--offline-exec", "--strict", "--json"])
    assert rc_s1_strict == 1
    capsys.readouterr()

    bad_dir = tmp_path / "bad_manifest"
    bad_dir.mkdir()
    (bad_dir / "pack.smartscript.json").write_text("{broken", encoding="utf-8")
    rc_bad = dev_check_cli.main([str(bad_dir), "--offline-exec", "--json"])
    assert rc_bad == 1
    bad_receipt = json.loads(capsys.readouterr().out)
    bad_probe = next(c for c in bad_receipt["checks"] if c["id"] == "offline_exec")
    assert bad_probe["status"] == "fail"
    assert bad_probe["evidence"]["error_code"] == "MANIFEST_INVALID"


def test_offline_exec_cli_subprocess_smoke(tmp_path: Path) -> None:
    good_dir = _write_pack(
        tmp_path,
        "sub_good",
        _make_manifest(
            "demo/sub-good",
            steps=[{"id": "echo", "kind": "det", "params": {"action": "echo"}}],
        ),
    )
    bad_dir = _write_pack(
        tmp_path,
        "sub_bad",
        _make_manifest(
            "demo/sub-bad",
            expr={"op": "compose", "ref": "missing/ref_target"},
        ),
    )

    good_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.dev_check_cli",
            "dev-check",
            str(good_dir),
            "--offline-exec",
            "--json",
        ],
        cwd=str(REPO_ROOT),
        env=_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert good_proc.returncode == 0, good_proc.stderr
    good_payload = json.loads(good_proc.stdout)
    assert next(c for c in good_payload["checks"] if c["id"] == "offline_exec")["status"] == "pass"

    bad_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.dev_check_cli",
            "dev-check",
            str(bad_dir),
            "--offline-exec",
            "--json",
        ],
        cwd=str(REPO_ROOT),
        env=_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    bad_payload = json.loads(bad_proc.stdout)
    bad_probe = next(c for c in bad_payload["checks"] if c["id"] == "offline_exec")
    assert bad_probe["status"] == "fail"
    assert bad_probe["evidence"]["error_code"] == "UNRESOLVED_REF"
