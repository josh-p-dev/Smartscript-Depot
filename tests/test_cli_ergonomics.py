"""Tests for CLI ergonomics, python -m entrypoint, JSON-RPC version, subprocess kwargs, and MCP docs hygiene."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import smartscript_depot
from smartscript_depot.agentic.toolsets import ReadOnlyCuriosityToolset
from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.bridge.jsonrpc import JsonRpcServer
from smartscript_depot.multimodal.video_judge import _default_process_runner

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_module_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else src_path
    return subprocess.run(
        [sys.executable, "-m", "smartscript_depot", *args],
        cwd=str(cwd or REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


def test_python_m_doctor_human_output_is_grouped_and_clean() -> None:
    proc = _run_module_cli("doctor")
    assert proc.returncode == 0, proc.stderr
    assert "RuntimeWarning" not in proc.stderr
    assert "Providers:" in proc.stdout
    assert "Abilities:" in proc.stdout
    assert "Pack Directories:" in proc.stdout
    assert "Warnings:" in proc.stdout
    assert "[{'path':" not in proc.stdout


def test_python_m_doctor_json_preserves_schema(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["doctor", "--json"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    data = json.loads(captured.out)
    assert isinstance(data, dict)
    for key in ("ok", "live", "providers", "abilities", "pack_dirs", "warnings"):
        assert key in data


def test_doctor_live_flag_forwards_to_run_doctor(capsys: pytest.CaptureFixture[str]) -> None:
    captured: list[bool] = []

    def fake_run_doctor(*, live: bool = False) -> dict[str, Any]:
        captured.append(live)
        return {
            "ok": True,
            "live": live,
            "providers": {},
            "abilities": {},
            "pack_dirs": [],
            "warnings": [],
        }

    with patch("smartscript_depot.config.loader.run_doctor", side_effect=fake_run_doctor):
        rc = cli_main(["doctor", "--live", "--json"])

    assert rc == 0
    assert captured == [True]
    payload = json.loads(capsys.readouterr().out)
    assert payload["live"] is True


def test_cli_actionable_errors_no_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Non-existent pack URI
    rc_pack = cli_main(["run", "depot://does-not-exist"])
    err_pack = capsys.readouterr().err
    assert rc_pack != 0
    assert "Traceback (most recent call last)" not in err_pack
    assert "Hint:" in err_pack

    # 2. Missing file path
    missing_file = tmp_path / "missing_manifest.json"
    rc_missing = cli_main(["inspect", str(missing_file)])
    err_missing = capsys.readouterr().err
    assert rc_missing != 0
    assert "Traceback (most recent call last)" not in err_missing
    assert "Hint:" in err_missing

    # 3. Malformed JSON file
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    rc_json = cli_main(["inspect", str(bad_json)])
    err_json = capsys.readouterr().err
    assert rc_json != 0
    assert "Traceback (most recent call last)" not in err_json
    assert "Hint:" in err_json

    # 4. Invalid --context JSON
    try:
        rc_ctx = cli_main(["run", "depot://bases/3gear-core", "--context", "{bad"])
    except SystemExit as exc:
        rc_ctx = exc.code if isinstance(exc.code, int) else 1
    err_ctx = capsys.readouterr().err
    assert rc_ctx != 0
    assert "Traceback (most recent call last)" not in err_ctx


def test_cli_main_catches_value_error_with_hint(capsys: pytest.CaptureFixture[str]) -> None:
    with patch(
        "smartscript_depot.core.executor.DagExecutor.execute",
        side_effect=ValueError("bad parameter value"),
    ):
        rc = cli_main(["run", "depot://bases/3gear-core"])

    assert rc == 1
    captured = capsys.readouterr()
    assert "bad parameter value" in captured.err
    assert "Hint:" in captured.err
    assert "Traceback" not in captured.err


def test_contract_c1_run_exits_nonzero_on_failed_receipt(capsys: pytest.CaptureFixture[str]) -> None:
    class _FailedReceipt:
        status = "error"

        def to_dict(self) -> dict[str, Any]:
            return {
                "status": "error",
                "script_id": "test-script",
                "provenance": "s0_deterministic",
                "error": "simulated failure",
            }

    with patch(
        "smartscript_depot.core.executor.DagExecutor.execute",
        return_value=_FailedReceipt(),
    ):
        rc = cli_main(["run", "depot://bases/3gear-core", "--json"])

    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"


def test_jsonrpc_initialize_uses_package_version() -> None:
    server = JsonRpcServer()
    resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert resp is not None
    version = resp["result"]["serverInfo"]["version"]
    assert version == smartscript_depot.__version__
    assert version != "0.1.0"


def test_toolsets_git_log_uses_utf8_and_silent_windows_kwargs(tmp_path: Path) -> None:
    captured_kwargs: dict[str, Any] = {}

    def fake_run(*_args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_kwargs.update(kwargs)
        return subprocess.CompletedProcess(
            args=["git"],
            returncode=0,
            stdout="abc1234 feat: unicode commit café 日本語\n",
            stderr="",
        )

    toolset = ReadOnlyCuriosityToolset(tmp_path)
    with patch("smartscript_depot.agentic.toolsets.subprocess.run", side_effect=fake_run):
        res = toolset.git_log(limit=3)

    assert res["ok"] is True
    assert "café 日本語" in res["commits"][0]
    assert captured_kwargs.get("encoding") == "utf-8"
    assert captured_kwargs.get("errors") == "replace"
    if sys.platform == "win32":
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        assert captured_kwargs.get("creationflags", 0) & create_no_window == create_no_window


def test_video_judge_process_runner_uses_utf8_and_silent_windows_kwargs() -> None:
    captured_kwargs: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_kwargs.update(kwargs)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout='{"verdict": "ALIGNED", "note": "café 日本語"}',
            stderr="",
        )

    with patch("smartscript_depot.multimodal.video_judge.subprocess.run", side_effect=fake_run):
        proc = _default_process_runner(["echo", "ok"], timeout_s=5.0)

    assert proc.returncode == 0
    assert "café 日本語" in proc.stdout
    assert captured_kwargs.get("encoding") == "utf-8"
    assert captured_kwargs.get("errors") == "replace"
    if sys.platform == "win32":
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        assert captured_kwargs.get("creationflags", 0) & create_no_window == create_no_window


def test_mcp_docs_hygiene_and_generator_check(capsys: pytest.CaptureFixture[str]) -> None:
    gen_script = REPO_ROOT / "scripts" / "generate_mcp_docs.py"
    mcp_doc = REPO_ROOT / "docs" / "MCP_SERVER.md"
    assert gen_script.is_file()
    assert mcp_doc.is_file()

    spec = importlib.util.spec_from_file_location("generate_mcp_docs", gen_script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rc = module.main(["--check"])
    captured = capsys.readouterr()
    assert rc == 0, f"generate_mcp_docs.py --check failed: {captured.out}\n{captured.err}"

    stale_tokens = ("ledger_path", "vault_dir", "Obsidian context stores")
    for path in (gen_script, mcp_doc):
        content = path.read_text(encoding="utf-8")
        for token in stale_tokens:
            assert token not in content, f"Stale token {token!r} found in {path.name}"
