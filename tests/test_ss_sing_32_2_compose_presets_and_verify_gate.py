"""Tests for SS-SING-32-2 (#561): compose --preset matrix and verify_docs_and_packs gate."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from smartscript_depot.bridge._compose_presets import COMPOSE_PRESETS
from smartscript_depot.bridge.compose_cli import compose_packs

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_docs_and_packs.py"
SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
EXPECTED_PRESETS = ("pre-pr", "release", "audit", "hygiene", "triage", "living-issue")


def _load_verify_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_docs_and_packs_test_mod", VERIFY_SCRIPT)
    if spec is None or spec.loader is None:
        msg = f"Failed to load module spec from {VERIFY_SCRIPT}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    src_path = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else src_path
    return env


def _run_verify_script(extra_args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT), *extra_args],
        cwd=str(REPO_ROOT),
        env=_subprocess_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )


def test_compose_presets_registers_six_expected_workflows() -> None:
    assert set(EXPECTED_PRESETS).issubset(COMPOSE_PRESETS.keys())
    assert len(COMPOSE_PRESETS) == len(EXPECTED_PRESETS)
    for preset_name, pack_uris in COMPOSE_PRESETS.items():
        assert isinstance(pack_uris, tuple), preset_name
        assert len(pack_uris) >= 2, preset_name


@pytest.mark.parametrize("preset", EXPECTED_PRESETS)
def test_compose_preset_executes_offline_with_clean_policy_and_digest(preset: str) -> None:
    report, exit_code = compose_packs("", preset=preset, offline=True)
    assert exit_code == 0, report
    assert report["ok"] is True
    assert report["mode"] == "live"
    assert report["policy_gate"]["passed"] is True
    assert report["policy_gate"]["violations"] == []
    assert isinstance(report["receipt_digest_sha384"], str)
    assert SHA384_HEX_RE.match(report["receipt_digest_sha384"])
    assert report["execution"] is not None
    assert report["execution"]["status"] == "succeeded"


def test_verify_docs_and_packs_plain_and_json_report_all_compose_presets(tmp_path: Path) -> None:
    empty_doc = tmp_path / "EMPTY.md"
    empty_doc.write_text("# Minimal doc\n", encoding="utf-8")

    plain_proc = _run_verify_script(["--docs", str(empty_doc), "--repo-root", str(REPO_ROOT)])
    assert plain_proc.returncode == 0, f"stdout={plain_proc.stdout}\nstderr={plain_proc.stderr}"
    expected_line = f"compose_presets: checked={len(COMPOSE_PRESETS)} failed=0"
    assert expected_line in plain_proc.stdout

    json_proc = _run_verify_script(
        ["--docs", str(empty_doc), "--repo-root", str(REPO_ROOT), "--json"]
    )
    assert json_proc.returncode == 0, f"stdout={json_proc.stdout}\nstderr={json_proc.stderr}"
    payload = json.loads(json_proc.stdout)
    assert payload["ok"] is True
    preset_section = payload["compose_presets"]
    assert preset_section["checked"] == len(COMPOSE_PRESETS)
    assert preset_section["failed_count"] == 0
    assert preset_section["failures"] == []
    seen_presets = {row["preset"] for row in preset_section["results"]}
    assert seen_presets == set(COMPOSE_PRESETS.keys())
    for row in preset_section["results"]:
        assert row["ok"] is True
        assert row["exit_code"] == 0
        assert row["violations"] == []
        assert SHA384_HEX_RE.match(row["receipt_digest_sha384"])


def test_verify_compose_presets_fails_closed_on_policy_violation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verify_mod = _load_verify_module()
    empty_doc = tmp_path / "EMPTY.md"
    empty_doc.write_text("# Minimal doc\n", encoding="utf-8")
    violation = {"pack_id": "depot://verify/slice", "verdict": "DENY", "denied_reasons": ["blocked"]}

    def _fake_compose(_goal: str, *, preset: str | None = None, offline: bool = False) -> tuple[dict[str, Any], int]:
        assert offline is True
        if preset == "policy-bad":
            return (
                {
                    "ok": False,
                    "policy_gate": {"passed": False, "violations": [violation]},
                    "receipt_digest_sha384": "a" * 96,
                    "execution": None,
                },
                1,
            )
        return (
            {
                "ok": True,
                "policy_gate": {"passed": True, "violations": []},
                "receipt_digest_sha384": "b" * 96,
                "execution": {"status": "succeeded"},
            },
            0,
        )

    fake_presets = {"ok-one": ("depot://verify/slice",), "policy-bad": ("depot://verify/slice",)}
    monkeypatch.setattr(verify_mod, "COMPOSE_PRESETS", fake_presets)
    monkeypatch.setattr(verify_mod, "compose_packs", _fake_compose)

    rc = verify_mod.main(["--docs", str(empty_doc), "--repo-root", str(REPO_ROOT)])
    assert rc == 1

    section = verify_mod.verify_compose_presets_offline()
    assert section["checked"] == len(fake_presets)
    assert section["failed_count"] == 1
    failure = section["failures"][0]
    assert failure["preset"] == "policy-bad"
    assert failure["ok"] is False
    assert failure["violations"] == [violation]
    assert "violations=1" in failure["error"]


def test_verify_compose_presets_fails_closed_on_exception_and_missing_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verify_mod = _load_verify_module()

    def _fake_compose(_goal: str, *, preset: str | None = None, offline: bool = False) -> tuple[dict[str, Any], int]:
        assert offline is True
        if preset == "boom":
            msg = "simulated execution boom"
            raise RuntimeError(msg)
        if preset == "no-digest":
            return (
                {
                    "ok": True,
                    "policy_gate": {"passed": True, "violations": []},
                    "receipt_digest_sha384": "",
                    "execution": {"status": "succeeded"},
                },
                0,
            )
        return (
            {
                "ok": True,
                "policy_gate": {"passed": True},
                "receipt_digest_sha384": "c" * 96,
                "execution": {"status": "succeeded"},
            },
            0,
        )

    monkeypatch.setattr(verify_mod, "compose_packs", _fake_compose)
    section = verify_mod.verify_compose_presets_offline(
        presets={
            "boom": ("depot://verify/slice",),
            "no-digest": ("depot://verify/slice",),
            "no-violations-key": ("depot://verify/slice",),
        }
    )
    assert section["checked"] == 3
    assert section["failed_count"] == 3
    errors_by_preset = {item["preset"]: item["error"] for item in section["failures"]}
    assert "RuntimeError: simulated execution boom" in errors_by_preset["boom"]
    assert "missing receipt_digest_sha384" in errors_by_preset["no-digest"]
    assert "missing policy_gate.violations" in errors_by_preset["no-violations-key"]
