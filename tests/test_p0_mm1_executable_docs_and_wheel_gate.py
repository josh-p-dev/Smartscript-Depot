"""Tests for P0-SS-MM-1 (#544): Executable docs and cold-wheel offline library pack truth gate."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compose_cli import main as compose_main

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_docs_and_packs.py"
README_PATH = REPO_ROOT / "README.md"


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


def _assert_valid_adoption_receipt(receipt: dict[str, Any]) -> None:
    assert receipt["schema_version"] == "depot.adoption_receipt.v1"
    assert receipt["status"] == "succeeded"
    assert isinstance(receipt["pack_uris"], list) and len(receipt["pack_uris"]) >= 2
    assert receipt["total_steps"] == len(receipt["pack_uris"])
    assert set(receipt["tier_counts"].keys()) == {"S0", "S1", "S2"}
    assert sum(receipt["tier_counts"].values()) == receipt["total_steps"]
    assert isinstance(receipt["receipt_sha384"], str) and len(receipt["receipt_sha384"]) == 96


def test_compose_emit_adoption_receipt_flag_inline_json_exits_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Zero-arg ``--emit-adoption-receipt --offline --json`` exits 0 with inline receipt and no stray file."""
    monkeypatch.chdir(tmp_path)
    rc = compose_main(["--preset", "pre-pr", "--emit-adoption-receipt", "--offline", "--json"])
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["mode"] == "live"
    assert "adoption_receipt" in payload
    _assert_valid_adoption_receipt(payload["adoption_receipt"])
    assert list(tmp_path.iterdir()) == [], f"Unexpected stray files written: {list(tmp_path.iterdir())}"


def test_compose_emit_adoption_receipt_explicit_path_still_writes_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Explicit path form ``--emit-adoption-receipt <path>`` continues to write atomically."""
    out_file = tmp_path / "out" / "receipt.json"
    rc = compose_main(
        ["--preset", "pre-pr", "--emit-adoption-receipt", str(out_file), "--offline", "--json"]
    )
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert out_file.is_file()
    written = json.loads(out_file.read_text(encoding="utf-8"))
    assert written == payload["adoption_receipt"]
    _assert_valid_adoption_receipt(written)


def test_verify_docs_and_packs_strict_passes_cleanly() -> None:
    """``scripts/verify_docs_and_packs.py --strict`` exits 0 with zero EC=2 or UNRESOLVED_REF errors."""
    proc = _run_verify_script(["--strict", "--json"])
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

    report = json.loads(proc.stdout)
    assert report["ok"] is True
    assert report["strict"] is True
    assert report["cli_commands"]["checked"] >= 10
    assert report["cli_commands"]["ec2_count"] == 0
    assert report["cli_commands"]["failed_count"] == 0
    assert report["doc_uris"]["checked"] >= 16
    assert report["doc_uris"]["failed_count"] == 0
    assert report["library_packs"]["checked"] >= 16
    assert report["library_packs"]["unresolved_ref_count"] == 0
    assert report["library_packs"]["failed_count"] == 0


def test_verify_docs_and_packs_fails_closed_on_broken_cli_flag(tmp_path: Path) -> None:
    """Injecting a bogus CLI flag into a temp README causes non-zero exit with exact offending command."""
    bad_cmd = "smartscript-depot doctor --nonexistent-mm1-flag --json"
    tmp_readme = tmp_path / "README.md"
    original = README_PATH.read_text(encoding="utf-8")
    tmp_readme.write_text(f"{original}\n\n```bash\n{bad_cmd}\n```\n", encoding="utf-8")

    proc = _run_verify_script(
        ["--strict", "--json", "--docs", str(tmp_readme), "--repo-root", str(REPO_ROOT)]
    )
    assert proc.returncode != 0

    report = json.loads(proc.stdout)
    assert report["ok"] is False
    assert report["cli_commands"]["ec2_count"] >= 1
    assert any(fail["command"] == bad_cmd and fail["returncode"] == 2 for fail in report["cli_commands"]["failures"])


def test_verify_docs_and_packs_fails_closed_on_unresolved_expr_ref(tmp_path: Path) -> None:
    """Injecting an unresolvable ``expr`` ref into a temp pack fails closed with UNRESOLVED_REF receipt."""
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    missing_ref = "nonexistent.mm1_missing_step"
    broken_pack = {
        "schema_version": "smartscript.v2.1",
        "id": "library/mm1-broken-ref",
        "name": "MM1 Broken Ref Pack",
        "version": "1.0.0",
        "expr": {"op": "compose", "ref": missing_ref},
    }
    (packs_dir / "mm1-broken-ref.smartscript.json").write_text(
        json.dumps(broken_pack),
        encoding="utf-8",
    )

    tmp_doc = tmp_path / "EMPTY.md"
    tmp_doc.write_text("# Empty test doc\n", encoding="utf-8")

    proc = _run_verify_script(
        [
            "--strict",
            "--json",
            "--docs",
            str(tmp_doc),
            "--packs-dir",
            str(packs_dir),
            "--repo-root",
            str(REPO_ROOT),
        ]
    )
    assert proc.returncode != 0

    report = json.loads(proc.stdout)
    assert report["ok"] is False
    assert report["library_packs"]["unresolved_ref_count"] == 1
    failure = report["library_packs"]["failures"][0]
    assert failure["uri"] == "depot://library/mm1-broken-ref"
    assert failure["unresolved_ref"] is True
    assert "UNRESOLVED_REF" in failure["error"]
    assert missing_ref in failure["error"]
