"""Behavioral tests for RSI-SS1-1 (#428): lazy CLI registry wiring for all bridge/*_cli.py modules."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from smartscript_depot.bridge import _cli_registry, cli

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "src" / "smartscript_depot" / "bridge"
DO_ROUTER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"


def _expected_cli_stems() -> list[str]:
    return sorted(
        path.stem
        for path in BRIDGE_DIR.glob("*_cli.py")
        if not path.stem.startswith("_")
    )


def test_dynamic_discovery_finds_all_bridge_cli_modules() -> None:
    expected_stems = _expected_cli_stems()
    assert len(expected_stems) >= 21

    entries = _cli_registry.discover_cli_entries(builtin_commands=cli._BUILTIN_COMMANDS)
    discovered_stems = sorted(entry.module_stem for entry in entries)
    assert discovered_stems == expected_stems

    index = _cli_registry.build_command_index(entries)
    assert index["dev-check"].module_stem == "dev_check_cli"
    assert index["dev_check"].module_stem == "dev_check_cli"
    assert index["sign-verify"].module_stem == "sign_verify_cli"
    assert index["sign_verify"].module_stem == "sign_verify_cli"
    assert index["pack-doctor"].module_stem == "doctor_cli"
    assert index["doctor-pack"].module_stem == "doctor_cli"
    assert "doctor" not in index


def test_zero_eager_imports_on_cli_import_and_top_level_help() -> None:
    probe = (
        "import io, json, sys\n"
        "from contextlib import redirect_stdout\n"
        "from smartscript_depot.bridge import cli\n"
        "buf = io.StringIO()\n"
        "try:\n"
        "    with redirect_stdout(buf):\n"
        "        cli.main(['--help'])\n"
        "except SystemExit as exc:\n"
        "    code = exc.code\n"
        "else:\n"
        "    code = 0\n"
        "loaded = sorted(\n"
        "    name for name in sys.modules\n"
        "    if name.startswith('smartscript_depot.bridge.') and name.endswith('_cli')\n"
        ")\n"
        "print(json.dumps({'code': code, 'loaded': loaded, 'help': buf.getvalue()}))\n"
    )
    env = dict(os.environ)
    src_path = str(REPO_ROOT / "src")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_pp}" if existing_pp else src_path
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    payload = json.loads(proc.stdout)
    assert payload["code"] == 0
    assert payload["loaded"] == []

    help_text = payload["help"]
    entries = _cli_registry.discover_cli_entries(builtin_commands=cli._BUILTIN_COMMANDS)
    for entry in entries:
        assert entry.command in help_text


@pytest.mark.parametrize(
    "command_name",
    [
        *(
            entry.command
            for entry in _cli_registry.discover_cli_entries(
                builtin_commands=cli._BUILTIN_COMMANDS
            )
        ),
        "dev_check",
        "sign_verify",
        "doctor-pack",
        "pack_doctor",
        "doctor_pack",
    ],
)
def test_every_discovered_command_and_alias_forwards_help(
    command_name: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli.main([command_name, "--help"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "usage:" in captured.out.lower()


def test_end_to_end_stats_search_pack_doctor_and_builtin_doctor(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    telemetry_file = tmp_path / "telemetry.jsonl"
    rc_stats = cli.main(["stats", "--telemetry-path", str(telemetry_file), "--json"])
    out_stats = capsys.readouterr().out
    assert rc_stats == 0
    stats_payload = json.loads(out_stats)
    assert isinstance(stats_payload, dict)

    rc_search = cli.main(["search", "--json"])
    out_search = capsys.readouterr().out
    assert rc_search == 0
    search_payload = json.loads(out_search)
    assert isinstance(search_payload, dict)

    rc_pack_doctor = cli.main(["pack-doctor", "--json"])
    out_pack_doctor = capsys.readouterr().out
    assert rc_pack_doctor in (0, 1)
    pack_doctor_payload = json.loads(out_pack_doctor)
    assert pack_doctor_payload.get("schema_version") == "depot.bridge.pack_doctor.v1"

    rc_builtin_doctor = cli.main(["doctor", "--json"])
    out_builtin_doctor = capsys.readouterr().out
    assert rc_builtin_doctor == 0
    builtin_doctor_payload = json.loads(out_builtin_doctor)
    assert "active_pack_count" in builtin_doctor_payload


def test_do_router_ceiling_untouched() -> None:
    lines = DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 250
