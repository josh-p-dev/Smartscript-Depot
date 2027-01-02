"""Tests for SS-SING-29A (#532): cold CLI fast-dispatch and Strangler-Fig split of bridge/cli.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
BRIDGE_DIR = SRC_DIR / "smartscript_depot" / "bridge"
CLI_PATH = BRIDGE_DIR / "cli.py"
DO_ROUTER_PATH = SRC_DIR / "smartscript_depot" / "meta" / "do_router.py"


def _run_s_python(code: str) -> dict[str, Any]:
    preamble = f"import sys\nsys.path.insert(0, {str(SRC_DIR)!r})\n"
    proc = subprocess.run(
        [sys.executable, "-S", "-c", preamble + code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("cmd", ["search", "stats", "dev_check", "pack-doctor"])
def test_main_fast_dispatches_lazy_bridge_cli_without_importing_bridge_cli(cmd: str) -> None:
    payload = _run_s_python(
        f"""
import contextlib, io, json, sys
import smartscript_depot.__main__ as m
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = m.main([{cmd!r}, "--help"])
print(json.dumps({{
    "rc": rc,
    "has_usage": "usage:" in buf.getvalue().lower(),
    "bridge_cli_loaded": "smartscript_depot.bridge.cli" in sys.modules,
    "dataclasses_loaded": "dataclasses" in sys.modules,
}}))
"""
    )
    assert payload["rc"] == 0
    assert payload["has_usage"] is True
    assert payload["bridge_cli_loaded"] is False


def test_main_fast_flags_still_avoid_bridge_package() -> None:
    for flag in ("--version", "--help", "-h"):
        payload = _run_s_python(
            f"""
import contextlib, io, json, sys
import smartscript_depot.__main__ as m
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = m.main([{flag!r}])
print(json.dumps({{
    "rc": rc,
    "has_output": bool(buf.getvalue().strip()),
    "bridge_loaded": "smartscript_depot.bridge" in sys.modules,
    "bridge_cli_loaded": "smartscript_depot.bridge.cli" in sys.modules,
}}))
"""
        )
        assert payload["rc"] == 0
        assert payload["has_output"] is True
        assert payload["bridge_loaded"] is False
        assert payload["bridge_cli_loaded"] is False


def test_cli_registry_uses_namedtuple_and_avoids_heavy_stdlib() -> None:
    from smartscript_depot.bridge import _cli_registry

    assert issubclass(_cli_registry.LazyCliEntry, tuple)
    assert _cli_registry.LazyCliEntry._fields == (
        "command",
        "module_stem",
        "module_name",
        "aliases",
        "help_text",
    )

    payload = _run_s_python(
        """
import sys, time
t0 = time.perf_counter()
import smartscript_depot.bridge._cli_registry as r
elapsed_ms = (time.perf_counter() - t0) * 1000.0
forbidden = ("dataclasses", "inspect", "ast", "dis", "pathlib", "json", "argparse", "tempfile")
loaded = [name for name in forbidden if name in sys.modules]
import json
print(json.dumps({
    "loaded": loaded,
    "elapsed_ms": elapsed_ms,
    "is_tuple": issubclass(r.LazyCliEntry, tuple),
}))
"""
    )
    assert payload["is_tuple"] is True
    assert payload["loaded"] == [], f"_cli_registry eagerly imported: {payload['loaded']}"


def test_bridge_cli_loc_ceiling_and_deferred_imports() -> None:
    loc = len(CLI_PATH.read_text(encoding="utf-8").splitlines())
    assert loc <= 550, f"bridge/cli.py exceeded 550 LOC ceiling: {loc}"

    for helper_name in (
        "_cli_run_cassette.py",
        "_cli_pqc_commands.py",
        "_cli_pack_commands.py",
    ):
        assert (BRIDGE_DIR / helper_name).is_file(), f"Missing extracted module: {helper_name}"

    payload = _run_s_python(
        """
import sys, time
t0 = time.perf_counter()
import smartscript_depot.bridge.cli as c
elapsed_ms = (time.perf_counter() - t0) * 1000.0
forbidden = (
    "tempfile",
    "base64",
    "binascii",
    "argparse",
    "json",
    "re",
    "pathlib",
    "dataclasses",
    "inspect",
    "ast",
    "dis",
)
loaded = [name for name in forbidden if name in sys.modules]
import json
print(json.dumps({
    "loaded": loaded,
    "elapsed_ms": elapsed_ms,
    "has_main": callable(c.main),
    "has_builtins": bool(c._BUILTIN_COMMANDS),
}))
"""
    )
    assert payload["has_main"] is True
    assert payload["has_builtins"] is True
    assert payload["loaded"] == [], f"bridge.cli eagerly imported: {payload['loaded']}"


def test_bridge_cli_preserves_lazy_exports_and_raises_attr_error() -> None:
    from smartscript_depot.bridge import cli

    expected_exports = (
        "DagExecutor",
        "_CassetteRouterAdapter",
        "_bind_explicit_envelope",
        "_execute_with_optional_cassette",
        "_prepare_run_registry",
        "_report_cassette_errors",
        "_run_dry_run",
        "_try_default_router",
        "_validate_envelope_signature_b64",
        "_atomic_write_bytes",
        "_cmd_attestation",
        "_cmd_install",
        "_cmd_revoke_key",
        "_cmd_rotate_key",
        "_cmd_sign",
        "_cmd_verify",
        "_load_pack_bytes_for_pqc",
        "_verify_pack_pqc",
        "_SAFE_IDENT_RE",
        "_atomic_write_json",
        "_cmd_audit",
        "_cmd_do",
        "_cmd_doctor",
        "_cmd_explain",
        "_cmd_init",
        "_cmd_inspect",
        "_cmd_list",
        "_cmd_mcp",
        "_cmd_new",
        "_cmd_serve_rpc",
        "_format_doctor_report",
        "_validate_safe_ident",
        "_format_human",
        "_emit",
        "_split_tokens",
    )
    for name in expected_exports:
        assert getattr(cli, name) is not None, f"cli.{name} missing"

    with pytest.raises(AttributeError):
        _ = cli.__definitely_missing_sing29a_attr__


def test_bridge_cli_monkeypatch_router_and_dag_executor(tmp_path: Path) -> None:
    from smartscript_depot.bridge import cli

    pack = tmp_path / "stub.smartscript.json"
    pack.write_text(
        json.dumps(
            {
                "schema_version": "smartscript.v2.1",
                "id": "local.stub",
                "name": "stub",
                "effect_row": ["read_only"],
                "steps": [],
            }
        ),
        encoding="utf-8",
    )
    sentinel_router = object()
    fake_executor = MagicMock()
    fake_executor.execute.return_value = {"status": "ok", "script_id": "local.stub"}

    with (
        patch("smartscript_depot.bridge.cli._try_default_router", return_value=sentinel_router) as mock_router,
        patch("smartscript_depot.bridge.cli.DagExecutor", return_value=fake_executor) as mock_exec_cls,
    ):
        rc = cli.main(["run", str(pack), "--json"])

    assert rc == 0
    mock_router.assert_called_once()
    assert mock_exec_cls.call_args.kwargs["router"] is sentinel_router
    fake_executor.execute.assert_called_once()


def test_do_router_and_zero_fractalpus_invariants() -> None:
    assert len(DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines()) <= 250
    for rel in (
        "src/smartscript_depot/__main__.py",
        "src/smartscript_depot/bridge/_cli_registry.py",
        "src/smartscript_depot/bridge/cli.py",
        "src/smartscript_depot/bridge/_cli_run_cassette.py",
        "src/smartscript_depot/bridge/_cli_pqc_commands.py",
        "src/smartscript_depot/bridge/_cli_pack_commands.py",
    ):
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "import fractalpus" not in content
        assert "from fractalpus" not in content


def test_bridge_cli_facade_monkeypatch_honored_for_run_and_pqc_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from smartscript_depot.bridge import cli

    pack = tmp_path / "facade.smartscript.json"
    pack.write_text(
        json.dumps(
            {
                "schema_version": "smartscript.v2.1",
                "id": "local.facade",
                "name": "facade",
                "effect_row": ["read_only"],
                "steps": [
                    {
                        "id": "s1",
                        "kind": "det",
                        "params": {"action": "json_codec", "mode": "canonicalize", "payload": {}},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    dry_calls: list[str] = []

    def _fake_dry_run(args: Any, registry: Any) -> int:
        dry_calls.append(args.target)
        return 77

    monkeypatch.setattr(cli, "_run_dry_run", _fake_dry_run)
    assert cli.main(["run", str(pack), "--dry-run"]) == 77
    assert dry_calls == [str(pack)]

    exec_calls: list[str] = []

    def _fake_execute(args: Any, registry: Any, ctx: dict[str, Any]) -> tuple[dict[str, Any], None]:
        exec_calls.append(args.target)
        return {"status": "ok", "script_id": "local.facade"}, None

    monkeypatch.setattr(cli, "_execute_with_optional_cassette", _fake_execute)
    assert cli.main(["run", str(pack), "--json"]) == 0
    assert exec_calls == [str(pack)]

    pqc_calls: list[bool] = []
    write_calls: list[Path] = []

    def _fake_verify_pqc(**kwargs: Any) -> dict[str, Any]:
        pqc_calls.append(bool(kwargs.get("pqc_strict")))
        return {"ok": False, "error": "PATCHED_REJECT"}

    def _fake_atomic_write(path: Path, data: bytes) -> None:
        write_calls.append(path)

    monkeypatch.setattr(cli, "_verify_pack_pqc", _fake_verify_pqc)
    monkeypatch.setattr(cli, "_atomic_write_bytes", _fake_atomic_write)
    assert cli.main(["install", str(pack), "--pqc-strict", "--dest", str(tmp_path / "dest"), "--json"]) == 1
    assert pqc_calls == [True]
    assert write_calls == []

    monkeypatch.setattr(cli, "_verify_pack_pqc", lambda **kwargs: {"ok": True})
    assert cli.main(["install", str(pack), "--pqc-strict", "--dest", str(tmp_path / "dest"), "--json"]) == 0
    assert len(write_calls) == 1
