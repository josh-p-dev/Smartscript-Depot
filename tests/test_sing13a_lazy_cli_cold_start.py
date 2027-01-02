"""Tests for SING-13A (#458): lazy core/verification exports and fast-path CLI dispatch."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _clean_env() -> dict[str, str]:
    """Ensure subprocesses import ``smartscript_depot`` from this checkout's ``src/``."""
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{_SRC_DIR}{os.pathsep}{existing}" if existing else str(_SRC_DIR)
    return env


def _run_clean_python(code: str) -> dict[str, Any]:
    """Run a snippet in a fresh Python subprocess and parse JSON stdout."""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=_clean_env(),
    )
    assert proc.returncode == 0, f"Subprocess failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return json.loads(proc.stdout)


def test_core_package_import_is_lazy() -> None:
    result = _run_clean_python(
        """
import json, sys
import smartscript_depot.core as core
# Note: top-level smartscript_depot/__init__.py eagerly imports core.verdicts.
forbidden = [
    "smartscript_depot.core.algebra",
    "smartscript_depot.core.base",
    "smartscript_depot.core.dag",
    "smartscript_depot.core.executor",
    "smartscript_depot.core.factory",
    "smartscript_depot.core.mixins",
    "smartscript_depot.core.registry",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({"loaded": loaded, "has_all": bool(core.__all__)}))
"""
    )
    assert result["loaded"] == [], f"Eager core submodules loaded: {result['loaded']}"
    assert result["has_all"] is True


def test_core_submodule_verdicts_does_not_pull_heavy_siblings() -> None:
    result = _run_clean_python(
        """
import json, sys
import smartscript_depot.core.verdicts
forbidden = [
    "smartscript_depot.core.algebra",
    "smartscript_depot.core.executor",
    "smartscript_depot.core.factory",
    "smartscript_depot.core.mixins",
    "smartscript_depot.core.registry",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({"loaded": loaded}))
"""
    )
    assert result["loaded"] == [], f"verdicts eagerly pulled in: {result['loaded']}"


def test_core_submodule_dag_does_not_pull_heavy_siblings() -> None:
    result = _run_clean_python(
        """
import json, sys
import smartscript_depot.core.dag
forbidden = [
    "smartscript_depot.core.algebra",
    "smartscript_depot.core.executor",
    "smartscript_depot.core.factory",
    "smartscript_depot.core.mixins",
    "smartscript_depot.core.registry",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({"loaded": loaded}))
"""
    )
    assert result["loaded"] == [], f"dag eagerly pulled in: {result['loaded']}"


def test_verification_package_import_is_lazy() -> None:
    result = _run_clean_python(
        """
import json, sys
import smartscript_depot.verification as verification
forbidden = [
    "smartscript_depot.verification.pqc_slh_dsa",
    "smartscript_depot.verification.pqc_envelope",
    "smartscript_depot.verification.attestation_chain_exporter",
    "smartscript_depot.verification.taint_analyzer",
    "smartscript_depot.verification.effect_checker",
    "smartscript_depot.verification.bounds_checker",
    "smartscript_depot.verification.certificate",
    "smartscript_depot.security.verify_signature_gate",
    "smartscript_depot.meta.do_router",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({"loaded": loaded, "has_all": bool(verification.__all__)}))
"""
    )
    assert result["loaded"] == [], f"Eager verification submodules loaded: {result['loaded']}"
    assert result["has_all"] is True


def test_core_and_verification_all_exports_dir_and_attr_error() -> None:
    from smartscript_depot import core, verification

    for pkg in (core, verification):
        pkg_dir = set(dir(pkg))
        missing_from_dir = [name for name in pkg.__all__ if name not in pkg_dir]
        assert missing_from_dir == [], f"{pkg.__name__} __dir__ missing: {missing_from_dir}"
        for name in pkg.__all__:
            value = getattr(pkg, name)
            assert value is not None, f"{pkg.__name__}.{name} resolved to None"
        with pytest.raises(AttributeError):
            _ = pkg.__definitely_not_a_real_export__


def test_verification_policy_default_initial_taint_matches_constant() -> None:
    from smartscript_depot import verification

    assert verification.VerificationPolicy().initial_taint == (verification.TAINT_UNTRUSTED_EXTERNAL,)


def test_verify_manifest_static_end_to_end_and_monkeypatch(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartscript_depot import verification

    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "local.sing13a_smoke",
        "name": "sing13a_smoke",
        "effect_row": ["read_only"],
        "steps": [
            {
                "id": "s1",
                "kind": "det",
                "params": {"action": "json_codec", "mode": "canonicalize", "payload": {"ok": True}},
            }
        ],
    }

    report = verification.verify_manifest_static(manifest)
    assert report.ok is True
    assert report.manifest_id == "local.sing13a_smoke"
    assert report.certificate.verified is True

    called = {"count": 0}
    orig_check = verification.check_manifest_effects

    def _wrapped_check(*args: Any, **kwargs: Any) -> Any:
        called["count"] += 1
        return orig_check(*args, **kwargs)

    monkeypatch.setattr(verification, "check_manifest_effects", _wrapped_check)
    patched_report = verification.verify_manifest_static(manifest)
    assert patched_report.ok is True
    assert called["count"] == 1


@pytest.mark.parametrize("flag", ["--help", "-h", "--version"])
def test_cli_fast_path_flags_avoid_heavy_imports(flag: str) -> None:
    code = f"""
import json, runpy, sys
sys.argv = ["smartscript-depot", {flag!r}]
exit_code = None
try:
    runpy.run_module("smartscript_depot", run_name="__main__")
except SystemExit as exc:
    exit_code = exc.code
forbidden = [
    "smartscript_depot.bridge.cli",
    "smartscript_depot.bridge.jsonrpc",
    "smartscript_depot.core.executor",
    "smartscript_depot.verification.pqc_slh_dsa",
    "smartscript_depot.verification.pqc_envelope",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({{"exit_code": exit_code, "loaded": loaded}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=_clean_env(),
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["exit_code"] == 0
    assert payload["loaded"] == [], f"{flag} eagerly loaded: {payload['loaded']}"

    if flag == "--version":
        from smartscript_depot import __version__

        assert f"smartscript-depot {__version__}" in proc.stdout
    else:
        assert "usage: smartscript-depot" in proc.stdout
        assert "run" in proc.stdout
        assert "verify" in proc.stdout


def test_fast_help_subcommands_stay_in_sync_with_bridge_cli(capsys: pytest.CaptureFixture[str]) -> None:
    from smartscript_depot import __main__ as entry
    from smartscript_depot.bridge import cli

    assert entry._BUILTIN_NAMES == cli._BUILTIN_COMMANDS

    assert entry._fast_dispatch(["--help"]) == 0
    fast_out = capsys.readouterr().out

    for cmd in cli._BUILTIN_COMMANDS:
        assert cmd in fast_out, f"Fast-path --help missing built-in command: {cmd}"

    bridge_dir = _SRC_DIR / "smartscript_depot" / "bridge"
    for path in sorted(bridge_dir.glob("*_cli.py")):
        if path.stem.startswith("_"):
            continue
        base = path.stem.removesuffix("_cli").replace("_", "-")
        expected = f"pack-{base}" if base in cli._BUILTIN_COMMANDS else base
        assert expected in fast_out, f"Fast-path --help missing bridge command: {expected}"

    # Sanity check direct runpy helper importability without side effects
    assert callable(runpy.run_module)
