"""Behavioral tests for SING-25A: lazy core.verdicts exports and fast CLI entrypoint."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tomllib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = str(REPO_ROOT / "src")

VERDICT_SYMBOLS = (
    "ALIGNMENT_VERDICTS",
    "AlignmentVerdict",
    "ConstitutionalVerdictV1",
    "SmartScriptRunReceipt",
)


def _run_isolated(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )


def test_bare_import_skips_hashlib_and_core_verdicts() -> None:
    code = (
        f"import sys; sys.path.insert(0, {SRC_DIR!r}); "
        "import smartscript_depot; "
        "assert '_hashlib' not in sys.modules, '_hashlib loaded on bare import'; "
        "assert 'smartscript_depot.core.verdicts' not in sys.modules, "
        "'core.verdicts loaded on bare import'; "
        "print('ok')"
    )
    proc = _run_isolated(code)
    assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert proc.stdout.strip() == "ok"


def test_verdict_symbols_are_lazily_exported_and_in_all_and_dir() -> None:
    code = (
        f"import sys; sys.path.insert(0, {SRC_DIR!r}); "
        "import smartscript_depot as pkg; "
        f"symbols = {VERDICT_SYMBOLS!r}; "
        "public_all = set(pkg.__all__); "
        "public_dir = set(dir(pkg)); "
        "missing_all = [s for s in symbols if s not in public_all]; "
        "missing_dir = [s for s in symbols if s not in public_dir]; "
        "assert not missing_all, missing_all; "
        "assert not missing_dir, missing_dir; "
        "assert 'smartscript_depot.core.verdicts' not in sys.modules; "
        "from smartscript_depot import ("
        "ALIGNMENT_VERDICTS, AlignmentVerdict, ConstitutionalVerdictV1, SmartScriptRunReceipt"
        "); "
        "assert 'smartscript_depot.core.verdicts' in sys.modules; "
        "assert pkg.ALIGNMENT_VERDICTS is ALIGNMENT_VERDICTS; "
        "assert pkg.AlignmentVerdict is AlignmentVerdict; "
        "assert pkg.ConstitutionalVerdictV1 is ConstitutionalVerdictV1; "
        "assert pkg.SmartScriptRunReceipt is SmartScriptRunReceipt; "
        "print('ok')"
    )
    proc = _run_isolated(code)
    assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert proc.stdout.strip() == "ok"


def test_main_fast_flags_avoid_bridge_cli_and_hashlib() -> None:
    for flag in ("--version", "--help", "-h"):
        code = (
            f"import contextlib, io, sys\n"
            f"sys.path.insert(0, {SRC_DIR!r})\n"
            "from smartscript_depot.__main__ import main\n"
            "buf = io.StringIO()\n"
            "with contextlib.redirect_stdout(buf):\n"
            f"    rc = main([{flag!r}])\n"
            "assert rc == 0, rc\n"
            "assert buf.getvalue().strip(), 'empty output'\n"
            "assert 'smartscript_depot.bridge' not in sys.modules, 'bridge loaded'\n"
            "assert 'smartscript_depot.bridge.cli' not in sys.modules, 'bridge.cli loaded'\n"
            "assert '_hashlib' not in sys.modules, '_hashlib loaded'\n"
            "print('ok')\n"
        )
        proc = _run_isolated(code)
        assert proc.returncode == 0, f"flag={flag} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        assert proc.stdout.strip() == "ok"


def test_pyproject_script_entrypoint_targets_dunder_main() -> None:
    pyproject_path = REPO_ROOT / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["dependencies"] == []
    assert project["scripts"]["smartscript-depot"] == "smartscript_depot.__main__:main"
