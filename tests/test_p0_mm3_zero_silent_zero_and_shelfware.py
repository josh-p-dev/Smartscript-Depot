"""Tests for P0-SS-MM-3 (#546): zero-silent-zero gate and narrowed/logged handlers."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.agentic.engine as engine_mod
import smartscript_depot.config.secrets as secrets_mod
import smartscript_depot.depot as depot_mod

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE_SCRIPT = REPO_ROOT / "scripts" / "check_silent_zero_and_shelfware.py"


def _run_gate(*extra_args: str) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(GATE_SCRIPT), "--json", *extra_args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    payload = json.loads(proc.stdout)
    return proc.returncode, payload


def test_repo_gate_reports_zero_cured_violations_and_zero_dead_modules() -> None:
    rc, report = _run_gate()
    assert rc == 0, json.dumps(report, indent=2)
    assert report["ok"] is True
    assert report["silent_broad_exceptions"] == []
    assert report["dead_modules"] == []

    cured_files = {"config/secrets.py", "agentic/engine.py", "depot.py"}
    all_handler_files = {
        item["file"]
        for item in (
            report["silent_broad_exceptions"] + report["legacy_silent_zero_findings"]
        )
    }
    assert cured_files.isdisjoint(all_handler_files)

    orphan_files = {item["file"] for item in report["src_orphan_shelfware"]}
    assert "verification/slh_dsa_archive_verifier.py" not in orphan_files

    if report["legacy_silent_zero_findings"]:
        strict_rc, strict_report = _run_gate("--strict-legacy")
        assert strict_rc == 1
        assert strict_report["ok"] is False
        assert strict_report["silent_broad_exceptions"]


def test_gate_fails_closed_on_silent_return_zero_and_bare_except(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "sample_pkg"
    tests_dir = tmp_path / "tests"
    pkg_dir.mkdir()
    tests_dir.mkdir()

    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "bad_zero.py").write_text(
        "def f() -> int:\n"
        "    try:\n"
        "        return 1\n"
        "    except Exception:\n"
        "        return 0\n",
        encoding="utf-8",
    )
    (pkg_dir / "bad_bare.py").write_text(
        "def g() -> None:\n"
        "    try:\n"
        "        _ = 1\n"
        "    except:\n"
        "        pass\n",
        encoding="utf-8",
    )
    (tests_dir / "test_refs.py").write_text(
        "import sample_pkg.bad_zero\nimport sample_pkg.bad_bare\n",
        encoding="utf-8",
    )

    rc, report = _run_gate("--src-dir", str(pkg_dir), "--tests-dir", str(tests_dir))
    assert rc == 1
    assert report["ok"] is False
    found = {(item["file"], item["line"], item["kind"]) for item in report["silent_broad_exceptions"]}
    assert ("bad_zero.py", 4, "except Exception") in found
    assert ("bad_bare.py", 4, "bare except") in found


def test_gate_allows_narrowed_and_logged_handlers(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "clean_pkg"
    tests_dir = tmp_path / "tests"
    pkg_dir.mkdir()
    tests_dir.mkdir()

    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "worker.py").write_text(
        "import logging\n"
        "_logger = logging.getLogger(__name__)\n"
        "def narrowed() -> None:\n"
        "    try:\n"
        "        _ = int('x')\n"
        "    except (ValueError, TypeError):\n"
        "        return None\n"
        "def logged() -> bool:\n"
        "    try:\n"
        "        raise RuntimeError('boom')\n"
        "    except Exception as exc:\n"
        "        _logger.debug('handled: %s', type(exc).__name__)\n"
        "        return False\n",
        encoding="utf-8",
    )
    (pkg_dir / "caller.py").write_text(
        "from clean_pkg.worker import narrowed, logged\n"
        "def run() -> bool:\n"
        "    narrowed()\n"
        "    return logged()\n",
        encoding="utf-8",
    )
    (tests_dir / "test_caller.py").write_text(
        "from clean_pkg.caller import run\n",
        encoding="utf-8",
    )

    rc, report = _run_gate("--src-dir", str(pkg_dir), "--tests-dir", str(tests_dir))
    assert rc == 0, json.dumps(report, indent=2)
    assert report["ok"] is True
    assert report["silent_broad_exceptions"] == []
    assert report["dead_modules"] == []


def test_gate_fails_closed_on_dead_module_and_reports_src_orphan(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "shelf_pkg"
    tests_dir = tmp_path / "tests"
    pkg_dir.mkdir()
    tests_dir.mkdir()

    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "dead_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
    (pkg_dir / "tests_only_mod.py").write_text("VALUE = 7\n", encoding="utf-8")
    (tests_dir / "test_only.py").write_text(
        "from shelf_pkg.tests_only_mod import VALUE\n",
        encoding="utf-8",
    )

    rc, report = _run_gate("--src-dir", str(pkg_dir), "--tests-dir", str(tests_dir))
    assert rc == 1
    assert report["ok"] is False
    assert [m["file"] for m in report["dead_modules"]] == ["dead_mod.py"]
    assert [m["file"] for m in report["src_orphan_shelfware"]] == ["tests_only_mod.py"]

    (pkg_dir / "dead_mod.py").unlink()
    rc_after, report_after = _run_gate("--src-dir", str(pkg_dir), "--tests-dir", str(tests_dir))
    assert rc_after == 0
    assert report_after["ok"] is True
    assert report_after["dead_modules"] == []
    assert [m["file"] for m in report_after["src_orphan_shelfware"]] == ["tests_only_mod.py"]


def test_secrets_resolve_secret_narrowed_and_logged(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    env_var = "MM3_TEST_MISSING_SECRET"
    monkeypatch.delenv(env_var, raising=False)

    monkeypatch.setitem(sys.modules, "keyring", None)
    with caplog.at_level(logging.DEBUG, logger=secrets_mod.__name__):
        assert secrets_mod.resolve_secret(env_var) is None
    assert any("ModuleNotFoundError" in rec.message for rec in caplog.records)

    caplog.clear()
    fake_keyring = types.ModuleType("keyring")

    def _boom_runtime(_service: str, _key: str) -> str:
        raise RuntimeError("sensitive-detail-must-not-appear")

    fake_keyring.get_password = _boom_runtime  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    with caplog.at_level(logging.DEBUG, logger=secrets_mod.__name__):
        assert secrets_mod.resolve_secret(env_var) is None
    assert any("RuntimeError" in rec.message for rec in caplog.records)
    assert all("sensitive-detail-must-not-appear" not in rec.message for rec in caplog.records)

    class _UnexpectedKeyringFailure(Exception):
        pass

    def _boom_unexpected(_service: str, _key: str) -> str:
        raise _UnexpectedKeyringFailure("not-swallowed")

    fake_keyring.get_password = _boom_unexpected  # type: ignore[attr-defined]
    with pytest.raises(_UnexpectedKeyringFailure):
        secrets_mod.resolve_secret(env_var)


def test_agentic_engine_is_process_route_narrowed_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _FailingRouter:
        def resolve(self, _need: str) -> Any:
            raise RuntimeError("route unavailable")

    with caplog.at_level(logging.DEBUG, logger=engine_mod.__name__):
        assert engine_mod._is_process_route(_FailingRouter(), "s2_fast", {}) is False
    assert any("RuntimeError" in rec.message for rec in caplog.records)

    class _UnexpectedRouteError(Exception):
        pass

    class _UnexpectedRouter:
        def resolve(self, _need: str) -> Any:
            raise _UnexpectedRouteError("must propagate")

    with pytest.raises(_UnexpectedRouteError):
        engine_mod._is_process_route(_UnexpectedRouter(), "s2_fast", {})


def test_depot_try_build_router_narrowed_and_logged(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import smartscript_depot.config.router as router_mod

    class _BrokenRouter:
        def __init__(self) -> None:
            raise RuntimeError("router init failed")

    monkeypatch.setattr(router_mod, "CapabilityRouter", _BrokenRouter)
    with caplog.at_level(logging.DEBUG, logger=depot_mod.__name__):
        assert depot_mod._try_build_router() is None
    assert any("RuntimeError" in rec.message for rec in caplog.records)

    class _UnexpectedInitError(Exception):
        pass

    class _UnexpectedBrokenRouter:
        def __init__(self) -> None:
            raise _UnexpectedInitError("must propagate")

    monkeypatch.setattr(router_mod, "CapabilityRouter", _UnexpectedBrokenRouter)
    with pytest.raises(_UnexpectedInitError):
        depot_mod._try_build_router()
