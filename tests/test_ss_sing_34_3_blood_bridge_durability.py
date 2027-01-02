"""Adversarial durability tests for native Blood subprocess reaping and fallback telemetry."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from smartscript_depot.native._subprocess import decode_utf8_strict, run_bounded_subprocess
from smartscript_depot.native.blood_bridge import BloodS0Accelerator


def _write_py_executable(tmp_path: Path, name: str, script_body: str) -> Path:
    """Create a cross-OS executable wrapper that invokes a real Python child script."""
    py_path = tmp_path / f"{name}.py"
    py_path.write_text(script_body, encoding="utf-8")

    if sys.platform == "win32":
        wrapper = tmp_path / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_path}" %*\r\n',
            encoding="utf-8",
        )
        return wrapper

    wrapper = tmp_path / f"{name}.sh"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(stat.S_IRWXU)
    return wrapper


def _is_pid_running(pid: int) -> bool:
    """Return True if ``pid`` still appears alive on the current OS."""
    if sys.platform == "win32":
        tasklist_bin = shutil.which("tasklist")
        if not tasklist_bin:
            return False
        tasklist = subprocess.run(
            [tasklist_bin, "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
            shell=False,
        )
        return str(pid) in (tasklist.stdout or "")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_until_pid_exits(pid: int, timeout_seconds: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if not _is_pid_running(pid):
            return True
        time.sleep(0.05)
    return not _is_pid_running(pid)


# ---------------------------------------------------------------------------
# 1. Direct run_bounded_subprocess cross-OS behavior
# ---------------------------------------------------------------------------


def test_run_bounded_subprocess_captures_raw_bytes_and_validates_inputs() -> None:
    """Raw bytes (including invalid UTF-8) are captured verbatim without crashing."""
    proc = run_bounded_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe\\x00')"],
        timeout_seconds=5.0,
    )
    assert proc.returncode == 0
    assert proc.stdout == b"\xff\xfe\x00"
    assert isinstance(proc.stderr, bytes)

    with pytest.raises(UnicodeDecodeError):
        decode_utf8_strict(proc.stdout)

    assert decode_utf8_strict(b"\xef\xbb\xbf" + b'{"ok":true}') == '{"ok":true}'
    assert decode_utf8_strict(b"") == ""

    with pytest.raises(TypeError):
        run_bounded_subprocess("echo hello")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        run_bounded_subprocess(b"echo hello")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        run_bounded_subprocess([])
    with pytest.raises(ValueError):
        run_bounded_subprocess([sys.executable, "-c", "pass"], timeout_seconds=0)
    with pytest.raises(ValueError):
        run_bounded_subprocess([sys.executable, "-c", "pass"], timeout_seconds=True)


def test_run_bounded_subprocess_kills_and_reaps_hanging_child_tree(tmp_path: Path) -> None:
    """A hanging wrapper+child tree is terminated well before its sleep finishes."""
    pid_file = tmp_path / "child.pid"
    script = (
        "import os, pathlib, sys, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "sys.stdout.write('started\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(30.0)\n"
    )
    exe = _write_py_executable(tmp_path, "hang_tree", script)

    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_bounded_subprocess([str(exe)], timeout_seconds=0.6)
    elapsed = time.monotonic() - started

    assert elapsed < 10.0, f"timeout reaping took too long: {elapsed:.2f}s"
    if pid_file.is_file():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert _wait_until_pid_exits(child_pid), f"grandchild pid={child_pid} leaked after timeout"


# ---------------------------------------------------------------------------
# 2. BloodS0Accelerator timeout, corrupt stdout, nonzero exit, missing binary
# ---------------------------------------------------------------------------


def test_hanging_child_timeout_reaps_and_falls_back(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Hanging native child is killed/reaped and triggers fallback_reason=='timeout'."""
    pid_file = tmp_path / "hang_s0.pid"
    script = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "time.sleep(30.0)\n"
    )
    exe = _write_py_executable(tmp_path, "oneshot_hang", script)
    accel = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=0.6)

    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        started = time.monotonic()
        receipt_pure = accel.run_s0("query_norm", {"query": "  Hello   Timeout  "})
        elapsed_pure = time.monotonic() - started

    assert elapsed_pure < 10.0
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "timeout"
    assert receipt_pure["result"]["normalized"] == "hello timeout"
    assert any("reason=timeout" in rec.message for rec in caplog.records)

    if pid_file.is_file():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert _wait_until_pid_exits(child_pid), f"child pid={child_pid} still alive after timeout"

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_non_pure = accel.run_s0("extract", {"step_id": "s-timeout"})
    assert receipt_non_pure["ok"] is False
    assert receipt_non_pure["backend"] == "python_fallback"
    assert receipt_non_pure["used_native"] is False
    assert receipt_non_pure["fallback_reason"] == "timeout"
    assert "native_subprocess_timeout" in receipt_non_pure["error"]
    assert any("reason=timeout" in rec.message for rec in caplog.records)


def test_invalid_utf8_stdout_fails_closed_and_falls_back(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Invalid UTF-8 bytes (b'\\xff\\xfe\\x00') emit fallback_reason=='corrupt_json'."""
    script = (
        "import sys\n"
        "sys.stdout.buffer.write(b'\\xff\\xfe\\x00')\n"
        "sys.stdout.buffer.flush()\n"
    )
    exe = _write_py_executable(tmp_path, "oneshot_invalid_utf8", script)
    accel = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=5.0)

    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_pure = accel.run_s0("query_norm", {"query": "  Utf8   Fallback  "})
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "corrupt_json"
    assert receipt_pure["result"]["normalized"] == "utf8 fallback"
    assert any("reason=corrupt_json" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_non_pure = accel.run_s0("extract", {"step_id": "s-bad-utf8"})
    assert receipt_non_pure["ok"] is False
    assert receipt_non_pure["used_native"] is True
    assert receipt_non_pure["error"] == "invalid_native_utf8"
    assert receipt_non_pure["fallback_reason"] == "corrupt_json"
    assert any("reason=corrupt_json" in rec.message for rec in caplog.records)


@pytest.mark.parametrize(
    ("name", "raw_stdout"),
    [
        ("truncated_json", '{"normalized": "cut'),
        ("malformed_json", "{not-valid-json"),
        ("unexpected_list_shape", '["not", "an", "object"]'),
        ("unexpected_scalar_shape", "42"),
    ],
)
def test_corrupt_or_unexpected_json_emits_corrupt_json_fallback(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    name: str,
    raw_stdout: str,
) -> None:
    """Truncated, malformed, or non-object JSON emits fallback_reason=='corrupt_json'."""
    script = (
        "import sys\n"
        f"sys.stdout.write({raw_stdout!r})\n"
        "sys.stdout.flush()\n"
    )
    exe = _write_py_executable(tmp_path, f"oneshot_{name}", script)
    accel = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=5.0)

    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_pure = accel.run_s0("query_norm", {"query": "  Clean   Fallback  "})
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "corrupt_json"
    assert receipt_pure["result"]["normalized"] == "clean fallback"
    assert any("reason=corrupt_json" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_non_pure = accel.run_s0("extract", {"step_id": f"s-{name}"})
    assert receipt_non_pure["ok"] is False
    assert receipt_non_pure["used_native"] is True
    assert receipt_non_pure["error"] == "malformed_native_json"
    assert receipt_non_pure["fallback_reason"] == "corrupt_json"
    assert receipt_non_pure["raw_output"] == raw_stdout
    assert any("reason=corrupt_json" in rec.message for rec in caplog.records)


def test_nonzero_exit_emits_nonzero_exit_fallback(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Non-zero child exit emits fallback_reason=='nonzero_exit' and falls back cleanly."""
    script = "import sys\nsys.stderr.write('boom\\n')\nsys.exit(7)\n"
    exe = _write_py_executable(tmp_path, "oneshot_exit7", script)
    accel = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=5.0)

    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_pure = accel.run_s0("query_norm", {"query": "  Exit   Seven  "})
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "nonzero_exit"
    assert receipt_pure["result"]["normalized"] == "exit seven"
    assert any("reason=nonzero_exit" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_non_pure = accel.run_s0("extract", {"step_id": "s-exit7"})
    assert receipt_non_pure["ok"] is False
    assert receipt_non_pure["backend"] == "python_fallback"
    assert receipt_non_pure["used_native"] is False
    assert receipt_non_pure["error"] == "native_execution_failed"
    assert receipt_non_pure["fallback_reason"] == "nonzero_exit"
    assert receipt_non_pure["blood_returncode"] == 7
    assert receipt_non_pure["stderr"] == "boom"
    assert any("reason=nonzero_exit" in rec.message for rec in caplog.records)


def test_empty_stdout_emits_empty_output_fallback(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Exit code 0 with empty stdout emits fallback_reason=='empty_output'."""
    script = "import sys\nsys.exit(0)\n"
    exe = _write_py_executable(tmp_path, "oneshot_empty", script)
    accel = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=5.0)

    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_pure = accel.run_s0("query_norm", {"query": "  Empty   Out  "})
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "empty_output"
    assert receipt_pure["result"]["normalized"] == "empty out"
    assert any("reason=empty_output" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_non_pure = accel.run_s0("extract", {"step_id": "s-empty"})
    assert receipt_non_pure["ok"] is False
    assert receipt_non_pure["error"] == "empty_native_output"
    assert receipt_non_pure["fallback_reason"] == "empty_output"
    assert any("reason=empty_output" in rec.message for rec in caplog.records)


def test_missing_binary_emits_binary_unavailable_fallback(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Offline and missing binary paths emit fallback_reason=='binary_unavailable'."""
    accel_offline = BloodS0Accelerator(binary_path="", timeout_seconds=5.0)
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_pure = accel_offline.run_s0("query_norm", {"query": "  Offline   Mode  "})
    assert receipt_pure["ok"] is True
    assert receipt_pure["backend"] == "python_fast_path"
    assert receipt_pure["used_native"] is False
    assert receipt_pure["fallback_reason"] == "binary_unavailable"
    assert receipt_pure["result"]["normalized"] == "offline mode"
    assert any("reason=binary_unavailable" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_builtin = accel_offline.run_s0("hash_check", {"k": "v"})
    assert receipt_builtin["ok"] is True
    assert receipt_builtin["backend"] == "python_fallback"
    assert receipt_builtin["used_native"] is False
    assert receipt_builtin["fallback_reason"] == "binary_unavailable"
    assert any("reason=binary_unavailable" in rec.message for rec in caplog.records)

    missing_exe = str(tmp_path / "missing_blood_binary_xyz")
    accel_missing = BloodS0Accelerator(binary_path=missing_exe, timeout_seconds=5.0)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_missing_pure = accel_missing.run_s0("query_norm", {"query": "  Missing   Bin  "})
    assert receipt_missing_pure["ok"] is True
    assert receipt_missing_pure["backend"] == "python_fast_path"
    assert receipt_missing_pure["used_native"] is False
    assert receipt_missing_pure["fallback_reason"] == "binary_unavailable"
    assert receipt_missing_pure["result"]["normalized"] == "missing bin"
    assert any("reason=binary_unavailable" in rec.message for rec in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.native.blood_bridge"):
        receipt_unknown = accel_offline.run_s0("unknown_native_op", {"k": "v"})
    assert receipt_unknown["ok"] is False
    assert receipt_unknown["error"] == "native_binary_unavailable"
    assert receipt_unknown["fallback_reason"] == "binary_unavailable"
    assert any("reason=binary_unavailable" in rec.message for rec in caplog.records)
