"""Internal cross-platform subprocess helper utilities for native Blood execution."""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import Any

_logger = logging.getLogger(__name__)
_REAP_WAIT_SECONDS = 5.0


def _silent_subprocess_kwargs() -> dict[str, Any]:
    """Return platform-specific kwargs to suppress console windows on Windows."""
    if sys.platform == "win32":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        return {
            "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            "startupinfo": startupinfo,
        }
    return {}


def _close_stream(stream: Any) -> None:
    """Close a subprocess pipe stream cleanly without masking prior errors."""
    if stream is None:
        return
    try:
        stream.close()
    except (OSError, ValueError) as exc:
        _logger.debug("Ignoring error closing subprocess pipe: %s", exc)


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Force-terminate a timed-out subprocess (and its child tree where supported)."""
    if proc.poll() is not None:
        return

    if sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill:
            try:
                subprocess.run(
                    [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=_REAP_WAIT_SECONDS,
                    check=False,
                    shell=False,
                    **_silent_subprocess_kwargs(),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                _logger.warning("taskkill failed for pid=%s: %s", proc.pid, exc)
    elif hasattr(os, "killpg") and hasattr(signal, "SIGKILL"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError as exc:
            _logger.debug("os.killpg failed for pid=%s: %s", proc.pid, exc)

    try:
        if proc.poll() is None:
            proc.kill()
    except ProcessLookupError:
        return
    except OSError as exc:
        _logger.debug("proc.kill failed for pid=%s: %s", proc.pid, exc)


def _reap_after_timeout(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    """Kill, drain/close pipes, and reap a subprocess after timeout or interruption."""
    _terminate_process_tree(proc)
    stdout_bytes = b""
    stderr_bytes = b""
    try:
        out, err = proc.communicate(timeout=_REAP_WAIT_SECONDS)
        stdout_bytes = out if isinstance(out, (bytes, bytearray)) else b""
        stderr_bytes = err if isinstance(err, (bytes, bytearray)) else b""
    except subprocess.TimeoutExpired as exc:
        _logger.warning("Timed out draining pipes for killed subprocess pid=%s", proc.pid)
        stdout_bytes = exc.output if isinstance(exc.output, bytes) else b""
        stderr_bytes = exc.stderr if isinstance(exc.stderr, bytes) else b""
        _close_stream(proc.stdin)
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)
        try:
            proc.wait(timeout=_REAP_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            _logger.warning("Subprocess pid=%s remained unreaped after kill and pipe close", proc.pid)
    except (OSError, ValueError) as exc:
        _logger.warning("Error reaping killed subprocess pid=%s: %s", proc.pid, exc)
    finally:
        _close_stream(proc.stdin)
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)
    return bytes(stdout_bytes), bytes(stderr_bytes)


def decode_utf8_strict(data: bytes | bytearray | None) -> str:
    """Strictly decode UTF-8 bytes (stripping an optional BOM) or raise UnicodeDecodeError."""
    if not data:
        return ""
    return bytes(data).decode("utf-8-sig", errors="strict")


def run_bounded_subprocess(
    argv: Sequence[str],
    *,
    stdin_bytes: bytes | None = None,
    timeout_seconds: float = 15.0,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute ``argv`` with ``shell=False``, raw-byte capture, and guaranteed timeout reaping."""
    if isinstance(argv, (str, bytes)):
        raise TypeError("argv must be a sequence of strings, not str or bytes")
    args = [str(part) for part in argv]
    if not args:
        raise ValueError("argv must not be empty")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive number")

    timeout = float(timeout_seconds)
    popen_kwargs = _silent_subprocess_kwargs()
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(
        args,
        shell=False,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        **popen_kwargs,
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(input=stdin_bytes, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        partial_out, partial_err = _reap_after_timeout(proc)
        raise subprocess.TimeoutExpired(
            cmd=args,
            timeout=timeout,
            output=exc.output if exc.output is not None else partial_out,
            stderr=exc.stderr if exc.stderr is not None else partial_err,
        ) from exc
    except BaseException:
        _reap_after_timeout(proc)
        raise
    finally:
        _close_stream(proc.stdin)
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)

    return subprocess.CompletedProcess(
        args=args,
        returncode=proc.returncode,
        stdout=bytes(stdout_bytes or b""),
        stderr=bytes(stderr_bytes or b""),
    )
