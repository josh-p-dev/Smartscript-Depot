"""Hardening tests for native Blood S0 subprocess, UTF-8, fail-closed, and cache behavior."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.native._subprocess import _silent_subprocess_kwargs
from smartscript_depot.native.blood_bridge import BloodS0Accelerator
from smartscript_depot.native.capability import (
    NativeCapabilityReportV1,
    clear_capability_cache,
    probe_native_capabilities,
)
from smartscript_depot.native.compiler import S0BuildCache, compile_s0_node_to_blood
from smartscript_depot.native.persistent_worker import (
    PersistentS0Worker,
    PersistentS0WorkerPool,
)


def _write_py_executable(tmp_path: Path, name: str, script_body: str) -> Path:
    """Create a cross-platform executable wrapper invoking a temporary Python child script."""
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


def _offline_report() -> NativeCapabilityReportV1:
    return NativeCapabilityReportV1(
        blood_available=False,
        binary_path=None,
        binary_sha256=None,
        version=None,
        protocol_version="none",
        persistent_ndjson_supported=False,
        supported_opcodes=(),
        probed_utc="2026-01-01T00:00:00+00:00",
        probe_duration_ms=0.0,
        probe_error=None,
    )


# ---------------------------------------------------------------------------
# 1. Silent Windows subprocess kwargs & capability probe hardening
# ---------------------------------------------------------------------------


def test_silent_subprocess_kwargs_win32(monkeypatch: pytest.MonkeyPatch) -> None:
    """On win32, _silent_subprocess_kwargs enables CREATE_NO_WINDOW and SW_HIDE."""
    monkeypatch.setattr(sys, "platform", "win32")

    if not hasattr(subprocess, "STARTUPINFO"):

        class _DummyStartupInfo:
            def __init__(self) -> None:
                self.dwFlags = 0
                self.wShowWindow = 0

        monkeypatch.setattr(subprocess, "STARTUPINFO", _DummyStartupInfo, raising=False)
    if not hasattr(subprocess, "STARTF_USESHOWWINDOW"):
        monkeypatch.setattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001, raising=False)
    if not hasattr(subprocess, "CREATE_NO_WINDOW"):
        monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    if not hasattr(subprocess, "SW_HIDE"):
        monkeypatch.setattr(subprocess, "SW_HIDE", 0, raising=False)

    kwargs = _silent_subprocess_kwargs()
    assert kwargs["creationflags"] & subprocess.CREATE_NO_WINDOW
    startupinfo = kwargs["startupinfo"]
    assert startupinfo.dwFlags & subprocess.STARTF_USESHOWWINDOW
    assert startupinfo.wShowWindow == subprocess.SW_HIDE


def test_silent_subprocess_kwargs_non_win32(monkeypatch: pytest.MonkeyPatch) -> None:
    """On non-Windows platforms, _silent_subprocess_kwargs returns an empty dict."""
    monkeypatch.setattr(sys, "platform", "linux")
    assert _silent_subprocess_kwargs() == {}


def test_probe_native_capabilities_silent_kwargs_only_for_default_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """probe_native_capabilities injects silent/encoding kwargs only for default subprocess.run."""
    fake_bin = tmp_path / "fake_blood"
    fake_bin.write_text("placeholder", encoding="utf-8")
    clear_capability_cache()

    default_calls: list[dict[str, Any]] = []

    def _fake_subprocess_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        default_calls.append(dict(kwargs))
        if "--version" in cmd:
            return SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"opcodes": ["query_norm"], "persistent_ndjson": True}),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)
    report_default = probe_native_capabilities(binary_path=str(fake_bin), use_cache=False)
    assert report_default.blood_available is True
    assert len(default_calls) == 2
    for call_kwargs in default_calls:
        assert call_kwargs.get("encoding") == "utf-8"
        assert call_kwargs.get("errors") in {"strict", "replace"}
        if sys.platform == "win32":
            assert "creationflags" in call_kwargs
            assert "startupinfo" in call_kwargs

    custom_calls: list[dict[str, Any]] = []

    def _custom_runner(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        custom_calls.append(dict(kwargs))
        if "--version" in cmd:
            return SimpleNamespace(returncode=0, stdout="blood 0.0.23\n", stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"opcodes": ["query_norm"], "persistent_ndjson": False}),
            stderr="",
        )

    report_custom = probe_native_capabilities(
        binary_path=str(fake_bin),
        use_cache=False,
        runner=_custom_runner,
    )
    assert report_custom.blood_available is True
    assert len(custom_calls) == 2
    for call_kwargs in custom_calls:
        assert "creationflags" not in call_kwargs
        assert "startupinfo" not in call_kwargs
        assert "encoding" not in call_kwargs
        assert "errors" not in call_kwargs


def test_probe_native_capabilities_strips_utf8_bom(tmp_path: Path) -> None:
    """probe_native_capabilities strips an optional leading UTF-8 BOM from capabilities JSON."""
    fake_bin = tmp_path / "fake_blood_bom"
    fake_bin.write_text("placeholder", encoding="utf-8")
    clear_capability_cache()

    def _bom_runner(cmd: list[str], **_kwargs: Any) -> SimpleNamespace:
        if "--version" in cmd:
            return SimpleNamespace(returncode=0, stdout="\ufeffblood 0.0.23\n", stderr="")
        payload = json.dumps({"opcodes": ["query_norm", "airlock"], "persistent_ndjson": True})
        return SimpleNamespace(returncode=0, stdout=f"\ufeff{payload}", stderr="")

    report = probe_native_capabilities(
        binary_path=str(fake_bin),
        use_cache=False,
        runner=_bom_runner,
    )
    assert report.blood_available is True
    assert report.persistent_ndjson_supported is True
    assert report.supported_opcodes == ("query_norm", "airlock")
    assert report.probe_error is None


# ---------------------------------------------------------------------------
# 2. Oneshot BloodS0Accelerator fail-closed receipts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("with_bom", [False, True])
def test_oneshot_valid_json_with_and_without_bom_and_unicode(tmp_path: Path, with_bom: bool) -> None:
    """Valid UTF-8 JSON (with or without BOM) and non-ASCII Unicode returns ok=True."""
    bom_bytes = "b'\\xef\\xbb\\xbf'" if with_bom else "b''"
    script = (
        "import json, sys\n"
        "data = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
        "out = json.dumps({'echo': data.get('text', ''), 'tag': 'caf\\u00e9 \\U0001f680'}, ensure_ascii=False)\n"
        f"sys.stdout.buffer.write({bom_bytes} + out.encode('utf-8'))\n"
        "sys.stdout.buffer.flush()\n"
    )
    exe = _write_py_executable(tmp_path, f"oneshot_ok_{int(with_bom)}", script)
    acc = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=10.0)
    receipt = acc.run_s0("extract", {"text": "café 🚀"})

    assert receipt["ok"] is True
    assert receipt["used_native"] is True
    assert receipt["backend"] == "blood"
    assert receipt["result"]["echo"] == "café 🚀"
    assert receipt["result"]["tag"] == "café 🚀"


def test_oneshot_malformed_json_fails_closed(tmp_path: Path) -> None:
    """Malformed JSON from native oneshot binary fails closed with raw_output."""
    script = "import sys\nsys.stdout.write('{not-valid-json')\nsys.stdout.flush()\n"
    exe = _write_py_executable(tmp_path, "oneshot_malformed", script)
    acc = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=10.0)
    receipt = acc.run_s0("extract", {"text": "hello"})

    assert receipt["ok"] is False
    assert receipt["used_native"] is True
    assert receipt["error"] == "malformed_native_json"
    assert receipt["raw_output"] == "{not-valid-json"


def test_oneshot_invalid_utf8_stdout_fails_closed(tmp_path: Path) -> None:
    """Invalid raw UTF-8 bytes on stdout fail closed with invalid_native_utf8."""
    script = "import sys\nsys.stdout.buffer.write(b'\\xff\\xfe\\xfd')\nsys.stdout.buffer.flush()\n"
    exe = _write_py_executable(tmp_path, "oneshot_bad_utf8", script)
    acc = BloodS0Accelerator(binary_path=str(exe), timeout_seconds=10.0)
    receipt = acc.run_s0("extract", {"text": "hello"})

    assert receipt["ok"] is False
    assert receipt["used_native"] is True
    assert receipt["error"] == "invalid_native_utf8"


def test_oneshot_invalid_utf8_stderr_does_not_crash(tmp_path: Path) -> None:
    """Invalid UTF-8 on stderr never crashes on success or non-zero failure."""
    ok_script = (
        "import json, sys\n"
        "sys.stderr.buffer.write(b'warn:\\xff\\xfe\\xfd\\n')\n"
        "sys.stderr.buffer.flush()\n"
        "sys.stdout.buffer.write(json.dumps({'status': 'good'}).encode('utf-8'))\n"
        "sys.stdout.buffer.flush()\n"
    )
    ok_exe = _write_py_executable(tmp_path, "oneshot_stderr_ok", ok_script)
    acc_ok = BloodS0Accelerator(binary_path=str(ok_exe), timeout_seconds=10.0)
    receipt_ok = acc_ok.run_s0("extract", {"text": "hello"})

    assert receipt_ok["ok"] is True
    assert receipt_ok["used_native"] is True
    assert receipt_ok["backend"] == "blood"
    assert receipt_ok["result"] == {"status": "good"}

    fail_script = (
        "import sys\n"
        "sys.stderr.buffer.write(b'boom:\\xff\\xfe\\n')\n"
        "sys.stderr.buffer.flush()\n"
        "sys.exit(2)\n"
    )
    fail_exe = _write_py_executable(tmp_path, "oneshot_stderr_fail", fail_script)
    acc_fail = BloodS0Accelerator(binary_path=str(fail_exe), timeout_seconds=10.0)
    receipt_fail = acc_fail.run_s0("extract", {"text": "hello"})

    assert receipt_fail["ok"] is False
    assert receipt_fail["used_native"] is False
    assert receipt_fail["backend"] == "python_fallback"
    assert "\ufffd" in receipt_fail.get("stderr", "")


def test_oneshot_nonzero_and_missing_binary_non_pure_op_fails_closed(tmp_path: Path) -> None:
    """Non-zero exit and missing binary on non-PURE_S0_OPS fail closed."""
    fail_script = "import sys\nsys.stderr.write('failed\\n')\nsys.exit(3)\n"
    fail_exe = _write_py_executable(tmp_path, "oneshot_exit3", fail_script)

    receipt_nonzero = BloodS0Accelerator(binary_path=str(fail_exe), timeout_seconds=10.0).run_s0(
        "extract",
        {"text": "hello"},
    )
    assert receipt_nonzero["ok"] is False
    assert receipt_nonzero["used_native"] is False
    assert receipt_nonzero["backend"] == "python_fallback"
    assert receipt_nonzero.get("error")

    receipt_missing = BloodS0Accelerator(binary_path="", timeout_seconds=10.0).run_s0(
        "unknown_native_op",
        {"text": "hello"},
    )
    assert receipt_missing["ok"] is False
    assert receipt_missing["used_native"] is False
    assert receipt_missing["backend"] == "python_fallback"
    assert receipt_missing["error"] == "native_binary_unavailable"


@pytest.mark.parametrize("action", ["hash_check", "hash"])
def test_oneshot_missing_binary_builtin_hash_ops_execute_python_fallback(action: str) -> None:
    """Missing binary executes hash_check and hash via genuine pure-Python SHA-256."""
    payload: dict[str, Any] = {"step_id": "s1", "params": {"b": 2, "a": 1}}
    receipt = BloodS0Accelerator(binary_path="", timeout_seconds=10.0).run_s0(action, payload)

    expected_sha = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    assert receipt["ok"] is True
    assert receipt["backend"] == "python_fallback"
    assert receipt["used_native"] is False
    assert receipt["action"] == action
    assert receipt["result"]["sha256"] == expected_sha
    assert receipt["result"]["verified"] is True


def test_oneshot_missing_binary_builtin_extract_executes_python_fallback() -> None:
    """Missing binary executes extract via pure-Python fallback with sorted keys and deps."""
    payload: dict[str, Any] = {
        "step_id": "step-extract-1",
        "params": {"mode": "strict", "limit": 5},
        "context": {"zeta": 1, "alpha": 2, "mid": 3},
        "deps": {"dep_c": {"ok": True}, "dep_a": {"ok": True}, "dep_b": {"ok": True}},
    }
    receipt = BloodS0Accelerator(binary_path="", timeout_seconds=10.0).run_s0("extract", payload)

    assert receipt["ok"] is True
    assert receipt["backend"] == "python_fallback"
    assert receipt["used_native"] is False
    assert receipt["result"] == {
        "step_id": "step-extract-1",
        "params": {"mode": "strict", "limit": 5},
        "context_keys": ["alpha", "mid", "zeta"],
        "deps": ["dep_a", "dep_b", "dep_c"],
    }


@pytest.mark.parametrize("action", ["echo", "step_echo"])
@pytest.mark.parametrize(
    "payload",
    [
        {"step_id": "s-echo", "params": {"msg": "hello", "count": 2}},
        {"msg": "direct", "flag": True},
    ],
)
def test_oneshot_missing_binary_builtin_echo_ops_execute_python_fallback(
    action: str,
    payload: dict[str, Any],
) -> None:
    """Missing binary executes echo and step_echo with or without a params key."""
    receipt = BloodS0Accelerator(binary_path="", timeout_seconds=10.0).run_s0(action, payload)

    assert receipt["ok"] is True
    assert receipt["backend"] == "python_fallback"
    assert receipt["used_native"] is False
    assert receipt["result"] == {"echo": payload.get("params", payload)}


def test_oneshot_nonzero_and_missing_binary_pure_op_executes_python_fast_path(tmp_path: Path) -> None:
    """Non-zero exit and missing binary on PURE_S0_OPS fall back to python_fast_path."""
    fail_script = "import sys\nsys.exit(3)\n"
    fail_exe = _write_py_executable(tmp_path, "oneshot_pure_exit3", fail_script)

    receipt_nonzero = BloodS0Accelerator(binary_path=str(fail_exe), timeout_seconds=10.0).run_s0(
        "query_norm",
        {"query": "  Hello   World  "},
    )
    assert receipt_nonzero["ok"] is True
    assert receipt_nonzero["used_native"] is False
    assert receipt_nonzero["backend"] == "python_fast_path"
    assert receipt_nonzero["result"]["normalized"] == "hello world"

    receipt_missing = BloodS0Accelerator(binary_path="", timeout_seconds=10.0).run_s0(
        "query_norm",
        {"query": "  Hello   World  "},
    )
    assert receipt_missing["ok"] is True
    assert receipt_missing["used_native"] is False
    assert receipt_missing["backend"] == "python_fast_path"
    assert receipt_missing["result"]["normalized"] == "hello world"


# ---------------------------------------------------------------------------
# 3. PersistentS0Worker hardening
# ---------------------------------------------------------------------------


def test_persistent_worker_bom_and_unicode_ndjson(tmp_path: Path) -> None:
    """PersistentS0Worker handles UTF-8 BOM-prefixed NDJSON and non-ASCII Unicode."""
    worker_script = tmp_path / "ndjson_bom_worker.py"
    worker_script.write_text(
        "import json, sys\n"
        "for raw in sys.stdin.buffer:\n"
        "    line = raw.decode('utf-8').strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    resp = {\n"
        "        'id': req['id'],\n"
        "        'ok': True,\n"
        "        'result': {'normalized': req['payload'].get('query', ''), 'label': 'caf\\u00e9 \\U0001f680'},\n"
        "    }\n"
        "    out = json.dumps(resp, ensure_ascii=False).encode('utf-8')\n"
        "    sys.stdout.buffer.write(b'\\xef\\xbb\\xbf' + out + b'\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )

    with PersistentS0Worker(command=[sys.executable, str(worker_script)], timeout_seconds=5.0) as worker:
        receipt = worker.call("query_norm", {"query": "café 🚀"})

    assert receipt.ok is True
    assert receipt.used_native is True
    assert receipt.backend == "persistent_native"
    assert receipt.result["normalized"] == "café 🚀"
    assert receipt.result["label"] == "café 🚀"


def test_persistent_worker_invalid_utf8_stdout_and_stderr_fail_closed(tmp_path: Path) -> None:
    """Invalid UTF-8 on stdout falls back to Python; invalid UTF-8 on stderr does not crash drainer."""
    worker_script = tmp_path / "ndjson_bad_utf8_worker.py"
    worker_script.write_text(
        "import sys\n"
        "for raw in sys.stdin.buffer:\n"
        "    if not raw.strip():\n"
        "        continue\n"
        "    sys.stderr.buffer.write(b'bad-stderr:\\xff\\xfe\\n')\n"
        "    sys.stderr.buffer.flush()\n"
        "    sys.stdout.buffer.write(b'\\xff\\xfe\\xfd\\n')\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )

    with PersistentS0Worker(
        command=[sys.executable, str(worker_script)],
        timeout_seconds=5.0,
        restart_limit=0,
    ) as worker:
        receipt = worker.call("query_norm", {"query": "  Clean   Text  "})

    assert receipt.ok is True
    assert receipt.used_native is False
    assert receipt.backend == "python_fallback"
    assert receipt.result["normalized"] == "clean text"


def test_persistent_worker_generation_token_prevents_stale_error_overwrite(tmp_path: Path) -> None:
    """Stale worker generation cannot overwrite a respawned worker's _last_error."""
    worker_script = tmp_path / "ndjson_gen_worker.py"
    worker_script.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    line = raw.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    resp = {'id': req['id'], 'ok': True, 'result': {'pong': True}}\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    with PersistentS0Worker(command=[sys.executable, str(worker_script)], timeout_seconds=5.0) as worker:
        assert worker.start() is True
        gen_first_spawn = worker._generation
        assert gen_first_spawn > 0

        worker.close()
        gen_after_terminate = worker._generation
        assert gen_after_terminate > gen_first_spawn

        assert worker.start() is True
        gen_second_spawn = worker._generation
        assert gen_second_spawn > gen_after_terminate

        worker._set_last_error_for_gen(gen_second_spawn, "current_error")
        assert worker.health().last_error == "current_error"

        worker._set_last_error_for_gen(gen_first_spawn, "stale_error")
        assert worker.health().last_error == "current_error"


# ---------------------------------------------------------------------------
# 4. PersistentS0WorkerPool dynamic sizing
# ---------------------------------------------------------------------------


def test_persistent_worker_pool_default_size_derives_from_cpu_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default pool_size=None uses max(1, os.cpu_count() or 1) with no invented cap of 4."""
    report = _offline_report()

    monkeypatch.setattr(os, "cpu_count", lambda: 16)
    with PersistentS0WorkerPool(pool_size=None, capability_report=report) as pool_16:
        assert pool_16.health()["pool_size"] == 16

    monkeypatch.setattr(os, "cpu_count", lambda: None)
    with PersistentS0WorkerPool(pool_size=None, capability_report=report) as pool_1:
        assert pool_1.health()["pool_size"] == 1


# ---------------------------------------------------------------------------
# 5. S0BuildCache BOM reading & compiler.py public hygiene
# ---------------------------------------------------------------------------


def test_s0_build_cache_reads_utf8_bom_prefixed_files(tmp_path: Path) -> None:
    """S0BuildCache.get() cleanly reads UTF-8-BOM-prefixed .json and .blood files."""
    writer_cache = S0BuildCache(cache_dir=tmp_path)
    artifact = compile_s0_node_to_blood({"op": "query_norm"}, cache=writer_cache)

    json_path = tmp_path / f"{artifact.spec_sha256}.json"
    blood_path = tmp_path / f"{artifact.spec_sha256}.blood"
    bom = b"\xef\xbb\xbf"
    json_path.write_bytes(bom + json_path.read_bytes())
    blood_path.write_bytes(bom + blood_path.read_bytes())

    reader_cache = S0BuildCache(cache_dir=tmp_path)
    loaded = reader_cache.get(artifact.spec_sha256)
    assert loaded is not None
    assert loaded.cache_hit is True
    assert loaded.op == "query_norm"
    assert not loaded.blood_source.startswith("\ufeff")
    assert loaded.blood_source == artifact.blood_source


def test_compiler_source_zero_literal_home_marker_while_airlock_emits_it() -> None:
    """compiler.py has zero literal host-path markers, while airlock codegen still emits it."""
    compiler_path = (
        Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "native" / "compiler.py"
    )
    source_text = compiler_path.read_text(encoding="utf-8")
    home_marker = "/" + "home/"

    assert home_marker not in source_text

    artifact = compile_s0_node_to_blood({"op": "airlock"})
    assert f'.Some("{home_marker}")' in artifact.blood_source
