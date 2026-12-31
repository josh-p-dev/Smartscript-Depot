"""Tests for public hygiene checker, cross-OS CI workflow, and offline benchmark harnesses."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_HYGIENE_SCRIPT = _REPO_ROOT / "scripts" / "check_public_hygiene.py"
_CI_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "ci.yml"
_V020_BENCH = _REPO_ROOT / "benchmarks" / "run_v020_bench.py"
_BLOOD_BENCH = _REPO_ROOT / "benchmarks" / "bench_blood_native.py"


def _win_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows subprocess kwargs to suppress console windows on win32."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _run_python(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Invoke a Python script via sys.executable with explicit UTF-8 decoding."""
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(cwd) if cwd is not None else str(_REPO_ROOT),
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        **_win_subprocess_kwargs(),
    )


def _load_module(name: str, path: Path) -> Any:
    """Dynamically load a standalone script module by file path."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        msg = f"Could not load module spec from {path}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_hygiene_passes_on_real_repo() -> None:
    """The public hygiene script must exit 0 on the repository itself."""
    assert _HYGIENE_SCRIPT.is_file(), "scripts/check_public_hygiene.py is missing"
    proc = _run_python([str(_HYGIENE_SCRIPT), "--root", str(_REPO_ROOT)])
    assert proc.returncode == 0, f"Hygiene check failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("win_drive_path", "path = '" + "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "notes.txt'\n"),
        ("posix_users_path", "path = '" + "/" + "Users" + "/" + "alice" + "/" + "notes.txt'\n"),
        ("posix_home_path", "path = '" + "/" + "home" + "/" + "bob" + "/" + "project'\n"),
        ("openai_sk_secret", "token = '" + "sk-" + "1234567890" + "abcdefghijklmnop1234'\n"),
        ("github_ghp_secret", "token = '" + "ghp_" + "1234567890" + "abcdefghijklmnop1234567890'\n"),
        ("aws_akia_secret", "key = '" + "AKIA" + "IOSFODNN7EXAMPLE'\n"),
        ("pem_private_key", "header = '" + "-----BEGIN " + "RSA PRIVATE KEY-----'\n"),
    ],
)
def test_hygiene_catches_synthetic_paths_and_secrets(tmp_path: Path, label: str, payload: str) -> None:
    """Synthetic host paths and secret patterns must be caught with a non-zero exit code."""
    target = tmp_path / f"sample_{label}.py"
    target.write_text(payload, encoding="utf-8")
    proc = _run_python([str(_HYGIENE_SCRIPT), "--root", str(tmp_path), "--paths", str(target)])
    assert proc.returncode != 0, f"Expected hygiene checker to flag {label}, got exit 0.\nstdout:\n{proc.stdout}"


def test_hygiene_fails_closed_on_invalid_utf8(tmp_path: Path) -> None:
    """Unreadable or invalid UTF-8 text files must fail closed with non-zero exit."""
    bad_file = tmp_path / "invalid_encoding.py"
    bad_file.write_bytes(b"\xff\xfe\x00\x01not-valid-utf8\x80\x81")
    proc = _run_python([str(_HYGIENE_SCRIPT), "--root", str(tmp_path), "--paths", str(bad_file)])
    assert proc.returncode != 0, "Expected hygiene checker to fail closed on invalid UTF-8"


def test_hygiene_skips_binary_extensions(tmp_path: Path) -> None:
    """Known binary extensions such as .png must be skipped cleanly."""
    img = tmp_path / "asset.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe\x00\x01")
    proc = _run_python([str(_HYGIENE_SCRIPT), "--root", str(tmp_path), "--paths", str(img)])
    assert proc.returncode == 0, (
        f"Expected .png to be skipped cleanly.\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )


def test_ci_workflow_cross_os_and_gates() -> None:
    """CI workflow must enforce cross-OS matrix, Python versions, hygiene, docs, S310, and wheel-smoke."""
    content = _CI_WORKFLOW.read_text(encoding="utf-8")
    required_markers = (
        "ubuntu-latest",
        "windows-latest",
        "3.11",
        "3.12",
        "3.13",
        "check_public_hygiene.py",
        "generate_mcp_docs.py --check",
        "S310",
        "wheel-smoke",
    )
    missing = [marker for marker in required_markers if marker not in content]
    assert not missing, f"CI workflow missing required markers: {missing}"


def test_run_v020_bench_offline_receipt(tmp_path: Path) -> None:
    """benchmarks/run_v020_bench.py runs cleanly offline and emits a valid JSON receipt."""
    iterations = 5
    out_file = tmp_path / "v020_receipt.json"
    proc = _run_python([str(_V020_BENCH), "--iterations", str(iterations), "--out", str(out_file)])
    assert proc.returncode == 0, f"v020 bench failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"

    receipt = json.loads(proc.stdout)
    assert receipt["schema_version"] == "ssdepot_bench_receipt.v1"
    assert receipt["iterations"] == iterations
    assert "s0_fast_path" in receipt["benchmarks"]
    assert "constitution_airlock_scan" in receipt["benchmarks"]
    assert receipt["live_probe"]["status"] == "skipped"
    assert json.loads(out_file.read_text(encoding="utf-8")) == receipt


def test_run_v020_bench_reads_jev_api_base(monkeypatch: pytest.MonkeyPatch) -> None:
    """run_v020_bench.py must check JEV_API_BASE (and not legacy JEV_BASE_URL)."""
    source = _V020_BENCH.read_text(encoding="utf-8")
    assert "JEV_API_BASE" in source
    assert "JEV_BASE_URL" not in source

    mod = _load_module("run_v020_bench_test_mod", _V020_BENCH)
    synthetic_key = "jev_" + "synthetic0000"
    monkeypatch.setenv("JEV_API_KEY", synthetic_key)
    monkeypatch.setenv("JEV_API_BASE", "https://example.invalid/jev")
    monkeypatch.delenv("JEV_BASE_URL", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    probe = mod._run_live_probe(True)
    assert probe["status"] == "keys_present"
    assert probe["jev_configured"] is True
    assert probe["jev_api_base_set"] is True

    monkeypatch.delenv("JEV_API_BASE", raising=False)
    monkeypatch.setenv("JEV_BASE_URL", "https://legacy.invalid/jev")
    probe_legacy = mod._run_live_probe(True)
    assert probe_legacy["jev_api_base_set"] is False


def test_bench_blood_native_offline_receipt(tmp_path: Path) -> None:
    """benchmarks/bench_blood_native.py runs cleanly offline and emits a valid JSON receipt."""
    iterations = 5
    oneshot_iterations = 2
    out_file = tmp_path / "blood_receipt.json"
    proc = _run_python(
        [
            str(_BLOOD_BENCH),
            "--iterations",
            str(iterations),
            "--oneshot-iterations",
            str(oneshot_iterations),
            "--out",
            str(out_file),
        ]
    )
    assert proc.returncode == 0, f"blood bench failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"

    receipt = json.loads(proc.stdout)
    assert receipt["schema_version"] == "ssdepot_blood_native_bench.v1"
    assert receipt["iterations"] == iterations
    assert receipt["oneshot_iterations"] == oneshot_iterations
    benchmarks = receipt["benchmarks"]
    assert "python_s0_fast_path" in benchmarks
    assert "persistent_ndjson_ipc" in benchmarks
    assert "oneshot_subprocess_baseline" in benchmarks
    assert "persistent_vs_oneshot_speedup_x" in receipt
    assert "blood_probe" in receipt
    assert json.loads(out_file.read_text(encoding="utf-8")) == receipt
