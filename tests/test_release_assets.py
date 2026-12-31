"""Unit tests for scripts/release_assets.py and .github/workflows/release.yml."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "release_assets.py"
_SPEC = importlib.util.spec_from_file_location("release_assets", _SCRIPT_PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
release_assets = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(release_assets)


def _write_fake_artifacts(dist_dir: Path) -> tuple[Path, Path]:
    dist_dir.mkdir(parents=True, exist_ok=True)
    wheel = dist_dir / "smartscript_depot-0.5.0-py3-none-any.whl"
    sdist = dist_dir / "smartscript_depot-0.5.0.tar.gz"
    wheel.write_bytes(b"fake-wheel-bytes")
    sdist.write_bytes(b"fake-sdist-bytes")
    return wheel, sdist


def test_generate_sha256sums_deterministic_lf_sorted(tmp_path: Path) -> None:
    wheel, sdist = _write_fake_artifacts(tmp_path)

    checksums_path = release_assets.generate_sha256sums(tmp_path)
    raw = checksums_path.read_bytes()

    assert b"\r" not in raw
    text = raw.decode("utf-8")
    lines = text.splitlines()
    assert len(lines) == 2

    expected = [
        f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}",
        f"{hashlib.sha256(sdist.read_bytes()).hexdigest()}  {sdist.name}",
    ]
    assert lines == sorted(expected, key=lambda line: line.split("  ", 1)[1])
    for line in lines:
        _, name = line.split("  ", 1)
        assert "/" not in name
        assert "\\" not in name


def test_verify_sha256sums_passes_on_valid_dist(tmp_path: Path) -> None:
    wheel, sdist = _write_fake_artifacts(tmp_path)
    release_assets.generate_sha256sums(tmp_path)

    verified = release_assets.verify_sha256sums(tmp_path)
    assert verified == sorted([wheel.name, sdist.name])


def test_verify_sha256sums_fails_on_tampered_file(tmp_path: Path) -> None:
    wheel, _ = _write_fake_artifacts(tmp_path)
    release_assets.generate_sha256sums(tmp_path)
    wheel.write_bytes(b"tampered-wheel-bytes")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        release_assets.verify_sha256sums(tmp_path)


def test_verify_sha256sums_fails_on_missing_artifact(tmp_path: Path) -> None:
    _, sdist = _write_fake_artifacts(tmp_path)
    release_assets.generate_sha256sums(tmp_path)
    sdist.unlink()

    with pytest.raises(ValueError, match="Missing artifact"):
        release_assets.verify_sha256sums(tmp_path)


def test_verify_sha256sums_fails_on_path_separator_entry(tmp_path: Path) -> None:
    _write_fake_artifacts(tmp_path)
    digest = "0" * 64
    checksums_path = tmp_path / "SHA256SUMS.txt"
    checksums_path.write_bytes(f"{digest}  ../escape.whl\n".encode())

    with pytest.raises(ValueError, match="Unsafe non-basename"):
        release_assets.verify_sha256sums(tmp_path)


def test_subprocess_kwargs_windows_create_no_window() -> None:
    with (
        patch.object(release_assets.sys, "platform", "win32"),
        patch.object(release_assets.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True),
    ):
        kwargs = release_assets._subprocess_kwargs()
    assert kwargs["creationflags"] == 0x08000000


def test_run_wheel_smoke_invokes_expected_commands(tmp_path: Path) -> None:
    _write_fake_artifacts(tmp_path)
    calls: list[list[str]] = []

    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with (
        patch.object(release_assets.venv, "create"),
        patch.object(release_assets, "_run", side_effect=fake_run),
    ):
        release_assets.run_wheel_smoke(tmp_path)

    assert len(calls) == 4
    assert "install" in calls[0]
    assert "--no-deps" in calls[0]
    assert calls[1][-1] == "--version"
    assert calls[2][-1] == "doctor"
    assert calls[3][1] == "-c"


def test_cli_checksums_and_verify_with_out_dir_alias(tmp_path: Path) -> None:
    _write_fake_artifacts(tmp_path)

    rc = release_assets.main(["--out-dir", str(tmp_path), "--checksums", "--verify"])
    assert rc == 0
    assert (tmp_path / "SHA256SUMS.txt").is_file()


def test_release_workflow_structure() -> None:
    workflow_path = _REPO_ROOT / ".github" / "workflows" / "release.yml"
    content = workflow_path.read_text(encoding="utf-8")

    assert 'tags:' in content
    assert '"v*.*.*"' in content
    assert "check_public_hygiene.py" in content
    assert "ruff check" in content
    assert "pytest -q" in content
    assert "release_assets.py" in content
    assert "dist/*.whl" in content
    assert "dist/*.tar.gz" in content
    assert "dist/SHA256SUMS.txt" in content
