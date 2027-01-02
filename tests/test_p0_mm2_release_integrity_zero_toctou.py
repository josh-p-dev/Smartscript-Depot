"""Tests for P0-SS-MM-2 zero-TOCTOU release asset integrity and post-upload gate."""

from __future__ import annotations

import hashlib
import importlib.util
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "release_assets.py"
_SPEC = importlib.util.spec_from_file_location("release_assets_mm2", _SCRIPT_PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
release_assets = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(release_assets)


def _write_artifacts(
    dist_dir: Path,
    version: str = "0.38.1",
    *,
    wheel_bytes: bytes = b"wheel-payload",
    sdist_bytes: bytes = b"sdist-payload",
) -> tuple[Path, Path]:
    dist_dir.mkdir(parents=True, exist_ok=True)
    wheel = dist_dir / f"smartscript_depot-{version}-py3-none-any.whl"
    sdist = dist_dir / f"smartscript_depot-{version}.tar.gz"
    wheel.write_bytes(wheel_bytes)
    sdist.write_bytes(sdist_bytes)
    return wheel, sdist


def _make_gh_download_mock(source_dir: Path, recorded_cmds: list[list[str]]):
    def fake_run(
        cmd: list[str],
        *,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        if cmd[:3] != ["gh", "release", "download"]:
            msg = f"Unexpected command: {cmd}"
            raise AssertionError(msg)
        dir_index = cmd.index("--dir")
        target_dir = Path(cmd[dir_index + 1])
        target_dir.mkdir(parents=True, exist_ok=True)
        for item in source_dir.iterdir():
            if item.is_file():
                shutil.copy2(item, target_dir / item.name)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    return fake_run


def test_verify_sha256sums_valid_with_expected_version(tmp_path: Path) -> None:
    wheel, sdist = _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)

    verified = release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")
    assert verified == sorted([wheel.name, sdist.name])


def test_verify_sha256sums_fails_on_missing_artifact(tmp_path: Path) -> None:
    _, sdist = _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)
    sdist.unlink()

    with pytest.raises(ValueError, match="Missing artifact"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_tampered_digest(tmp_path: Path) -> None:
    wheel, _ = _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)
    wheel.write_bytes(b"corrupted-wheel-payload")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_crlf_line_endings(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    checksums_path = release_assets.generate_sha256sums(tmp_path)
    raw = checksums_path.read_bytes()
    checksums_path.write_bytes(raw.replace(b"\n", b"\r\n"))

    with pytest.raises(ValueError, match="LF line endings only"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


@pytest.mark.parametrize(
    "bad_name",
    [
        ".." + "/escape.whl",
        ".." + "\\escape.whl",
        "sub" + "/nested.whl",
        "sub" + "\\nested.whl",
        "drive" + ":evil.whl",
    ],
)
def test_verify_sha256sums_fails_on_path_traversal_names(
    tmp_path: Path,
    bad_name: str,
) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    digest = hashlib.sha256(b"x").hexdigest()
    (tmp_path / "SHA256SUMS.txt").write_bytes(f"{digest}  {bad_name}\n".encode())

    with pytest.raises(ValueError, match="Unsafe non-basename"):
        release_assets.verify_sha256sums(tmp_path)


def test_verify_sha256sums_fails_on_unlisted_extra_wheel(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)
    stale_wheel = tmp_path / "smartscript_depot-0.38.0-py3-none-any.whl"
    stale_wheel.write_bytes(b"stale-wheel")

    with pytest.raises(ValueError, match="Unlisted artifact"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_unlisted_extra_sdist(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)
    stale_sdist = tmp_path / "smartscript_depot-0.38.0.tar.gz"
    stale_sdist.write_bytes(b"stale-sdist")

    with pytest.raises(ValueError, match="Unlisted artifact"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_listed_extra_asset_set(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    (tmp_path / "smartscript_depot-0.38.0-py3-none-any.whl").write_bytes(b"old-wheel")
    release_assets.generate_sha256sums(tmp_path)

    with pytest.raises(ValueError, match="Expected exactly 1 wheel and 1 sdist"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_unexpected_stray_file(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.1")
    release_assets.generate_sha256sums(tmp_path)
    (tmp_path / "rogue.bin").write_bytes(b"stray")

    with pytest.raises(ValueError, match="Unexpected extra file"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_version_mismatch(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, version="0.38.0")
    release_assets.generate_sha256sums(tmp_path)

    with pytest.raises(ValueError, match="Artifact version mismatch"):
        release_assets.verify_sha256sums(tmp_path, expected_version="0.38.1")


def test_verify_sha256sums_fails_on_mismatched_wheel_and_sdist_versions(tmp_path: Path) -> None:
    wheel = tmp_path / "smartscript_depot-0.38.1-py3-none-any.whl"
    sdist = tmp_path / "smartscript_depot-0.38.0.tar.gz"
    wheel.write_bytes(b"wheel")
    sdist.write_bytes(b"sdist")
    release_assets.generate_sha256sums(tmp_path)

    with pytest.raises(ValueError, match="Mismatched artifact versions"):
        release_assets.verify_sha256sums(tmp_path)


def test_build_distributions_prunes_stale_artifacts_before_build(tmp_path: Path) -> None:
    stale_wheel = tmp_path / "smartscript_depot-0.37.0-py3-none-any.whl"
    stale_sdist = tmp_path / "smartscript_depot-0.37.0.tar.gz"
    stale_sums = tmp_path / "SHA256SUMS.txt"
    stale_wheel.write_bytes(b"old-wheel")
    stale_sdist.write_bytes(b"old-sdist")
    stale_sums.write_bytes(b"old-sums\n")

    observed_before_build: list[str] = []

    def fake_build(
        cmd: list[str],
        *,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        observed_before_build.extend(sorted(p.name for p in tmp_path.iterdir()))
        _write_artifacts(tmp_path, version="0.38.1")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch.object(release_assets, "_run", side_effect=fake_build):
        artifacts = release_assets.build_distributions(tmp_path)

    assert observed_before_build == []
    assert not stale_wheel.exists()
    assert not stale_sdist.exists()
    assert not stale_sums.exists()
    assert [p.name for p in artifacts] == [
        "smartscript_depot-0.38.1-py3-none-any.whl",
        "smartscript_depot-0.38.1.tar.gz",
    ]


def test_verify_published_release_happy_path_via_cli(tmp_path: Path) -> None:
    release_store = tmp_path / "remote_release"
    wheel, sdist = _write_artifacts(release_store, version="0.38.1")
    release_assets.generate_sha256sums(release_store)

    recorded_cmds: list[list[str]] = []
    smoke_dirs: list[Path] = []

    def fake_smoke(dist_dir: Path) -> None:
        smoke_dirs.append(dist_dir)
        assert (dist_dir / wheel.name).read_bytes() == b"wheel-payload"
        assert (dist_dir / sdist.name).read_bytes() == b"sdist-payload"

    with (
        patch.object(
            release_assets,
            "_run",
            side_effect=_make_gh_download_mock(release_store, recorded_cmds),
        ),
        patch.object(release_assets, "run_wheel_smoke", side_effect=fake_smoke),
    ):
        rc = release_assets.main(
            [
                "--verify-published",
                "--repo",
                "josh-p-dev/Smartscript-Depot",
                "--tag",
                "v0.38.1",
            ]
        )

    assert rc == 0
    assert len(recorded_cmds) == 1
    assert recorded_cmds[0][:5] == [
        "gh",
        "release",
        "download",
        "v0.38.1",
        "--repo",
    ]
    assert "--pattern" not in recorded_cmds[0]
    assert len(smoke_dirs) == 1
    assert smoke_dirs[0].resolve() != release_store.resolve()
    assert not smoke_dirs[0].exists()


def test_verify_published_release_fails_on_corrupted_downloaded_bytes(tmp_path: Path) -> None:
    release_store = tmp_path / "remote_release"
    wheel, _ = _write_artifacts(release_store, version="0.38.1")
    release_assets.generate_sha256sums(release_store)
    wheel.write_bytes(b"tampered-after-upload")

    recorded_cmds: list[list[str]] = []
    smoke_called = False

    def fail_if_smoke(_dist_dir: Path) -> None:
        nonlocal smoke_called
        smoke_called = True

    with (
        patch.object(
            release_assets,
            "_run",
            side_effect=_make_gh_download_mock(release_store, recorded_cmds),
        ),
        patch.object(release_assets, "run_wheel_smoke", side_effect=fail_if_smoke),
    ):
        rc = release_assets.main(
            [
                "--verify-published",
                "--repo",
                "josh-p-dev/Smartscript-Depot",
                "--tag",
                "v0.38.1",
            ]
        )

    assert rc == 1
    assert not smoke_called


def test_verify_published_release_fails_on_extra_remote_asset(tmp_path: Path) -> None:
    release_store = tmp_path / "remote_release"
    _write_artifacts(release_store, version="0.38.1")
    release_assets.generate_sha256sums(release_store)
    (release_store / "smartscript_depot-0.37.9-py3-none-any.whl").write_bytes(b"stale")

    recorded_cmds: list[list[str]] = []
    with (
        patch.object(
            release_assets,
            "_run",
            side_effect=_make_gh_download_mock(release_store, recorded_cmds),
        ),
        pytest.raises(ValueError, match="Unlisted artifact"),
    ):
        release_assets.verify_published_release(
            "josh-p-dev/Smartscript-Depot",
            "v0.38.1",
            skip_smoke=True,
        )


def test_verify_published_cli_requires_repo_and_tag() -> None:
    assert release_assets.main(["--verify-published"]) == 1
    assert release_assets.main(["--verify-published", "--repo", "josh-p-dev/Smartscript-Depot"]) == 1
    assert release_assets.main(["--verify-published", "--tag", "v0.38.1"]) == 1


def test_release_workflow_runs_post_upload_verify_published_gate() -> None:
    workflow_path = _REPO_ROOT / ".github" / "workflows" / "release.yml"
    content = workflow_path.read_text(encoding="utf-8")

    upload_idx = content.index("gh release upload")
    create_idx = content.index("gh release create")
    verify_cmd = (
        'python scripts/release_assets.py --verify-published '
        '--repo "${{ github.repository }}" --tag "${GITHUB_REF_NAME}"'
    )
    verify_idx = content.index(verify_cmd)

    assert upload_idx < verify_idx
    assert create_idx < verify_idx
