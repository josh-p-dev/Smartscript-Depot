"""Build, checksum, verify, and smoke-test release distribution assets.

Pure Python 3.11+ stdlib utility designed for local and CI release automation.
Produces deterministic ``SHA256SUMS.txt`` files with LF line endings and
relative basenames only.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
import venv
from collections.abc import Callable
from pathlib import Path

_CHECKSUMS_FILENAME = "SHA256SUMS.txt"
_SHA256_LINE_RE = re.compile(r"^(?P<digest>[0-9a-f]{64})  (?P<name>[^\r\n]+)$")
_TAG_RE = re.compile(r"^v?(?P<version>\d+\.\d+\.\d+(?:[A-Za-z0-9._-]+)?)$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_ARTIFACT_SUFFIXES = (".whl", ".tar.gz")
_MIN_READ_CHUNK = 65536


def _subprocess_kwargs() -> dict[str, object]:
    """Return platform-appropriate subprocess keyword arguments."""
    kwargs: dict[str, object] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return kwargs


def _run(cmd: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run a command with text output and no visible console window on Windows."""
    return subprocess.run(
        cmd,
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        **_subprocess_kwargs(),
    )


def _sha256_file(path: Path) -> str:
    """Compute the lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_MIN_READ_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _is_safe_basename(name: str) -> bool:
    """Return True if ``name`` is a plain relative filename without traversal."""
    if not name or name in {".", ".."}:
        return False
    if "/" in name or "\\" in name or "\x00" in name or ":" in name:
        return False
    return Path(name).name == name


def _extract_artifact_version(name: str) -> str | None:
    """Extract the package version from a wheel or sdist filename."""
    if name.endswith(".whl"):
        parts = name[:-4].split("-")
        if len(parts) not in {5, 6}:
            return None
        return parts[1] or None
    if name.endswith(".tar.gz"):
        stem = name[:-7]
        dist, sep, version = stem.rpartition("-")
        if not sep or not dist or not version:
            return None
        return version
    return None


def _validate_repo(repo: str) -> str:
    """Validate an ``owner/repo`` GitHub repository slug."""
    if not _REPO_RE.match(repo):
        msg = f"Invalid repository slug: {repo!r}"
        raise ValueError(msg)
    owner, name = repo.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."} or owner.startswith("-") or name.startswith("-"):
        msg = f"Invalid repository slug: {repo!r}"
        raise ValueError(msg)
    return repo


def _version_from_tag(tag: str) -> str:
    """Validate a release tag and return its normalized version string."""
    if ".." in tag or tag.startswith("-"):
        msg = f"Invalid release tag: {tag!r}"
        raise ValueError(msg)
    match = _TAG_RE.match(tag)
    if not match:
        msg = f"Invalid release tag: {tag!r}"
        raise ValueError(msg)
    return match.group("version")


def _prune_dist_dir(dist_dir: Path) -> list[Path]:
    """Remove stale ``*.whl``, ``*.tar.gz``, and ``SHA256SUMS.txt`` files."""
    removed: list[Path] = []
    for entry in sorted(dist_dir.iterdir(), key=lambda path: path.name):
        is_release_file = entry.name == _CHECKSUMS_FILENAME or entry.name.endswith(
            _ARTIFACT_SUFFIXES
        )
        if is_release_file and (entry.is_file() or entry.is_symlink()):
            entry.unlink()
            removed.append(entry)
    return removed


def _collect_artifacts(dist_dir: Path) -> list[Path]:
    """Collect sorted ``*.whl`` and ``*.tar.gz`` artifacts from ``dist_dir``."""
    artifacts = [
        *dist_dir.glob("*.whl"),
        *dist_dir.glob("*.tar.gz"),
    ]
    return sorted(
        (path for path in artifacts if path.is_file()),
        key=lambda path: path.name,
    )


def build_distributions(dist_dir: Path) -> list[Path]:
    """Prune stale outputs and build wheel and sdist artifacts into ``dist_dir``."""
    dist_dir.mkdir(parents=True, exist_ok=True)
    _prune_dist_dir(dist_dir)
    _run([sys.executable, "-m", "build", "--outdir", str(dist_dir)])
    artifacts = _collect_artifacts(dist_dir)
    if not artifacts:
        msg = f"No .whl or .tar.gz artifacts were produced in {dist_dir}"
        raise ValueError(msg)
    wheels = [path for path in artifacts if path.name.endswith(".whl")]
    sdists = [path for path in artifacts if path.name.endswith(".tar.gz")]
    if len(wheels) != 1 or len(sdists) != 1:
        msg = (
            f"Expected exactly 1 wheel and 1 sdist in {dist_dir}, "
            f"found {len(wheels)} wheel(s) and {len(sdists)} sdist(s)"
        )
        raise ValueError(msg)
    return artifacts


def generate_sha256sums(dist_dir: Path) -> Path:
    """Generate deterministic LF-terminated ``SHA256SUMS.txt`` in ``dist_dir``."""
    if not dist_dir.is_dir():
        msg = f"Distribution directory does not exist: {dist_dir}"
        raise ValueError(msg)

    artifacts = _collect_artifacts(dist_dir)
    if not artifacts:
        msg = f"No .whl or .tar.gz artifacts found in {dist_dir}"
        raise ValueError(msg)

    lines = [f"{_sha256_file(path)}  {path.name}\n" for path in artifacts]
    checksums_path = dist_dir / _CHECKSUMS_FILENAME
    checksums_path.write_bytes("".join(lines).encode("utf-8"))
    return checksums_path


def verify_sha256sums(dist_dir: Path, *, expected_version: str | None = None) -> list[str]:
    """Verify ``SHA256SUMS.txt`` and exact release asset set in ``dist_dir``."""
    if not dist_dir.is_dir():
        msg = f"Distribution directory does not exist: {dist_dir}"
        raise ValueError(msg)

    checksums_path = dist_dir / _CHECKSUMS_FILENAME
    if checksums_path.is_symlink():
        msg = f"Refusing symlink checksum file: {checksums_path}"
        raise ValueError(msg)
    if not checksums_path.is_file():
        msg = f"Missing checksum file: {checksums_path}"
        raise ValueError(msg)

    raw_text = checksums_path.read_bytes().decode("utf-8")
    if "\r" in raw_text:
        msg = f"Checksum file must use LF line endings only: {checksums_path}"
        raise ValueError(msg)

    lines = raw_text.splitlines()
    if not lines:
        msg = f"Checksum file is empty: {checksums_path}"
        raise ValueError(msg)

    dist_root = dist_dir.resolve()
    verified: list[str] = []
    seen: set[str] = set()
    versions: dict[str, str] = {}
    for line_no, line in enumerate(lines, start=1):
        match = _SHA256_LINE_RE.match(line)
        if not match:
            msg = f"Malformed checksum entry at line {line_no}: {line!r}"
            raise ValueError(msg)
        expected_digest = match.group("digest")
        name = match.group("name")
        if not _is_safe_basename(name):
            msg = f"Unsafe non-basename entry at line {line_no}: {name!r}"
            raise ValueError(msg)
        if name in seen:
            msg = f"Duplicate checksum entry at line {line_no}: {name!r}"
            raise ValueError(msg)
        if not name.endswith(_ARTIFACT_SUFFIXES):
            msg = f"Unexpected artifact extension at line {line_no}: {name!r}"
            raise ValueError(msg)
        artifact_path = dist_dir / name
        if artifact_path.is_symlink():
            msg = f"Refusing symlink artifact: {name}"
            raise ValueError(msg)
        if not artifact_path.is_file():
            msg = f"Missing artifact referenced in checksums: {name}"
            raise ValueError(msg)
        if artifact_path.resolve().parent != dist_root:
            msg = f"Artifact resolves outside distribution directory: {name}"
            raise ValueError(msg)
        actual_digest = _sha256_file(artifact_path)
        if actual_digest != expected_digest:
            msg = (
                f"SHA-256 mismatch for {name}: "
                f"expected {expected_digest}, got {actual_digest}"
            )
            raise ValueError(msg)
        artifact_version = _extract_artifact_version(name)
        if artifact_version is None:
            msg = f"Cannot parse version from artifact filename: {name}"
            raise ValueError(msg)
        seen.add(name)
        versions[name] = artifact_version
        verified.append(name)

    actual_artifacts = _collect_artifacts(dist_dir)
    unlisted = sorted({path.name for path in actual_artifacts} - seen)
    if unlisted:
        msg = (
            f"Unlisted artifact(s) not covered by {_CHECKSUMS_FILENAME}: "
            f"{', '.join(unlisted)}"
        )
        raise ValueError(msg)

    wheels = [name for name in verified if name.endswith(".whl")]
    sdists = [name for name in verified if name.endswith(".tar.gz")]
    if len(wheels) != 1 or len(sdists) != 1:
        msg = (
            f"Expected exactly 1 wheel and 1 sdist in {_CHECKSUMS_FILENAME}, "
            f"found {len(wheels)} wheel(s) and {len(sdists)} sdist(s)"
        )
        raise ValueError(msg)

    allowed_names = {*seen, _CHECKSUMS_FILENAME}
    unexpected = sorted(
        entry.name for entry in dist_dir.iterdir() if entry.name not in allowed_names
    )
    if unexpected:
        msg = f"Unexpected extra file(s) in {dist_dir}: {', '.join(unexpected)}"
        raise ValueError(msg)

    wheel_version = versions[wheels[0]]
    sdist_version = versions[sdists[0]]
    if wheel_version != sdist_version:
        msg = (
            f"Mismatched artifact versions: "
            f"{wheels[0]} ({wheel_version}) != {sdists[0]} ({sdist_version})"
        )
        raise ValueError(msg)
    if expected_version is not None:
        normalized_expected = expected_version.removeprefix("v")
        if wheel_version != normalized_expected:
            msg = (
                f"Artifact version mismatch: "
                f"expected {normalized_expected}, got {wheel_version}"
            )
            raise ValueError(msg)

    return verified


def verify_published_release(
    repo: str,
    tag: str,
    *,
    skip_smoke: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> list[str]:
    """Download published GitHub Release assets into a fresh temp dir and verify."""
    validated_repo = _validate_repo(repo)
    expected_version = _version_from_tag(tag)
    exec_cmd = _run if runner is None else runner

    with tempfile.TemporaryDirectory(prefix="ssdepot-verify-published-") as tmp_dir:
        download_dir = Path(tmp_dir)
        exec_cmd(
            [
                "gh",
                "release",
                "download",
                tag,
                "--repo",
                validated_repo,
                "--dir",
                str(download_dir),
            ]
        )
        verified = verify_sha256sums(download_dir, expected_version=expected_version)
        if not skip_smoke:
            run_wheel_smoke(download_dir)
        return verified


def _venv_executable(venv_dir: Path, name: str) -> Path:
    """Resolve an executable inside a newly created virtual environment."""
    scripts_dir = venv_dir / ("Scripts" if sys.platform == "win32" else "bin")
    suffix = ".exe" if sys.platform == "win32" else ""
    return scripts_dir / f"{name}{suffix}"


def run_wheel_smoke(dist_dir: Path) -> None:
    """Install the single wheel into a clean temp venv and run smoke checks."""
    wheels = sorted(path for path in dist_dir.glob("*.whl") if path.is_file())
    if len(wheels) != 1:
        msg = f"Expected exactly 1 wheel in {dist_dir}, found {len(wheels)}"
        raise ValueError(msg)
    wheel_path = wheels[0]

    with tempfile.TemporaryDirectory(prefix="ssdepot-wheel-smoke-") as tmp_dir:
        venv_dir = Path(tmp_dir) / "venv"
        venv.create(venv_dir, with_pip=True)
        python_exe = _venv_executable(venv_dir, "python")
        cli_exe = _venv_executable(venv_dir, "smartscript-depot")

        _run(
            [
                str(python_exe),
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--quiet",
                str(wheel_path),
            ],
        )
        _run([str(cli_exe), "--version"])
        _run([str(cli_exe), "doctor"])

        check_code = (
            "import importlib.metadata as m, pathlib, smartscript_depot; "
            "reqs = m.requires('smartscript-depot') or []; "
            "runtime = [r for r in reqs if 'extra ==' not in r]; "
            "assert not runtime, f'Unexpected runtime deps: {runtime}'; "
            "packs = pathlib.Path(smartscript_depot.__file__).resolve().parent / 'packs'; "
            "assert packs.is_dir(), f'Missing bundled packs dir: {packs}'; "
        )
        _run([str(python_exe), "-c", check_code])


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, checksum, verify, and smoke-test release assets.",
    )
    parser.add_argument(
        "--dist-dir",
        "--out-dir",
        dest="dist_dir",
        type=Path,
        default=Path("dist"),
        help="Directory for built .whl, .tar.gz, and SHA256SUMS.txt (default: dist).",
    )
    parser.add_argument("--build", action="store_true", help="Build wheel and sdist.")
    parser.add_argument(
        "--checksums",
        action="store_true",
        help="Generate deterministic SHA256SUMS.txt.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify SHA256SUMS.txt against artifacts.",
    )
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Expected package version when running --verify.",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Install wheel in a clean temp venv and run smoke checks.",
    )
    parser.add_argument(
        "--verify-published",
        action="store_true",
        help="Download published GitHub Release assets to a temp dir and verify.",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="GitHub repository (owner/repo) for --verify-published.",
    )
    parser.add_argument(
        "--tag",
        default=None,
        help="GitHub release tag (vX.Y.Z) for --verify-published.",
    )
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Skip temp-venv wheel smoke test during --verify-published.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run build, checksums, verify, and smoke (default when no step is selected).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for release asset automation."""
    args = _parse_args(argv)
    explicit_steps = (
        args.build or args.checksums or args.verify or args.smoke or args.verify_published
    )
    run_all = args.all or not explicit_steps
    dist_dir = Path(args.dist_dir)

    try:
        if run_all or args.build:
            build_distributions(dist_dir)
        if run_all or args.checksums:
            generate_sha256sums(dist_dir)
        if run_all or args.verify:
            verified = verify_sha256sums(dist_dir, expected_version=args.expected_version)
            print(f"Verified {len(verified)} artifact(s) in {dist_dir}")
        if run_all or args.smoke:
            run_wheel_smoke(dist_dir)
        if args.verify_published:
            if not args.repo or not args.tag:
                msg = "--verify-published requires both --repo and --tag"
                raise ValueError(msg)
            verified_published = verify_published_release(
                args.repo,
                args.tag,
                skip_smoke=args.skip_smoke,
            )
            print(
                f"Verified {len(verified_published)} published asset(s) "
                f"for {args.repo}@{args.tag}"
            )
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
