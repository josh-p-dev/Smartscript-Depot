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
from pathlib import Path

_CHECKSUMS_FILENAME = "SHA256SUMS.txt"
_SHA256_LINE_RE = re.compile(r"^(?P<digest>[0-9a-f]{64})  (?P<name>[^\r\n]+)$")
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
    if "/" in name or "\\" in name:
        return False
    return Path(name).name == name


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
    """Build wheel and sdist artifacts into ``dist_dir``."""
    dist_dir.mkdir(parents=True, exist_ok=True)
    _run([sys.executable, "-m", "build", "--outdir", str(dist_dir)])
    artifacts = _collect_artifacts(dist_dir)
    if not artifacts:
        msg = f"No .whl or .tar.gz artifacts were produced in {dist_dir}"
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


def verify_sha256sums(dist_dir: Path) -> list[str]:
    """Verify ``SHA256SUMS.txt`` in ``dist_dir`` and return verified basenames."""
    checksums_path = dist_dir / _CHECKSUMS_FILENAME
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

    verified: list[str] = []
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
        artifact_path = dist_dir / name
        if not artifact_path.is_file():
            msg = f"Missing artifact referenced in checksums: {name}"
            raise ValueError(msg)
        actual_digest = _sha256_file(artifact_path)
        if actual_digest != expected_digest:
            msg = (
                f"SHA-256 mismatch for {name}: "
                f"expected {expected_digest}, got {actual_digest}"
            )
            raise ValueError(msg)
        verified.append(name)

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
        "--smoke",
        action="store_true",
        help="Install wheel in a clean temp venv and run smoke checks.",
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
    explicit_steps = args.build or args.checksums or args.verify or args.smoke
    run_all = args.all or not explicit_steps
    dist_dir = Path(args.dist_dir)

    try:
        if run_all or args.build:
            build_distributions(dist_dir)
        if run_all or args.checksums:
            generate_sha256sums(dist_dir)
        if run_all or args.verify:
            verified = verify_sha256sums(dist_dir)
            print(f"Verified {len(verified)} artifact(s) in {dist_dir}")
        if run_all or args.smoke:
            run_wheel_smoke(dist_dir)
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
