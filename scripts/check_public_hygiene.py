"""Cross-OS public hygiene scanner for tracked repository files.

Checks for accidentally committed local host paths (Windows/POSIX) and secret
token patterns. Pure Python 3.11+ stdlib; works on Ubuntu and Windows.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".whl",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
    }
)


def _silent_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows silent subprocess kwargs when running on win32."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _build_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build detection regexes dynamically so this script passes self-scan."""
    sep = r"\\"
    return [
        (
            "windows_users_path",
            re.compile(r"[A-Za-z]:" + sep + "Users" + sep, re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            re.compile(r"[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep),
        ),
        (
            "posix_home_path",
            re.compile("/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            re.compile(r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_or",
            re.compile(r"\b" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_jev",
            re.compile(r"\b" + "jev" + r"_[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_gho",
            re.compile(r"\b" + "gho" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghu",
            re.compile(r"\b" + "ghu" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghs",
            re.compile(r"\b" + "ghs" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghr",
            re.compile(r"\b" + "ghr" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_aws_akia",
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            re.compile(r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            re.compile(r"\b" + "xox" + r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            re.compile("-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"),
        ),
    ]


def _list_tracked_files(root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        **_silent_subprocess_kwargs(),
    )
    return [line for line in proc.stdout.splitlines() if line]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan tracked files for local host paths and secret patterns."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory (default: current directory).",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=None,
        help="Optional explicit file paths to scan instead of git ls-files.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if args.paths is not None:
        raw_paths = args.paths
    else:
        try:
            raw_paths = _list_tracked_files(root)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"Public hygiene check failed to list tracked files: {exc}", file=sys.stderr)
            return 1

    patterns = _build_patterns()
    failures: list[str] = []
    scanned = 0
    skipped_binary = 0

    for raw_path in raw_paths:
        path = Path(raw_path)
        full_path = path if path.is_absolute() else root / path
        if full_path.suffix.lower() in BINARY_EXTENSIONS:
            skipped_binary += 1
            continue
        try:
            text = full_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            failures.append(f"{raw_path}: unreadable file ({exc.__class__.__name__}: {exc})")
            continue
        scanned += 1
        for rule_name, pattern in patterns:
            if pattern.search(text):
                failures.append(f"{raw_path}: matched rule '{rule_name}'")

    if failures:
        print("Public hygiene check failed:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"Public hygiene check passed ({scanned} files scanned, {skipped_binary} binary skipped)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
