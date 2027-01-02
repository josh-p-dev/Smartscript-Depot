"""CLI parser and runner for the SmartScript Depot contribution gate.

Extracted from :mod:`smartscript_depot.verification.contribution_gate` as part
of the Strangler-Fig decomposition. Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from smartscript_depot.verification.pqc_key_rotation import load_public_key

_PACK_DIR_PREFIXES: tuple[str, ...] = (
    "src/smartscript_depot/packs/",
    "contributions/",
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


def _git_diff_files(repo_root: Path, base_ref: str) -> list[str]:
    """List added/copied/modified/renamed files against ``base_ref``."""
    git_exe = shutil.which("git")
    if git_exe is None:
        raise RuntimeError("git executable not found on PATH")
    proc = subprocess.run(
        [git_exe, "diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        **_silent_subprocess_kwargs(),
    )
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def _run_ci_diff(args: argparse.Namespace) -> int:
    """Execute CI diff mode across changed packs under packs/ or contributions/."""
    from smartscript_depot.verification import contribution_gate as _cg

    repo_root = Path(args.repo_root).resolve()
    try:
        changed = _git_diff_files(repo_root, args.base_ref)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Contribution gate failed to run git diff: {exc}", file=sys.stderr)
        return 1

    pack_files = [
        rel
        for rel in changed
        if rel.endswith(".json")
        and not rel.endswith(".consent.json")
        and any(rel.startswith(prefix) for prefix in _PACK_DIR_PREFIXES)
        and Path(rel).name != "consent.json"
    ]
    if not pack_files:
        print("Contribution gate: no added or modified pack JSON files in diff.")
        return 0

    changed_tests = [
        repo_root / rel
        for rel in changed
        if rel.startswith("tests/") and rel.endswith(".py")
    ]
    overall_ok = True
    reports: list[dict[str, Any]] = []

    for rel in pack_files:
        pack_path = repo_root / rel
        sibling_consent = pack_path.with_name(f"{pack_path.stem}.consent.json")
        dir_consent = pack_path.parent / "consent.json"
        shared_consent = repo_root / "contributions" / "consent.json"
        consent_path: Path | None = None
        for candidate in (sibling_consent, dir_consent, shared_consent):
            if candidate.is_file():
                consent_path = candidate
                break

        report = _cg.verify_contribution(
            pack_path,
            test_paths=changed_tests,
            consent_data=consent_path,
            target_repo=args.target_repo,
        )
        reports.append({"pack": rel, **report.to_dict()})
        if not report.ok:
            overall_ok = False

    if args.json:
        print(json.dumps({"ok": overall_ok, "reports": reports}, indent=2))
    else:
        for item in reports:
            status = "PASS" if item["ok"] else "FAIL"
            print(f"[{status}] {item['pack']} ({len(item['findings'])} findings)")
            for finding in item["findings"]:
                print(f"  - [{finding['code']}] {finding['message']}")

    return 0 if overall_ok else 1


def _build_parser() -> argparse.ArgumentParser:
    from smartscript_depot.verification import contribution_gate as _cg

    parser = argparse.ArgumentParser(
        description="SmartScript Depot fail-closed contribution & provenance gate."
    )
    parser.add_argument("--pack", default=None, help="Path to SmartScript pack JSON.")
    parser.add_argument(
        "--tests", nargs="*", default=(), help="Paths to behavioral test files."
    )
    parser.add_argument(
        "--consent", default=None, help="Path to provenance consent JSON receipt."
    )
    parser.add_argument(
        "--sbom", default=None, help="Path to CycloneDX SBOM JSON file."
    )
    parser.add_argument(
        "--provenance", default=None, help="Path to SLSA provenance JSON file."
    )
    parser.add_argument(
        "--require-sbom-provenance",
        action="store_true",
        help="Fail closed if CycloneDX SBOM or SLSA provenance is missing.",
    )
    parser.add_argument(
        "--baseline-sbom",
        default=None,
        help="Path to baseline CycloneDX SBOM JSON for diff auditing.",
    )
    parser.add_argument(
        "--pack-archive",
        default=None,
        help="Path to reproducible pack .tar.gz archive to verify.",
    )
    parser.add_argument(
        "--pack-source-dir",
        default=None,
        help="Path to pack source directory used to rebuild and verify --pack-archive.",
    )
    parser.add_argument(
        "--expected-archive-sha384",
        default=None,
        help="Expected lowercase hex SHA-384 digest of --pack-archive.",
    )
    parser.add_argument(
        "--target-repo",
        default=_cg.DEFAULT_TARGET_REPO,
        help="Expected target repository name.",
    )
    parser.add_argument("--ci-diff", action="store_true", help="Run in CI diff mode.")
    parser.add_argument(
        "--base-ref", default="origin/main", help="Git base ref for --ci-diff."
    )
    parser.add_argument(
        "--repo-root", default=".", help="Repository root for --ci-diff."
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed if the pack lacks a valid FIPS 205 SLH-DSA signature.",
    )
    parser.add_argument(
        "--envelope",
        default=None,
        help="Path to detached PackEnvelopeV2 JSON file.",
    )
    parser.add_argument(
        "--public-key",
        default=None,
        help="Path to SLH-DSA public key JSON file.",
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit JSON output instead of text."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for single-contribution and CI-diff gate modes."""
    from smartscript_depot.verification import contribution_gate as _cg

    args = _build_parser().parse_args(argv)
    if args.ci_diff:
        return _run_ci_diff(args)

    if not args.pack:
        print("Error: --pack is required unless --ci-diff is set.", file=sys.stderr)
        return 2

    pub_key_bytes: bytes | None = None
    if args.public_key:
        pub_key_bytes, _, _ = load_public_key(args.public_key)

    report = _cg.verify_contribution(
        args.pack,
        test_paths=args.tests,
        consent_data=args.consent,
        target_repo=args.target_repo,
        sbom_data=args.sbom,
        provenance_data=args.provenance,
        require_sbom_provenance=args.require_sbom_provenance,
        baseline_sbom_data=args.baseline_sbom,
        pack_archive_path=args.pack_archive,
        pack_source_dir=args.pack_source_dir,
        expected_archive_sha384=args.expected_archive_sha384,
        require_signature=args.require_signature,
        public_key=pub_key_bytes,
        envelope_data=args.envelope,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.ok else "FAIL"
        print(
            f"[{status}] {args.pack} "
            f"(sha256={report.pack_sha256[:12]}..., findings={len(report.findings)})"
        )
        for finding in report.findings:
            print(f"  - [{finding.code}] {finding.message}")
    return 0 if report.ok else 1
