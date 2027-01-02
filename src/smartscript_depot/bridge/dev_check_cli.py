"""Fast (<500ms) pack-author pre-flight CLI for Smartscript-Depot.

Runs four local read-only checks on a SmartScript pack directory or manifest,
plus an optional 5th ``--offline-exec`` smoke probe:
  1. Manifest Schema Validation (JSON validity, required fields, version/type/IDs)
  2. Bucket-A Hygiene Scanning (secrets, tokens, machine-local host paths)
  3. PQC Trust Check (PackEnvelopeV2 presence, SHA-384 digest, FIPS 205 signature)
  4. Dry-Run Plan Verification (step schema, dangling refs, cycles, SHA-384 digest)
  5. Offline Execution Smoke Probe (optional ``--offline-exec`` via ``DagExecutor``)

Supports both ``dev-check <pack_dir>`` and direct ``<pack_dir>`` invocation:
    python -m smartscript_depot.bridge.dev_check_cli dev-check <pack_dir> [--json]
    python -m smartscript_depot.bridge.dev_check_cli <pack_dir> [--json] [--offline-exec]
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    add_common_cli_args,
    emit_json_or_text,
    normalize_argv,
    utc_now_iso,
)
from smartscript_depot.bridge._dev_check_cells import (
    check_bucket_a_hygiene as _check_bucket_a_hygiene,
)
from smartscript_depot.bridge._dev_check_cells import (
    check_dry_run_plan as _check_dry_run_plan,
)
from smartscript_depot.bridge._dev_check_cells import (
    check_manifest_schema as _check_manifest_schema,
)
from smartscript_depot.bridge._dev_check_cells import (
    check_offline_exec as _check_offline_exec,
)
from smartscript_depot.bridge._dev_check_cells import (
    check_pqc_trust as _check_pqc_trust,
)
from smartscript_depot.bridge._dev_check_cells import (
    elapsed_ms as _elapsed_ms,
)
from smartscript_depot.bridge._dev_check_cells import (
    locate_manifest as _locate_manifest,
)
from smartscript_depot.bridge._dev_check_cells import (
    make_check as _make_check,  # noqa: F401
)

SCHEMA_VERSION = "depot.bridge.dev_check.v1"

_STATUS_TAG = {
    "pass": "[PASS]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
}

__all__ = [
    "SCHEMA_VERSION",
    "main",
    "run_dev_check",
]


def run_dev_check(
    target: str | Path,
    *,
    trust_store_dir: str | Path | None = None,
    strict: bool = False,
    strict_pqc: bool = False,
    offline_exec: bool = False,
) -> dict[str, Any]:
    """Run 4 fast pre-flight checks (plus optional offline execution) and return a receipt."""
    total_start_ns = time.perf_counter_ns()
    target_path = Path(target)
    manifest_path, pack_root, locate_error = _locate_manifest(target_path)

    schema_check, raw_bytes, parsed, manifest = _check_manifest_schema(manifest_path, locate_error)
    hygiene_check = _check_bucket_a_hygiene(target_path, pack_root)
    pqc_check = _check_pqc_trust(
        manifest_path,
        raw_bytes,
        parsed,
        trust_store_dir=trust_store_dir,
        strict_pqc=strict_pqc,
    )
    plan_check = _check_dry_run_plan(manifest, parsed, pack_root)

    checks = [schema_check, hygiene_check, pqc_check, plan_check]
    if offline_exec:
        checks.append(_check_offline_exec(manifest))

    summary = {"pass": 0, "warn": 0, "fail": 0, "total": len(checks)}
    for check in checks:
        summary[check["status"]] += 1

    if summary["fail"] > 0:
        overall_status = "fail"
    elif summary["warn"] > 0:
        overall_status = "warn"
    else:
        overall_status = "pass"

    passed = overall_status == "pass" or (overall_status == "warn" and not strict)
    overall_sha384 = schema_check["sha384"] or plan_check["sha384"] or hygiene_check["sha384"]
    total_ms = _elapsed_ms(total_start_ns)

    return {
        "schema_version": SCHEMA_VERSION,
        "checked_utc": utc_now_iso(),
        "target": str(target_path),
        "manifest_path": str(manifest_path) if manifest_path is not None else None,
        "passed": passed,
        "overall_status": overall_status,
        "elapsed_ms": total_ms,
        "sha384": overall_sha384,
        "summary": summary,
        "checks": checks,
    }


def _format_plain_english(receipt: Mapping[str, Any]) -> str:
    tag = _STATUS_TAG[receipt["overall_status"]]
    summary = receipt["summary"]
    lines: list[str] = [
        f"Smartscript-Depot Dev Check ({receipt['schema_version']})",
        (
            f"Overall: {tag} (pass={summary['pass']}, warn={summary['warn']}, "
            f"fail={summary['fail']}) in {receipt['elapsed_ms']:.2f} ms"
        ),
    ]
    if receipt.get("sha384"):
        lines.append(f"SHA-384: {receipt['sha384']}")
    lines.append("")
    for check in receipt["checks"]:
        c_tag = _STATUS_TAG[check["status"]]
        lines.append(
            f"{c_tag} {check['title']} ({check['elapsed_ms']:.2f} ms): {check['message']}"
        )
        if check["fix_hint"]:
            lines.append(f"       Fix: {check['fix_hint']}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-dev-check",
        description="Fast (<500ms) pack-author pre-flight CLI for Smartscript-Depot.",
    )
    parser.add_argument(
        "pack_path",
        help="Path to a local SmartScript pack directory or manifest JSON file.",
    )
    add_common_cli_args(parser, json_help="Emit structured JSON receipt.")
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing FIPS 205 *.pk.json public key files.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 1).",
    )
    parser.add_argument(
        "--strict-pqc",
        action="store_true",
        help="Fail on unsigned packs instead of warning.",
    )
    parser.add_argument(
        "--offline-exec",
        action="store_true",
        help="Run a 5th offline DagExecutor smoke probe to catch UNRESOLVED_REF errors.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone fast pack-author pre-flight CLI."""
    parser = _build_parser()
    args = parser.parse_args(normalize_argv(argv, "dev-check"))
    receipt = run_dev_check(
        args.pack_path,
        trust_store_dir=args.trust_store_dir,
        strict=args.strict,
        strict_pqc=args.strict_pqc,
        offline_exec=args.offline_exec,
    )
    emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=_format_plain_english)
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
