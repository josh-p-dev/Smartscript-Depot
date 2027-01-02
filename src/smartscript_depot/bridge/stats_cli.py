"""Standalone plain-English pack run telemetry CLI backed by SHA-384 receipts."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.runtime_async.telemetry import (
    PackTelemetrySummary,
    load_telemetry_records,
    summarize_telemetry_records,
)

DEFAULT_TELEMETRY_PATH = Path(".depot/telemetry.jsonl")

__all__ = [
    "DEFAULT_TELEMETRY_PATH",
    "format_plain_english_report",
    "main",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        msg = f"Expected a positive integer, got {raw!r}"
        raise argparse.ArgumentTypeError(msg) from exc
    if value <= 0:
        msg = f"Expected a positive integer, got {value}"
        raise argparse.ArgumentTypeError(msg)
    return value


def format_plain_english_report(
    summary: PackTelemetrySummary,
    *,
    telemetry_path: str,
    pack_filter: str | None = None,
    last_n: int | None = None,
) -> str:
    """Render a concise plain-English telemetry summary without countdowns."""
    lines: list[str] = ["Pack Run Telemetry Summary"]
    scope_parts = [f"source={telemetry_path}"]
    if pack_filter:
        scope_parts.append(f"pack={pack_filter}")
    if last_n is not None:
        scope_parts.append(f"last={last_n}")
    lines.append("Scope: " + ", ".join(scope_parts))

    if summary.total_runs == 0 and summary.receipts_integrity_failed == 0:
        if pack_filter:
            lines.append(f"No telemetry records found for pack '{pack_filter}'.")
        else:
            lines.append("No telemetry records found yet.")
        return "\n".join(lines)

    lines.append("")
    lines.append(
        f"Runs: {summary.total_runs} total | "
        f"{summary.ok_runs} succeeded | "
        f"{summary.failed_runs} failed | "
        f"{summary.cancelled_tasks} cancelled | "
        f"success rate {summary.success_rate_pct:.2f}%"
    )
    lines.append(
        f"Latency (ms): P50 {summary.p50_ms:.2f} | "
        f"P95 {summary.p95_ms:.2f} | "
        f"P99 {summary.p99_ms:.2f} | "
        f"mean {summary.mean_ms:.2f} | "
        f"min {summary.min_ms:.2f} | "
        f"max {summary.max_ms:.2f}"
    )
    lines.append(f"Total Cost (USD): ${summary.total_cost_usd:.6f}")

    alg_text = ", ".join(summary.pqc_algorithms) if summary.pqc_algorithms else "none"
    lines.append("")
    lines.append("PQC Verification Receipts:")
    lines.append(
        f"  Status: {summary.pqc_verified} verified | "
        f"{summary.pqc_unsigned} unsigned | "
        f"{summary.pqc_failed} failed | "
        f"{summary.pqc_revoked} revoked"
    )
    lines.append(
        f"  Digest integrity: {summary.receipts_integrity_ok} passed | "
        f"{summary.receipts_integrity_failed} failed"
    )
    lines.append(f"  Algorithms observed: {alg_text}")

    if summary.integrity_errors:
        lines.append("")
        lines.append("Integrity / Parse Issues:")
        for issue in summary.integrity_errors:
            loc = issue.get("source", "unknown")
            line_no = issue.get("line_number")
            if line_no is not None:
                loc = f"{loc}:{line_no}"
            lines.append(f"  - [{loc}] {issue.get('reason', 'unknown error')}")

    if summary.by_pack:
        lines.append("")
        lines.append("Per-Pack Breakdown:")
        lines.append(
            f"  {'Pack ID':<24} {'Runs':>5} {'Success':>8} {'P50 ms':>9} {'P95 ms':>9} {'PQC OK':>7}"
        )
        for pack_id, stats in summary.by_pack.items():
            lines.append(
                f"  {pack_id:<24} {stats.total_runs:>5} "
                f"{stats.success_rate_pct:>7.2f}% "
                f"{stats.p50_ms:>9.2f} {stats.p95_ms:>9.2f} "
                f"{stats.pqc_verified:>7}"
            )

    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-stats",
        description="Plain-English pack run telemetry CLI backed by SHA-384 receipts.",
    )
    parser.add_argument(
        "--telemetry-path",
        default=str(DEFAULT_TELEMETRY_PATH),
        help="Path to a telemetry JSONL ledger, single receipt JSON file, or directory.",
    )
    parser.add_argument(
        "--pack",
        default=None,
        help="Filter telemetry statistics to a specific pack ID.",
    )
    parser.add_argument(
        "--last",
        type=_positive_int,
        default=None,
        help="Inspect only the most recent N telemetry records (positive integer).",
    )
    parser.add_argument(
        "--verify-receipts",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Verify cryptographic SHA-384 / SHA-256 receipt digests (default: enabled).",
    )
    parser.add_argument(
        "--strict-pqc",
        action="store_true",
        help="Exit non-zero if any PQC check is failed/revoked or digest integrity fails.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic JSON output including generated_utc.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the plain-English pack run telemetry CLI."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "stats":
        raw_argv = raw_argv[1:]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    load_result = load_telemetry_records(
        args.telemetry_path,
        verify_source_digest=bool(args.verify_receipts),
    )
    summary = summarize_telemetry_records(
        load_result,
        pack_filter=args.pack,
        verify_receipts=bool(args.verify_receipts),
        last_n=args.last,
    )

    if args.json:
        payload: dict[str, Any] = summary.to_dict()
        payload["generated_utc"] = _utc_now_iso()
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(
            format_plain_english_report(
                summary,
                telemetry_path=str(args.telemetry_path),
                pack_filter=args.pack,
                last_n=args.last,
            )
        )

    has_strict_failure = (
        summary.pqc_failed > 0
        or summary.pqc_revoked > 0
        or summary.receipts_integrity_failed > 0
    )
    if args.strict_pqc and has_strict_failure:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
