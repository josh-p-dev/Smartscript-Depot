"""Standalone plain-English pack run telemetry CLI backed by SHA-384 receipts."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    emit_json_or_text,
    positive_int,
    run_cli_main,
    utc_now_iso,
)
from smartscript_depot.runtime_async.telemetry import (
    PackTelemetrySummary,
    load_telemetry_records,
    summarize_telemetry_records,
)

DEFAULT_TELEMETRY_PATH = Path(".depot/telemetry.jsonl")

__all__ = ["DEFAULT_TELEMETRY_PATH", "format_plain_english_report", "main"]


def _last_arg(raw: str) -> int:
    try:
        return positive_int(raw, "--last")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


_CLI_ARGS: tuple[ArgDef, ...] = (
    (("--telemetry-path",), {"default": str(DEFAULT_TELEMETRY_PATH), "help": "Path to a telemetry JSONL ledger, single receipt JSON file, or directory."}),
    (("--pack",), {"default": None, "help": "Filter telemetry statistics to a specific pack ID."}),
    (("--last",), {"type": _last_arg, "default": None, "help": "Inspect only the most recent N telemetry records (positive integer)."}),
    (("--verify-receipts",), {"action": argparse.BooleanOptionalAction, "default": True, "help": "Verify cryptographic SHA-384 / SHA-256 receipt digests (default: enabled)."}),
    (("--strict-pqc",), {"action": "store_true", "help": "Exit non-zero if any PQC check is failed/revoked or digest integrity fails."}),
)


def format_plain_english_report(
    summary: PackTelemetrySummary,
    *,
    telemetry_path: str,
    pack_filter: str | None = None,
    last_n: int | None = None,
) -> str:
    """Render a concise plain-English telemetry summary without countdowns."""
    scope = ", ".join([f"source={telemetry_path}", *([f"pack={pack_filter}"] if pack_filter else []), *([f"last={last_n}"] if last_n is not None else [])])
    lines = ["Pack Run Telemetry Summary", f"Scope: {scope}"]
    if summary.total_runs == 0 and summary.receipts_integrity_failed == 0:
        lines.append(f"No telemetry records found for pack '{pack_filter}'." if pack_filter else "No telemetry records found yet.")
        return "\n".join(lines)

    lines.extend([
        "",
        f"Runs: {summary.total_runs} total | {summary.ok_runs} succeeded | {summary.failed_runs} failed | {summary.cancelled_tasks} cancelled | success rate {summary.success_rate_pct:.2f}%",
        f"Latency (ms): P50 {summary.p50_ms:.2f} | P95 {summary.p95_ms:.2f} | P99 {summary.p99_ms:.2f} | mean {summary.mean_ms:.2f} | min {summary.min_ms:.2f} | max {summary.max_ms:.2f}",
        f"Total Cost (USD): ${summary.total_cost_usd:.6f}",
        "",
        "PQC Verification Receipts:",
        f"  Status: {summary.pqc_verified} verified | {summary.pqc_unsigned} unsigned | {summary.pqc_failed} failed | {summary.pqc_revoked} revoked",
        f"  Digest integrity: {summary.receipts_integrity_ok} passed | {summary.receipts_integrity_failed} failed",
        f"  Algorithms observed: {', '.join(summary.pqc_algorithms) if summary.pqc_algorithms else 'none'}",
    ])
    if summary.integrity_errors:
        lines.extend(["", "Integrity / Parse Issues:"])
        for issue in summary.integrity_errors:
            loc = f"{issue.get('source', 'unknown')}:{issue['line_number']}" if issue.get("line_number") is not None else issue.get("source", "unknown")
            lines.append(f"  - [{loc}] {issue.get('reason', 'unknown error')}")
    if summary.by_pack:
        lines.extend(["", "Per-Pack Breakdown:", f"  {'Pack ID':<24} {'Runs':>5} {'Success':>8} {'P50 ms':>9} {'P95 ms':>9} {'PQC OK':>7}"])
        lines.extend(
            f"  {pack_id:<24} {stats.total_runs:>5} {stats.success_rate_pct:>7.2f}% {stats.p50_ms:>9.2f} {stats.p95_ms:>9.2f} {stats.pqc_verified:>7}"
            for pack_id, stats in summary.by_pack.items()
        )
    return "\n".join(lines)


def _handle_stats(args: argparse.Namespace) -> int:
    load_result = load_telemetry_records(args.telemetry_path, verify_source_digest=bool(args.verify_receipts))
    summary = summarize_telemetry_records(load_result, pack_filter=args.pack, verify_receipts=bool(args.verify_receipts), last_n=args.last)
    payload: dict[str, Any] = {**summary.to_dict(), "generated_utc": utc_now_iso()}
    emit_json_or_text(
        payload,
        as_json=bool(args.json),
        plain_formatter=lambda _p: format_plain_english_report(summary, telemetry_path=str(args.telemetry_path), pack_filter=args.pack, last_n=args.last),
    )
    has_failure = summary.pqc_failed > 0 or summary.pqc_revoked > 0 or summary.receipts_integrity_failed > 0
    return 1 if args.strict_pqc and has_failure else 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-stats",
    description="Plain-English pack run telemetry CLI backed by SHA-384 receipts.",
    handler=_handle_stats,
    subcommand="stats",
    args=_CLI_ARGS,
    add_json=True,
    json_help="Emit deterministic JSON output including generated_utc.",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the plain-English pack run telemetry CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
