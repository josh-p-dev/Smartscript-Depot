"""Behavioral tests for BH-SS3-3 plain-English pack run telemetry CLI."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.stats_cli import main as stats_main
from smartscript_depot.runtime_async.telemetry import (
    AsyncExecutionTelemetry,
    PackRunTelemetryRecord,
    append_pack_run_record,
    compute_sha384_digest,
    load_telemetry_records,
    summarize_telemetry_records,
)

FORBIDDEN_ETA_PATTERN = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)


def _assert_no_eta_text(output: str) -> None:
    match = FORBIDDEN_ETA_PATTERN.search(output)
    assert match is None, f"Forbidden ETA token {match.group(0)!r} found in output:\n{output}"


def _make_record(
    *,
    run_id: str,
    pack_id: str,
    ok: bool,
    latency_ms: float,
    pqc_status: str = "verified",
    pqc_algorithm: str = "slh-dsa-shake-256f",
    pqc_key_id: str = "key-1",
    cancelled_tasks: int = 0,
    total_cost_usd: float = 0.01,
    timestamp_utc: str = "2027-01-01T00:00:00Z",
) -> PackRunTelemetryRecord:
    return PackRunTelemetryRecord(
        run_id=run_id,
        pack_id=pack_id,
        ok=ok,
        verdict="ALIGNED" if ok else "FAILED",
        latency_ms=latency_ms,
        timestamp_utc=timestamp_utc,
        pqc_status=pqc_status,
        pqc_algorithm=pqc_algorithm,
        pqc_key_id=pqc_key_id,
        total_nodes=3,
        completed_nodes=3 if ok else 2,
        failed_nodes=0 if ok else 1,
        cancelled_tasks=cancelled_tasks,
        total_cost_usd=total_cost_usd,
    )


def test_end_to_end_streaming_receipt_to_stats_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    telemetry = AsyncExecutionTelemetry(run_id="run-e2e-1")
    telemetry.record_node_start("s0")
    telemetry.record_node_done("s0", 12.5, ok=True, cost_usd=0.002)
    telemetry.record_node_start("s1")
    telemetry.record_node_done("s1", 37.5, ok=True, cost_usd=0.008)
    receipt = telemetry.finalize(ok=True, verdict="ALIGNED")
    assert receipt.verify_digest() is True

    record = PackRunTelemetryRecord.from_streaming_receipt(
        receipt,
        pack_id="alpha-pack",
        pqc_status="verified",
        pqc_algorithm="slh-dsa-shake-256f",
        pqc_key_id="depot-key-01",
    )
    assert record.verify_digest() is True
    assert len(record.sha384_digest) == 96
    assert compute_sha384_digest(record.to_dict()) == record.sha384_digest

    ledger = tmp_path / "telemetry.jsonl"
    append_pack_run_record(ledger, record)

    exit_code = stats_main(["stats", "--telemetry-path", str(ledger)])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "alpha-pack" in captured.out
    assert "1 total" in captured.out
    assert "100.00%" in captured.out
    assert "1 verified" in captured.out
    assert "slh-dsa-shake-256f" in captured.out
    _assert_no_eta_text(captured.out)

    exit_json = stats_main(["--telemetry-path", str(ledger), "--json"])
    json_out = capsys.readouterr().out
    assert exit_json == 0
    payload: dict[str, Any] = json.loads(json_out)
    assert payload["total_runs"] == 1
    assert payload["ok_runs"] == 1
    assert payload["pqc_verified"] == 1
    assert payload["receipts_integrity_ok"] == 1
    assert payload["receipts_integrity_failed"] == 0
    assert payload["generated_utc"].endswith("Z")
    _assert_no_eta_text(json_out)


def test_percentiles_success_rate_and_pack_filter_and_last(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger = tmp_path / "multi.jsonl"
    records = [
        _make_record(run_id="r1", pack_id="alpha", ok=True, latency_ms=10.0, pqc_status="verified"),
        _make_record(
            run_id="r2",
            pack_id="alpha",
            ok=False,
            latency_ms=20.0,
            pqc_status="unsigned",
            pqc_algorithm="",
            cancelled_tasks=1,
        ),
        _make_record(run_id="r3", pack_id="alpha", ok=True, latency_ms=30.0, pqc_status="failed"),
        _make_record(run_id="r4", pack_id="beta", ok=True, latency_ms=40.0, pqc_status="revoked"),
        _make_record(run_id="r5", pack_id="alpha", ok=True, latency_ms=50.0, pqc_status="verified"),
    ]
    for rec in records:
        append_pack_run_record(ledger, rec)

    exit_code = stats_main(["--telemetry-path", str(ledger), "--json"])
    out = capsys.readouterr().out
    assert exit_code == 0
    data = json.loads(out)
    assert data["total_runs"] == 5
    assert data["ok_runs"] == 4
    assert data["failed_runs"] == 1
    assert data["cancelled_tasks"] == 1
    assert math.isclose(data["success_rate_pct"], 80.0)
    assert math.isclose(data["min_ms"], 10.0)
    assert math.isclose(data["mean_ms"], 30.0)
    assert math.isclose(data["p50_ms"], 30.0)
    assert math.isclose(data["p95_ms"], 48.0)
    assert math.isclose(data["p99_ms"], 49.6)
    assert math.isclose(data["max_ms"], 50.0)
    assert data["pqc_verified"] == 2
    assert data["pqc_unsigned"] == 1
    assert data["pqc_failed"] == 1
    assert data["pqc_revoked"] == 1
    assert set(data["by_pack"]) == {"alpha", "beta"}
    _assert_no_eta_text(out)

    # Filter to alpha only and take --last 2 -> r3 (30ms, ok), r5 (50ms, ok)
    exit_filtered = stats_main(
        ["stats", "--telemetry-path", str(ledger), "--pack", "alpha", "--last", "2", "--json"]
    )
    filtered_out = capsys.readouterr().out
    assert exit_filtered == 0
    filtered = json.loads(filtered_out)
    assert filtered["total_runs"] == 2
    assert filtered["ok_runs"] == 2
    assert math.isclose(filtered["p50_ms"], 40.0)
    assert list(filtered["by_pack"]) == ["alpha"]
    _assert_no_eta_text(filtered_out)


def test_tampered_sha384_and_strict_pqc_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger = tmp_path / "tampered.jsonl"
    valid_rec = _make_record(run_id="r-ok", pack_id="alpha", ok=True, latency_ms=15.0)
    tampered = valid_rec.to_dict()
    tampered["latency_ms"] = 999.0  # Tamper without recomputing sha384_digest
    ledger.write_text(json.dumps(tampered) + "\n", encoding="utf-8")

    # Non-strict exits 0 but reports integrity failure
    code_non_strict = stats_main(["--telemetry-path", str(ledger), "--json"])
    out = capsys.readouterr().out
    assert code_non_strict == 0
    data = json.loads(out)
    assert data["receipts_integrity_ok"] == 0
    assert data["receipts_integrity_failed"] == 1
    assert data["integrity_errors"]
    _assert_no_eta_text(out)

    # Strict mode fails closed
    code_strict = stats_main(["stats", "--telemetry-path", str(ledger), "--strict-pqc"])
    strict_out = capsys.readouterr().out
    assert code_strict == 1
    assert "SHA-384 digest mismatch" in strict_out
    _assert_no_eta_text(strict_out)


def test_tampered_streaming_receipt_sha256_and_directory_loading(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receipts_dir = tmp_path / "receipts"
    receipts_dir.mkdir()

    telemetry = AsyncExecutionTelemetry(run_id="dir-run-1")
    telemetry.record_node_start("n1")
    telemetry.record_node_done("n1", 42.0, ok=True, cost_usd=0.005)
    valid_receipt = telemetry.finalize(ok=True, verdict="ALIGNED")

    valid_file = receipts_dir / "valid_pack.json"
    valid_file.write_text(json.dumps(valid_receipt.to_dict()), encoding="utf-8")

    tampered_dict = valid_receipt.to_dict()
    tampered_dict["run_id"] = "dir-run-tampered"
    tampered_dict["total_latency_ms"] = 12345.0
    tampered_file = receipts_dir / "tampered_pack.json"
    tampered_file.write_text(json.dumps(tampered_dict), encoding="utf-8")

    malformed_file = receipts_dir / "broken.jsonl"
    malformed_file.write_text("{not-valid-json\n", encoding="utf-8")

    code = stats_main(["--telemetry-path", str(receipts_dir), "--strict-pqc", "--json"])
    out = capsys.readouterr().out
    assert code == 1
    payload = json.loads(out)
    assert payload["total_runs"] == 2
    assert payload["receipts_integrity_failed"] >= 2
    reasons = " ".join(err["reason"] for err in payload["integrity_errors"])
    assert "SHA-256 digest mismatch" in reasons
    assert "Malformed JSON" in reasons
    _assert_no_eta_text(out)


def test_single_streaming_receipt_and_empty_missing_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does_not_exist.jsonl"
    code_empty = stats_main(["--telemetry-path", str(missing)])
    empty_out = capsys.readouterr().out
    assert code_empty == 0
    assert "No telemetry records found yet." in empty_out
    _assert_no_eta_text(empty_out)

    telemetry = AsyncExecutionTelemetry(run_id="single-1")
    telemetry.record_node_start("a")
    telemetry.record_node_done("a", 8.0, ok=True)
    receipt = telemetry.finalize(ok=True, verdict="ALIGNED")

    receipt_path = tmp_path / "single_pack.json"
    receipt_path.write_text(json.dumps(receipt.to_dict()), encoding="utf-8")

    loaded = load_telemetry_records(receipt_path)
    assert len(loaded.records) == 1
    assert not loaded.integrity_errors
    summary = summarize_telemetry_records(loaded)
    assert summary.total_runs == 1
    assert summary.receipts_integrity_ok == 1
    assert summary.receipts_integrity_failed == 0


def test_strict_pqc_rejects_failed_and_revoked_statuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for status in ("failed", "revoked"):
        ledger = tmp_path / f"{status}.jsonl"
        append_pack_run_record(
            ledger,
            _make_record(run_id=f"r-{status}", pack_id="alpha", ok=True, latency_ms=5.0, pqc_status=status),
        )
        code = stats_main(["--telemetry-path", str(ledger), "--strict-pqc"])
        out = capsys.readouterr().out
        assert code == 1
        assert status in out
        _assert_no_eta_text(out)
