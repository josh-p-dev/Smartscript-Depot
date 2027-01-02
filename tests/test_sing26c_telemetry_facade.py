"""Behavioral and facade-parity tests for runtime_async.telemetry split (SING-26C, #492)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from smartscript_depot.core.canonical import (
    canonical_json_str,
    sha256_canonical,
    sha384_canonical,
)
from smartscript_depot.runtime_async import telemetry as telemetry_facade
from smartscript_depot.runtime_async._pack_run_telemetry import (
    PackRunTelemetryRecord as ImplPackRunTelemetryRecord,
)
from smartscript_depot.runtime_async._pack_run_telemetry import (
    load_telemetry_records as impl_load_telemetry_records,
)
from smartscript_depot.runtime_async._pack_run_telemetry import (
    summarize_telemetry_records as impl_summarize_telemetry_records,
)
from smartscript_depot.runtime_async.telemetry import (
    AsyncExecutionTelemetry,
    PackRunTelemetryRecord,
    StreamingRunReceiptV1,
    append_pack_run_record,
    canonical_json_dumps,
    compute_sha256_digest,
    compute_sha384_digest,
    load_telemetry_records,
    summarize_telemetry_records,
)


def test_facade_reexports_pack_run_module_identity() -> None:
    assert PackRunTelemetryRecord is ImplPackRunTelemetryRecord
    assert load_telemetry_records is impl_load_telemetry_records
    assert summarize_telemetry_records is impl_summarize_telemetry_records
    assert telemetry_facade.PackRunTelemetryRecord is ImplPackRunTelemetryRecord


def test_canonical_and_digest_helpers_match_core_canonical() -> None:
    payload = {
        "z": [3, 2, 1],
        "a": {"nested": True, "path": Path("alpha") / "beta"},
        "sha256_digest": "ignored-for-sha256",
        "sha384_digest": "ignored-for-sha384",
    }

    assert canonical_json_dumps(payload) == canonical_json_str(payload)

    expected_sha256_input = {k: v for k, v in payload.items() if k != "sha256_digest"}
    assert compute_sha256_digest(payload) == sha256_canonical(expected_sha256_input)

    expected_sha384_input = {k: v for k, v in payload.items() if k != "sha384_digest"}
    assert compute_sha384_digest(payload) == sha384_canonical(expected_sha384_input)


def test_streaming_receipt_to_pack_record_roundtrip_and_jsonl_summary(tmp_path: Path) -> None:
    tel = AsyncExecutionTelemetry(run_id="sing26c-run-1")
    tel.record_event({"event_type": "node_start", "node_id": "parse"})
    tel.record_event(
        {
            "event_type": "node_done",
            "node_id": "parse",
            "payload": {"latency_ms": 12.5, "ok": True, "cost_usd": 0.01},
        }
    )
    tel.record_event(
        {
            "event_type": "backpressure_adjust",
            "payload": {"concurrency": 2, "reason": "nominal"},
        }
    )
    tel.record_event(
        {
            "event_type": "task_cancelled",
            "node_id": "slow_branch",
            "payload": {"saved_ms": 40.0},
        }
    )

    receipt = tel.finalize(ok=True, verdict="ALIGNED")
    assert isinstance(receipt, StreamingRunReceiptV1)
    assert receipt.verify_digest() is True
    assert receipt.total_events == 4
    assert receipt.completed_nodes == 1
    assert receipt.cancelled_tasks == 1
    assert receipt.cancellation_saved_ms == 40.0

    record = PackRunTelemetryRecord.from_streaming_receipt(
        receipt,
        pack_id="demo-pack",
        pqc_status="verified",
        pqc_algorithm="ml-dsa-65",
        pqc_key_id="k1",
        timestamp_utc="2027-01-01T00:00:00Z",
    )
    assert record.verify_digest() is True

    ledger = tmp_path / "ledger.jsonl"
    append_pack_run_record(ledger, record)
    # Add a malformed line to verify fail-closed integrity reporting
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write("{not-valid-json\n")

    loaded = load_telemetry_records(ledger)
    assert len(loaded.records) == 1
    assert len(loaded.integrity_errors) == 1
    assert loaded.records[0].run_id == "sing26c-run-1"

    summary = summarize_telemetry_records(loaded, verify_receipts=True)
    assert summary.total_runs == 1
    assert summary.ok_runs == 1
    assert summary.pqc_verified == 1
    assert summary.receipts_integrity_ok == 1
    assert summary.receipts_integrity_failed == 1
    assert "demo-pack" in summary.by_pack


def test_from_streaming_receipt_rejects_invalid_type() -> None:
    with pytest.raises(TypeError, match="StreamingRunReceiptV1 or mapping"):
        PackRunTelemetryRecord.from_streaming_receipt(object(), pack_id="bad-pack")  # type: ignore[arg-type]


def test_tampered_streaming_receipt_json_flagged_fail_closed(tmp_path: Path) -> None:
    tel = AsyncExecutionTelemetry(run_id="tamper-1")
    tel.record_node_start("step")
    tel.record_node_done("step", 5.0, ok=True)
    receipt = tel.finalize(ok=True, verdict="ALIGNED")

    tampered = receipt.to_dict()
    tampered["total_latency_ms"] = 999.0
    receipt_file = tmp_path / "receipt.json"
    receipt_file.write_text(json.dumps(tampered), encoding="utf-8")

    loaded = load_telemetry_records(receipt_file, verify_source_digest=True)
    assert len(loaded.records) == 1
    assert len(loaded.integrity_errors) == 1
    assert "SHA-256" in loaded.integrity_errors[0].reason
