"""Tests for SS-SING-33-2 deterministic execution-receipt diff & gear-escalation summary."""

from __future__ import annotations

from smartscript_depot import _explain_receipt_diff, explain
from smartscript_depot.core.verdicts import SmartScriptRunReceipt
from smartscript_depot.explain import diff_execution_receipts, format_receipt_diff
from smartscript_depot.meta.chain_runner import ChainExecutionReceipt, StepExecutionReceipt


class _ToDictWrapper:
    def __init__(self, payload: dict[str, object]) -> None:
        self._payload = payload

    def to_dict(self) -> dict[str, object]:
        return self._payload


def test_explain_facade_reexports_receipt_diff_functions() -> None:
    assert "diff_execution_receipts" in explain.__all__
    assert "format_receipt_diff" in explain.__all__
    assert explain.diff_execution_receipts is _explain_receipt_diff.diff_execution_receipts
    assert explain.format_receipt_diff is _explain_receipt_diff.format_receipt_diff


def test_identical_receipts_with_different_timestamps_and_key_order_have_no_changes() -> None:
    baseline = {
        "script_id": "demo.check",
        "status": "ok",
        "started_utc": "2026-01-01T00:00:00+00:00",
        "completed_utc": "2026-01-01T00:00:01+00:00",
        "timestamp_utc": "2026-01-01T00:00:01+00:00",
        "step_receipts": [
            {
                "step": "validate",
                "kind": "det",
                "status": "ok",
                "latency_ms": 12.5,
                "cost_usd": 0.0,
                "timestamp_utc": "2026-01-01T00:00:00+00:00",
            },
            {
                "step": "score",
                "kind": "jev_s1",
                "status": "ok",
                "latency_ms": 45.0,
                "cost_usd": 0.001,
                "verdict": {"verdict": "ALIGNED"},
            },
        ],
    }
    candidate = {
        "completed_utc": "2027-06-15T12:34:59+00:00",
        "step_receipts": [
            {
                "cost_usd": 0.0,
                "latency_ms": 12.5,
                "status": "ok",
                "kind": "det",
                "step": "validate",
                "timestamp_utc": "2027-06-15T12:34:58+00:00",
            },
            {
                "verdict": {"verdict": "ALIGNED"},
                "cost_usd": 0.001,
                "latency_ms": 45.0,
                "status": "ok",
                "kind": "jev_s1",
                "step": "score",
            },
        ],
        "timestamp_utc": "2027-06-15T12:34:59+00:00",
        "started_utc": "2027-06-15T12:34:58+00:00",
        "status": "ok",
        "script_id": "demo.check",
    }

    diff = diff_execution_receipts(baseline, candidate)

    assert diff["schema_version"] == "depot.receipt_diff.v1"
    assert diff["has_changes"] is False
    assert diff["status_change"] == {"before": "ok", "after": "ok", "regressed": False}
    assert diff["digest_drift"]["drifted"] is False
    assert (
        diff["digest_drift"]["baseline_sha384"]
        == diff["digest_drift"]["candidate_sha384"]
    )
    assert diff["added_steps"] == []
    assert diff["removed_steps"] == []
    assert diff["changed_steps"] == []
    assert diff["gear_transitions"] == []
    assert diff["status_regressions"] == []
    assert diff["total_latency_delta_ms"] == 0.0
    assert diff["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
        "gear_escalations": 0,
        "status_regressions": 0,
    }

    rendered = format_receipt_diff(diff)
    assert "NO STRUCTURAL CHANGES" in rendered
    assert "SHA-384 Digest: unchanged" in rendered


def test_step_status_regression_and_gear_escalation_are_flagged_and_formatted() -> None:
    baseline = {
        "script_id": "demo.pipeline",
        "status": "ok",
        "step_receipts": [
            {
                "step": "lint_gate",
                "kind": "det",
                "gear_tier": "s0_local",
                "status": "ok",
                "latency_ms": 10.0,
                "cost_usd": 0.0,
            },
            {
                "step": "triage",
                "kind": "det",
                "gear": "S0",
                "status": "succeeded",
                "latency_ms": 5.5,
                "cost_usd": 0.0,
            },
        ],
    }
    candidate = {
        "script_id": "demo.pipeline",
        "status": "error",
        "step_receipts": [
            {
                "step": "lint_gate",
                "kind": "det",
                "gear_tier": "s0_local",
                "status": "error",
                "latency_ms": 18.25,
                "cost_usd": 0.0,
                "error": "ruff failed",
            },
            {
                "step": "triage",
                "kind": "embedded_s2",
                "gear_used": "s2_remediation",
                "status": "failed",
                "latency_ms": 205.5,
                "cost_usd": 0.025,
                "error": "timeout",
            },
        ],
    }

    diff = diff_execution_receipts(baseline, candidate)

    assert diff["has_changes"] is True
    assert diff["status_change"] == {"before": "ok", "after": "error", "regressed": True}
    assert diff["digest_drift"]["drifted"] is True
    assert diff["total_latency_delta_ms"] == 208.25
    assert diff["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 2,
        "gear_escalations": 1,
        "status_regressions": 2,
    }

    assert [r["step"] for r in diff["status_regressions"]] == ["lint_gate", "triage"]
    assert diff["status_regressions"][0]["from"] == "ok"
    assert diff["status_regressions"][0]["to"] == "error"
    assert diff["status_regressions"][1]["from"] == "succeeded"
    assert diff["status_regressions"][1]["to"] == "failed"

    assert diff["gear_transitions"] == [
        {
            "step": "triage",
            "from": "S0",
            "to": "S2",
            "direction": "escalated",
            "escalated": True,
        }
    ]

    by_step = {item["step"]: item for item in diff["changed_steps"]}
    assert by_step["lint_gate"]["status_regressed"] is True
    assert by_step["lint_gate"]["latency_delta_ms"] == 8.25
    assert by_step["lint_gate"]["error_after"] == "ruff failed"
    assert by_step["triage"]["gear_before"] == "S0"
    assert by_step["triage"]["gear_after"] == "S2"
    assert by_step["triage"]["gear_escalated"] is True
    assert by_step["triage"]["latency_delta_ms"] == 200.0
    assert by_step["triage"]["cost_usd_delta"] == 0.025

    rendered = format_receipt_diff(diff)
    assert "CHANGES DETECTED" in rendered
    assert "Status: ok -> error [REGRESSED]" in rendered
    assert "SHA-384 Digest: DRIFTED" in rendered
    assert "lint_gate: ok -> error" in rendered
    assert "triage: S0 -> S2 (escalated)" in rendered
    assert "+208.250ms" in rendered


def test_added_removed_steps_deescalation_and_explicit_digest_drift() -> None:
    baseline = {
        "script_id": "demo.mutate",
        "status": "ok",
        "receipt_digest_sha384": "a" * 96,
        "step_receipts": [
            {"id": "removed_step", "kind": "s0", "status": "ok", "latency_ms": 3.0},
            {"id": "shared_step", "provenance": "s2_fast", "status": "ok", "latency_ms": 50.0},
        ],
    }
    candidate = {
        "script_id": "demo.mutate",
        "status": "ok",
        "receipt_digest_sha384": "b" * 96,
        "step_receipts": [
            {"id": "shared_step", "tier": "s1_gate", "status": "ok", "latency_ms": 20.0},
            {"id": "added_step", "kind": "s1", "status": "ok", "latency_ms": 7.0},
        ],
    }

    diff = diff_execution_receipts(_ToDictWrapper(baseline), _ToDictWrapper(candidate))

    assert diff["has_changes"] is True
    assert diff["digest_drift"]["baseline_sha384"] == "a" * 96
    assert diff["digest_drift"]["candidate_sha384"] == "b" * 96
    assert diff["digest_drift"]["drifted"] is True
    assert [s["step"] for s in diff["added_steps"]] == ["added_step"]
    assert [s["step"] for s in diff["removed_steps"]] == ["removed_step"]
    assert diff["gear_transitions"] == [
        {
            "step": "shared_step",
            "from": "S2",
            "to": "S1",
            "direction": "de-escalated",
            "escalated": False,
        }
    ]
    assert diff["changed_steps"][0]["latency_delta_ms"] == -30.0
    assert diff["total_latency_delta_ms"] == -26.0

    rendered = format_receipt_diff(diff)
    assert "+ added_step (ok)" in rendered
    assert "- removed_step (ok)" in rendered
    assert "shared_step: S2 -> S1 (de-escalated)" in rendered
    assert "-26.000ms" in rendered


def test_explicit_digest_only_drift_sets_has_changes() -> None:
    base = {
        "script_id": "demo.digest",
        "status": "ok",
        "receipt_sha384": "1" * 96,
        "step_receipts": [{"step": "only", "kind": "det", "status": "ok"}],
    }
    cand = {
        "script_id": "demo.digest",
        "status": "ok",
        "receipt_sha384": "2" * 96,
        "step_receipts": [{"step": "only", "kind": "det", "status": "ok"}],
    }
    diff = diff_execution_receipts(base, cand)
    assert diff["digest_drift"]["drifted"] is True
    assert diff["has_changes"] is True
    assert diff["changed_steps"] == []


def test_supports_smartscript_run_receipt_and_chain_execution_receipt_objects() -> None:
    dag_base = SmartScriptRunReceipt(
        script_id="demo.dag",
        run_id="r1",
        status="ok",
        provenance="s0_deterministic",
        step_receipts=[
            {"step": "s0", "kind": "det", "status": "ok", "latency_ms": 2.0},
        ],
    )
    dag_cand = SmartScriptRunReceipt(
        script_id="demo.dag",
        run_id="r1",
        status="error",
        provenance="s2_fast",
        step_receipts=[
            {"step": "s0", "kind": "s2_fast", "status": "blocked", "latency_ms": 14.0, "error": "policy"},
        ],
    )
    dag_diff = diff_execution_receipts(dag_base, dag_cand)
    assert dag_diff["status_change"]["regressed"] is True
    assert dag_diff["summary"]["gear_escalations"] == 1
    assert dag_diff["summary"]["status_regressions"] == 1

    chain_base = ChainExecutionReceipt(
        chain_id="chain.1",
        status="succeeded",
        execution_order=["prepare", "verify"],
        started_utc="2026-01-01T00:00:00+00:00",
        completed_utc="2026-01-01T00:00:01+00:00",
        failed_step_id=None,
        error=None,
        step_receipts=[
            StepExecutionReceipt(
                step_id="prepare",
                status="succeeded",
                started_utc="2026-01-01T00:00:00+00:00",
                completed_utc="2026-01-01T00:00:00.2+00:00",
                input_sha384="a" * 96,
                output_sha384="b" * 96,
                prev_provenance_sha384="0" * 96,
                dep_provenance_sha384s={},
                step_provenance_sha384="c" * 96,
                gear_tier="S0",
                elapsed_ms=20.0,
            ),
            StepExecutionReceipt(
                step_id="verify",
                status="succeeded",
                started_utc="2026-01-01T00:00:00.2+00:00",
                completed_utc="2026-01-01T00:00:01+00:00",
                input_sha384="b" * 96,
                output_sha384="d" * 96,
                prev_provenance_sha384="c" * 96,
                dep_provenance_sha384s={"prepare": "c" * 96},
                step_provenance_sha384="e" * 96,
                gear_tier="S1",
                elapsed_ms=80.0,
            ),
        ],
        rollback_receipts=[],
        pin_rolled_back=False,
        stage_rolled_back=False,
        chain_provenance_sha384="f" * 96,
        step_outputs={},
        tier_counts={"S0": 1, "S1": 1, "S2": 0},
        elapsed_ms=100.0,
        receipt_sha384="9" * 96,
    )
    chain_cand = ChainExecutionReceipt(
        chain_id="chain.1",
        status="failed",
        execution_order=["prepare", "verify"],
        started_utc="2027-01-01T00:00:00+00:00",
        completed_utc="2027-01-01T00:00:02+00:00",
        failed_step_id="verify",
        error="verification failed",
        step_receipts=[
            StepExecutionReceipt(
                step_id="prepare",
                status="succeeded",
                started_utc="2027-01-01T00:00:00+00:00",
                completed_utc="2027-01-01T00:00:00.2+00:00",
                input_sha384="a" * 96,
                output_sha384="b" * 96,
                prev_provenance_sha384="0" * 96,
                dep_provenance_sha384s={},
                step_provenance_sha384="c" * 96,
                gear_tier="S0",
                elapsed_ms=20.0,
            ),
            StepExecutionReceipt(
                step_id="verify",
                status="failed",
                started_utc="2027-01-01T00:00:00.2+00:00",
                completed_utc="2027-01-01T00:00:02+00:00",
                input_sha384="b" * 96,
                output_sha384="d" * 96,
                prev_provenance_sha384="c" * 96,
                dep_provenance_sha384s={"prepare": "c" * 96},
                step_provenance_sha384="e" * 96,
                gear_tier="S2",
                elapsed_ms=180.0,
                error="verification failed",
            ),
        ],
        rollback_receipts=[],
        pin_rolled_back=False,
        stage_rolled_back=False,
        chain_provenance_sha384="8" * 96,
        step_outputs={},
        tier_counts={"S0": 1, "S1": 0, "S2": 1},
        elapsed_ms=200.0,
        receipt_sha384="7" * 96,
    )

    chain_diff = diff_execution_receipts(chain_base, chain_cand)
    assert chain_diff["has_changes"] is True
    assert chain_diff["status_change"] == {
        "before": "succeeded",
        "after": "failed",
        "regressed": True,
    }
    assert chain_diff["digest_drift"]["baseline_sha384"] == "9" * 96
    assert chain_diff["digest_drift"]["candidate_sha384"] == "7" * 96
    assert chain_diff["digest_drift"]["drifted"] is True
    assert chain_diff["total_latency_delta_ms"] == 100.0
    assert chain_diff["gear_transitions"] == [
        {
            "step": "verify",
            "from": "S1",
            "to": "S2",
            "direction": "escalated",
            "escalated": True,
        }
    ]
    assert chain_diff["status_regressions"] == [
        {
            "step": "verify",
            "from": "succeeded",
            "to": "failed",
            "error": "verification failed",
        }
    ]
