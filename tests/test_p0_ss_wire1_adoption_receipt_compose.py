"""Tests for SS-WIRE-1 (#501): compose presets & S0/S1/S2 adoption telemetry receipts."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compose_cli import COMPOSE_PRESETS, compose_packs, main
from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.meta.chain_runner import (
    ADOPTION_RECEIPT_SCHEMA_VERSION,
    ChainExecutionReceipt,
    ChainStepSpec,
    PackChainRunner,
)

SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


def _recompute_receipt_sha384(receipt: dict[str, Any]) -> str:
    payload = {k: v for k, v in receipt.items() if k != "receipt_sha384"}
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


@pytest.mark.parametrize("preset", ["pre-pr", "release"])
def test_compose_preset_emits_verified_adoption_receipt(
    preset: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    receipt_path = tmp_path / "receipts" / f"{preset}.adoption.json"
    rc = main(
        [
            "--preset",
            preset,
            "--emit-adoption-receipt",
            str(receipt_path),
            "--json",
        ]
    )
    assert rc == 0

    stdout_text = capsys.readouterr().out
    report = json.loads(stdout_text)
    assert report["ok"] is True
    assert report["mode"] == "live"
    assert report["policy_gate"]["passed"] is True
    assert "adoption_receipt" in report

    assert receipt_path.is_file()
    emitted = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert emitted == report["adoption_receipt"]

    assert emitted["schema_version"] == ADOPTION_RECEIPT_SCHEMA_VERSION
    assert emitted["schema_version"] == "depot.adoption_receipt.v1"
    assert emitted["status"] == "succeeded"
    assert emitted["execution_id"] == emitted["chain_id"]
    assert emitted["pack_uris"] == list(COMPOSE_PRESETS[preset])
    assert len(emitted["pack_uris"]) >= 2
    assert emitted["pack_uri"] == ",".join(COMPOSE_PRESETS[preset])

    total_steps = emitted["total_steps"]
    assert isinstance(total_steps, int)
    assert total_steps == len(COMPOSE_PRESETS[preset])
    assert total_steps > 0

    tier_counts = emitted["tier_counts"]
    assert set(tier_counts.keys()) == {"S0", "S1", "S2"}
    assert all(isinstance(v, int) and v >= 0 for v in tier_counts.values())
    assert sum(tier_counts.values()) == total_steps
    assert emitted["gear"] == "S0"

    assert emitted["elapsed_ms"] >= 0.0
    assert emitted["pareto_token_uplift"] >= 0
    assert emitted["pareto_usd_uplift"] >= 0.0
    assert emitted["started_utc"]
    assert emitted["completed_utc"]
    assert SHA384_HEX_RE.match(emitted["chain_provenance_sha384"])
    assert SHA384_HEX_RE.match(emitted["receipt_sha384"])
    assert emitted["receipt_sha384"] == _recompute_receipt_sha384(emitted)


def test_chain_execution_receipt_backward_compatible_defaults() -> None:
    receipt = ChainExecutionReceipt(
        chain_id="legacy-chain",
        status="succeeded",
        execution_order=[],
        started_utc="2027-01-01T00:00:00+00:00",
        completed_utc="2027-01-01T00:00:01+00:00",
        failed_step_id=None,
        error=None,
        step_receipts=[],
        rollback_receipts=[],
        pin_rolled_back=False,
        stage_rolled_back=False,
        chain_provenance_sha384="0" * 96,
        step_outputs={},
    )
    assert receipt.schema_version == "depot.adoption_receipt.v1"
    assert receipt.tier_counts == {"S0": 0, "S1": 0, "S2": 0}
    assert receipt.pack_uris == []
    assert receipt.total_steps == 0
    assert receipt.elapsed_ms == 0.0
    assert SHA384_HEX_RE.match(receipt.receipt_sha384)

    adoption = receipt.to_adoption_receipt_dict()
    assert adoption["schema_version"] == "depot.adoption_receipt.v1"
    assert adoption["receipt_sha384"] == _recompute_receipt_sha384(adoption)


def test_pack_chain_runner_mixed_tier_counts_and_dominant_gear() -> None:
    runner = PackChainRunner()
    receipt = runner.run(
        [
            ChainStepSpec(
                step_id="s0_step",
                runner=lambda _inp: {"ok": True},
                gear_tier="s0_local",
                pack_uri="depot://verify/slice",
            ),
            ChainStepSpec(
                step_id="s1_step",
                depends_on=("s0_step",),
                runner=lambda _inp: {"ok": True, "provenance": "s1_calibrated"},
                pack_uri="depot://library/idea-distiller",
            ),
            ChainStepSpec(
                step_id="s2_step",
                depends_on=("s1_step",),
                runner=lambda _inp: {"ok": True, "gear_used": "s2_fast"},
                pack_uri="depot://meta/smartscript-composer",
            ),
        ],
        chain_id="mixed-tiers",
    )
    adoption = receipt.to_adoption_receipt_dict()
    assert adoption["status"] == "succeeded"
    assert adoption["tier_counts"] == {"S0": 1, "S1": 1, "S2": 1}
    assert adoption["gear"] == "S2"
    assert adoption["total_steps"] == 3
    assert adoption["pack_uris"] == [
        "depot://verify/slice",
        "depot://library/idea-distiller",
        "depot://meta/smartscript-composer",
    ]
    assert adoption["elapsed_ms"] >= 0.0
    assert adoption["receipt_sha384"] == _recompute_receipt_sha384(adoption)


def test_compose_packs_rejects_unknown_preset() -> None:
    with pytest.raises(ValueError, match="Unknown preset"):
        compose_packs("", preset="nonexistent-preset")
