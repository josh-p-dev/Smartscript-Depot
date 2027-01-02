"""Behavioral and adversarial tests for SS-SING-33-1 chain checkpoint-resume and SHA-384 replay parity (#564)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.meta._chain_checkpoint import (
    CHECKPOINT_SCHEMA_VERSION,
    compute_checkpoint_sha384,
    load_chain_checkpoint,
)
from smartscript_depot.meta.chain_runner import (
    ChainStepSpec,
    ChainValidationError,
    PackChainRunner,
    compare_chain_replay,
    run_pack_chain,
)
from smartscript_depot.meta.stage_controller import (
    ActiveDoPinStore,
    StageController,
    StageTelemetry,
)

SHA384_HEX_LEN = 96


def _build_five_step_chain(
    calls: Counter[str],
    *,
    fail_steps: set[str] | None = None,
    rollbacks: list[str] | None = None,
    pin_store: ActiveDoPinStore | None = None,
    stage_controller: StageController | None = None,
) -> list[ChainStepSpec]:
    failing = fail_steps or set()

    def make_rollback(step_id: str) -> Any:
        def _rb(_inputs: dict[str, Any], _output: Any) -> None:
            if rollbacks is not None:
                rollbacks.append(step_id)

        return _rb

    def s1(inputs: dict[str, Any]) -> dict[str, Any]:
        calls["s1"] += 1
        if "s1" in failing:
            raise RuntimeError("s1 failure")
        return {"val": inputs["seed"] + 1, "tag": "alpha", "gear_tier": "S0"}

    def s2(inputs: dict[str, Any]) -> dict[str, Any]:
        calls["s2"] += 1
        if "s2" in failing:
            raise RuntimeError("s2 failure")
        return {"val": inputs["prev"] * 3, "meta": {"stage": "transformed"}, "gear_tier": "S1"}

    def s3(inputs: dict[str, Any]) -> dict[str, Any]:
        calls["s3"] += 1
        if pin_store is not None:
            pin_store.save_pin({**pin_store.load_pin(), "active_sha256": "mutated-by-s3"})
        if stage_controller is not None:
            stage_controller.demote(reason="mutated-by-s3")
        if "s3" in failing:
            raise RuntimeError("transient step 3 boom")
        return {"val": inputs["prev"] + 7, "seed_echo": inputs["seed"], "gear_tier": "S2"}

    def s4(inputs: dict[str, Any]) -> dict[str, Any]:
        calls["s4"] += 1
        if "s4" in failing:
            raise RuntimeError("step 4 boom during resume")
        return {"val": inputs["prev"] * 2, "tag": inputs["tag"], "gear_tier": "S0"}

    def s5(inputs: dict[str, Any]) -> dict[str, Any]:
        calls["s5"] += 1
        if "s5" in failing:
            raise RuntimeError("s5 failure")
        return {"final": inputs["prev"] - 5, "label": f"{inputs['tag']}:{inputs['stage']}", "gear_tier": "S0"}

    return [
        ChainStepSpec(step_id="s1", runner=s1, on_rollback=make_rollback("s1"), pack_uri="depot://p1"),
        ChainStepSpec(
            step_id="s2",
            runner=s2,
            depends_on=("s1",),
            input_map={"prev": "s1.val"},
            on_rollback=make_rollback("s2"),
            pack_uri="depot://p2",
        ),
        ChainStepSpec(
            step_id="s3",
            runner=s3,
            depends_on=("s2",),
            input_map={"prev": "s2.val"},
            on_rollback=make_rollback("s3"),
            pack_uri="depot://p3",
        ),
        ChainStepSpec(
            step_id="s4",
            runner=s4,
            depends_on=("s3", "s1"),
            input_map={"prev": "s3.val", "tag": "s1.tag"},
            on_rollback=make_rollback("s4"),
            pack_uri="depot://p4",
        ),
        ChainStepSpec(
            step_id="s5",
            runner=s5,
            depends_on=("s4", "s1", "s2"),
            input_map={"prev": "s4.val", "tag": "s1.tag", "stage": "s2.meta.stage"},
            on_rollback=make_rollback("s5"),
            pack_uri="depot://p5",
        ),
    ]


def test_five_step_checkpoint_resume_skips_completed_and_matches_sha384_parity(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "checkpoints" / "five_step.ckpt.json"

    baseline_calls: Counter[str] = Counter()
    baseline = run_pack_chain(
        _build_five_step_chain(baseline_calls),
        chain_id="five-step-chain",
        initial_inputs={"seed": 4},
    )
    assert baseline.status == "succeeded"
    assert dict(baseline_calls) == {"s1": 1, "s2": 1, "s3": 1, "s4": 1, "s5": 1}

    interrupted_calls: Counter[str] = Counter()
    interrupted_rollbacks: list[str] = []
    aborted = run_pack_chain(
        _build_five_step_chain(interrupted_calls, fail_steps={"s3"}, rollbacks=interrupted_rollbacks),
        chain_id="five-step-chain",
        initial_inputs={"seed": 4},
        checkpoint_path=ckpt_path,
    )
    assert aborted.status == "failed"
    assert aborted.failed_step_id == "s3"
    assert interrupted_rollbacks == ["s2", "s1"]
    assert ckpt_path.exists()

    saved = load_chain_checkpoint(ckpt_path)
    assert saved.schema_version == CHECKPOINT_SCHEMA_VERSION
    assert saved.completed_step_ids == ["s1", "s2"]
    assert saved.execution_order == ["s1", "s2", "s3", "s4", "s5"]
    assert len(saved.checkpoint_sha384) == SHA384_HEX_LEN
    assert saved.tier_counts == {"S0": 1, "S1": 1, "S2": 0}
    assert saved.pack_uris == ["depot://p1", "depot://p2"]

    resumed_rollbacks: list[str] = []
    resumed = run_pack_chain(
        _build_five_step_chain(interrupted_calls, fail_steps=set(), rollbacks=resumed_rollbacks),
        chain_id="five-step-chain",
        initial_inputs={"seed": 4},
        checkpoint_path=ckpt_path,
        resume_from=ckpt_path,
    )
    assert resumed.status == "succeeded"
    assert resumed_rollbacks == []
    # Steps 1 and 2 must have executed exactly once across the aborted + resumed runs.
    assert dict(interrupted_calls) == {"s1": 1, "s2": 1, "s3": 2, "s4": 1, "s5": 1}

    parity = compare_chain_replay(baseline, resumed)
    assert parity.matches is True
    assert parity.chain_provenance_match is True
    assert parity.step_outputs_match is True
    assert parity.execution_order_match is True
    assert parity.mismatches == []
    assert resumed.chain_provenance_sha384 == baseline.chain_provenance_sha384
    assert resumed.step_outputs == baseline.step_outputs
    assert resumed.tier_counts == baseline.tier_counts
    assert resumed.pack_uris == baseline.pack_uris

    final_ckpt = load_chain_checkpoint(ckpt_path)
    assert final_ckpt.completed_step_ids == ["s1", "s2", "s3", "s4", "s5"]


def test_single_byte_mutation_at_any_offset_fails_closed(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "tamper.ckpt.json"
    calls: Counter[str] = Counter()
    run_pack_chain(
        _build_five_step_chain(calls, fail_steps={"s3"}),
        chain_id="tamper-chain",
        initial_inputs={"seed": 2},
        checkpoint_path=ckpt_path,
    )
    original_bytes = ckpt_path.read_bytes()
    assert len(original_bytes) > 50

    # Flip a single byte inside the serialized step output value -> SHA-384 mismatch.
    target_idx = original_bytes.index(b'"alpha"') + 1
    tampered = bytearray(original_bytes)
    tampered[target_idx] ^= 0x01
    ckpt_path.write_bytes(bytes(tampered))

    resume_calls: Counter[str] = Counter()
    with pytest.raises(ChainValidationError) as exc_info:
        run_pack_chain(
            _build_five_step_chain(resume_calls),
            chain_id="tamper-chain",
            initial_inputs={"seed": 2},
            resume_from=ckpt_path,
        )
    assert exc_info.value.code in {"CHECKPOINT_TAMPERED", "CHECKPOINT_CORRUPT"}
    assert dict(resume_calls) == {}

    # Sample evenly spaced offsets + last byte across the entire sealed file.
    sample_offsets = sorted({0, *range(0, len(original_bytes), 37), len(original_bytes) - 1})
    for idx in sample_offsets:
        mutated = bytearray(original_bytes)
        mutated[idx] = (mutated[idx] + 1) % 256
        ckpt_path.write_bytes(bytes(mutated))
        with pytest.raises(ChainValidationError) as err:
            load_chain_checkpoint(ckpt_path)
        assert err.value.code in {"CHECKPOINT_TAMPERED", "CHECKPOINT_CORRUPT"}


def test_missing_truncated_corrupt_and_mismatched_checkpoints_fail_closed(tmp_path: Path) -> None:
    missing_path = tmp_path / "does_not_exist.ckpt.json"
    calls: Counter[str] = Counter()
    with pytest.raises(ChainValidationError) as missing_exc:
        run_pack_chain(
            _build_five_step_chain(calls),
            chain_id="chain-a",
            initial_inputs={"seed": 1},
            resume_from=missing_path,
        )
    assert missing_exc.value.code == "CHECKPOINT_MISSING"
    assert dict(calls) == {}

    # Valid checkpoint for chain-a used to test mismatch cases.
    valid_path = tmp_path / "valid.ckpt.json"
    run_pack_chain(
        _build_five_step_chain(Counter(), fail_steps={"s3"}),
        chain_id="chain-a",
        initial_inputs={"seed": 1},
        checkpoint_path=valid_path,
    )
    valid_bytes = valid_path.read_bytes()

    # Truncated JSON.
    trunc_path = tmp_path / "trunc.ckpt.json"
    trunc_path.write_bytes(valid_bytes[: len(valid_bytes) // 2])
    with pytest.raises(ChainValidationError) as trunc_exc:
        load_chain_checkpoint(trunc_path)
    assert trunc_exc.value.code == "CHECKPOINT_CORRUPT"

    # Missing required field even if re-sealed.
    bad_schema_path = tmp_path / "missing_field.ckpt.json"
    parsed = json.loads(valid_bytes.decode("utf-8"))
    del parsed["step_outputs"]
    parsed["checkpoint_sha384"] = compute_checkpoint_sha384(parsed)
    bad_schema_path.write_text(json.dumps(parsed), encoding="utf-8")
    with pytest.raises(ChainValidationError) as field_exc:
        load_chain_checkpoint(bad_schema_path)
    assert field_exc.value.code == "CHECKPOINT_CORRUPT"

    # Mismatched chain_id.
    with pytest.raises(ChainValidationError) as mismatch_exc:
        run_pack_chain(
            _build_five_step_chain(calls),
            chain_id="different-chain",
            initial_inputs={"seed": 1},
            resume_from=valid_path,
        )
    assert mismatch_exc.value.code == "CHECKPOINT_MISMATCH"
    assert dict(calls) == {}

    # Mismatched DAG step IDs / topological order.
    reordered_steps = _build_five_step_chain(calls)
    reordered_steps.append(ChainStepSpec(step_id="s6", runner=lambda _: {"ok": True}, depends_on=("s5",)))
    with pytest.raises(ChainValidationError) as dag_exc:
        run_pack_chain(
            reordered_steps,
            chain_id="chain-a",
            initial_inputs={"seed": 1},
            resume_from=valid_path,
        )
    assert dag_exc.value.code == "CHECKPOINT_MISMATCH"
    assert dict(calls) == {}

    # Non-prefix completed_step_ids even if properly sealed.
    non_prefix_path = tmp_path / "non_prefix.ckpt.json"
    np_data = json.loads(valid_bytes.decode("utf-8"))
    np_data["completed_step_ids"] = ["s1", "s3"]
    np_data["step_receipts"][1]["step_id"] = "s3"
    np_data["step_outputs"]["s3"] = np_data["step_outputs"].pop("s2")
    np_data["step_provenances"]["s3"] = np_data["step_provenances"].pop("s2")
    np_data["checkpoint_sha384"] = compute_checkpoint_sha384(np_data)
    non_prefix_path.write_text(json.dumps(np_data), encoding="utf-8")
    with pytest.raises(ChainValidationError) as np_exc:
        run_pack_chain(
            _build_five_step_chain(calls),
            chain_id="chain-a",
            initial_inputs={"seed": 1},
            resume_from=non_prefix_path,
        )
    assert np_exc.value.code == "CHECKPOINT_MISMATCH"


def test_resumed_run_failure_rolls_back_only_new_steps_and_restores_pin_and_stage(
    tmp_path: Path,
) -> None:
    ckpt_path = tmp_path / "resume_rb.ckpt.json"
    initial_calls: Counter[str] = Counter()
    initial_rollbacks: list[str] = []
    aborted = run_pack_chain(
        _build_five_step_chain(initial_calls, fail_steps={"s3"}, rollbacks=initial_rollbacks),
        chain_id="rollback-resume",
        initial_inputs={"seed": 5},
        checkpoint_path=ckpt_path,
    )
    assert aborted.status == "failed"
    assert aborted.failed_step_id == "s3"
    assert initial_rollbacks == ["s2", "s1"]

    pin_store = ActiveDoPinStore(tmp_path)
    pin_store.init_pin(active_sha256="clean-pin-sha", previous_sha256="prev-pin-sha")
    expected_pin = pin_store.load_pin()

    controller = StageController(state_dir=tmp_path, initial_stage=0)
    controller.promote(1, StageTelemetry(router_loc=120, n_minus_1_verified=True, s0_fast_path_green=True))
    expected_stage = controller.stage

    resumed_calls: Counter[str] = Counter()
    resumed_rollbacks: list[str] = []
    resumed_fail = run_pack_chain(
        _build_five_step_chain(
            resumed_calls,
            fail_steps={"s4"},
            rollbacks=resumed_rollbacks,
            pin_store=pin_store,
            stage_controller=controller,
        ),
        chain_id="rollback-resume",
        initial_inputs={"seed": 5},
        pin_store=pin_store,
        stage_controller=controller,
        checkpoint_path=ckpt_path,
        resume_from=ckpt_path,
    )

    assert resumed_fail.status == "failed"
    assert resumed_fail.failed_step_id == "s4"
    # Only newly executed steps s3 and s4 ran; s1 and s2 were skipped.
    assert dict(resumed_calls) == {"s3": 1, "s4": 1}
    # LIFO rollback must unwind ONLY newly executed s3 (not skipped s1/s2).
    assert resumed_rollbacks == ["s3"]
    assert [r.step_id for r in resumed_fail.rollback_receipts] == ["s3"]
    assert resumed_fail.pin_rolled_back is True
    assert resumed_fail.stage_rolled_back is True
    assert pin_store.load_pin() == expected_pin
    assert controller.stage == expected_stage

    # Checkpoint now persists s1, s2, s3 (not failed s4), ready for next resume.
    updated_ckpt = load_chain_checkpoint(ckpt_path)
    assert updated_ckpt.completed_step_ids == ["s1", "s2", "s3"]


def test_pack_chain_runner_facade_checkpoint_and_resume_parity(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "facade.ckpt.json"
    runner = PackChainRunner()

    baseline = runner.run(
        _build_five_step_chain(Counter()),
        chain_id="facade-chain",
        initial_inputs={"seed": 9},
    )
    assert baseline.status == "succeeded"

    calls: Counter[str] = Counter()
    first = runner.run(
        _build_five_step_chain(calls, fail_steps={"s3"}),
        chain_id="facade-chain",
        initial_inputs={"seed": 9},
        checkpoint_path=ckpt_path,
    )
    assert first.status == "failed"
    assert first.failed_step_id == "s3"

    second = runner.run(
        _build_five_step_chain(calls, fail_steps=set()),
        chain_id="facade-chain",
        initial_inputs={"seed": 9},
        checkpoint_path=ckpt_path,
        resume_from=ckpt_path,
    )
    assert second.status == "succeeded"
    assert dict(calls) == {"s1": 1, "s2": 1, "s3": 2, "s4": 1, "s5": 1}

    parity = compare_chain_replay(baseline, second)
    assert parity.matches is True
    assert parity.mismatches == []

    # Verify mismatch detection in compare_chain_replay.
    different = runner.run(
        _build_five_step_chain(Counter()),
        chain_id="facade-chain",
        initial_inputs={"seed": 10},
    )
    diff_parity = compare_chain_replay(baseline, different)
    assert diff_parity.matches is False
    assert diff_parity.chain_provenance_match is False
    assert diff_parity.step_outputs_match is False
    assert len(diff_parity.mismatches) >= 2
