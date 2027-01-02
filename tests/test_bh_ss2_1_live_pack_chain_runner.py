"""Behavioral test suite for BH-SS2-1 live multi-pack chain DAG runtime (#363)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.meta.chain_runner import (
    ChainStepSpec,
    ChainValidationError,
    PackChainRunner,
    run_pack_chain,
    topological_sort_steps,
)
from smartscript_depot.meta.composer import (
    OpaqueLeafValidationError,
    SecurityPromotionDeniedError,
    SmartScriptComposer,
)
from smartscript_depot.meta.stage_controller import (
    ActiveDoPinStore,
    StageController,
    StageTelemetry,
)

SHA384_HEX_LEN = 96


def test_sequential_file_transform_chain_passes_outputs_on_disk(tmp_path: Path) -> None:
    source_file = tmp_path / "input.txt"
    source_file.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")

    def read_step(inputs: dict[str, Any]) -> dict[str, Any]:
        text = Path(inputs["src"]).read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return {"lines": lines, "meta": {"count": len(lines)}}

    def transform_step(inputs: dict[str, Any]) -> dict[str, Any]:
        upper_lines = [line.upper() for line in inputs["raw_lines"]]
        out_path = tmp_path / "transformed.txt"
        out_path.write_text("\n".join(upper_lines) + "\n", encoding="utf-8")
        return {"out_path": str(out_path), "count": inputs["line_count"]}

    def finalize_step(inputs: dict[str, Any]) -> dict[str, Any]:
        content = Path(inputs["artifact"]).read_text(encoding="utf-8")
        summary_path = tmp_path / "summary.json"
        summary = {"items": content.splitlines(), "total": inputs["total"], "tag": inputs["tag"]}
        summary_path.write_text(json.dumps(summary, sort_keys=True), encoding="utf-8")
        return {"summary_path": str(summary_path), "ok": True}

    steps = [
        ChainStepSpec(step_id="read", runner=read_step),
        ChainStepSpec(
            step_id="transform",
            runner=transform_step,
            depends_on=("read",),
            input_map={"raw_lines": "read.lines", "line_count": "read.meta.count"},
        ),
        ChainStepSpec(
            step_id="finalize",
            runner=finalize_step,
            depends_on=("transform",),
            input_map={"artifact": "transform.out_path", "total": "transform.count"},
            static_inputs={"tag": "v1"},
        ),
    ]

    receipt = run_pack_chain(steps, chain_id="file-pipe", initial_inputs={"src": str(source_file)})
    assert receipt.status == "succeeded"
    assert receipt.execution_order == ["read", "transform", "finalize"]
    assert receipt.failed_step_id is None
    assert receipt.rollback_receipts == []
    assert receipt.pin_rolled_back is False
    assert receipt.stage_rolled_back is False

    written = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert written == {"items": ["ALPHA", "BETA", "GAMMA"], "tag": "v1", "total": 3}

    assert len(receipt.chain_provenance_sha384) == SHA384_HEX_LEN
    assert receipt.step_receipts[0].prev_provenance_sha384 == ""
    assert receipt.step_receipts[1].prev_provenance_sha384 == receipt.step_receipts[0].step_provenance_sha384
    assert receipt.step_receipts[2].dep_provenance_sha384s == {
        "transform": receipt.step_receipts[1].step_provenance_sha384
    }
    serialized = receipt.to_dict()
    assert serialized["chain_id"] == "file-pipe"
    assert serialized["status"] == "succeeded"


def test_diamond_dag_deterministic_tie_breaking_and_multi_dep_inputs() -> None:
    call_order: list[str] = []

    def make_step(label: str, fn: Any) -> Any:
        def _run(inputs: dict[str, Any]) -> dict[str, Any]:
            call_order.append(label)
            return fn(inputs)

        return _run

    steps = [
        ChainStepSpec(
            step_id="join",
            runner=make_step("join", lambda i: {"combined": f"{i['left']}+{i['right']}:{i['base']}"}),
            depends_on=("zeta", "alpha"),
            input_map={"left": "alpha.val", "right": "zeta.val", "base": "root.seed"},
        ),
        ChainStepSpec(
            step_id="zeta",
            runner=make_step("zeta", lambda i: {"val": i["n"] * 10}),
            depends_on=("root",),
            input_map={"n": "root.seed"},
        ),
        ChainStepSpec(
            step_id="alpha",
            runner=make_step("alpha", lambda i: {"val": i["n"] + 5}),
            depends_on=("root",),
            input_map={"n": "root.seed"},
        ),
        ChainStepSpec(
            step_id="root",
            runner=make_step("root", lambda i: {"seed": i["seed"]}),
        ),
    ]
    # Note: join references root.seed, so root must be declared in depends_on.
    steps[0] = ChainStepSpec(
        step_id="join",
        runner=make_step("join", lambda i: {"combined": f"{i['left']}+{i['right']}:{i['base']}"}),
        depends_on=("zeta", "alpha", "root"),
        input_map={"left": "alpha.val", "right": "zeta.val", "base": "root.seed"},
    )

    ordered = topological_sort_steps(steps)
    assert [s.step_id for s in ordered] == ["root", "alpha", "zeta", "join"]

    receipt = run_pack_chain(steps, chain_id="diamond", initial_inputs={"seed": 3})
    assert receipt.status == "succeeded"
    assert call_order == ["root", "alpha", "zeta", "join"]
    assert receipt.step_outputs["join"]["combined"] == "8+30:3"
    assert sorted(receipt.step_receipts[-1].dep_provenance_sha384s.keys()) == [
        "alpha",
        "root",
        "zeta",
    ]


@pytest.mark.parametrize(
    ("steps", "expected_code"),
    [
        ([ChainStepSpec(step_id="  ", runner=lambda _: {})], "EMPTY_STEP_ID"),
        (
            [
                ChainStepSpec(step_id="dup", runner=lambda _: {}),
                ChainStepSpec(step_id="dup", runner=lambda _: {}),
            ],
            "DUPLICATE_STEP_ID",
        ),
        (
            [ChainStepSpec(step_id="self", runner=lambda _: {}, depends_on=("self",))],
            "SELF_DEPENDENCY",
        ),
        (
            [ChainStepSpec(step_id="a", runner=lambda _: {}, depends_on=("missing",))],
            "MISSING_DEPENDENCY",
        ),
        (
            [
                ChainStepSpec(step_id="a", runner=lambda _: {}, depends_on=("b",)),
                ChainStepSpec(step_id="b", runner=lambda _: {}, depends_on=("a",)),
            ],
            "CYCLE_DETECTED",
        ),
        (
            [
                ChainStepSpec(step_id="a", runner=lambda _: {}, depends_on=("c",)),
                ChainStepSpec(step_id="b", runner=lambda _: {}, depends_on=("a",)),
                ChainStepSpec(step_id="c", runner=lambda _: {}, depends_on=("b",)),
            ],
            "CYCLE_DETECTED",
        ),
        (
            [
                ChainStepSpec(step_id="a", runner=lambda _: {"x": 1}),
                ChainStepSpec(
                    step_id="b",
                    runner=lambda _: {},
                    input_map={"val": "a.x"},
                ),
            ],
            "UNDECLARED_INPUT_DEPENDENCY",
        ),
    ],
)
def test_topological_sort_rejects_invalid_dags(
    steps: list[ChainStepSpec],
    expected_code: str,
) -> None:
    with pytest.raises(ChainValidationError) as exc_info:
        topological_sort_steps(steps)
    assert exc_info.value.code == expected_code


def test_mid_chain_exception_triggers_lifo_rollback_and_restores_pin_and_stage(tmp_path: Path) -> None:
    pin_store = ActiveDoPinStore(tmp_path)
    pin_store.init_pin(active_sha256="aaa111", previous_sha256="000999")
    initial_pin = pin_store.load_pin()

    controller = StageController(state_dir=tmp_path, initial_stage=0)
    controller.promote(1, StageTelemetry(router_loc=120, n_minus_1_verified=True, s0_fast_path_green=True))
    initial_stage = controller.stage

    rollback_order: list[str] = []
    downstream_ran = False
    file_a = tmp_path / "a.txt"
    file_b = tmp_path / "b.txt"

    def step_a(_: dict[str, Any]) -> dict[str, Any]:
        file_a.write_text("created-a", encoding="utf-8")
        pin_store.save_pin({**pin_store.load_pin(), "active_sha256": "mutated-sha"})
        return {"path": str(file_a)}

    def rollback_a(inp: dict[str, Any], out: Any) -> None:
        assert "path" in out
        rollback_order.append("a")
        Path(out["path"]).unlink(missing_ok=True)
        assert isinstance(inp, dict)

    def step_b(_: dict[str, Any]) -> dict[str, Any]:
        file_b.write_text("created-b", encoding="utf-8")
        controller.demote(reason="mid-chain-mutation")
        return {"path": str(file_b)}

    def rollback_b(_: dict[str, Any], __: Any) -> None:
        rollback_order.append("b")
        raise RuntimeError("simulated rollback failure")

    def step_c(_: dict[str, Any]) -> dict[str, Any]:
        file_b.write_text("created-c", encoding="utf-8")
        return {"ok": True}

    def rollback_c(_: dict[str, Any], __: Any) -> None:
        rollback_order.append("c")

    def step_fail(_: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("boom in step_fail")

    def step_downstream(_: dict[str, Any]) -> dict[str, Any]:
        nonlocal downstream_ran
        downstream_ran = True
        return {"ok": True}

    steps = [
        ChainStepSpec(step_id="step_a", runner=step_a, on_rollback=rollback_a),
        ChainStepSpec(step_id="step_b", runner=step_b, depends_on=("step_a",), on_rollback=rollback_b),
        ChainStepSpec(step_id="step_c", runner=step_c, depends_on=("step_b",), on_rollback=rollback_c),
        ChainStepSpec(step_id="step_fail", runner=step_fail, depends_on=("step_c",)),
        ChainStepSpec(step_id="step_downstream", runner=step_downstream, depends_on=("step_fail",)),
    ]

    receipt = run_pack_chain(
        steps,
        chain_id="rollback-test",
        pin_store=pin_store,
        stage_controller=controller,
    )

    assert receipt.status == "failed"
    assert receipt.failed_step_id == "step_fail"
    assert "boom in step_fail" in (receipt.error or "")
    assert downstream_ran is False
    assert rollback_order == ["c", "b", "a"]
    assert [r.status for r in receipt.rollback_receipts] == [
        "rolled_back",
        "rollback_error",
        "rolled_back",
    ]
    assert "simulated rollback failure" in (receipt.rollback_receipts[1].error or "")
    assert receipt.pin_rolled_back is True
    assert receipt.stage_rolled_back is True
    assert pin_store.load_pin() == initial_pin
    assert controller.stage == initial_stage
    assert not file_a.exists()

    persisted_stage = json.loads((tmp_path / "stage_state.json").read_text(encoding="utf-8"))
    assert persisted_stage["stage"] == initial_stage


def test_error_mapping_result_halts_downstream_and_rolls_back() -> None:
    events: list[str] = []

    steps = [
        ChainStepSpec(
            step_id="s1",
            runner=lambda _: {"ok": True},
            on_rollback=lambda _i, _o: events.append("rb:s1"),
        ),
        ChainStepSpec(
            step_id="s2",
            runner=lambda _: {"ok": False, "error": "quota exhausted"},
            depends_on=("s1",),
        ),
        ChainStepSpec(
            step_id="s3",
            runner=lambda _: events.append("run:s3") or {"ok": True},
            depends_on=("s2",),
        ),
    ]
    receipt = run_pack_chain(steps, chain_id="err-mapping")
    assert receipt.status == "failed"
    assert receipt.failed_step_id == "s2"
    assert receipt.error == "quota exhausted"
    assert events == ["rb:s1"]

    steps_status_err = [
        ChainStepSpec(step_id="s1", runner=lambda _: {"status": "error", "message": "bad payload"}),
        ChainStepSpec(
            step_id="s2",
            runner=lambda _: events.append("should-not-run") or {"ok": True},
            depends_on=("s1",),
        ),
    ]
    receipt2 = run_pack_chain(steps_status_err, chain_id="status-err")
    assert receipt2.status == "failed"
    assert receipt2.failed_step_id == "s1"
    assert receipt2.error == "bad payload"
    assert events == ["rb:s1"]


def test_sha384_provenance_determinism_and_tamper_sensitivity() -> None:
    def build_steps() -> list[ChainStepSpec]:
        return [
            ChainStepSpec(step_id="a", runner=lambda i: {"v": i["x"] + 1}),
            ChainStepSpec(
                step_id="b",
                runner=lambda i: {"v": i["prev"] * 2},
                depends_on=("a",),
                input_map={"prev": "a.v"},
            ),
        ]

    r1 = run_pack_chain(build_steps(), chain_id="prov", initial_inputs={"x": 10})
    r2 = run_pack_chain(build_steps(), chain_id="prov", initial_inputs={"x": 10})
    r3 = run_pack_chain(build_steps(), chain_id="prov", initial_inputs={"x": 11})

    assert r1.chain_provenance_sha384 == r2.chain_provenance_sha384
    assert [s.step_provenance_sha384 for s in r1.step_receipts] == [
        s.step_provenance_sha384 for s in r2.step_receipts
    ]
    assert r1.chain_provenance_sha384 != r3.chain_provenance_sha384
    assert r1.step_receipts[0].input_sha384 != r3.step_receipts[0].input_sha384
    assert r1.step_receipts[0].output_sha384 != r3.step_receipts[0].output_sha384
    assert r1.step_receipts[1].step_provenance_sha384 != r3.step_receipts[1].step_provenance_sha384


def test_composer_integration_guards_opaque_leaf_and_unsafe_source(tmp_path: Path) -> None:
    composer = SmartScriptComposer(store_dir=tmp_path)
    runner = PackChainRunner(composer=composer)

    untyped_steps = [
        ChainStepSpec(
            step_id="leaf",
            runner=lambda _: {"ok": True},
            opaque_leaf_meta={"name": "missing-typing"},
        )
    ]
    with pytest.raises(OpaqueLeafValidationError):
        runner.run(untyped_steps, chain_id="untyped")

    unsafe_steps = [
        ChainStepSpec(
            step_id="unsafe",
            runner=lambda _: {"ok": True},
            safety_source="eval('1 + 1')",
        )
    ]
    with pytest.raises(SecurityPromotionDeniedError):
        runner.run(unsafe_steps, chain_id="unsafe")

    valid_steps = [
        ChainStepSpec(
            step_id="safe_leaf",
            runner=lambda i: {"doubled": i["n"] * 2},
            opaque_leaf_meta={
                "effect_row": "read_only",
                "io_schema": {"input": {"n": "int"}, "output": {"doubled": "int"}},
            },
            safety_source="def compute(n: int) -> int:\n    return n * 2\n",
        )
    ]
    receipt = runner.run(valid_steps, chain_id="valid-leaf", initial_inputs={"n": 7})
    assert receipt.status == "succeeded"
    assert receipt.step_outputs["safe_leaf"]["doubled"] == 14
