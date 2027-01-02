"""Tests for SS-SING-31-3 (#558): executor cells, narrowed router fallback, protocols export."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import smartscript_depot.core as core_pkg
import smartscript_depot.core.executor as executor_mod
from smartscript_depot.core._executor_cells import (
    RunState,
    assemble_signed_receipt,
    classify_expr_verdict,
    extract_jev_call_id,
    finalize_verdict_and_status,
    propagate_sub_receipt_failure,
    run_s0_step,
    run_s1_step,
    run_s2_step,
)
from smartscript_depot.core.algebra import AlgebraicResult
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.core.executor import DagExecutor, _try_create_default_router
from smartscript_depot.core.protocols import RouterProtocol
from smartscript_depot.core.verdicts import (
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]


def test_executor_loc_and_backward_compat_exports() -> None:
    executor_path = _REPO_ROOT / "src" / "smartscript_depot" / "core" / "executor.py"
    loc = len(executor_path.read_text(encoding="utf-8").splitlines())
    assert loc <= 450, f"executor.py expected <= 450 LOC, got {loc}"
    for symbol in (
        "DagExecutor",
        "_try_create_default_router",
        "_default_blood_accelerator",
        "_RunState",
        "_s1_unavailable",
        "_s2_unavailable",
        "_step_receipt_status",
        "_g8_action_for_verdict",
        "_needs_work_verdict",
        "_verdict_name",
        "compile_expr",
    ):
        assert hasattr(executor_mod, symbol), f"Missing expected symbol {symbol!r}"


def test_core_exports_router_protocol() -> None:
    assert "RouterProtocol" in core_pkg.__all__
    assert "RouterProtocol" in dir(core_pkg)
    assert core_pkg.RouterProtocol is RouterProtocol


@pytest.mark.parametrize(
    "exc",
    [
        OSError("config unreadable"),
        ValueError("invalid TOML"),
        TypeError("bad config type"),
        KeyError("missing_key"),
        AttributeError("bad attribute"),
        ImportError("missing dependency"),
    ],
)
def test_try_create_default_router_narrows_errors_and_logs_warning(
    exc: BaseException,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with (
        caplog.at_level(logging.WARNING, logger="smartscript_depot.core.executor"),
        patch(
            "smartscript_depot.config.router.CapabilityRouter",
            side_effect=exc,
        ),
    ):
        result = _try_create_default_router()

    assert result is None
    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert "default_router_unavailable" in record.getMessage()
    assert "stage=init" in record.getMessage()
    assert f"error_type={type(exc).__name__}" in record.getMessage()
    assert getattr(record, "event", None) == "default_router_unavailable"
    assert getattr(record, "stage", None) == "init"
    assert getattr(record, "error_type", None) == type(exc).__name__


def test_try_create_default_router_does_not_swallow_runtime_error() -> None:
    with (
        patch(
            "smartscript_depot.config.router.CapabilityRouter",
            side_effect=RuntimeError("unexpected internal bug"),
        ),
        pytest.raises(RuntimeError, match="unexpected internal bug"),
    ):
        _try_create_default_router()


def test_try_create_default_router_logs_warning_on_import_error(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setitem(sys.modules, "smartscript_depot.config.router", None)
    with caplog.at_level(logging.WARNING, logger="smartscript_depot.core.executor"):
        result = _try_create_default_router()

    assert result is None
    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert "default_router_unavailable" in record.getMessage()
    assert "stage=import" in record.getMessage()
    assert "error_type=ModuleNotFoundError" in record.getMessage()


def test_silent_zero_gate_empty_legacy_and_no_protocols_orphan() -> None:
    scripts_dir = str(_REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import check_silent_zero_and_shelfware as gate

    assert gate.LEGACY_OUT_OF_SCOPE_SILENT_HANDLERS == {}
    report = gate.scan_repository(
        src_dir=_REPO_ROOT / "src" / "smartscript_depot",
        tests_dir=_REPO_ROOT / "tests",
        strict_legacy=True,
    )
    assert report["ok"] is True
    assert report["silent_broad_exceptions"] == []
    assert report["legacy_silent_zero_findings"] == []
    assert report["dead_modules"] == []
    orphan_files = {item["file"] for item in report["src_orphan_shelfware"]}
    assert "core/protocols.py" not in orphan_files


def _new_state(*, offline: bool = False) -> RunState:
    return RunState(
        script_id="test.cells",
        run_id="run-001",
        ctx={"input": "hello"},
        active_router=None,
        explicit_router=None,
        has_explicit_router=False,
        next_seen=("test.cells",),
        offline=offline,
    )


def test_gear_dispatch_cells_s0_s1_s2() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeAccel:
        def run_s0(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
            calls.append((action, payload))
            return {"ok": True, "backend": "fake_s0", "action": action}

    s0_node = DagNode(id="prep", kind="s0", params={"action": "normalize"})
    s0_out = run_s0_step(s0_node, {"a": 1, "b": 2}, {"prev": 9}, _FakeAccel())
    assert s0_out == {"ok": True, "backend": "fake_s0", "action": "normalize"}
    assert calls[0][1]["context_keys"] == ["a", "b"]
    assert calls[0][1]["deps"] == {}

    class _InvokeOnlyRouter:
        def invoke_s1(
            self,
            primitive: str,
            prompt: str,
            options: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            _ = (primitive, prompt, options)
            return {"ok": True, "raw": {"jev_call_id": "jev-cell-1"}}

        def invoke_s2(
            self,
            messages: list[dict[str, Any]],
            need: str = "reasoning",
        ) -> dict[str, Any]:
            return {"ok": True, "messages": messages, "need": need, "content": "done"}

    s1_node = DagNode(id="check", kind="s1", params={"primitive": "noul", "prompt": "safe?"})
    assert run_s1_step(s1_node, {}, {}, None, is_offline=True)["error"] == "Offline mode enabled"
    s1_ok = run_s1_step(s1_node, {}, {}, _InvokeOnlyRouter())
    assert s1_ok["provenance"] == "s1_jev_live"
    assert s1_ok["jev_call_id"] == "jev-cell-1"
    s1_bad = run_s1_step(s1_node, {}, {}, object())
    assert s1_bad["verdict"] == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value

    s2_node = DagNode(id="synth", kind="s2", params={"prompt": "summarize", "need": "s2_fast"})
    assert run_s2_step(s2_node, {}, {}, None, is_offline=False)["error"] == (
        "No intelligence router attached"
    )
    s2_ok = run_s2_step(s2_node, {}, {}, _InvokeOnlyRouter())
    assert s2_ok["content"] == "done"
    assert s2_ok["need"] == "s2_fast"
    s2_bad = run_s2_step(
        s2_node,
        {},
        {},
        type("_BadS2", (), {"reason_s2": lambda *_a, **_k: "not-a-dict"})(),
    )
    assert s2_bad["verdict"] == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value


def test_state_and_verdict_cells_precedence_and_finalization() -> None:
    state = _new_state()
    degraded = SmartScriptRunReceipt(
        script_id="child.d",
        run_id="r1",
        status="degraded",
        provenance="intelligence_unavailable",
        verdict=ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
            g8_action="escalate",
            provenance="intelligence_unavailable",
        ),
    )
    violation = SmartScriptRunReceipt(
        script_id="child.v",
        run_id="r2",
        status="violation",
        provenance="s1_jev_live",
        verdict=ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="halt",
            provenance="s1_jev_live",
        ),
    )
    err_receipt = SmartScriptRunReceipt(
        script_id="child.e",
        run_id="r3",
        status="error",
        provenance="s0_deterministic",
    )

    propagate_sub_receipt_failure(err_receipt, state, on_error="continue")
    assert state.has_error is False
    propagate_sub_receipt_failure(violation, state)
    propagate_sub_receipt_failure(degraded, state)
    # Violation must never be downgraded to degraded.
    assert finalize_verdict_and_status(state) == "violation"

    err_state = _new_state()
    propagate_sub_receipt_failure(err_receipt, err_state)
    assert finalize_verdict_and_status(err_state) == "error"

    ok_state = _new_state()
    assert finalize_verdict_and_status(ok_state) == "ok"


def test_expr_receipt_cells_and_executor_expr_flow() -> None:
    state = _new_state()
    res_unresolved = AlgebraicResult(
        ok=False,
        verdict="UNRESOLVED_REF",
        provenance="s1_jev_live",
        value={"detail": "missing"},
        error="missing ref",
    )
    status, raw, code, verdict = classify_expr_verdict(res_unresolved, state)
    assert (status, raw, code) == ("error", "UNRESOLVED_REF", "UNRESOLVED_REF")
    assert verdict is not None

    res_viol = AlgebraicResult(
        ok=False,
        verdict=AlignmentVerdict.VIOLATION.value,
        provenance="s1_jev_live",
        value={},
    )
    assert classify_expr_verdict(res_viol, state)[0] == "violation"

    res_ok = AlgebraicResult(
        ok=True,
        verdict=AlignmentVerdict.ALIGNED.value,
        provenance="s0_deterministic",
        value={"jev_call_id": "jev-val-7"},
    )
    assert extract_jev_call_id(res_ok, []) == "jev-val-7"
    assert extract_jev_call_id(res_viol, [{"jev_call_id": "jev-tr-9"}]) == "jev-tr-9"

    signed = assemble_signed_receipt(
        state,
        status="ok",
        provenance="s0_deterministic",
        verdict=ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.ALIGNED.value,
            g8_action="proceed",
            provenance="s0_deterministic",
        ),
    )
    assert signed.verify_signature() is True

    # Verify full DagExecutor.execute() path on a simple deterministic DAG
    executor = DagExecutor(offline=True)
    manifest = DagManifest(
        id="ss-sing-31-3.smoke",
        steps=[
            DagNode(
                id="canon",
                kind="s0",
                params={"action": "json_codec", "mode": "canonicalize", "payload": {"k": 1}},
            )
        ],
    )
    receipt = executor.execute(manifest)
    assert receipt.status == "ok"
    assert receipt.verify_signature() is True
