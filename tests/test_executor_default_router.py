"""Tests for default CapabilityRouter wiring, honest unavailability, and doctor reporting."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.config.loader import run_doctor
from smartscript_depot.core.algebra import AlgebraicResult
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.verdicts import AlignmentVerdict


def _s1_manifest(script_id: str = "test.s1_only") -> DagManifest:
    return DagManifest(
        id=script_id,
        steps=[
            DagNode(
                id="gate",
                kind="jev_s1",
                params={"primitive": "noul", "prompt": "Is this safe?"},
            )
        ],
    )


def _s2_manifest(script_id: str = "test.s2_only") -> DagManifest:
    return DagManifest(
        id=script_id,
        steps=[
            DagNode(
                id="reason",
                kind="s2",
                params={"prompt": "Summarize the plan.", "need": "reasoning"},
            )
        ],
    )


class _GateReasonStubRouter:
    """Stub router implementing gate_s1 and reason_s2."""

    def __init__(
        self,
        *,
        s1_response: dict[str, Any] | None = None,
        s2_response: dict[str, Any] | None = None,
    ) -> None:
        self.s1_calls: list[dict[str, Any]] = []
        self.s2_calls: list[dict[str, Any]] = []
        self._s1_response = s1_response or {
            "ok": True,
            "verdict": AlignmentVerdict.ALIGNED.value,
            "escalate": False,
            "provenance": "s1_jev_live",
            "jev_call_id": "jev-call-001",
        }
        self._s2_response = s2_response or {
            "ok": True,
            "verdict": AlignmentVerdict.ALIGNED.value,
            "provenance": "s2_openrouter_live",
            "content": "reasoned output",
        }

    def gate_s1(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        self.s1_calls.append({"step": step.id, "context": dict(context), "deps": dict(step_outputs)})
        return dict(self._s1_response)

    def reason_s2(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        self.s2_calls.append({"step": step.id, "context": dict(context), "deps": dict(step_outputs)})
        return dict(self._s2_response)


class _InvokeStubRouter:
    """Stub router implementing invoke_s1 and invoke_s2."""

    def __init__(self) -> None:
        self.s1_calls: list[tuple[str, str]] = []
        self.s2_calls: list[tuple[list[dict[str, Any]], str]] = []

    def invoke_s1(
        self,
        primitive: str,
        prompt: str,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        _ = options
        self.s1_calls.append((primitive, prompt))
        return {"ok": True, "raw": {"jev_call_id": "jev-raw-42"}}

    def invoke_s2(
        self,
        messages: list[dict[str, Any]],
        need: str = "reasoning",
    ) -> dict[str, Any]:
        self.s2_calls.append((messages, need))
        return {"ok": True, "model": "stub-model", "content": "ok"}


class _FailingRouter:
    """Stub router that raises on S1 and S2 calls."""

    def gate_s1(self, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("S1 endpoint down")

    def reason_s2(self, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("S2 endpoint down")


class TestExecutorDefaultRouter:
    """Requirement 1 & 2: default router attachment, honest unavailability, and edge cases."""

    def test_default_executor_attaches_router_for_s1_and_s2_gate_reason(self) -> None:
        stub = _GateReasonStubRouter()
        executor = DagExecutor()

        with patch(
            "smartscript_depot.core.executor._try_create_default_router",
            return_value=stub,
        ) as mock_factory:
            s1_receipt = executor.execute(_s1_manifest())
            s2_receipt = executor.execute(_s2_manifest())

        assert mock_factory.call_count == 2
        assert len(stub.s1_calls) == 1
        assert len(stub.s2_calls) == 1
        assert s1_receipt.status == "ok"
        assert s1_receipt.provenance == "s1_jev_live"
        assert "deterministic_fallback" not in s1_receipt.provenance
        assert s1_receipt.outputs["gate"]["jev_call_id"] == "jev-call-001"

        assert s2_receipt.status == "ok"
        assert s2_receipt.provenance == "s2_openrouter_live"
        assert "deterministic_fallback" not in s2_receipt.provenance

    def test_default_executor_invokes_invoke_s1_and_invoke_s2_and_surfaces_raw_jev_call_id(self) -> None:
        stub = _InvokeStubRouter()
        executor = DagExecutor()

        with patch(
            "smartscript_depot.core.executor._try_create_default_router",
            return_value=stub,
        ):
            s1_receipt = executor.execute(_s1_manifest("test.invoke_s1"))
            s2_receipt = executor.execute(_s2_manifest("test.invoke_s2"))

        assert stub.s1_calls == [("noul", "Is this safe?")]
        assert len(stub.s2_calls) == 1
        assert s1_receipt.status == "ok"
        assert s1_receipt.provenance == "s1_jev_live"
        assert s1_receipt.outputs["gate"]["jev_call_id"] == "jev-raw-42"

        assert s2_receipt.status == "ok"
        assert s2_receipt.provenance == "s2_openrouter_live"
        assert "deterministic_fallback" not in s2_receipt.provenance

    def test_offline_mode_skips_default_router_and_returns_honest_unavailable(self) -> None:
        executor = DagExecutor(offline=True)

        with patch(
            "smartscript_depot.core.executor._try_create_default_router",
        ) as mock_factory:
            s1_receipt = executor.execute(_s1_manifest())
            s2_receipt = executor.execute(_s2_manifest())

        mock_factory.assert_not_called()
        for receipt in (s1_receipt, s2_receipt):
            assert receipt.status == "degraded"
            assert receipt.provenance == "intelligence_unavailable"
            assert receipt.verdict is not None
            assert receipt.verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
            assert "ALIGNED" != receipt.verdict.verdict
            assert "deterministic_fallback" not in receipt.provenance

    def test_failing_router_returns_degraded_intelligence_unavailable(self) -> None:
        executor = DagExecutor()

        with patch(
            "smartscript_depot.core.executor._try_create_default_router",
            return_value=_FailingRouter(),
        ):
            s1_receipt = executor.execute(_s1_manifest())
            s2_receipt = executor.execute(_s2_manifest())

        for receipt in (s1_receipt, s2_receipt):
            assert receipt.status == "degraded"
            assert receipt.provenance == "intelligence_unavailable"
            assert receipt.verdict is not None
            assert receipt.verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
            assert "deterministic_fallback" not in receipt.provenance

    def test_unavailable_router_response_returns_degraded(self) -> None:
        stub = _GateReasonStubRouter(
            s1_response={"ok": False, "status": "intelligence_unavailable", "error": "no key"},
            s2_response={"ok": False, "verdict": "INTELLIGENCE_UNAVAILABLE", "reason": "timeout"},
        )
        executor = DagExecutor(router=stub)

        s1_receipt = executor.execute(_s1_manifest())
        s2_receipt = executor.execute(_s2_manifest())

        for receipt in (s1_receipt, s2_receipt):
            assert receipt.status == "degraded"
            assert receipt.provenance == "intelligence_unavailable"
            assert receipt.verdict is not None
            assert receipt.verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value

    def test_expr_unresolved_ref_is_error_and_preserves_jev_call_id(self) -> None:
        manifest = DagManifest(
            id="test.unresolved_ref",
            expr={"op": "stub"},
        )
        executor = DagExecutor(offline=True)

        def _fake_comb(_ctx: dict[str, Any], exec_ctx: Any) -> AlgebraicResult[Any]:
            exec_ctx.trace.append({"step": "s1", "jev_call_id": "jev-trace-99"})
            return AlgebraicResult(
                ok=False,
                verdict="UNRESOLVED_REF",
                provenance="s1_jev_live",
                value={"detail": "missing ref"},
                error="Unresolved reference: depot://missing",
            )

        with patch("smartscript_depot.core.executor.compile_expr", return_value=_fake_comb):
            receipt = executor.execute(manifest)

        assert receipt.status == "error"
        assert receipt.status != "violation"
        assert receipt.outputs["error_code"] == "UNRESOLVED_REF"
        assert receipt.outputs["jev_call_id"] == "jev-trace-99"
        step = receipt.step_receipts[0]
        assert step["status"] == "error"
        assert step["error_code"] == "UNRESOLVED_REF"
        assert step["jev_call_id"] == "jev-trace-99"

    def test_offline_propagates_to_nested_call_steps(self) -> None:
        executor = DagExecutor(offline=True)
        child = _s1_manifest("test.child_s1")
        parent = DagManifest(
            id="test.parent_call",
            steps=[DagNode(id="invoke_child", kind="call", ref="depot://local/child")],
        )

        with (
            patch.object(executor.registry, "load_manifest", return_value=child),
            patch(
                "smartscript_depot.core.executor._try_create_default_router",
            ) as mock_factory,
        ):
            receipt = executor.execute(parent)

        mock_factory.assert_not_called()
        assert receipt.status == "degraded"
        assert receipt.verdict is not None
        assert receipt.verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
        sub = receipt.step_receipts[0]["sub_receipt"]
        assert sub["status"] == "degraded"
        assert sub["provenance"] == "intelligence_unavailable"


class TestCliRunRouterWiring:
    """Requirement 3: CLI run default router, --offline, and --cassette replay."""

    def _write_s0_manifest(self, tmp_path: Path) -> Path:
        manifest_path = tmp_path / "sample.smartscript.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "schema_version": "smartscript.v2.1",
                    "id": "test.cli_s0",
                    "name": "cli_s0",
                    "version": "0.1.0",
                    "steps": [
                        {
                            "id": "canon",
                            "kind": "det",
                            "params": {
                                "action": "json_codec",
                                "mode": "canonicalize",
                                "payload": {"a": 1},
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return manifest_path

    def test_cli_run_attaches_default_router_by_default(self, tmp_path: Path) -> None:
        manifest_path = self._write_s0_manifest(tmp_path)
        sentinel = object()

        with (
            patch("smartscript_depot.bridge.cli._try_default_router", return_value=sentinel) as mock_router,
            patch("smartscript_depot.bridge.cli.DagExecutor") as mock_executor_cls,
        ):
            mock_executor_cls.return_value.execute.return_value = type(
                "_FakeReceipt",
                (),
                {"to_dict": lambda _self: {"status": "ok", "script_id": "test.cli_s0"}},
            )()
            rc = cli_main(["run", str(manifest_path), "--json"])

        assert rc == 0
        mock_router.assert_called_once()
        _, kwargs = mock_executor_cls.call_args
        assert kwargs["router"] is sentinel
        assert kwargs["offline"] is False

    def test_cli_run_offline_skips_default_router(self, tmp_path: Path) -> None:
        manifest_path = self._write_s0_manifest(tmp_path)

        with (
            patch("smartscript_depot.bridge.cli._try_default_router") as mock_router,
            patch("smartscript_depot.bridge.cli.DagExecutor") as mock_executor_cls,
        ):
            mock_executor_cls.return_value.execute.return_value = type(
                "_FakeReceipt",
                (),
                {"to_dict": lambda _self: {"status": "ok", "script_id": "test.cli_s0"}},
            )()
            rc = cli_main(["run", str(manifest_path), "--offline", "--json"])

        assert rc == 0
        mock_router.assert_not_called()
        _, kwargs = mock_executor_cls.call_args
        assert kwargs["offline"] is True

    def test_cli_run_cassette_replay_stays_strict_offline(self, tmp_path: Path) -> None:
        manifest_path = self._write_s0_manifest(tmp_path)
        cassette_path = tmp_path / "replay.jsonl"
        cassette_path.write_text("", encoding="utf-8")

        with (
            patch("smartscript_depot.bridge.cli._try_default_router") as mock_router,
            patch("smartscript_depot.bridge.cli.DagExecutor") as mock_executor_cls,
        ):
            mock_executor_cls.return_value.execute.return_value = type(
                "_FakeReceipt",
                (),
                {"to_dict": lambda _self: {"status": "ok", "script_id": "test.cli_s0"}},
            )()
            rc = cli_main(
                [
                    "run",
                    str(manifest_path),
                    "--cassette",
                    str(cassette_path),
                    "--cassette-mode",
                    "replay",
                    "--json",
                ]
            )

        assert rc == 0
        mock_router.assert_not_called()
        _, kwargs = mock_executor_cls.call_args
        assert kwargs["offline"] is True
        assert kwargs["router"] is not None


class TestDoctorHonesty:
    """Requirement 4 & 5: doctor human banner and JSON contract."""

    _STANDARD_KEYS = frozenset({"ok", "live", "providers", "abilities", "pack_dirs", "warnings"})

    def test_doctor_human_banner_config_only_and_live_probed(self, capsys: Any) -> None:
        base_report = {
            "ok": True,
            "live": False,
            "providers": {},
            "abilities": {},
            "pack_dirs": [],
            "warnings": [],
        }
        with patch("smartscript_depot.config.loader.run_doctor", return_value=dict(base_report)):
            rc = cli_main(["doctor"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "config_only (use --live to probe endpoints)" in out
        assert "mode: offline" not in out

        live_report = dict(base_report, live=True)
        with patch("smartscript_depot.config.loader.run_doctor", return_value=live_report):
            rc_live = cli_main(["doctor", "--live"])
        out_live = capsys.readouterr().out
        assert rc_live == 0
        assert "live_probed" in out_live
        assert "mode: offline" not in out_live

    def test_doctor_json_includes_pack_counts_and_mode(self, capsys: Any) -> None:
        base_report = {
            "ok": True,
            "live": False,
            "providers": {},
            "abilities": {},
            "pack_dirs": [],
            "warnings": [],
        }
        with patch("smartscript_depot.config.loader.run_doctor", return_value=base_report):
            rc = cli_main(["doctor", "--json"])
        out = capsys.readouterr().out
        assert rc == 0
        data = json.loads(out)
        assert self._STANDARD_KEYS.issubset(data.keys())
        assert "active_pack_count" in data
        assert "builtin_pack_count" in data
        assert "plugin_pack_count" in data
        assert data["mode"] == "config_only"

    def test_run_doctor_preserves_exact_six_key_contract(self) -> None:
        report = run_doctor(live=False)
        assert set(report.keys()) == self._STANDARD_KEYS
        assert report["live"] is False
