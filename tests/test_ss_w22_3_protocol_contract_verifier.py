"""Adversarial and regression tests for SS-W22-3 protocol contract verifier."""

from __future__ import annotations

import ast
import dataclasses
import inspect
from pathlib import Path
from typing import Any, ClassVar, Protocol

import pytest

from smartscript_depot.core.algebra import Invoke, MaturityMeta
from smartscript_depot.core.base import SmartScript
from smartscript_depot.core.factory import SmartScriptFactory
from smartscript_depot.core.protocol_contract_verifier import (
    ContractConformanceReceipt,
    verify_factory_protocol_conformance,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class _CustomServiceProtocol(Protocol):
    label: str

    def process(self, payload: dict[str, Any], *, strict: bool = False) -> dict[str, Any]: ...


class TestFactoryConformanceHappyPath:
    def test_specialize_compose_and_derive_outputs_conform(self) -> None:
        specialized = SmartScriptFactory.specialize(
            SmartScript,
            name="spec_alpha",
            ability="extract",
            bindings={"mode": "fast"},
            meta=MaturityMeta(stage=1, reason="wave22-test"),
            verify=True,
        )
        spec_receipt = SmartScriptFactory.verify_conformance(
            factory_callable=lambda: SmartScriptFactory.specialize(
                SmartScript,
                name="spec_alpha",
                ability="extract",
                bindings={"mode": "fast"},
                meta=MaturityMeta(stage=1, reason="wave22-test"),
            )
        )
        assert isinstance(spec_receipt, ContractConformanceReceipt)
        assert spec_receipt.conformant is True
        assert spec_receipt.determinism_verified is True
        assert spec_receipt.missing_members == ()
        assert spec_receipt.signature_mismatches == ()
        assert spec_receipt.failure_reasons == ()
        assert len(spec_receipt.receipt_sha384) == 96
        assert spec_receipt.verified_utc.endswith("+00:00")
        assert spec_receipt.to_dict()["conformant"] is True
        assert specialized.name == "spec_alpha"

        graph = Invoke("local", fn=lambda x, _ctx: x)
        composed = SmartScriptFactory.compose(
            "comp_alpha",
            graph,
            ability="compose",
            version="0.3.0",
            verify=True,
        )
        comp_receipt = SmartScriptFactory.verify_conformance(
            composed,
            factory_callable=lambda: SmartScriptFactory.compose(
                "comp_alpha",
                graph,
                ability="compose",
                version="0.3.0",
            ),
        )
        assert comp_receipt.conformant is True
        assert comp_receipt.determinism_verified is True
        assert comp_receipt.missing_members == ()
        assert comp_receipt.signature_mismatches == ()

        derived = SmartScriptFactory.derive(
            specialized,
            name="derive_alpha",
            patch_bindings={"tier": 2},
            promote_stage=2,
            reason="promotion",
            verify=True,
        )
        derive_receipt = verify_factory_protocol_conformance(
            derived,
            factory_callable=lambda: SmartScriptFactory.derive(
                specialized,
                name="derive_alpha",
                patch_bindings={"tier": 2},
                promote_stage=2,
                reason="promotion",
            ),
        )
        assert derive_receipt.conformant is True
        assert derive_receipt.determinism_verified is True
        assert derive_receipt.missing_members == ()
        assert derive_receipt.signature_mismatches == ()

    def test_receipt_is_immutable(self) -> None:
        spec = SmartScriptFactory.specialize(SmartScript, name="immutable_check")
        receipt = verify_factory_protocol_conformance(spec)
        with pytest.raises(dataclasses.FrozenInstanceError):
            receipt.conformant = False  # type: ignore[misc]

    def test_custom_protocol_conformance_passes(self) -> None:
        class GoodService:
            label = "ok"

            def process(self, payload: dict[str, Any], *, strict: bool = False) -> dict[str, Any]:
                return {"payload": payload, "strict": strict}

        receipt = verify_factory_protocol_conformance(GoodService, protocol=_CustomServiceProtocol)
        assert receipt.conformant is True
        assert receipt.protocol_name == "_CustomServiceProtocol"
        assert receipt.missing_members == ()
        assert receipt.signature_mismatches == ()


class TestFailClosedDiagnostics:
    def test_missing_protocol_members_fail_closed(self) -> None:
        class IncompleteScript:
            name = "broken"

        receipt = verify_factory_protocol_conformance(IncompleteScript)
        assert receipt.conformant is False
        assert "version" in receipt.missing_members
        assert "maturity_meta" in receipt.missing_members
        assert "bindings" in receipt.missing_members
        assert "execute" in receipt.missing_members
        assert "before_run" in receipt.missing_members
        assert any("missing protocol members" in r for r in receipt.failure_reasons)

    def test_wrong_callable_signature_fails_closed(self) -> None:
        class BadSignatureScript:
            name = "bad_sig"
            version = "0.1.0"
            maturity_meta = MaturityMeta()
            bindings: ClassVar[dict[str, Any]] = {}

            def execute(self) -> dict[str, Any]:
                return {}

            def before_run(self, context: dict[str, Any]) -> None:
                _ = context

        receipt = verify_factory_protocol_conformance(BadSignatureScript)
        assert receipt.conformant is False
        assert any("execute" in m and "context" in m for m in receipt.signature_mismatches)
        assert any("signature mismatches" in r for r in receipt.failure_reasons)

    def test_non_callable_execute_fails_closed(self) -> None:
        class NonCallableExecute:
            name = "non_callable"
            version = "0.1.0"
            maturity_meta = MaturityMeta()
            bindings: ClassVar[dict[str, Any]] = {}
            execute = "not_a_callable"

            def before_run(self, context: dict[str, Any]) -> None:
                _ = context

        receipt = verify_factory_protocol_conformance(NonCallableExecute)
        assert receipt.conformant is False
        assert any("execute: expected callable" in m for m in receipt.signature_mismatches)

    def test_custom_protocol_parameter_kind_and_extra_required_param_fail_closed(self) -> None:
        class BadKindService:
            label = "bad"

            def process(
                self,
                payload: dict[str, Any],
                extra_required: str,
                *,
                strict: bool = False,
            ) -> dict[str, Any]:
                return {"payload": payload, "extra": extra_required, "strict": strict}

        receipt = verify_factory_protocol_conformance(BadKindService, protocol=_CustomServiceProtocol)
        assert receipt.conformant is False
        assert any("extra_required" in m for m in receipt.signature_mismatches)

        class KeywordOnlyPayloadService:
            label = "kwonly"

            def process(self, *, payload: dict[str, Any], strict: bool = False) -> dict[str, Any]:
                return {"payload": payload, "strict": strict}

        kw_receipt = verify_factory_protocol_conformance(
            KeywordOnlyPayloadService,
            protocol=_CustomServiceProtocol,
        )
        assert kw_receipt.conformant is False
        assert any("incompatible kind" in m for m in kw_receipt.signature_mismatches)

    def test_non_deterministic_factory_fails_closed(self) -> None:
        counter = {"n": 0}

        def flaky_factory() -> type[SmartScript]:
            counter["n"] += 1
            return SmartScriptFactory.specialize(
                SmartScript,
                name="flaky_script",
                bindings={"nonce": counter["n"]},
            )

        receipt = verify_factory_protocol_conformance(factory_callable=flaky_factory, determinism_runs=3)
        assert receipt.conformant is False
        assert receipt.determinism_verified is False
        assert any("non-deterministic" in r and "bindings" in r for r in receipt.failure_reasons)

    def test_factory_verify_flag_raises_on_broken_subclass(self) -> None:
        class MissingContextExecute(SmartScript):
            def execute(self) -> dict[str, Any]:  # type: ignore[override]
                return {}

        with pytest.raises(ValueError, match="failed contract conformance"):
            SmartScriptFactory.specialize(
                MissingContextExecute,
                name="broken_verified",
                verify=True,
            )

    def test_explicit_signature_object_and_missing_target_fail_closed(self) -> None:
        sig = inspect.signature(lambda self, context: None)
        receipt = verify_factory_protocol_conformance(
            target=None,
            required_signatures={"execute": sig},
        )
        assert receipt.conformant is False
        assert any("no target" in r for r in receipt.failure_reasons)

    def test_invalid_determinism_runs_fails_closed(self) -> None:
        receipt = verify_factory_protocol_conformance(
            factory_callable=lambda: SmartScriptFactory.specialize(SmartScript, name="one_run"),
            determinism_runs=1,
        )
        assert receipt.conformant is False
        assert receipt.determinism_verified is False


class TestRepoInvariants:
    def test_do_router_loc_ceiling_and_zero_fractalpus_imports(self) -> None:
        do_router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
        loc = len(do_router_path.read_text(encoding="utf-8").splitlines())
        assert loc <= 250, f"do_router.py exceeded 250 LOC ({loc})"

        for rel in (
            "src/smartscript_depot/core/protocol_contract_verifier.py",
            "src/smartscript_depot/core/factory.py",
        ):
            src_path = REPO_ROOT / rel
            tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith("fractalpus"), f"forbidden import in {rel}"
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith("fractalpus"), f"forbidden import in {rel}"
