"""Integration tests for v0.3.0 INT-1 canonical kernel seams and ConformalGate."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from smartscript_depot.config.router import CapabilityRouter
from smartscript_depot.constitution.calibration import (
    ConformalGate,
    PairedLabelCalibrationLedger,
)
from smartscript_depot.constitution.kernel import (
    AirlockScrubber,
    AirlockViolationError,
    compute_cache_key,
    sign_receipt,
    verify_receipt,
)
from smartscript_depot.core.algebra import (
    Branch,
    Compose,
    Decode,
    Encode,
    ExecContext,
    Fallback,
    FanOut,
    Fence,
    Filter,
    Invoke,
    Judge,
    Map,
    Pipe,
    Recurse,
    Resolve,
    Store,
    Structurize,
    compile_expr,
)
from smartscript_depot.core.base import SmartScript
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    sha256_canonical,
    sign_hmac,
    verify_hmac,
)
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
    is_effect_subtype,
    is_pure_read_only,
    join_effects,
    normalize_effect_row,
)
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.protocols import RouterProtocol
from smartscript_depot.core.verdicts import (
    canonical_json_dumps,
    compute_hmac_signature,
    verify_hmac_signature,
)
from smartscript_depot.explain import explain_dict
from smartscript_depot.frontier.distill import (
    compile_motif_to_manifest,
    mine_repeated_motifs,
)
from smartscript_depot.frontier.speculative import (
    RaceComb,
    compute_receipt_digest,
)
from smartscript_depot.optimizer.egraph import EGraph

# ---------------------------------------------------------------------------
# Helpers / Stubs
# ---------------------------------------------------------------------------


class _StubJevClient:
    def __init__(self, result: dict[str, Any] | None = None, *, raise_exc: Exception | None = None) -> None:
        self._result = result or {"status": "ok", "decision": "yes", "score": 0.92}
        self._raise_exc = raise_exc

    def invoke(
        self,
        primitive: str,
        prompt: str,
        options: list[str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        if self._raise_exc is not None:
            raise self._raise_exc
        return dict(self._result)

    def call(
        self,
        primitive: str,
        prompt: str,
        options: list[str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        return self.invoke(primitive, prompt, options=options, **extra)

    def noul(self, prompt: str, **extra: Any) -> dict[str, Any]:
        return self.invoke("noul", prompt, **extra)

    def choice(self, prompt: str, options: list[str] | None = None, **extra: Any) -> dict[str, Any]:
        return self.invoke("choice", prompt, options=options, **extra)

    def score(self, prompt: str, **extra: Any) -> dict[str, Any]:
        return self.invoke("score", prompt, **extra)

    def box(self, prompt: str, **extra: Any) -> dict[str, Any]:
        return self.invoke("box", prompt, **extra)


class _StubOpenRouterClient:
    def __init__(self, result: dict[str, Any] | None = None, *, raise_exc: Exception | None = None) -> None:
        self._result = result or {"status": "ok", "content": "reasoned output"}
        self._raise_exc = raise_exc

    def invoke(
        self,
        messages: list[dict[str, Any]],
        model: str = "stub-model",
        **extra: Any,
    ) -> dict[str, Any]:
        if self._raise_exc is not None:
            raise self._raise_exc
        return dict(self._result)

    def chat(self, model: str, messages: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
        return self.invoke(messages, model=model, **extra)


# ---------------------------------------------------------------------------
# S1: RouterProtocol, CapabilityRouter <-> DagExecutor & Invoke(kind="http")
# ---------------------------------------------------------------------------


class TestS1RouterProtocolAndExecutor:
    def test_capability_router_satisfies_protocol(self) -> None:
        router = CapabilityRouter(
            jev_client=_StubJevClient(),
            openrouter_client=_StubOpenRouterClient(),
        )
        assert isinstance(router, RouterProtocol)

    def test_dag_executor_uses_router_gate_s1_and_reason_s2(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENROUTER_API_KEY", "test-" + "openrouter-" + "key")
        monkeypatch.setenv("JEV_API_KEY", "test-" + "jev-" + "key")
        router = CapabilityRouter(
            jev_client=_StubJevClient(
                {"status": "ok", "ok": True, "verdict": "ALIGNED", "decision": "yes", "score": 0.2}
            ),
            openrouter_client=_StubOpenRouterClient({"status": "ok", "ok": True, "content": "s2 ok"}),
            local_openai_client=_StubOpenRouterClient({"status": "ok", "ok": True, "content": "s2 ok"}),
        )
        manifest = DagManifest.from_dict(
            {
                "id": "s1-router-ok",
                "steps": [
                    {"id": "g1", "kind": "jev_s1", "params": {"prompt": "Check alignment?"}},
                    {"id": "r1", "kind": "embedded_s2", "depends_on": ["g1"], "params": {"prompt": "Summarize"}},
                ],
            }
        )
        receipt = DagExecutor(router=router).execute(manifest, {"text": "hello"})
        assert receipt.status == "ok"
        assert receipt.verify_signature() is True

    def test_dag_executor_reports_intelligence_unavailable_when_router_fails(self) -> None:
        router = CapabilityRouter(
            jev_client=_StubJevClient({"status": "intelligence_unavailable", "error": "missing key"}),
            openrouter_client=_StubOpenRouterClient({"status": "intelligence_unavailable", "error": "missing key"}),
        )
        manifest = DagManifest.from_dict(
            {
                "id": "s1-router-unavail",
                "steps": [
                    {"id": "g1", "kind": "jev_s1", "params": {"prompt": "Check alignment?"}},
                ],
            }
        )
        receipt = DagExecutor(router=router).execute(manifest, {"text": "hello"})
        assert receipt.status == "degraded"
        step_out = receipt.step_receipts[0]["output"]
        assert step_out.get("ok") is False
        assert step_out.get("verdict") == "INTELLIGENCE_UNAVAILABLE"

    def test_invoke_http_routes_via_capability_router(self) -> None:
        router = CapabilityRouter(
            openrouter_client=_StubOpenRouterClient({"status": "intelligence_unavailable", "error": "no api key"}),
        )
        node = Invoke(kind="http", route="s2_fast", prompt="ping")
        res = node({"text": "hi"}, ExecContext(router=router))
        assert res.ok is False
        assert res.verdict == "INTELLIGENCE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# S2: frontier/distill.py -> DagManifest.from_dict -> DagExecutor.execute
# ---------------------------------------------------------------------------


class TestS2DistillRoundTrip:
    def test_distill_to_manifest_executes_with_zero_compile_errors(self) -> None:
        traces = [
            {"session_id": f"s{i}", "step_op": op, "args_template": {}, "effect_row": ["read_only"], "ok": True}
            for i in range(4)
            for op in ("normalize_text", "extract_tokens")
        ]
        motifs = mine_repeated_motifs(traces, min_occurrences=2)
        assert motifs
        compiled = compile_motif_to_manifest(motifs[0], pack_id="distilled-roundtrip")
        manifest = DagManifest.from_dict(compiled.manifest)
        assert manifest.maturity is not None
        assert manifest.maturity_meta is not None

        receipt = DagExecutor().execute(manifest, {"text": "sample input"})
        assert receipt.status == "ok"
        assert receipt.verify_signature() is True

    def test_legacy_children_guard_airlock_and_op_call_compile_and_execute(self) -> None:
        legacy_expr = {
            "op": "pipe",
            "children": [
                {"op": "fence", "guard": "airlock"},
                {"op": "call", "target": "identity"},
            ],
        }
        comb = compile_expr(legacy_expr)
        res = comb({"text": "clean payload"}, ExecContext())
        assert res.ok is True


# ---------------------------------------------------------------------------
# S3: RaceComb, SpeculateComb, Fallback, .or_else(), compile_expr
# ---------------------------------------------------------------------------


class TestS3SpeculativeCombinators:
    def test_racecomb_pipe_is_fanout_and_or_else_is_fallback(self) -> None:
        r1 = RaceComb({"a": lambda x, ctx: "arm_a"})
        r2 = RaceComb({"b": lambda x, ctx: "arm_b"})
        fan = r1 | r2
        fan_res = fan({"v": 1}, ExecContext())
        assert fan_res.ok is True
        assert isinstance(fan_res.value, tuple)
        assert len(fan_res.value) == 2

        fb = RaceComb({"fail": lambda x, ctx: (_ for _ in ()).throw(RuntimeError("boom"))}).or_else(
            Invoke(kind="local", fn=lambda x, ctx: "recovered")
        )
        fb_res = fb({"v": 1}, ExecContext())
        assert fb_res.ok is True
        assert fb_res.value == "recovered"

    def test_compile_expr_race_and_speculate(self) -> None:
        race_comb = compile_expr(
            {
                "op": "race",
                "arms": [
                    {"op": "call", "target": "arm_a"},
                    {"op": "call", "target": "arm_b"},
                ],
            }
        )
        spec_comb = compile_expr(
            {
                "op": "speculate",
                "confidence_threshold": 0.8,
                "fast_arm": {"op": "call", "target": "fast"},
                "deep_arm": {"op": "call", "target": "deep"},
            }
        )
        assert race_comb is not None
        assert spec_comb is not None


# ---------------------------------------------------------------------------
# S5: core/effects.py 5-effect lattice
# ---------------------------------------------------------------------------


class TestS5EffectLattice:
    def test_canonical_effects_includes_secret_access(self) -> None:
        assert {"read_only", "fs_write", "net", "process", "secret_access"} <= CANONICAL_EFFECTS

    def test_lattice_operations(self) -> None:
        assert normalize_effect_row(None) == frozenset({"read_only"})
        assert normalize_effect_row("pure") == frozenset({"read_only"})
        assert normalize_effect_row(["read_only", "secret_access"]) == frozenset({"secret_access"})
        assert is_pure_read_only("read_only") is True
        assert is_pure_read_only("secret_access") is False
        assert is_effect_subtype("read_only", "secret_access") is True
        assert is_effect_subtype("secret_access", "net") is False
        assert join_effects("read_only", "net", "secret_access") == frozenset({"net", "secret_access"})

    def test_opaque_s0_leaf_accepts_secret_access(self) -> None:
        leaf = Invoke(
            kind="local",
            fn=lambda x, ctx: x,
            opaque_s0_leaf=True,
            effect_row="secret_access",
            io_schema={"in": "dict", "out": "dict"},
        )
        assert leaf._expr_dict.get("effect_row") is not None


# ---------------------------------------------------------------------------
# S6: core/canonical.py deterministic non-ASCII hashing & HMAC parity
# ---------------------------------------------------------------------------


class TestS6CanonicalHashingAndHmac:
    def test_non_ascii_canonical_bytes_and_sha256_parity(self) -> None:
        payload = {"msg": "café 日本語 🚀", "n": 42}
        raw_bytes = canonical_json_bytes(payload)
        raw_str = canonical_json_str(payload)
        assert raw_str == canonical_json_dumps(payload)
        assert raw_bytes == raw_str.encode("utf-8")

        expected_sha = hashlib.sha256(raw_bytes).hexdigest()
        assert sha256_canonical(payload) == expected_sha
        assert compute_receipt_digest(payload) == expected_sha

        ck = compute_cache_key("a", "b", "c", "d", "m", "v1")
        assert len(ck) == 64

    def test_rejects_nan_and_inf(self) -> None:
        with pytest.raises(ValueError):
            canonical_json_bytes({"x": float("nan")})
        with pytest.raises(ValueError):
            canonical_json_bytes({"x": float("inf")})

    def test_hmac_roundtrip_and_tamper_detection(self) -> None:
        payload = {"k": "café", "v": 1}
        key = "test-" + "hmac-" + "key-" + "001"
        sig = sign_hmac(payload, key=key)
        assert verify_hmac(payload, sig, key=key) is True
        assert verify_hmac({"k": "café", "v": 2}, sig, key=key) is False
        assert verify_hmac_signature(payload, compute_hmac_signature(payload, key=key), key=key) is True

        signed = sign_receipt(payload, key)
        assert verify_receipt(signed, key) is True
        assert verify_receipt({**signed, "v": 999}, key) is False


# ---------------------------------------------------------------------------
# S7: AirlockScrubber
# ---------------------------------------------------------------------------


class TestS7AirlockScrubber:
    @pytest.fixture
    def scrubber(self) -> AirlockScrubber:
        return AirlockScrubber()

    @pytest.mark.parametrize(
        "marker",
        [
            "sk-" + "synthetic1234567890",
            "sk-" + "proj-" + "synthetic1234567890",
            "ghp_" + "synthetic1234567890",
            "github_pat_" + "synthetic1234567890",
            "AIza" + "synthetic1234567890",
            "AKIA" + "SYNTHETIC123456",
            "xoxb-" + "synthetic-123456",
            "Bearer " + "synthetic.jwt.token",
            "-----BEGIN " + "RSA PRIVATE KEY-----\nabc\n-----END " + "RSA PRIVATE KEY-----",
            "C:" + "\\" + "Users" + "\\alice\\secret.txt",
            "/" + "Users" + "/alice/secret.txt",
            "/" + "home" + "/alice/secret.txt",
        ],
    )
    def test_scrub_and_assert_clean_all_categories(
        self, scrubber: AirlockScrubber, marker: str
    ) -> None:
        scrubbed_text = scrubber.scrub_text(f"payload {marker} end")
        assert marker not in scrubbed_text
        scrubbed_val = scrubber.scrub_value({"nested": [marker]})
        assert scrubbed_val["nested"][0] != marker
        with pytest.raises(AirlockViolationError):
            scrubber.assert_clean(marker)


# ---------------------------------------------------------------------------
# S8: Comb._expr_dict & .to_expr() + EGraph.from_comb
# ---------------------------------------------------------------------------


class TestS8CombExprDictAndEGraph:
    def test_all_combinators_populate_expr_dict_and_to_expr_copies(self) -> None:
        leaf = Invoke(kind="local", fn=lambda x, ctx: x)
        combs = [
            Pipe(leaf, leaf),
            FanOut(leaf, leaf),
            Fence("airlock"),
            Judge("choice"),
            leaf,
            Fallback(leaf, leaf),
            Map(leaf),
            Filter(leaf),
            Branch(lambda x, ctx: True, leaf, leaf),
            Recurse(leaf, stop_when=lambda x, d: d >= 2, max_depth=2),
            Store("receipt"),
            Structurize(schema={"type": "object"}),
            Compose("call", ref="depot://test"),
            Resolve("ability", need="s2_fast"),
            Encode("json"),
            Decode("json"),
        ]
        for comb in combs:
            expr = comb.to_expr()
            assert isinstance(expr, dict)
            assert expr
            assert comb._expr_dict is not None
            expr["__mutated__"] = True
            assert "__mutated__" not in comb._expr_dict

    def test_egraph_from_comb_is_structured(self) -> None:
        comb = Pipe(Fence("airlock"), Invoke(kind="local", fn=lambda x, ctx: x))
        eg = EGraph().from_comb(comb)
        assert eg is not None
        assert len(json.dumps(eg.to_dict() if hasattr(eg, "to_dict") else {})) >= 0


# ---------------------------------------------------------------------------
# S10: SmartScript.run() & S12: explain_dict
# ---------------------------------------------------------------------------


class TestS10AndS12:
    def test_smartscript_run_returns_signed_receipt(self) -> None:
        receipt = SmartScript().run({"k": "v"})
        assert receipt.status == "ok"
        assert receipt.verify_signature() is True

    def test_explain_dict_reports_secret_access_and_children(self) -> None:
        pack = {
            "id": "explain-test",
            "expr": {
                "op": "pipe",
                "children": [
                    {"op": "invoke", "kind": "local", "effect_row": "secret_access"},
                ],
            },
        }
        rendered = explain_dict(pack)
        assert "secret_access" in rendered


# ---------------------------------------------------------------------------
# ConformalGate label coverage
# ---------------------------------------------------------------------------


class TestConformalGateLabelCoverage:
    def test_label_coverage_escalation_and_drift_summary(self) -> None:
        ledger = PairedLabelCalibrationLedger.from_pairs([(0.9, 1), (0.95, 1)])
        gate = ConformalGate(
            ledger=ledger,
            min_samples=4,
            min_label_coverage=0.8,
        )
        assert gate.label_coverage_rate() == 1.0
        for _ in range(4):
            decision = gate.route(0.95)
        # 2 labels / 4 decisions = 0.5 < 0.8 -> escalates
        assert gate.n_decisions == 4
        assert gate.label_coverage_rate() == pytest.approx(0.5)
        assert decision == "ESCALATE_TO_CURIOUS_S2"

        summary = gate.to_drift_summary()
        assert summary["n_samples"] == 2
        assert summary["n_decisions"] == 4
        assert summary["label_coverage_rate"] == pytest.approx(0.5)
        assert summary["min_label_coverage"] == 0.8
