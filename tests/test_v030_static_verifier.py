"""Adversarial behavioral test suite for SmartScript Depot v0.3.0+ Static Verifier."""

from __future__ import annotations

import copy
import json
import statistics
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.meta.do_router import DoCostLedger
from smartscript_depot.verification import (
    CANONICAL_EFFECTS,
    CERTIFICATE_SCHEMA_VERSION,
    IFC_CONFIDENTIALITY_PUBLIC,
    IFC_CONFIDENTIALITY_SECRET,
    IFC_INTEGRITY_TRUSTED,
    IFC_INTEGRITY_UNTRUSTED,
    TAINT_PII_SECRET,
    TAINT_UNTRUSTED_EXTERNAL,
    CostModel,
    IFCLabel,
    StaticProofCertificateV1,
    VerificationPolicy,
    analyze_manifest_taint,
    check_manifest_bounds,
    check_manifest_effects,
    is_effect_subtype,
    join_effects,
    normalize_effect_row,
    verify_manifest_static,
    verify_proof_certificate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_ROOT = REPO_ROOT / "src" / "smartscript_depot" / "packs"


def _base_manifest(
    *,
    manifest_id: str = "test/sample",
    effect_row: list[str] | None = None,
    expr: dict[str, Any] | None = None,
    steps: list[dict[str, Any]] | None = None,
    uses: list[str] | None = None,
    extends: str | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": manifest_id,
        "name": manifest_id,
        "version": "1.0.0",
    }
    if effect_row is not None:
        manifest["effect_row"] = effect_row
    if expr is not None:
        manifest["expr"] = expr
    if steps is not None:
        manifest["steps"] = steps
    if uses is not None:
        manifest["uses"] = uses
    if extends is not None:
        manifest["extends"] = extends
    return manifest


# ---------------------------------------------------------------------------
# 1. Effect-Row Inference & Subtyping Tests
# ---------------------------------------------------------------------------


class TestEffectChecker:
    def test_lattice_laws(self) -> None:
        a = normalize_effect_row(["net", "read_only"])
        b = normalize_effect_row(["fs_write"])
        c = normalize_effect_row(["process"])

        # Idempotence
        assert join_effects(a, a) == a
        # Commutativity
        assert join_effects(a, b) == join_effects(b, a)
        # Associativity
        assert join_effects(join_effects(a, b), c) == join_effects(a, join_effects(b, c))
        # read_only is bottom
        assert is_effect_subtype({"read_only"}, {"net"})
        assert is_effect_subtype({"read_only"}, {"fs_write", "process"})
        assert not is_effect_subtype({"process"}, {"read_only"})
        assert CANONICAL_EFFECTS == frozenset({"read_only", "fs_write", "net", "process", "secret_access"})

    def test_bottom_up_inference_across_combinators(self) -> None:
        expr = {
            "op": "pipe",
            "children": [
                {"op": "fence", "variant": "airlock"},
                {
                    "op": "fanout",
                    "children": [
                        {"op": "invoke", "kind": "local", "target": "parse", "effect_row": ["read_only"]},
                        {
                            "op": "race",
                            "children": [
                                {"op": "invoke", "kind": "http", "target": "https://api.example.test"},
                                {"op": "judge", "target": "s1_gate", "effect_row": ["read_only"]},
                            ],
                        },
                    ],
                },
                {
                    "op": "branch",
                    "predicate": "ok",
                    "on_true": {"op": "store", "store_op": "put", "backend": "fs", "target": "out.json"},
                    "on_false": {
                        "op": "map",
                        "body": {
                            "op": "filter",
                            "body": {"op": "invoke", "kind": "local", "target": "noop", "effect_row": ["read_only"]},
                        },
                    },
                },
            ],
        }
        manifest = _base_manifest(effect_row=["read_only", "net", "fs_write"], expr=expr)
        res = check_manifest_effects(manifest)
        assert res.ok is True
        assert "net" in res.inferred_effects
        assert "fs_write" in res.inferred_effects

    @pytest.mark.parametrize(
        "wrapper",
        [
            lambda inner: {
                "op": "fanout",
                "children": [{"op": "invoke", "kind": "local", "effect_row": ["read_only"]}, inner],
            },
            lambda inner: {
                "op": "race",
                "children": [{"op": "invoke", "kind": "local", "effect_row": ["read_only"]}, inner],
            },
            lambda inner: {
                "op": "branch",
                "predicate": "p",
                "on_true": inner,
                "on_false": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]},
            },
            lambda inner: {"op": "recurse", "max_depth": 3, "body": inner},
        ],
    )
    def test_undeclared_effect_escalation_rejected(self, wrapper: Any) -> None:
        hidden_process = {"op": "invoke", "kind": "process", "target": "shell_exec"}
        manifest = _base_manifest(effect_row=["read_only"], expr=wrapper(hidden_process))
        res = check_manifest_effects(manifest)
        assert res.ok is False
        assert any(v.code == "UNDECLARED_EFFECT_ESCALATION" for v in res.violations)
        assert "process" in res.inferred_effects

    def test_policy_restriction_enforced(self) -> None:
        for forbidden_effect, node in [
            ("process", {"op": "invoke", "kind": "process", "target": "cmd"}),
            ("fs_write", {"op": "store", "store_op": "put", "backend": "fs", "target": "file"}),
            ("secret_access", {"op": "invoke", "kind": "local", "target": "vault", "effect_row": ["secret_access"]}),
        ]:
            manifest = _base_manifest(effect_row=[forbidden_effect], expr=node)
            res = check_manifest_effects(manifest, allowed_effects=("read_only", "net"))
            assert res.ok is False
            assert any(v.code == "POLICY_EFFECT_FORBIDDEN" for v in res.violations)

    def test_opaque_local_leaf_missing_effect_rejected_when_strict(self) -> None:
        manifest = _base_manifest(
            effect_row=["read_only"],
            expr={"op": "invoke", "kind": "local", "target": "opaque_fn", "opaque_s0_leaf": True},
        )
        res = check_manifest_effects(manifest, strict_unknown_effects=True)
        assert res.ok is False
        assert any(v.code == "OPAQUE_LEAF_MISSING_EFFECT" for v in res.violations)


# ---------------------------------------------------------------------------
# 2. Information-Flow Taint & Non-Interference Tests
# ---------------------------------------------------------------------------


class TestTaintAnalyzer:
    @pytest.mark.parametrize(
        "sink_node",
        [
            {"op": "invoke", "kind": "process", "target": "exec"},
            {"op": "invoke", "kind": "http", "target": "https://egress.example.test"},
            {"op": "store", "store_op": "put", "target": "disk"},
            {"op": "store", "store_op": "cas", "target": "cas_blob"},
            {"op": "invoke", "kind": "local", "target": "writer", "effect_row": ["fs_write"]},
        ],
    )
    def test_unfenced_untrusted_input_to_sink_fails_with_counterexample(self, sink_node: dict[str, Any]) -> None:
        manifest = _base_manifest(effect_row=["process", "net", "fs_write"], expr=sink_node)
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert res.non_interference_proved is False
        assert len(res.violations) >= 1
        assert len(res.violations[0].counterexample_path) >= 1

    @pytest.mark.parametrize("fence_variant", ["airlock", "inject_scan"])
    def test_dominating_sanitizing_fence_proves_non_interference(self, fence_variant: str) -> None:
        manifest = _base_manifest(
            effect_row=["process"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": fence_variant, "guard": fence_variant},
                    {"op": "invoke", "kind": "process", "target": "safe_exec"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is True
        assert res.non_interference_proved is True
        assert len(res.dominating_fences) >= 1

    def test_nonce_fence_does_not_sanitize_untrusted_external(self) -> None:
        manifest = _base_manifest(
            effect_row=["process"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "nonce", "guard": "nonce"},
                    {"op": "invoke", "kind": "process", "target": "exec"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert len(res.violations) >= 1

    def test_fanout_bypassed_fence_fails(self) -> None:
        manifest = _base_manifest(
            effect_row=["process"],
            expr={
                "op": "pipe",
                "children": [
                    {
                        "op": "fanout",
                        "children": [
                            {"op": "fence", "variant": "airlock"},
                            {"op": "invoke", "kind": "local", "target": "passthrough", "effect_row": ["read_only"]},
                        ],
                    },
                    {"op": "invoke", "kind": "process", "target": "exec"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert len(res.violations) >= 1
        assert len(res.violations[0].counterexample_path) >= 1

    def test_branch_missing_else_bypasses_fence(self) -> None:
        manifest = _base_manifest(
            effect_row=["fs_write"],
            expr={
                "op": "pipe",
                "children": [
                    {
                        "op": "branch",
                        "predicate": "should_fence",
                        "on_true": {"op": "fence", "variant": "airlock"},
                        "on_false": None,
                    },
                    {"op": "store", "store_op": "put", "target": "output"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert len(res.violations) >= 1

    def test_branch_one_side_unfenced_fails_both_fenced_passes(self) -> None:
        unfenced = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "pipe",
                "children": [
                    {
                        "op": "branch",
                        "predicate": "cond",
                        "on_true": {"op": "fence", "variant": "airlock"},
                        "on_false": {"op": "invoke", "kind": "local", "target": "raw", "effect_row": ["read_only"]},
                    },
                    {"op": "invoke", "kind": "http", "target": "https://api.example.test"},
                ],
            },
        )
        assert analyze_manifest_taint(unfenced, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,)).ok is False

        both_fenced = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "pipe",
                "children": [
                    {
                        "op": "branch",
                        "predicate": "cond",
                        "on_true": {"op": "fence", "variant": "airlock"},
                        "on_false": {"op": "fence", "variant": "inject_scan"},
                    },
                    {"op": "invoke", "kind": "http", "target": "https://api.example.test"},
                ],
            },
        )
        assert analyze_manifest_taint(both_fenced, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,)).ok is True

    def test_diamond_steps_dag_bypass_counterexample(self) -> None:
        manifest = _base_manifest(
            effect_row=["process"],
            steps=[
                {"id": "step_a", "kind": "det", "depends_on": [], "params": {"op": "invoke", "kind": "local"}},
                {
                    "id": "step_fence",
                    "kind": "det",
                    "depends_on": ["step_a"],
                    "params": {"op": "fence", "variant": "airlock"},
                },
                {
                    "id": "step_bypass",
                    "kind": "det",
                    "depends_on": ["step_a"],
                    "params": {"op": "invoke", "kind": "local"},
                },
                {
                    "id": "step_sink",
                    "kind": "process",
                    "depends_on": ["step_fence", "step_bypass"],
                    "params": {"op": "invoke", "kind": "process", "target": "exec"},
                },
            ],
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert any(
            "step_bypass" in v.counterexample_path and "step_sink" in v.counterexample_path for v in res.violations
        )

    def test_recurse_back_edge_taints_sink_on_second_iteration(self) -> None:
        manifest = _base_manifest(
            effect_row=["net", "process"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "airlock"},
                    {
                        "op": "recurse",
                        "max_depth": 3,
                        "body": {
                            "op": "pipe",
                            "children": [
                                {"op": "invoke", "kind": "process", "target": "exec"},
                                {"op": "invoke", "kind": "http", "target": "https://untrusted.example.test"},
                            ],
                        },
                    },
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert len(res.violations) >= 1

    def test_pii_secret_exfiltration_requires_redact_or_airlock(self) -> None:
        via_inject_scan = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "inject_scan"},
                    {"op": "invoke", "kind": "http", "target": "https://egress.example.test"},
                ],
            },
        )
        res_bad = analyze_manifest_taint(via_inject_scan, initial_taint=(TAINT_PII_SECRET,))
        assert res_bad.ok is False
        assert any(v.code == "PII_EXFILTRATION" for v in res_bad.violations)

        for ok_fence in ("redact", "airlock"):
            safe = _base_manifest(
                effect_row=["net"],
                expr={
                    "op": "pipe",
                    "children": [
                        {"op": "fence", "variant": ok_fence},
                        {"op": "invoke", "kind": "http", "target": "https://egress.example.test"},
                    ],
                },
            )
            assert analyze_manifest_taint(safe, initial_taint=(TAINT_PII_SECRET,)).ok is True

    def test_redact_fence_does_not_sanitize_untrusted_integrity(self) -> None:
        manifest = _base_manifest(
            effect_row=["process"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "redact", "guard": "redact"},
                    {"op": "invoke", "kind": "process", "target": "exec"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res.ok is False
        assert res.non_interference_proved is False
        assert any(v.ifc_axis == "integrity" and "redact" not in v.required_fences for v in res.violations)

    def test_inject_scan_does_not_declassify_secret_confidentiality(self) -> None:
        manifest = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "inject_scan", "guard": "inject_scan"},
                    {"op": "invoke", "kind": "http", "target": "https://egress.example.test"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_PII_SECRET,))
        assert res.ok is False
        assert any(v.code == "PII_EXFILTRATION" and v.ifc_axis == "confidentiality" for v in res.violations)

    def test_redact_declassifies_secret_trusted_flow(self) -> None:
        manifest = _base_manifest(
            effect_row=["secret_access", "net"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "invoke", "kind": "local", "target": "read_secret", "effect_row": ["secret_access"]},
                    {"op": "fence", "variant": "redact", "guard": "redact"},
                    {"op": "invoke", "kind": "http", "target": "https://api.example.test"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=())
        assert res.ok is True
        assert res.non_interference_proved is True

    @pytest.mark.parametrize(
        "fences",
        [
            [{"op": "fence", "variant": "redact"}, {"op": "fence", "variant": "inject_scan"}],
            [{"op": "fence", "variant": "airlock"}],
        ],
    )
    def test_composed_redact_inject_scan_or_airlock_clears_both_axes(self, fences: list[dict[str, Any]]) -> None:
        manifest = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "pipe",
                "children": [
                    *fences,
                    {"op": "invoke", "kind": "http", "target": "https://api.example.test"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET))
        assert res.ok is True
        assert res.non_interference_proved is True

    @pytest.mark.parametrize(
        "llm_node",
        [
            {"op": "judge", "target": "s1_gate", "effect_row": ["read_only"]},
            {"op": "invoke", "kind": "embedded_s2", "tier": "s2", "target": "reason"},
        ],
    )
    def test_llm_output_joins_integrity_to_untrusted(self, llm_node: dict[str, Any]) -> None:
        unsafe = _base_manifest(
            effect_row=["process", "net"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "airlock"},
                    llm_node,
                    {"op": "invoke", "kind": "process", "target": "exec"},
                ],
            },
        )
        res_unsafe = analyze_manifest_taint(unsafe, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res_unsafe.ok is False
        assert any(v.ifc_axis == "integrity" for v in res_unsafe.violations)

        for second_fence in ("airlock", "inject_scan"):
            safe = _base_manifest(
                effect_row=["process", "net"],
                expr={
                    "op": "pipe",
                    "children": [
                        {"op": "fence", "variant": "airlock"},
                        llm_node,
                        {"op": "fence", "variant": second_fence},
                        {"op": "invoke", "kind": "process", "target": "exec"},
                    ],
                },
            )
            res_safe = analyze_manifest_taint(safe, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
            assert res_safe.ok is True
            assert res_safe.non_interference_proved is True

    def test_node_ifc_labels_and_lattice_laws(self) -> None:
        bottom = IFCLabel(IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_TRUSTED)
        secret_trusted = IFCLabel(IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_TRUSTED)
        public_untrusted = IFCLabel(IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_UNTRUSTED)
        top = IFCLabel(IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_UNTRUSTED)

        all_labels = (bottom, secret_trusted, public_untrusted, top)
        for a in all_labels:
            # Idempotence & bottom identity
            assert a.join(a) == a
            assert bottom.join(a) == a
            assert a.join(bottom) == a
            for b in all_labels:
                # Commutativity
                assert a.join(b) == b.join(a)
                for c in all_labels:
                    # Associativity
                    assert a.join(b).join(c) == a.join(b.join(c))

        assert secret_trusted.join(public_untrusted) == top

        manifest = _base_manifest(
            effect_row=["process"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "id": "airlock_gate", "variant": "airlock"},
                    {"op": "invoke", "id": "safe_exec", "kind": "process", "target": "exec"},
                ],
            },
        )
        res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET))
        assert res.ok is True
        assert res.node_ifc_labels["ENTRY"] == (IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_UNTRUSTED)
        assert res.node_ifc_labels["airlock_gate"] == (IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_TRUSTED)


# ---------------------------------------------------------------------------
# 3. Termination, Acyclicity & Cost Upper-Bound Tests
# ---------------------------------------------------------------------------


class TestBoundsChecker:
    def test_cyclic_steps_dag_rejected(self) -> None:
        manifest = _base_manifest(
            steps=[
                {"id": "a", "kind": "det", "depends_on": ["c"]},
                {"id": "b", "kind": "det", "depends_on": ["a"]},
                {"id": "c", "kind": "det", "depends_on": ["b"]},
            ]
        )
        res = check_manifest_bounds(manifest)
        assert res.ok is False
        assert res.acyclic is False
        assert any(v.code == "DAG_CYCLE_DETECTED" and len(v.cycle_path) >= 3 for v in res.violations)

    def test_duplicate_step_id_and_missing_dep_rejected(self) -> None:
        dup_manifest = _base_manifest(
            steps=[
                {"id": "s1", "kind": "det", "depends_on": []},
                {"id": "s1", "kind": "det", "depends_on": []},
            ]
        )
        assert check_manifest_bounds(dup_manifest).ok is False

        missing_dep = _base_manifest(
            steps=[
                {"id": "s1", "kind": "det", "depends_on": ["nonexistent"]},
            ]
        )
        assert check_manifest_bounds(missing_dep).ok is False

    def test_uses_and_extends_cycles_detected_via_loader(self) -> None:
        self_cycle = _base_manifest(manifest_id="pack/self", uses=["pack/self"])
        res_self = check_manifest_bounds(self_cycle, manifest_loader=lambda ref: self_cycle)
        assert res_self.ok is False
        assert any(v.code == "USES_CYCLE_DETECTED" for v in res_self.violations)

        pack_a = _base_manifest(manifest_id="pack/a", extends="pack/b")
        pack_b = _base_manifest(manifest_id="pack/b", extends="pack/a")
        store = {"pack/a": pack_a, "pack/b": pack_b}
        res_ext = check_manifest_bounds(pack_a, manifest_loader=lambda ref: store[ref])
        assert res_ext.ok is False
        assert any(v.code == "EXTENDS_CYCLE_DETECTED" for v in res_ext.violations)

    @pytest.mark.parametrize(
        "recurse_node",
        [
            {"op": "recurse", "max_depth": 0, "body": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]}},
            {"op": "recurse", "max_depth": -1, "body": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]}},
            {
                "op": "recurse",
                "max_depth": None,
                "body": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]},
            },
            {
                "op": "recurse",
                "unbounded": True,
                "body": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]},
            },
        ],
    )
    def test_unbounded_recursion_rejected(self, recurse_node: dict[str, Any]) -> None:
        manifest = _base_manifest(effect_row=["read_only"], expr=recurse_node)
        res = check_manifest_bounds(manifest)
        assert res.ok is False
        assert any(v.code == "UNBOUNDED_RECURSION" for v in res.violations)

    def test_require_explicit_recurse_bounds(self) -> None:
        manifest = _base_manifest(
            effect_row=["read_only"],
            expr={"op": "recurse", "body": {"op": "invoke", "kind": "local", "effect_row": ["read_only"]}},
        )
        res = check_manifest_bounds(manifest, require_explicit_recurse_bounds=True)
        assert res.ok is False
        assert any(v.code == "MISSING_RECURSE_BOUND" for v in res.violations)

    def test_nested_recurse_amplification_against_ledger_and_budget_cap(self) -> None:
        nested = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "recurse",
                "max_depth": 5,
                "body": {
                    "op": "recurse",
                    "max_depth": 5,
                    "body": {"op": "invoke", "kind": "embedded_s2", "tier": "s2", "target": "deep_reason"},
                },
            },
        )
        ledger = DoCostLedger(root_trace_id="trace-1", max_cost_usd=0.10, max_s2_calls=10)
        ledger.charge(cost_usd=0.05, s2_calls=2)
        res = check_manifest_bounds(nested, ledger=ledger, cost_model=CostModel(s2_call_cost_usd=0.01))
        assert res.ok is False
        assert res.max_s2_calls_bound >= 25

        capped = _base_manifest(
            effect_row=["net"],
            expr={
                "op": "recurse",
                "max_depth": 5,
                "max_budget_usd": 0.02,
                "body": {"op": "invoke", "kind": "embedded_s2", "tier": "s2", "target": "deep_reason"},
            },
        )
        res_capped = check_manifest_bounds(capped, max_cost_usd=0.05, cost_model=CostModel(s2_call_cost_usd=0.01))
        assert res_capped.max_cost_usd_bound <= 0.02 + 1e-9


# ---------------------------------------------------------------------------
# 4. Canonical SHA-256 StaticProofCertificateV1 Tests
# ---------------------------------------------------------------------------


class TestProofCertificate:
    def test_seal_roundtrip_and_tamper_detection(self) -> None:
        manifest = _base_manifest(
            manifest_id="test/cert",
            effect_row=["read_only"],
            expr={
                "op": "pipe",
                "children": [
                    {"op": "fence", "variant": "airlock"},
                    {"op": "invoke", "kind": "local", "target": "check", "effect_row": ["read_only"]},
                ],
            },
        )
        hmac_secret = "unit-test-hmac-" + "key-material"
        policy = VerificationPolicy(hmac_key=hmac_secret)

        # hmac_key must never appear in serialized policy dict
        assert "hmac_key" not in policy.to_dict()
        assert hmac_secret not in json.dumps(policy.to_dict())

        report = verify_manifest_static(manifest, policy=policy)
        assert report.ok is True
        cert = report.certificate
        assert cert.schema_version == CERTIFICATE_SCHEMA_VERSION
        assert cert.verified is True
        assert cert.hmac_signature is not None

        # Round-trip
        roundtripped = StaticProofCertificateV1.from_dict(cert.to_dict())
        assert roundtripped.verify_integrity(manifest=manifest, key=hmac_secret) is True
        assert verify_proof_certificate(roundtripped, manifest=manifest, key=hmac_secret) is True

        # Wrong HMAC key
        assert roundtripped.verify_integrity(manifest=manifest, key="wrong-key") is False

        # Mutated manifest
        tampered_manifest = copy.deepcopy(manifest)
        tampered_manifest["version"] = "9.9.9"
        assert roundtripped.verify_integrity(manifest=tampered_manifest, key=hmac_secret) is False

        # Mutated certificate fields
        for field, bad_val in [
            ("inferred_effects", ["process"]),
            ("max_cost_usd_bound", 999.0),
            ("verified", False),
            ("verdict", "TAMPERED"),
            ("hmac_signature", "0" * 64),
        ]:
            mutated_dict = cert.to_dict()
            mutated_dict[field] = bad_val
            mutated_cert = StaticProofCertificateV1.from_dict(mutated_dict)
            assert mutated_cert.verify_integrity(manifest=manifest, key=hmac_secret) is False


# ---------------------------------------------------------------------------
# 5. All Bundled Packs Verification + Performance Gate
# ---------------------------------------------------------------------------


class TestBundledPacksVerification:
    def test_all_bundled_packs_verify_and_meet_latency_gate(self) -> None:
        pack_paths = sorted(PACKS_ROOT.rglob("*.smartscript.json"))
        assert len(pack_paths) >= 18

        verify_pack = PACKS_ROOT / "verify" / "slice.smartscript.json"
        assert verify_pack.is_file()
        sv_data = json.loads(verify_pack.read_text(encoding="utf-8"))
        DagManifest.from_dict(sv_data)

        # Warm up 1 pack before timing to eliminate cold-import/cache jitter.
        warmup_data = json.loads(pack_paths[0].read_text(encoding="utf-8"))
        verify_manifest_static(warmup_data, allow_insecure_default_key=True)

        # Pre-load manifests so CPU/wall timing measures verification, not disk I/O.
        loaded_packs = [(path, json.loads(path.read_text(encoding="utf-8"))) for path in pack_paths]

        # Measure aggregate CPU time across all packs to avoid Windows 15.625ms
        # process_time() tick quantization on individual ~1ms calls.
        results: list[tuple[Path, dict[str, Any], Any, float]] = []
        cpu_start = time.process_time()
        for path, data in loaded_packs:
            t0 = time.perf_counter()
            report = verify_manifest_static(data, allow_insecure_default_key=True)
            dt_wall_ms = (time.perf_counter() - t0) * 1000.0
            results.append((path, data, report, dt_wall_ms))
        total_cpu_ms = (time.process_time() - cpu_start) * 1000.0

        wall_timings_ms: list[float] = []
        for path, data, report, dt_wall_ms in results:
            if dt_wall_ms >= 10.0:
                # Re-sample best-of-3 to distinguish real slowdowns from OS preemption.
                retries = []
                for _ in range(3):
                    rt0 = time.perf_counter()
                    verify_manifest_static(data, allow_insecure_default_key=True)
                    retries.append((time.perf_counter() - rt0) * 1000.0)
                dt_wall_ms = min(retries)
            wall_timings_ms.append(dt_wall_ms)

            assert report.ok is True, f"Pack {path.name} failed static verification: {report.certificate.violations}"
            assert report.certificate.verified is True
            assert (
                report.certificate.verify_integrity(manifest=data, allow_insecure_default_key=True)
                is True
            )
            assert dt_wall_ms < 10.0, f"Pack {path.name} took {dt_wall_ms:.2f}ms (>= 10ms)"

        mean_cpu_ms = total_cpu_ms / len(loaded_packs)
        median_wall_ms = statistics.median(wall_timings_ms)
        assert mean_cpu_ms < 2.0, f"Mean CPU verification latency {mean_cpu_ms:.3f}ms (>= 2.0ms)"
        assert median_wall_ms < 5.0, f"Median wall verification latency {median_wall_ms:.3f}ms (>= 5.0ms)"


# ---------------------------------------------------------------------------
# 6. v0.5.0 Fail-Closed Static Verifier Hardening Regression Tests
# ---------------------------------------------------------------------------


class TestFailClosedHardening:
    def test_certificate_strict_from_dict_and_fail_closed_verify(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SMARTSCRIPT_DEPOT_HMAC_KEY", raising=False)
        manifest = _base_manifest(
            manifest_id="test/hardened-cert",
            effect_row=["read_only"],
            expr={"op": "invoke", "kind": "local", "target": "noop", "effect_row": ["read_only"]},
        )

        # Explicit allow_insecure_default_key=False fails closed on seal when no key is set
        with pytest.raises(ValueError, match="No HMAC key configured"):
            verify_manifest_static(manifest, allow_insecure_default_key=False)

        # allow_insecure_default_key must not leak into policy digest dict
        dev_policy = VerificationPolicy(allow_insecure_default_key=True)
        assert "allow_insecure_default_key" not in dev_policy.to_dict()

        hmac_secret = "hardened-test-hmac-" + "secret"
        report = verify_manifest_static(manifest, policy=VerificationPolicy(hmac_key=hmac_secret))
        cert = report.certificate
        cert_dict = cert.to_dict()

        # Without key or env key, verify fails closed
        assert verify_proof_certificate(cert, manifest=manifest) is False
        assert cert.verify_integrity(manifest=manifest) is False

        # Policy digest binding check
        assert (
            verify_proof_certificate(
                cert,
                manifest=manifest,
                key=hmac_secret,
                expected_policy_digest=cert.policy_digest,
            )
            is True
        )
        assert (
            verify_proof_certificate(
                cert,
                manifest=manifest,
                key=hmac_secret,
                expected_policy_digest="f" * 64,
            )
            is False
        )

        # Strict from_dict rejects bad types, NaN/Inf, missing keys
        for field, bad_val in [
            ("verified", "false"),
            ("effect_ok", 1),
            ("max_depth_bound", "3"),
            ("max_cost_usd_bound", float("nan")),
            ("verification_ms", float("inf")),
            ("inferred_effects", "read_only"),
            ("violations", ["not-a-mapping"]),
        ]:
            bad = dict(cert_dict)
            bad[field] = bad_val
            with pytest.raises((TypeError, ValueError)):
                StaticProofCertificateV1.from_dict(bad)
            assert verify_proof_certificate(bad, manifest=manifest, key=hmac_secret) is False

        missing_key = dict(cert_dict)
        missing_key.pop("manifest_sha256")
        with pytest.raises(ValueError, match="Missing required certificate field"):
            StaticProofCertificateV1.from_dict(missing_key)
        assert verify_proof_certificate(missing_key, manifest=manifest, key=hmac_secret) is False

        # Bogus schema_version and empty manifest_sha256 fail closed
        bogus_schema = StaticProofCertificateV1(**{**cert.__dict__, "schema_version": "bogus.v0"})
        assert bogus_schema.verify_integrity(manifest=manifest, key=hmac_secret) is False
        empty_sha = StaticProofCertificateV1(**{**cert.__dict__, "manifest_sha256": ""})
        assert empty_sha.verify_integrity(manifest=manifest, key=hmac_secret) is False

    def test_utf8_bom_manifest_file_loads(self, tmp_path: Path) -> None:
        manifest = _base_manifest(
            manifest_id="test/bom",
            effect_row=["read_only"],
            expr={"op": "invoke", "kind": "local", "target": "noop", "effect_row": ["read_only"]},
        )
        bom_file = tmp_path / "bom.smartscript.json"
        bom_file.write_bytes(json.dumps(manifest).encode("utf-8-sig"))
        report = verify_manifest_static(bom_file, allow_insecure_default_key=True)
        assert report.ok is True
        assert report.manifest_id == "test/bom"

    def test_bounds_ref_load_failure_no_downward_override_and_missing_id(self) -> None:
        def _boom(_ref: str) -> dict[str, Any]:
            raise RuntimeError("boom")

        m_ref = _base_manifest(manifest_id="test/bad-ref", uses=["missing/dep"])
        res_ref = check_manifest_bounds(m_ref, manifest_loader=_boom)
        assert res_ref.ok is False
        assert any(v.code == "REF_LOAD_FAILED" for v in res_ref.violations)

        # Downward self-declared cost_usd/s2_calls cannot undercut model bound
        m_low = _base_manifest(
            manifest_id="test/low-override",
            effect_row=["net"],
            expr={
                "op": "invoke",
                "kind": "embedded_s2",
                "tier": "s2",
                "cost_usd": 0.0,
                "s2_calls": 0,
            },
        )
        cm = CostModel(s2_call_cost_usd=0.05)
        res_low = check_manifest_bounds(m_low, cost_model=cm)
        assert res_low.max_cost_usd_bound >= 0.05
        assert res_low.max_s2_calls_bound >= 1

        # Missing step id emits deterministic violation
        m_missing_id = _base_manifest(
            manifest_id="test/missing-id",
            steps=[{"kind": "det", "depends_on": []}],
        )
        res_missing = check_manifest_bounds(m_missing_id)
        assert res_missing.ok is False
        assert any(v.code == "MISSING_STEP_ID" for v in res_missing.violations)

    def test_effect_local_only_cannot_suppress_net_and_transitive_loader(self) -> None:
        m_local_spoof = _base_manifest(
            manifest_id="test/local-spoof",
            effect_row=["read_only"],
            steps=[
                {"id": "h", "kind": "http", "params": {"local_only": True}},
                {"id": "s", "kind": "s2", "params": {"local_only": True}},
                {"id": "u", "kind": "det", "params": {"url": "https://example.test", "local_only": True}},
                {"id": "w", "kind": "det", "params": {"path": "out.txt", "persist": True}},
            ],
        )
        res = check_manifest_effects(m_local_spoof)
        assert res.ok is False
        assert "net" in res.inferred_effects
        assert "fs_write" in res.inferred_effects

        child = _base_manifest(
            manifest_id="pack/child",
            effect_row=["process"],
            expr={"op": "invoke", "kind": "process", "target": "exec"},
        )
        parent = _base_manifest(
            manifest_id="pack/parent",
            effect_row=["read_only"],
            uses=["pack/child"],
        )
        res_trans = check_manifest_effects(parent, manifest_loader=lambda _ref: child)
        assert res_trans.ok is False
        assert "process" in res_trans.inferred_effects
        assert any(v.code == "UNDECLARED_EFFECT_ESCALATION" for v in res_trans.violations)

        # verify_manifest_static threads manifest_loader to effect checker too
        report = verify_manifest_static(
            parent,
            manifest_loader=lambda _ref: child,
            allow_insecure_default_key=True,
        )
        assert report.ok is False
        assert report.effect_result.ok is False

    def test_taint_no_step_id_spoof_operator_shell_and_duplicate_id(self) -> None:
        for spoof_id in ("bypass_airlock", "skip_redact", "no_injection_check"):
            m_spoof = _base_manifest(
                manifest_id=f"test/{spoof_id}",
                effect_row=["process"],
                steps=[
                    {"id": spoof_id, "kind": "det", "depends_on": []},
                    {"id": "sink", "kind": "det", "depends_on": [spoof_id], "params": {"shell": True}},
                ],
            )
            res = analyze_manifest_taint(m_spoof, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
            assert res.ok is False, f"{spoof_id} must not sanitize taint"
            assert res.non_interference_proved is False

        # operator key works in lower_expr
        m_operator = _base_manifest(
            manifest_id="test/operator-key",
            effect_row=["process"],
            expr={
                "operator": "pipe",
                "steps": [
                    {"operator": "invoke", "kind": "process", "target": "exec"},
                ],
            },
        )
        res_op = analyze_manifest_taint(m_operator, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
        assert res_op.ok is False
        assert len(res_op.violations) >= 1

        # Duplicate step_id fails closed instead of silently overwriting
        m_dup = _base_manifest(
            manifest_id="test/dup-step",
            steps=[
                {"id": "s1", "kind": "det", "depends_on": []},
                {"id": "s1", "kind": "det", "depends_on": []},
            ],
        )
        res_dup = analyze_manifest_taint(m_dup)
        assert res_dup.ok is False
        assert any(v.code == "DUPLICATE_STEP_ID" for v in res_dup.violations)
