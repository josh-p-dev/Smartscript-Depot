"""Behavioral tests for SS-SING-30B (#537): taint_analyzer cohesive cell split."""

from __future__ import annotations

from typing import Any

from smartscript_depot.verification import _taint_cfg, _taint_flow, taint_analyzer
from smartscript_depot.verification._taint_cfg import (
    IFCLabel,
    TaintAnalysisResult,
    TaintViolation,
    _bfs_unsanitized_paths,
    _CFGBuilder,
    _compute_dominators,
    _compute_reachable,
)
from smartscript_depot.verification._taint_flow import (
    _BIT_PII,
    _BIT_UNTRUSTED,
    _ENTRY_NODE,
    IFC_CONFIDENTIALITY_PUBLIC,
    IFC_CONFIDENTIALITY_SECRET,
    IFC_INTEGRITY_TRUSTED,
    IFC_INTEGRITY_UNTRUSTED,
    TAINT_PII_SECRET,
    TAINT_SANITIZED,
    TAINT_UNTRUSTED_EXTERNAL,
    _classify_sink,
    _compute_forward_taints,
    _extract_fence_sanitizes,
    _extract_introduced_taint,
    _extract_step_fence_sanitizes,
    _sanitizes_from_tokens,
)
from smartscript_depot.verification.taint_analyzer import analyze_manifest_taint


def _manifest(
    *,
    manifest_id: str,
    expr: dict[str, Any] | None = None,
    steps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": manifest_id,
        "name": manifest_id,
        "version": "1.0.0",
    }
    if expr is not None:
        doc["expr"] = expr
    if steps is not None:
        doc["steps"] = steps
    return doc


def test_reexport_identity_across_split_modules() -> None:
    assert taint_analyzer.IFCLabel is IFCLabel
    assert taint_analyzer.TaintViolation is TaintViolation
    assert taint_analyzer.TaintAnalysisResult is TaintAnalysisResult
    assert taint_analyzer._CFGBuilder is _CFGBuilder
    assert taint_analyzer._compute_reachable is _compute_reachable
    assert taint_analyzer._compute_dominators is _compute_dominators
    assert taint_analyzer._bfs_unsanitized_paths is _bfs_unsanitized_paths
    assert taint_analyzer._sanitizes_from_tokens is _sanitizes_from_tokens
    assert taint_analyzer._extract_fence_sanitizes is _extract_fence_sanitizes
    assert taint_analyzer._extract_step_fence_sanitizes is _extract_step_fence_sanitizes
    assert taint_analyzer._extract_introduced_taint is _extract_introduced_taint
    assert taint_analyzer._classify_sink is _classify_sink
    assert taint_analyzer._compute_forward_taints is _compute_forward_taints
    assert taint_analyzer.IFCLabel is _taint_cfg.IFCLabel
    assert taint_analyzer._compute_forward_taints is _taint_flow._compute_forward_taints


def test_unsanitized_secret_to_egress_reports_exact_shortest_bfs_witness_path() -> None:
    manifest = _manifest(
        manifest_id="test/secret-to-egress-shortest",
        steps=[
            {"id": "fetch_tok", "kind": "det", "params": {"secret": True}},
            {"id": "hop_a", "kind": "det", "depends_on": ["fetch_tok"]},
            {"id": "hop_b", "kind": "det", "depends_on": ["hop_a"]},
            {"id": "fast_relay", "kind": "det", "depends_on": ["fetch_tok"]},
            {
                "id": "egress_http",
                "kind": "http",
                "depends_on": ["hop_b", "fast_relay"],
                "params": {"url": "https://egress.example.invalid/upload"},
            },
        ],
    )
    res = analyze_manifest_taint(manifest, initial_taint=())
    assert res.ok is False
    assert res.non_interference_proved is False
    assert res.sinks_checked == ("egress_http",)

    pii_violations = [v for v in res.violations if v.taint_label == TAINT_PII_SECRET]
    assert len(pii_violations) == 1
    violation = pii_violations[0]
    assert violation.code == "PII_EXFILTRATION"
    assert violation.ifc_axis == "confidentiality"
    assert violation.source_node == "fetch_tok"
    assert violation.sink_node == "egress_http"
    assert violation.sink_kind == "invoke:http"
    assert violation.counterexample_path == ("fetch_tok", "fast_relay", "egress_http")
    assert violation.required_fences == ("airlock", "redact")


def test_secret_expr_to_egress_witness_path_exact() -> None:
    manifest = _manifest(
        manifest_id="test/secret-expr-witness",
        expr={
            "op": "pipe",
            "children": [
                {"op": "invoke", "id": "load_tok", "kind": "secret_access", "target": "vault_secret"},
                {"op": "invoke", "id": "format_payload", "kind": "local", "effect_row": ["read_only"]},
                {"op": "invoke", "id": "post_out", "kind": "http", "target": "https://api.example.invalid"},
            ],
        },
    )
    res = analyze_manifest_taint(manifest, initial_taint=())
    assert res.ok is False
    pii_violations = [v for v in res.violations if v.taint_label == TAINT_PII_SECRET]
    assert len(pii_violations) == 1
    assert pii_violations[0].counterexample_path == ("load_tok", "format_payload", "post_out")


def test_airlock_fence_dominator_verified_clearance_and_non_dominating_bypass() -> None:
    fenced_manifest = _manifest(
        manifest_id="test/airlock-dominates",
        steps=[
            {"id": "read_pii", "kind": "det", "params": {"pii": True}},
            {"id": "airlock_gate", "kind": "det", "depends_on": ["read_pii"], "params": {"guard": "airlock"}},
            {"id": "branch_left", "kind": "det", "depends_on": ["airlock_gate"]},
            {"id": "branch_right", "kind": "det", "depends_on": ["airlock_gate"]},
            {
                "id": "egress_sink",
                "kind": "http",
                "depends_on": ["branch_left", "branch_right"],
                "params": {"url": "https://api.example.invalid/send"},
            },
        ],
    )
    fenced_res = analyze_manifest_taint(
        fenced_manifest,
        initial_taint=(TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET),
    )
    assert fenced_res.ok is True
    assert fenced_res.non_interference_proved is True
    assert fenced_res.violations == ()
    assert "airlock_gate" in fenced_res.dominating_fences["egress_sink"]
    assert "airlock_gate" in fenced_res.dominating_fences["branch_left"]
    assert "airlock_gate" in fenced_res.dominating_fences["branch_right"]
    assert fenced_res.node_taints["airlock_gate"] == (TAINT_SANITIZED,)
    assert fenced_res.node_ifc_labels["airlock_gate"] == (IFC_CONFIDENTIALITY_PUBLIC, IFC_INTEGRITY_TRUSTED)

    bypass_manifest = _manifest(
        manifest_id="test/airlock-non-dominating",
        steps=[
            {"id": "read_pii", "kind": "det", "params": {"pii": True}},
            {"id": "airlock_gate", "kind": "det", "depends_on": ["read_pii"], "params": {"guard": "airlock"}},
            {"id": "unprotected_arm", "kind": "det", "depends_on": ["read_pii"]},
            {
                "id": "egress_sink",
                "kind": "http",
                "depends_on": ["airlock_gate", "unprotected_arm"],
                "params": {"url": "https://api.example.invalid/send"},
            },
        ],
    )
    bypass_res = analyze_manifest_taint(bypass_manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert bypass_res.ok is False
    assert "airlock_gate" not in bypass_res.dominating_fences["egress_sink"]
    assert any(
        v.code == "BYPASSED_FENCE"
        and v.counterexample_path == (_ENTRY_NODE, "read_pii", "unprotected_arm", "egress_sink")
        for v in bypass_res.violations
    )
    assert any(
        v.code == "PII_EXFILTRATION"
        and v.counterexample_path == ("read_pii", "unprotected_arm", "egress_sink")
        for v in bypass_res.violations
    )


def test_multi_branch_taint_join_preserves_both_ifc_axes() -> None:
    manifest = _manifest(
        manifest_id="test/multi-branch-join",
        steps=[
            {"id": "secret_arm", "kind": "det", "params": {"pii": True}},
            {"id": "llm_arm", "kind": "judge", "params": {"tier": "s1_gate"}},
            {"id": "clean_arm", "kind": "det", "params": {"guard": "airlock"}},
            {
                "id": "join_node",
                "kind": "det",
                "depends_on": ["secret_arm", "llm_arm", "clean_arm"],
            },
            {
                "id": "sink_write",
                "kind": "det",
                "depends_on": ["join_node"],
                "params": {"action": "fs_write"},
            },
        ],
    )
    res = analyze_manifest_taint(manifest, initial_taint=())
    assert res.ok is False
    assert res.node_taints["secret_arm"] == (TAINT_PII_SECRET,)
    assert res.node_taints["llm_arm"] == (TAINT_UNTRUSTED_EXTERNAL,)
    assert res.node_taints["clean_arm"] == (TAINT_SANITIZED,)
    assert set(res.node_taints["join_node"]) == {TAINT_PII_SECRET, TAINT_UNTRUSTED_EXTERNAL}
    assert res.node_ifc_labels["join_node"] == (IFC_CONFIDENTIALITY_SECRET, IFC_INTEGRITY_UNTRUSTED)

    violation_labels = {v.taint_label for v in res.violations if v.sink_node == "sink_write"}
    assert violation_labels == {TAINT_PII_SECRET, TAINT_UNTRUSTED_EXTERNAL}


def test_multi_branch_partial_sanitizers_do_not_cross_clear_axes() -> None:
    manifest = _manifest(
        manifest_id="test/partial-sanitizer-join",
        expr={
            "op": "pipe",
            "children": [
                {
                    "op": "branch",
                    "predicate": "pick",
                    "on_true": {"op": "fence", "id": "only_redact", "variant": "redact"},
                    "on_false": {"op": "fence", "id": "only_inject", "variant": "inject_scan"},
                },
                {"op": "invoke", "id": "sink_exec", "kind": "process", "target": "cmd"},
            ],
        },
    )
    res = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL, TAINT_PII_SECRET))
    assert res.ok is False
    assert any(
        v.taint_label == TAINT_UNTRUSTED_EXTERNAL and "only_redact" in v.counterexample_path
        for v in res.violations
    )
    assert any(
        v.taint_label == TAINT_PII_SECRET and "only_inject" in v.counterexample_path
        for v in res.violations
    )


def test_graph_algorithm_invariants_and_determinism() -> None:
    edges = {
        _ENTRY_NODE: ["src"],
        "src": ["short", "long_1", "guarded"],
        "short": ["sink"],
        "long_1": ["long_2"],
        "long_2": ["sink"],
        "guarded": ["sink"],
        "sink": [],
    }
    preds = {
        _ENTRY_NODE: [],
        "src": [_ENTRY_NODE],
        "short": ["src"],
        "long_1": ["src"],
        "long_2": ["long_1"],
        "guarded": ["src"],
        "sink": ["short", "long_2", "guarded"],
    }
    reachable = _compute_reachable(edges, _ENTRY_NODE)
    sorted_nodes = sorted(reachable)
    dom_masks = _compute_dominators(sorted_nodes, reachable, preds, _ENTRY_NODE)
    idx_of = {n: i for i, n in enumerate(sorted_nodes)}

    # Every reachable node dominates itself and is dominated by ENTRY.
    for node in sorted_nodes:
        assert dom_masks[node] & (1 << idx_of[node])
        assert dom_masks[node] & (1 << idx_of[_ENTRY_NODE])

    # Unsanitized BFS stops at guarded node and finds shortest witness path.
    sanitizes = {"guarded": _BIT_PII}
    paths = _bfs_unsanitized_paths("src", _BIT_PII, edges, sanitizes, {"sink": "invoke:http"})
    assert paths == {"sink": ("src", "short", "sink")}

    # If the only remaining paths are guarded, BFS returns empty.
    all_guarded = {"short": _BIT_PII, "long_1": _BIT_PII, "guarded": _BIT_PII}
    assert _bfs_unsanitized_paths("src", _BIT_PII, edges, all_guarded, {"sink": "invoke:http"}) == {}

    # Determinism across repeated analyze_manifest_taint calls.
    manifest = _manifest(
        manifest_id="test/determinism",
        steps=[
            {"id": "a", "kind": "det", "params": {"pii": True}},
            {"id": "b", "kind": "det", "depends_on": ["a"], "params": {"guard": "redact"}},
            {"id": "c", "kind": "http", "depends_on": ["b"], "params": {"url": "https://api.example.invalid"}},
        ],
    )
    r1 = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    r2 = analyze_manifest_taint(manifest, initial_taint=(TAINT_UNTRUSTED_EXTERNAL,))
    assert r1.ok == r2.ok
    assert r1.node_taints == r2.node_taints
    assert r1.dominating_fences == r2.dominating_fences
    assert r1.sinks_checked == r2.sinks_checked
    assert r1.node_ifc_labels == r2.node_ifc_labels
    assert [v.to_dict() for v in r1.violations] == [v.to_dict() for v in r2.violations]
    assert _sanitizes_from_tokens(("airlock",)) == (_BIT_UNTRUSTED | _BIT_PII)
