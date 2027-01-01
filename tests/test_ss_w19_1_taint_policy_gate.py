"""Tests for SS-W19-1 (#256): pure-stdlib cross-step taint-flow & redaction policy gate."""

from __future__ import annotations

import string
from datetime import datetime

from smartscript_depot.verification.taint_analyzer import TaintFlowEdge as ReexportedTaintFlowEdge
from smartscript_depot.verification.taint_analyzer import TaintGateVerdict as ReexportedTaintGateVerdict
from smartscript_depot.verification.taint_analyzer import (
    evaluate_taint_policy_gate as reexported_evaluate_taint_policy_gate,
)
from smartscript_depot.verification.taint_policy_gate import (
    TAINT_POLICY_GATE_SCHEMA_VERSION,
    TaintFlowEdge,
    TaintGateVerdict,
    evaluate_taint_policy_gate,
)


def _is_hex_sha384(digest: str) -> bool:
    return len(digest) == 96 and all(ch in string.hexdigits for ch in digest)


def test_sanitized_source_redactor_external_sink_passes() -> None:
    edges = [
        TaintFlowEdge(
            source_step="source",
            target_step="redactor",
            source_taints=("pii_secret",),
        ),
        TaintFlowEdge(
            source_step="redactor",
            target_step="external_sink",
            is_sanitizer=True,
            sink_kind="external",
        ),
    ]
    v1 = evaluate_taint_policy_gate(edges)
    v2 = evaluate_taint_policy_gate(edges)

    assert v1.allowed is True
    assert v1.violations == ()
    assert v1.violating_paths == ()
    assert v1.checked_sinks == ("external_sink",)
    assert v1.checked_edges == 2
    assert v1.schema_version == TAINT_POLICY_GATE_SCHEMA_VERSION
    assert _is_hex_sha384(v1.digest_sha384)
    assert v1.digest_sha384 == v2.digest_sha384
    parsed_ts = datetime.fromisoformat(v1.evaluated_at_utc)
    assert parsed_ts.tzinfo is not None


def test_label_specific_sanitizer_clears_only_matching_label() -> None:
    edges = [
        TaintFlowEdge(
            source_step="source",
            target_step="redactor",
            source_taints=("pii_secret", "untrusted_external"),
        ),
        TaintFlowEdge(
            source_step="redactor",
            target_step="egress",
            sanitizes_labels=("pii_secret",),
            sink_kind="egress",
        ),
    ]
    verdict = evaluate_taint_policy_gate(edges)

    assert verdict.allowed is False
    assert len(verdict.violations) == 1
    violation = verdict.violations[0]
    assert violation.code == "UNREDACTED_TAINT_TO_SINK"
    assert violation.taint_label == "untrusted_external"
    assert violation.sink_step == "egress"
    assert violation.sink_kind == "egress"
    assert violation.path == ("source", "redactor", "egress")
    assert verdict.violating_paths == (("source", "redactor", "egress"),)


def test_unredacted_one_hop_taint_labels_fails_closed() -> None:
    edges = [
        TaintFlowEdge(
            source_step="source",
            target_step="sink",
            taint_labels=("pii_secret",),
            sink_kind="external",
        ),
    ]
    verdict = evaluate_taint_policy_gate(edges)

    assert verdict.allowed is False
    assert len(verdict.violations) == 1
    assert verdict.violations[0].code == "UNREDACTED_TAINT_TO_SINK"
    assert verdict.violations[0].taint_label == "pii_secret"
    assert verdict.violations[0].path == ("source", "sink")
    assert verdict.violating_paths == (("source", "sink"),)


def test_unredacted_two_hop_and_three_hop_paths_fail_closed() -> None:
    two_hop = [
        TaintFlowEdge(source_step="tainted_source", target_step="transform", source_taints=("pii_secret",)),
        TaintFlowEdge(source_step="transform", target_step="network_sink", sink_kind="network"),
    ]
    v2 = evaluate_taint_policy_gate(two_hop)
    assert v2.allowed is False
    assert v2.violating_paths == (("tainted_source", "transform", "network_sink"),)
    assert v2.violations[0].code == "UNREDACTED_TAINT_TO_SINK"

    three_hop = [
        TaintFlowEdge(source_step="tainted_source", target_step="transform", source_taints=("pii_secret",)),
        TaintFlowEdge(source_step="transform", target_step="enrich"),
        TaintFlowEdge(source_step="enrich", target_step="network_sink", sink_kind="network"),
    ]
    v3 = evaluate_taint_policy_gate(three_hop)
    assert v3.allowed is False
    assert v3.violating_paths == (("tainted_source", "transform", "enrich", "network_sink"),)
    assert v3.violations[0].code == "UNREDACTED_TAINT_TO_SINK"


def test_diamond_graph_bypass_reports_bypassed_sanitizer() -> None:
    edges = [
        TaintFlowEdge(source_step="src", target_step="redactor", source_taints=("pii_secret",)),
        TaintFlowEdge(source_step="redactor", target_step="sink", is_sanitizer=True, sink_kind="http"),
        TaintFlowEdge(source_step="src", target_step="bypass"),
        TaintFlowEdge(source_step="bypass", target_step="sink", sink_kind="http"),
    ]
    verdict = evaluate_taint_policy_gate(edges)

    assert verdict.allowed is False
    assert len(verdict.violations) == 1
    assert verdict.violations[0].code == "BYPASSED_SANITIZER"
    assert verdict.violations[0].taint_label == "pii_secret"
    assert verdict.violations[0].path == ("src", "bypass", "sink")
    assert verdict.violating_paths == (("src", "bypass", "sink"),)


def test_node_level_sanitizers_and_initial_taints_and_sinks() -> None:
    edges = [
        TaintFlowEdge(source_step="ingest", target_step="scrub"),
        TaintFlowEdge(source_step="scrub", target_step="emit"),
    ]
    clean = evaluate_taint_policy_gate(
        edges,
        initial_taints={"ingest": ("pii_secret",)},
        sanitizers={"scrub": True},
        sinks={"emit": "invoke:http"},
    )
    assert clean.allowed is True
    assert clean.checked_sinks == ("emit",)

    clean_list = evaluate_taint_policy_gate(
        edges,
        initial_taints={"ingest": ("pii_secret",)},
        sanitizers=["scrub"],
        sinks={"emit": "invoke:http"},
    )
    assert clean_list.allowed is True


def test_cyclic_graph_fails_closed_without_infinite_loop() -> None:
    edges = [
        TaintFlowEdge(source_step="a", target_step="b", source_taints=("pii_secret",)),
        TaintFlowEdge(source_step="b", target_step="a"),
        TaintFlowEdge(source_step="b", target_step="sink", sink_kind="shell"),
    ]
    verdict = evaluate_taint_policy_gate(edges, fail_on_cycle=True)

    assert verdict.allowed is False
    codes = {v.code for v in verdict.violations}
    assert "CYCLE_DETECTED" in codes
    assert "UNREDACTED_TAINT_TO_SINK" in codes

    no_cycle_fail = evaluate_taint_policy_gate(edges, fail_on_cycle=False)
    assert no_cycle_fail.allowed is False
    assert all(v.code != "CYCLE_DETECTED" for v in no_cycle_fail.violations)


def test_malformed_inputs_fail_closed_safely() -> None:
    unknown_sink = evaluate_taint_policy_gate(
        [TaintFlowEdge(source_step="a", target_step="b", sink_kind="bogus_sink")],
    )
    assert unknown_sink.allowed is False
    assert any(v.code == "UNKNOWN_SINK_KIND" for v in unknown_sink.violations)

    empty_step = evaluate_taint_policy_gate(
        [TaintFlowEdge(source_step="   ", target_step="b")],
    )
    assert empty_step.allowed is False
    assert any(v.code == "EMPTY_STEP_ID" for v in empty_step.violations)

    invalid_edge = evaluate_taint_policy_gate(["not_an_edge"])  # type: ignore[list-item]
    assert invalid_edge.allowed is False
    assert any(v.code == "INVALID_EDGE" for v in invalid_edge.violations)

    invalid_label = evaluate_taint_policy_gate(
        [TaintFlowEdge(source_step="a", target_step="b", taint_labels=("",))],
    )
    assert invalid_label.allowed is False
    assert any(v.code == "INVALID_TAINT_LABEL" for v in invalid_label.violations)


def test_to_dict_serialization_and_taint_analyzer_reexports() -> None:
    edge = TaintFlowEdge(source_step="a", target_step="b", taint_labels=("pii_secret",), sink_kind="external")
    edge_dict = edge.to_dict()
    assert edge_dict["source_step"] == "a"
    assert edge_dict["taint_labels"] == ["pii_secret"]

    verdict = evaluate_taint_policy_gate([edge])
    verdict_dict = verdict.to_dict()
    assert verdict_dict["allowed"] is False
    assert verdict_dict["schema_version"] == TAINT_POLICY_GATE_SCHEMA_VERSION
    assert verdict_dict["violating_paths"] == [["a", "b"]]
    assert verdict_dict["violations"][0]["path"] == ["a", "b"]
    assert _is_hex_sha384(verdict_dict["digest_sha384"])

    assert ReexportedTaintFlowEdge is TaintFlowEdge
    assert ReexportedTaintGateVerdict is TaintGateVerdict
    assert reexported_evaluate_taint_policy_gate is evaluate_taint_policy_gate
