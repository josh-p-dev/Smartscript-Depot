"""Behavioral differential benchmark tests for SmartScript recombination."""

from __future__ import annotations

import json
import math
import time
from typing import Any

import pytest

from smartscript_depot.core.algebra import Invoke
from smartscript_depot.core.dag import DagManifest, DagNode
from smartscript_depot.library.recombiner import recombine
from smartscript_depot.testing.recombination_bench import (
    DEFAULT_MAX_LATENCY_RATIO,
    REPORT_SCHEMA_VERSION,
    SCORE_WEIGHTS,
    RecombinationBenchmarkReportV1,
    benchmark_recombination,
    format_benchmark_report_json,
)

CORPUS: tuple[dict[str, Any], ...] = (
    {"text": "  alpha  ", "factor": 2},
    {"text": "Beta", "factor": 3},
    {"text": " gamma ", "factor": 5},
)

EXPECTED_TIMING_KEYS = frozenset(
    {
        "base_p50_ms",
        "candidate_p50_ms",
        "base_p95_ms",
        "candidate_p95_ms",
        "p50_speedup_ratio",
        "p95_speedup_ratio",
    }
)


def _strip_lower(payload: Any) -> str:
    if isinstance(payload, dict):
        return str(payload["text"]).strip().lower()
    return str(payload).strip().lower()


def _tag_value(payload: Any) -> str:
    return f"ok:{payload}"


def _upper_text(payload: Any) -> str:
    if isinstance(payload, dict):
        return str(payload["text"]).strip().upper()
    return str(payload).strip().upper()


def _make_manifest(
    manifest_id: str,
    *,
    schema_version: str = "smartscript.v2.1",
    steps: list[DagNode] | None = None,
    metadata: dict[str, Any] | None = None,
) -> DagManifest:
    return DagManifest(
        schema_version=schema_version,
        id=manifest_id,
        name=manifest_id,
        steps=steps
        if steps is not None
        else [
            DagNode(id="normalize", kind="det", ref="fn:normalize"),
            DagNode(id="tag", kind="det", ref="fn:tag", depends_on=["normalize"]),
        ],
        metadata=metadata if metadata is not None else {"effects": ["read_only"]},
    )


def _assert_score_invariants(report: RecombinationBenchmarkReportV1) -> None:
    assert 0.0 <= report.quality_score <= 100.0
    assert set(report.score_breakdown.keys()) == set(SCORE_WEIGHTS.keys())
    total = sum(report.score_breakdown.values())
    assert math.isclose(total, report.quality_score, abs_tol=1e-3)


def test_clean_parity_pipe_recombination_passes() -> None:
    base_manifest = _make_manifest("base.pipe")
    candidate = recombine(
        [
            Invoke("local", fn=_strip_lower),
            Invoke("local", fn=_tag_value),
        ],
        mode="pipe",
        composite_id="cand.pipe",
        metadata={"effects": ["read_only"]},
    )

    report = benchmark_recombination(
        base_manifest,
        candidate,
        CORPUS,
        base_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )

    assert report.schema_version == REPORT_SCHEMA_VERSION
    assert report.passed is True
    assert report.regression_flags == ()
    assert report.parity.equivalence_rate == 1.0
    assert report.parity.mismatch_count == 0
    assert report.schema.schema_valid is True
    assert report.effects.effect_safe is True
    assert report.steps.step_count_delta <= 0
    assert report.quality_score == 100.0
    _assert_score_invariants(report)


def test_clean_parity_fanout_and_fallback_modes() -> None:
    def _len_of(payload: Any) -> int:
        return len(_strip_lower(payload))

    def _always_fail(_payload: Any) -> str:
        msg = "primary failed"
        raise RuntimeError(msg)

    fanout_pipe = recombine(
        [Invoke("local", fn=_strip_lower), Invoke("local", fn=_len_of)],
        mode="fanout",
        composite_id="cand.fanout",
        metadata={"effects": ["read_only"]},
    )
    fanout_report = benchmark_recombination(
        fanout_pipe,
        fanout_pipe,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )
    assert fanout_report.passed is True
    assert fanout_report.regression_flags == ()
    assert fanout_report.quality_score == 100.0

    fallback_pipe = recombine(
        [Invoke("local", fn=_always_fail), Invoke("local", fn=_strip_lower)],
        mode="fallback",
        composite_id="cand.fallback",
        metadata={"effects": ["read_only"]},
    )
    fallback_report = benchmark_recombination(
        fallback_pipe,
        fallback_pipe,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )
    assert fallback_report.passed is True
    assert fallback_report.regression_flags == ()
    assert fallback_report.quality_score == 100.0


def test_regression_output_mismatch() -> None:
    base = recombine(
        [Invoke("local", fn=_strip_lower)],
        mode="pipe",
        composite_id="base.out",
        metadata={"effects": ["read_only"]},
    )
    candidate = recombine(
        [Invoke("local", fn=_upper_text)],
        mode="pipe",
        composite_id="cand.out",
        metadata={"effects": ["read_only"]},
    )

    report = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )

    assert "output_mismatch" in report.regression_flags
    assert report.passed is False
    assert report.parity.mismatch_count >= 1
    assert report.quality_score < 100.0
    _assert_score_invariants(report)


def test_regression_schema_invalid() -> None:
    base = _make_manifest("base.schema")
    candidate = _make_manifest("cand.schema", schema_version="smartscript.v99")

    report = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        candidate_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )

    assert "schema_invalid" in report.regression_flags
    assert report.schema.schema_valid is False
    assert report.passed is False
    assert report.quality_score < 100.0
    _assert_score_invariants(report)


@pytest.mark.parametrize("escalated", ["fs_write", "net", "process", "secret_access"])
def test_regression_effect_escalation_explicit_and_manifest(escalated: str) -> None:
    base = _make_manifest("base.eff", metadata={"effects": ["read_only"]})
    cand_manifest = _make_manifest(
        "cand.eff",
        steps=[
            DagNode(id="normalize", kind="det", ref="fn:normalize", params={"effects": [escalated]}),
            DagNode(id="tag", kind="det", ref="fn:tag", depends_on=["normalize"]),
        ],
        metadata={"effects": ["read_only", escalated]},
    )

    manifest_report = benchmark_recombination(
        base,
        cand_manifest,
        CORPUS,
        base_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        candidate_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        max_latency_ratio=None,
    )
    assert "effect_escalation" in manifest_report.regression_flags
    assert manifest_report.effects.effect_safe is False
    assert manifest_report.passed is False
    assert manifest_report.quality_score < 100.0
    _assert_score_invariants(manifest_report)

    override_report = benchmark_recombination(
        base,
        base,
        CORPUS,
        base_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        candidate_callables={"fn:normalize": _strip_lower, "fn:tag": _tag_value},
        base_effects=("read_only",),
        candidate_effects=("read_only", escalated),
        max_latency_ratio=None,
    )
    assert "effect_escalation" in override_report.regression_flags
    assert override_report.effects.effect_safe is False
    assert override_report.passed is False
    assert override_report.quality_score < 100.0
    _assert_score_invariants(override_report)


def test_regression_step_count_increase() -> None:
    base = _make_manifest(
        "base.steps",
        steps=[DagNode(id="normalize", kind="det", ref="fn:normalize")],
    )
    candidate = _make_manifest(
        "cand.steps",
        steps=[
            DagNode(id="normalize", kind="det", ref="fn:normalize"),
            DagNode(id="identity", kind="det", ref="fn:identity", depends_on=["normalize"]),
        ],
    )

    report = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_callables={"fn:normalize": _strip_lower},
        candidate_callables={"fn:normalize": _strip_lower, "fn:identity": lambda x: x},
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )

    assert "step_count_increase" in report.regression_flags
    assert report.steps.step_count_delta > 0
    assert report.passed is False
    assert report.quality_score < 100.0
    _assert_score_invariants(report)


def test_regression_latency_regression() -> None:
    def _slow_strip(payload: Any) -> str:
        time.sleep(0.01)
        return _strip_lower(payload)

    base = recombine(
        [Invoke("local", fn=_strip_lower)],
        mode="pipe",
        composite_id="base.lat",
        metadata={"effects": ["read_only"]},
    )
    candidate = recombine(
        [Invoke("local", fn=_slow_strip)],
        mode="pipe",
        composite_id="cand.lat",
        metadata={"effects": ["read_only"]},
    )

    assert DEFAULT_MAX_LATENCY_RATIO > 1.0
    report = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=1.5,
    )

    assert "latency_regression" in report.regression_flags
    assert report.passed is False
    assert report.quality_score < 100.0
    _assert_score_invariants(report)


def test_deterministic_serialization_and_timing_payload() -> None:
    base = recombine(
        [Invoke("local", fn=_strip_lower)],
        mode="pipe",
        composite_id="base.det",
        metadata={"effects": ["read_only"]},
    )
    candidate = recombine(
        [Invoke("local", fn=_strip_lower)],
        mode="pipe",
        composite_id="cand.det",
        metadata={"effects": ["read_only"]},
    )

    report_a = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )
    report_b = benchmark_recombination(
        base,
        candidate,
        CORPUS,
        base_effects=("read_only",),
        candidate_effects=("read_only",),
        max_latency_ratio=None,
    )

    assert report_a.canonical_digest == report_b.canonical_digest
    json_a = format_benchmark_report_json(report_a, include_timing=False)
    json_b = format_benchmark_report_json(report_b, include_timing=False)
    assert json_a == json_b
    assert "timing_ms" not in json.loads(json_a)

    timed_json = format_benchmark_report_json(report_a, include_timing=True)
    timed_payload = json.loads(timed_json)
    assert "timing_ms" in timed_payload
    assert EXPECTED_TIMING_KEYS.issubset(timed_payload["timing_ms"].keys())
