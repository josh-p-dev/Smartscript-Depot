"""Behavioral and facade-parity tests for the SING-26B explain.py split."""

from __future__ import annotations

from smartscript_depot import _explain_trace, explain
from smartscript_depot.explain import (
    build_dry_run_plan,
    explain_dict,
    explain_pack,
    explain_pack_dict,
    explain_to_dict,
    extract_input_requirements,
    format_dry_run_plan,
    format_execution_trace,
    format_rich_dry_run_plan,
    infer_effects,
    trace_to_dict,
)


class _DummyReceipt:
    def __init__(self, payload: dict[str, object]) -> None:
        self._payload = payload

    def to_dict(self) -> dict[str, object]:
        return self._payload


def test_facade_reexports_share_identity_with_explain_trace() -> None:
    """Symbols moved into _explain_trace remain identical objects on explain."""
    for name in (
        "build_dry_run_plan",
        "extract_input_requirements",
        "format_dry_run_plan",
        "format_execution_trace",
        "format_rich_dry_run_plan",
        "trace_to_dict",
    ):
        assert getattr(explain, name) is getattr(_explain_trace, name)


def test_explain_dict_and_to_dict_preserve_tree_and_effect_aggregation() -> None:
    """Expression trees aggregate child effects and stay aligned with explain_to_dict."""
    manifest = {
        "id": "demo.split_check",
        "uri": "depot://demo/split_check",
        "name": "Split Check",
        "version": "1.2.3",
        "schema_version": "smartscript.v2",
        "maturity": {"stage": "verified", "provenance": "local"},
        "expr": {
            "op": "pipe",
            "steps": [
                {"op": "ref", "ref": "depot://tools/http_fetch"},
                {"op": "fence", "guard": "strict", "body": {"op": "ref", "ref": "depot://tools/write_file"}},
            ],
        },
        "steps": [
            {"id": "s1", "kind": "shell", "depends_on": []},
        ],
    }

    text = explain_dict(manifest)
    structured = explain_to_dict(manifest)

    assert structured["explanation"] == text
    assert structured["aggregate_effects"] == ["fs_write", "net", "process"]
    assert "Pack: depot://demo/split_check" in text
    assert "Fence (guard=strict)" in text
    assert "Aggregate Effects: fs_write, net, process" in text
    assert structured["has_expr"] is True
    assert structured["steps"][0]["effects"] == ["process"]


def test_explain_pack_and_pack_dict_agree_on_bundled_pack() -> None:
    """Bundled pack resolution works seamlessly through the facade."""
    uri = "depot://bases/3gear-core"
    text = explain_pack(uri)
    structured = explain_pack_dict(uri)

    assert structured["explanation"] == text
    assert structured["uri"] == uri
    assert "Pack: depot://bases/3gear-core" in text


def test_trace_flattening_handles_nested_receipts_and_expr_traces() -> None:
    """trace_to_dict and format_execution_trace flatten nested sub-receipts and expr traces."""
    receipt = _DummyReceipt(
        {
            "script_id": "demo.run",
            "status": "ok",
            "step_receipts": [
                {
                    "id": "outer",
                    "kind": "pipe",
                    "status": "ok",
                    "ref": "depot://demo/outer",
                    "latency_ms": 12.5,
                    "cost_usd": 0.0,
                    "sub_receipt": {
                        "step_receipts": [
                            {
                                "id": "inner",
                                "kind": "jev_s1",
                                "status": "ok",
                                "output": {
                                    "verdict": {"verdict": "PASS"},
                                    "provenance": "s1",
                                    "latency_ms": 4,
                                },
                            },
                        ]
                    },
                    "trace": [
                        {"op": "ref", "uri": "depot://tools/check", "status": "ok", "latency_ms": 1.5},
                        "raw_leaf_step",
                    ],
                },
                "non_dict_step",
            ],
        }
    )

    entries = trace_to_dict(receipt)
    assert len(entries) == 5
    assert [e["index"] for e in entries] == [1, 2, 3, 4, 5]
    assert [e["depth"] for e in entries] == [0, 1, 1, 1, 0]
    assert entries[0]["latency_ms"] == 12.5
    assert entries[1]["provenance"] == "s1"
    assert "verdict=PASS" in entries[1]["summary"]
    assert entries[2]["step"] == "ref"
    assert entries[3]["step"] == "raw_leaf_step"
    assert entries[4]["step"] == "non_dict_step"

    rendered = format_execution_trace(receipt)
    assert "Execution Trace (demo.run, status=ok):" in rendered
    assert "1. outer (pipe): ok, ref=depot://demo/outer" in rendered
    assert "  2. inner (jev_s1): ok, verdict=PASS" in rendered
    assert "Summary: 5 step(s) traced, final status=ok" in rendered


def test_trace_handles_empty_or_non_mapping_receipt() -> None:
    """Empty or invalid receipts degrade gracefully without crashing."""
    assert trace_to_dict({}) == []
    assert trace_to_dict(None) == []
    rendered = format_execution_trace({"script_id": "empty", "status": "noop"})
    assert "(no steps executed)" in rendered
    assert "Summary: 0 step(s) traced, final status=noop" in rendered


def test_dry_run_plan_and_input_inference_end_to_end() -> None:
    """Dry-run plan builders infer template inputs, aggregate effects, and format text."""
    manifest = {
        "id": "demo.plan",
        "uri": "depot://demo/plan",
        "version": "0.1.0",
        "uses": ["depot://bases/3gear-core"],
        "abilities": ["analyze", "analyze", "report"],
        "params": {"mode": "fast"},
        "steps": [
            {"id": "fetch", "kind": "http_get", "ref": "{{target_url}}"},
            {"id": "save", "kind": "file_write", "depends_on": ["fetch"], "path": "${input.out_path}"},
        ],
    }

    inputs = extract_input_requirements(manifest)
    assert inputs["source"] == "inferred"
    assert [i["name"] for i in inputs["required"]] == ["target_url", "out_path"]
    assert [i["name"] for i in inputs["optional"]] == ["mode"]

    plan = build_dry_run_plan(
        manifest,
        manifest["steps"],
        trust_summary={"status": "verified", "revoked": False},
        source_path="packs/demo/plan.json",
    )
    assert plan["dry_run"] is True
    assert plan["steps_executed"] == 0
    assert plan["capabilities"]["abilities"] == ["analyze", "report"]
    assert plan["capabilities"]["aggregate_effects"] == ["fs_write", "net"]
    assert plan["trust"]["status"] == "verified"

    rich = format_rich_dry_run_plan(plan)
    assert "Dry Run Plan: depot://demo/plan (id=demo.plan, version=0.1.0)" in rich
    assert "[required] target_url (any)" in rich
    assert "[optional] mode (str)" in rich
    assert "Aggregate Effects: fs_write, net" in rich

    plain = format_dry_run_plan(manifest, manifest["steps"])
    assert "Dry Run: 0 steps executed" in plain
    assert "1. fetch [http_get]" in plain
    assert "2. save [file_write]" in plain
    assert "Aggregate Effects: fs_write, net" in plain
    assert infer_effects({"kind": "file_write"}) == ("fs_write",)
