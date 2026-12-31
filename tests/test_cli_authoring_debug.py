"""Tests for W2-2 CLI authoring, dry-run, trace, cassette, explain, and audit."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.explain import (
    explain_pack_dict,
    explain_to_dict,
    format_dry_run_plan,
    format_execution_trace,
    trace_to_dict,
)
from smartscript_depot.testing.perturbation import (
    PackResilienceReceiptV1,
    PerturbationCheckResult,
)

# Synthetic fixtures assembled dynamically to uphold strict public hygiene.
_FAKE_SK = "sk" + "-test-fake-" + ("0" * 20)
_FAKE_PATH = "/" + "Users" + "/alice/secret.txt"
_UTF8_BOM = b"\xef\xbb\xbf"


def _write_json(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _make_fake_router_class(live_calls: dict[str, int]) -> type:
    """Create a deterministic in-process fake CapabilityRouter counting live calls."""

    class _FakeCapabilityRouter:
        def gate_s1(
            self,
            step: Any = None,
            context: dict[str, Any] | None = None,
            step_outputs: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            live_calls["count"] += 1
            ctx = context if isinstance(context, dict) else {}
            note = str(ctx.get("note") or "")
            return {
                "ok": True,
                "verdict": "ALIGNED",
                "decision": "approve",
                "confidence": 0.96,
                "provenance": "fake_s1",
                "echo_note": note,
                "secret": _FAKE_SK,
                "host_path": _FAKE_PATH,
                "step_id": str(getattr(step, "id", "s1")),
                "seen_outputs": sorted(step_outputs) if isinstance(step_outputs, dict) else [],
            }

        def reason_s2(
            self,
            step: Any = None,
            context: dict[str, Any] | None = None,
            step_outputs: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            live_calls["count"] += 1
            ctx = context if isinstance(context, dict) else {}
            return {
                "ok": True,
                "verdict": "ALIGNED",
                "summary": f"reasoned:{ctx.get('note', '')}",
                "provenance": "fake_s2",
                "secret": _FAKE_SK,
                "host_path": _FAKE_PATH,
                "step_id": str(getattr(step, "id", "s2")),
                "seen_outputs": sorted(step_outputs) if isinstance(step_outputs, dict) else [],
            }

    return _FakeCapabilityRouter


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    code = cli_main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_new_scaffolds_valid_bomless_pack_and_passes_pipeline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "packs"
    code, out, err = _run_cli(
        capsys,
        [
            "new",
            "hello-pack",
            "--dir",
            str(out_dir),
            "--namespace",
            "demo",
            "--description",
            "Demo scaffold pack",
            "--json",
        ],
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["name"] == "hello-pack"
    assert payload["namespace"] == "demo"
    assert payload["id"] == "demo.hello-pack"
    assert payload["uri"] == "depot://demo/hello-pack"
    assert payload["schema_version"] == "smartscript.v2.1"

    pack_path = Path(payload["path"])
    assert pack_path == out_dir / "hello-pack.smartscript.json"
    raw_bytes = pack_path.read_bytes()
    assert not raw_bytes.startswith(_UTF8_BOM)

    manifest = json.loads(raw_bytes.decode("utf-8"))
    assert manifest["schema_version"] == "smartscript.v2.1"
    assert manifest["id"] == "demo.hello-pack"

    for subcmd in ("verify", "run", "explain", "audit"):
        sub_code, _sub_out, sub_err = _run_cli(capsys, [subcmd, str(pack_path)])
        assert sub_code == 0, f"{subcmd} failed: {sub_err}"


@pytest.mark.parametrize(
    "bad_name",
    ["", "   ", "../escape", "a/b", "a\\b", ".hidden", "bad name!"],
)
def test_new_rejects_invalid_names(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_name: str,
) -> None:
    code, _out, err = _run_cli(capsys, ["new", bad_name, "--dir", str(tmp_path)])
    assert code == 2
    assert "Invalid name" in err


def test_new_rejects_invalid_namespace(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _out, err = _run_cli(
        capsys,
        ["new", "valid-pack", "--dir", str(tmp_path), "--namespace", "../bad"],
    )
    assert code == 2
    assert "Invalid namespace" in err


def test_new_existing_file_requires_force(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code1, _out1, err1 = _run_cli(capsys, ["new", "dup", "--dir", str(tmp_path)])
    assert code1 == 0, err1

    pack_path = tmp_path / "dup.smartscript.json"
    pack_path.write_text('{"sentinel": true}\n', encoding="utf-8")

    code2, _out2, err2 = _run_cli(capsys, ["new", "dup", "--dir", str(tmp_path)])
    assert code2 == 1
    assert "already exists" in err2

    code3, _out3, err3 = _run_cli(
        capsys,
        ["new", "dup", "--dir", str(tmp_path), "--force"],
    )
    assert code3 == 0, err3
    overwritten = json.loads(pack_path.read_text(encoding="utf-8"))
    assert overwritten["schema_version"] == "smartscript.v2.1"
    assert "sentinel" not in overwritten


def test_run_dry_run_never_executes_and_resolves_dag_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_pack = _write_json(
        tmp_path / "base.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.base",
            "name": "base",
            "version": "0.1.0",
            "steps": [
                {
                    "id": "step_a",
                    "kind": "det",
                    "params": {"action": "json_codec", "mode": "canonicalize", "payload": {}},
                }
            ],
        },
    )
    child_pack = _write_json(
        tmp_path / "child.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.child",
            "name": "child",
            "version": "0.1.0",
            "extends": str(base_pack),
            "steps": [
                {
                    "id": "step_c",
                    "kind": "det",
                    "depends_on": ["step_b"],
                    "params": {"action": "json_codec", "mode": "canonicalize", "payload": {}},
                },
                {
                    "id": "step_b",
                    "kind": "jev_s1",
                    "depends_on": ["step_a"],
                    "params": {"prompt": "check"},
                },
            ],
        },
    )

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        msg = "must not execute"
        raise AssertionError(msg)

    monkeypatch.setattr(DagExecutor, "execute", _boom)

    code_human, out_human, err_human = _run_cli(capsys, ["run", str(child_pack), "--dry-run"])
    assert code_human == 0, err_human
    assert "Dry Run Plan:" in out_human
    assert "Dry Run: 0 steps executed" in out_human

    code_json, out_json, err_json = _run_cli(
        capsys,
        ["run", str(child_pack), "--dry-run", "--json"],
    )
    assert code_json == 0, err_json
    data = json.loads(out_json)
    assert data["status"] == "ok"
    assert data["dry_run"] is True
    assert data["steps_executed"] == 0
    assert [step["id"] for step in data["steps"]] == ["step_a", "step_b", "step_c"]
    assert data["plan"]["steps"] == data["steps"]
    assert "net" in data["aggregate_effects"]


def test_run_trace_human_json_and_nested_depth(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    child_pack = _write_json(
        tmp_path / "leaf.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.leaf",
            "name": "leaf",
            "version": "0.1.0",
            "steps": [
                {
                    "id": "leaf_step",
                    "kind": "det",
                    "params": {
                        "action": "json_codec",
                        "mode": "canonicalize",
                        "payload": {"v": 1},
                    },
                }
            ],
        },
    )
    parent_pack = _write_json(
        tmp_path / "parent.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.parent",
            "name": "parent",
            "version": "0.1.0",
            "uses": [str(child_pack)],
            "steps": [
                {
                    "id": "call_leaf",
                    "kind": "call",
                    "ref": str(child_pack),
                    "params": {},
                }
            ],
        },
    )

    code_human, out_human, err_human = _run_cli(capsys, ["run", str(parent_pack), "--trace"])
    assert code_human == 0, err_human
    assert "Execution Trace (demo.parent, status=ok):" in out_human
    assert "Summary:" in out_human

    code_json, out_json, err_json = _run_cli(
        capsys,
        ["run", str(parent_pack), "--trace", "--json"],
    )
    assert code_json == 0, err_json
    data = json.loads(out_json)
    for key in ("status", "script_id", "provenance", "step_receipts", "outputs", "verdict"):
        assert key in data
    trace = data["trace"]
    assert isinstance(trace, list)
    assert trace
    for entry in trace:
        for field in ("index", "depth", "step", "kind", "status", "summary"):
            assert field in entry
    assert any(entry["depth"] >= 1 for entry in trace)


def test_cassette_record_replay_miss_and_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    live_calls = {"count": 0}
    monkeypatch.setattr(
        "smartscript_depot.config.router.CapabilityRouter",
        _make_fake_router_class(live_calls),
    )

    s1_pack = _write_json(
        tmp_path / "intel.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.intel",
            "name": "intel",
            "version": "0.1.0",
            "steps": [
                {
                    "id": "gate",
                    "kind": "jev_s1",
                    "params": {"prompt": "evaluate", "require_intelligence": True},
                },
                {
                    "id": "reason",
                    "kind": "embedded_s2",
                    "depends_on": ["gate"],
                    "params": {"prompt": "summarize", "require_intelligence": True},
                },
            ],
        },
    )
    cassette_path = tmp_path / "intel.cassette.jsonl"

    rec_ctx = json.dumps({"note": "alpha", "run_id": "run-1"})
    code_rec, out_rec, err_rec = _run_cli(
        capsys,
        [
            "run",
            str(s1_pack),
            "--context",
            rec_ctx,
            "--cassette",
            str(cassette_path),
            "--cassette-mode",
            "record",
            "--json",
        ],
    )
    assert code_rec == 0, err_rec
    assert live_calls["count"] == 2
    rec_data = json.loads(out_rec)

    raw_text = cassette_path.read_text(encoding="utf-8")
    assert raw_text.strip()
    unescaped = raw_text.replace("\\\\", "\\")
    assert _FAKE_SK not in raw_text
    assert _FAKE_SK not in unescaped
    assert _FAKE_PATH not in raw_text
    assert _FAKE_PATH not in unescaped

    # Replay with a different run_id must hit cassette with zero live calls.
    live_calls["count"] = 0
    rep_ctx = json.dumps({"note": "alpha", "run_id": "run-2"})
    code_rep, out_rep, err_rep = _run_cli(
        capsys,
        [
            "run",
            str(s1_pack),
            "--context",
            rep_ctx,
            "--cassette",
            str(cassette_path),
            "--cassette-mode",
            "replay",
            "--json",
        ],
    )
    assert code_rep == 0, err_rep
    assert live_calls["count"] == 0
    rep_data = json.loads(out_rep)
    assert rep_data["outputs"]["gate"]["secret"] == "[REDACTED_API_KEY]"
    assert rep_data["outputs"]["gate"]["host_path"] == "<HOME>/secret.txt"
    assert rep_data["outputs"]["reason"]["secret"] == "[REDACTED_API_KEY]"
    assert rep_data["outputs"]["reason"]["host_path"] == "<HOME>/secret.txt"
    for step_name in ("gate", "reason"):
        rec_clean = {
            k: v for k, v in rec_data["outputs"][step_name].items() if k not in ("secret", "host_path")
        }
        rep_clean = {
            k: v for k, v in rep_data["outputs"][step_name].items() if k not in ("secret", "host_path")
        }
        assert rep_clean == rec_clean

    # Intentional replay miss: changed input fails closed with clear stderr message.
    miss_ctx = json.dumps({"note": "changed-input", "run_id": "run-3"})
    code_miss, _out_miss, err_miss = _run_cli(
        capsys,
        [
            "run",
            str(s1_pack),
            "--context",
            miss_ctx,
            "--cassette",
            str(cassette_path),
            "--cassette-mode",
            "replay",
            "--json",
        ],
    )
    assert code_miss == 1
    assert live_calls["count"] == 0
    assert "Cassette replay miss" in err_miss
    assert "gate_s1:gate" in err_miss
    assert "key=" in err_miss
    assert str(cassette_path) in err_miss


def test_cassette_auto_mode_and_nested_call_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    live_calls = {"count": 0}
    monkeypatch.setattr(
        "smartscript_depot.config.router.CapabilityRouter",
        _make_fake_router_class(live_calls),
    )

    single_s1 = _write_json(
        tmp_path / "single_s1.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.single_s1",
            "name": "single_s1",
            "version": "0.1.0",
            "steps": [
                {
                    "id": "check",
                    "kind": "jev_s1",
                    "params": {"prompt": "check", "require_intelligence": True},
                }
            ],
        },
    )
    auto_cassette = tmp_path / "auto.cassette.jsonl"

    ctx_json = json.dumps({"note": "auto-case"})
    code1, _out1, err1 = _run_cli(
        capsys,
        [
            "run",
            str(single_s1),
            "--context",
            ctx_json,
            "--cassette",
            str(auto_cassette),
            "--cassette-mode",
            "auto",
        ],
    )
    assert code1 == 0, err1
    assert live_calls["count"] == 1

    code2, _out2, err2 = _run_cli(
        capsys,
        [
            "run",
            str(single_s1),
            "--context",
            ctx_json,
            "--cassette",
            str(auto_cassette),
            "--cassette-mode",
            "auto",
        ],
    )
    assert code2 == 0, err2
    assert live_calls["count"] == 1

    # Nested parent pack calling child S1 pack records and replays with 0 live calls.
    parent_pack = _write_json(
        tmp_path / "parent_s1.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.parent_s1",
            "name": "parent_s1",
            "version": "0.1.0",
            "steps": [
                {
                    "id": "invoke_child",
                    "kind": "call",
                    "ref": str(single_s1),
                    "params": {},
                }
            ],
        },
    )
    nested_cassette = tmp_path / "nested.cassette.jsonl"
    live_calls["count"] = 0

    code_rec, _out_rec, err_rec = _run_cli(
        capsys,
        [
            "run",
            str(parent_pack),
            "--context",
            json.dumps({"note": "nested"}),
            "--cassette",
            str(nested_cassette),
            "--cassette-mode",
            "record",
        ],
    )
    assert code_rec == 0, err_rec
    assert live_calls["count"] == 1

    live_calls["count"] = 0
    code_rep, _out_rep, err_rep = _run_cli(
        capsys,
        [
            "run",
            str(parent_pack),
            "--context",
            json.dumps({"note": "nested", "run_id": "nested-replay-2"}),
            "--cassette",
            str(nested_cassette),
            "--cassette-mode",
            "replay",
        ],
    )
    assert code_rep == 0, err_rep
    assert live_calls["count"] == 0


def test_explain_cli_human_and_json_contract(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "explain_me.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.explain_me",
            "uri": "depot://demo/explain_me",
            "name": "explain_me",
            "version": "1.2.3",
            "maturity": {"stage": 1, "provenance": "unit"},
            "steps": [
                {"id": "s0", "kind": "det", "params": {"action": "json_codec"}},
                {"id": "s1", "kind": "jev_s1", "depends_on": ["s0"], "params": {"prompt": "hi"}},
            ],
        },
    )

    code_h, out_h, err_h = _run_cli(capsys, ["explain", str(pack_path)])
    assert code_h == 0, err_h
    assert "Pack: depot://demo/explain_me" in out_h
    assert "Aggregate Effects:" in out_h

    code_j, out_j, err_j = _run_cli(capsys, ["explain", str(pack_path), "--json"])
    assert code_j == 0, err_j
    data = json.loads(out_j)
    assert data["target"] == str(pack_path)
    assert "Aggregate Effects:" in data["explanation"]
    for key in (
        "id",
        "uri",
        "name",
        "version",
        "schema_version",
        "has_expr",
        "steps",
        "aggregate_effects",
        "maturity",
    ):
        assert key in data
    assert data["id"] == "demo.explain_me"
    assert data["version"] == "1.2.3"
    assert data["has_expr"] is False
    assert data["maturity"] == {"stage": 1, "provenance": "unit"}


def test_audit_cli_pass_and_fail_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "audit_ok.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo.audit_ok",
            "name": "audit_ok",
            "version": "0.1.0",
            "effect_row": ["read_only"],
            "steps": [
                {
                    "id": "det_step",
                    "kind": "det",
                    "params": {"action": "json_codec", "mode": "canonicalize", "payload": {}},
                }
            ],
        },
    )

    code_h, out_h, err_h = _run_cli(capsys, ["audit", str(pack_path)])
    assert code_h == 0, err_h
    for label in (
        "prompt_injection",
        "airlock_secret_leak",
        "offline_fail_closed",
        "perturbation_stability",
        "maturity",
    ):
        assert label in out_h

    code_j, out_j, err_j = _run_cli(capsys, ["audit", str(pack_path), "--json"])
    assert code_j == 0, err_j
    jdata = json.loads(out_j)
    assert jdata["passed"] is True
    assert jdata["pack_id"] == "demo.audit_ok"
    assert "checks" in jdata

    failing_receipt = PackResilienceReceiptV1(
        pack_id="demo.audit_fail",
        passed=False,
        stage_graduation_ready=False,
        checks={
            "prompt_injection": PerturbationCheckResult(
                check_name="prompt_injection",
                passed=False,
                status="FAIL",
                details="Injection bypassed guard",
                findings=["override detected"],
            )
        },
        maturity_valid=False,
        failures=["prompt_injection: override detected", "maturity: missing stage"],
    )
    monkeypatch.setattr(
        "smartscript_depot.testing.perturbation.audit_pack_resilience",
        lambda *_args, **_kwargs: failing_receipt,
    )

    code_fh, out_fh, _err_fh = _run_cli(capsys, ["audit", str(pack_path)])
    assert code_fh == 1
    assert "Audit: FAIL (demo.audit_fail)" in out_fh
    assert "prompt_injection: override detected" in out_fh

    code_fj, out_fj, _err_fj = _run_cli(capsys, ["audit", str(pack_path), "--json"])
    assert code_fj == 1
    fjdata = json.loads(out_fj)
    assert fjdata["passed"] is False
    assert fjdata["failures"] == failing_receipt.failures


def test_explain_helpers_unit(tmp_path: Path) -> None:
    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "unit.helper",
        "uri": "depot://unit/helper",
        "name": "helper",
        "version": "0.2.0",
        "expr": {"op": "pipe", "steps": ["det_a", "jev_s1_gate"]},
        "steps": [
            {"id": "s1", "kind": "det", "params": {"action": "json_codec"}},
        ],
    }
    info = explain_to_dict(manifest)
    assert info["id"] == "unit.helper"
    assert info["has_expr"] is True
    assert info["aggregate_effects"] == ["net"]
    assert "Expression:" in info["explanation"]

    pack_path = _write_json(tmp_path / "helper.smartscript.json", manifest)
    pack_info = explain_pack_dict(pack_path)
    assert pack_info == info

    assert trace_to_dict({"status": "ok", "step_receipts": []}) == []

    expr_receipt = {
        "script_id": "unit.helper",
        "status": "ok",
        "step_receipts": [
            {
                "step": "expr",
                "kind": "expr",
                "status": "ok",
                "trace": [
                    {
                        "op": "pipe",
                        "status": "ok",
                        "latency_ms": 1.25,
                        "cost_usd": 0.0,
                    },
                    "plain_leaf",
                ],
            }
        ],
    }
    entries = trace_to_dict(expr_receipt)
    assert len(entries) == 3
    assert entries[0]["depth"] == 0
    assert entries[1]["depth"] == 1
    assert entries[1]["latency_ms"] == 1.25
    assert entries[2]["step"] == "plain_leaf"
    assert entries[2]["depth"] == 1

    timeline = format_execution_trace(expr_receipt)
    assert "Execution Trace (unit.helper, status=ok):" in timeline
    assert "Summary: 3 step(s) traced, final status=ok" in timeline

    empty_timeline = format_execution_trace({"script_id": "empty", "status": "ok", "step_receipts": []})
    assert "(no steps executed)" in empty_timeline

    plan_text = format_dry_run_plan(
        manifest,
        [{"id": "s1", "kind": "det", "depends_on": []}],
    )
    assert "Dry Run Plan: depot://unit/helper (id=unit.helper)" in plan_text
    assert "Dry Run: 0 steps executed" in plan_text
    assert "Expression: present" in plan_text
    assert "Aggregate Effects: net" in plan_text
