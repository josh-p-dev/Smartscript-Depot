"""Tests for SS-SING-33-3 (#566) — Playground --dry-run, --save-receipt & --compare-receipt."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from smartscript_depot.bridge import playground_cli
from smartscript_depot.bridge.playground_cli import main, run_playground
from smartscript_depot.core.executor import DagExecutor


def _write_pack(
    directory: Path,
    name: str,
    *,
    effects: list[str] | None = None,
    steps: list[dict[str, Any]] | None = None,
) -> Path:
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2",
        "id": f"test/{name}",
        "name": name,
        "version": "1.0.0",
        "effects": effects if effects is not None else ["read_only"],
        "steps": steps
        if steps is not None
        else [
            {
                "id": "step_a",
                "kind": "s0",
                "params": {"action": "echo"},
            }
        ],
    }
    path = directory / f"{name}.smartscript.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return path


def _playground_temp_dirs() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob("ssdepot_playground_*") if p.is_dir()}


def test_dry_run_skips_dag_executor_and_cleans_sandbox(tmp_path: Path, monkeypatch: Any) -> None:
    pack_path = _write_pack(tmp_path, "dryrun_pack")

    def _forbid_execute(*_args: Any, **_kwargs: Any) -> Any:
        msg = "DagExecutor.execute must not be called in --dry-run mode"
        raise AssertionError(msg)

    monkeypatch.setattr(DagExecutor, "execute", _forbid_execute)

    before = _playground_temp_dirs()
    rc, receipt = run_playground(str(pack_path), offline=True, dry_run=True)
    after = _playground_temp_dirs()

    assert rc == 0
    assert receipt["mode"] == "dry_run"
    assert receipt["executed"] is False
    assert receipt["steps_executed"] == 0
    assert receipt["status"] == "dry_run_ok"
    assert receipt["isolation"]["isolated"] is True
    assert receipt["sandbox_cleaned"] is True
    assert receipt["outputs"] == {}
    assert len(receipt["receipt_sha384"]) == 96
    assert receipt["receipt_digest_sha384"] == receipt["receipt_sha384"]
    assert after == before

    # Double-check playground_cli module alias wasn't left broken
    assert playground_cli.SCHEMA_VERSION == receipt["schema_version"]


def test_dry_run_blocks_disallowed_effects_and_cleans_sandbox(tmp_path: Path, monkeypatch: Any) -> None:
    pack_path = _write_pack(tmp_path, "blocked_dryrun", effects=["net"])

    def _forbid_execute(*_args: Any, **_kwargs: Any) -> Any:
        msg = "DagExecutor.execute must not be called for blocked pack"
        raise AssertionError(msg)

    monkeypatch.setattr(DagExecutor, "execute", _forbid_execute)

    before = _playground_temp_dirs()
    rc, receipt = run_playground(str(pack_path), offline=True, dry_run=True)
    after = _playground_temp_dirs()

    assert rc == 1
    assert receipt["mode"] == "dry_run"
    assert receipt["executed"] is False
    assert receipt["steps_executed"] == 0
    assert receipt["status"] == "blocked"
    assert receipt["isolation"]["isolated"] is False
    assert receipt["sandbox_cleaned"] is True
    assert "Disallowed declared effects" in receipt["error"]
    assert after == before


def test_save_receipt_and_receipt_out_atomic_dual_digest(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "save_pack")
    saved_path = tmp_path / "nested" / "saved_receipt.json"
    legacy_path = tmp_path / "nested" / "legacy_receipt.json"

    rc, receipt = run_playground(
        str(pack_path),
        offline=True,
        save_receipt=saved_path,
        receipt_out=legacy_path,
    )

    assert rc == 0
    assert receipt["mode"] == "live"
    assert receipt["executed"] is True
    assert receipt["steps_executed"] == 1
    assert saved_path.is_file()
    assert legacy_path.is_file()
    assert not list(saved_path.parent.glob("*.tmp"))

    saved = json.loads(saved_path.read_text(encoding="utf-8"))
    legacy = json.loads(legacy_path.read_text(encoding="utf-8"))
    assert len(saved["receipt_digest_sha384"]) == 96
    assert saved["receipt_sha384"] == saved["receipt_digest_sha384"]
    assert legacy["receipt_digest_sha384"] == saved["receipt_digest_sha384"]
    assert saved["saved_receipt"] == str(saved_path)


def test_compare_receipt_exact_parity_live_and_dry_run(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "parity_pack")
    live_receipt = tmp_path / "live.json"
    dry_receipt = tmp_path / "dry.json"

    rc1, rec1 = run_playground(str(pack_path), offline=True, inputs=["greeting=hi"], save_receipt=live_receipt)
    assert rc1 == 0

    rc2, rec2 = run_playground(str(pack_path), offline=True, inputs=["greeting=hi"], compare_receipt=live_receipt)
    assert rc2 == 0
    assert rec2["receipt_digest_sha384"] == rec1["receipt_digest_sha384"]
    cmp_live = rec2["comparison"]
    assert cmp_live["parity"] is True
    assert cmp_live["status_match"] is True
    assert cmp_live["digest_match"] is True
    assert cmp_live["prior_status"] == "ok"
    assert cmp_live["current_status"] == "ok"
    assert cmp_live["error"] == ""

    rc3, rec3 = run_playground(str(pack_path), offline=True, dry_run=True, save_receipt=dry_receipt)
    assert rc3 == 0
    rc4, rec4 = run_playground(str(pack_path), offline=True, dry_run=True, compare_receipt=dry_receipt)
    assert rc4 == 0
    assert rec4["receipt_digest_sha384"] == rec3["receipt_digest_sha384"]
    assert rec4["comparison"]["parity"] is True


def test_compare_receipt_detects_drift(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "drift_pack")
    prior_path = tmp_path / "prior.json"

    rc1, _rec1 = run_playground(str(pack_path), offline=True, inputs=["greeting=hi"], save_receipt=prior_path)
    assert rc1 == 0

    # Input/output drift in live mode
    rc_out, rec_out = run_playground(str(pack_path), offline=True, inputs=["other=val"], compare_receipt=prior_path)
    assert rc_out == 1
    assert rec_out["status"] == "ok"
    assert rec_out["comparison"]["parity"] is False
    assert rec_out["comparison"]["status_match"] is True
    assert rec_out["comparison"]["digest_match"] is False
    assert rec_out["comparison"]["error"] == ""

    # Mode/status drift (dry_run vs saved live receipt)
    rc_mode, rec_mode = run_playground(str(pack_path), offline=True, dry_run=True, compare_receipt=prior_path)
    assert rc_mode == 1
    assert rec_mode["comparison"]["parity"] is False
    assert rec_mode["comparison"]["status_match"] is False
    assert rec_mode["comparison"]["digest_match"] is False


def test_compare_receipt_adversarial_tampered_and_missing(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "adv_pack")
    baseline = tmp_path / "baseline.json"
    rc_base, _rec_base = run_playground(str(pack_path), offline=True, save_receipt=baseline)
    assert rc_base == 0

    original = json.loads(baseline.read_text(encoding="utf-8"))

    # 1. Missing file
    before = _playground_temp_dirs()
    rc_miss, rec_miss = run_playground(str(pack_path), offline=True, compare_receipt=tmp_path / "missing.json")
    assert rc_miss == 1
    assert rec_miss["sandbox_cleaned"] is True
    assert rec_miss["comparison"]["parity"] is False
    assert "not found" in rec_miss["comparison"]["error"].lower()
    assert _playground_temp_dirs() == before

    # 2. Malformed JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    rc_bad, rec_bad = run_playground(str(pack_path), offline=True, compare_receipt=bad_json)
    assert rc_bad == 1
    assert rec_bad["sandbox_cleaned"] is True
    assert rec_bad["comparison"]["parity"] is False
    assert rec_bad["comparison"]["error"]
    assert _playground_temp_dirs() == before

    # 3. Mutated digest
    tampered_digest = dict(original)
    tampered_digest["receipt_digest_sha384"] = "0" * 96
    tampered_digest["receipt_sha384"] = "0" * 96
    td_path = tmp_path / "tampered_digest.json"
    td_path.write_text(json.dumps(tampered_digest), encoding="utf-8")
    rc_td, rec_td = run_playground(str(pack_path), offline=True, compare_receipt=td_path)
    assert rc_td == 1
    assert rec_td["sandbox_cleaned"] is True
    assert rec_td["comparison"]["parity"] is False
    assert "integrity" in rec_td["comparison"]["error"].lower()
    assert _playground_temp_dirs() == before

    # 4. Mutated core field (outputs) while keeping original digest
    tampered_core = dict(original)
    tampered_core["outputs"] = {"tampered": True}
    tc_path = tmp_path / "tampered_core.json"
    tc_path.write_text(json.dumps(tampered_core), encoding="utf-8")
    rc_tc, rec_tc = run_playground(str(pack_path), offline=True, compare_receipt=tc_path)
    assert rc_tc == 1
    assert rec_tc["sandbox_cleaned"] is True
    assert rec_tc["comparison"]["parity"] is False
    assert "integrity" in rec_tc["comparison"]["error"].lower()
    assert _playground_temp_dirs() == before

    # 5. Disagreeing receipt_digest_sha384 vs receipt_sha384
    split_digest = dict(original)
    split_digest["receipt_sha384"] = "a" * 96
    sd_path = tmp_path / "split_digest.json"
    sd_path.write_text(json.dumps(split_digest), encoding="utf-8")
    rc_sd, rec_sd = run_playground(str(pack_path), offline=True, compare_receipt=sd_path)
    assert rc_sd == 1
    assert rec_sd["sandbox_cleaned"] is True
    assert rec_sd["comparison"]["parity"] is False
    assert "disagree" in rec_sd["comparison"]["error"].lower()
    assert _playground_temp_dirs() == before

    # 6. Non-dict JSON
    arr_path = tmp_path / "array.json"
    arr_path.write_text("[]", encoding="utf-8")
    rc_arr, rec_arr = run_playground(str(pack_path), offline=True, compare_receipt=arr_path)
    assert rc_arr == 1
    assert rec_arr["sandbox_cleaned"] is True
    assert rec_arr["comparison"]["parity"] is False
    assert _playground_temp_dirs() == before


def test_cli_end_to_end_json_and_plain_summary(tmp_path: Path, capsys: Any) -> None:
    pack_path = _write_pack(tmp_path, "cli_pack")
    receipt_file = tmp_path / "cli_receipt.json"

    rc_save = main(
        [
            "playground",
            str(pack_path),
            "--offline",
            "--dry-run",
            "--save-receipt",
            str(receipt_file),
            "--json",
        ]
    )
    assert rc_save == 0
    saved_payload = json.loads(capsys.readouterr().out)
    assert saved_payload["mode"] == "dry_run"
    assert saved_payload["status"] == "dry_run_ok"
    assert saved_payload["saved_receipt"] == str(receipt_file)
    assert receipt_file.is_file()

    rc_cmp_ok = main(
        [
            str(pack_path),
            "--offline",
            "--dry-run",
            "--compare-receipt",
            str(receipt_file),
        ]
    )
    assert rc_cmp_ok == 0
    plain_ok = capsys.readouterr().out
    assert "Mode: dry_run" in plain_ok
    assert "Comparison: parity" in plain_ok

    rc_cmp_drift = main(
        [
            str(pack_path),
            "--offline",
            "--compare-receipt",
            str(receipt_file),
            "--json",
        ]
    )
    assert rc_cmp_drift == 1
    drift_payload = json.loads(capsys.readouterr().out)
    assert drift_payload["comparison"]["parity"] is False
    assert drift_payload["sandbox_cleaned"] is True
