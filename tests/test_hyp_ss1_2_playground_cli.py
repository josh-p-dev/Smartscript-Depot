"""Tests for HYP-SS1-2 (#414) — Live Isolated Pack Playground CLI."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.playground_cli import SCHEMA_VERSION, main, run_playground
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    load_secret_key,
    rotate_signing_epoch,
)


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


def test_playground_direct_and_subcommand_json_and_plain(tmp_path: Path, capsys: Any) -> None:
    pack_path = _write_pack(tmp_path, "hello_pack")

    rc_json = main(["playground", str(pack_path), "--offline", "--input", "greeting=hi", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["pack"] == "test/hello_pack"
    assert payload["status"] == "ok"
    assert payload["sandbox_cleaned"] is True
    assert payload["isolation"]["isolated"] is True
    assert payload["pqc_trust"]["status"] == "unsigned"
    assert payload["elapsed_ms"] >= 0.0
    assert len(payload["receipt_sha384"]) == 96
    assert payload["timestamp_utc"].endswith("Z")

    rc_plain = main([str(pack_path), "--offline", "--inputs-json", '{"count": 2}'])
    assert rc_plain == 0
    out_plain = capsys.readouterr().out
    assert "Playground: test/hello_pack (ok)" in out_plain
    assert "Sandbox cleaned: True" in out_plain
    assert "Receipt SHA-384:" in out_plain
    assert "ETA" not in out_plain


def test_playground_depot_uri_with_registry_root(tmp_path: Path) -> None:
    ns_dir = tmp_path / "custom_ns"
    ns_dir.mkdir()
    _write_pack(ns_dir, "uri_pack")

    rc, receipt = run_playground(
        "depot://demo/uri_pack",
        registry_roots=[f"demo={ns_dir}"],
        offline=True,
    )
    assert rc == 0
    assert receipt["pack"] == "test/uri_pack"
    assert receipt["status"] == "ok"
    assert receipt["sandbox_cleaned"] is True


def test_playground_airlock_rejects_traversal_and_bad_suffix(tmp_path: Path) -> None:
    rc_trav, rec_trav = run_playground("../escape.smartscript.json", offline=True)
    assert rc_trav == 1
    assert rec_trav["status"] == "blocked"
    assert rec_trav["sandbox_cleaned"] is True
    assert "ENTRY_POINT_AIRLOCK" in rec_trav["error"]

    bad_file = tmp_path / "evil.txt"
    bad_file.write_text("not json", encoding="utf-8")
    rc_suf, rec_suf = run_playground(str(bad_file), offline=True)
    assert rc_suf == 1
    assert rec_suf["status"] == "blocked"
    assert rec_suf["sandbox_cleaned"] is True
    assert "ENTRY_POINT_AIRLOCK" in rec_suf["error"]


def test_playground_fail_closed_fs_write_and_allow_write(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "writer_pack", effects=["fs_write"])

    rc_blocked, rec_blocked = run_playground(str(pack_path), offline=True, allow_write=False)
    assert rc_blocked == 1
    assert rec_blocked["status"] == "blocked"
    assert rec_blocked["isolation"]["isolated"] is False
    assert rec_blocked["sandbox_cleaned"] is True
    assert rec_blocked["outputs"] == {}

    rc_allowed, rec_allowed = run_playground(str(pack_path), offline=True, allow_write=True)
    assert rc_allowed == 0
    assert rec_allowed["status"] == "ok"
    assert rec_allowed["isolation"]["isolated"] is True
    assert rec_allowed["sandbox_cleaned"] is True


def test_playground_fail_closed_network_and_process(tmp_path: Path) -> None:
    net_pack = _write_pack(tmp_path, "net_pack", effects=["net"])
    rc_net, rec_net = run_playground(str(net_pack), offline=True)
    assert rc_net == 1
    assert rec_net["status"] == "blocked"
    assert rec_net["isolation"]["isolated"] is False
    assert rec_net["sandbox_cleaned"] is True

    proc_pack = _write_pack(tmp_path, "proc_pack", effects=["process"])
    rc_proc, rec_proc = run_playground(str(proc_pack), offline=True)
    assert rc_proc == 1
    assert rec_proc["status"] == "blocked"
    assert rec_proc["sandbox_cleaned"] is True


def test_playground_keep_sandbox_and_receipt_out(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "keep_pack")
    receipt_file = tmp_path / "out" / "receipt.json"

    rc, receipt = run_playground(
        str(pack_path),
        offline=True,
        keep_sandbox=True,
        receipt_out=receipt_file,
    )
    assert rc == 0
    assert receipt["sandbox_cleaned"] is False
    assert receipt["sandbox_kept"] is True
    sandbox_dir = Path(receipt["sandbox_dir"])
    assert sandbox_dir.is_dir()
    shutil.rmtree(sandbox_dir)

    assert receipt_file.is_file()
    written = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert written["receipt_sha384"] == receipt["receipt_sha384"]
    assert written["pack"] == "test/keep_pack"


def test_playground_pqc_envelope_verified_and_unverified(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, "signed_pack")
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    rotate_signing_epoch(trust_dir, key_id="playground-key-1")
    secret_key, _key_id, _alg = load_secret_key(trust_dir / "playground-key-1.sk.json")
    envelope = sign_pack_envelope(
        pack_path.read_bytes(),
        secret_key=secret_key,
        key_id="playground-key-1",
    )
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sidecar.write_text(json.dumps(envelope.to_dict(), indent=2), encoding="utf-8")

    # Without trust store: signed_unverified
    rc_unv, rec_unv = run_playground(str(pack_path), offline=True)
    assert rc_unv == 0
    assert rec_unv["pqc_trust"]["status"] == "signed_unverified"
    assert rec_unv["pqc_trust"]["signed"] is True
    assert rec_unv["pqc_trust"]["verified"] is False

    # With trust store: verified
    rc_ver, rec_ver = run_playground(str(pack_path), offline=True, trust_store_dir=trust_dir)
    assert rc_ver == 0
    assert rec_ver["pqc_trust"]["status"] == "verified"
    assert rec_ver["pqc_trust"]["verified"] is True
    assert rec_ver["pqc_trust"]["key_id"] == "playground-key-1"
