"""Behavioral tests for the live PQC key-rotation and trust-store CLI (BH-SS2-2)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.trust_cli import (
    load_revocation_state,
    load_trust_store,
    main,
)
from smartscript_depot.security.key_rotation_ceremony import create_key_rotation_ceremony
from smartscript_depot.security.revocation_transparency_log import (
    build_consistency_proof,
    build_inclusion_proof,
    load_checkpoint_from_disk,
    verify_consistency_proof,
    verify_inclusion_proof,
)


def _sha384(label: str) -> str:
    return hashlib.sha384(label.encode("utf-8")).hexdigest()


def _run_cli(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> tuple[int, dict[str, Any]]:
    code = main(argv)
    captured = capsys.readouterr()
    stream = captured.out if code == 0 else captured.err
    return code, json.loads(stream)


def test_end_to_end_pin_list_rotate_revoke(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "trust_store.json"
    d1 = _sha384("root-v1")
    d2 = _sha384("root-v2")

    code, pin_res = _run_cli(
        capsys,
        [
            "pin",
            "--store",
            str(store),
            "--key-id",
            "k1",
            "--algorithm",
            "slh-dsa-shake-128f",
            "--digest",
            d1,
            "--epoch",
            "0",
            "--json",
        ],
    )
    assert code == 0
    assert pin_res["ok"] is True
    assert pin_res["root_sha384"] == d1

    # Human-readable list output works by default
    assert main(["list", "--store", str(store)]) == 0
    human_out = capsys.readouterr().out
    assert "k1" in human_out
    assert "slh-dsa-shake-128f" in human_out

    code, rot_res = _run_cli(
        capsys,
        [
            "rotate",
            "--store",
            str(store),
            "--new-key-id",
            "k2",
            "--new-digest",
            d2,
            "--new-epoch",
            "1",
            "--algorithm",
            "slh-dsa-shake-192f",
            "--threshold",
            "2",
            "--total-signers",
            "3",
            "--signers",
            "custodian-a,custodian-b",
            "--json",
        ],
    )
    assert code == 0
    assert rot_res["ok"] is True
    assert rot_res["old_epoch"] == 0
    assert rot_res["new_epoch"] == 1
    assert rot_res["valid_signers"] == ["custodian-a", "custodian-b"]

    code, list_res = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code == 0
    assert list_res["epoch"] == 1
    assert list_res["active_root_sha384"] == d2
    assert list_res["rotation_count"] == 1
    statuses = {k["key_id"]: k["status"] for k in list_res["keys"]}
    assert statuses == {"k1": "rotated", "k2": "active"}

    code, rev_res = _run_cli(
        capsys,
        [
            "revoke",
            "--store",
            str(store),
            "--key-id",
            "k1",
            "--reason",
            "superseded_rotation",
            "--json",
        ],
    )
    assert code == 0
    assert rev_res["ok"] is True
    assert rev_res["leaf_index"] == 0
    assert rev_res["tree_size"] == 1

    code, list_after = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code == 0
    assert list_after["revocation_log"]["tree_size"] == 1
    by_id = {k["key_id"]: k for k in list_after["keys"]}
    assert by_id["k1"]["status"] == "revoked"
    assert by_id["k1"]["revoked_in_log"] is True
    assert by_id["k2"]["status"] == "active"
    assert by_id["k2"]["revoked_in_log"] is False


def test_subprocess_module_invocation(tmp_path: Path) -> None:
    store = tmp_path / "sub_store.json"
    d1 = _sha384("sub-root-1")
    d2 = _sha384("sub-root-2")
    repo_src = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": repo_src}

    pin_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.trust_cli",
            "pin",
            "--store",
            str(store),
            "--key-id",
            "sub-k1",
            "--algorithm",
            "slh-dsa-sha2-128f",
            "--digest",
            d1,
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert pin_proc.returncode == 0, pin_proc.stderr
    assert json.loads(pin_proc.stdout)["ok"] is True

    rot_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.trust_cli",
            "rotate",
            "--store",
            str(store),
            "--new-key-id",
            "sub-k2",
            "--new-digest",
            d2,
            "--new-epoch",
            "1",
            "--threshold",
            "2",
            "--signers",
            "s1,s2",
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert rot_proc.returncode == 0, rot_proc.stderr
    assert json.loads(rot_proc.stdout)["new_epoch"] == 1

    rev_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.trust_cli",
            "revoke",
            "--store",
            str(store),
            "--digest",
            d1,
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert rev_proc.returncode == 0, rev_proc.stderr
    assert json.loads(rev_proc.stdout)["key_id"] == "sub-k1"

    list_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.trust_cli",
            "list",
            "--store",
            str(store),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert list_proc.returncode == 0, list_proc.stderr
    payload = json.loads(list_proc.stdout)
    assert payload["revocation_log"]["tree_size"] == 1


def test_pin_rejections_and_force_replace(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "pin_store.json"
    d1 = _sha384("pin-1")
    d2 = _sha384("pin-2")

    code, err = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--algorithm", "rsa-2048", "--digest", d1, "--json"],
    )
    assert code != 0
    assert err["error_code"] == "unsupported_pqc_algorithm"

    code, err = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--digest", "not-a-sha384", "--json"],
    )
    assert code != 0
    assert err["error_code"] == "trust_store_error"

    code, err = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "   ", "--digest", d1, "--json"],
    )
    assert code != 0
    assert err["error_code"] == "invalid_key_id"

    code, _ = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--digest", d1, "--json"],
    )
    assert code == 0

    # Duplicate active key_id fails closed
    code, err = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--digest", d2, "--json"],
    )
    assert code != 0
    assert err["error_code"] == "duplicate_active_key"

    # --force replaces active key_id
    code, res = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--digest", d2, "--force", "--json"],
    )
    assert code == 0
    assert res["root_sha384"] == d2


def test_rotate_fail_closed_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "rot_store.json"
    d0 = _sha384("rot-0")
    d1 = _sha384("rot-1")
    d2 = _sha384("rot-2")

    code, _ = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k0", "--digest", d0, "--epoch", "2", "--json"],
    )
    assert code == 0

    # Epoch rollback rejected
    code, err = _run_cli(
        capsys,
        [
            "rotate",
            "--store",
            str(store),
            "--new-digest",
            d1,
            "--new-epoch",
            "2",
            "--threshold",
            "2",
            "--signers",
            "a,b",
            "--json",
        ],
    )
    assert code != 0
    assert err["error_code"] == "epoch_rollback"

    # Unmet quorum rejected
    code, err = _run_cli(
        capsys,
        [
            "rotate",
            "--store",
            str(store),
            "--new-digest",
            d1,
            "--new-epoch",
            "3",
            "--threshold",
            "3",
            "--signers",
            "a,b",
            "--json",
        ],
    )
    assert code != 0
    assert err["error_code"] == "quorum_not_met"

    # Duplicate signer replay rejected
    code, err = _run_cli(
        capsys,
        [
            "rotate",
            "--store",
            str(store),
            "--new-digest",
            d1,
            "--new-epoch",
            "3",
            "--threshold",
            "2",
            "--signers",
            "a,a",
            "--json",
        ],
    )
    assert code != 0
    assert err["error_code"] == "duplicate_signer_rejected"

    # Tampered continuity proof in ceremony file rejected
    bad_ceremony = create_key_rotation_ceremony(
        old_epoch=2,
        new_epoch=3,
        old_root_sha384=d0,
        new_root_sha384=d1,
        threshold_m=2,
        total_signers_n=3,
        pqc_algorithm="slh-dsa-shake-128f",
        signer_ids=["s1", "s2"],
    ).to_dict()
    bad_ceremony["continuity_proof"] = _sha384("tampered-proof")
    cfile = tmp_path / "bad_ceremony.json"
    cfile.write_text(json.dumps(bad_ceremony), encoding="utf-8")

    code, err = _run_cli(
        capsys,
        ["rotate", "--store", str(store), "--ceremony-file", str(cfile), "--json"],
    )
    assert code != 0
    assert err["error_code"] == "continuity_broken"

    # Valid ceremony file succeeds
    good_ceremony = create_key_rotation_ceremony(
        old_epoch=2,
        new_epoch=3,
        old_root_sha384=d0,
        new_root_sha384=d2,
        threshold_m=2,
        total_signers_n=3,
        pqc_algorithm="slh-dsa-shake-128f",
        signer_ids=["s1", "s2"],
    ).to_dict()
    good_cfile = tmp_path / "good_ceremony.json"
    good_cfile.write_text(json.dumps(good_ceremony), encoding="utf-8")

    code, ok_res = _run_cli(
        capsys,
        ["rotate", "--store", str(store), "--ceremony-file", str(good_cfile), "--json"],
    )
    assert code == 0
    assert ok_res["new_epoch"] == 3


def test_revoke_unknown_and_already_revoked(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "rev_store.json"
    d1 = _sha384("rev-1")

    code, _ = _run_cli(
        capsys,
        ["pin", "--store", str(store), "--key-id", "k1", "--digest", d1, "--json"],
    )
    assert code == 0

    code, err = _run_cli(capsys, ["revoke", "--store", str(store), "--json"])
    assert code != 0
    assert err["error_code"] == "missing_target"

    code, err = _run_cli(capsys, ["revoke", "--store", str(store), "--key-id", "ghost", "--json"])
    assert code != 0
    assert err["error_code"] == "unknown_key"

    code, _ = _run_cli(capsys, ["revoke", "--store", str(store), "--key-id", "k1", "--json"])
    assert code == 0

    code, err = _run_cli(capsys, ["revoke", "--store", str(store), "--key-id", "k1", "--json"])
    assert code != 0
    assert err["error_code"] == "already_revoked"


def test_tamper_detection_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "tamper_store.json"
    log_path = tmp_path / "revocation_log.json"
    ckpt_path = tmp_path / "revocation_checkpoint.json"
    d1 = _sha384("tamper-1")

    assert main(["pin", "--store", str(store), "--key-id", "k1", "--digest", d1, "--json"]) == 0
    capsys.readouterr()
    assert main(["revoke", "--store", str(store), "--key-id", "k1", "--json"]) == 0
    capsys.readouterr()

    # Tamper revocation log entry
    orig_log = log_path.read_text(encoding="utf-8")
    log_data = json.loads(orig_log)
    log_data["entries"][0]["reason"] = "forged_reason"
    log_path.write_text(json.dumps(log_data), encoding="utf-8")

    code, err = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code != 0
    assert "does not match persisted checkpoint" in err["error"]

    # Restore log, tamper checkpoint
    log_path.write_text(orig_log, encoding="utf-8")
    orig_ckpt = ckpt_path.read_text(encoding="utf-8")
    ckpt_data = json.loads(orig_ckpt)
    ckpt_data["checkpoint"]["tree_size"] = 99
    ckpt_path.write_text(json.dumps(ckpt_data), encoding="utf-8")

    code, err = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code != 0
    assert "integrity" in err["error"].lower()

    # Restore checkpoint, remove it to test partial state rejection
    ckpt_path.unlink()
    code, err = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code != 0
    assert "partial state" in err["error"].lower()

    # Restore checkpoint, tamper trust store
    ckpt_path.write_text(orig_ckpt, encoding="utf-8")
    store_data = json.loads(store.read_text(encoding="utf-8"))
    store_data["store"]["epoch"] = 42
    store.write_text(json.dumps(store_data), encoding="utf-8")

    code, err = _run_cli(capsys, ["list", "--store", str(store), "--json"])
    assert code != 0
    assert "integrity mismatch" in err["error"].lower()


def test_merkle_inclusion_and_consistency_proofs_across_invocations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = tmp_path / "merkle_store.json"
    log_path = tmp_path / "revocation_log.json"
    ckpt_path = tmp_path / "revocation_checkpoint.json"
    d1 = _sha384("merkle-1")
    d2 = _sha384("merkle-2")
    d3 = _sha384("merkle-3")

    assert main(["pin", "--store", str(store), "--key-id", "k1", "--digest", d1, "--json"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "rotate",
                "--store",
                str(store),
                "--new-key-id",
                "k2",
                "--new-digest",
                d2,
                "--new-epoch",
                "1",
                "--signers",
                "a,b",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "rotate",
                "--store",
                str(store),
                "--new-key-id",
                "k3",
                "--new-digest",
                d3,
                "--new-epoch",
                "2",
                "--signers",
                "a,b",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Revoke k1 -> checkpoint 1
    code, rev1 = _run_cli(capsys, ["revoke", "--store", str(store), "--key-id", "k1", "--json"])
    assert code == 0
    ckpt1 = load_checkpoint_from_disk(ckpt_path)
    assert ckpt1.tree_size == 1

    # Revoke k2 -> checkpoint 2
    code, rev2 = _run_cli(capsys, ["revoke", "--store", str(store), "--key-id", "k2", "--json"])
    assert code == 0
    ckpt2 = load_checkpoint_from_disk(ckpt_path)
    assert ckpt2.tree_size == 2

    entries, loaded_log, loaded_ckpt = load_revocation_state(log_path, ckpt_path)
    assert loaded_ckpt == ckpt2
    assert len(entries) == 2

    # Inclusion proofs for both leaves against ckpt2
    for idx, entry in enumerate(entries):
        path = build_inclusion_proof(entries, idx)
        assert verify_inclusion_proof(entry, idx, ckpt2.tree_size, path, ckpt2)

    # Consistency proof from ckpt1 -> ckpt2
    consistency = build_consistency_proof(entries, ckpt1.tree_size, ckpt2.tree_size)
    assert verify_consistency_proof(ckpt1, ckpt2, consistency)

    # Receipt-embedded inclusion proof matches too
    inc_receipt = rev2["inclusion_proof"]
    assert verify_inclusion_proof(
        entries[1],
        inc_receipt["leaf_index"],
        inc_receipt["tree_size"],
        inc_receipt["audit_path"],
        loaded_log.root_hash,
    )
    assert rev1["leaf_index"] == 0
    assert load_trust_store(store)["epoch"] == 2
