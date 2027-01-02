"""Behavioral and adversarial tests for --batch-dir FIPS 205 signing/verification and zero-TOCTOU post-write checks."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import sign_verify_cli
from smartscript_depot.bridge.sign_verify_cli import (
    BATCH_SIGN_VERIFY_SCHEMA_VERSION,
    SignVerifyError,
    audit_batch_sign_verify,
    audit_pack_sign_verify,
    compute_batch_receipt_sha384,
    compute_receipt_sha384,
    main,
)
from smartscript_depot.core.registry import EntryPointAirlockError
from smartscript_depot.verification.pqc_envelope import DEFAULT_DIGEST_ALG, DEFAULT_PQC_ALG
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    """Generate one genuine FIPS 205 SLH-DSA keypair shared across tests."""
    return generate_keypair(DEFAULT_PQC_ALG)


def _write_key_file(
    path: Path,
    keypair: tuple[bytes, bytes],
    *,
    key_id: str = "batch-key-1",
    include_secret: bool = True,
) -> Path:
    pk, sk = keypair
    payload: dict[str, str] = {
        "alg": DEFAULT_PQC_ALG,
        "key_id": key_id,
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
    }
    if include_secret:
        payload["secret_key_b64"] = base64.b64encode(sk).decode("ascii")
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _create_batch_dir(root: Path) -> Path:
    batch_dir = root / "packs"
    (batch_dir / "a").mkdir(parents=True)
    (batch_dir / "b" / "nested").mkdir(parents=True)
    (batch_dir / "b" / "nested" / "zeta.smartscript.json").write_text(
        json.dumps({"name": "zeta", "version": "1.0.0", "steps": []}, sort_keys=True),
        encoding="utf-8",
    )
    (batch_dir / "a" / "alpha.smartscript.json").write_text(
        json.dumps({"name": "alpha", "version": "1.0.0", "steps": []}, sort_keys=True),
        encoding="utf-8",
    )
    (batch_dir / "beta.smartscript.json").write_text(
        json.dumps({"name": "beta", "version": "1.0.0", "steps": []}, sort_keys=True),
        encoding="utf-8",
    )
    # Non-matching JSON must be ignored by batch discovery
    (batch_dir / "notes.json").write_text(json.dumps({"ignored": True}), encoding="utf-8")
    return batch_dir


def test_batch_dir_deterministic_sign_and_post_write_reread_verify(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Running --batch-dir twice deterministically produces identical sidecars and SHA-384 receipts."""
    batch_dir = _create_batch_dir(tmp_path)
    key_file = _write_key_file(tmp_path / "batch-key.json", slh_dsa_keypair, key_id="batch-det-key")

    rc1 = main(["sign-verify", "--batch-dir", str(batch_dir), "--key-file", str(key_file), "--deterministic", "--json"])
    cap1 = capsys.readouterr()
    assert rc1 == 0, cap1.err
    receipt1 = json.loads(cap1.out)
    sidecar_snapshot_1 = {
        p.relative_to(batch_dir).as_posix(): p.read_bytes()
        for p in sorted(batch_dir.rglob("*.envelope.json"))
    }

    rc2 = main(["sign-verify", "--batch-dir", str(batch_dir), "--key-file", str(key_file), "--deterministic", "--json"])
    cap2 = capsys.readouterr()
    assert rc2 == 0, cap2.err
    receipt2 = json.loads(cap2.out)
    sidecar_snapshot_2 = {
        p.relative_to(batch_dir).as_posix(): p.read_bytes()
        for p in sorted(batch_dir.rglob("*.envelope.json"))
    }

    assert receipt1["schema_version"] == BATCH_SIGN_VERIFY_SCHEMA_VERSION
    assert receipt1["mode"] == "sign_and_verify"
    assert receipt1["ok"] is True
    assert receipt1["verdict"] == "PASS"
    assert receipt1["alg"] == DEFAULT_PQC_ALG
    assert receipt1["digest_alg"] == DEFAULT_DIGEST_ALG
    assert receipt1["pack_count"] == 3
    assert receipt1["signed_count"] == 3
    assert receipt1["verified_count"] == 3
    assert receipt1["failed_count"] == 0
    assert receipt1["failed_packs"] == []
    assert [row["rel_path"] for row in receipt1["packs"]] == [
        "a/alpha.smartscript.json",
        "b/nested/zeta.smartscript.json",
        "beta.smartscript.json",
    ]
    assert all(row["signed"] and row["verified"] and row["post_write_verified"] for row in receipt1["packs"])
    assert receipt1["batch_receipt_sha384"] == compute_batch_receipt_sha384(receipt1)
    assert receipt1["receipt_sha384"] == compute_receipt_sha384(receipt1)
    assert receipt1["batch_receipt_sha384"] == receipt2["batch_receipt_sha384"]
    assert receipt1["receipt_sha384"] == receipt2["receipt_sha384"]
    assert sidecar_snapshot_1 == sidecar_snapshot_2
    assert len(sidecar_snapshot_1) == 3
    assert not (batch_dir / "notes.json.envelope.json").exists()
    # Never leak secret key material
    sk_b64 = base64.b64encode(slh_dsa_keypair[1]).decode("ascii")
    assert sk_b64[:32] not in cap1.out


def test_batch_dir_verify_only_fails_closed_on_tampered_sidecar(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Tampering one sidecar causes batch verification to fail closed, naming only the corrupted pack."""
    batch_dir = _create_batch_dir(tmp_path)
    full_key_file = _write_key_file(tmp_path / "full-key.json", slh_dsa_keypair, key_id="verify-key")
    pub_only_key_file = _write_key_file(
        tmp_path / "pub-key.json",
        slh_dsa_keypair,
        key_id="verify-key",
        include_secret=False,
    )

    sign_receipt = audit_batch_sign_verify(batch_dir, key_file=full_key_file, deterministic=True)
    assert sign_receipt["ok"] is True

    # Tamper with one sidecar's signature byte
    tampered_sidecar = batch_dir / "b" / "nested" / "zeta.smartscript.json.envelope.json"
    tampered_env = json.loads(tampered_sidecar.read_text(encoding="utf-8"))
    raw_sig = bytearray(base64.b64decode(tampered_env["signature_b64"].encode("ascii"), validate=True))
    raw_sig[-1] ^= 0x01
    tampered_env["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    tampered_sidecar.write_text(json.dumps(tampered_env, indent=2), encoding="utf-8")

    # Verify using public-key-only file
    rc = main(["sign-verify", "--batch-dir", str(batch_dir), "--verify-only", "--key-file", str(pub_only_key_file), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    verify_receipt = json.loads(captured.out)
    assert verify_receipt["ok"] is False
    assert verify_receipt["verdict"] == "FAIL"
    assert verify_receipt["mode"] == "verify_only"
    assert verify_receipt["pack_count"] == 3
    assert verify_receipt["signed_count"] == 0
    assert verify_receipt["verified_count"] == 2
    assert verify_receipt["failed_count"] == 1
    assert verify_receipt["failed_packs"] == ["b/nested/zeta.smartscript.json"]

    by_rel = {row["rel_path"]: row for row in verify_receipt["packs"]}
    assert by_rel["a/alpha.smartscript.json"]["ok"] is True
    assert by_rel["a/alpha.smartscript.json"]["verified"] is True
    assert by_rel["beta.smartscript.json"]["ok"] is True
    assert by_rel["beta.smartscript.json"]["verified"] is True
    bad = by_rel["b/nested/zeta.smartscript.json"]
    assert bad["ok"] is False
    assert bad["verified"] is False
    assert bad["error_code"] == "SIGNATURE_INVALID"
    assert "b/nested/zeta.smartscript.json" in bad["error"]


def test_batch_dir_verify_only_catches_truncated_json_and_missing_sidecar(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """Truncated sidecar JSON and missing sidecars both fail closed with exact diagnostics."""
    batch_dir = _create_batch_dir(tmp_path)
    audit_batch_sign_verify(batch_dir, keypair=slh_dsa_keypair, deterministic=True)

    (batch_dir / "a" / "alpha.smartscript.json.envelope.json").write_text("{truncated", encoding="utf-8")
    (batch_dir / "beta.smartscript.json.envelope.json").unlink()

    receipt = audit_batch_sign_verify(batch_dir, public_key=slh_dsa_keypair[0], verify_only=True)
    assert receipt["ok"] is False
    assert receipt["verified_count"] == 1
    assert receipt["failed_count"] == 2
    assert receipt["failed_packs"] == ["a/alpha.smartscript.json", "beta.smartscript.json"]

    by_rel = {row["rel_path"]: row for row in receipt["packs"]}
    assert by_rel["a/alpha.smartscript.json"]["error_code"] == "INVALID_ENVELOPE_JSON"
    assert by_rel["beta.smartscript.json"]["error_code"] == "MISSING_ENVELOPE"
    assert by_rel["b/nested/zeta.smartscript.json"]["ok"] is True


def test_zero_toctou_post_write_catches_corrupted_single_pack_write(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Corrupted/truncated disk write during single-pack signing must fail closed."""
    manifest = tmp_path / "pack.smartscript.json"
    manifest.write_text('{"name":"single","steps":[]}', encoding="utf-8")
    out_env = tmp_path / "pack.smartscript.json.envelope.json"
    key_file = _write_key_file(tmp_path / "single-key.json", slh_dsa_keypair)

    def _corrupt_write(path: Path, _payload: Any) -> Path:
        path.write_bytes(b'{"schema_version":"2.0","signature_b64":"TRUN')
        return path

    monkeypatch.setattr(sign_verify_cli, "atomic_write_json", _corrupt_write)

    with pytest.raises(SignVerifyError) as exc_info:
        audit_pack_sign_verify(manifest, keypair=slh_dsa_keypair, output_envelope=out_env)
    assert exc_info.value.error_code == "POST_WRITE_VERIFY_FAILED"
    assert "pack.smartscript.json" in exc_info.value.message

    rc = main(["sign-verify", str(manifest), "--key-file", str(key_file), "--output-envelope", str(out_env), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    err = json.loads(captured.err)
    assert err["ok"] is False
    assert err["error_code"] == "POST_WRITE_VERIFY_FAILED"


def test_zero_toctou_post_write_catches_corrupted_batch_write(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Corrupted disk write on one pack during --batch-dir signing fails closed while verifying clean packs."""
    batch_dir = _create_batch_dir(tmp_path)
    real_write = sign_verify_cli.atomic_write_json

    def _corrupt_beta(path: Path, payload: Any) -> Path:
        if path.name == "beta.smartscript.json.envelope.json":
            tampered = dict(payload)
            tampered["payload_digest"] = "00" * 48
            return real_write(path, tampered)
        return real_write(path, payload)

    monkeypatch.setattr(sign_verify_cli, "atomic_write_json", _corrupt_beta)

    receipt = audit_batch_sign_verify(batch_dir, keypair=slh_dsa_keypair, deterministic=True)
    assert receipt["ok"] is False
    assert receipt["verdict"] == "FAIL"
    assert receipt["signed_count"] == 3
    assert receipt["verified_count"] == 2
    assert receipt["failed_count"] == 1
    assert receipt["failed_packs"] == ["beta.smartscript.json"]

    by_rel = {row["rel_path"]: row for row in receipt["packs"]}
    assert by_rel["beta.smartscript.json"]["post_write_verified"] is False
    assert by_rel["beta.smartscript.json"]["error_code"] == "POST_WRITE_VERIFY_FAILED"
    assert by_rel["a/alpha.smartscript.json"]["post_write_verified"] is True
    assert by_rel["b/nested/zeta.smartscript.json"]["post_write_verified"] is True


def test_zero_toctou_single_pack_catches_mid_sign_pack_mutation(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the pack file itself changes before post-write re-read completes, signing fails closed."""
    manifest = tmp_path / "mutated.smartscript.json"
    manifest.write_text('{"name":"orig","steps":[]}', encoding="utf-8")
    out_env = tmp_path / "mutated.smartscript.json.envelope.json"
    real_write = sign_verify_cli.atomic_write_json

    def _write_then_mutate_pack(path: Path, payload: Any) -> Path:
        written = real_write(path, payload)
        manifest.write_text('{"name":"tampered-after-sign","steps":[]}', encoding="utf-8")
        return written

    monkeypatch.setattr(sign_verify_cli, "atomic_write_json", _write_then_mutate_pack)

    with pytest.raises(SignVerifyError) as exc_info:
        audit_pack_sign_verify(manifest, keypair=slh_dsa_keypair, output_envelope=out_env)
    assert exc_info.value.error_code == "POST_WRITE_VERIFY_FAILED"


def test_batch_dir_empty_missing_and_traversal_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Empty batch dirs, missing dirs, path traversal, and conflicting flags fail closed."""
    empty_dir = tmp_path / "empty-batch"
    empty_dir.mkdir()
    (empty_dir / "not-a-pack.json").write_text("{}", encoding="utf-8")

    rc_empty = main(["sign-verify", "--batch-dir", str(empty_dir), "--json"])
    cap_empty = capsys.readouterr()
    assert rc_empty == 1
    err_empty = json.loads(cap_empty.err)
    assert err_empty["ok"] is False
    assert err_empty["error_code"] == "empty_batch_dir"

    traversal_path = str(tmp_path) + "/packs/../packs"
    with pytest.raises(EntryPointAirlockError):
        audit_batch_sign_verify(traversal_path)

    # Verify-only without key material fails closed
    batch_dir = _create_batch_dir(tmp_path)
    with pytest.raises(SignVerifyError) as exc_pk:
        audit_batch_sign_verify(batch_dir, verify_only=True)
    assert exc_pk.value.error_code == "missing_public_key"

    # Conflicting target + --batch-dir fails closed
    rc_conflict = main(["sign-verify", str(empty_dir / "not-a-pack.json"), "--batch-dir", str(batch_dir), "--json"])
    cap_conflict = capsys.readouterr()
    assert rc_conflict == 1
    assert json.loads(cap_conflict.err)["error_code"] == "conflicting_arguments"

    # --verify-only without --batch-dir fails closed
    rc_vo = main(["sign-verify", str(empty_dir / "not-a-pack.json"), "--verify-only", "--json"])
    cap_vo = capsys.readouterr()
    assert rc_vo == 1
    assert json.loads(cap_vo.err)["error_code"] == "invalid_flag"


def test_batch_dir_rejects_symlink_escape_outside_batch_dir(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """A *.smartscript.json symlink escaping batch_dir must be blocked by validate_entry_point_path."""
    batch_dir = tmp_path / "confined"
    batch_dir.mkdir()
    outside = tmp_path / "secret.smartscript.json"
    outside.write_text('{"name":"outside","steps":[]}', encoding="utf-8")
    escape_link = batch_dir / "escape.smartscript.json"

    try:
        escape_link.symlink_to(outside)
    except OSError:
        pytest.skip("OS does not permit unprivileged symlink creation in this environment.")

    with pytest.raises(EntryPointAirlockError):
        audit_batch_sign_verify(batch_dir, keypair=slh_dsa_keypair, deterministic=True)


def test_single_pack_output_envelope_reports_post_write_verified(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """Successful single-pack write with --output-envelope records post_write_verified=True."""
    manifest = tmp_path / "clean.smartscript.json"
    manifest.write_text('{"name":"clean","steps":[]}', encoding="utf-8")
    out_env = tmp_path / "clean.smartscript.json.envelope.json"

    receipt = audit_pack_sign_verify(
        manifest,
        keypair=slh_dsa_keypair,
        output_envelope=out_env,
        deterministic=True,
    )
    assert receipt["ok"] is True
    assert receipt["envelope"]["post_write_verified"] is True
    assert receipt["stages"]["verify"]["post_write_verified"] is True
    assert out_env.is_file()
