"""Behavioral and adversarial tests for pure-stdlib PQC signing & key-rotation CLI."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_SCHEMA_VERSION,
    verify_krl,
)
from smartscript_depot.verification.pqc_envelope import verify_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    append_krl_revocation,
    derive_key_id,
    load_public_key,
    load_secret_key,
    rotate_signing_epoch,
    sign_pack_file,
)


def _run_cli_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, object], str]:
    rc = cli_main(argv)
    captured = capsys.readouterr()
    payload = json.loads(captured.out) if captured.out.strip() else {}
    return rc, payload, captured.out


def test_rotate_key_cli_increments_epochs_and_never_leaks_secret(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"

    rc1, rec1, raw1 = _run_cli_json(capsys, ["rotate-key", "--key-dir", str(key_dir), "--json"])
    assert rc1 == 0
    assert rec1["ok"] is True
    assert rec1["previous_epoch"] == 0
    assert rec1["epoch"] == 1
    assert rec1["alg"] == "slh-dsa-shake-256f"

    sk1_path = Path(str(rec1["secret_key_path"]))
    pk1_path = Path(str(rec1["public_key_path"]))
    assert sk1_path.is_file()
    assert pk1_path.is_file()

    sk1_bytes, sk1_id, sk1_alg = load_secret_key(sk1_path)
    pk1_bytes, pk1_id, pk1_alg = load_public_key(pk1_path)
    assert sk1_id == rec1["key_id"] == pk1_id
    assert sk1_alg == pk1_alg == "slh-dsa-shake-256f"
    assert derive_key_id(pk1_bytes, epoch=1, alg=pk1_alg) == pk1_id

    # Secret key material must NEVER appear in stdout or receipt JSON.
    sk1_b64 = base64.b64encode(sk1_bytes).decode("ascii")
    sk1_hex = sk1_bytes.hex()
    assert sk1_b64 not in raw1
    assert sk1_hex not in raw1
    assert "secret_key_b64" not in rec1

    rc2, rec2, raw2 = _run_cli_json(
        capsys,
        ["rotate-key", "--key-dir", str(key_dir), "--current-epoch", "1", "--json"],
    )
    assert rc2 == 0
    assert rec2["previous_epoch"] == 1
    assert rec2["epoch"] == 2
    assert rec2["key_id"] != rec1["key_id"]
    assert rec2["public_key_b64"] != rec1["public_key_b64"]

    sk2_bytes, _, _ = load_secret_key(Path(str(rec2["secret_key_path"])))
    assert base64.b64encode(sk2_bytes).decode("ascii") not in raw2
    assert sk2_bytes.hex() not in raw2


def test_rotate_key_fails_closed_on_negative_epoch_or_invalid_alg(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"

    with pytest.raises(ValueError, match="non-negative"):
        rotate_signing_epoch(key_dir, current_epoch=-1)

    with pytest.raises(ValueError, match="Unsupported SLH-DSA"):
        rotate_signing_epoch(key_dir, alg="ed25519")

    rc_neg = cli_main(["rotate-key", "--key-dir", str(key_dir), "--current-epoch", "-2", "--json"])
    assert rc_neg != 0
    _ = capsys.readouterr()

    rc_alg = cli_main(["rotate-key", "--key-dir", str(key_dir), "--alg", "rsa-2048", "--json"])
    assert rc_alg != 0
    _ = capsys.readouterr()


def test_sign_cli_produces_verifiable_envelope_and_rejects_tampering(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    rot = rotate_signing_epoch(
        key_dir,
        sk_seed=b"\x11" * 32,
        sk_prf=b"\x22" * 32,
        pk_seed=b"\x33" * 32,
    )
    sk_path = Path(rot["secret_key_path"])
    pk_bytes, _, _ = load_public_key(Path(rot["public_key_path"]))
    sk_bytes, _, _ = load_secret_key(sk_path)

    pack_path = tmp_path / "sample.smartscript.json"
    pack_bytes = b'{"schema_version":"smartscript.v2.1","id":"local.sample","steps":[]}\n'
    pack_path.write_bytes(pack_bytes)

    env_path = tmp_path / "envelopes" / "sample.envelope.json"
    rc, receipt, raw_stdout = _run_cli_json(
        capsys,
        [
            "sign",
            str(pack_path),
            "--key",
            str(sk_path),
            "--out",
            str(env_path),
            "--deterministic",
            "--json",
        ],
    )
    assert rc == 0
    assert receipt["ok"] is True
    assert receipt["alg"] == "slh-dsa-shake-256f"
    assert receipt["digest_alg"] == "sha384"
    assert env_path.is_file()

    # Zero secret key leakage in stdout or envelope file.
    sk_b64 = base64.b64encode(sk_bytes).decode("ascii")
    sk_hex = sk_bytes.hex()
    env_text = env_path.read_text(encoding="utf-8")
    assert sk_b64 not in raw_stdout
    assert sk_hex not in raw_stdout
    assert sk_b64 not in env_text
    assert sk_hex not in env_text

    envelope_data = json.loads(env_text)
    verified = verify_pack_envelope(pack_bytes, envelope_data, public_key=pk_bytes, pqc_strict=True)
    assert verified.ok is True
    assert verified.alg == "slh-dsa-shake-256f"
    assert verified.digest_alg == "sha384"

    # Adversarial: flip 1 byte in pack payload -> fails closed.
    tampered_bytes = bytearray(pack_bytes)
    tampered_bytes[0] ^= 0x01
    tampered_res = verify_pack_envelope(bytes(tampered_bytes), envelope_data, public_key=pk_bytes, pqc_strict=True)
    assert tampered_res.ok is False
    assert tampered_res.error == "SIGNATURE_INVALID"

    # Adversarial: tamper with signature bytes -> fails closed.
    bad_env = dict(envelope_data)
    sig_raw = bytearray(base64.b64decode(bad_env["signature_b64"]))
    sig_raw[0] ^= 0xFF
    bad_env["signature_b64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
    bad_sig_res = verify_pack_envelope(pack_bytes, bad_env, public_key=pk_bytes, pqc_strict=True)
    assert bad_sig_res.ok is False

    # Adversarial: wrong public key -> fails closed.
    other = rotate_signing_epoch(
        key_dir,
        current_epoch=1,
        sk_seed=b"\x44" * 32,
        sk_prf=b"\x55" * 32,
        pk_seed=b"\x66" * 32,
    )
    wrong_pk, _, _ = load_public_key(Path(other["public_key_path"]))
    wrong_pk_res = verify_pack_envelope(pack_bytes, envelope_data, public_key=wrong_pk, pqc_strict=True)
    assert wrong_pk_res.ok is False


def test_sign_pack_file_api_without_out_path(tmp_path: Path) -> None:
    rot = rotate_signing_epoch(
        tmp_path / "keys",
        sk_seed=b"\x01" * 32,
        sk_prf=b"\x02" * 32,
        pk_seed=b"\x03" * 32,
    )
    pack_path = tmp_path / "pack.json"
    pack_path.write_bytes(b'{"ok":true}')
    receipt = sign_pack_file(pack_path, secret_key_path=rot["secret_key_path"], deterministic=True)
    assert receipt["ok"] is True
    assert receipt["envelope_path"] is None
    pk_bytes, _, _ = load_public_key(Path(rot["public_key_path"]))
    res = verify_pack_envelope(b'{"ok":true}', receipt["envelope"], public_key=pk_bytes, pqc_strict=True)
    assert res.ok is True


def test_revoke_key_cli_and_krl_verification_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    krl_path = tmp_path / "revocations" / "depot.krl.json"
    revoked_id = "pqc-e1-deadbeefcafebabe"
    active_id = "pqc-e2-1122334455667788"

    rc1, rec1, _ = _run_cli_json(
        capsys,
        [
            "revoke-key",
            "--krl",
            str(krl_path),
            "--key-id",
            revoked_id,
            "--reason",
            "key_compromise",
            "--epoch",
            "1",
            "--json",
        ],
    )
    assert rc1 == 0
    assert rec1["ok"] is True
    assert rec1["schema_version"] == KRL_SCHEMA_VERSION
    assert rec1["revoked_key_id"] == revoked_id
    assert rec1["already_revoked"] is False
    assert rec1["revoked_count"] == 1

    krl_doc = json.loads(krl_path.read_text(encoding="utf-8"))
    revoked_check = verify_krl(krl_doc, revoked_id)
    assert revoked_check.valid is False
    assert revoked_check.error_code == KEY_REVOKED

    active_check = verify_krl(krl_doc, active_id)
    assert active_check.valid is True

    # Idempotent repeat revocation does not duplicate revoked_key_ids.
    rc2, rec2, _ = _run_cli_json(
        capsys,
        ["revoke-key", "--krl", str(krl_path), "--key-id", revoked_id, "--json"],
    )
    assert rc2 == 0
    assert rec2["already_revoked"] is True
    assert rec2["revoked_count"] == 1
    krl_doc_after = json.loads(krl_path.read_text(encoding="utf-8"))
    assert krl_doc_after["revoked_key_ids"] == [revoked_id]

    # Malformed existing KRL file fails closed cleanly.
    bad_krl = tmp_path / "bad.krl.json"
    bad_krl.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed KRL JSON"):
        append_krl_revocation(bad_krl, key_id=revoked_id)

    rc_bad = cli_main(["revoke-key", "--krl", str(bad_krl), "--key-id", revoked_id, "--json"])
    assert rc_bad != 0
    _ = capsys.readouterr()
