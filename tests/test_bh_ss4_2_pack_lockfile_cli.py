"""Behavioral tests for live deterministic pack lockfile CLI and attestation primitives."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.lock_cli import main as lock_cli_main
from smartscript_depot.bridge.trust_cli import main as trust_cli_main
from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.feed.attestation import (
    LOCKFILE_SCHEMA_VERSION,
    LockfileVerificationReport,
    build_pack_lockfile,
    verify_pack_lockfile,
)
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    rotate_signing_epoch,
    sign_pack_file,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_KEY_ID = "lock-test-pqc-e1"


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )


def _sample_pack(pack_id: str, version: str = "1.0.0") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": f"Pack {pack_id}",
        "version": version,
        "ability": "demo",
        "steps": [
            {
                "id": "s0_check",
                "kind": "det",
                "params": {"action": "hash_check"},
            }
        ],
    }


def _write_pack(
    packs_dir: Path,
    rel_name: str,
    manifest: dict[str, Any],
    *,
    secret_key: bytes | None = None,
    key_id: str = _KEY_ID,
    embedded: bool = False,
) -> tuple[Path, Path | None]:
    pack_path = packs_dir / rel_name
    pack_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_key is not None and embedded:
        envelope = sign_pack_envelope(
            manifest,
            secret_key=secret_key,
            key_id=key_id,
            deterministic=True,
        )
        embedded_doc = dict(manifest)
        embedded_doc["pqc_envelope"] = envelope.to_dict()
        pack_path.write_text(json.dumps(embedded_doc, sort_keys=True, indent=2), encoding="utf-8")
        return pack_path, None

    raw_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
    pack_path.write_bytes(raw_bytes)
    if secret_key is None:
        return pack_path, None

    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=key_id,
        deterministic=True,
    )
    env_path = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    env_path.write_text(json.dumps(envelope.to_dict(), sort_keys=True, indent=2), encoding="utf-8")
    return pack_path, env_path


def test_lockfile_determinism_and_clean_verify_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "packs"
    _write_pack(packs_dir, "beta.smartscript.json", _sample_pack("demo/beta", "2.1.0"))
    _write_pack(packs_dir, "sub/alpha.smartscript.json", _sample_pack("demo/alpha", "1.0.0"))

    lock_a = tmp_path / "a.lock.json"
    lock_b = tmp_path / "b.lock.json"

    rc_a = lock_cli_main(["lock", "--packs-dir", str(packs_dir), "-o", str(lock_a), "--json"])
    out_a = capsys.readouterr()
    assert rc_a == 0
    payload_a = json.loads(out_a.out)
    assert payload_a["ok"] is True
    assert payload_a["schema_version"] == LOCKFILE_SCHEMA_VERSION
    assert payload_a["pack_count"] == 2
    assert "eta" not in out_a.out.lower()

    rc_b = lock_cli_main(["lock", "--packs-dir", str(packs_dir), "-o", str(lock_b)])
    out_b = capsys.readouterr()
    assert rc_b == 0
    assert "lockfile_sha384:" in out_b.out
    assert "eta" not in out_b.out.lower()

    assert lock_a.read_bytes() == lock_b.read_bytes()

    rc_verify = lock_cli_main(
        ["verify-lock", "--packs-dir", str(packs_dir), "-l", str(lock_a), "--json"]
    )
    out_v = capsys.readouterr()
    assert rc_verify == 0
    verify_data = json.loads(out_v.out)
    assert verify_data["ok"] is True
    assert verify_data["verified_count"] == 2
    assert verify_data["errors"] == []
    assert "eta" not in out_v.out.lower()


def test_pqc_strict_mode_detached_and_embedded_envelopes(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    packs_dir = tmp_path / "packs"
    _write_pack(
        packs_dir,
        "detached.smartscript.json",
        _sample_pack("demo/detached", "1.2.0"),
        secret_key=sk,
        embedded=False,
    )
    _write_pack(
        packs_dir,
        "embedded.smartscript.json",
        _sample_pack("demo/embedded", "1.3.0"),
        secret_key=sk,
        embedded=True,
    )

    lockfile = build_pack_lockfile(
        packs_dir,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    assert lockfile["pqc_strict"] is True
    assert len(lockfile["packs"]) == 2

    report = verify_pack_lockfile(
        lockfile,
        packs_dir,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    assert isinstance(report, LockfileVerificationReport)
    assert report.ok is True
    assert report.verified_count == 2
    assert report.pqc_verified_count == 2
    assert report.errors == ()


def test_detects_version_drift_and_sha384_tampering(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "packs"
    pack_path, _ = _write_pack(
        packs_dir, "alpha.smartscript.json", _sample_pack("demo/alpha", "1.0.0")
    )
    lock_path = tmp_path / "packs.lock.json"
    assert lock_cli_main(["lock", "--packs-dir", str(packs_dir), "-o", str(lock_path)]) == 0
    capsys.readouterr()

    # Mutate version -> both SHA-384 mismatch and version drift reported
    drifted = _sample_pack("demo/alpha", "1.0.1")
    pack_path.write_text(json.dumps(drifted, sort_keys=True, indent=2), encoding="utf-8")

    rc = lock_cli_main(
        ["verify-lock", "--packs-dir", str(packs_dir), "-l", str(lock_path), "--json"]
    )
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.err)
    assert data["ok"] is False
    assert "demo/alpha" in data["drifted_packs"]
    assert any("sha384 mismatch" in err for err in data["errors"])
    assert any("version drift" in err for err in data["errors"])
    assert "eta" not in captured.err.lower()


def test_detects_lockfile_tampering_missing_and_extra_packs(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    p1, _ = _write_pack(packs_dir, "one.smartscript.json", _sample_pack("demo/one"))
    lockfile = build_pack_lockfile(packs_dir)

    # Tamper with lockfile without recomputing lockfile_sha384
    tampered_lock = dict(lockfile)
    tampered_lock["hash_algorithm"] = "sha256"
    tamper_report = verify_pack_lockfile(tampered_lock, packs_dir)
    assert tamper_report.ok is False
    assert any("lockfile_sha384" in err for err in tamper_report.errors)

    # Add extra unlocked pack on disk
    _write_pack(packs_dir, "two.smartscript.json", _sample_pack("demo/two"))
    extra_report = verify_pack_lockfile(lockfile, packs_dir)
    assert extra_report.ok is False
    assert "two.smartscript.json" in extra_report.extra_packs

    # Allowing extra packs passes when original pack is intact
    allowed_report = verify_pack_lockfile(lockfile, packs_dir, allow_extra_packs=True)
    assert allowed_report.ok is True

    # Remove locked pack -> missing pack detected
    p1.unlink()
    missing_report = verify_pack_lockfile(lockfile, packs_dir, allow_extra_packs=True)
    assert missing_report.ok is False
    assert "demo/one" in missing_report.missing_packs


def test_rejects_corrupted_signature_and_unsigned_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    packs_dir = tmp_path / "packs"
    _write_pack(packs_dir, "unsigned.smartscript.json", _sample_pack("demo/unsigned"))

    with pytest.raises(ValueError, match="PQC_UNSIGNED_PACK"):
        build_pack_lockfile(packs_dir, pqc_strict=True, trusted_keys={_KEY_ID: pk})

    signed_dir = tmp_path / "signed_packs"
    _pack_path, env_path = _write_pack(
        signed_dir,
        "signed.smartscript.json",
        _sample_pack("demo/signed"),
        secret_key=sk,
    )
    lockfile = build_pack_lockfile(signed_dir, pqc_strict=True, trusted_keys={_KEY_ID: pk})

    # Corrupt signature bytes in sidecar envelope
    assert env_path is not None
    env_doc = json.loads(env_path.read_text(encoding="utf-8"))
    raw_sig = bytearray(base64.b64decode(env_doc["signature_b64"]))
    raw_sig[0] ^= 0xFF
    env_doc["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    env_path.write_text(json.dumps(env_doc, indent=2), encoding="utf-8")

    bad_sig_report = verify_pack_lockfile(
        lockfile,
        signed_dir,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    assert bad_sig_report.ok is False
    assert any("PQC_ENVELOPE_DRIFT" in err or "PQC_VERIFY_FAILED" in err for err in bad_sig_report.errors)


def test_revoked_key_rejected_via_trust_cli_revocation_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    store_path = tmp_path / "trust_store.json"

    rotated = rotate_signing_epoch(
        key_dir,
        current_epoch=0,
        key_id="revokable-key-e1",
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )
    pack_path = packs_dir / "alpha.smartscript.json"
    pack_path.write_text(
        json.dumps(_sample_pack("demo/alpha"), sort_keys=True, indent=2),
        encoding="utf-8",
    )
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )

    # Pin key in trust_cli store
    pk_digest = hashlib.sha384(Path(rotated["public_key_path"]).read_bytes()).hexdigest()
    assert (
        trust_cli_main(
            [
                "pin",
                "--store",
                str(store_path),
                "--key-id",
                "revokable-key-e1",
                "--digest",
                pk_digest,
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Lock succeeds while key is active
    lock_path = tmp_path / "packs.lock.json"
    assert (
        lock_cli_main(
            [
                "lock",
                "--packs-dir",
                str(packs_dir),
                "-o",
                str(lock_path),
                "--pqc-strict",
                "--trust-store-dir",
                str(key_dir),
                "--trust-store",
                str(store_path),
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Revoke key via trust_cli (appends to SHA-384 Merkle log + checkpoint)
    assert (
        trust_cli_main(
            [
                "revoke",
                "--store",
                str(store_path),
                "--key-id",
                "revokable-key-e1",
                "--reason",
                "compromised_test_key",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # verify-lock must fail closed on revoked key
    rc = lock_cli_main(
        [
            "verify-lock",
            "--packs-dir",
            str(packs_dir),
            "-l",
            str(lock_path),
            "--pqc-strict",
            "--trust-store-dir",
            str(key_dir),
            "--trust-store",
            str(store_path),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.err)
    assert data["ok"] is False
    assert "revokable-key-e1" in data["revoked_keys"]
    assert any("PQC_KEY_REVOKED" in err for err in data["errors"])


def test_rejects_path_traversal_in_lockfile(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    outside = tmp_path / "escape.smartscript.json"
    outside.write_text(json.dumps(_sample_pack("demo/escape")), encoding="utf-8")

    unsigned_core: dict[str, Any] = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "hash_algorithm": "sha384",
        "pqc_strict": False,
        "packs": [
            {
                "pack_id": "demo/escape",
                "version": "1.0.0",
                "relative_path": "../escape.smartscript.json",
                "sha384": hashlib.sha384(outside.read_bytes()).hexdigest(),
            }
        ],
    }
    crafted_lock = dict(unsigned_core)
    crafted_lock["lockfile_sha384"] = hashlib.sha384(
        canonical_json_bytes(unsigned_core)
    ).hexdigest()

    report = verify_pack_lockfile(crafted_lock, packs_dir)
    assert report.ok is False
    assert any("path traversal" in err for err in report.errors)
