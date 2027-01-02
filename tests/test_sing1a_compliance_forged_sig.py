"""Behavioral tests for fail-closed FIPS 205 SLH-DSA verification in compliance_cli (SING-1A / #440)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compliance_cli import build_compliance_bundle, main
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    compute_payload_digest,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import (
    load_secret_key,
    rotate_signing_epoch,
)
from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS


def _write_pack(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _make_trust_store(tmp_path: Path) -> tuple[Path, str, bytes]:
    trust_dir = tmp_path / "trust_store"
    receipt = rotate_signing_epoch(
        trust_dir,
        current_epoch=0,
        alg=DEFAULT_PQC_ALG,
        key_id="sing1a-test-key-01",
    )
    key_id = str(receipt["key_id"])
    sk_bytes, _loaded_id, _alg = load_secret_key(trust_dir / f"{key_id}.sk.json")
    return trust_dir, key_id, sk_bytes


def test_forged_short_signature_rejected_with_and_without_trust_store(tmp_path: Path) -> None:
    trust_dir, key_id, _sk = _make_trust_store(tmp_path)
    base_pack = {"pack_id": "forged-short", "version": "1.0.0", "license": "MIT"}
    forged_env = {
        "schema_version": "2.0",
        "alg": DEFAULT_PQC_ALG,
        "digest_alg": "sha384",
        "payload_digest": compute_payload_digest(base_pack, digest_alg="sha384"),
        "key_id": key_id,
        "signature_b64": "AAAA",
        "created_utc": "2027-01-01T00:00:00Z",
    }
    pack_path = _write_pack(tmp_path / "forged_short.json", dict(base_pack) | {"envelope": forged_env})

    bundle_no_ts = build_compliance_bundle(pack_path)
    assert bundle_no_ts["packs"][0]["pqc_status"] == "malformed_envelope"
    assert bundle_no_ts["summary"]["pqc_compliant_count"] == 0
    assert bundle_no_ts["summary"]["overall_compliant"] is False

    bundle_with_ts = build_compliance_bundle(pack_path, trust_store_dir=trust_dir)
    assert bundle_with_ts["packs"][0]["pqc_status"] == "malformed_envelope"
    assert bundle_with_ts["summary"]["pqc_compliant_count"] == 0
    assert bundle_with_ts["summary"]["overall_compliant"] is False


def test_forged_full_length_signature_rejected_fail_closed(tmp_path: Path) -> None:
    trust_dir, key_id, _sk = _make_trust_store(tmp_path)
    sig_len = SUPPORTED_SLH_DSA_PARAMS[DEFAULT_PQC_ALG].sig_bytes
    forged_sig_b64 = base64.b64encode(b"\x00" * sig_len).decode("ascii")

    base_pack = {"pack_id": "forged-full", "version": "1.0.0", "license": "MIT"}
    forged_env = {
        "schema_version": "2.0",
        "alg": DEFAULT_PQC_ALG,
        "digest_alg": "sha384",
        "payload_digest": compute_payload_digest(base_pack, digest_alg="sha384"),
        "key_id": key_id,
        "signature_b64": forged_sig_b64,
        "created_utc": "2027-01-01T00:00:00Z",
    }
    pack_path = _write_pack(tmp_path / "forged_full.json", dict(base_pack) | {"envelope": forged_env})

    # Without trust store: never pqc_verified
    bundle_no_ts = build_compliance_bundle(pack_path)
    assert bundle_no_ts["packs"][0]["pqc_status"] == "unverified_no_trust_store"
    assert bundle_no_ts["summary"]["pqc_compliant_count"] == 0
    assert bundle_no_ts["summary"]["unverified_pqc_count"] == 1

    # With trust store: real FIPS 205 verification rejects forged signature
    bundle_with_ts = build_compliance_bundle(pack_path, trust_store_dir=trust_dir)
    assert bundle_with_ts["packs"][0]["pqc_status"] == "signature_invalid"
    assert bundle_with_ts["summary"]["pqc_compliant_count"] == 0
    assert bundle_with_ts["summary"]["signature_invalid_count"] == 1
    assert bundle_with_ts["summary"]["overall_compliant"] is False
    assert main([str(pack_path), "--trust-store-dir", str(trust_dir), "--strict"]) == 1


@pytest.mark.parametrize("bad_sig", ["", "   ", "not!valid!base64!!!"])
def test_empty_whitespace_or_non_base64_signature_rejected(tmp_path: Path, bad_sig: str) -> None:
    base_pack = {"pack_id": "bad-sig-pack", "version": "1.0.0", "license": "MIT"}
    env = {
        "schema_version": "2.0",
        "alg": DEFAULT_PQC_ALG,
        "digest_alg": "sha384",
        "payload_digest": compute_payload_digest(base_pack, digest_alg="sha384"),
        "key_id": "sing1a-test-key-01",
        "signature_b64": bad_sig,
        "created_utc": "2027-01-01T00:00:00Z",
    }
    pack_path = _write_pack(tmp_path / "bad_sig.json", dict(base_pack) | {"envelope": env})

    bundle = build_compliance_bundle(pack_path)
    assert bundle["packs"][0]["pqc_status"] == "malformed_envelope"
    assert bundle["summary"]["pqc_compliant_count"] == 0
    assert bundle["summary"]["overall_compliant"] is False


def test_genuine_slh_dsa_signed_pack_verifies_and_tampering_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir, key_id, sk_bytes = _make_trust_store(tmp_path)
    base_pack = {"pack_id": "genuine-pqc-pack", "version": "1.0.0", "license": "MIT"}
    envelope = sign_pack_envelope(
        base_pack,
        secret_key=sk_bytes,
        key_id=key_id,
        alg=DEFAULT_PQC_ALG,
        digest_alg="sha384",
        created_utc="2027-01-01T00:00:00Z",
        deterministic=True,
    )
    pack_path = _write_pack(tmp_path / "genuine.json", dict(base_pack) | {"envelope": envelope.to_dict()})

    # Without trust store: never pqc_verified
    bundle_no_ts = build_compliance_bundle(pack_path)
    assert bundle_no_ts["packs"][0]["pqc_status"] == "unverified_no_trust_store"
    assert bundle_no_ts["summary"]["pqc_compliant_count"] == 0

    # With matching public key in trust store: verifies as pqc_verified
    rc = main([str(pack_path), "--json", "--strict", "--trust-store-dir", str(trust_dir)])
    assert rc == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["packs"][0]["pqc_status"] == "pqc_verified"
    assert exported["summary"]["pqc_compliant_count"] == 1
    assert exported["summary"]["overall_compliant"] is True

    # Tamper payload while keeping original envelope: rejected fail-closed
    tampered_pack = dict(base_pack) | {"version": "9.9.9", "envelope": envelope.to_dict()}
    tampered_path = _write_pack(tmp_path / "tampered.json", tampered_pack)
    bundle_tampered = build_compliance_bundle(tampered_path, trust_store_dir=trust_dir)
    assert bundle_tampered["packs"][0]["pqc_status"] != "pqc_verified"
    assert bundle_tampered["summary"]["pqc_compliant_count"] == 0
    assert bundle_tampered["summary"]["overall_compliant"] is False
