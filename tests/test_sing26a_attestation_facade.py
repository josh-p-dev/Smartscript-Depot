"""Behavioral and facade-parity tests for SING-26A attestation Strangler-Fig split."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed import _pack_lockfile, attestation
from smartscript_depot.feed.attestation import (
    LOCKFILE_SCHEMA_VERSION,
    LockfileVerificationReport,
    build_bundle_attestation,
    build_pack_lockfile,
    verify_bundle_attestation,
    verify_pack_lockfile,
)
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_ISSUED = "2026-06-01T00:00:00Z"
_EXPIRES = "2026-06-02T00:00:00Z"
_NOW = "2026-06-01T12:00:00Z"
_LATER = "2026-06-03T00:00:00Z"
_HMAC_KEY = "sing26a-facade-hmac-test-key"
_PACK_SHA_A = "a" * 64


def _make_manifest() -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema_version": "depot_index.v1",
        "generated_utc": _ISSUED,
        "packs": [{"pack_id": "alpha", "sha256": _PACK_SHA_A, "trust_tier": "official"}],
    }
    body["manifest_sha256"] = sha256_canonical(body)
    return body


def _write_pack(root: Path, pack_id: str, version: str = "1.0.0") -> Path:
    pack_path = root / f"{pack_id}.smartscript.json"
    payload = {"id": pack_id, "version": version, "steps": []}
    pack_path.write_bytes(canonical_json_bytes(payload))
    return pack_path


def test_facade_reexports_pack_lockfile_symbols() -> None:
    assert attestation.build_pack_lockfile is _pack_lockfile.build_pack_lockfile
    assert attestation.verify_pack_lockfile is _pack_lockfile.verify_pack_lockfile
    assert attestation.LockfileVerificationReport is _pack_lockfile.LockfileVerificationReport
    assert attestation.LOCKFILE_SCHEMA_VERSION == _pack_lockfile.LOCKFILE_SCHEMA_VERSION
    assert LOCKFILE_SCHEMA_VERSION == "depot.pack_lockfile.v1"


def test_bundle_attestation_roundtrip_tamper_and_expiry() -> None:
    manifest = _make_manifest()
    att = build_bundle_attestation(
        manifest,
        issuer="sing26a-issuer",
        issued_utc=_ISSUED,
        expires_utc=_EXPIRES,
        hmac_key=_HMAC_KEY,
    )
    ok_report = verify_bundle_attestation(
        att,
        manifest=manifest,
        hmac_key=_HMAC_KEY,
        require_signature=True,
        now_utc=_NOW,
    )
    assert ok_report.ok is True
    assert ok_report.pack_count == 1
    assert ok_report.chain_length == 1

    tampered = json.loads(json.dumps(att))
    tampered["packs"][0]["sha256"] = "b" * 64
    tampered_report = verify_bundle_attestation(
        tampered,
        manifest=manifest,
        hmac_key=_HMAC_KEY,
        require_signature=True,
        now_utc=_NOW,
    )
    assert tampered_report.ok is False
    assert any("bundle_sha256" in err for err in tampered_report.errors)

    expired_report = verify_bundle_attestation(
        att,
        manifest=manifest,
        hmac_key=_HMAC_KEY,
        require_signature=True,
        now_utc=_LATER,
    )
    assert expired_report.ok is False
    assert any("expired" in err for err in expired_report.errors)


def test_pack_lockfile_determinism_drift_and_extra_packs(tmp_path: Path) -> None:
    pack_a = _write_pack(tmp_path, "alpha", "1.0.0")
    lock1 = build_pack_lockfile(tmp_path, generated_utc=_ISSUED)
    lock2 = build_pack_lockfile(tmp_path, generated_utc=_ISSUED)
    assert lock1 == lock2
    assert lock1["lockfile_sha384"] == lock2["lockfile_sha384"]

    report = verify_pack_lockfile(lock1, tmp_path)
    assert isinstance(report, LockfileVerificationReport)
    assert report.ok is True
    assert report.pack_count == 1
    assert report.verified_count == 1
    assert report.to_dict()["ok"] is True

    # Extra unlocked pack fails closed unless explicitly allowed.
    _write_pack(tmp_path, "beta", "0.1.0")
    extra_report = verify_pack_lockfile(lock1, tmp_path)
    assert extra_report.ok is False
    assert extra_report.extra_packs == ("beta.smartscript.json",)
    allowed_report = verify_pack_lockfile(lock1, tmp_path, allow_extra_packs=True)
    assert allowed_report.ok is True

    # Mutated pack triggers drift detection.
    pack_a.write_bytes(canonical_json_bytes({"id": "alpha", "version": "1.0.1", "steps": []}))
    drift_report = verify_pack_lockfile(lock1, tmp_path, allow_extra_packs=True)
    assert drift_report.ok is False
    assert "alpha" in drift_report.drifted_packs


def test_pack_lockfile_pqc_strict_signed_roundtrip(tmp_path: Path) -> None:
    pk, sk = generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )
    key_id = "sing26a-pqc-e1"
    pack_path = _write_pack(tmp_path, "signed-alpha", "2.0.0")
    env = sign_pack_envelope(
        pack_path.read_bytes(),
        secret_key=sk,
        key_id=key_id,
        alg="slh-dsa-shake-256f",
    )
    sig_path = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sig_path.write_bytes(canonical_json_bytes(env.to_dict()))

    lock = build_pack_lockfile(
        tmp_path,
        generated_utc=_ISSUED,
        pqc_strict=True,
        trusted_keys={key_id: pk},
    )
    report = verify_pack_lockfile(
        lock,
        tmp_path,
        pqc_strict=True,
        trusted_keys={key_id: pk},
    )
    assert report.ok is True
    assert report.pqc_verified_count == 1

    # Missing trust key fails closed under pqc_strict.
    with pytest.raises(ValueError, match="PQC_UNTRUSTED_KEY"):
        build_pack_lockfile(tmp_path, generated_utc=_ISSUED, pqc_strict=True, trusted_keys={})
