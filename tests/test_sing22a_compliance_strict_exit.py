"""Behavioral tests for fail-closed --strict exit codes in compliance_cli (SING-22A / #484)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compliance_cli import main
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


def _make_trust_store(
    tmp_path: Path,
    *,
    subdir: str = "trust_store",
    key_id: str = "sing22a-key-01",
) -> tuple[Path, str, bytes]:
    trust_dir = tmp_path / subdir
    receipt = rotate_signing_epoch(
        trust_dir,
        current_epoch=0,
        alg=DEFAULT_PQC_ALG,
        key_id=key_id,
    )
    resolved_id = str(receipt["key_id"])
    sk_bytes, _loaded_id, _alg = load_secret_key(trust_dir / f"{resolved_id}.sk.json")
    return trust_dir, resolved_id, sk_bytes


@pytest.fixture(scope="module")
def primary_trust_store(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str, bytes]:
    return _make_trust_store(tmp_path_factory.mktemp("sing22a_trust"))


@pytest.fixture(scope="module")
def secondary_trust_store(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str, bytes]:
    return _make_trust_store(
        tmp_path_factory.mktemp("sing22a_other_trust"),
        subdir="other_trust_store",
        key_id="sing22a-other-key",
    )


def _sign_pack(
    base_pack: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str,
) -> dict[str, Any]:
    envelope = sign_pack_envelope(
        base_pack,
        secret_key=secret_key,
        key_id=key_id,
        alg=DEFAULT_PQC_ALG,
        digest_alg="sha384",
        created_utc="2027-01-01T00:00:00Z",
        deterministic=True,
    )
    return dict(base_pack) | {"envelope": envelope.to_dict()}


def _assert_non_compliant_exit(
    argv_base: list[str],
    capsys: pytest.CaptureFixture[str],
    *,
    expected_status: str | None = None,
) -> dict[str, Any]:
    rc_non_strict = main([*argv_base, "--json"])
    assert rc_non_strict == 0
    report_non_strict = json.loads(capsys.readouterr().out)
    assert report_non_strict["summary"]["overall_compliant"] is False

    rc_strict = main([*argv_base, "--json", "--strict"])
    assert rc_strict == 1
    report_strict = json.loads(capsys.readouterr().out)
    assert report_strict["summary"]["overall_compliant"] is False

    if expected_status is not None:
        assert report_strict["packs"][0]["pqc_status"] == expected_status
    return report_strict


def test_unsigned_pack_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_pack(
        tmp_path / "unsigned.json",
        {"pack_id": "unsigned-pack", "version": "1.0.0", "license": "MIT"},
    )
    report = _assert_non_compliant_exit(
        [str(pack_path)],
        capsys,
        expected_status="unsigned",
    )
    assert report["summary"]["unsigned_count"] == 1
    assert report["summary"]["pqc_compliant_count"] == 0


def test_unverified_no_trust_store_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    _trust_dir, key_id, sk_bytes = primary_trust_store
    base_pack = {"pack_id": "signed-no-ts", "version": "1.0.0", "license": "MIT"}
    pack_path = _write_pack(
        tmp_path / "signed_no_ts.json",
        _sign_pack(base_pack, secret_key=sk_bytes, key_id=key_id),
    )
    report = _assert_non_compliant_exit(
        [str(pack_path)],
        capsys,
        expected_status="unverified_no_trust_store",
    )
    assert report["summary"]["unverified_pqc_count"] == 1
    assert report["summary"]["pqc_compliant_count"] == 0


def test_untrusted_key_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
    secondary_trust_store: tuple[Path, str, bytes],
) -> None:
    _signer_dir, signer_key_id, sk_bytes = primary_trust_store
    other_trust_dir, _other_key_id, _other_sk = secondary_trust_store
    base_pack = {"pack_id": "untrusted-key-pack", "version": "1.0.0", "license": "MIT"}
    pack_path = _write_pack(
        tmp_path / "untrusted.json",
        _sign_pack(base_pack, secret_key=sk_bytes, key_id=signer_key_id),
    )
    report = _assert_non_compliant_exit(
        [str(pack_path), "--trust-store-dir", str(other_trust_dir)],
        capsys,
        expected_status="untrusted_key",
    )
    assert report["summary"]["unverified_pqc_count"] == 1
    assert report["summary"]["pqc_compliant_count"] == 0


def test_forged_signature_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    trust_dir, key_id, _sk_bytes = primary_trust_store
    sig_len = SUPPORTED_SLH_DSA_PARAMS[DEFAULT_PQC_ALG].sig_bytes
    base_pack = {"pack_id": "forged-sig-pack", "version": "1.0.0", "license": "MIT"}
    forged_env = {
        "schema_version": "2.0",
        "alg": DEFAULT_PQC_ALG,
        "digest_alg": "sha384",
        "payload_digest": compute_payload_digest(base_pack, digest_alg="sha384"),
        "key_id": key_id,
        "signature_b64": base64.b64encode(b"\x00" * sig_len).decode("ascii"),
        "created_utc": "2027-01-01T00:00:00Z",
    }
    pack_path = _write_pack(
        tmp_path / "forged.json",
        dict(base_pack) | {"envelope": forged_env},
    )
    report = _assert_non_compliant_exit(
        [str(pack_path), "--trust-store-dir", str(trust_dir)],
        capsys,
        expected_status="signature_invalid",
    )
    assert report["summary"]["signature_invalid_count"] == 1
    assert report["summary"]["pqc_compliant_count"] == 0


def test_deprecated_alg_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_pack = {"pack_id": "legacy-alg-pack", "version": "1.0.0", "license": "MIT"}
    legacy_env = {
        "schema_version": "2.0",
        "alg": "ed25519",
        "digest_alg": "sha384",
        "payload_digest": compute_payload_digest(base_pack, digest_alg="sha384"),
        "key_id": "legacy-key",
        "signature_b64": "AAAA",
        "created_utc": "2027-01-01T00:00:00Z",
    }
    pack_path = _write_pack(
        tmp_path / "deprecated.json",
        dict(base_pack) | {"envelope": legacy_env},
    )
    report = _assert_non_compliant_exit(
        [str(pack_path)],
        capsys,
        expected_status="deprecated_alg",
    )
    assert report["summary"]["deprecated_alg_count"] == 1


def test_malformed_envelope_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_pack(
        tmp_path / "malformed_env.json",
        {
            "pack_id": "malformed-env-pack",
            "version": "1.0.0",
            "license": "MIT",
            "envelope": "not-an-object",
        },
    )
    report = _assert_non_compliant_exit(
        [str(pack_path)],
        capsys,
        expected_status="malformed_envelope",
    )
    assert report["summary"]["malformed_envelope_count"] == 1


@pytest.mark.parametrize(
    "pack_fields",
    [
        {"pack_id": "missing-spdx", "version": "1.0.0"},
        {"pack_id": "invalid-spdx", "version": "1.0.0", "license": "MIT AND"},
    ],
)
def test_invalid_or_missing_spdx_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pack_fields: dict[str, Any],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    trust_dir, key_id, sk_bytes = primary_trust_store
    pack_path = _write_pack(
        tmp_path / f"{pack_fields['pack_id']}.json",
        _sign_pack(pack_fields, secret_key=sk_bytes, key_id=key_id),
    )
    report = _assert_non_compliant_exit(
        [str(pack_path), "--trust-store-dir", str(trust_dir)],
        capsys,
        expected_status="pqc_verified",
    )
    assert report["summary"]["spdx_invalid_count"] == 1


def test_hygiene_violation_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    trust_dir, key_id, sk_bytes = primary_trust_store
    synthetic_path = "C" + ":" + "\\" + "Users" + "\\" + "demo" + "\\" + "sample.txt"
    synthetic_token = "gh" + "p_" + ("A" * 24)
    base_pack = {
        "pack_id": "hygiene-dirty-pack",
        "version": "1.0.0",
        "license": "MIT",
        "notes": f"fixture {synthetic_path} {synthetic_token}",
    }
    pack_path = _write_pack(
        tmp_path / "dirty.json",
        _sign_pack(base_pack, secret_key=sk_bytes, key_id=key_id),
    )
    report = _assert_non_compliant_exit(
        [str(pack_path), "--trust-store-dir", str(trust_dir)],
        capsys,
        expected_status="pqc_verified",
    )
    assert report["summary"]["hygiene_violations_count"] == 1


def test_mixed_directory_valid_plus_unsigned_strict_exits_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    trust_dir, key_id, sk_bytes = primary_trust_store
    packs_dir = tmp_path / "packs"
    valid_base = {"pack_id": "valid-pack", "version": "1.0.0", "license": "MIT"}
    _write_pack(
        packs_dir / "01_valid.json",
        _sign_pack(valid_base, secret_key=sk_bytes, key_id=key_id),
    )
    _write_pack(
        packs_dir / "02_unsigned.json",
        {"pack_id": "unsigned-pack", "version": "1.0.0", "license": "MIT"},
    )
    report = _assert_non_compliant_exit(
        [str(packs_dir), "--trust-store-dir", str(trust_dir)],
        capsys,
    )
    assert report["summary"]["total_packs"] == 2
    assert report["summary"]["pqc_compliant_count"] == 1
    assert report["summary"]["unsigned_count"] == 1


def test_fully_compliant_slh_dsa_pack_strict_exits_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    primary_trust_store: tuple[Path, str, bytes],
) -> None:
    trust_dir, key_id, sk_bytes = primary_trust_store
    clean_base = {
        "pack_id": "fully-compliant-pack",
        "version": "1.0.0",
        "license": "MIT OR Apache-2.0",
    }
    pack_path = _write_pack(
        tmp_path / "clean.json",
        _sign_pack(clean_base, secret_key=sk_bytes, key_id=key_id),
    )
    rc = main([str(pack_path), "--json", "--strict", "--trust-store-dir", str(trust_dir)])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["total_packs"] == 1
    assert report["summary"]["pqc_compliant_count"] == 1
    assert report["summary"]["unsigned_count"] == 0
    assert report["summary"]["unverified_pqc_count"] == 0
    assert report["summary"]["deprecated_alg_count"] == 0
    assert report["summary"]["malformed_envelope_count"] == 0
    assert report["summary"]["signature_invalid_count"] == 0
    assert report["summary"]["spdx_invalid_count"] == 0
    assert report["summary"]["hygiene_violations_count"] == 0
    assert report["summary"]["overall_compliant"] is True
