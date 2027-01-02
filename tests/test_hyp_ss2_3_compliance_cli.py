"""Behavioral tests for the deterministic compliance export CLI (HYP-SS2-3 #420)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.compliance_cli import (
    COMPLIANCE_SCHEMA_VERSION,
    DEFAULT_JSON_FILENAME,
    DEFAULT_MARKDOWN_FILENAME,
    build_compliance_bundle,
    format_compliance_json,
    format_compliance_markdown,
    main,
    verify_compliance_bundle_file,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    compute_payload_digest,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import (
    load_secret_key,
    rotate_signing_epoch,
)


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
        key_id="key-pqc-test-01",
    )
    key_id = str(receipt["key_id"])
    sk_bytes, _loaded_id, _alg = load_secret_key(trust_dir / f"{key_id}.sk.json")
    return trust_dir, key_id, sk_bytes


def _sign_pqc_envelope(
    payload: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str,
) -> dict[str, str]:
    return sign_pack_envelope(
        payload,
        secret_key=secret_key,
        key_id=key_id,
        alg=DEFAULT_PQC_ALG,
        digest_alg="sha384",
        created_utc="2027-01-01T00:00:00Z",
        deterministic=True,
    ).to_dict()


def _legacy_envelope_for(payload: dict[str, Any], *, alg: str = "ed25519") -> dict[str, str]:
    digest = compute_payload_digest(payload, digest_alg="sha384")
    return {
        "schema_version": "2.0",
        "alg": alg,
        "digest_alg": "sha384",
        "payload_digest": digest,
        "key_id": "key-legacy-test-01",
        "signature_b64": "AAAA",
        "created_utc": "2027-01-01T00:00:00Z",
    }


def test_byte_stability_determinism_json_and_markdown(tmp_path: Path) -> None:
    trust_dir, key_id, sk_bytes = _make_trust_store(tmp_path)
    packs_dir = tmp_path / "packs"
    base_a = {"pack_id": "alpha-pack", "version": "1.0.0", "license": "MIT"}
    pack_a = dict(base_a) | {
        "envelope": _sign_pqc_envelope(base_a, secret_key=sk_bytes, key_id=key_id)
    }
    pack_b = {"pack_id": "beta-pack", "version": "2.1.0", "license": "Apache-2.0"}

    _write_pack(packs_dir / "b" / "beta.json", pack_b)
    _write_pack(packs_dir / "a" / "alpha.json", pack_a)

    bundle_1 = build_compliance_bundle(packs_dir, trust_store_dir=trust_dir)
    bundle_2 = build_compliance_bundle(packs_dir, trust_store_dir=trust_dir)

    json_1 = format_compliance_json(bundle_1)
    json_2 = format_compliance_json(bundle_2)
    md_1 = format_compliance_markdown(bundle_1)
    md_2 = format_compliance_markdown(bundle_2)

    assert bundle_1["schema_version"] == COMPLIANCE_SCHEMA_VERSION
    assert bundle_1["bundle_sha384"] == bundle_2["bundle_sha384"]
    assert len(bundle_1["bundle_sha384"]) == 96
    assert json_1 == json_2
    assert md_1 == md_2
    assert bundle_1["bundle_sha384"] in md_1
    assert [p["rel_path"] for p in bundle_1["packs"]] == ["a/alpha.json", "b/beta.json"]


def test_pqc_trust_classification_and_strict_mode(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir, key_id, sk_bytes = _make_trust_store(tmp_path)
    packs_dir = tmp_path / "packs"

    pqc_base = {"pack_id": "pqc-pack", "version": "1.0.0", "license": "MIT"}
    pqc_pack = dict(pqc_base) | {
        "envelope": _sign_pqc_envelope(pqc_base, secret_key=sk_bytes, key_id=key_id)
    }
    _write_pack(packs_dir / "01_pqc.json", pqc_pack)

    unsigned_pack = {"pack_id": "unsigned-pack", "version": "1.0.0", "license": "MIT"}
    _write_pack(packs_dir / "02_unsigned.json", unsigned_pack)

    legacy_base = {"pack_id": "legacy-pack", "version": "1.0.0", "license": "MIT"}
    legacy_pack = dict(legacy_base) | {"envelope": _legacy_envelope_for(legacy_base, alg="ed25519")}
    _write_pack(packs_dir / "03_legacy.json", legacy_pack)

    rc_non_strict = main(
        ["compliance-export", str(packs_dir), "--json", "--trust-store-dir", str(trust_dir)]
    )
    assert rc_non_strict == 0
    exported = json.loads(capsys.readouterr().out)

    by_id = {p["pack_id"]: p for p in exported["packs"]}
    assert by_id["pqc-pack"]["pqc_status"] == "pqc_verified"
    assert by_id["pqc-pack"]["alg"] == DEFAULT_PQC_ALG
    assert by_id["pqc-pack"]["digest_alg"] == "sha384"
    assert by_id["unsigned-pack"]["pqc_status"] == "unsigned"
    assert by_id["legacy-pack"]["pqc_status"] == "deprecated_alg"
    assert exported["summary"]["pqc_compliant_count"] == 1
    assert exported["summary"]["unsigned_count"] == 1
    assert exported["summary"]["deprecated_alg_count"] == 1
    assert exported["summary"]["overall_compliant"] is False

    rc_strict = main(
        ["export", str(packs_dir), "--json", "--strict", "--trust-store-dir", str(trust_dir)]
    )
    assert rc_strict == 1


def test_hygiene_violation_detection_and_strict_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    synthetic_path = "C:" + "\\" + "Users" + "\\" + "demo" + "\\" + "secret.txt"
    synthetic_token = "ghp" + "_" + ("A" * 24)
    dirty_pack = {
        "pack_id": "dirty-pack",
        "version": "1.0.0",
        "license": "MIT",
        "notes": f"leaked {synthetic_path} and {synthetic_token}",
    }
    pack_path = _write_pack(tmp_path / "dirty.json", dirty_pack)

    rc = main([str(pack_path), "--json", "--strict"])
    assert rc == 1
    exported = json.loads(capsys.readouterr().out)
    record = exported["packs"][0]
    assert record["hygiene_clean"] is False
    assert "windows_users_path" in record["hygiene_findings"]
    assert "secret_ghp" in record["hygiene_findings"]
    assert exported["summary"]["hygiene_violations_count"] == 1
    assert exported["summary"]["overall_compliant"] is False


def test_atomic_output_dir_and_bundle_verify_tamper_detection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir, key_id, sk_bytes = _make_trust_store(tmp_path)
    clean_base = {"pack_id": "clean-pack", "version": "1.2.3", "license": "MIT OR Apache-2.0"}
    clean_pack = dict(clean_base) | {
        "envelope": _sign_pqc_envelope(clean_base, secret_key=sk_bytes, key_id=key_id)
    }
    pack_path = _write_pack(tmp_path / "clean.json", clean_pack)
    out_dir = tmp_path / "out"

    rc = main(
        [
            "compliance-export",
            str(pack_path),
            "--format",
            "both",
            "--output-dir",
            str(out_dir),
            "--trust-store-dir",
            str(trust_dir),
            "--strict",
        ]
    )
    assert rc == 0

    json_file = out_dir / DEFAULT_JSON_FILENAME
    md_file = out_dir / DEFAULT_MARKDOWN_FILENAME
    assert json_file.is_file()
    assert md_file.is_file()

    # Verify via CLI subcommand and flag
    assert main(["verify", str(json_file)]) == 0
    assert main(["--verify-bundle", str(json_file)]) == 0
    _ = capsys.readouterr()

    # Tamper a single character and verify fail-closed
    original_text = json_file.read_text(encoding="utf-8")
    tampered_text = original_text.replace("1.2.3", "1.2.4", 1)
    assert tampered_text != original_text
    json_file.write_text(tampered_text, encoding="utf-8")

    ok, msg = verify_compliance_bundle_file(json_file)
    assert ok is False
    assert "mismatch" in msg
    assert main(["--verify-bundle", str(json_file)]) == 1


def test_nonexistent_and_malformed_target_fail_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    assert main([str(missing)]) == 1

    bad_json = tmp_path / "malformed.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    assert main([str(bad_json)]) == 1
