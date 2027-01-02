"""End-to-end tests for the live FIPS 205 SLH-DSA sign-verify audit CLI (BH-SS7-2)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from smartscript_depot.bridge.sign_verify_cli import (
    SIGN_VERIFY_SCHEMA_VERSION,
    SignVerifyError,
    audit_pack_sign_verify,
    canonicalize_target_payload,
    compute_receipt_sha384,
    main,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    PackEnvelopeV2,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    compute_public_key_fingerprint_sha384,
    generate_keypair,
)


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    """Generate one genuine FIPS 205 SLH-DSA keypair shared across tests for speed."""
    return generate_keypair(DEFAULT_PQC_ALG)


def _write_key_file(path: Path, keypair: tuple[bytes, bytes], *, key_id: str = "audit-key-1") -> Path:
    pk, sk = keypair
    payload = {
        "alg": DEFAULT_PQC_ALG,
        "key_id": key_id,
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
        "secret_key_b64": base64.b64encode(sk).decode("ascii"),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _snapshot_dir(root: Path) -> dict[str, bytes]:
    return {
        item.relative_to(root).as_posix(): item.read_bytes()
        for item in sorted(root.rglob("*"))
        if item.is_file()
    }


def _create_sample_pack_dir(root: Path) -> Path:
    pack_dir = root / "sample-pack"
    (pack_dir / "nested").mkdir(parents=True)
    (pack_dir / "pack.json").write_text(
        json.dumps({"name": "sample-pack", "version": "1.0.0", "steps": []}, sort_keys=True),
        encoding="utf-8",
    )
    (pack_dir / "README.md").write_text("Sample pack documentation.\n", encoding="utf-8")
    (pack_dir / "nested" / "helper.txt").write_text("deterministic payload", encoding="utf-8")
    return pack_dir


def test_full_ephemeral_keygen_cli_json_manifest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise genuine ephemeral keygen -> sign -> verify -> tamper reject via CLI."""
    manifest = tmp_path / "pack.json"
    original_bytes = b'{"name":"demo-pack","version":"0.1.0","steps":[]}\n'
    manifest.write_bytes(original_bytes)

    exit_code = main(["sign-verify", str(manifest), "--json"])
    captured = capsys.readouterr()

    assert exit_code == 0, captured.err
    receipt = json.loads(captured.out)
    assert receipt["schema_version"] == SIGN_VERIFY_SCHEMA_VERSION
    assert receipt["ok"] is True
    assert receipt["verdict"] == "PASS"
    assert receipt["alg"] == DEFAULT_PQC_ALG
    assert receipt["digest_alg"] == DEFAULT_DIGEST_ALG
    assert receipt["target_kind"] == "file"
    assert receipt["file_count"] == 1
    assert receipt["payload_sha384"] == hashlib.sha384(original_bytes).hexdigest()
    assert receipt["stages"]["sign"]["ok"] is True
    assert receipt["stages"]["verify"]["ok"] is True
    assert receipt["stages"]["verify"]["digest_match"] is True
    assert receipt["stages"]["tamper_check"]["ok"] is True
    assert receipt["stages"]["tamper_check"]["payload_tamper"]["error"] == "SIGNATURE_INVALID"
    assert receipt["stages"]["tamper_check"]["signature_tamper"]["error"] == "SIGNATURE_INVALID"
    assert receipt["stages"]["tamper_check"]["deprecated_alg_check"]["error"] == "DEPRECATED_ALG_BLOCKED"
    assert receipt["receipt_sha384"] == compute_receipt_sha384(receipt)
    assert manifest.read_bytes() == original_bytes
    assert "secret_key" not in captured.out.lower()


def test_pack_directory_audit_preserves_source_and_writes_envelope(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """Audit a multi-file pack directory, write detached envelope atomically, and verify immutability."""
    pack_dir = _create_sample_pack_dir(tmp_path)
    before = _snapshot_dir(pack_dir)
    envelope_out = tmp_path / "out" / "pack.envelope.json"
    pk, sk = slh_dsa_keypair
    sk_b64 = base64.b64encode(sk).decode("ascii")

    receipt = audit_pack_sign_verify(
        pack_dir,
        keypair=slh_dsa_keypair,
        key_id="dir-audit-key",
        deterministic=True,
        output_envelope=envelope_out,
    )

    assert receipt["ok"] is True
    assert receipt["verdict"] == "PASS"
    assert receipt["target_kind"] == "directory"
    assert receipt["file_count"] == 3
    assert receipt["key_id"] == "dir-audit-key"
    assert receipt["public_key_sha384"] == compute_public_key_fingerprint_sha384(pk)
    assert _snapshot_dir(pack_dir) == before
    assert envelope_out.is_file()
    assert receipt["envelope"]["output_path"] == str(envelope_out.resolve())

    # Never leak secret key bytes into the receipt
    receipt_json = json.dumps(receipt, sort_keys=True)
    assert sk_b64[:32] not in receipt_json
    assert sk.hex()[:32] not in receipt_json

    # Detached envelope independently verifies against the canonicalized directory payload
    env_dict = json.loads(envelope_out.read_text(encoding="utf-8"))
    assert env_dict["schema_version"] == PACK_ENVELOPE_SCHEMA_VERSION
    assert env_dict["alg"] == DEFAULT_PQC_ALG
    assert env_dict["digest_alg"] == DEFAULT_DIGEST_ALG
    env = PackEnvelopeV2.from_dict(env_dict)
    canonical = canonicalize_target_payload(pack_dir)
    res = verify_pack_envelope(canonical.payload_bytes, env, public_key=pk, pqc_strict=True)
    assert res.ok is True
    assert res.payload_digest == receipt["payload_sha384"]


def test_direct_invocation_plain_text_and_key_file(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Support direct main([<pack_path>]) plain-English output using --key-file."""
    manifest = tmp_path / "pack.json"
    manifest.write_text('{"name":"plain","steps":[]}', encoding="utf-8")
    key_file = _write_key_file(tmp_path / "signing-key.json", slh_dsa_keypair, key_id="cli-file-key")

    exit_code = main([str(manifest), "--key-file", str(key_file)])
    captured = capsys.readouterr()

    assert exit_code == 0, captured.err
    assert "FIPS 205 Sign-Verify Audit: PASS" in captured.out
    assert "Stage 1 Sign:     PASS" in captured.out
    assert "Stage 2 Verify:   PASS" in captured.out
    assert "Stage 3 Tamper:   PASS" in captured.out
    assert "cli-file-key" in captured.out
    # Ensure secret key content never leaks into stdout
    sk_b64 = base64.b64encode(slh_dsa_keypair[1]).decode("ascii")
    assert sk_b64[:32] not in captured.out


def test_fail_closed_on_deprecated_and_unsupported_algorithms(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject deprecated ed25519 and legacy sha1/md5 algorithms fail-closed."""
    manifest = tmp_path / "pack.json"
    manifest.write_text('{"name":"alg-check","steps":[]}', encoding="utf-8")

    rc_ed = main([str(manifest), "--alg", "ed25519", "--json"])
    cap_ed = capsys.readouterr()
    assert rc_ed != 0
    err_ed = json.loads(cap_ed.err)
    assert err_ed["ok"] is False
    assert err_ed["error_code"] == "DEPRECATED_ALG_BLOCKED"

    rc_md5 = main([str(manifest), "--digest-alg", "md5", "--json"])
    cap_md5 = capsys.readouterr()
    assert rc_md5 != 0
    err_md5 = json.loads(cap_md5.err)
    assert err_md5["ok"] is False
    assert err_md5["error_code"] == "UNSUPPORTED_DIGEST_ALG"


def test_fail_closed_on_missing_target_and_empty_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return structured non-zero error for missing targets and empty pack directories."""
    missing = tmp_path / "does-not-exist.json"
    rc_missing = main(["sign-verify", str(missing), "--json"])
    cap_missing = capsys.readouterr()
    assert rc_missing != 0
    err_missing = json.loads(cap_missing.err)
    assert err_missing["ok"] is False
    assert err_missing["error_code"] == "target_not_found"

    empty_dir = tmp_path / "empty-pack"
    empty_dir.mkdir()
    with pytest.raises(SignVerifyError) as exc_info:
        audit_pack_sign_verify(empty_dir)
    assert exc_info.value.error_code == "empty_directory"


def test_depot_uri_registry_root_resolution(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Resolve depot:// URIs through PackRegistry airlock via --registry-root."""
    ns_dir = tmp_path / "custom"
    ns_dir.mkdir()
    (ns_dir / "hello.json").write_text('{"name":"hello","steps":[]}', encoding="utf-8")
    key_file = _write_key_file(tmp_path / "uri-key.json", slh_dsa_keypair, key_id="uri-key")

    rc = main(
        [
            "sign-verify",
            "depot://custom/hello",
            "--registry-root",
            f"custom={ns_dir}",
            "--key-file",
            str(key_file),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    receipt = json.loads(captured.out)
    assert receipt["ok"] is True
    assert receipt["target"] == "depot://custom/hello"
    assert receipt["receipt_sha384"] == compute_receipt_sha384(receipt)
