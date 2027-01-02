"""Behavioral fail-closed tests for RSI-SS2-1: FIPS 205 Signature & Digest Gate.

Uses genuine FIPS 205 SLH-DSA key generation, signing, and verification with
zero mocks or stubs.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.security.verify_signature_gate import (
    extract_signature_claims,
    strip_signature_claims,
    verify_signature_gate,
)
from smartscript_depot.verification import (
    VerificationPolicy,
    verify_manifest_static,
)
from smartscript_depot.verification.certificate import verify_proof_certificate
from smartscript_depot.verification.contribution_gate import (
    DEFAULT_TARGET_REPO,
    compute_pack_sha256,
    verify_contribution,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    canonicalize_pack_payload,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair


@pytest.fixture(scope="module")
def pqc_keypair() -> tuple[bytes, bytes]:
    """Generate one genuine FIPS 205 SLH-DSA keypair shared across module tests."""
    return generate_keypair(DEFAULT_PQC_ALG)


def _base_pack(pack_id: str = "local.siggate.demo") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": "siggate-demo",
        "description": "Minimal valid pack for signature gate tests.",
        "steps": [
            {
                "id": "step_a",
                "gear": "S0",
                "op": "const",
                "params": {"value": "hello"},
            }
        ],
    }


def _write_json(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _run_cli_json(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> tuple[int, dict[str, Any]]:
    rc = cli_main(argv)
    captured = capsys.readouterr()
    payload = json.loads(captured.out) if captured.out.strip() else {}
    return rc, payload


def test_unsigned_pack_allowed_by_default_and_blocked_when_required() -> None:
    pack = _base_pack()
    res_default = verify_signature_gate(pack)
    assert res_default.ok is True
    assert res_default.signature_present is False
    assert res_default.signature_verified is False
    assert res_default.digest_present is False
    assert res_default.digest_verified is None
    assert res_default.reason == "UNSIGNED_PACK"

    res_required = verify_signature_gate(pack, require_signature=True)
    assert res_required.ok is False
    assert res_required.signature_present is False
    assert res_required.signature_verified is False
    assert res_required.reason == "SIGNATURE_REQUIRED_MISSING"


def test_steps_schema_sha256_is_not_misidentified_as_pack_digest() -> None:
    pack = _base_pack("local.schema.sha256")
    pack["steps"][0]["params"] = {
        "schema": {
            "type": "object",
            "properties": {"sha256": {"type": "string"}, "signature": {"type": "string"}},
        }
    }
    claims = extract_signature_claims(pack)
    assert claims["checked_fields"] == ()
    assert claims["digests"] == []
    assert claims["sig_fields"] == {}

    res = verify_signature_gate(pack)
    assert res.ok is True
    assert res.digest_present is False
    assert res.signature_present is False
    assert res.reason == "UNSIGNED_PACK"


@pytest.mark.parametrize(
    ("mutated_fields", "expected_reason"),
    [
        ({"envelope": "not-a-dict"}, "MALFORMED_SIGNATURE_FIELD"),
        ({"sig_b64": 123}, "MALFORMED_SIGNATURE_FIELD"),
        ({"sig_b64": ""}, "MALFORMED_SIGNATURE_FIELD"),
        ({"signature": 42}, "MALFORMED_SIGNATURE_FIELD"),
        ({"sha384": "not-hex"}, "INVALID_DIGEST_FORMAT"),
        ({"sha256": "abcd"}, "INVALID_DIGEST_FORMAT"),
        ({"sha384": "00" * 48}, "DIGEST_MISMATCH"),
        ({"sha256": "00" * 32}, "DIGEST_MISMATCH"),
        ({"sha384": "ab" * 48}, "DIGEST_MISMATCH"),
        ({"alg": "ed25519", "sig_b64": "QUFBQQ=="}, "DEPRECATED_ALG_BLOCKED"),
        ({"alg": "SLH-DSA-SHA2-128s", "sig_b64": "QUFBQQ=="}, "UNSUPPORTED_SIGNATURE_ALG"),
        ({"alg": "rsa-2048", "sig_b64": "QUFBQQ=="}, "UNSUPPORTED_SIGNATURE_ALG"),
        ({"alg": "none", "sig_b64": "QUFBQQ=="}, "UNSUPPORTED_SIGNATURE_ALG"),
    ],
)
def test_fail_closed_on_malformed_forged_deprecated_and_unsupported_claims(
    mutated_fields: dict[str, Any],
    expected_reason: str,
) -> None:
    pack = {**_base_pack(), **mutated_fields}
    res = verify_signature_gate(pack)
    assert res.ok is False
    assert res.signature_verified is False
    assert res.reason == expected_reason


def test_valid_digest_only_passes_unsigned_and_fails_when_signature_required() -> None:
    pack = _base_pack()
    unsigned_bytes = canonicalize_pack_payload(strip_signature_claims(pack))
    pack["sha384"] = hashlib.sha384(unsigned_bytes).hexdigest()

    res = verify_signature_gate(pack)
    assert res.ok is True
    assert res.digest_present is True
    assert res.digest_verified is True
    assert res.signature_present is False
    assert res.signature_verified is False
    assert res.reason == "UNSIGNED_PACK"

    res_req = verify_signature_gate(pack, require_signature=True)
    assert res_req.ok is False
    assert res_req.reason == "SIGNATURE_REQUIRED_MISSING"


def test_missing_public_key_and_untrusted_key_fail_closed(
    pqc_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = pqc_keypair
    pack = _base_pack()
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-trusted-1", deterministic=True)
    signed_pack = {**pack, "pack_envelope_v2": env.to_dict()}

    res_no_pk = verify_signature_gate(signed_pack)
    assert res_no_pk.ok is False
    assert res_no_pk.reason == "MISSING_PUBLIC_KEY"

    res_untrusted = verify_signature_gate(signed_pack, trusted_keys={"other-key": pk})
    assert res_untrusted.ok is False
    assert res_untrusted.reason == "UNTRUSTED_KEY"

    res_ok = verify_signature_gate(signed_pack, trusted_keys={"key-trusted-1": pk})
    assert res_ok.ok is True
    assert res_ok.signature_present is True
    assert res_ok.signature_verified is True
    assert res_ok.digest_verified is True
    assert res_ok.reason is None


def test_tampered_payload_or_signature_fails_closed(
    pqc_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = pqc_keypair
    pack = _base_pack()
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-1", deterministic=True)

    tampered_pack = {**pack, "description": "TAMPERED"}
    res_tampered_payload = verify_signature_gate(tampered_pack, envelope=env, public_key=pk)
    assert res_tampered_payload.ok is False
    assert res_tampered_payload.signature_verified is False
    assert res_tampered_payload.reason == "SIGNATURE_INVALID"

    env_dict = env.to_dict()
    sig_raw = bytearray(base64.b64decode(env_dict["signature_b64"]))
    sig_raw[0] ^= 0xFF
    env_dict["signature_b64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
    res_tampered_sig = verify_signature_gate(pack, envelope=env_dict, public_key=pk)
    assert res_tampered_sig.ok is False
    assert res_tampered_sig.signature_verified is False
    assert res_tampered_sig.reason == "SIGNATURE_INVALID"


def test_cli_verify_forged_unsigned_and_valid_signed_packs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Forged pack MUST fail even WITHOUT --require-signature or --pqc-strict.
    forged_pack = {
        **_base_pack("local.forged"),
        "alg": "SLH-DSA-SHA2-128s",
        "sig_b64": "QUFBQQ==",
        "sha384": "00" * 48,
        "command": "echo TAMPERED",
    }
    forged_path = _write_json(tmp_path / "forged.smartscript.json", forged_pack)
    rc_forged, out_forged = _run_cli_json(capsys, ["verify", str(forged_path), "--json"])
    assert rc_forged == 1
    assert out_forged["ok"] is False
    assert out_forged["static_policy_ok"] is True
    assert out_forged["signature_verified"] is False
    assert out_forged["signature_reason"] in {"DIGEST_MISMATCH", "UNSUPPORTED_SIGNATURE_ALG"}

    # 2. Unsigned pack passes by default with signature_verified=False, UNSIGNED_PACK.
    unsigned_path = _write_json(tmp_path / "unsigned.smartscript.json", _base_pack("local.unsigned"))
    rc_unsigned, out_unsigned = _run_cli_json(capsys, ["verify", str(unsigned_path), "--json"])
    assert rc_unsigned == 0
    assert out_unsigned["ok"] is True
    assert out_unsigned["static_policy_ok"] is True
    assert out_unsigned["signature_verified"] is False
    assert out_unsigned["signature_reason"] == "UNSIGNED_PACK"

    # 3. Unsigned pack fails with --require-signature.
    rc_req, out_req = _run_cli_json(
        capsys, ["verify", "--require-signature", str(unsigned_path), "--json"]
    )
    assert rc_req == 1
    assert out_req["ok"] is False
    assert out_req["signature_verified"] is False
    assert out_req["signature_reason"] == "SIGNATURE_REQUIRED_MISSING"

    # 4. Valid signed pack with detached --envelope + --public-key passes.
    rot = rotate_signing_epoch(
        tmp_path / "keys",
        sk_seed=b"\x11" * 32,
        sk_prf=b"\x22" * 32,
        pk_seed=b"\x33" * 32,
    )
    sk_path = Path(rot["secret_key_path"])
    pk_path = Path(rot["public_key_path"])
    env_path = tmp_path / "unsigned.envelope.json"
    rc_sign, _ = _run_cli_json(
        capsys,
        [
            "sign",
            str(unsigned_path),
            "--key",
            str(sk_path),
            "--out",
            str(env_path),
            "--deterministic",
            "--json",
        ],
    )
    assert rc_sign == 0

    rc_valid, out_valid = _run_cli_json(
        capsys,
        [
            "verify",
            str(unsigned_path),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--require-signature",
            "--json",
        ],
    )
    assert rc_valid == 0
    assert out_valid["ok"] is True
    assert out_valid["static_policy_ok"] is True
    assert out_valid["signature_verified"] is True
    assert out_valid["signature_reason"] is None

    # 5. Embedded pack_envelope_v2 + --public-key passes.
    env_dict = json.loads(env_path.read_text(encoding="utf-8"))
    embedded_pack = _base_pack("local.embedded")
    # Re-sign canonical unsigned_pack for embedded verification
    from smartscript_depot.verification.pqc_key_rotation import load_secret_key

    sk_bytes, key_id, _ = load_secret_key(sk_path)
    embedded_env = sign_pack_envelope(
        embedded_pack, secret_key=sk_bytes, key_id=key_id, deterministic=True
    )
    embedded_pack["pack_envelope_v2"] = embedded_env.to_dict()
    embedded_path = _write_json(tmp_path / "embedded.smartscript.json", embedded_pack)
    rc_emb, out_emb = _run_cli_json(
        capsys,
        [
            "verify",
            str(embedded_path),
            "--public-key",
            str(pk_path),
            "--require-signature",
            "--json",
        ],
    )
    assert rc_emb == 0
    assert out_emb["ok"] is True
    assert out_emb["static_policy_ok"] is True
    assert out_emb["signature_verified"] is True
    assert env_dict["alg"] == DEFAULT_PQC_ALG


def test_certificate_and_contribution_gate_fail_closed_on_forged_pack(
    tmp_path: Path,
    pqc_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = pqc_keypair
    forged_pack = {
        **_base_pack("local.forged.cert"),
        "alg": "SLH-DSA-SHA2-128s",
        "sig_b64": "QUFBQQ==",
        "sha384": "00" * 48,
    }
    report = verify_manifest_static(forged_pack, policy=VerificationPolicy())
    assert report.ok is False
    assert report.static_policy_ok is True
    assert report.signature_verified is False
    assert report.certificate.verified is False
    assert report.certificate.verdict == "VIOLATION"
    assert report.certificate.static_policy_ok is True

    # Valid certificate still fails verify_proof_certificate if require_signature=True on unsigned pack.
    unsigned_pack = _base_pack("local.unsigned.cert")
    ok_report = verify_manifest_static(unsigned_pack, policy=VerificationPolicy())
    assert ok_report.ok is True
    assert (
        verify_proof_certificate(
            ok_report.certificate,
            manifest=unsigned_pack,
            allow_insecure_default_key=True,
        )
        is True
    )
    assert (
        verify_proof_certificate(
            ok_report.certificate,
            manifest=unsigned_pack,
            allow_insecure_default_key=True,
            require_signature=True,
        )
        is False
    )

    # Contribution gate rejects forged pack even with valid test & consent.
    test_file = tmp_path / "test_pack_behavior.py"
    test_file.write_text("def test_real_check():\n    assert len('ok') == 2\n", encoding="utf-8")
    forged_file = _write_json(tmp_path / "forged.json", forged_pack)
    forged_sha = compute_pack_sha256(forged_file)
    consent = {
        "source_repo_name": "acme/demo-packs",
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": forged_sha,
        "consent_phrase": f"I CONSENT TO SHARE SMARTSCRIPTS FROM acme/demo-packs TO {DEFAULT_TARGET_REPO}",
    }
    contrib_forged = verify_contribution(
        forged_file,
        test_paths=[test_file],
        consent_data=consent,
    )
    assert contrib_forged.ok is False
    assert contrib_forged.signature_verified is False
    assert any(f.gate == "signature" for f in contrib_forged.findings)

    # Contribution gate passes valid signed pack when require_signature=True.
    valid_file = _write_json(tmp_path / "valid.json", unsigned_pack)
    valid_sha = compute_pack_sha256(valid_file)
    valid_consent = {
        "source_repo_name": "acme/demo-packs",
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": valid_sha,
        "consent_phrase": f"I CONSENT TO SHARE SMARTSCRIPTS FROM acme/demo-packs TO {DEFAULT_TARGET_REPO}",
    }
    env = sign_pack_envelope(
        valid_file.read_bytes(), secret_key=sk, key_id="contrib-key", deterministic=True
    )
    contrib_valid = verify_contribution(
        valid_file,
        test_paths=[test_file],
        consent_data=valid_consent,
        require_signature=True,
        public_key=pk,
        envelope_data=env.to_dict(),
    )
    assert contrib_valid.ok is True
    assert contrib_valid.static_policy_ok is True
    assert contrib_valid.signature_verified is True
    assert contrib_valid.signature_reason is None
