"""Adversarial falsification & behavioral tests for PQC dual-signature migration verifier."""

from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from smartscript_depot.verification.certificate import (
    POLICY_DUAL_OPTIONAL,
    POLICY_DUAL_REQUIRED,
    POLICY_PQC_ONLY,
    DualSigMigrationReceipt,
    seal_proof_certificate,
    verify_certificate_dual_sig_migration,
    verify_proof_certificate,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    ed25519_generate_keypair,
    ed25519_sign,
    ed25519_verify,
    sign_dual_sig_bundle,
    verify_dual_sig_migration,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair as slh_dsa_generate_keypair

_SAMPLE_PAYLOAD = {
    "pack_id": "demo/pqc-migration-pack",
    "version": "1.2.0",
    "steps": [{"id": "s1", "kind": "deterministic"}],
}


@pytest.fixture(scope="module")
def crypto_keys() -> dict[str, bytes]:
    """Generate deterministic Ed25519 and SLH-DSA keypairs once per module."""
    ed_pk, ed_sk = ed25519_generate_keypair(seed=b"\x11" * 32)
    ed_pk_other, ed_sk_other = ed25519_generate_keypair(seed=b"\x22" * 32)
    slh_pk, slh_sk = slh_dsa_generate_keypair(
        alg="slh-dsa-shake-256f",
        sk_seed=b"\x33" * 32,
        sk_prf=b"\x44" * 32,
        pk_seed=b"\x55" * 32,
    )
    slh_pk_other, slh_sk_other = slh_dsa_generate_keypair(
        alg="slh-dsa-shake-256f",
        sk_seed=b"\x66" * 32,
        sk_prf=b"\x77" * 32,
        pk_seed=b"\x88" * 32,
    )
    return {
        "ed_pk": ed_pk,
        "ed_sk": ed_sk,
        "ed_pk_other": ed_pk_other,
        "ed_sk_other": ed_sk_other,
        "slh_pk": slh_pk,
        "slh_sk": slh_sk,
        "slh_pk_other": slh_pk_other,
        "slh_sk_other": slh_sk_other,
    }


def test_rfc8032_ed25519_test_vector_1() -> None:
    """Verify pure-Python Ed25519 against RFC 8032 Section 7.1 Test Vector 1 (empty message)."""
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    expected_pk = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    pk, sk = ed25519_generate_keypair(seed=seed)
    assert pk == expected_pk
    sig = ed25519_sign(sk, b"")
    assert sig == expected_sig
    assert ed25519_verify(pk, b"", sig) is True
    assert ed25519_verify(pk, b"tampered", sig) is False


def test_dual_required_passes_and_blocks_downgrade_stripping(crypto_keys: dict[str, bytes]) -> None:
    """Under dual_required: dual-signed passes; stripping SLH-DSA or Ed25519 fails closed."""
    bundle = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
        slh_dsa_secret_key=crypto_keys["slh_sk"],
        ed25519_key_id="ed-v1",
        slh_dsa_key_id="slh-v1",
        deterministic=True,
    )

    ok_receipt = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        bundle,
        policy_mode=POLICY_DUAL_REQUIRED,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert isinstance(ok_receipt, DualSigMigrationReceipt)
    assert ok_receipt.valid is True
    assert ok_receipt.downgrade_blocked is False
    assert ok_receipt.ed25519_valid is True
    assert ok_receipt.slh_dsa_valid is True
    assert ok_receipt.reason == "OK"

    # Downgrade stripping attack: strip SLH-DSA signature under dual_required
    stripped_slh = replace(bundle, slh_dsa_signature_b64=None, slh_dsa_payload_digest=None)
    downgrade_receipt = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        stripped_slh,
        policy_mode=POLICY_DUAL_REQUIRED,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert downgrade_receipt.valid is False
    assert downgrade_receipt.downgrade_blocked is True
    assert "DOWNGRADE_BLOCKED_MISSING_SLH_DSA" in downgrade_receipt.reasons

    # Stripping Ed25519 under dual_required also fails closed
    stripped_ed = replace(bundle, ed25519_signature_b64=None, ed25519_payload_digest=None)
    missing_ed_receipt = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        stripped_ed,
        policy_mode=POLICY_DUAL_REQUIRED,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert missing_ed_receipt.valid is False
    assert "MISSING_ED25519_SIGNATURE" in missing_ed_receipt.reasons


def test_pqc_only_rejects_ed25519_only_and_accepts_slh_dsa(crypto_keys: dict[str, bytes]) -> None:
    """Under pqc_only: Ed25519-only is rejected fail-closed with downgrade_blocked=True."""
    ed_only_bundle = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
        ed25519_key_id="ed-v1",
    )
    rejected = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        ed_only_bundle,
        policy_mode=POLICY_PQC_ONLY,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert rejected.valid is False
    assert rejected.downgrade_blocked is True
    assert rejected.reason == "DOWNGRADE_BLOCKED_PQC_ONLY"

    slh_only_bundle = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        slh_dsa_secret_key=crypto_keys["slh_sk"],
        slh_dsa_key_id="slh-v1",
        deterministic=True,
    )
    accepted = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        slh_only_bundle,
        policy_mode=POLICY_PQC_ONLY,
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert accepted.valid is True
    assert accepted.downgrade_blocked is False
    assert accepted.slh_dsa_valid is True
    assert accepted.ed25519_valid is None


def test_dual_optional_and_adversarial_failures(crypto_keys: dict[str, bytes]) -> None:
    """Under dual_optional: valid single/dual pass; digest mismatch, bad policy, forgery fail."""
    ed_only = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
    )
    slh_only = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        slh_dsa_secret_key=crypto_keys["slh_sk"],
        deterministic=True,
    )
    dual = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
        slh_dsa_secret_key=crypto_keys["slh_sk"],
        deterministic=True,
    )

    assert verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        ed_only,
        policy_mode=POLICY_DUAL_OPTIONAL,
        ed25519_public_key=crypto_keys["ed_pk"],
    ).valid is True
    assert verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        slh_only,
        policy_mode=POLICY_DUAL_OPTIONAL,
        slh_dsa_public_key=crypto_keys["slh_pk"],
    ).valid is True
    assert verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        dual,
        policy_mode=POLICY_DUAL_OPTIONAL,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    ).valid is True

    # Unknown policy mode fails closed
    bad_policy = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        dual,
        policy_mode="legacy_bypass",
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert bad_policy.valid is False
    assert bad_policy.reason == "UNKNOWN_POLICY_MODE"

    # Mismatched payload digest between Ed25519 and SLH-DSA fails closed
    mismatched_digest = replace(dual, ed25519_payload_digest="0" * 96)
    mismatch_receipt = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        mismatched_digest,
        policy_mode=POLICY_DUAL_OPTIONAL,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert mismatch_receipt.valid is False
    assert "ED25519_PAYLOAD_DIGEST_MISMATCH" in mismatch_receipt.reasons
    assert "DUAL_SIG_DIGEST_BINDING_MISMATCH" in mismatch_receipt.reasons

    # Tampered Ed25519 signature fails closed
    raw_ed_sig = bytearray(base64.b64decode(dual.ed25519_signature_b64 or ""))
    raw_ed_sig[0] ^= 0xFF
    forged_ed = replace(dual, ed25519_signature_b64=base64.b64encode(bytes(raw_ed_sig)).decode())
    forged_receipt = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        forged_ed,
        policy_mode=POLICY_DUAL_OPTIONAL,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert forged_receipt.valid is False
    assert forged_receipt.ed25519_valid is False
    assert "ED25519_SIGNATURE_INVALID" in forged_receipt.reasons

    # Wrong SLH-DSA public key fails closed
    wrong_key = verify_dual_sig_migration(
        _SAMPLE_PAYLOAD,
        dual,
        policy_mode=POLICY_DUAL_OPTIONAL,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk_other"],
    )
    assert wrong_key.valid is False
    assert wrong_key.slh_dsa_valid is False
    assert "SLH_DSA_SIGNATURE_INVALID" in wrong_key.reasons


def test_certificate_integration_fail_closed(crypto_keys: dict[str, bytes]) -> None:
    """StaticProofCertificateV1.verify_integrity and verify_proof_certificate enforce dual-sig."""
    hmac_key = "test-cert-hmac-key-ss-w6-3"
    cert = seal_proof_certificate(
        manifest=_SAMPLE_PAYLOAD,
        manifest_id="demo/pqc-migration-pack",
        effect_result={"ok": True, "inferred_effects": ("read",), "declared_effects": ("read",)},
        taint_result={"ok": True},
        bounds_result={"ok": True, "max_depth_bound": 2, "max_cost_usd_bound": 0.1},
        policy_dict={"pqc": "dual_required"},
        key=hmac_key,
    )

    dual_bundle = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
        slh_dsa_secret_key=crypto_keys["slh_sk"],
        deterministic=True,
    )
    ed_only_bundle = sign_dual_sig_bundle(
        _SAMPLE_PAYLOAD,
        ed25519_secret_key=crypto_keys["ed_sk"],
    )

    # Passes with valid dual-sig bundle under dual_required
    assert cert.verify_integrity(
        manifest=_SAMPLE_PAYLOAD,
        key=hmac_key,
        dual_sig_bundle=dual_bundle,
        dual_sig_policy_mode=POLICY_DUAL_REQUIRED,
        dual_sig_ed25519_public_key=crypto_keys["ed_pk"],
        dual_sig_slh_dsa_public_key=crypto_keys["slh_pk"],
    ) is True
    assert verify_proof_certificate(
        cert.to_dict(),
        manifest=_SAMPLE_PAYLOAD,
        key=hmac_key,
        dual_sig_bundle=dual_bundle.to_dict(),
        dual_sig_policy_mode=POLICY_DUAL_REQUIRED,
        dual_sig_ed25519_public_key=crypto_keys["ed_pk"],
        dual_sig_slh_dsa_public_key=crypto_keys["slh_pk"],
    ) is True

    # Fails closed when Ed25519-only bundle is presented under dual_required or pqc_only
    assert cert.verify_integrity(
        manifest=_SAMPLE_PAYLOAD,
        key=hmac_key,
        dual_sig_bundle=ed_only_bundle,
        dual_sig_policy_mode=POLICY_DUAL_REQUIRED,
        dual_sig_ed25519_public_key=crypto_keys["ed_pk"],
        dual_sig_slh_dsa_public_key=crypto_keys["slh_pk"],
    ) is False
    assert verify_proof_certificate(
        cert,
        manifest=_SAMPLE_PAYLOAD,
        key=hmac_key,
        dual_sig_bundle=ed_only_bundle,
        dual_sig_policy_mode=POLICY_PQC_ONLY,
        dual_sig_ed25519_public_key=crypto_keys["ed_pk"],
        dual_sig_slh_dsa_public_key=crypto_keys["slh_pk"],
    ) is False

    # Helper returns structured DualSigMigrationReceipt
    receipt = verify_certificate_dual_sig_migration(
        cert,
        manifest=_SAMPLE_PAYLOAD,
        bundle=ed_only_bundle,
        policy_mode=POLICY_PQC_ONLY,
        ed25519_public_key=crypto_keys["ed_pk"],
        slh_dsa_public_key=crypto_keys["slh_pk"],
    )
    assert receipt.valid is False
    assert receipt.downgrade_blocked is True
    assert receipt.to_dict()["reason"] == "DOWNGRADE_BLOCKED_PQC_ONLY"
