"""Tests for pure-stdlib FIPS 205 SLH-DSA + SHA-384 archive signature verifier (SS-W21-2 #269)."""

from __future__ import annotations

import pathlib
import re

import pytest

from smartscript_depot.verification.pqc_slh_dsa import (
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    SLH_DSA_SHAKE_256S,
    SUPPORTED_SLH_DSA_PARAMS,
    compute_public_key_fingerprint_sha384,
    generate_keypair,
    is_approved_slh_dsa_param_set,
)
from smartscript_depot.verification.slh_dsa_archive_verifier import (
    APPROVED_SLH_DSA_PARAMETER_SETS,
    REASON_INVALID_PAYLOAD_DIGEST,
    REASON_INVALID_PUBLIC_KEY_LENGTH,
    REASON_INVALID_SIGNATURE_ENCODING,
    REASON_INVALID_SIGNATURE_LENGTH,
    REASON_MISSING_PUBLIC_KEY,
    REASON_MISSING_SIGNATURE,
    REASON_PAYLOAD_DIGEST_MISMATCH,
    REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH,
    REASON_SIGNATURE_VERIFICATION_FAILED,
    REASON_UNAPPROVED_PARAMETER_SET,
    SHA384_HEX_LENGTH,
    SLHDSAArchiveEnvelope,
    SLHDSAVerificationReceipt,
    compute_archive_sha384,
    compute_receipt_sha384,
    sign_slh_dsa_archive,
    verify_slh_dsa_archive,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SAMPLE_PAYLOAD = b"smartscript-depot-archive-v0.27.0-slh-dsa-sha384-payload"
FIXED_CREATED_UTC = "2027-01-01T00:00:00Z"
FIXED_VERIFIED_UTC = "2027-01-01T00:00:01Z"


@pytest.fixture(scope="module")
def sha2_256f_signed() -> tuple[bytes, bytes, SLHDSAArchiveEnvelope]:
    pk, sk = generate_keypair(
        "slh-dsa-sha2-256f",
        sk_seed=b"\x01" * 32,
        sk_prf=b"\x02" * 32,
        pk_seed=b"\x03" * 32,
    )
    envelope = sign_slh_dsa_archive(
        SAMPLE_PAYLOAD,
        secret_key=sk,
        public_key=pk,
        parameter_set="SLH-DSA-SHA2-256f",
        archive_id="archive-sha2-256f",
        metadata={"release": "v0.27.0"},
        deterministic=True,
        created_utc=FIXED_CREATED_UTC,
    )
    return pk, sk, envelope


@pytest.fixture(scope="module")
def shake_256s_signed() -> tuple[bytes, bytes, SLHDSAArchiveEnvelope]:
    pk, sk = generate_keypair(
        "slh-dsa-shake-256s",
        sk_seed=b"\x11" * 32,
        sk_prf=b"\x22" * 32,
        pk_seed=b"\x33" * 32,
    )
    envelope = sign_slh_dsa_archive(
        SAMPLE_PAYLOAD,
        secret_key=sk,
        public_key=pk,
        parameter_set="SLH-DSA-SHAKE-256s",
        archive_id="archive-shake-256s",
        metadata={"release": "v0.27.0"},
        deterministic=True,
        created_utc=FIXED_CREATED_UTC,
    )
    return pk, sk, envelope


def test_fips_205_parameter_sets_registered() -> None:
    assert "slh-dsa-sha2-256f" in SUPPORTED_SLH_DSA_PARAMS
    assert "slh-dsa-shake-256f" in SUPPORTED_SLH_DSA_PARAMS
    assert "slh-dsa-shake-256s" in SUPPORTED_SLH_DSA_PARAMS
    assert SUPPORTED_SLH_DSA_PARAMS["slh-dsa-sha2-256f"] == SLH_DSA_SHA2_256F
    assert SUPPORTED_SLH_DSA_PARAMS["slh-dsa-shake-256f"] == SLH_DSA_SHAKE_256F
    assert SUPPORTED_SLH_DSA_PARAMS["slh-dsa-shake-256s"] == SLH_DSA_SHAKE_256S
    assert SLH_DSA_SHAKE_256S.n == 32
    assert SLH_DSA_SHAKE_256S.sig_bytes == 29792
    assert SLH_DSA_SHAKE_256S.pk_bytes == 64
    assert SLH_DSA_SHAKE_256S.sk_bytes == 128
    assert is_approved_slh_dsa_param_set("SLH-DSA-SHA2-256f")
    assert is_approved_slh_dsa_param_set("SLH-DSA-SHAKE-256s")
    assert not is_approved_slh_dsa_param_set("ed25519")
    assert not is_approved_slh_dsa_param_set("")
    assert "slh-dsa-sha2-256f" in APPROVED_SLH_DSA_PARAMETER_SETS
    assert "slh-dsa-shake-256s" in APPROVED_SLH_DSA_PARAMETER_SETS


def test_valid_sha2_256f_archive_verifies(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    pk, _sk, envelope = sha2_256f_signed
    receipt = verify_slh_dsa_archive(
        SAMPLE_PAYLOAD,
        envelope,
        expected_pk_fingerprint_sha384=compute_public_key_fingerprint_sha384(pk),
        verified_at_utc=FIXED_VERIFIED_UTC,
    )
    assert isinstance(receipt, SLHDSAVerificationReceipt)
    assert receipt.verified is True
    assert receipt.parameter_set == "SLH-DSA-SHA2-256f"
    assert receipt.payload_sha384 == compute_archive_sha384(SAMPLE_PAYLOAD)
    assert len(receipt.payload_sha384) == SHA384_HEX_LENGTH
    assert receipt.reason_codes == ()
    assert len(receipt.receipt_sha384) == SHA384_HEX_LENGTH
    assert receipt.verified_at_utc == FIXED_VERIFIED_UTC
    assert receipt.receipt_sha384 == compute_receipt_sha384(
        verified=True,
        parameter_set=receipt.parameter_set,
        payload_sha384=receipt.payload_sha384,
        reason_codes=receipt.reason_codes,
        verified_at_utc=receipt.verified_at_utc,
        archive_id=receipt.archive_id,
        public_key_fingerprint_sha384=receipt.public_key_fingerprint_sha384,
    )


def test_valid_shake_256s_archive_verifies(
    shake_256s_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    pk, _sk, envelope = shake_256s_signed
    receipt = verify_slh_dsa_archive(
        SAMPLE_PAYLOAD,
        envelope,
        expected_pk_fingerprint_sha384=compute_public_key_fingerprint_sha384(pk),
        verified_at_utc=FIXED_VERIFIED_UTC,
    )
    assert receipt.verified is True
    assert receipt.parameter_set == "SLH-DSA-SHAKE-256s"
    assert receipt.payload_sha384 == compute_archive_sha384(SAMPLE_PAYLOAD)
    assert receipt.reason_codes == ()
    assert len(receipt.receipt_sha384) == SHA384_HEX_LENGTH
    assert receipt.verified_at_utc == FIXED_VERIFIED_UTC


def test_envelope_dict_round_trip_verifies(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    data = envelope.to_dict()
    reloaded = SLHDSAArchiveEnvelope.from_dict(data)
    receipt = verify_slh_dsa_archive(SAMPLE_PAYLOAD, reloaded, verified_at_utc=FIXED_VERIFIED_UTC)
    assert receipt.verified is True
    assert receipt.reason_codes == ()


@pytest.mark.parametrize(
    "bad_param",
    ["ed25519", "rsa-2048", "ecdsa-p256", "slh-dsa-weak-128", ""],
)
def test_unapproved_parameter_set_fails_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
    bad_param: str,
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    bad_env = SLHDSAArchiveEnvelope(
        parameter_set=bad_param,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=envelope.signature_bytes,
        public_key=envelope.public_key,
        archive_id=envelope.archive_id,
    )
    receipt = verify_slh_dsa_archive(SAMPLE_PAYLOAD, bad_env, verified_at_utc=FIXED_VERIFIED_UTC)
    assert receipt.verified is False
    assert REASON_UNAPPROVED_PARAMETER_SET in receipt.reason_codes


def test_one_byte_tampered_payload_fails_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    tampered = bytearray(SAMPLE_PAYLOAD)
    tampered[0] ^= 0x01
    receipt = verify_slh_dsa_archive(bytes(tampered), envelope, verified_at_utc=FIXED_VERIFIED_UTC)
    assert receipt.verified is False
    assert receipt.reason_codes == (REASON_PAYLOAD_DIGEST_MISMATCH,)


def test_missing_signature_fails_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    missing_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=b"",
        signature_hex="",
        public_key=envelope.public_key,
        archive_id=envelope.archive_id,
    )
    receipt = verify_slh_dsa_archive(SAMPLE_PAYLOAD, missing_env, verified_at_utc=FIXED_VERIFIED_UTC)
    assert receipt.verified is False
    assert receipt.reason_codes == (REASON_MISSING_SIGNATURE,)


def test_invalid_signature_encoding_and_length_fail_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    bad_hex_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_hex="not-valid-hex!!!",
        public_key=envelope.public_key,
    )
    rec_hex = verify_slh_dsa_archive(SAMPLE_PAYLOAD, bad_hex_env, verified_at_utc=FIXED_VERIFIED_UTC)
    assert rec_hex.verified is False
    assert REASON_INVALID_SIGNATURE_ENCODING in rec_hex.reason_codes

    short_sig_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=b"\x00" * 16,
        public_key=envelope.public_key,
    )
    rec_len = verify_slh_dsa_archive(SAMPLE_PAYLOAD, short_sig_env, verified_at_utc=FIXED_VERIFIED_UTC)
    assert rec_len.verified is False
    assert REASON_INVALID_SIGNATURE_LENGTH in rec_len.reason_codes


def test_invalid_digest_missing_key_and_fingerprint_mismatch_fail_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    bad_digest_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384="zz-not-sha384",
        signature_bytes=envelope.signature_bytes,
        public_key=envelope.public_key,
    )
    assert REASON_INVALID_PAYLOAD_DIGEST in verify_slh_dsa_archive(SAMPLE_PAYLOAD, bad_digest_env).reason_codes

    no_key_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=envelope.signature_bytes,
        public_key=b"",
    )
    assert REASON_MISSING_PUBLIC_KEY in verify_slh_dsa_archive(SAMPLE_PAYLOAD, no_key_env).reason_codes

    bad_key_len_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=envelope.signature_bytes,
        public_key=b"\x00" * 12,
    )
    assert REASON_INVALID_PUBLIC_KEY_LENGTH in verify_slh_dsa_archive(SAMPLE_PAYLOAD, bad_key_len_env).reason_codes

    rec_fp = verify_slh_dsa_archive(
        SAMPLE_PAYLOAD,
        envelope,
        expected_pk_fingerprint_sha384="0" * SHA384_HEX_LENGTH,
    )
    assert rec_fp.verified is False
    assert REASON_PUBLIC_KEY_FINGERPRINT_MISMATCH in rec_fp.reason_codes


def test_flipped_signature_byte_fails_closed(
    sha2_256f_signed: tuple[bytes, bytes, SLHDSAArchiveEnvelope],
) -> None:
    _pk, _sk, envelope = sha2_256f_signed
    corrupted = bytearray(envelope.signature_bytes)
    corrupted[0] ^= 0xFF
    bad_env = SLHDSAArchiveEnvelope(
        parameter_set=envelope.parameter_set,
        payload_sha384=envelope.payload_sha384,
        signature_bytes=bytes(corrupted),
        public_key=envelope.public_key,
        archive_id=envelope.archive_id,
    )
    receipt = verify_slh_dsa_archive(SAMPLE_PAYLOAD, bad_env, verified_at_utc=FIXED_VERIFIED_UTC)
    assert receipt.verified is False
    assert receipt.reason_codes == (REASON_SIGNATURE_VERIFICATION_FAILED,)


def test_repo_invariants_do_router_and_zero_fractalpus_imports() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert loc <= 250, f"do_router.py exceeded 250 LOC: {loc}"

    import_re = re.compile(r"^\s*(?:import|from)\s+fractalpus\b", re.MULTILINE)
    src_root = REPO_ROOT / "src" / "smartscript_depot"
    hits = [
        str(p.relative_to(REPO_ROOT))
        for p in src_root.rglob("*.py")
        if import_re.search(p.read_text(encoding="utf-8"))
    ]
    assert hits == [], f"Unexpected fractalpus imports in src/smartscript_depot: {hits}"
