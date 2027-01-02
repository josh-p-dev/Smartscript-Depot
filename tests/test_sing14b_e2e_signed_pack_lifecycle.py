"""Fast in-process unmocked end-to-end signed-pack lifecycle proof suite (SING-14B).

Exercises genuine NIST FIPS 205 (SLH-DSA-SHAKE-256f) key generation, canonical
PackEnvelopeV2 signing and verification, single-byte tamper fail-closed gates,
untrusted/empty/truncated keys, deprecated-algorithm blocking, KRL/lockfile
revocation checks, sharded depot_index.v2 verification, and signed do.receipt.v1
dry-run publish receipts — with zero mocks, zero subprocesses, and zero network I/O.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.feed.sharded_index_v2 import (
    build_sharded_depot_index_v2,
    verify_sharded_depot_index_v2,
)
from smartscript_depot.meta.verify_slice import verify_do_receipt, verify_slice
from smartscript_depot.verification import pqc_slh_dsa
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_SCHEMA_VERSION,
    LOCKFILE_SCHEMA_VERSION,
    verify_krl_and_lockfile,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    PackEnvelopeV2,
    canonicalize_pack_payload,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SLH_DSA_SHAKE_256F,
    compute_public_key_fingerprint_sha384,
)

_EXPECTED_PK_BYTES = 64
_EXPECTED_SK_BYTES = 128
_EXPECTED_SIG_BYTES = 49856
_EXPECTED_SHA384_HEX_LEN = 96
_EXPECTED_SHA256_HEX_LEN = 64
_FIXED_CREATED_UTC = "2027-01-01T00:00:00Z"


def _build_manifest_payload() -> dict[str, Any]:
    """Construct a minimal Bucket-A-clean smartscript.v2.1 pack manifest."""
    return {
        "schema_version": "smartscript.v2.1",
        "id": "library/sing14b-signed-pack-proof",
        "version": "1.0.0",
        "name": "SING-14B Signed Pack Lifecycle Proof",
        "description": "In-process end-to-end signed-pack lifecycle verification fixture.",
        "trust_tier": "official",
        "updated_utc": _FIXED_CREATED_UTC,
        "capabilities": ["verify", "attest"],
        "steps": [
            {
                "id": "s0_validate",
                "gear": "S0",
                "op": "noop",
                "inputs": {},
            }
        ],
    }


@pytest.fixture(scope="module")
def untrusted_slh_dsa_keypair() -> tuple[bytes, bytes]:
    """Second distinct deterministic genuine SLH-DSA-SHAKE-256f keypair (memoized)."""
    return pqc_slh_dsa.generate_keypair(
        DEFAULT_PQC_ALG,
        sk_seed=bytes([0x61]) * 32,
        sk_prf=bytes([0x62]) * 32,
        pk_seed=bytes([0x63]) * 32,
    )


@pytest.fixture(scope="module")
def signed_pack_bundle(
    tmp_path_factory: pytest.TempPathFactory,
    slh_dsa_shake_256f_keypair: tuple[bytes, bytes],
) -> dict[str, Any]:
    """Create, persist, and SLH-DSA-sign a pack manifest once per module."""
    pk, sk = slh_dsa_shake_256f_keypair
    fingerprint = compute_public_key_fingerprint_sha384(pk)
    key_id = f"slh-dsa:{fingerprint[:24]}"

    pack_root = tmp_path_factory.mktemp("sing14b_pack_root")
    manifest_dir = pack_root / "library"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_file = manifest_dir / "sing14b_signed_pack_proof.smartscript.json"

    manifest = _build_manifest_payload()
    canonical_bytes = canonicalize_pack_payload(manifest)
    manifest_file.write_bytes(canonical_bytes)

    envelope = sign_pack_envelope(
        canonical_bytes,
        secret_key=sk,
        key_id=key_id,
        alg=DEFAULT_PQC_ALG,
        digest_alg=DEFAULT_DIGEST_ALG,
        created_utc=_FIXED_CREATED_UTC,
        deterministic=True,
    )
    return {
        "pk": pk,
        "sk": sk,
        "fingerprint": fingerprint,
        "key_id": key_id,
        "pack_root": pack_root,
        "manifest_file": manifest_file,
        "manifest": manifest,
        "canonical_bytes": canonical_bytes,
        "envelope": envelope,
    }


def test_fips205_keygen_sizes_and_fingerprint(
    signed_pack_bundle: dict[str, Any],
    untrusted_slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """Verify real FIPS 205 key sizes, distinctness, and SHA-384 fingerprint."""
    pk: bytes = signed_pack_bundle["pk"]
    sk: bytes = signed_pack_bundle["sk"]
    fingerprint: str = signed_pack_bundle["fingerprint"]
    other_pk, other_sk = untrusted_slh_dsa_keypair

    assert len(pk) == _EXPECTED_PK_BYTES == SLH_DSA_SHAKE_256F.pk_bytes
    assert len(sk) == _EXPECTED_SK_BYTES == SLH_DSA_SHAKE_256F.sk_bytes
    assert len(other_pk) == _EXPECTED_PK_BYTES
    assert len(other_sk) == _EXPECTED_SK_BYTES
    assert pk != other_pk
    assert sk != other_sk

    assert len(fingerprint) == _EXPECTED_SHA384_HEX_LEN
    assert fingerprint == hashlib.sha384(pk).hexdigest()
    assert fingerprint == compute_public_key_fingerprint_sha384(pk)
    assert fingerprint != compute_public_key_fingerprint_sha384(other_pk)


def test_envelope_metadata_and_signature_length(signed_pack_bundle: dict[str, Any]) -> None:
    """Verify PackEnvelopeV2 schema fields, digest length, and genuine FIPS 205 sig size."""
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    assert env.schema_version == PACK_ENVELOPE_SCHEMA_VERSION
    assert env.alg == DEFAULT_PQC_ALG
    assert env.digest_alg == DEFAULT_DIGEST_ALG
    assert len(env.payload_digest) == _EXPECTED_SHA384_HEX_LEN
    assert env.payload_digest == hashlib.sha384(canonical_bytes).hexdigest()
    assert env.key_id == signed_pack_bundle["key_id"]
    assert env.created_utc == _FIXED_CREATED_UTC

    sig_bytes = base64.b64decode(env.signature_b64.encode("ascii"), validate=True)
    assert len(sig_bytes) == _EXPECTED_SIG_BYTES == SLH_DSA_SHAKE_256F.sig_bytes


def test_verify_pack_envelope_pass(signed_pack_bundle: dict[str, Any]) -> None:
    """Verify valid signed envelope passes strict PQC verification (object and dict forms)."""
    pk: bytes = signed_pack_bundle["pk"]
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    manifest: dict[str, Any] = signed_pack_bundle["manifest"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    res_obj = verify_pack_envelope(manifest, env, public_key=pk, pqc_strict=True)
    assert res_obj.ok is True
    assert res_obj.error is None
    assert res_obj.alg == DEFAULT_PQC_ALG
    assert res_obj.digest_alg == DEFAULT_DIGEST_ALG
    assert res_obj.payload_digest == env.payload_digest
    assert res_obj.deprecated_alg is False

    res_dict = verify_pack_envelope(canonical_bytes, env.to_dict(), public_key=pk, pqc_strict=True)
    assert res_dict.ok is True
    assert res_dict.error is None
    assert res_dict.payload_digest == env.payload_digest


def test_single_byte_payload_tamper_fails_closed(signed_pack_bundle: dict[str, Any]) -> None:
    """Flipping a single byte of the serialized payload MUST fail closed."""
    pk: bytes = signed_pack_bundle["pk"]
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    tampered = bytearray(canonical_bytes)
    mid = len(tampered) // 2
    tampered[mid] ^= 0x01

    res = verify_pack_envelope(bytes(tampered), env, public_key=pk, pqc_strict=True)
    assert res.ok is False
    assert res.error == "SIGNATURE_INVALID"


def test_single_bit_signature_tamper_fails_closed(signed_pack_bundle: dict[str, Any]) -> None:
    """Flipping 1 bit in the decoded SLH-DSA signature MUST fail closed."""
    pk: bytes = signed_pack_bundle["pk"]
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    sig_bytes = bytearray(base64.b64decode(env.signature_b64.encode("ascii"), validate=True))
    sig_bytes[0] ^= 0x01
    tampered_env = dataclasses.replace(env, signature_b64=base64.b64encode(bytes(sig_bytes)).decode("ascii"))

    res = verify_pack_envelope(canonical_bytes, tampered_env, public_key=pk, pqc_strict=True)
    assert res.ok is False
    assert res.error == "SIGNATURE_INVALID"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("key_id", "slh-dsa:tampered-key-id"),
        ("created_utc", "2027-01-01T00:00:01Z"),
    ],
)
def test_envelope_metadata_tamper_fails_closed(
    signed_pack_bundle: dict[str, Any],
    field: str,
    value: str,
) -> None:
    """Altering signed envelope metadata without re-signing MUST fail closed."""
    pk: bytes = signed_pack_bundle["pk"]
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    tampered_env = dataclasses.replace(env, **{field: value})
    res = verify_pack_envelope(canonical_bytes, tampered_env, public_key=pk, pqc_strict=True)
    assert res.ok is False
    assert res.error == "SIGNATURE_INVALID"


def test_untrusted_empty_and_truncated_keys_fail_closed(
    signed_pack_bundle: dict[str, Any],
    untrusted_slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    """Wrong, empty, and truncated public keys MUST all fail closed."""
    pk: bytes = signed_pack_bundle["pk"]
    other_pk, _other_sk = untrusted_slh_dsa_keypair
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    for bad_key in (other_pk, b"", pk[:-1]):
        res = verify_pack_envelope(canonical_bytes, env, public_key=bad_key, pqc_strict=True)
        assert res.ok is False
        assert res.error == "SIGNATURE_INVALID"


def test_deprecated_alg_blocked_under_pqc_strict(signed_pack_bundle: dict[str, Any]) -> None:
    """Envelope claiming legacy ed25519 MUST be blocked under pqc_strict=True."""
    pk: bytes = signed_pack_bundle["pk"]
    env: PackEnvelopeV2 = signed_pack_bundle["envelope"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]

    legacy_env = dataclasses.replace(env, alg="ed25519")
    res = verify_pack_envelope(canonical_bytes, legacy_env, public_key=pk, pqc_strict=True)
    assert res.ok is False
    assert res.error == "DEPRECATED_ALG_BLOCKED"
    assert res.deprecated_alg is True


def test_krl_revoked_key_and_lockfile_fail_closed(signed_pack_bundle: dict[str, Any]) -> None:
    """KRL + lockfile verifier passes for active key and fails closed when key_id is revoked."""
    key_id: str = signed_pack_bundle["key_id"]
    canonical_bytes: bytes = signed_pack_bundle["canonical_bytes"]
    pack_id = signed_pack_bundle["manifest"]["id"]

    sha256_hex = hashlib.sha256(canonical_bytes).hexdigest()
    sha384_hex = hashlib.sha384(canonical_bytes).hexdigest()
    assert len(sha256_hex) == _EXPECTED_SHA256_HEX_LEN
    assert len(sha384_hex) == _EXPECTED_SHA384_HEX_LEN

    lockfile = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            pack_id: {
                "sha256": sha256_hex,
                "sha384": sha384_hex,
            }
        },
    }

    active_krl = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": ["slh-dsa:unrelated-revoked-key"],
    }
    ok_res = verify_krl_and_lockfile(
        pack_id=pack_id,
        krl=active_krl,
        key_id=key_id,
        lockfile=lockfile,
        expected_sha384=signed_pack_bundle["envelope"].payload_digest,
        payload_bytes=canonical_bytes,
    )
    assert ok_res.valid is True
    assert ok_res.error_code is None
    assert "sha256" in ok_res.verified_digests
    assert "sha384" in ok_res.verified_digests

    revoked_krl = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": [key_id],
    }
    revoked_res = verify_krl_and_lockfile(
        pack_id=pack_id,
        krl=revoked_krl,
        key_id=key_id,
        lockfile=lockfile,
        expected_sha384=signed_pack_bundle["envelope"].payload_digest,
        payload_bytes=canonical_bytes,
    )
    assert revoked_res.valid is False
    assert revoked_res.error_code == KEY_REVOKED


def test_dry_run_publish_index_and_signed_receipt(signed_pack_bundle: dict[str, Any]) -> None:
    """Verify in-process sharded index v2 build/verify and signed do.receipt.v1 fail-closed checks."""
    pack_root: Path = signed_pack_bundle["pack_root"]
    manifest_file: Path = signed_pack_bundle["manifest_file"]
    hmac_key = secrets.token_hex(16)
    receipt_secret = secrets.token_hex(16)

    index_manifest = build_sharded_depot_index_v2(
        pack_root,
        generated_utc=_FIXED_CREATED_UTC,
        hmac_key=hmac_key,
    )
    index_report = verify_sharded_depot_index_v2(
        index_manifest,
        hmac_key=hmac_key,
        require_signature=True,
    )
    assert index_report.ok is True
    assert index_report.errors == ()
    assert index_report.shard_count == 1
    assert index_report.pack_count == 1

    tampered_index = json.loads(json.dumps(index_manifest))
    tampered_index["pack_count"] = 999
    tampered_report = verify_sharded_depot_index_v2(
        tampered_index,
        hmac_key=hmac_key,
        require_signature=True,
    )
    assert tampered_report.ok is False
    assert tampered_report.errors

    receipt = verify_slice(
        [manifest_file],
        repo_root=pack_root,
        secret_key=receipt_secret,
        checks=("syntax", "airlock", "injection"),
        run_commands=False,
    )
    round_tripped = json.loads(json.dumps(receipt))
    assert round_tripped == receipt
    assert receipt["status"] == "ok"
    assert receipt["pack_uri"] == "depot://verify/slice"
    assert receipt["outputs"]["target_count"] == 1
    assert receipt["outputs"]["passed_count"] == 1
    assert verify_do_receipt(receipt, secret_key=receipt_secret) is True

    tampered_receipt = json.loads(json.dumps(receipt))
    tampered_receipt["status"] = "error"
    assert verify_do_receipt(tampered_receipt, secret_key=receipt_secret) is False
