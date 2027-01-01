"""Tests for pure-stdlib FIPS 205 SLH-DSA & SHA-384 PackEnvelopeV2."""

from __future__ import annotations

import ast
import base64
import dataclasses
import json
import sys
from pathlib import Path

import pytest

from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    PackEnvelopeV2,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    generate_keypair,
)

SAMPLE_PACK: dict[str, object] = {
    "id": "depot://library/pqc-test-pack",
    "version": "1.0.0",
    "steps": [{"id": "s0", "kind": "blood", "op": "validate"}],
}


@pytest.fixture(scope="module")
def shake_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )


@pytest.fixture(scope="module")
def sha2_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(
        "slh-dsa-sha2-256f",
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )


@pytest.fixture(scope="module")
def shake_signed_envelope(shake_keypair: tuple[bytes, bytes]) -> PackEnvelopeV2:
    _, sk = shake_keypair
    return sign_pack_envelope(
        SAMPLE_PACK,
        secret_key=sk,
        key_id="depot-pqc-shake-key-1",
        deterministic=True,
    )


def test_roundtrip_slh_dsa_shake_256f_sha384(
    shake_keypair: tuple[bytes, bytes],
    shake_signed_envelope: PackEnvelopeV2,
) -> None:
    pk, sk = shake_keypair
    assert len(pk) == SLH_DSA_SHAKE_256F.pk_bytes
    assert len(sk) == SLH_DSA_SHAKE_256F.sk_bytes

    env = shake_signed_envelope
    assert env.schema_version == PACK_ENVELOPE_SCHEMA_VERSION
    assert env.alg == DEFAULT_PQC_ALG == "slh-dsa-shake-256f"
    assert env.digest_alg == DEFAULT_DIGEST_ALG == "sha384"
    assert len(base64.b64decode(env.signature_b64)) == SLH_DSA_SHAKE_256F.sig_bytes

    result = verify_pack_envelope(SAMPLE_PACK, env, public_key=pk, pqc_strict=True)
    assert result.ok is True
    assert result.error is None
    assert result.alg == "slh-dsa-shake-256f"
    assert result.digest_alg == "sha384"
    assert result.key_id == "depot-pqc-shake-key-1"


def test_roundtrip_slh_dsa_sha2_256f_sha384(sha2_keypair: tuple[bytes, bytes]) -> None:
    pk, sk = sha2_keypair
    assert len(pk) == SLH_DSA_SHA2_256F.pk_bytes
    assert len(sk) == SLH_DSA_SHA2_256F.sk_bytes

    env = sign_pack_envelope(
        SAMPLE_PACK,
        secret_key=sk,
        key_id="depot-pqc-sha2-key-1",
        alg="SLH-DSA-SHA2-256f",
        digest_alg="sha384",
        deterministic=True,
    )
    assert env.alg == "slh-dsa-sha2-256f"
    assert env.digest_alg == "sha384"
    assert len(base64.b64decode(env.signature_b64)) == SLH_DSA_SHA2_256F.sig_bytes

    result = verify_pack_envelope(SAMPLE_PACK, env, public_key=pk, pqc_strict=True)
    assert result.ok is True
    assert result.error is None
    assert result.alg == "slh-dsa-sha2-256f"


def test_one_byte_tamper_pack_json_rejected(
    shake_keypair: tuple[bytes, bytes],
    shake_signed_envelope: PackEnvelopeV2,
) -> None:
    pk, _ = shake_keypair
    raw_bytes = json.dumps(SAMPLE_PACK, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tampered = bytearray(raw_bytes)
    tampered[-2] ^= 0x01
    result = verify_pack_envelope(bytes(tampered), shake_signed_envelope, public_key=pk, pqc_strict=True)
    assert result.ok is False
    assert result.error == "SIGNATURE_INVALID"


def test_one_byte_tamper_digest_rejected(
    shake_keypair: tuple[bytes, bytes],
    shake_signed_envelope: PackEnvelopeV2,
) -> None:
    pk, _ = shake_keypair
    flipped_char = "0" if shake_signed_envelope.payload_digest[0] != "0" else "1"
    tampered_env = dataclasses.replace(
        shake_signed_envelope,
        payload_digest=flipped_char + shake_signed_envelope.payload_digest[1:],
    )
    result = verify_pack_envelope(SAMPLE_PACK, tampered_env, public_key=pk, pqc_strict=True)
    assert result.ok is False
    assert result.error == "SIGNATURE_INVALID"


def test_one_byte_tamper_signature_rejected(
    shake_keypair: tuple[bytes, bytes],
    shake_signed_envelope: PackEnvelopeV2,
) -> None:
    pk, _ = shake_keypair
    sig_bytes = bytearray(base64.b64decode(shake_signed_envelope.signature_b64))
    sig_bytes[len(sig_bytes) // 2] ^= 0x01
    tampered_env = dataclasses.replace(
        shake_signed_envelope,
        signature_b64=base64.b64encode(bytes(sig_bytes)).decode("ascii"),
    )
    result = verify_pack_envelope(SAMPLE_PACK, tampered_env, public_key=pk, pqc_strict=True)
    assert result.ok is False
    assert result.error == "SIGNATURE_INVALID"


def test_ed25519_downgrade_blocked_under_pqc_strict(
    shake_keypair: tuple[bytes, bytes],
    shake_signed_envelope: PackEnvelopeV2,
) -> None:
    pk, _ = shake_keypair
    downgraded_env = dataclasses.replace(shake_signed_envelope, alg="ed25519")
    result = verify_pack_envelope(SAMPLE_PACK, downgraded_env, public_key=pk, pqc_strict=True)
    assert result.ok is False
    assert result.error == "DEPRECATED_ALG_BLOCKED"
    assert result.deprecated_alg is True


def test_ast_pure_stdlib_and_zero_fractalpus_imports() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    targets = [
        repo_root / "src" / "smartscript_depot" / "verification" / "pqc_slh_dsa.py",
        repo_root / "src" / "smartscript_depot" / "verification" / "pqc_envelope.py",
    ]
    stdlib = sys.stdlib_module_names
    for path in targets:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top != "fractalpus", f"Forbidden fractalpus import in {path.name}"
                    assert top in stdlib or top == "smartscript_depot", f"Non-stdlib import {top!r} in {path.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top != "fractalpus", f"Forbidden fractalpus import in {path.name}"
                assert top in stdlib or top == "smartscript_depot", f"Non-stdlib import {top!r} in {path.name}"
