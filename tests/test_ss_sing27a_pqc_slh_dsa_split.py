"""Tests for SS-SING-27A (#508): pqc_slh_dsa Strangler-Fig split & SHA-384 batch/cache."""

from __future__ import annotations

import ast
import hashlib
import sys
import time
from pathlib import Path

import pytest

from smartscript_depot.verification import pqc_slh_dsa
from smartscript_depot.verification.pqc_slh_dsa import (
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    SLH_DSA_SHAKE_256S,
    SUPPORTED_SLH_DSA_PARAMS,
    SlhDsaParams,
    clear_sha384_cache,
    compute_public_key_fingerprint_sha384,
    compute_public_key_fingerprints_sha384_batch,
    compute_sha384_digests_batch,
    compute_sha384_with_prefix_batch,
    generate_keypair,
    is_approved_slh_dsa_param_set,
    resolve_slh_dsa_params,
    sha384_cache_info,
    sign,
    verify,
    verify_batch,
)

VERIFICATION_DIR = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "verification"
EXPECTED_CELLS = [
    "_pqc_slh_dsa_params.py",
    "_pqc_slh_dsa_hash.py",
    "_pqc_slh_dsa_wots_xmss.py",
    "_pqc_slh_dsa_fors.py",
]


def test_facade_loc_budget_and_sibling_cells_pure_stdlib() -> None:
    facade = VERIFICATION_DIR / "pqc_slh_dsa.py"
    facade_lines = facade.read_text(encoding="utf-8").splitlines()
    assert len(facade_lines) <= 550

    stdlib = sys.stdlib_module_names
    for name in ["pqc_slh_dsa.py", *EXPECTED_CELLS]:
        path = VERIFICATION_DIR / name
        assert path.is_file(), f"Missing sibling cell {name}"
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top != "fractalpus"
                    assert top in stdlib or top == "smartscript_depot"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top != "fractalpus"
                assert top in stdlib or top == "smartscript_depot"


def test_reexport_parity_and_params() -> None:
    assert isinstance(SLH_DSA_SHAKE_256F, SlhDsaParams)
    assert isinstance(SLH_DSA_SHAKE_256S, SlhDsaParams)
    assert isinstance(SLH_DSA_SHA2_256F, SlhDsaParams)
    assert set(SUPPORTED_SLH_DSA_PARAMS) == {
        "slh-dsa-shake-256f",
        "slh-dsa-shake-256s",
        "slh-dsa-sha2-256f",
    }
    assert is_approved_slh_dsa_param_set("SLH-DSA-SHA2-256F") is True
    assert is_approved_slh_dsa_param_set("unknown") is False
    assert resolve_slh_dsa_params("slh-dsa-shake-256f") is SLH_DSA_SHAKE_256F
    # Private helpers remain re-exported from the facade
    assert hasattr(pqc_slh_dsa, "_Adrs")
    assert hasattr(pqc_slh_dsa, "_TweakableHash")
    assert hasattr(pqc_slh_dsa, "_base_2b")
    assert hasattr(pqc_slh_dsa, "_xmss_node")
    assert hasattr(pqc_slh_dsa, "_fors_sign_and_pk")


def test_sha384_fingerprint_cache_parity_and_batch() -> None:
    clear_sha384_cache()
    key_a = b"A" * 64
    key_b = b"B" * 64

    fp_a1 = compute_public_key_fingerprint_sha384(key_a)
    fp_a2 = compute_public_key_fingerprint_sha384(key_a)
    fp_a_buf = compute_public_key_fingerprint_sha384(bytearray(key_a))  # type: ignore[arg-type]

    assert fp_a1 == hashlib.sha384(key_a).hexdigest()
    assert fp_a2 == fp_a1
    assert fp_a_buf == fp_a1

    info = sha384_cache_info()
    assert info.hits >= 2
    assert info.misses >= 1

    batch_fps = compute_public_key_fingerprints_sha384_batch([key_a, key_b, key_a])
    assert batch_fps == [
        hashlib.sha384(key_a).hexdigest(),
        hashlib.sha384(key_b).hexdigest(),
        hashlib.sha384(key_a).hexdigest(),
    ]

    digests = compute_sha384_digests_batch([b"one", b"two", b"one"])
    assert digests == [
        hashlib.sha384(b"one").hexdigest(),
        hashlib.sha384(b"two").hexdigest(),
        hashlib.sha384(b"one").hexdigest(),
    ]

    clear_sha384_cache()
    assert sha384_cache_info().hits == 0
    assert sha384_cache_info().misses == 0


def test_sha384_with_prefix_batch_exact_parity() -> None:
    prefix = b"smartscript-depot-envelope-v2:" * 16
    payloads = [b"", b"alpha", b"beta" * 200, b"\x00\xff" * 64]
    expected = [hashlib.sha384(prefix + p).digest() for p in payloads]
    actual = compute_sha384_with_prefix_batch(prefix, payloads)
    assert actual == expected


def test_sha384_cached_batch_faster_on_repeated_large_payloads() -> None:
    clear_sha384_cache()
    big_key = bytes(range(256)) * 256  # 64 KiB
    repeated = [big_key] * 200

    # Prime cache with 1 call, then measure repeated cached batch vs direct hashing.
    _ = compute_public_key_fingerprint_sha384(big_key)

    t0 = time.perf_counter()
    uncached = [hashlib.sha384(k).hexdigest() for k in repeated]
    uncached_dt = time.perf_counter() - t0

    t1 = time.perf_counter()
    cached = compute_public_key_fingerprints_sha384_batch(repeated)
    cached_dt = time.perf_counter() - t1

    assert cached == uncached
    assert cached_dt < uncached_dt


@pytest.mark.parametrize("alg", ["slh-dsa-shake-256f", "slh-dsa-sha2-256f"])
def test_verify_batch_parity_and_fail_closed(alg: str) -> None:
    pk, sk = generate_keypair(
        alg,
        sk_seed=bytes([1]) * 32,
        sk_prf=bytes([2]) * 32,
        pk_seed=bytes([3]) * 32,
    )
    msg1 = b"batch-msg-1"
    msg2 = b"batch-msg-2"
    sig1 = sign(sk, msg1, alg=alg, deterministic=True)
    sig2 = sign(sk, msg2, alg=alg, deterministic=True)

    tampered = bytearray(sig1)
    tampered[-1] ^= 0x01

    items = [
        (pk, msg1, sig1),
        (pk, msg2, sig2),
        (pk, msg1, bytes(tampered)),
        (pk[:10], msg1, sig1),
        (pk, msg1, b"short"),
    ]
    results = verify_batch(items, alg=alg)
    assert results == [True, True, False, False, False]
    assert verify(pk, msg1, sig1, alg=alg) is True

    # Unknown algorithm fails closed for every item in the batch.
    assert verify_batch(items, alg="slh-dsa-bogus") == [False] * len(items)
