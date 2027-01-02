"""Pure-stdlib NIST FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature).

Implements genuine FIPS 205 signing and verification for:
- ``SLH-DSA-SHAKE-256f`` (canonical alias: ``slh-dsa-shake-256f``)
- ``SLH-DSA-SHAKE-256s`` (canonical alias: ``slh-dsa-shake-256s``)
- ``SLH-DSA-SHA2-256f`` (canonical alias: ``slh-dsa-sha2-256f``)

Uses strictly Python 3.11+ standard library modules with zero third-party
runtime dependencies. Core primitives live in sibling ``_pqc_slh_dsa_*.py`` cells.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable

from smartscript_depot.verification._pqc_slh_dsa_fors import (  # noqa: F401
    _fors_node,
    _fors_pk_from_sig,
    _fors_sign,
    _fors_sign_and_pk,
    _fors_sk_gen,
    _fors_tree_sign_and_root_shake,
)
from smartscript_depot.verification._pqc_slh_dsa_hash import (  # noqa: F401
    _Adrs,
    _mgf1_sha512,
    _TweakableHash,
    clear_sha384_cache,
    compute_public_key_fingerprint_sha384,
    compute_public_key_fingerprints_sha384_batch,
    compute_sha384_digests_batch,
    compute_sha384_with_prefix_batch,
    sha384_cache_info,
)
from smartscript_depot.verification._pqc_slh_dsa_params import (  # noqa: F401
    _ADRS_C_LEN,
    _ADRS_FORS_PRF,
    _ADRS_FORS_ROOTS,
    _ADRS_FORS_TREE,
    _ADRS_LEN,
    _ADRS_TREE,
    _ADRS_WOTS_HASH,
    _ADRS_WOTS_PK,
    _ADRS_WOTS_PRF,
    _MAX_CONTEXT_LEN,
    _PACK_U32,
    _UNPACK_U32,
    _ZERO_12,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    SLH_DSA_SHAKE_256S,
    SUPPORTED_SLH_DSA_PARAMS,
    SlhDsaParams,
    is_approved_slh_dsa_param_set,
    resolve_slh_dsa_params,
)
from smartscript_depot.verification._pqc_slh_dsa_wots_xmss import (  # noqa: F401
    _base_2b,
    _chain,
    _ht_sign,
    _ht_verify,
    _init_wots_buffers,
    _wots_msg_and_csum,
    _wots_pk_from_sig,
    _wots_pk_gen,
    _wots_sign,
    _wots_sign_and_pk,
    _xmss_node,
    _xmss_pk_from_sig,
    _xmss_sign,
    _xmss_sign_and_root,
)


def _encode_pure_message(message: bytes, context: bytes) -> bytes:
    """FIPS 205 Section 10.2 pure-mode domain separation M' = 0x00 || len(ctx) || ctx || M."""
    if len(context) > _MAX_CONTEXT_LEN:
        raise ValueError("SLH-DSA context string must be at most 255 bytes")
    return b"\x00" + bytes((len(context),)) + context + message


def _split_digest(digest: bytes, params: SlhDsaParams) -> tuple[bytes, int, int]:
    """Split H_msg output into (md, idx_tree, idx_leaf) per FIPS 205 Algorithms 19 & 20."""
    md_len = (params.k * params.a + 7) // 8
    tree_bits = params.h - params.hp
    tree_len = (tree_bits + 7) // 8
    leaf_len = (params.hp + 7) // 8

    md = digest[:md_len]
    tmp_idx_tree = digest[md_len : md_len + tree_len]
    tmp_idx_leaf = digest[md_len + tree_len : md_len + tree_len + leaf_len]

    idx_tree = int.from_bytes(tmp_idx_tree, "big") & ((1 << tree_bits) - 1)
    idx_leaf = int.from_bytes(tmp_idx_leaf, "big") & ((1 << params.hp) - 1)
    return md, idx_tree, idx_leaf


def generate_keypair(
    alg: str = "slh-dsa-shake-256f",
    *,
    sk_seed: bytes | None = None,
    sk_prf: bytes | None = None,
    pk_seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Generate an SLH-DSA ``(public_key, secret_key)`` keypair (FIPS 205 Algorithm 18 / 21)."""
    params = resolve_slh_dsa_params(alg)
    n = params.n
    s_seed = secrets.token_bytes(n) if sk_seed is None else sk_seed
    s_prf = secrets.token_bytes(n) if sk_prf is None else sk_prf
    p_seed = secrets.token_bytes(n) if pk_seed is None else pk_seed
    if len(s_seed) != n or len(s_prf) != n or len(p_seed) != n:
        raise ValueError(f"SLH-DSA seeds must each be {n} bytes")

    th = _TweakableHash(params, p_seed)
    adrs = _Adrs()
    adrs.set_layer_address(params.d - 1)
    pk_root = _xmss_node(s_seed, 0, params.hp, p_seed, adrs, params, th)
    public_key = p_seed + pk_root
    secret_key = s_seed + s_prf + p_seed + pk_root
    return public_key, secret_key


def sign(
    secret_key: bytes,
    message: bytes,
    *,
    alg: str = "slh-dsa-shake-256f",
    context: bytes = b"",
    deterministic: bool = False,
    addrnd: bytes | None = None,
) -> bytes:
    """Sign ``message`` using FIPS 205 pure-mode SLH-DSA (Algorithms 19 & 22)."""
    params = resolve_slh_dsa_params(alg)
    n = params.n
    if len(secret_key) != params.sk_bytes:
        raise ValueError(f"Invalid secret key length: expected {params.sk_bytes}, got {len(secret_key)}")

    sk_seed = secret_key[0:n]
    sk_prf = secret_key[n : 2 * n]
    pk_seed = secret_key[2 * n : 3 * n]
    pk_root = secret_key[3 * n : 4 * n]

    if addrnd is not None:
        if len(addrnd) != n:
            raise ValueError(f"addrnd must be {n} bytes")
        opt_rand = addrnd
    elif deterministic:
        opt_rand = pk_seed
    else:
        opt_rand = secrets.token_bytes(n)

    m_prime = _encode_pure_message(message, context)
    th = _TweakableHash(params, pk_seed)

    r = th.prf_msg(sk_prf, opt_rand, m_prime)
    digest = th.h_msg(r, pk_seed, pk_root, m_prime)
    md, idx_tree, idx_leaf = _split_digest(digest, params)

    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)

    sig_fors, pk_fors = _fors_sign_and_pk(md, sk_seed, pk_seed, adrs, params, th)
    sig_ht = _ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf, params, th)
    return r + sig_fors + sig_ht


def _verify_with_hash(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    params: SlhDsaParams,
    th: _TweakableHash,
    context: bytes = b"",
) -> bool:
    """Internal verification entrypoint reusing a pre-bound ``_TweakableHash``."""
    if len(public_key) != params.pk_bytes or len(signature) != params.sig_bytes:
        return False
    if len(context) > _MAX_CONTEXT_LEN:
        return False

    n = params.n
    pk_seed = public_key[0:n]
    pk_root = public_key[n : 2 * n]

    m_prime = _encode_pure_message(message, context)
    r = signature[0:n]
    fors_len = params.k * (1 + params.a) * n
    sig_fors = signature[n : n + fors_len]
    sig_ht = signature[n + fors_len :]

    digest = th.h_msg(r, pk_seed, pk_root, m_prime)
    md, idx_tree, idx_leaf = _split_digest(digest, params)

    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)

    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs, params, th)
    return _ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root, params, th)


def verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    alg: str = "slh-dsa-shake-256f",
    context: bytes = b"",
) -> bool:
    """Verify a FIPS 205 pure-mode SLH-DSA signature (Algorithms 20 & 24).

    Fails closed (returns ``False``) on any malformed key, signature, or mismatch.
    """
    try:
        params = resolve_slh_dsa_params(alg)
    except ValueError:
        return False

    if len(public_key) != params.pk_bytes or len(signature) != params.sig_bytes:
        return False
    if len(context) > _MAX_CONTEXT_LEN:
        return False

    th = _TweakableHash(params, public_key[: params.n])
    return _verify_with_hash(public_key, message, signature, params, th, context=context)


def verify_batch(
    items: Iterable[tuple[bytes, bytes, bytes]],
    *,
    alg: str = "slh-dsa-shake-256f",
    context: bytes = b"",
) -> list[bool]:
    """Verify a batch of ``(public_key, message, signature)`` tuples.

    Reuses pre-bound ``_TweakableHash`` instances per unique ``pk_seed`` within
    the batch to avoid repeating SHA-2 block-aligned prefix hashing and buffer
    allocation. Fails closed per item.
    """
    try:
        params = resolve_slh_dsa_params(alg)
    except ValueError:
        return [False for _ in items]

    n = params.n
    th_cache: dict[bytes, _TweakableHash] = {}
    results: list[bool] = []
    for public_key, message, signature in items:
        if len(public_key) != params.pk_bytes or len(signature) != params.sig_bytes:
            results.append(False)
            continue
        pk_seed = public_key[:n]
        th = th_cache.get(pk_seed)
        if th is None:
            th = _TweakableHash(params, pk_seed)
            th_cache[pk_seed] = th
        results.append(_verify_with_hash(public_key, message, signature, params, th, context=context))
    return results


__all__ = [
    "SLH_DSA_SHA2_256F",
    "SLH_DSA_SHAKE_256F",
    "SLH_DSA_SHAKE_256S",
    "SUPPORTED_SLH_DSA_PARAMS",
    "SlhDsaParams",
    "clear_sha384_cache",
    "compute_public_key_fingerprint_sha384",
    "compute_public_key_fingerprints_sha384_batch",
    "compute_sha384_digests_batch",
    "compute_sha384_with_prefix_batch",
    "generate_keypair",
    "is_approved_slh_dsa_param_set",
    "resolve_slh_dsa_params",
    "sha384_cache_info",
    "sign",
    "verify",
    "verify_batch",
]
