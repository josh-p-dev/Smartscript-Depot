"""Pure-stdlib NIST FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature).

Implements genuine FIPS 205 signing and verification for:
- ``SLH-DSA-SHAKE-256f`` (canonical alias: ``slh-dsa-shake-256f``)
- ``SLH-DSA-SHA2-256f`` (canonical alias: ``slh-dsa-sha2-256f``)

Uses strictly Python 3.11+ standard library modules (``hashlib``, ``hmac``,
``secrets``) with zero third-party runtime dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

# FIPS 205 ADRS type constants (Section 4.2, Table 1)
_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_FORS_TREE = 3
_ADRS_FORS_ROOTS = 4
_ADRS_WOTS_PRF = 5
_ADRS_FORS_PRF = 6


@dataclass(frozen=True)
class SlhDsaParams:
    """NIST FIPS 205 parameter set specification."""

    name: str
    canonical_alg: str
    hash_family: str  # "shake" or "sha2"
    n: int
    h: int
    d: int
    hp: int
    a: int
    k: int
    lg_w: int
    w: int
    m: int
    len1: int
    len2: int
    len_wots: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


SLH_DSA_SHAKE_256F = SlhDsaParams(
    name="SLH-DSA-SHAKE-256f",
    canonical_alg="slh-dsa-shake-256f",
    hash_family="shake",
    n=32,
    h=68,
    d=17,
    hp=4,
    a=9,
    k=35,
    lg_w=4,
    w=16,
    m=49,
    len1=64,
    len2=3,
    len_wots=67,
    pk_bytes=64,
    sk_bytes=128,
    sig_bytes=49856,
)

SLH_DSA_SHAKE_256S = SlhDsaParams(
    name="SLH-DSA-SHAKE-256s",
    canonical_alg="slh-dsa-shake-256s",
    hash_family="shake",
    n=32,
    h=64,
    d=8,
    hp=8,
    a=14,
    k=22,
    lg_w=4,
    w=16,
    m=47,
    len1=64,
    len2=3,
    len_wots=67,
    pk_bytes=64,
    sk_bytes=128,
    sig_bytes=29792,
)

SLH_DSA_SHA2_256F = SlhDsaParams(
    name="SLH-DSA-SHA2-256f",
    canonical_alg="slh-dsa-sha2-256f",
    hash_family="sha2",
    n=32,
    h=68,
    d=17,
    hp=4,
    a=9,
    k=35,
    lg_w=4,
    w=16,
    m=49,
    len1=64,
    len2=3,
    len_wots=67,
    pk_bytes=64,
    sk_bytes=128,
    sig_bytes=49856,
)

SUPPORTED_SLH_DSA_PARAMS: dict[str, SlhDsaParams] = {
    "slh-dsa-shake-256f": SLH_DSA_SHAKE_256F,
    "slh-dsa-shake-256s": SLH_DSA_SHAKE_256S,
    "slh-dsa-sha2-256f": SLH_DSA_SHA2_256F,
}


def is_approved_slh_dsa_param_set(alg: str) -> bool:
    """Return ``True`` if ``alg`` matches an approved FIPS 205 parameter set."""
    if not isinstance(alg, str) or not alg.strip():
        return False
    return alg.strip().lower() in SUPPORTED_SLH_DSA_PARAMS


def compute_public_key_fingerprint_sha384(public_key: bytes) -> str:
    """Compute the SHA-384 hex fingerprint of an SLH-DSA public key."""
    return hashlib.sha384(public_key).hexdigest()


def resolve_slh_dsa_params(alg: str) -> SlhDsaParams:
    """Resolve an algorithm name (case-insensitive) to its FIPS 205 parameter set."""
    if not isinstance(alg, str) or not alg.strip():
        raise ValueError("Algorithm name must be a non-empty string")
    key = alg.strip().lower()
    params = SUPPORTED_SLH_DSA_PARAMS.get(key)
    if params is None:
        supported = ", ".join(sorted(SUPPORTED_SLH_DSA_PARAMS))
        raise ValueError(f"Unsupported SLH-DSA algorithm {alg!r}; supported: {supported}")
    return params


class _Adrs:
    """Mutable 32-byte FIPS 205 address structure (ADRS)."""

    __slots__ = ("_buf",)

    def __init__(self, initial: bytes | bytearray | None = None) -> None:
        if initial is None:
            self._buf = bytearray(32)
        else:
            if len(initial) != 32:
                raise ValueError("ADRS must be exactly 32 bytes")
            self._buf = bytearray(initial)

    def copy(self) -> _Adrs:
        return _Adrs(self._buf)

    def to_bytes(self) -> bytes:
        return bytes(self._buf)

    def to_compressed(self) -> bytes:
        """22-byte compressed ADRS^c for SHA2 instantiations (FIPS 205 Section 11.2)."""
        b = self._buf
        return bytes((b[3],)) + bytes(b[8:16]) + bytes((b[19],)) + bytes(b[20:32])

    def set_layer_address(self, layer: int) -> None:
        self._buf[0:4] = layer.to_bytes(4, "big")

    def set_tree_address(self, tree: int) -> None:
        self._buf[4:16] = tree.to_bytes(12, "big")

    def set_type_and_clear(self, adrs_type: int) -> None:
        self._buf[16:20] = adrs_type.to_bytes(4, "big")
        self._buf[20:32] = b"\x00" * 12

    def set_key_pair_address(self, keypair: int) -> None:
        self._buf[20:24] = keypair.to_bytes(4, "big")

    def get_key_pair_address(self) -> int:
        return int.from_bytes(self._buf[20:24], "big")

    def set_chain_address(self, chain: int) -> None:
        self._buf[24:28] = chain.to_bytes(4, "big")

    def set_tree_height(self, height: int) -> None:
        self._buf[24:28] = height.to_bytes(4, "big")

    def set_hash_address(self, hash_idx: int) -> None:
        self._buf[28:32] = hash_idx.to_bytes(4, "big")

    def set_tree_index(self, index: int) -> None:
        self._buf[28:32] = index.to_bytes(4, "big")

    def get_tree_index(self) -> int:
        return int.from_bytes(self._buf[28:32], "big")


def _mgf1_sha512(seed: bytes, length: int) -> bytes:
    """MGF1 with SHA-512 per RFC 8017 / FIPS 205 Section 11.2."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha512(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


class _TweakableHash:
    """FIPS 205 Section 11 tweakable hash instantiations (SHAKE256 or SHA2)."""

    __slots__ = ("_is_shake", "_m", "_n", "_pad64", "_pad128")

    def __init__(self, params: SlhDsaParams) -> None:
        self._is_shake = params.hash_family == "shake"
        self._n = params.n
        self._m = params.m
        self._pad64 = b"\x00" * (64 - params.n)
        self._pad128 = b"\x00" * (128 - params.n)

    def h_msg(self, r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
        if self._is_shake:
            h = hashlib.shake_256()
            h.update(r)
            h.update(pk_seed)
            h.update(pk_root)
            h.update(msg)
            return h.digest(self._m)
        inner = hashlib.sha512(r + pk_seed + pk_root + msg).digest()
        return _mgf1_sha512(r + pk_seed + inner, self._m)

    def prf(self, pk_seed: bytes, sk_seed: bytes, adrs: _Adrs) -> bytes:
        if self._is_shake:
            return hashlib.shake_256(pk_seed + adrs.to_bytes() + sk_seed).digest(self._n)
        return hashlib.sha256(pk_seed + self._pad64 + adrs.to_compressed() + sk_seed).digest()[: self._n]

    def prf_msg(self, sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
        if self._is_shake:
            h = hashlib.shake_256()
            h.update(sk_prf)
            h.update(opt_rand)
            h.update(msg)
            return h.digest(self._n)
        return hmac.new(sk_prf, opt_rand + msg, hashlib.sha512).digest()[: self._n]

    def f(self, pk_seed: bytes, adrs: _Adrs, m1: bytes) -> bytes:
        if self._is_shake:
            return hashlib.shake_256(pk_seed + adrs.to_bytes() + m1).digest(self._n)
        return hashlib.sha256(pk_seed + self._pad64 + adrs.to_compressed() + m1).digest()[: self._n]

    def h(self, pk_seed: bytes, adrs: _Adrs, m2: bytes) -> bytes:
        if self._is_shake:
            return hashlib.shake_256(pk_seed + adrs.to_bytes() + m2).digest(self._n)
        return hashlib.sha512(pk_seed + self._pad128 + adrs.to_compressed() + m2).digest()[: self._n]

    def t_l(self, pk_seed: bytes, adrs: _Adrs, m_l: bytes) -> bytes:
        if self._is_shake:
            return hashlib.shake_256(pk_seed + adrs.to_bytes() + m_l).digest(self._n)
        return hashlib.sha512(pk_seed + self._pad128 + adrs.to_compressed() + m_l).digest()[: self._n]


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    """FIPS 205 Algorithm 4: base_2b(X, b, out_len)."""
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + data[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _wots_msg_and_csum(msg: bytes, params: SlhDsaParams) -> list[int]:
    """Compute base-w message digits plus WOTS+ checksum digits."""
    digits = _base_2b(msg, params.lg_w, params.len1)
    csum = sum(params.w - 1 - d for d in digits)
    shift = (8 - ((params.len2 * params.lg_w) % 8)) % 8
    csum <<= shift
    csum_byte_len = (params.len2 * params.lg_w + 7) // 8
    csum_bytes = csum.to_bytes(csum_byte_len, "big")
    digits.extend(_base_2b(csum_bytes, params.lg_w, params.len2))
    return digits


def _chain(
    x: bytes,
    start: int,
    steps: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 5: WOTS+ chaining function."""
    tmp = x
    for j in range(start, start + steps):
        adrs.set_hash_address(j)
        tmp = th.f(pk_seed, adrs, tmp)
    return tmp


def _wots_pk_gen(
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 6: wots_pkGen."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    work_adrs = adrs.copy()
    tmp = bytearray()
    steps = params.w - 1
    for i in range(params.len_wots):
        sk_adrs.set_chain_address(i)
        sk = th.prf(pk_seed, sk_seed, sk_adrs)
        work_adrs.set_chain_address(i)
        tmp.extend(_chain(sk, 0, steps, pk_seed, work_adrs, th))
    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, wots_pk_adrs, bytes(tmp))


def _wots_sign(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 7: wots_sign."""
    digits = _wots_msg_and_csum(msg, params)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    work_adrs = adrs.copy()
    sig = bytearray()
    for i, step_count in enumerate(digits):
        sk_adrs.set_chain_address(i)
        sk = th.prf(pk_seed, sk_seed, sk_adrs)
        work_adrs.set_chain_address(i)
        sig.extend(_chain(sk, 0, step_count, pk_seed, work_adrs, th))
    return bytes(sig)


def _wots_pk_from_sig(
    sig: bytes,
    msg: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 8: wots_pkFromSig."""
    digits = _wots_msg_and_csum(msg, params)
    work_adrs = adrs.copy()
    tmp = bytearray()
    n = params.n
    w_minus_1 = params.w - 1
    for i, d_val in enumerate(digits):
        work_adrs.set_chain_address(i)
        sig_i = sig[i * n : (i + 1) * n]
        tmp.extend(_chain(sig_i, d_val, w_minus_1 - d_val, pk_seed, work_adrs, th))
    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, wots_pk_adrs, bytes(tmp))


def _xmss_node(
    sk_seed: bytes,
    i: int,
    z: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 9: xmss_node."""
    work_adrs = adrs.copy()
    if z == 0:
        work_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
        work_adrs.set_key_pair_address(i)
        return _wots_pk_gen(sk_seed, pk_seed, work_adrs, params, th)
    lnode = _xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs, params, th)
    rnode = _xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, params, th)
    work_adrs.set_type_and_clear(_ADRS_TREE)
    work_adrs.set_tree_height(z)
    work_adrs.set_tree_index(i)
    return th.h(pk_seed, work_adrs, lnode + rnode)


def _xmss_sign(
    msg: bytes,
    sk_seed: bytes,
    idx: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 10: xmss_sign."""
    auth = bytearray()
    for j in range(params.hp):
        sibling = (idx >> j) ^ 1
        auth.extend(_xmss_node(sk_seed, sibling, j, pk_seed, adrs, params, th))
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    wots_adrs.set_key_pair_address(idx)
    sig = _wots_sign(msg, sk_seed, pk_seed, wots_adrs, params, th)
    return sig + bytes(auth)


def _xmss_pk_from_sig(
    idx: int,
    sig_xmss: bytes,
    msg: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 11: xmss_pkFromSig."""
    n = params.n
    wots_sig_len = params.len_wots * n
    wots_sig = sig_xmss[:wots_sig_len]
    auth = sig_xmss[wots_sig_len:]

    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    wots_adrs.set_key_pair_address(idx)
    node = _wots_pk_from_sig(wots_sig, msg, pk_seed, wots_adrs, params, th)

    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)
    tree_adrs.set_tree_index(idx)
    for k in range(params.hp):
        tree_adrs.set_tree_height(k + 1)
        auth_k = auth[k * n : (k + 1) * n]
        if ((idx >> k) & 1) == 0:
            tree_adrs.set_tree_index(tree_adrs.get_tree_index() >> 1)
            node = th.h(pk_seed, tree_adrs, node + auth_k)
        else:
            tree_adrs.set_tree_index((tree_adrs.get_tree_index() - 1) >> 1)
            node = th.h(pk_seed, tree_adrs, auth_k + node)
    return node


def _ht_sign(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 12: ht_sign."""
    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp = _xmss_sign(msg, sk_seed, idx_leaf, pk_seed, adrs, params, th)
    sig_ht = bytearray(sig_tmp)
    root = _xmss_pk_from_sig(idx_leaf, sig_tmp, msg, pk_seed, adrs, params, th)

    hp_mask = (1 << params.hp) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & hp_mask
        idx_tree >>= params.hp
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = _xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs, params, th)
        sig_ht.extend(sig_tmp)
        if j < params.d - 1:
            root = _xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs, params, th)
    return bytes(sig_ht)


def _ht_verify(
    msg: bytes,
    sig_ht: bytes,
    pk_seed: bytes,
    idx_tree: int,
    idx_leaf: int,
    pk_root: bytes,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bool:
    """FIPS 205 Algorithm 13: ht_verify."""
    xmss_sig_len = (params.hp + params.len_wots) * params.n
    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    sig_tmp = sig_ht[:xmss_sig_len]
    node = _xmss_pk_from_sig(idx_leaf, sig_tmp, msg, pk_seed, adrs, params, th)

    hp_mask = (1 << params.hp) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & hp_mask
        idx_tree >>= params.hp
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = sig_ht[j * xmss_sig_len : (j + 1) * xmss_sig_len]
        node = _xmss_pk_from_sig(idx_leaf, sig_tmp, node, pk_seed, adrs, params, th)
    return hmac.compare_digest(node, pk_root)


def _fors_sk_gen(
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    idx: int,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 14: fors_skGen."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_index(idx)
    return th.prf(pk_seed, sk_seed, sk_adrs)


def _fors_node(
    sk_seed: bytes,
    i: int,
    z: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 15: fors_node."""
    if z == 0:
        sk = _fors_sk_gen(sk_seed, pk_seed, adrs, i, th)
        leaf_adrs = adrs.copy()
        leaf_adrs.set_tree_height(0)
        leaf_adrs.set_tree_index(i)
        return th.f(pk_seed, leaf_adrs, sk)
    lnode = _fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs, th)
    rnode = _fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, th)
    node_adrs = adrs.copy()
    node_adrs.set_tree_height(z)
    node_adrs.set_tree_index(i)
    return th.h(pk_seed, node_adrs, lnode + rnode)


def _fors_sign(
    md: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 16: fors_sign."""
    indices = _base_2b(md, params.a, params.k)
    sig_fors = bytearray()
    tree_leaves = 1 << params.a
    for i, idx in enumerate(indices):
        sig_fors.extend(_fors_sk_gen(sk_seed, pk_seed, adrs, i * tree_leaves + idx, th))
        for j in range(params.a):
            s = (idx >> j) ^ 1
            sig_fors.extend(_fors_node(sk_seed, (i << (params.a - j)) + s, j, pk_seed, adrs, th))
    return bytes(sig_fors)


def _fors_pk_from_sig(
    sig_fors: bytes,
    md: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 17: fors_pkFromSig."""
    indices = _base_2b(md, params.a, params.k)
    n = params.n
    a = params.a
    tree_leaves = 1 << a
    roots = bytearray()
    offset = 0
    work_adrs = adrs.copy()
    for i, idx in enumerate(indices):
        sk = sig_fors[offset : offset + n]
        offset += n
        work_adrs.set_tree_height(0)
        work_adrs.set_tree_index(i * tree_leaves + idx)
        node = th.f(pk_seed, work_adrs, sk)
        for j in range(a):
            auth_j = sig_fors[offset : offset + n]
            offset += n
            work_adrs.set_tree_height(j + 1)
            if ((idx >> j) & 1) == 0:
                work_adrs.set_tree_index(work_adrs.get_tree_index() >> 1)
                node = th.h(pk_seed, work_adrs, node + auth_j)
            else:
                work_adrs.set_tree_index((work_adrs.get_tree_index() - 1) >> 1)
                node = th.h(pk_seed, work_adrs, auth_j + node)
        roots.extend(node)
    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, fors_pk_adrs, bytes(roots))


def _encode_pure_message(message: bytes, context: bytes) -> bytes:
    """FIPS 205 Section 10.2 pure-mode domain separation M' = 0x00 || len(ctx) || ctx || M."""
    if len(context) > 255:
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

    th = _TweakableHash(params)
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
    th = _TweakableHash(params)

    r = th.prf_msg(sk_prf, opt_rand, m_prime)
    digest = th.h_msg(r, pk_seed, pk_root, m_prime)
    md, idx_tree, idx_leaf = _split_digest(digest, params)

    adrs = _Adrs()
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(_ADRS_FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)

    sig_fors = _fors_sign(md, sk_seed, pk_seed, adrs, params, th)
    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs, params, th)
    sig_ht = _ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf, params, th)
    return r + sig_fors + sig_ht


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
    if len(context) > 255:
        return False

    n = params.n
    pk_seed = public_key[0:n]
    pk_root = public_key[n : 2 * n]

    m_prime = _encode_pure_message(message, context)
    th = _TweakableHash(params)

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


__all__ = [
    "SLH_DSA_SHA2_256F",
    "SLH_DSA_SHAKE_256F",
    "SLH_DSA_SHAKE_256S",
    "SUPPORTED_SLH_DSA_PARAMS",
    "SlhDsaParams",
    "compute_public_key_fingerprint_sha384",
    "generate_keypair",
    "is_approved_slh_dsa_param_set",
    "resolve_slh_dsa_params",
    "sign",
    "verify",
]
