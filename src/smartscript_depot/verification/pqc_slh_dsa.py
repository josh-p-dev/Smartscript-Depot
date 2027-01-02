"""Pure-stdlib NIST FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature).

Implements genuine FIPS 205 signing and verification for:
- ``SLH-DSA-SHAKE-256f`` (canonical alias: ``slh-dsa-shake-256f``)
- ``SLH-DSA-SHAKE-256s`` (canonical alias: ``slh-dsa-shake-256s``)
- ``SLH-DSA-SHA2-256f`` (canonical alias: ``slh-dsa-sha2-256f``)

Uses strictly Python 3.11+ standard library modules (``hashlib``, ``hmac``,
``secrets``, ``struct``) with zero third-party runtime dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass

# FIPS 205 ADRS type constants (Section 4.2, Table 1)
_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_FORS_TREE = 3
_ADRS_FORS_ROOTS = 4
_ADRS_WOTS_PRF = 5
_ADRS_FORS_PRF = 6

# Pre-compiled struct packers/unpackers for zero-allocation ADRS updates
_PACK_U32 = struct.Struct(">I").pack_into
_UNPACK_U32 = struct.Struct(">I").unpack_from
_ZERO_12 = b"\x00" * 12
_ADRS_LEN = 32
_ADRS_C_LEN = 22
_MAX_CONTEXT_LEN = 255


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
            self._buf = bytearray(_ADRS_LEN)
        else:
            if len(initial) != _ADRS_LEN:
                raise ValueError("ADRS must be exactly 32 bytes")
            self._buf = bytearray(initial)

    def copy(self) -> _Adrs:
        return _Adrs(self._buf)

    def to_bytes(self) -> bytes:
        return bytes(self._buf)

    def to_compressed_into(self, dst: bytearray, offset: int = 0) -> None:
        """Write the 22-byte compressed ADRS^c directly into ``dst``."""
        b = self._buf
        dst[offset] = b[3]
        dst[offset + 1 : offset + 9] = b[8:16]
        dst[offset + 9] = b[19]
        dst[offset + 10 : offset + 22] = b[20:32]

    def to_compressed(self) -> bytes:
        """22-byte compressed ADRS^c for SHA2 instantiations (FIPS 205 Section 11.2)."""
        out = bytearray(_ADRS_C_LEN)
        self.to_compressed_into(out, 0)
        return bytes(out)

    def set_layer_address(self, layer: int) -> None:
        _PACK_U32(self._buf, 0, layer)

    def set_tree_address(self, tree: int) -> None:
        self._buf[4:16] = tree.to_bytes(12, "big")

    def set_type_and_clear(self, adrs_type: int) -> None:
        buf = self._buf
        _PACK_U32(buf, 16, adrs_type)
        buf[20:32] = _ZERO_12

    def set_key_pair_address(self, keypair: int) -> None:
        _PACK_U32(self._buf, 20, keypair)

    def get_key_pair_address(self) -> int:
        return _UNPACK_U32(self._buf, 20)[0]

    def set_chain_address(self, chain: int) -> None:
        _PACK_U32(self._buf, 24, chain)

    def set_tree_height(self, height: int) -> None:
        _PACK_U32(self._buf, 24, height)

    def set_hash_address(self, hash_idx: int) -> None:
        _PACK_U32(self._buf, 28, hash_idx)

    def set_tree_index(self, index: int) -> None:
        _PACK_U32(self._buf, 28, index)

    def get_tree_index(self) -> int:
        return _UNPACK_U32(self._buf, 28)[0]


def _mgf1_sha512(seed: bytes, length: int) -> bytes:
    """MGF1 with SHA-512 per RFC 8017 / FIPS 205 Section 11.2."""
    out = bytearray()
    counter = 0
    sha512 = hashlib.sha512
    buf = bytearray(len(seed) + 4)
    buf[: len(seed)] = seed
    seed_len = len(seed)
    while len(out) < length:
        _PACK_U32(buf, seed_len, counter)
        out.extend(sha512(buf).digest())
        counter += 1
    return bytes(out[:length])


class _TweakableHash:
    """FIPS 205 Section 11 tweakable hash instantiations (SHAKE256 or SHA2)."""

    __slots__ = (
        "_is_shake",
        "_m",
        "_n",
        "_pad64",
        "_pad128",
        "_sha2_f_buf",
        "_sha2_h_buf",
        "_sha256_base",
        "_sha512_base",
        "_shake_f_buf",
        "_shake_h_buf",
    )

    def __init__(self, params: SlhDsaParams, pk_seed: bytes | None = None) -> None:
        self._is_shake = params.hash_family == "shake"
        n = params.n
        self._n = n
        self._m = params.m
        self._pad64 = b"\x00" * (64 - n)
        self._pad128 = b"\x00" * (128 - n)
        self._shake_f_buf = bytearray(n + _ADRS_LEN + n)
        self._shake_h_buf = bytearray(n + _ADRS_LEN + 2 * n)
        self._sha2_f_buf = bytearray(_ADRS_C_LEN + n)
        self._sha2_h_buf = bytearray(_ADRS_C_LEN + 2 * n)
        self._sha256_base: hashlib._Hash | None = None
        self._sha512_base: hashlib._Hash | None = None
        if pk_seed is not None:
            self.bind_pk_seed(pk_seed)

    def bind_pk_seed(self, pk_seed: bytes) -> None:
        """Pre-populate contiguous buffers and SHA-2 block-aligned hash prefixes."""
        n = self._n
        if self._is_shake:
            self._shake_f_buf[:n] = pk_seed
            self._shake_h_buf[:n] = pk_seed
        else:
            self._sha256_base = hashlib.sha256(pk_seed + self._pad64)
            self._sha512_base = hashlib.sha512(pk_seed + self._pad128)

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
        n = self._n
        if self._is_shake:
            buf = self._shake_f_buf
            buf[:n] = pk_seed
            buf[n : n + _ADRS_LEN] = adrs._buf
            buf[n + _ADRS_LEN : 2 * n + _ADRS_LEN] = sk_seed
            return hashlib.shake_256(buf).digest(n)
        base = self._sha256_base
        if base is None:
            base = hashlib.sha256(pk_seed + self._pad64)
        buf = self._sha2_f_buf
        adrs.to_compressed_into(buf, 0)
        buf[_ADRS_C_LEN : _ADRS_C_LEN + n] = sk_seed
        h = base.copy()
        h.update(buf)
        return h.digest()[:n]

    def prf_msg(self, sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
        if self._is_shake:
            h = hashlib.shake_256()
            h.update(sk_prf)
            h.update(opt_rand)
            h.update(msg)
            return h.digest(self._n)
        return hmac.new(sk_prf, opt_rand + msg, hashlib.sha512).digest()[: self._n]

    def f(self, pk_seed: bytes, adrs: _Adrs, m1: bytes) -> bytes:
        n = self._n
        if self._is_shake:
            buf = self._shake_f_buf
            buf[:n] = pk_seed
            buf[n : n + _ADRS_LEN] = adrs._buf
            buf[n + _ADRS_LEN : 2 * n + _ADRS_LEN] = m1
            return hashlib.shake_256(buf).digest(n)
        base = self._sha256_base
        if base is None:
            base = hashlib.sha256(pk_seed + self._pad64)
        buf = self._sha2_f_buf
        adrs.to_compressed_into(buf, 0)
        buf[_ADRS_C_LEN : _ADRS_C_LEN + n] = m1
        h = base.copy()
        h.update(buf)
        return h.digest()[:n]

    def h(self, pk_seed: bytes, adrs: _Adrs, m2: bytes) -> bytes:
        n = self._n
        if self._is_shake:
            buf = self._shake_h_buf
            buf[:n] = pk_seed
            buf[n : n + _ADRS_LEN] = adrs._buf
            buf[n + _ADRS_LEN : 3 * n + _ADRS_LEN] = m2
            return hashlib.shake_256(buf).digest(n)
        base = self._sha512_base
        if base is None:
            base = hashlib.sha512(pk_seed + self._pad128)
        buf = self._sha2_h_buf
        adrs.to_compressed_into(buf, 0)
        buf[_ADRS_C_LEN : _ADRS_C_LEN + 2 * n] = m2
        h = base.copy()
        h.update(buf)
        return h.digest()[:n]

    def t_l(self, pk_seed: bytes, adrs: _Adrs, m_l: bytes) -> bytes:
        n = self._n
        if self._is_shake:
            h = hashlib.shake_256()
            h.update(pk_seed)
            h.update(adrs._buf)
            h.update(m_l)
            return h.digest(n)
        base = self._sha512_base
        h = hashlib.sha512(pk_seed + self._pad128) if base is None else base.copy()
        h.update(adrs.to_compressed())
        h.update(m_l)
        return h.digest()[:n]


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


def _init_wots_buffers(
    pk_seed: bytes,
    sk_seed: bytes,
    adrs_buf: bytearray,
    keypair: int,
    n: int,
) -> tuple[bytearray, bytearray]:
    """Build contiguous SHAKE256 PRF and F buffers for a WOTS+ leaf."""
    prf_buf = bytearray(n + _ADRS_LEN + n)
    prf_buf[:n] = pk_seed
    prf_buf[n : n + _ADRS_LEN] = adrs_buf
    _PACK_U32(prf_buf, n + 16, _ADRS_WOTS_PRF)
    prf_buf[n + 20 : n + 32] = _ZERO_12
    _PACK_U32(prf_buf, n + 20, keypair)
    prf_buf[n + _ADRS_LEN :] = sk_seed

    f_buf = bytearray(n + _ADRS_LEN + n)
    f_buf[:n] = pk_seed
    f_buf[n : n + _ADRS_LEN] = adrs_buf
    _PACK_U32(f_buf, n + 16, _ADRS_WOTS_HASH)
    f_buf[n + 20 : n + 32] = _ZERO_12
    _PACK_U32(f_buf, n + 20, keypair)
    return prf_buf, f_buf


def _chain(
    x: bytes,
    start: int,
    steps: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 5: WOTS+ chaining function."""
    if steps == 0:
        return x
    n = th._n
    adrs_buf = adrs._buf
    if th._is_shake:
        buf = th._shake_f_buf
        buf[:n] = pk_seed
        buf[n : n + _ADRS_LEN] = adrs_buf
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        tmp = x
        for j in range(start, start + steps):
            _PACK_U32(buf, hash_off, j)
            buf[msg_off:msg_end] = tmp
            tmp = shake(buf).digest(n)
        _PACK_U32(adrs_buf, 28, start + steps - 1)
        return tmp
    tmp = x
    for j in range(start, start + steps):
        _PACK_U32(adrs_buf, 28, j)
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
    n = params.n
    steps = params.w - 1
    len_wots = params.len_wots
    keypair = adrs.get_key_pair_address()
    tmp = bytearray(len_wots * n)

    if th._is_shake:
        prf_buf, f_buf = _init_wots_buffers(pk_seed, sk_seed, adrs._buf, keypair, n)
        chain_off = n + 24
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        for i in range(len_wots):
            _PACK_U32(prf_buf, chain_off, i)
            node = shake(prf_buf).digest(n)
            _PACK_U32(f_buf, chain_off, i)
            for j in range(steps):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            tmp[i * n : (i + 1) * n] = node
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
        sk_adrs.set_key_pair_address(keypair)
        work_adrs = adrs.copy()
        for i in range(len_wots):
            sk_adrs.set_chain_address(i)
            sk = th.prf(pk_seed, sk_seed, sk_adrs)
            work_adrs.set_chain_address(i)
            tmp[i * n : (i + 1) * n] = _chain(sk, 0, steps, pk_seed, work_adrs, th)

    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(keypair)
    return th.t_l(pk_seed, wots_pk_adrs, bytes(tmp))


def _wots_sign_and_pk(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Compute both WOTS+ signature and WOTS+ public key in a single chain pass."""
    digits = _wots_msg_and_csum(msg, params)
    n = params.n
    steps = params.w - 1
    len_wots = params.len_wots
    keypair = adrs.get_key_pair_address()
    sig = bytearray(len_wots * n)
    pk_tmp = bytearray(len_wots * n)

    if th._is_shake:
        prf_buf, f_buf = _init_wots_buffers(pk_seed, sk_seed, adrs._buf, keypair, n)
        chain_off = n + 24
        hash_off = n + 28
        msg_off = n + _ADRS_LEN
        msg_end = msg_off + n
        shake = hashlib.shake_256
        for i, step_count in enumerate(digits):
            _PACK_U32(prf_buf, chain_off, i)
            node = shake(prf_buf).digest(n)
            _PACK_U32(f_buf, chain_off, i)
            for j in range(step_count):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            sig[i * n : (i + 1) * n] = node
            for j in range(step_count, steps):
                _PACK_U32(f_buf, hash_off, j)
                f_buf[msg_off:msg_end] = node
                node = shake(f_buf).digest(n)
            pk_tmp[i * n : (i + 1) * n] = node
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_WOTS_PRF)
        sk_adrs.set_key_pair_address(keypair)
        work_adrs = adrs.copy()
        for i, step_count in enumerate(digits):
            sk_adrs.set_chain_address(i)
            sk = th.prf(pk_seed, sk_seed, sk_adrs)
            work_adrs.set_chain_address(i)
            sig_i = _chain(sk, 0, step_count, pk_seed, work_adrs, th)
            sig[i * n : (i + 1) * n] = sig_i
            pk_i = _chain(sig_i, step_count, steps - step_count, pk_seed, work_adrs, th)
            pk_tmp[i * n : (i + 1) * n] = pk_i

    wots_pk_adrs = adrs.copy()
    wots_pk_adrs.set_type_and_clear(_ADRS_WOTS_PK)
    wots_pk_adrs.set_key_pair_address(keypair)
    return bytes(sig), th.t_l(pk_seed, wots_pk_adrs, bytes(pk_tmp))


def _wots_sign(
    msg: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 7: wots_sign."""
    sig, _pk = _wots_sign_and_pk(msg, sk_seed, pk_seed, adrs, params, th)
    return sig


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
    n = params.n
    w_minus_1 = params.w - 1
    tmp = bytearray(params.len_wots * n)
    for i, d_val in enumerate(digits):
        work_adrs.set_chain_address(i)
        sig_i = sig[i * n : (i + 1) * n]
        tmp[i * n : (i + 1) * n] = _chain(sig_i, d_val, w_minus_1 - d_val, pk_seed, work_adrs, th)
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
    """FIPS 205 Algorithm 9: xmss_node (iterative bottom-up Merkle traversal)."""
    n = params.n
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    if z == 0:
        wots_adrs.set_key_pair_address(i)
        return _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)

    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)
    start_leaf = i << z
    count = 1 << z
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for offset in range(count):
        leaf = start_leaf + offset
        wots_adrs.set_key_pair_address(leaf)
        node = _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)
        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            tree_adrs.set_tree_height(height)
            tree_adrs.set_tree_index(leaf >> height)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, tree_adrs, pair_buf)
        stack.append((height, node))
    return stack[0][1]


def _xmss_sign_and_root(
    msg: bytes,
    sk_seed: bytes,
    idx: int,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Single-pass iterative XMSS signature, auth path, and root computation."""
    n = params.n
    hp = params.hp
    count = 1 << hp
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(_ADRS_WOTS_HASH)
    tree_adrs = adrs.copy()
    tree_adrs.set_type_and_clear(_ADRS_TREE)

    auth: list[bytes] = [b""] * hp
    wots_sig = b""
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for leaf in range(count):
        wots_adrs.set_key_pair_address(leaf)
        if leaf == idx:
            wots_sig, node = _wots_sign_and_pk(msg, sk_seed, pk_seed, wots_adrs, params, th)
        else:
            node = _wots_pk_gen(sk_seed, pk_seed, wots_adrs, params, th)

        if leaf == (idx ^ 1):
            auth[0] = node

        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            tree_idx = leaf >> height
            tree_adrs.set_tree_height(height)
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, tree_adrs, pair_buf)
            if height < hp and tree_idx == ((idx >> height) ^ 1):
                auth[height] = node
        stack.append((height, node))

    return wots_sig + b"".join(auth), stack[0][1]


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
    sig, _root = _xmss_sign_and_root(msg, sk_seed, idx, pk_seed, adrs, params, th)
    return sig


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
    pair_buf = bytearray(2 * n)
    tree_idx = idx
    for k in range(params.hp):
        tree_adrs.set_tree_height(k + 1)
        auth_k = auth[k * n : (k + 1) * n]
        if ((idx >> k) & 1) == 0:
            tree_idx >>= 1
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = node
            pair_buf[n:] = auth_k
        else:
            tree_idx = (tree_idx - 1) >> 1
            tree_adrs.set_tree_index(tree_idx)
            pair_buf[:n] = auth_k
            pair_buf[n:] = node
        node = th.h(pk_seed, tree_adrs, pair_buf)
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
    sig_tmp, root = _xmss_sign_and_root(msg, sk_seed, idx_leaf, pk_seed, adrs, params, th)
    sig_ht = bytearray(sig_tmp)

    hp_mask = (1 << params.hp) - 1
    for j in range(1, params.d):
        idx_leaf = idx_tree & hp_mask
        idx_tree >>= params.hp
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp, root = _xmss_sign_and_root(root, sk_seed, idx_leaf, pk_seed, adrs, params, th)
        sig_ht.extend(sig_tmp)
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


def _fors_tree_sign_and_root_shake(
    base_leaf: int,
    target_idx: int,
    a: int,
    n: int,
    prf_buf: bytearray,
    f_buf: bytearray,
    h_buf: bytearray,
) -> tuple[bytes, list[bytes], bytes]:
    """Single-pass iterative FORS tree traversal for SHAKE256 parameter sets."""
    tree_leaves = 1 << a
    idx_off = n + 28
    ht_off = n + 24
    msg_off = n + _ADRS_LEN
    msg_end = msg_off + n
    h_right_off = msg_off + n
    h_end = h_right_off + n
    shake = hashlib.shake_256

    sk_target = b""
    auth: list[bytes] = [b""] * a
    stack: list[tuple[int, bytes]] = []

    for leaf in range(tree_leaves):
        g_idx = base_leaf + leaf
        _PACK_U32(prf_buf, idx_off, g_idx)
        sk = shake(prf_buf).digest(n)
        if leaf == target_idx:
            sk_target = sk

        _PACK_U32(f_buf, idx_off, g_idx)
        f_buf[msg_off:msg_end] = sk
        node = shake(f_buf).digest(n)
        if leaf == (target_idx ^ 1):
            auth[0] = node

        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            _PACK_U32(h_buf, ht_off, height)
            _PACK_U32(h_buf, idx_off, g_idx >> height)
            h_buf[msg_off:h_right_off] = lnode
            h_buf[h_right_off:h_end] = node
            node = shake(h_buf).digest(n)
            if height < a and (leaf >> height) == ((target_idx >> height) ^ 1):
                auth[height] = node
        stack.append((height, node))

    return sk_target, auth, stack[0][1]


def _fors_node(
    sk_seed: bytes,
    i: int,
    z: int,
    pk_seed: bytes,
    adrs: _Adrs,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 15: fors_node (iterative bottom-up Merkle traversal)."""
    n = th._n
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    work_adrs = adrs.copy()
    start_leaf = i << z
    count = 1 << z
    stack: list[tuple[int, bytes]] = []
    pair_buf = bytearray(2 * n)

    for offset in range(count):
        leaf = start_leaf + offset
        sk_adrs.set_tree_index(leaf)
        sk = th.prf(pk_seed, sk_seed, sk_adrs)
        work_adrs.set_tree_height(0)
        work_adrs.set_tree_index(leaf)
        node = th.f(pk_seed, work_adrs, sk)
        height = 0
        while stack and stack[-1][0] == height:
            _prev_h, lnode = stack.pop()
            height += 1
            work_adrs.set_tree_height(height)
            work_adrs.set_tree_index(leaf >> height)
            pair_buf[:n] = lnode
            pair_buf[n:] = node
            node = th.h(pk_seed, work_adrs, pair_buf)
        stack.append((height, node))
    return stack[0][1]


def _fors_sign_and_pk(
    md: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> tuple[bytes, bytes]:
    """Compute both FORS signature and FORS public key in a single pass."""
    a = params.a
    n = params.n
    indices = _base_2b(md, a, params.k)
    sig_fors = bytearray()
    roots = bytearray(params.k * n)
    tree_leaves = 1 << a

    if th._is_shake:
        kp = adrs.get_key_pair_address()
        prf_buf = bytearray(n + _ADRS_LEN + n)
        prf_buf[:n] = pk_seed
        prf_buf[n : n + _ADRS_LEN] = adrs._buf
        _PACK_U32(prf_buf, n + 16, _ADRS_FORS_PRF)
        prf_buf[n + 20 : n + 32] = _ZERO_12
        _PACK_U32(prf_buf, n + 20, kp)
        prf_buf[n + _ADRS_LEN :] = sk_seed

        f_buf = bytearray(n + _ADRS_LEN + n)
        f_buf[:n] = pk_seed
        f_buf[n : n + _ADRS_LEN] = adrs._buf
        _PACK_U32(f_buf, n + 24, 0)

        h_buf = bytearray(n + _ADRS_LEN + 2 * n)
        h_buf[:n] = pk_seed
        h_buf[n : n + _ADRS_LEN] = adrs._buf

        for i, idx in enumerate(indices):
            sk_target, auth, root_i = _fors_tree_sign_and_root_shake(
                i * tree_leaves,
                idx,
                a,
                n,
                prf_buf,
                f_buf,
                h_buf,
            )
            sig_fors.extend(sk_target)
            for auth_node in auth:
                sig_fors.extend(auth_node)
            roots[i * n : (i + 1) * n] = root_i
    else:
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(_ADRS_FORS_PRF)
        sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        work_adrs = adrs.copy()
        pair_buf = bytearray(2 * n)
        for i, idx in enumerate(indices):
            base_leaf = i * tree_leaves
            sk_target = b""
            auth = [b""] * a
            stack: list[tuple[int, bytes]] = []
            for leaf in range(tree_leaves):
                g_idx = base_leaf + leaf
                sk_adrs.set_tree_index(g_idx)
                sk = th.prf(pk_seed, sk_seed, sk_adrs)
                if leaf == idx:
                    sk_target = sk
                work_adrs.set_tree_height(0)
                work_adrs.set_tree_index(g_idx)
                node = th.f(pk_seed, work_adrs, sk)
                if leaf == (idx ^ 1):
                    auth[0] = node
                height = 0
                while stack and stack[-1][0] == height:
                    _prev_h, lnode = stack.pop()
                    height += 1
                    work_adrs.set_tree_height(height)
                    work_adrs.set_tree_index(g_idx >> height)
                    pair_buf[:n] = lnode
                    pair_buf[n:] = node
                    node = th.h(pk_seed, work_adrs, pair_buf)
                    if height < a and (leaf >> height) == ((idx >> height) ^ 1):
                        auth[height] = node
                stack.append((height, node))
            sig_fors.extend(sk_target)
            for auth_node in auth:
                sig_fors.extend(auth_node)
            roots[i * n : (i + 1) * n] = stack[0][1]

    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return bytes(sig_fors), th.t_l(pk_seed, fors_pk_adrs, bytes(roots))


def _fors_sign(
    md: bytes,
    sk_seed: bytes,
    pk_seed: bytes,
    adrs: _Adrs,
    params: SlhDsaParams,
    th: _TweakableHash,
) -> bytes:
    """FIPS 205 Algorithm 16: fors_sign."""
    sig_fors, _pk = _fors_sign_and_pk(md, sk_seed, pk_seed, adrs, params, th)
    return sig_fors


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
    roots = bytearray(params.k * n)
    pair_buf = bytearray(2 * n)
    offset = 0
    work_adrs = adrs.copy()
    for i, idx in enumerate(indices):
        sk = sig_fors[offset : offset + n]
        offset += n
        tree_idx = i * tree_leaves + idx
        work_adrs.set_tree_height(0)
        work_adrs.set_tree_index(tree_idx)
        node = th.f(pk_seed, work_adrs, sk)
        for j in range(a):
            auth_j = sig_fors[offset : offset + n]
            offset += n
            work_adrs.set_tree_height(j + 1)
            if ((idx >> j) & 1) == 0:
                tree_idx >>= 1
                work_adrs.set_tree_index(tree_idx)
                pair_buf[:n] = node
                pair_buf[n:] = auth_j
            else:
                tree_idx = (tree_idx - 1) >> 1
                work_adrs.set_tree_index(tree_idx)
                pair_buf[:n] = auth_j
                pair_buf[n:] = node
            node = th.h(pk_seed, work_adrs, pair_buf)
        roots[i * n : (i + 1) * n] = node
    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(_ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return th.t_l(pk_seed, fors_pk_adrs, bytes(roots))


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

    n = params.n
    pk_seed = public_key[0:n]
    pk_root = public_key[n : 2 * n]

    m_prime = _encode_pure_message(message, context)
    th = _TweakableHash(params, pk_seed)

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
