"""FIPS 205 SLH-DSA ADRS structure, tweakable hashes, and cached/batch SHA-384 helpers."""

from __future__ import annotations

import functools
import hashlib
import hmac
from collections.abc import Iterable

from smartscript_depot.verification._pqc_slh_dsa_params import (
    _ADRS_C_LEN,
    _ADRS_LEN,
    _PACK_U32,
    _UNPACK_U32,
    _ZERO_12,
    SlhDsaParams,
)


@functools.lru_cache(maxsize=256)
def _sha384_hex_cached(data: bytes) -> str:
    """Cached pure-stdlib SHA-384 hex digest for immutable ``bytes`` inputs."""
    return hashlib.sha384(data).hexdigest()


def compute_public_key_fingerprint_sha384(public_key: bytes) -> str:
    """Compute the SHA-384 hex fingerprint of an SLH-DSA public key.

    Uses a bounded LRU cache for repeated immutable ``bytes`` keys while
    preserving exact ``hashlib.sha384(...).hexdigest()`` output.
    """
    key_bytes = public_key if isinstance(public_key, bytes) else bytes(public_key)
    return _sha384_hex_cached(key_bytes)


def compute_public_key_fingerprints_sha384_batch(public_keys: Iterable[bytes]) -> list[str]:
    """Compute SHA-384 hex fingerprints for a batch of public keys."""
    return [compute_public_key_fingerprint_sha384(pk) for pk in public_keys]


def compute_sha384_digests_batch(payloads: Iterable[bytes]) -> list[str]:
    """Compute SHA-384 hex digests for a batch of payloads using cached lookup."""
    cached = _sha384_hex_cached
    return [cached(p if isinstance(p, bytes) else bytes(p)) for p in payloads]


def compute_sha384_with_prefix_batch(prefix: bytes, payloads: Iterable[bytes]) -> list[bytes]:
    """Compute ``SHA-384(prefix || payload)`` digests by cloning one base hash state."""
    base = hashlib.sha384(prefix)
    out: list[bytes] = []
    for payload in payloads:
        h = base.copy()
        h.update(payload)
        out.append(h.digest())
    return out


def clear_sha384_cache() -> None:
    """Clear the internal SHA-384 LRU cache."""
    _sha384_hex_cached.cache_clear()


def sha384_cache_info() -> functools._CacheInfo:
    """Return ``functools.lru_cache`` statistics for SHA-384 fingerprint lookups."""
    return _sha384_hex_cached.cache_info()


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
