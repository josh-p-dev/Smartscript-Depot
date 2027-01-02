"""FIPS 205 SLH-DSA parameter sets, ADRS constants, and algorithm resolution."""

from __future__ import annotations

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
