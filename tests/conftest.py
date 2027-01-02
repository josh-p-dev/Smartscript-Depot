"""Session-scoped SLH-DSA fixtures and deterministic keygen memoization."""

from __future__ import annotations

import functools
import threading

import pytest

from smartscript_depot.verification import pqc_slh_dsa

_KEYPAIR_CACHE_LOCK = threading.Lock()
_KEYPAIR_CACHE: dict[tuple[str, bytes, bytes, bytes], tuple[bytes, bytes]] = {}
_ORIGINAL_GENERATE_KEYPAIR = None


def pytest_configure(config: pytest.Config) -> None:
    """Install thread-safe deterministic memoization for SLH-DSA key generation."""
    del config
    global _ORIGINAL_GENERATE_KEYPAIR

    if getattr(pqc_slh_dsa.generate_keypair, "_sing9a_memoized", False):
        return

    orig_generate_keypair = pqc_slh_dsa.generate_keypair
    _ORIGINAL_GENERATE_KEYPAIR = orig_generate_keypair

    @functools.wraps(orig_generate_keypair)
    def _memoized_generate_keypair(
        alg: str = "slh-dsa-shake-256f",
        *,
        sk_seed: bytes | None = None,
        sk_prf: bytes | None = None,
        pk_seed: bytes | None = None,
    ) -> tuple[bytes, bytes]:
        if (
            isinstance(alg, str)
            and isinstance(sk_seed, bytes)
            and isinstance(sk_prf, bytes)
            and isinstance(pk_seed, bytes)
        ):
            cache_key = (alg.strip().lower(), sk_seed, sk_prf, pk_seed)
            with _KEYPAIR_CACHE_LOCK:
                cached = _KEYPAIR_CACHE.get(cache_key)
            if cached is not None:
                return cached

            result = orig_generate_keypair(
                alg,
                sk_seed=sk_seed,
                sk_prf=sk_prf,
                pk_seed=pk_seed,
            )
            with _KEYPAIR_CACHE_LOCK:
                return _KEYPAIR_CACHE.setdefault(cache_key, result)

        return orig_generate_keypair(
            alg,
            sk_seed=sk_seed,
            sk_prf=sk_prf,
            pk_seed=pk_seed,
        )

    _memoized_generate_keypair._sing9a_memoized = True
    pqc_slh_dsa.generate_keypair = _memoized_generate_keypair


@pytest.fixture(scope="session")
def slh_dsa_shake_256f_keypair() -> tuple[bytes, bytes]:
    """Session-scoped deterministic SLH-DSA-SHAKE-256f keypair."""
    return pqc_slh_dsa.generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes([0x11]) * 32,
        sk_prf=bytes([0x22]) * 32,
        pk_seed=bytes([0x33]) * 32,
    )


@pytest.fixture(scope="session")
def slh_dsa_sha2_256f_keypair() -> tuple[bytes, bytes]:
    """Session-scoped deterministic SLH-DSA-SHA2-256f keypair."""
    return pqc_slh_dsa.generate_keypair(
        "slh-dsa-sha2-256f",
        sk_seed=bytes([0x41]) * 32,
        sk_prf=bytes([0x42]) * 32,
        pk_seed=bytes([0x43]) * 32,
    )


@pytest.fixture(scope="session")
def slh_dsa_shake_256s_keypair() -> tuple[bytes, bytes]:
    """Session-scoped deterministic SLH-DSA-SHAKE-256s keypair."""
    return pqc_slh_dsa.generate_keypair(
        "slh-dsa-shake-256s",
        sk_seed=bytes([0x51]) * 32,
        sk_prf=bytes([0x52]) * 32,
        pk_seed=bytes([0x53]) * 32,
    )


@pytest.fixture(scope="session")
def slh_dsa_keypair(slh_dsa_shake_256f_keypair: tuple[bytes, bytes]) -> tuple[bytes, bytes]:
    """Default session-scoped SLH-DSA keypair (SHAKE-256f)."""
    return slh_dsa_shake_256f_keypair
