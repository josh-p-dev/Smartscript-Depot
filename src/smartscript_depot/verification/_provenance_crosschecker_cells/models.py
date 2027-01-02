"""Immutable models and constants for offline 4-layer provenance cross-checking.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

CANONICAL_DIGEST_ALG = "SHA-384"
SHA384_HEX_LENGTH = 96
SLSA_PROVENANCE_PREDICATE_TYPES: frozenset[str] = frozenset(
    {
        "https://slsa.dev/provenance/v1",
        "https://slsa.dev/provenance/v0.2",
    }
)
CYCLONEDX_BOM_FORMAT = "CycloneDX"

_CHECKED_LAYERS: tuple[str, ...] = ("bundle", "slsa", "sbom", "pqc_dual_sig")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_WEAK_HASH_ALGS: frozenset[str] = frozenset(
    {
        "MD4",
        "MD5",
        "SHA1",
        "SHA224",
        "SHA256",
        "CRC32",
        "ADLER32",
        "RIPEMD160",
    }
)
_DEPRECATED_SIG_ALGS: frozenset[str] = frozenset(
    {
        "MD5",
        "SHA1",
        "RSA1024",
        "RSA-1024",
        "DSA",
        "ECDSA-SHA1",
        "RSA-SHA1",
        "LEGACY",
        "LEGACY-ONLY",
    }
)
_PQC_ALG_PREFIXES: tuple[str, ...] = (
    "SLH-DSA",
    "SLHDSA",
    "ML-DSA",
    "MLDSA",
    "DILITHIUM",
    "SPHINCS",
    "FALCON",
)
_CLASSICAL_ALG_PREFIXES: tuple[str, ...] = (
    "ED25519",
    "ED448",
    "ECDSA",
    "RSA-PSS",
    "RSA-2048",
    "RSA-3072",
    "RSA-4096",
)
_PER_SIG_DIGEST_KEYS: tuple[str, ...] = (
    "ed25519_payload_digest",
    "slh_dsa_payload_digest",
    "ml_dsa_payload_digest",
    "pqc_payload_digest",
    "classical_payload_digest",
)


@dataclass(frozen=True)
class ProvenanceMismatch:
    """Single cross-layer provenance mismatch finding."""

    layer: str
    code: str
    message: str
    expected: str = ""
    actual: str = ""

    def to_dict(self) -> dict[str, str]:
        """Serialize mismatch to a JSON-compatible dictionary."""
        return {
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True)
class ProvenanceCrossCheckInput:
    """Input bundle for offline 4-layer provenance cross-checking."""

    slsa_provenance: Mapping[str, Any] | None
    cyclonedx_sbom: Mapping[str, Any] | None
    pqc_dual_sig_envelope: Mapping[str, Any] | Any | None
    bundle_bytes: bytes | None = None
    bundle_sha384: str | None = None
    bundle_digest_alg: str = "SHA-384"
    artifact_name: str | None = None
    expected_version: str | None = None
    ed25519_public_key: bytes | None = None
    slh_dsa_public_key: bytes | None = None


@dataclass(frozen=True)
class ProvenanceCrossCheckReceipt:
    """Fail-closed receipt for offline 4-layer provenance cross-checking."""

    consistent: bool
    artifact_sha384: str
    digest_alg: str
    checked_layers: tuple[str, ...]
    mismatches: tuple[ProvenanceMismatch, ...]
    verified_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "consistent": self.consistent,
            "artifact_sha384": self.artifact_sha384,
            "digest_alg": self.digest_alg,
            "checked_layers": list(self.checked_layers),
            "mismatches": [m.to_dict() for m in self.mismatches],
            "verified_at_utc": self.verified_at_utc,
        }


__all__ = [
    "CANONICAL_DIGEST_ALG",
    "CYCLONEDX_BOM_FORMAT",
    "SHA384_HEX_LENGTH",
    "SLSA_PROVENANCE_PREDICATE_TYPES",
    "_CHECKED_LAYERS",
    "_CLASSICAL_ALG_PREFIXES",
    "_DEPRECATED_SIG_ALGS",
    "_HEX_RE",
    "_PER_SIG_DIGEST_KEYS",
    "_PQC_ALG_PREFIXES",
    "_WEAK_HASH_ALGS",
    "ProvenanceCrossCheckInput",
    "ProvenanceCrossCheckReceipt",
    "ProvenanceMismatch",
]
