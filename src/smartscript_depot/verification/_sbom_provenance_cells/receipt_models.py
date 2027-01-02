"""Frozen receipt/report dataclasses and format constants for SBOM/SLSA verification.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CYCLONEDX_BOM_FORMAT = "CycloneDX"
SLSA_PROVENANCE_PREDICATE_TYPES: frozenset[str] = frozenset(
    {
        "https://slsa.dev/provenance/v1",
        "https://slsa.dev/provenance/v0.2",
    }
)
SUPPORTED_HASH_ALGORITHMS: frozenset[str] = frozenset({"SHA-256", "SHA-384"})


@dataclass(frozen=True)
class SupplyChainFinding:
    """Single finding emitted by SBOM or SLSA provenance verification."""

    code: str
    message: str
    path: str = ""
    severity: str = "error"
    component: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "severity": self.severity,
            "component": self.component,
        }


@dataclass(frozen=True)
class SupplyChainVerificationReport:
    """Unified fail-closed report for CycloneDX SBOM and SLSA provenance."""

    valid: bool
    findings: tuple[SupplyChainFinding, ...]
    verified_components: tuple[str, ...]
    verified_subjects: tuple[str, ...]
    bom_format: str = ""
    predicate_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "findings": [f.to_dict() for f in self.findings],
            "verified_components": list(self.verified_components),
            "verified_subjects": list(self.verified_subjects),
            "bom_format": self.bom_format,
            "predicate_type": self.predicate_type,
        }


__all__ = [
    "CYCLONEDX_BOM_FORMAT",
    "SLSA_PROVENANCE_PREDICATE_TYPES",
    "SUPPORTED_HASH_ALGORITHMS",
    "SupplyChainFinding",
    "SupplyChainVerificationReport",
]
