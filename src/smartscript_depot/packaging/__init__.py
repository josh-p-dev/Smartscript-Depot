"""Deterministic packaging and SBOM diff auditing for SmartScript Depot."""

from __future__ import annotations

from smartscript_depot.packaging.reproducible_pack_builder import (
    ComponentChange,
    PackBuildError,
    PackManifestEntry,
    ReproduciblePackReceipt,
    ReproduciblePackVerification,
    SbomDiffReport,
    build_reproducible_pack_tarball,
    diff_cyclonedx_sboms,
    verify_reproducible_pack_tarball,
)

__all__ = [
    "ComponentChange",
    "PackBuildError",
    "PackManifestEntry",
    "ReproduciblePackReceipt",
    "ReproduciblePackVerification",
    "SbomDiffReport",
    "build_reproducible_pack_tarball",
    "diff_cyclonedx_sboms",
    "verify_reproducible_pack_tarball",
]
