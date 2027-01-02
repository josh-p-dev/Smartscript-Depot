"""Deterministic reproducible pack tarball builder and CycloneDX SBOM diff auditor.

Pure Python 3.11+ stdlib only. Produces bit-for-bit reproducible ``.tar.gz``
archives across operating systems, file mtimes, and runs, and audits CycloneDX
SBOM diffs for newly introduced third-party dependencies or metadata drift.

Implementation is decomposed into pure-stdlib internal cells under
``_pack_builder_cells/``:
- ``manifest_norm.py``: path safety, manifest collection, SBOM canonicalization/diff
- ``archive_writer.py``: deterministic normalized tar/gzip writer and receipts
- ``receipt_verify.py``: SHA-384 verification, zero-BOM scans, cross-build parity
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.packaging._pack_builder_cells.archive_writer import (  # noqa: F401
    ReproduciblePackReceipt,
    _build_tarball_bytes,
    build_reproducible_pack_tarball,
)
from smartscript_depot.packaging._pack_builder_cells.manifest_norm import (  # noqa: F401
    UTF8_BOM,
    ComponentChange,
    PackBuildError,
    PackManifestEntry,
    SbomDiffReport,
    _collect_pack_tree,
    _validate_rel_posix,
    diff_cyclonedx_sboms,
)
from smartscript_depot.packaging._pack_builder_cells.receipt_verify import (
    CrossBuildReproducibilityReceipt,
    PackZeroBomReceipt,
    ReproduciblePackVerification,
    verify_cross_build_reproducibility,
    verify_pack_tree_zero_bom,
    verify_reproducible_pack_tarball,
    verify_tarball_zero_bom,
)
from smartscript_depot.packaging.semantic_diff_detector import (
    PackContractSnapshot,
    SemanticChange,
    SemanticDiffReport,
    detect_semantic_breaking_changes,
)


def verify_pack_semantic_compatibility(
    baseline_manifest: PackContractSnapshot | Mapping[str, Any] | Path | str,
    target_manifest: PackContractSnapshot | Mapping[str, Any] | Path | str,
    *,
    computed_at_utc: str | None = None,
) -> SemanticDiffReport:
    """Verify semantic compatibility between two pack contract manifests."""
    return detect_semantic_breaking_changes(
        baseline_manifest,
        target_manifest,
        computed_at_utc=computed_at_utc,
    )


__all__ = [
    "UTF8_BOM",
    "ComponentChange",
    "CrossBuildReproducibilityReceipt",
    "PackBuildError",
    "PackContractSnapshot",
    "PackManifestEntry",
    "PackZeroBomReceipt",
    "ReproduciblePackReceipt",
    "ReproduciblePackVerification",
    "SbomDiffReport",
    "SemanticChange",
    "SemanticDiffReport",
    "build_reproducible_pack_tarball",
    "detect_semantic_breaking_changes",
    "diff_cyclonedx_sboms",
    "verify_cross_build_reproducibility",
    "verify_pack_semantic_compatibility",
    "verify_pack_tree_zero_bom",
    "verify_reproducible_pack_tarball",
    "verify_tarball_zero_bom",
]
