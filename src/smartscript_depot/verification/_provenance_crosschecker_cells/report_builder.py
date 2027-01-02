"""Receipt formatting and assembly for offline 4-layer provenance cross-checking.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification._provenance_crosschecker_cells.models import (
    _CHECKED_LAYERS,
    CANONICAL_DIGEST_ALG,
    ProvenanceCrossCheckReceipt,
    ProvenanceMismatch,
)


def _now_utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def build_invalid_input_receipt(
    bundle: Any,
    verified_at: str,
) -> ProvenanceCrossCheckReceipt:
    """Build a fail-closed receipt when input is not a ProvenanceCrossCheckInput."""
    return ProvenanceCrossCheckReceipt(
        consistent=False,
        artifact_sha384="",
        digest_alg=CANONICAL_DIGEST_ALG,
        checked_layers=_CHECKED_LAYERS,
        mismatches=(
            ProvenanceMismatch(
                layer="bundle",
                code="INVALID_INPUT",
                message="Input must be a ProvenanceCrossCheckInput instance.",
                expected="ProvenanceCrossCheckInput",
                actual=type(bundle).__name__,
            ),
        ),
        verified_at_utc=verified_at,
    )


def build_crosscheck_receipt(
    canonical_sha384: str,
    verified_at: str,
    bundle_mismatches: Sequence[ProvenanceMismatch],
    slsa_mismatches: Sequence[ProvenanceMismatch],
    sbom_mismatches: Sequence[ProvenanceMismatch],
    pqc_mismatches: Sequence[ProvenanceMismatch],
) -> ProvenanceCrossCheckReceipt:
    """Assemble the final immutable ProvenanceCrossCheckReceipt in deterministic layer order."""
    all_mismatches = (*bundle_mismatches, *slsa_mismatches, *sbom_mismatches, *pqc_mismatches)
    return ProvenanceCrossCheckReceipt(
        consistent=bool(canonical_sha384) and len(all_mismatches) == 0,
        artifact_sha384=canonical_sha384,
        digest_alg=CANONICAL_DIGEST_ALG,
        checked_layers=_CHECKED_LAYERS,
        mismatches=all_mismatches,
        verified_at_utc=verified_at,
    )


__all__ = [
    "_now_utc_iso",
    "build_crosscheck_receipt",
    "build_invalid_input_receipt",
]
