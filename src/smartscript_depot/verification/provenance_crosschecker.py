"""Offline SLSA + CycloneDX SBOM + SHA-384 + PQC Dual-Sig Provenance Cross-Checker.

Fail-closed cross-layer integrity verification ensuring that:
1. The artifact bundle itself,
2. The SLSA v1 / v0.2 provenance statement,
3. The CycloneDX SBOM, and
4. The Post-Quantum dual-signature envelope (Ed25519 + SLH-DSA / ML-DSA-87)

all bind to the exact same canonical SHA-384 digest using constant-time
comparison (``hmac.compare_digest``), rejecting hash algorithm downgrades,
single-signature downgrades, deprecated algorithms, and version/name mismatches.

Pure Python 3.11+ standard library only. Implementation is decomposed into
cohesive internal cells under ``_provenance_crosschecker_cells/``.
"""

from __future__ import annotations

from smartscript_depot.verification._provenance_crosschecker_cells.chain_matcher import (  # noqa: F401
    _alg_has_prefix,
    _check_bundle_layer,
    _check_pqc_dual_sig_layer,
    _check_sbom_layer,
    _check_slsa_layer,
    _compact_alg,
    _extract_slsa_version,
    _inspect_pqc_signatures,
    _is_canonical_sha384_alg,
    _is_dual_sig_bundle_compatible,
    _is_non_string_sequence,
    _is_weak_hash_alg,
    _non_empty_str,
    _normalize_sha384_hex,
    _select_sbom_component,
    _select_slsa_subject,
)
from smartscript_depot.verification._provenance_crosschecker_cells.models import (  # noqa: F401
    _CHECKED_LAYERS,
    _CLASSICAL_ALG_PREFIXES,
    _DEPRECATED_SIG_ALGS,
    _HEX_RE,
    _PER_SIG_DIGEST_KEYS,
    _PQC_ALG_PREFIXES,
    _WEAK_HASH_ALGS,
    CANONICAL_DIGEST_ALG,
    CYCLONEDX_BOM_FORMAT,
    SHA384_HEX_LENGTH,
    SLSA_PROVENANCE_PREDICATE_TYPES,
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    ProvenanceMismatch,
)
from smartscript_depot.verification._provenance_crosschecker_cells.report_builder import (
    _now_utc_iso,
    build_crosscheck_receipt,
    build_invalid_input_receipt,
)


def crosscheck_offline_provenance(
    bundle: ProvenanceCrossCheckInput,
) -> ProvenanceCrossCheckReceipt:
    """Cross-check bundle, SLSA, CycloneDX SBOM, and PQC dual-sig against one SHA-384 digest.

    Fail-closed: never raises unhandled exceptions on untrusted or malformed inputs.
    """
    verified_at = _now_utc_iso()
    if not isinstance(bundle, ProvenanceCrossCheckInput):
        return build_invalid_input_receipt(bundle, verified_at)

    canonical_sha384, bundle_mismatches = _check_bundle_layer(bundle)
    slsa_version, slsa_mismatches = _check_slsa_layer(
        bundle.slsa_provenance,
        canonical_sha384,
        bundle.artifact_name,
    )
    sbom_mismatches = _check_sbom_layer(
        bundle.cyclonedx_sbom,
        canonical_sha384,
        bundle.artifact_name,
        bundle.expected_version,
        slsa_version,
    )
    pqc_mismatches = _check_pqc_dual_sig_layer(bundle, canonical_sha384)

    return build_crosscheck_receipt(
        canonical_sha384,
        verified_at,
        bundle_mismatches,
        slsa_mismatches,
        sbom_mismatches,
        pqc_mismatches,
    )


__all__ = [
    "CANONICAL_DIGEST_ALG",
    "CYCLONEDX_BOM_FORMAT",
    "SHA384_HEX_LENGTH",
    "SLSA_PROVENANCE_PREDICATE_TYPES",
    "ProvenanceCrossCheckInput",
    "ProvenanceCrossCheckReceipt",
    "ProvenanceMismatch",
    "crosscheck_offline_provenance",
]
