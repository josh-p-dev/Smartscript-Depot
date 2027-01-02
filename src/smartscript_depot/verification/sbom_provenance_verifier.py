"""Pure-stdlib CycloneDX SBOM and SLSA provenance verifier for SmartScript Depot.

Fail-closed verification of:
1. CycloneDX SBOM structure, undeclared external dependency rejection, and
   constant-time SHA-256 / SHA-384 component artifact digest verification.
2. SLSA v1 / v0.2 provenance statement structure and constant-time SHA-256 /
   SHA-384 subject digest verification.

Pure Python 3.11+ stdlib only. Implementation is decomposed into internal cells
under ``_sbom_provenance_cells/``:
- ``receipt_models.py``: frozen dataclasses and format/algorithm constants
- ``spdx_parser.py``: JSON loading, safe artifact resolution, CycloneDX/SLSA parsing
- ``attestation_eval.py``: constant-time digest evaluation and attestation checks
"""

from __future__ import annotations

from smartscript_depot.verification._sbom_provenance_cells.attestation_eval import (  # noqa: F401
    _compute_digest,
    crosscheck_sbom_provenance_bundle,
    verify_cyclonedx_sbom,
    verify_sbom_and_provenance,
    verify_slsa_provenance,
)
from smartscript_depot.verification._sbom_provenance_cells.receipt_models import (
    CYCLONEDX_BOM_FORMAT,
    SLSA_PROVENANCE_PREDICATE_TYPES,
    SUPPORTED_HASH_ALGORITHMS,
    SupplyChainFinding,
    SupplyChainVerificationReport,
)
from smartscript_depot.verification._sbom_provenance_cells.spdx_parser import (  # noqa: F401
    _EXTERNAL_SCOPES,
    _HEX_LENGTH_BY_ALG,
    _HEX_RE,
    _LOCAL_PURL_ECOSYSTEMS,
    _PATH_PROPERTY_NAMES,
    _check_dependency_refs,
    _component_is_external,
    _extract_component_candidates,
    _is_valid_hex_digest,
    _load_json_mapping,
    _normalize_hash_alg,
    _parse_component_hashes,
    _parse_subject_digests,
    _purl_is_external,
    _read_safe_artifact,
    _resolve_component_bytes,
    _resolve_subject_target,
)
from smartscript_depot.verification.provenance_crosschecker import (
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    crosscheck_offline_provenance,
)

__all__ = [
    "CYCLONEDX_BOM_FORMAT",
    "SLSA_PROVENANCE_PREDICATE_TYPES",
    "SUPPORTED_HASH_ALGORITHMS",
    "ProvenanceCrossCheckInput",
    "ProvenanceCrossCheckReceipt",
    "SupplyChainFinding",
    "SupplyChainVerificationReport",
    "crosscheck_offline_provenance",
    "crosscheck_sbom_provenance_bundle",
    "verify_cyclonedx_sbom",
    "verify_sbom_and_provenance",
    "verify_slsa_provenance",
]
