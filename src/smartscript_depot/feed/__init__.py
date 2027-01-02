"""Depot feed index manifest generation, verification, and signed pack archives."""

from __future__ import annotations

from smartscript_depot.feed.index_manifest import (
    DEPOT_INDEX_SCHEMA_VERSION,
    DepotIndexVerificationReport,
    build_depot_index_manifest,
    serialize_depot_index_manifest,
    verify_depot_index_manifest,
)
from smartscript_depot.feed.pack_archive import (
    SSPACK_MANIFEST_NAME,
    SSPACK_SCHEMA_VERSION,
    SSPACK_SIGNATURE_ALG,
    SSPACK_SIGNATURE_NAME,
    SSPACK_SIGNATURE_SCHEMA_VERSION,
    SSPackExportReceipt,
    SSPackVerificationReport,
    export_sspack,
    import_sspack,
    verify_sspack,
)

__all__ = [
    "DEPOT_INDEX_SCHEMA_VERSION",
    "SSPACK_MANIFEST_NAME",
    "SSPACK_SCHEMA_VERSION",
    "SSPACK_SIGNATURE_ALG",
    "SSPACK_SIGNATURE_NAME",
    "SSPACK_SIGNATURE_SCHEMA_VERSION",
    "DepotIndexVerificationReport",
    "SSPackExportReceipt",
    "SSPackVerificationReport",
    "build_depot_index_manifest",
    "export_sspack",
    "import_sspack",
    "serialize_depot_index_manifest",
    "verify_depot_index_manifest",
    "verify_sspack",
]
