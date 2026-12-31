"""Depot feed index manifest generation and verification."""

from __future__ import annotations

from smartscript_depot.feed.index_manifest import (
    DEPOT_INDEX_SCHEMA_VERSION,
    DepotIndexVerificationReport,
    build_depot_index_manifest,
    serialize_depot_index_manifest,
    verify_depot_index_manifest,
)

__all__ = [
    "DEPOT_INDEX_SCHEMA_VERSION",
    "DepotIndexVerificationReport",
    "build_depot_index_manifest",
    "serialize_depot_index_manifest",
    "verify_depot_index_manifest",
]
