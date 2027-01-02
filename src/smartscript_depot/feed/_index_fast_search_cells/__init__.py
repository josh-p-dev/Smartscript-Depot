"""Internal pure-stdlib cells backing ``smartscript_depot.feed._index_fast_search``."""

from __future__ import annotations

from smartscript_depot.feed._index_fast_search_cells.bm25_engine import (
    InvertedPackSearchIndex,
    _linear_scan_search,
)
from smartscript_depot.feed._index_fast_search_cells.federated_search import (
    _CATALOG_DIR_CACHE,
    search_catalog_dir_fast,
    search_federated_packs_fast,
    search_sharded_index_fast,
)
from smartscript_depot.feed._index_fast_search_cells.models import (
    FAST_SEARCH_SCHEMA_VERSION,
    FastSearchHit,
    FastSearchReceipt,
    compute_catalog_dir_mtime_ns,
    compute_manifest_fingerprint,
)

__all__ = [
    "FAST_SEARCH_SCHEMA_VERSION",
    "_CATALOG_DIR_CACHE",
    "FastSearchHit",
    "FastSearchReceipt",
    "InvertedPackSearchIndex",
    "_linear_scan_search",
    "compute_catalog_dir_mtime_ns",
    "compute_manifest_fingerprint",
    "search_catalog_dir_fast",
    "search_federated_packs_fast",
    "search_sharded_index_fast",
]
