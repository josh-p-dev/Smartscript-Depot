"""Sub-50ms warm inverted-token local and federated pack search fast-path.

Pure Python 3.11+ stdlib facade over ``_index_fast_search_cells`` providing
deterministic BM25-like scoring, exact/prefix matching, automatic digest/mtime
freshness invalidation, honest ``time.perf_counter()`` latency receipts, and
graceful linear-scan fallback for ``depot_index.v2`` manifests.
"""

from __future__ import annotations

from smartscript_depot.feed._index_fast_search_cells import (
    _CATALOG_DIR_CACHE,  # noqa: F401
    FAST_SEARCH_SCHEMA_VERSION,
    FastSearchHit,
    FastSearchReceipt,
    InvertedPackSearchIndex,
    _linear_scan_search,  # noqa: F401
    compute_catalog_dir_mtime_ns,
    compute_manifest_fingerprint,
    search_catalog_dir_fast,
    search_federated_packs_fast,
    search_sharded_index_fast,
)

__all__ = [
    "FAST_SEARCH_SCHEMA_VERSION",
    "FastSearchHit",
    "FastSearchReceipt",
    "InvertedPackSearchIndex",
    "compute_catalog_dir_mtime_ns",
    "compute_manifest_fingerprint",
    "search_catalog_dir_fast",
    "search_federated_packs_fast",
    "search_sharded_index_fast",
]
