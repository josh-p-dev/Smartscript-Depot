"""Local sharded, federated mirror, and disk catalog-dir fast pack search entrypoints.

Pure Python 3.11+ stdlib internal cell extracted from ``_index_fast_search``.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.feed._index_fast_search_cells.bm25_engine import (
    InvertedPackSearchIndex,
    _linear_scan_search,
)
from smartscript_depot.feed._index_fast_search_cells.models import (
    FastSearchReceipt,
    _build_indexed_doc,
    _IndexedDoc,
    _iter_manifest_entries,
    compute_catalog_dir_mtime_ns,
    compute_manifest_fingerprint,
)

__all__ = [
    "_CATALOG_DIR_CACHE",
    "search_catalog_dir_fast",
    "search_federated_packs_fast",
    "search_sharded_index_fast",
]


def search_sharded_index_fast(
    root_manifest: Mapping[str, Any],
    query: str = "",
    *,
    warm_index: InvertedPackSearchIndex | None = None,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    use_fast_path: bool = True,
    fallback_on_cold: bool = False,
    source_mtime_ns: int | None = None,
) -> tuple[FastSearchReceipt, InvertedPackSearchIndex | None]:
    """Search a local ``depot_index.v2`` manifest with automatic freshness check and fallback."""
    t0 = time.perf_counter()
    digest = compute_manifest_fingerprint(root_manifest)

    if not use_fast_path:
        docs = [_build_indexed_doc(ns, entry) for ns, entry in _iter_manifest_entries(root_manifest)]
        receipt = _linear_scan_search(
            docs,
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            index_digest=digest,
            scope="local",
            sources_searched=("local",),
            fallback_reason="fast_path_disabled",
            t0=t0,
        )
        return receipt, warm_index

    if warm_index is not None and warm_index.is_fresh(
        expected_digest=digest,
        expected_mtime_ns=source_mtime_ns,
    ):
        receipt = warm_index.search(
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            cache_hit=True,
        )
        return receipt, warm_index

    if fallback_on_cold:
        docs = [_build_indexed_doc(ns, entry) for ns, entry in _iter_manifest_entries(root_manifest)]
        receipt = _linear_scan_search(
            docs,
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            index_digest=digest,
            scope="local",
            sources_searched=("local",),
            fallback_reason="index_cold" if warm_index is None else "index_stale",
            t0=t0,
        )
        return receipt, None

    rebuilt = InvertedPackSearchIndex.from_root_manifest(
        root_manifest,
        source_mtime_ns=source_mtime_ns,
        scope="local",
    )
    receipt = rebuilt.search(
        query,
        namespace=namespace,
        tag=tag,
        capability=capability,
        trust_tier=trust_tier,
        limit=limit,
        cache_hit=False,
    )
    return receipt, rebuilt


def search_federated_packs_fast(
    sources: Sequence[tuple[str, str, Mapping[str, Any]]],
    query: str = "",
    *,
    warm_index: InvertedPackSearchIndex | None = None,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    use_fast_path: bool = True,
) -> tuple[FastSearchReceipt, InvertedPackSearchIndex | None]:
    """Search across multiple federated org/mirror manifests with deterministic ranking."""
    t0 = time.perf_counter()
    ordered_sources = sorted(sources, key=lambda item: (item[0], item[1]))
    source_labels = tuple(f"{org_id}/{mirror_id}" for org_id, mirror_id, _m in ordered_sources)

    digest_hasher = hashlib.sha256()
    for org_id, mirror_id, manifest in ordered_sources:
        digest_hasher.update(f"{org_id}/{mirror_id}:".encode())
        digest_hasher.update(compute_manifest_fingerprint(manifest).encode("utf-8"))
        digest_hasher.update(b"|")
    combined_digest = digest_hasher.hexdigest()

    if not use_fast_path:
        docs: list[_IndexedDoc] = []
        for org_id, mirror_id, manifest in ordered_sources:
            for ns, entry in _iter_manifest_entries(manifest):
                docs.append(
                    _build_indexed_doc(
                        ns,
                        entry,
                        source_org_id=org_id,
                        source_mirror_id=mirror_id,
                    )
                )
        receipt = _linear_scan_search(
            docs,
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            index_digest=combined_digest,
            scope="federated",
            sources_searched=source_labels,
            fallback_reason="fast_path_disabled",
            t0=t0,
        )
        return receipt, warm_index

    if warm_index is not None and warm_index.is_fresh(expected_digest=combined_digest):
        receipt = warm_index.search(
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            cache_hit=True,
        )
        return receipt, warm_index

    rebuilt = InvertedPackSearchIndex.from_federated_manifests(ordered_sources)
    receipt = rebuilt.search(
        query,
        namespace=namespace,
        tag=tag,
        capability=capability,
        trust_tier=trust_tier,
        limit=limit,
        cache_hit=False,
    )
    return receipt, rebuilt


_CATALOG_DIR_CACHE: dict[str, InvertedPackSearchIndex] = {}


def search_catalog_dir_fast(
    catalog_dir: Path | str,
    query: str = "",
    *,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    use_fast_path: bool = True,
) -> FastSearchReceipt:
    """Search a disk ``depot_index.v2`` catalog directory with mtime-invalidated warm cache."""
    from smartscript_depot.feed.sharded_index_query import ShardedIndexQueryEngine

    resolved = Path(catalog_dir).resolve()
    cache_key = str(resolved)
    current_mtime_ns = compute_catalog_dir_mtime_ns(resolved)
    cached = _CATALOG_DIR_CACHE.get(cache_key)

    if (
        use_fast_path
        and cached is not None
        and cached.is_fresh(expected_mtime_ns=current_mtime_ns)
    ):
        return cached.search(
            query,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            cache_hit=True,
        )

    engine = ShardedIndexQueryEngine.from_catalog_dir(resolved)
    receipt, updated_index = search_sharded_index_fast(
        engine.root_manifest,
        query,
        warm_index=cached,
        namespace=namespace,
        tag=tag,
        capability=capability,
        trust_tier=trust_tier,
        limit=limit,
        use_fast_path=use_fast_path,
        source_mtime_ns=current_mtime_ns,
    )
    if updated_index is not None:
        _CATALOG_DIR_CACHE[cache_key] = updated_index
    return receipt
