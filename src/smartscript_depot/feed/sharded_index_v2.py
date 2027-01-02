"""Sharded ``depot_index.v2`` namespace feed manifest builder, delta sync, and verifier.

Pure Python 3.11+ stdlib facade over ``_sharded_index_v2_cells``. Partitions
packs by their first relative path segment (or ``"root"`` for top-level packs)
so modifying one namespace only changes that shard's ETag and the root
manifest's ETag while leaving all other shard manifests byte-for-byte identical.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.feed._sharded_index_v2_cells import (
    _DIGEST_AND_SIG_FIELDS,  # noqa: F401
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    IncrementalShardVerificationReport,
    ShardDelta,
    ShardedIndexVerificationReport,
    ShardVerificationReport,
    _attach_digests,  # noqa: F401
    _build_shard_manifest,  # noqa: F401
    _extract_capabilities,  # noqa: F401
    _load_pack_json,  # noqa: F401
    _resolve_depot_version,  # noqa: F401
    _scan_hygiene_text,  # noqa: F401
    _validate_namespace,  # noqa: F401
    _validate_relative_posix_path,  # noqa: F401
    build_sharded_depot_index_v2,
    compute_shard_delta,
    load_single_shard_v2,
    namespace_for_rel_path,
    sha384_canonical,
    verify_changed_shards_v2,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
    write_sharded_depot_index_v2,
)

__all__ = [
    "DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION",
    "DEPOT_INDEX_V2_SCHEMA_VERSION",
    "IncrementalShardVerificationReport",
    "ShardDelta",
    "ShardVerificationReport",
    "ShardedIndexVerificationReport",
    "build_sharded_depot_index_v2",
    "compute_shard_delta",
    "load_single_shard_v2",
    "namespace_for_rel_path",
    "profile_sharded_index_cold_start",
    "search_sharded_index_v2_fast",
    "sha384_canonical",
    "verify_changed_shards_v2",
    "verify_shard_manifest",
    "verify_sharded_depot_index_v2",
    "write_sharded_depot_index_v2",
]


def profile_sharded_index_cold_start(
    index_dir: Path | str,
    *,
    target_namespace: str | None = None,
    target_pack_id: str | None = None,
    memory_budget_kb: float | None = None,
    latency_budget_ms: float | None = None,
) -> Any:
    """Lazily delegate cold-start profiling to ``cold_start_memory_profiler``."""
    from smartscript_depot.benchmarks.cold_start_memory_profiler import (
        profile_sharded_cold_start,
    )

    return profile_sharded_cold_start(
        index_dir=index_dir,
        target_namespace=target_namespace,
        target_pack_id=target_pack_id,
        memory_budget_kb=memory_budget_kb,
        latency_budget_ms=latency_budget_ms,
    )


def search_sharded_index_v2_fast(
    root_manifest: Mapping[str, Any],
    query: str = "",
    *,
    warm_index: Any = None,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    use_fast_path: bool = True,
    fallback_on_cold: bool = False,
) -> Any:
    """Lazily delegate warm inverted-token search to ``_index_fast_search``."""
    from smartscript_depot.feed._index_fast_search import search_sharded_index_fast

    return search_sharded_index_fast(
        root_manifest,
        query,
        warm_index=warm_index,
        namespace=namespace,
        tag=tag,
        capability=capability,
        trust_tier=trust_tier,
        limit=limit,
        use_fast_path=use_fast_path,
        fallback_on_cold=fallback_on_cold,
    )
