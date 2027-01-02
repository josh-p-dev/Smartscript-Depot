"""Internal cells backing :mod:`smartscript_depot.feed.sharded_index_v2`."""

from __future__ import annotations

from .builder import (
    _build_shard_manifest,
    build_sharded_depot_index_v2,
    compute_shard_delta,
    load_single_shard_v2,
    write_sharded_depot_index_v2,
)
from .models import (
    _DIGEST_AND_SIG_FIELDS,
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    IncrementalShardVerificationReport,
    ShardDelta,
    ShardedIndexVerificationReport,
    ShardVerificationReport,
    _attach_digests,
    _extract_capabilities,
    _load_pack_json,
    _resolve_depot_version,
    _scan_hygiene_text,
    _validate_namespace,
    _validate_relative_posix_path,
    namespace_for_rel_path,
    sha384_canonical,
)
from .verifier import (
    verify_changed_shards_v2,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
)

__all__ = [
    "DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION",
    "DEPOT_INDEX_V2_SCHEMA_VERSION",
    "_DIGEST_AND_SIG_FIELDS",
    "IncrementalShardVerificationReport",
    "ShardDelta",
    "ShardVerificationReport",
    "ShardedIndexVerificationReport",
    "_attach_digests",
    "_build_shard_manifest",
    "_extract_capabilities",
    "_load_pack_json",
    "_resolve_depot_version",
    "_scan_hygiene_text",
    "_validate_namespace",
    "_validate_relative_posix_path",
    "build_sharded_depot_index_v2",
    "compute_shard_delta",
    "load_single_shard_v2",
    "namespace_for_rel_path",
    "sha384_canonical",
    "verify_changed_shards_v2",
    "verify_shard_manifest",
    "verify_sharded_depot_index_v2",
    "write_sharded_depot_index_v2",
]
