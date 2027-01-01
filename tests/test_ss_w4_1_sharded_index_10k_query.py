"""Adversarial falsification tests for 10K-pack sharded index query & incremental re-indexer."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed.catalog_builder_v2 import build_sharded_catalog_v2
from smartscript_depot.feed.index_manifest import (
    IncrementalReindexReceipt,
    ShardedIndexQueryEngine,
    incremental_reindex_pack,
)
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    _attach_digests,
    _build_shard_manifest,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
)

_FIXED_UTC = "2027-01-01T00:00:00Z"
_MAX_QUERY_MS = 20.0


def _make_pack_entry(
    namespace: str,
    index: int,
    *,
    version: str = "1.0.0",
    capabilities: list[str] | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    pack_id = f"{namespace}-pack-{index:04d}"
    digest = hashlib.sha256(f"{pack_id}:{version}".encode()).hexdigest()
    entry: dict[str, Any] = {
        "pack_id": pack_id,
        "version": version,
        "schema_version": "smartscript.v2",
        "sha256": digest,
        "trust_tier": "official",
        "capabilities": capabilities if capabilities is not None else [f"cap-{index % 25}"],
        "updated_utc": _FIXED_UTC,
        "path": f"{namespace}/{pack_id}.smartscript.json",
        "etag": digest[:32],
    }
    if tags is not None:
        entry["tags"] = tags
    return entry


def _build_synthetic_root(
    num_namespaces: int,
    packs_per_namespace: int,
    *,
    hmac_key: str | None = None,
) -> dict[str, Any]:
    shards: dict[str, dict[str, Any]] = {}
    shard_manifests: dict[str, dict[str, Any]] = {}
    total_packs = 0

    for ns_idx in range(num_namespaces):
        ns = f"ns-{ns_idx:03d}"
        packs = [
            _make_pack_entry(
                ns,
                p_idx,
                capabilities=[f"cap-{p_idx % 20}", f"ns-cap-{ns_idx % 10}"],
                tags=[f"tag-{p_idx % 50}"],
            )
            for p_idx in range(packs_per_namespace)
        ]
        shard_manifest = _build_shard_manifest(
            ns,
            packs,
            depot_version="0.5.0",
            generated_utc=_FIXED_UTC,
            hmac_key=hmac_key,
        )
        shard_manifests[ns] = shard_manifest
        total_packs += shard_manifest["pack_count"]
        shards[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": shard_manifest["pack_count"],
            "etag": shard_manifest["etag"],
            "sha256_canonical": shard_manifest["sha256_canonical"],
            "sha384_canonical": shard_manifest["sha384_canonical"],
            "path": f"shards/{ns}.index.v2.json",
        }

    root: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": "0.5.0",
        "generated_utc": _FIXED_UTC,
        "shard_count": len(shards),
        "pack_count": total_packs,
        "etag": sha256_canonical(shards),
        "shards": shards,
        "shard_manifests": shard_manifests,
    }
    return _attach_digests(root, hmac_key=hmac_key)


def test_10k_pack_inverted_queries_under_20ms() -> None:
    """10,000-pack sharded index queries (URI, namespace, tag, digest, combined) complete <20ms."""
    root = _build_synthetic_root(num_namespaces=50, packs_per_namespace=200)
    engine = ShardedIndexQueryEngine(root)

    assert engine.pack_count == 10_000
    assert engine.shard_count == 50
    assert engine.root_etag == root["etag"]

    target = root["shard_manifests"]["ns-025"]["packs"][123]
    target_id = target["pack_id"]
    target_sha = target["sha256"]
    target_etag = target["etag"]

    # 1. URI lookup (depot://<ns>/<pack_id>, depot://<pack_id>, raw pack_id, uppercase scheme)
    t0 = time.perf_counter()
    hit_full = engine.get_by_uri(f"depot://ns-025/{target_id}")
    hit_short = engine.get_by_uri(f"DEPOT://{target_id}")
    hit_raw = engine.get_by_uri(target_id)
    uri_ms = (time.perf_counter() - t0) * 1000.0
    assert uri_ms < _MAX_QUERY_MS
    assert hit_full == target
    assert hit_short == target
    assert hit_raw == target

    # 2. Digest lookup (full sha256 and etag)
    t0 = time.perf_counter()
    hit_sha = engine.get_by_digest(target_sha)
    hit_etag = engine.get_by_digest(target_etag)
    digest_ms = (time.perf_counter() - t0) * 1000.0
    assert digest_ms < _MAX_QUERY_MS
    assert hit_sha == target
    assert hit_etag == target

    # 3. Namespace lookup
    t0 = time.perf_counter()
    ns_hits = engine.query_by_namespace("ns-025")
    ns_ms = (time.perf_counter() - t0) * 1000.0
    assert ns_ms < _MAX_QUERY_MS
    assert len(ns_hits) == 200
    assert target in ns_hits

    # 4. Tag / capability lookup
    t0 = time.perf_counter()
    tag_hits = engine.query_by_tag("tag-23")
    cap_hits = engine.query_by_tag("cap-3")
    tag_ms = (time.perf_counter() - t0) * 1000.0
    assert tag_ms < _MAX_QUERY_MS
    assert len(tag_hits) == 200  # 4 per namespace * 50 namespaces
    assert len(cap_hits) == 500  # 10 per namespace * 50 namespaces

    # 5. Combined intersection query
    t0 = time.perf_counter()
    combined = engine.query(namespace="ns-025", tag="tag-23", digest=target_sha)
    combined_ms = (time.perf_counter() - t0) * 1000.0
    assert combined_ms < _MAX_QUERY_MS
    assert combined == (target,)


def test_incremental_single_shard_reindex_isolation() -> None:
    """Updating 1 pack rebuilds ONLY that namespace shard; all other shards stay untouched."""
    root = _build_synthetic_root(num_namespaces=6, packs_per_namespace=5, hmac_key="test-key")
    original_shard_objs = {ns: obj for ns, obj in root["shard_manifests"].items()}
    original_shard_bytes = {
        ns: canonical_json_bytes(obj) for ns, obj in root["shard_manifests"].items()
    }

    updated_pack = _make_pack_entry(
        "ns-002",
        3,
        version="2.0.0",
        capabilities=["cap-updated"],
        tags=["tag-fresh"],
    )
    new_root = incremental_reindex_pack(root, updated_pack, hmac_key="test-key")

    # Root verification passes fail-closed with HMAC
    root_report = verify_sharded_depot_index_v2(
        new_root, hmac_key="test-key", require_signature=True
    )
    assert root_report.ok, root_report.errors
    assert new_root["etag"] != root["etag"]
    assert new_root["pack_count"] == root["pack_count"]
    assert new_root["shard_count"] == root["shard_count"]

    # Affected shard updated and passes verification
    affected_shard = new_root["shard_manifests"]["ns-002"]
    shard_report = verify_shard_manifest(
        affected_shard, hmac_key="test-key", require_signature=True
    )
    assert shard_report.ok, shard_report.errors
    assert affected_shard["etag"] != original_shard_objs["ns-002"]["etag"]
    assert affected_shard["sha256_canonical"] != original_shard_objs["ns-002"]["sha256_canonical"]
    assert affected_shard["sha384_canonical"] != original_shard_objs["ns-002"]["sha384_canonical"]

    # Untouched shards are byte-for-byte identical AND exact same dict objects (not rebuilt)
    for ns in ("ns-000", "ns-001", "ns-003", "ns-004", "ns-005"):
        assert new_root["shard_manifests"][ns] is original_shard_objs[ns]
        assert canonical_json_bytes(new_root["shard_manifests"][ns]) == original_shard_bytes[ns]
        assert new_root["shards"][ns]["etag"] == root["shards"][ns]["etag"]
        assert new_root["shards"][ns]["sha256_canonical"] == root["shards"][ns]["sha256_canonical"]
        assert new_root["shards"][ns]["sha384_canonical"] == root["shards"][ns]["sha384_canonical"]


def test_add_update_remove_and_inverted_index_consistency() -> None:
    """Add, update (tag/digest replacement), and remove keep inverted indexes ghost-free."""
    root = _build_synthetic_root(num_namespaces=2, packs_per_namespace=2)
    engine = ShardedIndexQueryEngine(root)
    assert engine.pack_count == 4
    assert engine.shard_count == 2

    # 1. Add a new pack in a brand-new namespace
    brand_new = _make_pack_entry(
        "brandnew",
        0,
        version="1.0.0",
        capabilities=["cap-alpha"],
        tags=["tag-alpha"],
    )
    add_receipt = engine.apply_pack_update(brand_new)
    assert isinstance(add_receipt, IncrementalReindexReceipt)
    assert add_receipt.affected_namespaces == ("brandnew",)
    assert add_receipt.untouched_namespaces == ("ns-000", "ns-001")
    assert engine.pack_count == 5
    assert engine.shard_count == 3
    assert engine.get_by_uri("depot://brandnew/brandnew-pack-0000") == brand_new
    assert engine.get_by_digest(brand_new["sha256"]) == brand_new
    assert engine.query_by_namespace("brandnew") == (brand_new,)
    assert engine.query_by_tag("tag-alpha") == (brand_new,)

    # 2. Update that pack's tags, capabilities, and digest -> old buckets have ZERO stale hits
    old_sha = brand_new["sha256"]
    updated = _make_pack_entry(
        "brandnew",
        0,
        version="2.0.0",
        capabilities=["cap-beta"],
        tags=["tag-beta"],
    )
    engine.apply_pack_update(updated)
    assert engine.pack_count == 5
    assert engine.get_by_digest(old_sha) is None
    assert engine.get_by_digest(updated["sha256"]) == updated
    assert engine.query_by_tag("tag-alpha") == ()
    assert engine.query_by_tag("cap-alpha") == ()
    assert engine.query_by_tag("tag-beta") == (updated,)
    assert engine.query_by_tag("cap-beta") == (updated,)

    # 3. Remove the only pack in "brandnew" -> empty shard is deleted
    rm_receipt = engine.apply_pack_update(
        {"pack_id": updated["pack_id"], "path": updated["path"]},
        remove=True,
    )
    assert rm_receipt.removed is True
    assert engine.pack_count == 4
    assert engine.shard_count == 2
    assert "brandnew" not in engine.root_manifest["shards"]
    assert "brandnew" not in engine.root_manifest["shard_manifests"]
    assert engine.get_by_uri(updated["pack_id"]) is None
    assert engine.get_by_digest(updated["sha256"]) is None
    assert engine.query_by_namespace("brandnew") == ()
    assert engine.query_by_tag("tag-beta") == ()
    assert verify_sharded_depot_index_v2(engine.root_manifest).ok


def test_fail_closed_validation_preserves_state() -> None:
    """Malformed pack entries raise ValueError and leave engine/manifest uncorrupted."""
    root = _build_synthetic_root(num_namespaces=2, packs_per_namespace=2)
    engine = ShardedIndexQueryEngine(root)
    before_etag = engine.root_etag
    before_count = engine.pack_count

    bad_win_path = "C:" + "\\" + "Users" + "\\" + "demo" + "\\" + "pack.smartscript.json"
    bad_posix_home = "/" + "Users" + "/" + "demo" + "/pack.smartscript.json"

    invalid_entries: list[Any] = [
        "not-a-mapping",
        {"pack_id": "", "path": "ns-000/a.smartscript.json"},
        {**_make_pack_entry("ns-000", 9), "sha256": "not-a-sha"},
        {**_make_pack_entry("ns-000", 9), "path": "../escape.smartscript.json"},
        {**_make_pack_entry("ns-000", 9), "path": "ns-000\\bad.smartscript.json"},
        {**_make_pack_entry("ns-000", 9), "path": "/abs/pack.smartscript.json"},
        {**_make_pack_entry("ns-000", 9), "capabilities": "not-a-list"},
        {**_make_pack_entry("ns-000", 9), "tags": [123]},
        {**_make_pack_entry("ns-000", 9), "version": bad_win_path},
        {**_make_pack_entry("ns-000", 9), "version": bad_posix_home},
    ]

    for bad in invalid_entries:
        with pytest.raises(ValueError):
            engine.apply_pack_update(bad)

    assert engine.root_etag == before_etag
    assert engine.pack_count == before_count
    assert verify_sharded_depot_index_v2(engine.root_manifest).ok


def test_from_catalog_dir_roundtrip(tmp_path: Path) -> None:
    """ShardedIndexQueryEngine.from_catalog_dir loads a build_sharded_catalog_v2 directory."""
    packs_dir = tmp_path / "packs"
    out_dir = tmp_path / "catalog"

    for ns, name in (("alpha", "one"), ("beta", "two")):
        ns_dir = packs_dir / ns
        ns_dir.mkdir(parents=True, exist_ok=True)
        pack_obj = {
            "id": f"{ns}-{name}",
            "version": "1.2.3",
            "schema_version": "smartscript.v2",
            "abilities": [f"ability-{ns}"],
        }
        (ns_dir / f"{name}.smartscript.json").write_text(
            json.dumps(pack_obj),
            encoding="utf-8",
        )

    receipt = build_sharded_catalog_v2(packs_dir, out_dir, generated_utc=_FIXED_UTC)
    engine = ShardedIndexQueryEngine.from_catalog_dir(out_dir)

    assert engine.pack_count == receipt.packs_indexed == 2
    assert engine.shard_count == 2
    assert engine.root_etag == receipt.root_etag

    hit = engine.get_by_uri("depot://alpha/alpha-one")
    assert hit is not None
    assert hit["pack_id"] == "alpha-one"
    assert engine.query_by_tag("ability-beta")[0]["pack_id"] == "beta-two"
