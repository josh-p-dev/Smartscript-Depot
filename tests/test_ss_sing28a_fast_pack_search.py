"""Tests and live latency proof for SS-SING-28A sub-50ms pack search fast-path."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.feed._index_fast_search import (
    FAST_SEARCH_SCHEMA_VERSION,
    FastSearchHit,
    FastSearchReceipt,
    InvertedPackSearchIndex,
    search_catalog_dir_fast,
    search_federated_packs_fast,
)
from smartscript_depot.feed.catalog_builder_v2 import build_sharded_catalog_v2
from smartscript_depot.feed.sharded_index_query import (
    FederatedMirrorRegistry,
    OrgMirrorEndpoint,
    ShardedIndexQueryEngine,
    search_sharded_index_fast,
)
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    _attach_digests,
    _build_shard_manifest,
    search_sharded_index_v2_fast,
)

_FIXED_UTC = "2027-01-01T00:00:00Z"
_WARM_LATENCY_BUDGET_MS = 50.0


def _make_pack_entry(
    namespace: str,
    pack_id: str,
    *,
    version: str = "1.0.0",
    trust_tier: str = "official",
    capabilities: list[str] | None = None,
    tags: list[str] | None = None,
    description: str = "",
    intents: list[str] | None = None,
) -> dict[str, Any]:
    digest = hashlib.sha256(f"{namespace}:{pack_id}:{version}".encode()).hexdigest()
    entry: dict[str, Any] = {
        "pack_id": pack_id,
        "version": version,
        "schema_version": "smartscript.v2",
        "sha256": digest,
        "trust_tier": trust_tier,
        "capabilities": capabilities if capabilities is not None else [],
        "updated_utc": _FIXED_UTC,
        "path": f"{namespace}/{pack_id}.smartscript.json",
        "etag": digest[:32],
    }
    if tags is not None:
        entry["tags"] = tags
    if description:
        entry["description"] = description
    if intents is not None:
        entry["intents"] = intents
    return entry


def _build_root_manifest(
    packs_by_ns: dict[str, list[dict[str, Any]]],
    *,
    depot_version: str = "0.5.0",
) -> dict[str, Any]:
    shards: dict[str, dict[str, Any]] = {}
    shard_manifests: dict[str, dict[str, Any]] = {}
    total_packs = 0

    for ns in sorted(packs_by_ns):
        shard = _build_shard_manifest(
            ns,
            packs_by_ns[ns],
            depot_version=depot_version,
            generated_utc=_FIXED_UTC,
            hmac_key=None,
        )
        shard_manifests[ns] = shard
        total_packs += shard["pack_count"]
        shards[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": shard["pack_count"],
            "etag": shard["etag"],
            "sha256_canonical": shard["sha256_canonical"],
            "sha384_canonical": shard["sha384_canonical"],
            "path": f"shards/{ns}.index.v2.json",
        }

    root: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": depot_version,
        "generated_utc": _FIXED_UTC,
        "shard_count": len(shards),
        "pack_count": total_packs,
        "etag": sha256_canonical(shards),
        "shards": shards,
        "shard_manifests": shard_manifests,
    }
    return _attach_digests(root, hmac_key=None)


def _build_realistic_index(num_namespaces: int = 25, packs_per_ns: int = 100) -> dict[str, Any]:
    topics = ("triage", "deploy", "audit", "search", "compile", "verify", "sync", "migrate")
    packs_by_ns: dict[str, list[dict[str, Any]]] = {}
    for ns_idx in range(num_namespaces):
        ns = f"org-{ns_idx:02d}"
        entries: list[dict[str, Any]] = []
        for p_idx in range(packs_per_ns):
            topic = topics[(ns_idx + p_idx) % len(topics)]
            pack_id = f"{topic}-workflow-{ns_idx:02d}-{p_idx:03d}"
            entries.append(
                _make_pack_entry(
                    ns,
                    pack_id,
                    version=f"1.{p_idx % 5}.0",
                    trust_tier="official" if p_idx % 3 == 0 else "community",
                    capabilities=[f"cap:{topic}", f"slot:{p_idx % 10}"],
                    tags=[topic, f"batch-{p_idx % 12}", "automation"],
                )
            )
        packs_by_ns[ns] = entries
    return _build_root_manifest(packs_by_ns)


def test_deterministic_ranking_parity_between_fast_path_and_fallback() -> None:
    """Fast inverted-token search and linear fallback produce identical ranking and scores."""
    manifest = _build_root_manifest(
        {
            "security": [
                _make_pack_entry(
                    "security",
                    "ci-audit",
                    version="1.0.0",
                    capabilities=["audit", "lint"],
                    tags=["ci", "security"],
                ),
                _make_pack_entry(
                    "security",
                    "ci-audit-pro",
                    version="2.0.0",
                    capabilities=["audit", "scan"],
                    tags=["ci", "security", "pro"],
                ),
                _make_pack_entry(
                    "security",
                    "release-gate",
                    version="1.1.0",
                    capabilities=["verify", "release"],
                    tags=["release", "gate"],
                ),
            ],
            "ops": [
                _make_pack_entry(
                    "ops",
                    "deploy-helper",
                    version="1.0.0",
                    trust_tier="community",
                    capabilities=["deploy"],
                    tags=["ci", "deploy"],
                ),
                _make_pack_entry(
                    "ops",
                    "audit-lite",
                    version="1.0.0",
                    capabilities=["audit"],
                    tags=["ci"],
                ),
            ],
        }
    )

    engine = ShardedIndexQueryEngine(manifest)
    engine.warm_search_index()

    for query in ("ci-audit", "ci audit", "security", ""):
        fast = engine.search_fast(query, use_fast_path=True)
        slow = engine.search_fast(query, use_fast_path=False)

        assert fast.schema_version == FAST_SEARCH_SCHEMA_VERSION
        assert fast.fast_path_used is True
        assert fast.cache_hit is True
        assert fast.fallback_reason is None
        assert fast.latency_ms >= 0.0

        assert slow.fast_path_used is False
        assert slow.cache_hit is False
        assert slow.fallback_reason == "fast_path_disabled"

        assert fast.total_matches == slow.total_matches
        assert [
            (h.rank, h.pack_id, h.version, h.score, h.matched_tokens) for h in fast.hits
        ] == [
            (h.rank, h.pack_id, h.version, h.score, h.matched_tokens) for h in slow.hits
        ]

    # Exact match must rank first for "ci-audit"
    exact_hits = engine.search_fast("ci-audit").hits
    assert exact_hits[0].pack_id == "ci-audit"
    assert exact_hits[0].score > exact_hits[1].score

    # JSON serialization roundtrip on receipt & hit
    payload = engine.search_fast("ci-audit", limit=1).to_dict()
    assert payload["schema_version"] == FAST_SEARCH_SCHEMA_VERSION
    assert len(payload["hits"]) == 1
    assert isinstance(exact_hits[0], FastSearchHit)


def test_filters_and_limit_validation() -> None:
    """Namespace, tag, capability, trust_tier, and limit filters behave deterministically."""
    manifest = _build_root_manifest(
        {
            "alpha": [
                _make_pack_entry(
                    "alpha",
                    "pack-a",
                    trust_tier="official",
                    capabilities=["verify"],
                    tags=["ci"],
                ),
                _make_pack_entry(
                    "alpha",
                    "pack-b",
                    trust_tier="community",
                    capabilities=["verify"],
                    tags=["ci"],
                ),
            ],
            "beta": [
                _make_pack_entry(
                    "beta",
                    "pack-c",
                    trust_tier="official",
                    capabilities=["deploy"],
                    tags=["ci"],
                ),
            ],
        }
    )
    engine = ShardedIndexQueryEngine(manifest)
    receipt = engine.search_fast(
        "",
        namespace="alpha",
        tag="ci",
        capability="verify",
        trust_tier="official",
    )
    assert [h.pack_id for h in receipt.hits] == ["pack-a"]

    with pytest.raises(ValueError, match="limit"):
        engine.search_fast("pack", limit=0)


def test_graceful_fallback_on_cold_and_disabled() -> None:
    """Cold index with fallback_on_cold=True and use_fast_path=False emit honest metadata."""
    manifest = _build_root_manifest(
        {
            "core": [
                _make_pack_entry("core", "intent-router", capabilities=["route"], tags=["meta"]),
            ]
        }
    )
    engine = ShardedIndexQueryEngine(manifest)

    cold_fallback = engine.search_fast("intent", fallback_on_cold=True)
    assert isinstance(cold_fallback, FastSearchReceipt)
    assert cold_fallback.fast_path_used is False
    assert cold_fallback.cache_hit is False
    assert cold_fallback.fallback_reason == "index_cold"
    assert cold_fallback.hits[0].pack_id == "intent-router"

    # First normal call warms the index (cache_hit=False, fast_path_used=True)
    first_warm = engine.search_fast("intent")
    assert first_warm.fast_path_used is True
    assert first_warm.cache_hit is False
    assert first_warm.fallback_reason is None

    # Second call hits the warm inverted index
    second_warm = engine.search_fast("intent")
    assert second_warm.fast_path_used is True
    assert second_warm.cache_hit is True
    assert second_warm.fallback_reason is None

    # Re-export parity from sharded_index_query and sharded_index_v2
    r1, idx1 = search_sharded_index_fast(manifest, "intent")
    assert isinstance(idx1, InvertedPackSearchIndex)
    r2, _idx2 = search_sharded_index_v2_fast(manifest, "intent", warm_index=idx1)
    assert r1.hits[0].pack_id == r2.hits[0].pack_id == "intent-router"
    assert r2.cache_hit is True


def test_cache_invalidation_on_pack_update_and_catalog_dir_mtime(tmp_path: Path) -> None:
    """Warm index automatically invalidates on pack update and on disk shard mtime change."""
    manifest = _build_root_manifest(
        {
            "ns-a": [
                _make_pack_entry("ns-a", "widget-alpha", capabilities=["legacy"], tags=["v1"]),
            ]
        }
    )
    engine = ShardedIndexQueryEngine(manifest)
    assert engine.search_fast("legacy").total_matches == 1
    assert engine.search_fast("modern").total_matches == 0

    # Apply pack update -> old warm index must be invalidated
    updated = _make_pack_entry(
        "ns-a",
        "widget-alpha",
        version="2.0.0",
        capabilities=["modern"],
        tags=["v2"],
    )
    engine.apply_pack_update(updated)
    fresh_old = engine.search_fast("legacy")
    assert fresh_old.cache_hit is False
    assert fresh_old.total_matches == 0
    fresh_new = engine.search_fast("modern")
    assert fresh_new.cache_hit is True
    assert [h.pack_id for h in fresh_new.hits] == ["widget-alpha"]

    # Disk catalog dir mtime invalidation
    packs_dir = tmp_path / "packs"
    out_dir = tmp_path / "catalog"
    ns_dir = packs_dir / "alpha"
    ns_dir.mkdir(parents=True)
    pack_path = ns_dir / "one.smartscript.json"
    pack_path.write_text(
        json.dumps(
            {
                "id": "alpha-one",
                "version": "1.0.0",
                "schema_version": "smartscript.v2",
                "abilities": ["initial"],
            }
        ),
        encoding="utf-8",
    )
    build_sharded_catalog_v2(packs_dir, out_dir, generated_utc=_FIXED_UTC)

    r_cold = search_catalog_dir_fast(out_dir, "initial")
    assert r_cold.cache_hit is False
    assert r_cold.total_matches == 1

    r_warm = search_catalog_dir_fast(out_dir, "initial")
    assert r_warm.cache_hit is True
    assert r_warm.total_matches == 1

    # Modify pack on disk and rebuild catalog with bumped mtime
    pack_path.write_text(
        json.dumps(
            {
                "id": "alpha-one",
                "version": "2.0.0",
                "schema_version": "smartscript.v2",
                "abilities": ["upgraded"],
            }
        ),
        encoding="utf-8",
    )
    build_sharded_catalog_v2(packs_dir, out_dir, generated_utc="2027-01-01T00:01:00Z")
    root_file = out_dir / "index.v2.json"
    st = root_file.stat()
    os.utime(root_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))

    r_after = search_catalog_dir_fast(out_dir, "upgraded")
    assert r_after.cache_hit is False
    assert [h.pack_id for h in r_after.hits] == ["alpha-one"]
    assert search_catalog_dir_fast(out_dir, "initial").total_matches == 0


def test_federated_mirror_search_and_failover_skip() -> None:
    """Federated search ranks hits across multiple mirrors and skips unavailable/corrupt ones."""
    org_a_manifest = _build_root_manifest(
        {
            "security": [
                _make_pack_entry(
                    "security",
                    "pqc-signer",
                    version="1.0.0",
                    capabilities=["sign", "verify"],
                    tags=["pqc"],
                ),
            ]
        }
    )
    org_b_manifest = _build_root_manifest(
        {
            "security": [
                _make_pack_entry(
                    "security",
                    "pqc-auditor",
                    version="2.0.0",
                    capabilities=["audit", "verify"],
                    tags=["pqc"],
                ),
            ]
        }
    )
    corrupt_manifest = {**org_b_manifest, "sha384_canonical": "0" * 96}

    registry = FederatedMirrorRegistry(
        [
            OrgMirrorEndpoint(
                org_id="org-a",
                mirror_id="primary",
                priority=0,
                root_manifest=org_a_manifest,
            ),
            OrgMirrorEndpoint(
                org_id="org-b",
                mirror_id="mirror-1",
                priority=1,
                root_manifest=org_b_manifest,
            ),
            OrgMirrorEndpoint(
                org_id="org-down",
                mirror_id="offline",
                priority=2,
                root_manifest=org_a_manifest,
                available=False,
            ),
            OrgMirrorEndpoint(
                org_id="org-corrupt",
                mirror_id="bad",
                priority=3,
                root_manifest=corrupt_manifest,
            ),
        ]
    )

    first = registry.search_fast("pqc", verify_sha384=True)
    assert first.scope == "federated"
    assert first.fast_path_used is True
    assert first.cache_hit is False
    assert first.sources_searched == ("org-a/primary", "org-b/mirror-1")
    assert {h.pack_id for h in first.hits} == {"pqc-signer", "pqc-auditor"}
    assert {h.source_org_id for h in first.hits} == {"org-a", "org-b"}

    second = registry.search_fast("pqc", verify_sha384=True)
    assert second.cache_hit is True
    assert [h.pack_id for h in second.hits] == [h.pack_id for h in first.hits]

    # Direct helper parity check
    direct_fast, idx = search_federated_packs_fast(
        [("org-a", "primary", org_a_manifest), ("org-b", "mirror-1", org_b_manifest)],
        "pqc",
    )
    assert idx is not None
    assert [h.pack_id for h in direct_fast.hits] == [h.pack_id for h in first.hits]


def test_warm_search_latency_under_50ms_benchmark() -> None:
    """Live benchmark proof: warm inverted-token search on 2,500 packs is well under 50ms."""
    manifest = _build_realistic_index(num_namespaces=25, packs_per_ns=100)
    engine = ShardedIndexQueryEngine(manifest)
    assert engine.pack_count == 2_500

    # Warm the inverted-token index explicitly
    warm_idx = engine.warm_search_index()
    assert warm_idx.doc_count == 2_500
    assert warm_idx.token_count > 0

    # Run 3 distinct warm queries (no query-result cache cheat) and take the median
    # to smooth single-tick OS scheduler jitter on shared CI runners.
    queries = (
        "deploy workflow automation",
        "audit workflow automation",
        "verify workflow automation",
    )
    latencies_ms: list[float] = []
    walls_ms: list[float] = []
    last_receipt: FastSearchReceipt | None = None
    for q in queries:
        t0 = time.perf_counter()
        receipt = engine.search_fast(q, limit=20)
        wall_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(receipt.latency_ms)
        walls_ms.append(wall_ms)
        last_receipt = receipt
        assert receipt.cache_hit is True
        assert receipt.fast_path_used is True
        assert receipt.fallback_reason is None
        assert receipt.total_matches > 0
        assert len(receipt.hits) == 20

    median_latency_ms = sorted(latencies_ms)[1]
    median_wall_ms = sorted(walls_ms)[1]

    print(
        f"\n[SS-SING-28A BENCHMARK] packs=2500 "
        f"latencies_ms={[round(x, 4) for x in latencies_ms]} "
        f"median_latency_ms={median_latency_ms:.4f} "
        f"median_wall_ms={median_wall_ms:.4f} "
        f"matches={last_receipt.total_matches if last_receipt else 0} cache_hit=True"
    )

    assert median_latency_ms < _WARM_LATENCY_BUDGET_MS
    assert median_wall_ms < _WARM_LATENCY_BUDGET_MS
