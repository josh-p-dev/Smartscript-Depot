"""Behavioral tests for SS-SING-31-1 ``_index_fast_search_cells`` and ``feed.pack_archive`` export."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.feed as feed_pkg
from smartscript_depot.feed import _index_fast_search as facade
from smartscript_depot.feed import _index_fast_search_cells as cells
from smartscript_depot.feed._index_fast_search_cells import (
    bm25_engine,
    federated_search,
    models,
)
from smartscript_depot.feed.pack_archive import export_sspack as raw_export_sspack
from smartscript_depot.feed.pack_archive import import_sspack as raw_import_sspack
from smartscript_depot.feed.pack_archive import verify_sspack as raw_verify_sspack


def _make_entry(
    namespace: str,
    pack_id: str,
    *,
    version: str = "1.0.0",
    trust_tier: str = "official",
    capabilities: list[str] | None = None,
    abilities: list[str] | None = None,
    tags: list[str] | None = None,
    intents: list[str] | None = None,
    effects: list[str] | None = None,
    description: str = "",
    name: str | None = None,
    uri: str | None = None,
) -> dict[str, Any]:
    digest = hashlib.sha256(f"{namespace}:{pack_id}:{version}".encode()).hexdigest()
    entry: dict[str, Any] = {
        "pack_id": pack_id,
        "version": version,
        "trust_tier": trust_tier,
        "sha256": digest,
        "etag": digest[:32],
        "path": f"{namespace}/{pack_id}.smartscript.json",
        "capabilities": capabilities or [],
        "tags": tags or [],
    }
    if abilities is not None:
        entry["abilities"] = abilities
    if intents is not None:
        entry["intents"] = intents
    if effects is not None:
        entry["effects"] = effects
    if description:
        entry["description"] = description
    if name is not None:
        entry["name"] = name
    if uri is not None:
        entry["uri"] = uri
    return entry


def _make_sharded_manifest(packs_by_ns: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    shards: dict[str, dict[str, Any]] = {}
    shard_manifests: dict[str, dict[str, Any]] = {}
    total = 0
    for ns in sorted(packs_by_ns):
        entries = packs_by_ns[ns]
        etag = hashlib.sha256(f"shard:{ns}:{len(entries)}:{entries!r}".encode()).hexdigest()[:32]
        shard_manifests[ns] = {"namespace": ns, "packs": entries}
        shards[ns] = {"etag": etag, "pack_count": len(entries)}
        total += len(entries)
    return {
        "schema_version": "depot_index.v2",
        "etag": hashlib.sha256(str(shards).encode()).hexdigest()[:32],
        "sha384_canonical": "a" * 96,
        "pack_count": total,
        "shards": shards,
        "shard_manifests": shard_manifests,
    }


def _receipt_comparable(receipt: facade.FastSearchReceipt) -> dict[str, Any]:
    data = receipt.to_dict()
    data.pop("latency_ms", None)
    data.pop("cache_hit", None)
    data.pop("fast_path_used", None)
    data.pop("fallback_reason", None)
    return data


def test_facade_reexports_all_cell_symbols_and_shared_cache() -> None:
    """Thin facade re-exports every ``__all__`` symbol and shares the mutable dir cache."""
    for name in facade.__all__:
        assert hasattr(facade, name), f"missing {name} on facade"
        assert getattr(facade, name) is getattr(cells, name)
    assert facade._CATALOG_DIR_CACHE is federated_search._CATALOG_DIR_CACHE
    assert facade.InvertedPackSearchIndex is bm25_engine.InvertedPackSearchIndex
    assert facade.FastSearchReceipt is models.FastSearchReceipt
    assert facade.FastSearchHit is models.FastSearchHit


def test_cells_are_pure_stdlib_without_fractalpus_imports() -> None:
    """Facade and internal cells never import ``fractalpus``."""
    facade_path = Path(facade.__file__)
    cells_dir = facade_path.parent / "_index_fast_search_cells"
    py_files = [facade_path, *sorted(cells_dir.glob("*.py"))]
    assert len(py_files) >= 4

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), py_file
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("fractalpus"), py_file


def test_bm25_scores_and_receipts_match_linear_fallback_across_edge_cases() -> None:
    """Inverted index fast path and linear fallback emit identical receipts and BM25 scores."""
    manifest = _make_sharded_manifest(
        {
            "security": [
                _make_entry(
                    "security",
                    "pqc-audit",
                    version="1.0.0",
                    capabilities=["verify", "sign"],
                    abilities=["slh-dsa"],
                    tags=["audit", "pqc"],
                    intents=["audit-archive"],
                    effects=["read:fs"],
                    description="post quantum signature auditor",
                ),
                _make_entry(
                    "security",
                    "pqc-audit-fast",
                    version="2.0.0",
                    trust_tier="community",
                    capabilities=["verify"],
                    tags=["audit", "fast"],
                    description="quick audit scanner",
                ),
            ],
            "ops": [
                _make_entry(
                    "ops",
                    "release-gate",
                    name="Release Gate",
                    uri="depot://ops/release-gate",
                    capabilities=["gate", "deploy"],
                    tags=["release"],
                    description="verify release assets before publish",
                ),
                _make_entry(
                    "ops",
                    "deploy-sync",
                    trust_tier="community",
                    capabilities=["sync"],
                    tags=["release", "deploy"],
                    description="delta sync helper",
                ),
            ],
        }
    )

    queries = (
        "",
        "pqc-audit",
        "pqc-aud",
        "depot://ops/release-gate",
        "Release Gate",
        "pqc audit verify verify",
        "audit release",
        "nonexistent-token-xyz",
    )

    warm_index = None
    for query in queries:
        for filters in (
            {},
            {"namespace": "security"},
            {"tag": "verify"},
            {"capability": "verify", "trust_tier": "official"},
            {"limit": 1},
        ):
            fast, warm_index = facade.search_sharded_index_fast(
                manifest,
                query,
                warm_index=warm_index,
                use_fast_path=True,
                **filters,
            )
            slow, _ = facade.search_sharded_index_fast(
                manifest,
                query,
                use_fast_path=False,
                **filters,
            )
            assert _receipt_comparable(fast) == _receipt_comparable(slow)
            assert fast.fast_path_used is True
            assert slow.fast_path_used is False
            assert slow.fallback_reason == "fast_path_disabled"


def test_flat_manifest_and_limit_validation() -> None:
    """Flat ``packs`` manifests index correctly and invalid ``limit`` values fail closed."""
    flat_manifest: dict[str, Any] = {
        "schema_version": "depot_index.v2",
        "etag": "flat-etag",
        "pack_count": 2,
        "packs": [
            _make_entry("alpha", "alpha/tool-one", tags=["cli"], description="first tool"),
            _make_entry("beta", "beta-tool", tags=["cli"], description="second tool"),
        ],
    }
    receipt, idx = facade.search_sharded_index_fast(flat_manifest, "tool", limit=2)
    assert idx is not None
    assert idx.doc_count == 2
    assert receipt.total_matches == 2

    for bad_limit in (0, -3, True, False):
        with pytest.raises(ValueError, match="limit must be a positive integer"):
            facade.search_sharded_index_fast(flat_manifest, "tool", limit=bad_limit)


def test_cold_and_stale_fallback_reasons_and_doc_mutation() -> None:
    """Cold/stale fallbacks emit honest reasons and document replacement cleans old tokens."""
    manifest_v1 = _make_sharded_manifest(
        {"ns": [_make_entry("ns", "widget", tags=["legacy"], capabilities=["old-cap"])]}
    )
    manifest_v2 = _make_sharded_manifest(
        {"ns": [_make_entry("ns", "widget", tags=["modern"], capabilities=["new-cap"])]}
    )

    cold_receipt, cold_idx = facade.search_sharded_index_fast(
        manifest_v1,
        "legacy",
        warm_index=None,
        fallback_on_cold=True,
    )
    assert cold_idx is None
    assert cold_receipt.fast_path_used is False
    assert cold_receipt.fallback_reason == "index_cold"
    assert [h.pack_id for h in cold_receipt.hits] == ["widget"]

    warm_receipt, warm_idx = facade.search_sharded_index_fast(manifest_v1, "legacy")
    assert warm_idx is not None
    assert warm_receipt.cache_hit is False

    stale_receipt, stale_idx = facade.search_sharded_index_fast(
        manifest_v2,
        "modern",
        warm_index=warm_idx,
        fallback_on_cold=True,
    )
    assert stale_idx is None
    assert stale_receipt.fast_path_used is False
    assert stale_receipt.fallback_reason == "index_stale"
    assert [h.pack_id for h in stale_receipt.hits] == ["widget"]

    # Direct replacement and removal recycle IDs cleanly without leaking stale tokens
    old_doc = models._build_indexed_doc("ns", _make_entry("ns", "widget", tags=["legacy"]))
    new_doc = models._build_indexed_doc("ns", _make_entry("ns", "widget", tags=["modern"]))
    warm_idx._add_doc(new_doc)
    assert warm_idx.doc_count == 1
    assert warm_idx.search("legacy").total_matches == 0
    assert warm_idx.search("modern").total_matches == 1

    warm_idx._remove_doc_key(old_doc.doc_key)
    assert warm_idx.doc_count == 0
    assert warm_idx.token_count == 0
    assert warm_idx.search("modern").total_matches == 0


def test_federated_search_is_order_independent_and_matches_fallback() -> None:
    """Federated search produces identical digests and rankings regardless of source order."""
    src_a = (
        "org-a",
        "primary",
        _make_sharded_manifest(
            {"sec": [_make_entry("sec", "signer", tags=["pqc"], description="sign packs")]}
        ),
    )
    src_b = (
        "org-b",
        "mirror",
        _make_sharded_manifest(
            {"sec": [_make_entry("sec", "verifier", tags=["pqc"], description="verify packs")]}
        ),
    )

    r_ab, idx_ab = facade.search_federated_packs_fast([src_a, src_b], "pqc verify")
    r_ba, _ = facade.search_federated_packs_fast([src_b, src_a], "pqc verify", warm_index=idx_ab)
    r_slow, _ = facade.search_federated_packs_fast([src_b, src_a], "pqc verify", use_fast_path=False)

    assert r_ba.cache_hit is True
    assert r_ab.index_digest == r_ba.index_digest == r_slow.index_digest
    assert _receipt_comparable(r_ab) == _receipt_comparable(r_ba) == _receipt_comparable(r_slow)
    assert r_ab.sources_searched == ("org-a/primary", "org-b/mirror")


def test_fingerprint_determinism_and_mtime_signature(tmp_path: Path) -> None:
    """Manifest fingerprint is key-order stable; catalog mtime signature tracks disk changes."""
    m1 = _make_sharded_manifest(
        {
            "b": [_make_entry("b", "two")],
            "a": [_make_entry("a", "one")],
        }
    )
    m2 = {
        **m1,
        "shards": {"a": m1["shards"]["a"], "b": m1["shards"]["b"]},
    }
    assert facade.compute_manifest_fingerprint(m1) == facade.compute_manifest_fingerprint(m2)

    m3 = {
        **m1,
        "shards": {
            **m1["shards"],
            "a": {**m1["shards"]["a"], "etag": "different"},
        },
    }
    assert facade.compute_manifest_fingerprint(m1) != facade.compute_manifest_fingerprint(m3)

    sig_empty = facade.compute_catalog_dir_mtime_ns(tmp_path)
    (tmp_path / "index.v2.json").write_text("{}", encoding="utf-8")
    sig_with_root = facade.compute_catalog_dir_mtime_ns(tmp_path)
    assert sig_empty != sig_with_root


def test_feed_package_exports_pack_archive_and_roundtrips_signed_archive(tmp_path: Path) -> None:
    """``smartscript_depot.feed`` re-exports ``pack_archive`` APIs and verifies fail-closed."""
    assert feed_pkg.export_sspack is raw_export_sspack
    assert feed_pkg.verify_sspack is raw_verify_sspack
    assert feed_pkg.import_sspack is raw_import_sspack

    archive_path = tmp_path / "sample.sspack.tar.gz"
    dest_dir = tmp_path / "imported"
    receipt = feed_pkg.export_sspack(
        archive_path,
        signing_key="unit-test-key",
        members={"hello.txt": b"deterministic payload"},
        pack_id="sample-pack",
        version="1.2.3",
    )
    assert receipt.member_count == 1
    assert isinstance(receipt, feed_pkg.SSPackExportReceipt)

    bad_report = feed_pkg.verify_sspack(archive_path, signing_key="wrong-key")
    assert bad_report.valid is False
    assert isinstance(bad_report, feed_pkg.SSPackVerificationReport)

    ok_report = feed_pkg.import_sspack(archive_path, dest_dir, signing_key="unit-test-key")
    assert ok_report.valid is True
    assert (dest_dir / "hello.txt").read_bytes() == b"deterministic payload"
