"""Tests for SS-W25-3 real on-disk sharded catalog build & concurrent query crucible."""

from __future__ import annotations

import ast
import json
import tracemalloc
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.disk_catalog_scale_crucible import (
    DO_ROUTER_MAX_LOC,
    VERIFICATION_TIER,
    DiskCatalogScaleCrucibleReceipt,
    run_disk_catalog_scale_crucible,
)
from smartscript_depot.feed.catalog_builder_v2 import (
    build_sharded_catalog_v2,
    query_sharded_catalog_v2,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_TOUCHED_MODULES = (
    REPO_ROOT / "src" / "smartscript_depot" / "benchmarks" / "disk_catalog_scale_crucible.py",
    REPO_ROOT / "src" / "smartscript_depot" / "feed" / "catalog_builder_v2.py",
)


def _write_pack(packs_dir: Path, namespace: str, pack_id: str, ability: str) -> None:
    ns_dir = packs_dir / namespace
    ns_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "id": pack_id,
        "version": "1.0.0",
        "schema_version": "smartscript.v1",
        "trust_tier": "official",
        "abilities": [ability],
        "updated_utc": "2027-01-01T00:00:00Z",
    }
    (ns_dir / f"{pack_id}.smartscript.json").write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def test_disk_catalog_scale_crucible_passes_live_disk_verification() -> None:
    was_tracing = tracemalloc.is_tracing()
    receipt = run_disk_catalog_scale_crucible(
        namespaces=6,
        packs_per_namespace=12,
        queries_per_pack=2,
        worker_threads=4,
    )
    assert isinstance(receipt, DiskCatalogScaleCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_crucible"
    assert receipt.packs_indexed == 72
    assert receipt.shards_written == 6
    assert receipt.queries_executed == 144
    assert receipt.lookup_accuracy == 1.0
    assert receipt.misses == 0
    assert 0 < receipt.peak_memory_bytes <= receipt.memory_bound_bytes
    assert receipt.corrupt_shard_rejected is True
    assert 0 < receipt.do_router_loc <= DO_ROUTER_MAX_LOC
    assert receipt.worker_threads == 4
    assert receipt.failure_reason is None
    assert tracemalloc.is_tracing() is was_tracing

    serialized = receipt.to_dict()
    assert serialized["passed"] is True
    assert serialized["verification_tier"] == "live_verified_disk_crucible"
    assert serialized["corrupt_shard_rejected"] is True
    assert serialized["lookup_accuracy"] == 1.0


def test_query_sharded_catalog_v2_filters_and_rejects_1byte_corruption(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    catalog_dir = tmp_path / "catalog"
    _write_pack(packs_dir, "alpha", "alpha_one", "cap.read")
    _write_pack(packs_dir, "alpha", "alpha_two", "cap.write")
    _write_pack(packs_dir, "beta", "beta_one", "cap.read")

    build_receipt = build_sharded_catalog_v2(packs_dir, catalog_dir)
    assert build_receipt.packs_indexed == 3

    exact = query_sharded_catalog_v2(catalog_dir, namespace="alpha", pack_id="alpha_one")
    assert len(exact) == 1
    assert exact[0]["pack_id"] == "alpha_one"

    by_cap = query_sharded_catalog_v2(catalog_dir, namespace="alpha", capability="cap.write")
    assert [entry["pack_id"] for entry in by_cap] == ["alpha_two"]

    assert query_sharded_catalog_v2(catalog_dir, namespace="missing_ns") == ()

    # Corrupt 1 byte inside the alpha shard payload without breaking JSON syntax.
    alpha_shard = catalog_dir / "shards" / "alpha.json"
    tampered_bytes = alpha_shard.read_bytes().replace(b'"1.0.0"', b'"1.0.1"', 1)
    assert tampered_bytes != alpha_shard.read_bytes()
    alpha_shard.write_bytes(tampered_bytes)

    with pytest.raises(ValueError, match=r"SHA-384|verification"):
        query_sharded_catalog_v2(catalog_dir, namespace="alpha", pack_id="alpha_one")

    # Unrelated beta shard remains readable and intact.
    beta_match = query_sharded_catalog_v2(catalog_dir, namespace="beta", pack_id="beta_one")
    assert len(beta_match) == 1
    assert beta_match[0]["pack_id"] == "beta_one"


def test_query_sharded_catalog_v2_rejects_corrupt_root_index(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    catalog_dir = tmp_path / "catalog"
    _write_pack(packs_dir, "core", "core_one", "cap.core")
    build_sharded_catalog_v2(packs_dir, catalog_dir)

    root_path = catalog_dir / "index.v2.json"
    root_path.write_bytes(root_path.read_bytes().replace(b'"pack_count":1', b'"pack_count":2', 1))

    with pytest.raises(ValueError, match=r"SHA-384|verification"):
        query_sharded_catalog_v2(catalog_dir, namespace="core", pack_id="core_one")


def test_do_router_loc_and_zero_fractalpus_imports() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= 250

    for module_path in _TOUCHED_MODULES:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), (
                        f"Forbidden fractalpus import in {module_path.name}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith("fractalpus"), (
                    f"Forbidden fractalpus import in {module_path.name}: {node.module}"
                )
