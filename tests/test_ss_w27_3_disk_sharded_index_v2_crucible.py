"""Tests for the on-disk sharded ``depot_index.v2`` scale crucible (Issue #310)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.disk_sharded_index_v2_crucible import (
    DO_ROUTER_MAX_LOC,
    VERIFICATION_TIER,
    DiskShardedIndexV2CrucibleReceipt,
    run_disk_sharded_index_v2_crucible,
)
from smartscript_depot.feed.sharded_index_v2 import (
    build_sharded_depot_index_v2,
    compute_shard_delta,
    load_single_shard_v2,
    namespace_for_rel_path,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
    write_sharded_depot_index_v2,
)


def test_end_to_end_disk_sharded_index_v2_crucible_passes() -> None:
    receipt = run_disk_sharded_index_v2_crucible(
        namespaces=4,
        packs_per_namespace=8,
        loads_per_shard=2,
        worker_threads=4,
    )

    assert isinstance(receipt, DiskShardedIndexV2CrucibleReceipt)
    assert receipt.passed is True
    assert receipt.failure_reason is None
    assert receipt.verification_tier == VERIFICATION_TIER
    assert receipt.packs_indexed == 32
    assert receipt.shards_written == 4
    assert receipt.routing_verified is True
    assert receipt.untouched_shards_byte_identical is True
    assert receipt.changed_shards_detected == 1
    assert receipt.corrupt_shard_rejected is True
    assert receipt.corrupt_root_rejected is True
    assert receipt.concurrent_loads_executed == 8
    assert receipt.concurrent_load_failures == 0
    assert receipt.peak_memory_bytes > 0
    assert 0 < receipt.do_router_loc <= DO_ROUTER_MAX_LOC
    assert receipt.timestamp_utc.endswith("+00:00")

    payload = receipt.to_dict()
    assert payload["passed"] is True
    assert payload["verification_tier"] == "live_verified_disk_crucible"
    assert payload["packs_indexed"] == 32


def test_deterministic_shard_routing() -> None:
    assert namespace_for_rel_path("alpha/pack_a.smartscript.json") == "alpha"
    assert namespace_for_rel_path("alpha/nested/pack_b.smartscript.json") == "alpha"
    assert namespace_for_rel_path("top_level.smartscript.json") == "root"


def test_incremental_single_shard_delta_and_byte_invariance(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    for ns in ("alpha", "beta", "gamma"):
        ns_dir = packs_dir / ns
        ns_dir.mkdir(parents=True)
        (ns_dir / f"{ns}_0.smartscript.json").write_text(
            json.dumps({"id": f"{ns}_0", "version": "1.0.0", "updated_utc": "2027-01-01T00:00:00Z"}),
            encoding="utf-8",
        )

    initial = build_sharded_depot_index_v2(packs_dir, generated_utc="2027-01-01T00:00:00Z")
    write_sharded_depot_index_v2(initial, index_dir)
    assert verify_sharded_depot_index_v2(initial).ok is True

    beta_before = (index_dir / "shards" / "beta.index.v2.json").read_bytes()
    gamma_before = (index_dir / "shards" / "gamma.index.v2.json").read_bytes()
    alpha_before = (index_dir / "shards" / "alpha.index.v2.json").read_bytes()
    local_etags = {ns: desc["etag"] for ns, desc in initial["shards"].items()}

    # Mutate only alpha
    (packs_dir / "alpha" / "alpha_0.smartscript.json").write_text(
        json.dumps({"id": "alpha_0", "version": "1.1.0", "updated_utc": "2027-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc="2027-01-01T00:00:00Z")
    write_sharded_depot_index_v2(updated, index_dir)

    delta = compute_shard_delta(local_etags, updated)
    assert delta.changed == ("alpha",)
    assert delta.new == ()
    assert delta.removed == ()
    assert delta.unchanged_shards_skipped == 2
    assert (index_dir / "shards" / "alpha.index.v2.json").read_bytes() != alpha_before
    assert (index_dir / "shards" / "beta.index.v2.json").read_bytes() == beta_before
    assert (index_dir / "shards" / "gamma.index.v2.json").read_bytes() == gamma_before


def test_injected_bit_flip_rejected_via_sha384(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    ns_dir = packs_dir / "alpha"
    ns_dir.mkdir(parents=True)
    (ns_dir / "alpha_0.smartscript.json").write_text(
        json.dumps({"id": "alpha_0", "version": "1.0.0", "updated_utc": "2027-01-01T00:00:00Z"}),
        encoding="utf-8",
    )

    manifest = build_sharded_depot_index_v2(packs_dir, generated_utc="2027-01-01T00:00:00Z")
    write_sharded_depot_index_v2(manifest, index_dir)

    # Corrupt a single byte in the shard manifest on disk
    shard_path = index_dir / "shards" / "alpha.index.v2.json"
    tampered = shard_path.read_text(encoding="utf-8").replace('"1.0.0"', '"2.0.0"', 1)
    shard_path.write_text(tampered, encoding="utf-8")

    _, loaded_shard = load_single_shard_v2(index_dir, "alpha")
    shard_report = verify_shard_manifest(loaded_shard)
    assert shard_report.ok is False
    assert any("sha384_canonical" in err for err in shard_report.errors)


def test_do_router_loc_invariant() -> None:
    router_path = (
        Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "meta" / "do_router.py"
    )
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= DO_ROUTER_MAX_LOC


@pytest.mark.parametrize(
    "kwargs",
    [
        {"namespaces": 1},
        {"packs_per_namespace": 0},
        {"loads_per_shard": 0},
        {"worker_threads": 0},
        {"memory_bound_bytes": 0},
    ],
)
def test_crucible_rejects_invalid_args(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        run_disk_sharded_index_v2_crucible(**kwargs)
