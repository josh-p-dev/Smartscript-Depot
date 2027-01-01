"""Tests for sharded index cold-start memory profiler and single-shard loading (SS-W12-3)."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.cold_start_memory_profiler import (
    COLD_START_PROFILE_SCHEMA_VERSION,
    main,
    profile_sharded_cold_start,
)
from smartscript_depot.feed.sharded_index_v2 import (
    build_sharded_depot_index_v2,
    load_single_shard_v2,
    profile_sharded_index_cold_start,
    write_sharded_depot_index_v2,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"


def _write_pack(root: Path, rel_path: str, payload: dict[str, object]) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload), encoding="utf-8")


def _seed_depot(root: Path) -> None:
    for ns, name in (("alpha", "one"), ("beta", "two"), ("gamma", "three")):
        _write_pack(
            root,
            f"{ns}/{name}.smartscript.json",
            {
                "id": f"{ns}/{name}",
                "version": "1.0.0",
                "schema_version": "smartscript.v2",
                "abilities": ["run"],
            },
        )


def test_profile_sharded_cold_start_receipt_and_single_shard_load() -> None:
    receipt = profile_sharded_cold_start(pack_count=200, shard_count=8)
    assert receipt.ok is True
    assert receipt.budget_breached is False
    assert receipt.pack_found is True
    assert receipt.schema_version == COLD_START_PROFILE_SCHEMA_VERSION
    assert receipt.generated_utc.endswith("Z")
    assert receipt.total_packs == 200
    assert receipt.total_shards == 8
    assert receipt.shards_loaded == 1
    assert receipt.shards_loaded < receipt.total_shards
    assert receipt.cold_start_ms >= 0.0
    assert receipt.peak_memory_kb > 0.0
    assert receipt.current_memory_kb >= 0.0
    assert receipt.reason_codes == ()

    as_dict = receipt.to_dict()
    assert isinstance(as_dict["reason_codes"], list)
    parsed = json.loads(receipt.to_json())
    assert parsed["schema_version"] == COLD_START_PROFILE_SCHEMA_VERSION
    assert parsed["total_packs"] == 200
    assert parsed["shards_loaded"] == 1


def test_profile_respects_existing_tracemalloc_session() -> None:
    already_started = tracemalloc.is_tracing()
    if not already_started:
        tracemalloc.start()
    try:
        receipt = profile_sharded_cold_start(pack_count=64, shard_count=4)
        assert receipt.ok is True
        assert tracemalloc.is_tracing() is True
    finally:
        if not already_started:
            tracemalloc.stop()


def test_fail_closed_on_tight_memory_budget() -> None:
    receipt = profile_sharded_cold_start(
        pack_count=128,
        shard_count=8,
        memory_budget_kb=0.01,
    )
    assert receipt.ok is False
    assert receipt.budget_breached is True
    assert "MEMORY_BUDGET_EXCEEDED" in receipt.reason_codes


def test_fail_closed_on_tight_latency_budget() -> None:
    receipt = profile_sharded_cold_start(
        pack_count=128,
        shard_count=8,
        latency_budget_ms=1e-9,
    )
    assert receipt.ok is False
    assert receipt.budget_breached is True
    assert "LATENCY_BUDGET_EXCEEDED" in receipt.reason_codes


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"memory_budget_kb": 0.0}, "INVALID_MEMORY_BUDGET"),
        ({"memory_budget_kb": -5.0}, "INVALID_MEMORY_BUDGET"),
        ({"latency_budget_ms": 0.0}, "INVALID_LATENCY_BUDGET"),
        ({"latency_budget_ms": -1.0}, "INVALID_LATENCY_BUDGET"),
    ],
)
def test_fail_closed_on_non_positive_budgets(
    kwargs: dict[str, float],
    expected_code: str,
) -> None:
    receipt = profile_sharded_cold_start(pack_count=64, shard_count=4, **kwargs)
    assert receipt.ok is False
    assert receipt.budget_breached is True
    assert expected_code in receipt.reason_codes


def test_fail_closed_on_missing_target_pack_id() -> None:
    receipt = profile_sharded_cold_start(
        pack_count=64,
        shard_count=4,
        target_pack_id="ns_000/does_not_exist",
    )
    assert receipt.pack_found is False
    assert receipt.ok is False
    assert "TARGET_PACK_NOT_FOUND" in receipt.reason_codes


def test_write_and_load_single_shard_roundtrip(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)

    manifest = build_sharded_depot_index_v2(
        packs_dir,
        depot_version="0.5.0",
        generated_utc="2027-01-01T00:00:00Z",
    )
    written_dir = write_sharded_depot_index_v2(manifest, index_dir)
    assert written_dir == index_dir.resolve()

    root_on_disk = json.loads((index_dir / "index.v2.json").read_text(encoding="utf-8"))
    assert "shard_manifests" not in root_on_disk
    assert root_on_disk["shard_count"] == 3
    assert root_on_disk["pack_count"] == 3

    loaded_root, loaded_shard = load_single_shard_v2(index_dir, "beta")
    assert loaded_root["shard_count"] == 3
    assert loaded_shard["namespace"] == "beta"
    assert [p["pack_id"] for p in loaded_shard["packs"]] == ["beta/two"]

    receipt = profile_sharded_index_cold_start(
        index_dir,
        target_namespace="beta",
        target_pack_id="beta/two",
    )
    assert receipt.ok is True
    assert receipt.pack_found is True
    assert receipt.shards_loaded == 1
    assert receipt.total_shards == 3
    assert receipt.total_packs == 3


@pytest.mark.parametrize(
    "bad_namespace",
    [
        "",
        "   ",
        "../evil",
        "a/b",
        "a\\b",
        "C:evil",
        "ns\x00bad",
        ".",
    ],
)
def test_load_single_shard_rejects_traversal_namespaces(
    tmp_path: Path,
    bad_namespace: str,
) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)
    manifest = build_sharded_depot_index_v2(
        packs_dir,
        depot_version="0.5.0",
        generated_utc="2027-01-01T00:00:00Z",
    )
    write_sharded_depot_index_v2(manifest, index_dir)

    with pytest.raises(ValueError):
        load_single_shard_v2(index_dir, bad_namespace)


def test_load_single_shard_rejects_descriptor_path_escaping_root(tmp_path: Path) -> None:
    index_dir = tmp_path / "index"
    index_dir.mkdir(parents=True)
    secret_file = tmp_path / "outside.json"
    secret_file.write_text('{"namespace": "evil", "packs": []}', encoding="utf-8")

    root_manifest = {
        "schema_version": "depot_index.v2",
        "shard_count": 1,
        "pack_count": 0,
        "shards": {
            "evil": {
                "namespace": "evil",
                "path": "../outside.json",
            }
        },
    }
    (index_dir / "index.v2.json").write_text(json.dumps(root_manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid shard path"):
        load_single_shard_v2(index_dir, "evil")


def test_cli_json_output_and_no_eta_display(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["--pack-count", "200", "--shard-count", "8", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "#8277" not in out
    assert "eta" not in out.lower()
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["total_packs"] == 200
    assert payload["total_shards"] == 8
    assert payload["shards_loaded"] == 1


def test_repo_invariants() -> None:
    router_path = SRC_ROOT / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    profiler_path = SRC_ROOT / "benchmarks" / "cold_start_memory_profiler.py"
    profiler_src = profiler_path.read_text(encoding="utf-8")
    assert "#8277" not in profiler_src

    for py_file in SRC_ROOT.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "import fractalpus" not in text
        assert "from fractalpus" not in text
