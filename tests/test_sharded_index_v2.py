"""Tests for sharded ``depot_index.v2`` namespace feed manifests and delta sync."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from smartscript_depot.feed.index_manifest import (
    DEPOT_INDEX_SCHEMA_VERSION,
    build_depot_index_manifest,
    build_sharded_depot_index_v2,
    verify_depot_index_manifest,
)
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    compute_shard_delta,
    namespace_for_rel_path,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
)

FIXED_UTC = "2027-01-01T00:00:00Z"


def _write_pack(root: Path, rel_path: str, payload: dict[str, object]) -> Path:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def _seed_multi_namespace_depot(root: Path) -> None:
    _write_pack(
        root,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "1.0.0",
            "schema_version": "smartscript.v2",
            "abilities": ["scan", "report"],
        },
    )
    _write_pack(
        root,
        "bases/beta.smartscript.json",
        {
            "id": "bases/beta",
            "version": "1.0.0",
            "schema_version": "smartscript.v2",
            "abilities": ["compose"],
        },
    )
    _write_pack(
        root,
        "top_level.smartscript.json",
        {
            "id": "top_level",
            "version": "1.0.0",
            "schema_version": "smartscript.v2",
            "abilities": ["helper"],
        },
    )


def test_mutating_library_pack_changes_only_library_shard_etag(tmp_path: Path) -> None:
    _seed_multi_namespace_depot(tmp_path)
    before = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )
    assert before["schema_version"] == DEPOT_INDEX_V2_SCHEMA_VERSION
    assert sorted(before["shards"]) == ["bases", "library", "root"]
    assert before["shard_count"] == 3
    assert before["pack_count"] == 3
    assert verify_sharded_depot_index_v2(before).ok

    _write_pack(
        tmp_path,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "1.1.0",
            "schema_version": "smartscript.v2",
            "abilities": ["scan", "report", "autofix"],
        },
    )
    after = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )

    assert after["shards"]["library"]["etag"] != before["shards"]["library"]["etag"]
    assert after["shards"]["bases"]["etag"] == before["shards"]["bases"]["etag"]
    assert after["shards"]["root"]["etag"] == before["shards"]["root"]["etag"]
    assert after["shard_manifests"]["bases"] == before["shard_manifests"]["bases"]
    assert after["shard_manifests"]["root"] == before["shard_manifests"]["root"]
    assert after["etag"] != before["etag"]
    assert verify_sharded_depot_index_v2(after).ok


def test_compute_shard_delta_skips_unchanged_and_reports_changes(tmp_path: Path) -> None:
    _seed_multi_namespace_depot(tmp_path)
    before = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )
    local_etags = {ns: desc["etag"] for ns, desc in before["shards"].items()}
    local_etags["obsolete"] = "0" * 64

    _write_pack(
        tmp_path,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "2.0.0",
            "schema_version": "smartscript.v2",
            "abilities": ["scan"],
        },
    )
    _write_pack(
        tmp_path,
        "community/gamma.smartscript.json",
        {
            "id": "community/gamma",
            "version": "0.1.0",
            "schema_version": "smartscript.v2",
            "abilities": ["lint"],
        },
    )
    after = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )

    delta = compute_shard_delta(local_etags, after)
    assert delta.changed == ("library",)
    assert delta.new == ("community",)
    assert delta.removed == ("obsolete",)
    assert delta.to_fetch == ("community", "library")
    assert delta.unchanged_shards_skipped == 2


@pytest.mark.parametrize("tamper_field", ["sha256_canonical", "sha384_canonical", "etag"])
def test_tampered_root_digests_or_etag_fail_closed(tmp_path: Path, tamper_field: str) -> None:
    _seed_multi_namespace_depot(tmp_path)
    manifest = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )
    tampered = copy.deepcopy(manifest)
    original = tampered[tamper_field]
    tampered[tamper_field] = ("f" if original[0] != "f" else "0") + original[1:]

    report = verify_sharded_depot_index_v2(tampered)
    assert not report.ok
    assert any(tamper_field in err for err in report.errors)


@pytest.mark.parametrize("tamper_field", ["sha256_canonical", "sha384_canonical", "etag"])
def test_tampered_shard_digests_or_etag_fail_closed(tmp_path: Path, tamper_field: str) -> None:
    _seed_multi_namespace_depot(tmp_path)
    manifest = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )
    shard = copy.deepcopy(manifest["shard_manifests"]["library"])
    assert shard["schema_version"] == DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION
    original = shard[tamper_field]
    shard[tamper_field] = ("a" if original[0] != "a" else "1") + original[1:]

    report = verify_shard_manifest(shard)
    assert not report.ok
    assert any(tamper_field in err for err in report.errors)


def test_hygiene_violation_fails_closed_on_build(tmp_path: Path) -> None:
    bad_path = "C:" + "\\" + "Users" + "\\" + "example" + "\\" + "secret"
    _write_pack(
        tmp_path,
        "library/bad.smartscript.json",
        {
            "id": "library/bad",
            "version": "1.0.0",
            "schema_version": bad_path,
        },
    )
    with pytest.raises(ValueError, match="Bucket-A hygiene violation"):
        build_sharded_depot_index_v2(
            tmp_path,
            depot_version="0.5.0",
            generated_utc=FIXED_UTC,
        )


def test_hmac_signature_roundtrip_and_v1_backward_compat(tmp_path: Path) -> None:
    _seed_multi_namespace_depot(tmp_path)
    key = "test-hmac-signing-key"
    v2_manifest = build_sharded_depot_index_v2(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
        hmac_key=key,
    )
    assert verify_sharded_depot_index_v2(
        v2_manifest, hmac_key=key, require_signature=True
    ).ok
    assert not verify_sharded_depot_index_v2(
        v2_manifest, hmac_key="wrong-key", require_signature=True
    ).ok

    v1_manifest = build_depot_index_manifest(
        tmp_path,
        depot_version="0.5.0",
        generated_utc=FIXED_UTC,
    )
    assert v1_manifest["schema_version"] == DEPOT_INDEX_SCHEMA_VERSION
    assert verify_depot_index_manifest(v1_manifest, packs_root=tmp_path).ok


def test_namespace_for_rel_path() -> None:
    assert namespace_for_rel_path("library/foo.smartscript.json") == "library"
    assert namespace_for_rel_path("bases/nested/bar.smartscript.json") == "bases"
    assert namespace_for_rel_path("solo.smartscript.json") == "root"
