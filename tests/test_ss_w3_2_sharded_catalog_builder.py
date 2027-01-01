"""Tests for deterministic sharded depot_index.v2 catalog builder (#141)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.feed.catalog_builder_v2 import (
    CatalogBuildReceiptV2,
    build_sharded_catalog_v2,
)
from smartscript_depot.feed.index_manifest import (
    CatalogBuildReceiptV2 as ReexportedCatalogBuildReceiptV2,
)
from smartscript_depot.feed.index_manifest import (
    build_sharded_catalog_v2 as reexported_build_sharded_catalog_v2,
)
from smartscript_depot.feed.sharded_index_v2 import (
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
)


def _write_pack(
    packs_dir: Path,
    rel_path: str,
    pack_data: dict[str, Any],
    *,
    with_consent: bool = False,
    consent_override: dict[str, Any] | str | None = None,
) -> Path:
    target = packs_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(pack_data, indent=2), encoding="utf-8")
    if with_consent or consent_override is not None:
        consent_path = target.with_name(f"{target.stem}.consent.json")
        if isinstance(consent_override, str):
            consent_path.write_text(consent_override, encoding="utf-8")
        else:
            payload = (
                consent_override
                if consent_override is not None
                else {
                    "source_repo_name": "example/source",
                    "target_repo": "example/target",
                    "pack_sha256": sha256_canonical(pack_data),
                }
            )
            consent_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def _make_sample_catalog(packs_dir: Path) -> None:
    _write_pack(
        packs_dir,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "1.0.0",
            "schema_version": "smartscript.v2.1",
            "abilities": ["lint", "test"],
        },
        with_consent=True,
    )
    _write_pack(
        packs_dir,
        "enterprise/beta.smartscript.json",
        {
            "id": "enterprise/beta",
            "version": "2.1.0",
            "schema_version": "smartscript.v2.1",
            "abilities": ["audit"],
        },
    )
    _write_pack(
        packs_dir,
        "community/gamma.smartscript.json",
        {
            "id": "community/gamma",
            "version": "0.9.0",
            "schema_version": "smartscript.v2.1",
            "abilities": ["format"],
        },
    )


def test_determinism_across_repeated_runs_without_generated_utc(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    _make_sample_catalog(packs_dir)

    out_a = tmp_path / "out_a"
    out_b = tmp_path / "out_b"

    receipt_a = build_sharded_catalog_v2(packs_dir, out_a)
    receipt_b = build_sharded_catalog_v2(packs_dir, out_b)

    assert isinstance(receipt_a, CatalogBuildReceiptV2)
    assert receipt_a == receipt_b
    assert receipt_a.to_dict() == receipt_b.to_dict()
    assert receipt_a.shards_written == (
        "shards/community.json",
        "shards/enterprise.json",
        "shards/library.json",
    )
    assert receipt_a.packs_indexed == 3
    assert receipt_a.root_path == "index.v2.json"

    assert (out_a / "index.v2.json").read_bytes() == (out_b / "index.v2.json").read_bytes()
    for rel_shard in receipt_a.shards_written:
        assert (out_a / rel_shard).read_bytes() == (out_b / rel_shard).read_bytes()


def test_single_namespace_isolation_preserves_other_shards(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    _make_sample_catalog(packs_dir)

    out_before = tmp_path / "out_before"
    out_after = tmp_path / "out_after"

    receipt_before = build_sharded_catalog_v2(packs_dir, out_before)

    # Modify only 1 pack in library/
    _write_pack(
        packs_dir,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "1.0.1",
            "schema_version": "smartscript.v2.1",
            "abilities": ["lint", "test", "verify"],
        },
        with_consent=True,
    )

    receipt_after = build_sharded_catalog_v2(packs_dir, out_after)

    assert receipt_after.root_etag != receipt_before.root_etag
    assert receipt_after.shard_etags["library"] != receipt_before.shard_etags["library"]
    assert (out_before / "shards/library.json").read_bytes() != (
        out_after / "shards/library.json"
    ).read_bytes()

    for untouched_ns in ("community", "enterprise"):
        assert receipt_after.shard_etags[untouched_ns] == receipt_before.shard_etags[untouched_ns]
        assert receipt_after.shard_sha256[untouched_ns] == receipt_before.shard_sha256[untouched_ns]
        assert receipt_after.shard_sha384[untouched_ns] == receipt_before.shard_sha384[untouched_ns]
        assert (out_before / f"shards/{untouched_ns}.json").read_bytes() == (
            out_after / f"shards/{untouched_ns}.json"
        ).read_bytes()


def test_consent_sidecar_skipping_and_mismatch_fails_closed(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    _make_sample_catalog(packs_dir)

    receipt = build_sharded_catalog_v2(packs_dir, tmp_path / "out_ok")
    assert receipt.consent_files_skipped == 1
    assert receipt.consent_bindings_verified == 1
    assert receipt.packs_indexed == 3

    # Tamper with consent pack_sha256 -> must fail closed
    _write_pack(
        packs_dir,
        "library/alpha.smartscript.json",
        {"id": "library/alpha", "version": "1.0.0"},
        consent_override={"pack_sha256": "0" * 64},
    )
    with pytest.raises(ValueError, match="pack_sha256 mismatch"):
        build_sharded_catalog_v2(packs_dir, tmp_path / "out_bad")


def test_fail_closed_safety_checks(tmp_path: Path) -> None:
    # 1. Non-existent packs_dir
    with pytest.raises(ValueError, match="existing directory"):
        build_sharded_catalog_v2(tmp_path / "missing_dir", tmp_path / "out_missing")

    # 2. Malformed consent JSON
    bad_consent_dir = tmp_path / "bad_consent"
    _write_pack(
        bad_consent_dir,
        "library/p1.smartscript.json",
        {"id": "library/p1", "version": "1.0.0"},
        consent_override="{not-valid-json",
    )
    with pytest.raises(ValueError, match="Malformed consent sidecar"):
        build_sharded_catalog_v2(bad_consent_dir, tmp_path / "out_bad_consent")

    # 3. Bucket-A hygiene violation (constructed via string concatenation)
    hygiene_dir = tmp_path / "hygiene"
    synthetic_secret = "sk" + "-" + "or" + "-" + ("a" * 24)
    _write_pack(
        hygiene_dir,
        "library/leak.smartscript.json",
        {"id": "library/leak", "version": synthetic_secret},
    )
    with pytest.raises(ValueError, match="Bucket-A hygiene violation"):
        build_sharded_catalog_v2(hygiene_dir, tmp_path / "out_hygiene")

    # 4. Duplicate pack_id
    dup_dir = tmp_path / "dup"
    _write_pack(dup_dir, "library/a.smartscript.json", {"id": "same/id", "version": "1.0.0"})
    _write_pack(dup_dir, "enterprise/b.smartscript.json", {"id": "same/id", "version": "1.0.0"})
    with pytest.raises(ValueError, match="Duplicate pack_id"):
        build_sharded_catalog_v2(dup_dir, tmp_path / "out_dup")


@pytest.mark.parametrize("hmac_key", [None, "test-catalog-hmac-secret"])
def test_verification_round_trip_with_and_without_hmac(
    tmp_path: Path,
    hmac_key: str | None,
) -> None:
    packs_dir = tmp_path / "packs"
    _make_sample_catalog(packs_dir)
    out_dir = tmp_path / ("out_signed" if hmac_key else "out_unsigned")

    receipt = build_sharded_catalog_v2(packs_dir, out_dir, hmac_key=hmac_key)
    root_manifest = json.loads((out_dir / receipt.root_path).read_text(encoding="utf-8"))

    # Root must stay compact (no duplicated shard_manifests blob)
    assert "shard_manifests" not in root_manifest

    root_report = verify_sharded_depot_index_v2(
        root_manifest,
        hmac_key=hmac_key,
        require_signature=hmac_key is not None,
    )
    assert root_report.ok, root_report.errors
    assert root_report.etag == receipt.root_etag
    assert root_report.pack_count == receipt.packs_indexed

    for rel_shard in receipt.shards_written:
        shard_obj = json.loads((out_dir / rel_shard).read_text(encoding="utf-8"))
        shard_report = verify_shard_manifest(
            shard_obj,
            hmac_key=hmac_key,
            require_signature=hmac_key is not None,
        )
        assert shard_report.ok, shard_report.errors
        ns = shard_obj["namespace"]
        assert shard_report.etag == receipt.shard_etags[ns]


def test_index_manifest_reexports_catalog_builder() -> None:
    assert reexported_build_sharded_catalog_v2 is build_sharded_catalog_v2
    assert ReexportedCatalogBuildReceiptV2 is CatalogBuildReceiptV2


def test_real_repo_packs_smoke_check(tmp_path: Path) -> None:
    repo_packs = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "packs"
    if not repo_packs.is_dir():
        pytest.skip("repo packs directory not present")

    out_dir = tmp_path / "repo_catalog"
    receipt = build_sharded_catalog_v2(repo_packs, out_dir)
    assert receipt.packs_indexed > 0
    assert receipt.consent_files_skipped > 0
    assert receipt.consent_bindings_verified > 0
    assert (out_dir / "index.v2.json").is_file()
    for rel_shard in receipt.shards_written:
        assert (out_dir / rel_shard).is_file()
