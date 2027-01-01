"""Tests for offline content-addressed SHA-384 delta deduplication optimizer."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from smartscript_depot.feed.content_addressed_delta_sync import (
    commit_verified_blobs,
    optimize_delta_sync_bundle,
    reconstruct_delta_sync_bundle,
)
from smartscript_depot.mirror.delta_dedup_optimizer import (
    DELTA_DEDUP_BUNDLE_SCHEMA_VERSION,
    DeduplicatedDeltaBundle,
    DeltaDedupIntegrityError,
    DeltaDedupMissingBlobError,
    _compute_bundle_sha384,
    optimize_offline_delta_bundle,
    reconstruct_from_dedup_bundle,
)

_FIXED_UTC = "2027-01-01T00:00:00+00:00"


def _sample_packs() -> dict[str, dict[str, bytes]]:
    shared_license = b"MITNC-1.0 shared license text\n" * 10
    shared_helper = b"def helper() -> int:\n    return 42\n" * 8
    return {
        "pack-alpha": {
            "LICENSE": shared_license,
            "lib/helper.py": shared_helper,
            "main.py": b"print('alpha')\n",
        },
        "pack-beta": {
            "LICENSE": shared_license,
            "lib/helper.py": shared_helper,
            "main.py": b"print('beta')\n",
        },
        "pack-gamma": {
            "LICENSE": shared_license,
            "readme.md": b"# Gamma Pack\n",
        },
    }


def test_optimize_multi_pack_reduces_stored_blob_bytes() -> None:
    packs = _sample_packs()
    bundle, receipt = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    assert bundle.schema_version == DELTA_DEDUP_BUNDLE_SCHEMA_VERSION
    assert receipt.schema_version == DELTA_DEDUP_BUNDLE_SCHEMA_VERSION
    assert receipt.total_packs == 3
    assert receipt.total_files == 8
    assert receipt.unique_blobs == 5
    assert receipt.unique_blobs < receipt.total_files
    assert receipt.dedup_bytes < receipt.raw_bytes
    assert receipt.bytes_saved == receipt.raw_bytes - receipt.dedup_bytes
    assert receipt.bytes_saved > 0
    assert receipt.dedup_ratio > 0.0
    assert receipt.bundle_sha384 == bundle.bundle_sha384
    assert receipt.generated_at_utc == _FIXED_UTC
    assert receipt.to_dict()["bytes_saved"] == receipt.bytes_saved


def test_reconstruction_exact_sha384_parity() -> None:
    packs = _sample_packs()
    bundle, _ = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    reconstructed = reconstruct_from_dedup_bundle(bundle)
    assert set(reconstructed.keys()) == set(packs.keys())
    for pack_id, files in packs.items():
        assert set(reconstructed[pack_id].keys()) == set(files.keys())
        for file_path, original_bytes in files.items():
            restored_bytes = reconstructed[pack_id][file_path]
            assert restored_bytes == original_bytes
            assert (
                hashlib.sha384(restored_bytes).hexdigest()
                == hashlib.sha384(original_bytes).hexdigest()
            )


def test_fail_closed_missing_content_blob() -> None:
    packs = _sample_packs()
    bundle, _ = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    dropped_blobs = bundle.blobs[1:]
    recomputed_sha = _compute_bundle_sha384(
        bundle.schema_version,
        bundle.pack_manifests,
        dropped_blobs,
    )
    missing_blob_bundle = DeduplicatedDeltaBundle(
        schema_version=bundle.schema_version,
        pack_manifests=bundle.pack_manifests,
        blobs=dropped_blobs,
        bundle_sha384=recomputed_sha,
    )

    with pytest.raises(DeltaDedupMissingBlobError):
        reconstruct_from_dedup_bundle(missing_blob_bundle)


def test_fail_closed_tampered_blob_bytes() -> None:
    packs = _sample_packs()
    bundle, _ = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    first_digest, first_bytes = bundle.blobs[0]
    tampered_bytes = bytes([first_bytes[0] ^ 0xFF]) + first_bytes[1:]
    tampered_blobs = ((first_digest, tampered_bytes), *bundle.blobs[1:])
    tampered_bundle = replace(bundle, blobs=tampered_blobs)

    with pytest.raises(DeltaDedupIntegrityError):
        reconstruct_from_dedup_bundle(tampered_bundle)


def test_fail_closed_invalid_manifest_digest() -> None:
    packs = _sample_packs()
    bundle, _ = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    bad_manifests = (
        ("pack-alpha", (("LICENSE", "not-a-valid-sha384"),)),
        *bundle.pack_manifests[1:],
    )
    recomputed_sha = _compute_bundle_sha384(
        bundle.schema_version,
        bad_manifests,
        bundle.blobs,
    )
    corrupted_bundle = DeduplicatedDeltaBundle(
        schema_version=bundle.schema_version,
        pack_manifests=bad_manifests,
        blobs=bundle.blobs,
        bundle_sha384=recomputed_sha,
    )

    with pytest.raises(DeltaDedupIntegrityError):
        reconstruct_from_dedup_bundle(corrupted_bundle)


def test_fail_closed_tampered_bundle_sha384() -> None:
    packs = _sample_packs()
    bundle, _ = optimize_offline_delta_bundle(packs, generated_at_utc=_FIXED_UTC)

    flipped_char = "0" if bundle.bundle_sha384[0] != "0" else "1"
    tampered_sha = flipped_char + bundle.bundle_sha384[1:]
    tampered_bundle = replace(bundle, bundle_sha384=tampered_sha)

    with pytest.raises(DeltaDedupIntegrityError):
        reconstruct_from_dedup_bundle(tampered_bundle)


def test_deterministic_output_regardless_of_input_insertion_order() -> None:
    packs_a = _sample_packs()
    packs_b = {
        "pack-gamma": {
            "readme.md": packs_a["pack-gamma"]["readme.md"],
            "LICENSE": packs_a["pack-gamma"]["LICENSE"],
        },
        "pack-beta": {
            "main.py": packs_a["pack-beta"]["main.py"],
            "lib/helper.py": packs_a["pack-beta"]["lib/helper.py"],
            "LICENSE": packs_a["pack-beta"]["LICENSE"],
        },
        "pack-alpha": {
            "main.py": packs_a["pack-alpha"]["main.py"],
            "LICENSE": packs_a["pack-alpha"]["LICENSE"],
            "lib/helper.py": packs_a["pack-alpha"]["lib/helper.py"],
        },
    }

    bundle_a, receipt_a = optimize_offline_delta_bundle(packs_a, generated_at_utc=_FIXED_UTC)
    bundle_b, receipt_b = optimize_offline_delta_bundle(packs_b, generated_at_utc=_FIXED_UTC)

    assert bundle_a.pack_manifests == bundle_b.pack_manifests
    assert bundle_a.blobs == bundle_b.blobs
    assert bundle_a.bundle_sha384 == bundle_b.bundle_sha384
    assert bundle_a.to_canonical_dict() == bundle_b.to_canonical_dict()
    assert receipt_a == receipt_b


def test_integration_with_content_addressed_delta_sync(tmp_path: Path) -> None:
    packs = _sample_packs()
    shared_license_digest = hashlib.sha384(packs["pack-alpha"]["LICENSE"]).hexdigest()

    bundle, receipt, plan = optimize_delta_sync_bundle(
        packs,
        local_digests={shared_license_digest},
        generated_at_utc=_FIXED_UTC,
    )

    assert receipt.unique_blobs == 5
    assert plan.unchanged_count == 1
    assert len(plan.to_fetch) == 4
    assert plan.to_prune == ()

    blobs_map = bundle.blobs_dict()
    to_commit = {digest: blobs_map[digest] for digest in plan.to_fetch}
    committed = commit_verified_blobs(tmp_path, to_commit)
    assert len(committed) == 4
    for path in committed:
        assert path.exists()

    reconstructed = reconstruct_delta_sync_bundle(bundle)
    assert reconstructed == packs


def test_zero_fractalpus_imports_in_src() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot"
    assert src_root.is_dir()
    offenders: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        content = py_file.read_text(encoding="utf-8")
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")) and "fractalpus" in stripped:
                offenders.append(f"{py_file.name}: {stripped}")
    assert offenders == []
