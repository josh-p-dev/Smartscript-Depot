"""Behavioral and adversarial tests for reference-counted offline mirror GC."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from smartscript_depot.feed import airgap_mirror_bundle as bundle_mod
from smartscript_depot.mirror.mirror_gc_compactor import (
    MIRROR_GC_RECEIPT_SCHEMA_VERSION,
    MirrorGCPlan,
    MirrorGCReceipt,
    compact_offline_mirror,
    plan_mirror_gc,
)


def _write_blob(blobs_dir: Path, payload: bytes) -> str:
    digest = hashlib.sha384(payload).hexdigest()
    (blobs_dir / digest).write_bytes(payload)
    return digest


def _write_lockfile(path: Path, data: dict[str, object]) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_compact_deletes_orphans_and_preserves_pinned_roots(tmp_path: Path) -> None:
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    shared_bytes = b"shared-pack-bytes"
    only_a_bytes = b"only-a-bytes-123"
    only_b_bytes = b"only-b-bytes-4567"
    orphan_1_bytes = b"orphan-one-payload"
    orphan_2_bytes = b"orphan-two-longer-payload"

    shared_sha = _write_blob(blobs_dir, shared_bytes)
    a_sha = _write_blob(blobs_dir, only_a_bytes)
    b_sha = _write_blob(blobs_dir, only_b_bytes)
    orphan_1_sha = _write_blob(blobs_dir, orphan_1_bytes)
    orphan_2_sha = _write_blob(blobs_dir, orphan_2_bytes)

    lock_a = _write_lockfile(
        tmp_path / "lock_a.json",
        {"blobs": [shared_sha, a_sha]},
    )
    lock_b = _write_lockfile(
        tmp_path / "lock_b.json",
        {"entries": [{"sha384": shared_sha}, {"sha384": b_sha}]},
    )
    receipt_file = tmp_path / "receipts" / "gc_receipt.json"

    receipt = compact_offline_mirror(
        blobs_dir,
        [lock_a, lock_b],
        receipt_path=receipt_file,
        completed_utc="2027-01-01T00:00:00+00:00",
    )

    assert isinstance(receipt, MirrorGCReceipt)
    assert receipt.schema_version == MIRROR_GC_RECEIPT_SCHEMA_VERSION
    assert receipt.ok is True
    assert receipt.dry_run is False
    assert receipt.aborted is False
    assert receipt.post_gc_verified is True
    assert receipt.pinned_lockfile_count == 2
    assert receipt.live_blob_count == 3
    assert receipt.live_ref_counts[shared_sha] == 2
    assert receipt.live_ref_counts[a_sha] == 1
    assert receipt.live_ref_counts[b_sha] == 1
    assert set(receipt.deleted_blobs) == {orphan_1_sha, orphan_2_sha}
    assert receipt.deleted_blob_count == 2
    assert receipt.reclaimed_bytes == len(orphan_1_bytes) + len(orphan_2_bytes)

    # All pinned blobs remain intact; orphans are removed.
    assert (blobs_dir / shared_sha).exists()
    assert (blobs_dir / a_sha).exists()
    assert (blobs_dir / b_sha).exists()
    assert not (blobs_dir / orphan_1_sha).exists()
    assert not (blobs_dir / orphan_2_sha).exists()

    # Receipt written atomically with zero leftover temp files.
    assert receipt_file.is_file()
    persisted = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert persisted["receipt_sha384"] == receipt.receipt_sha384
    assert persisted["reclaimed_bytes"] == receipt.reclaimed_bytes
    temp_files = list(receipt_file.parent.glob("*.tmp"))
    assert temp_files == []


def test_dry_run_leaves_all_blobs_intact(tmp_path: Path) -> None:
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    live_bytes = b"live-blob"
    orphan_bytes = b"orphan-blob-data"
    live_sha = _write_blob(blobs_dir, live_bytes)
    orphan_sha = _write_blob(blobs_dir, orphan_bytes)
    lock = _write_lockfile(tmp_path / "lock.json", {"members": [{"sha384": live_sha}]})

    plan = plan_mirror_gc(blobs_dir, [lock], dry_run=True)
    assert isinstance(plan, MirrorGCPlan)
    assert plan.valid is True
    assert plan.dry_run is True
    assert plan.orphan_blobs == (orphan_sha,)
    assert plan.orphan_blob_count == 1
    assert plan.reclaimable_bytes == len(orphan_bytes)
    assert plan.live_bytes == len(live_bytes)

    receipt = compact_offline_mirror(blobs_dir, [lock], dry_run=True)
    assert receipt.ok is True
    assert receipt.dry_run is True
    assert receipt.aborted is False
    assert receipt.deleted_blobs == ()
    assert receipt.deleted_blob_count == 0
    assert receipt.reclaimed_bytes == 0
    assert receipt.post_gc_verified is True
    assert (blobs_dir / live_sha).exists()
    assert (blobs_dir / orphan_sha).exists()


def test_fails_closed_on_missing_pinned_blob(tmp_path: Path) -> None:
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    orphan_sha = _write_blob(blobs_dir, b"do-not-delete-me")
    missing_sha = hashlib.sha384(b"missing-blob").hexdigest()
    lock = _write_lockfile(tmp_path / "lock.json", {"blobs": [missing_sha]})
    receipt_file = tmp_path / "abort_receipt.json"

    receipt = compact_offline_mirror(blobs_dir, [lock], receipt_path=receipt_file)
    assert receipt.ok is False
    assert receipt.aborted is True
    assert receipt.post_gc_verified is False
    assert receipt.deleted_blobs == ()
    assert receipt.reclaimed_bytes == 0
    assert any("missing" in err for err in receipt.errors)
    assert (blobs_dir / orphan_sha).exists()
    assert receipt_file.is_file()
    assert list(tmp_path.glob("*.tmp")) == []


def test_fails_closed_on_corrupt_pinned_blob(tmp_path: Path) -> None:
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()

    live_sha = _write_blob(blobs_dir, b"expected-content")
    orphan_sha = _write_blob(blobs_dir, b"orphan-must-survive")
    # Corrupt the pinned blob in place.
    (blobs_dir / live_sha).write_bytes(b"tampered-content")

    lock = _write_lockfile(tmp_path / "lock.json", {"packs": [{"sha384": live_sha}]})
    receipt = compact_offline_mirror(blobs_dir, [lock])

    assert receipt.ok is False
    assert receipt.aborted is True
    assert receipt.post_gc_verified is False
    assert receipt.deleted_blobs == ()
    assert receipt.reclaimed_bytes == 0
    assert any("sha384 mismatch" in err for err in receipt.errors)
    assert (blobs_dir / orphan_sha).exists()


def test_airgap_mirror_bundle_reexports_gc_api(tmp_path: Path) -> None:
    assert bundle_mod.MirrorGCPlan is MirrorGCPlan
    assert bundle_mod.MirrorGCReceipt is MirrorGCReceipt
    assert bundle_mod.plan_mirror_gc is plan_mirror_gc
    assert bundle_mod.compact_offline_mirror is compact_offline_mirror

    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    live_sha = _write_blob(blobs_dir, b"bundle-live")
    orphan_sha = _write_blob(blobs_dir, b"bundle-orphan")

    receipt = bundle_mod.compact_offline_mirror(
        blobs_dir,
        [{"blobs": [live_sha]}],
    )
    assert receipt.ok is True
    assert receipt.deleted_blobs == (orphan_sha,)
    assert (blobs_dir / live_sha).exists()
    assert not (blobs_dir / orphan_sha).exists()
