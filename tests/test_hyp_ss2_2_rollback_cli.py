"""Real behavioral tests for the live pack version rollback CLI (HYP-SS2-2 #418)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.rollback_cli import (
    PATH_TRAVERSAL,
    SNAPSHOT_NOT_FOUND,
    main,
)
from smartscript_depot.registry.pack_rollback_manager import (
    LOCKFILE_SCHEMA_VERSION,
    PACK_BLOB_MISSING,
    PACK_DIGEST_MISMATCH,
    SNAPSHOT_DIGEST_MISMATCH,
    SNAPSHOT_MALFORMED,
    capture_rollback_snapshot,
    persist_rollback_snapshot,
)


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_lockfile(packs: dict[str, bytes], *, version: str = "1.0.0") -> dict[str, Any]:
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            pack_id: {"version": version, "sha384": _sha384(blob)}
            for pack_id, blob in sorted(packs.items())
        },
    }


def _populate_blob_store(blob_dir: Path, packs: dict[str, bytes]) -> Path:
    blob_dir.mkdir(parents=True, exist_ok=True)
    for pack_id, content in packs.items():
        (blob_dir / f"{pack_id}.pack").write_bytes(content)
    return blob_dir


def test_list_reports_valid_and_tampered_snapshots_deterministically(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """List reports verified snapshots and tampered/malformed snapshots in deterministic order."""
    snaps_dir = tmp_path / "snapshots"
    snaps_dir.mkdir()
    packs_a = {"alpha": b"alpha-v1"}
    packs_b = {"beta": b"beta-v2"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", {**packs_a, **packs_b})

    snap_old = capture_rollback_snapshot(
        _make_lockfile(packs_a),
        snapshot_id="snap-a-old",
        created_at="2027-01-01T10:00:00+00:00",
    )
    snap_new = capture_rollback_snapshot(
        _make_lockfile(packs_b),
        snapshot_id="snap-b-new",
        created_at="2027-01-01T12:00:00+00:00",
    )
    persist_rollback_snapshot(snap_old, snaps_dir / "old.json")
    persist_rollback_snapshot(snap_new, snaps_dir / "new.json")

    tampered = snap_old.to_dict()
    tampered["snapshot_id"] = "snap-tampered"
    tampered["created_at"] = "2027-01-01T11:00:00+00:00"
    (snaps_dir / "tampered.json").write_text(json.dumps(tampered), encoding="utf-8")

    (snaps_dir / "broken.json").write_text("{not valid json", encoding="utf-8")

    rc_json = main(["list", "--snapshots-dir", str(snaps_dir), "--blob-store", str(blob_dir), "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 4
    assert payload["verified_count"] == 2
    assert payload["failed_count"] == 2

    rows = payload["snapshots"]
    assert [r["snapshot_id"] for r in rows] == ["snap-b-new", "snap-tampered", "snap-a-old", None]
    assert rows[0]["verified"] is True
    assert rows[0]["error_code"] is None
    assert rows[0]["pack_ids"] == ["beta"]
    assert rows[1]["verified"] is False
    assert rows[1]["error_code"] == SNAPSHOT_DIGEST_MISMATCH
    assert rows[2]["verified"] is True
    assert rows[2]["pack_ids"] == ["alpha"]
    assert rows[3]["verified"] is False
    assert rows[3]["error_code"] == SNAPSHOT_MALFORMED

    rc_text = main(["list", str(snaps_dir)])
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "VERIFIED" in text_out
    assert "SNAPSHOT_DIGEST_MISMATCH" in text_out
    assert "SNAPSHOT_MALFORMED" in text_out


def test_restore_dry_run_verifies_without_mutating_lockfile(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Dry-run restore verifies snapshot and blobs without modifying lockfile or temps."""
    packs = {"pack-one": b"pack-one-v1"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", packs)
    snap = capture_rollback_snapshot(_make_lockfile(packs), snapshot_id="snap-dry")
    snap_path = persist_rollback_snapshot(snap, tmp_path / "snaps" / "snap.json")

    active_lock = tmp_path / "depot.lock.json"
    sentinel = b'{"sentinel":"must-stay-untouched"}'
    active_lock.write_bytes(sentinel)
    stray_tmp = tmp_path / ".rollback-lock-leftover.tmp"
    stray_tmp.write_bytes(b"partial")

    rc = main(
        [
            "restore",
            "--snapshot",
            str(snap_path),
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["ok"] is True
    assert receipt["dry_run"] is True
    assert receipt["rolled_back"] is False
    assert receipt["verified_pack_ids"] == ["pack-one"]
    assert active_lock.read_bytes() == sentinel
    assert stray_tmp.is_file() is True


def test_restore_live_swaps_lockfile_and_cleans_stray_temps(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Live restore atomically swaps lockfile and cleans stray temp files by default."""
    packs = {"pack-alpha": b"alpha-v1-bytes", "pack-beta": b"beta-v1-bytes"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", packs)
    lock_data = _make_lockfile(packs)
    snap = capture_rollback_snapshot(lock_data, snapshot_id="snap-live")
    snap_path = persist_rollback_snapshot(snap, tmp_path / "snaps" / "live.json")

    active_lock = tmp_path / "depot.lock.json"
    active_lock.write_bytes(b'{"broken":')
    stray = tmp_path / ".rollback-lock-crash.tmp"
    stray.write_bytes(b"partial")

    rc = main(
        [
            "restore",
            "--snapshot",
            str(snap_path),
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["ok"] is True
    assert receipt["rolled_back"] is True
    assert receipt["snapshot_id"] == "snap-live"
    assert receipt["verified_pack_ids"] == ["pack-alpha", "pack-beta"]
    assert json.loads(active_lock.read_text(encoding="utf-8")) == lock_data
    assert stray.exists() is False


def test_restore_by_snapshot_id_and_latest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Restore supports selecting snapshots by --snapshot-id and --latest."""
    snaps_dir = tmp_path / "snaps"
    snaps_dir.mkdir()
    packs_v1 = {"core": b"core-v1"}
    packs_v2 = {"core": b"core-v2"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", {"core": b"core-v1"})

    snap_v1 = capture_rollback_snapshot(
        _make_lockfile(packs_v1, version="1.0.0"),
        snapshot_id="snap-v1",
        created_at="2027-01-01T08:00:00+00:00",
    )
    snap_v2 = capture_rollback_snapshot(
        _make_lockfile(packs_v2, version="2.0.0"),
        snapshot_id="snap-v2",
        created_at="2027-01-01T09:00:00+00:00",
    )
    persist_rollback_snapshot(snap_v1, snaps_dir / "v1.json")
    persist_rollback_snapshot(snap_v2, snaps_dir / "v2.json")

    active_lock = tmp_path / "depot.lock.json"
    active_lock.write_bytes(b'{"initial": true}')

    # Select v1 by explicit --snapshot-id
    rc_id = main(
        [
            "restore",
            "--snapshots-dir",
            str(snaps_dir),
            "--snapshot-id",
            "snap-v1",
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc_id == 0
    receipt_id = json.loads(capsys.readouterr().out)
    assert receipt_id["snapshot_id"] == "snap-v1"
    assert json.loads(active_lock.read_text(encoding="utf-8"))["entries"]["core"]["version"] == "1.0.0"

    # Update blob store to v2 and restore via --latest
    (blob_dir / "core.pack").write_bytes(packs_v2["core"])
    rc_latest = main(
        [
            "restore",
            "--snapshots-dir",
            str(snaps_dir),
            "--latest",
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--no-cleanup-temps",
        ]
    )
    assert rc_latest == 0
    assert "ROLLBACK COMPLETE" in capsys.readouterr().out
    assert json.loads(active_lock.read_text(encoding="utf-8"))["entries"]["core"]["version"] == "2.0.0"

    # Unknown snapshot ID fails closed
    rc_missing = main(
        [
            "restore",
            "--snapshots-dir",
            str(snaps_dir),
            "--snapshot-id",
            "does-not-exist",
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc_missing != 0
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert err["error_code"] == SNAPSHOT_NOT_FOUND


def test_restore_fail_closed_on_tampered_snapshot_missing_and_tampered_blob(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Tampered snapshot, missing blob, and tampered blob all fail closed with untouched lockfile."""
    packs = {"pack-sec": b"authentic-bytes"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", packs)
    snap = capture_rollback_snapshot(_make_lockfile(packs), snapshot_id="snap-sec")
    snap_path = persist_rollback_snapshot(snap, tmp_path / "snaps" / "valid.json")

    active_lock = tmp_path / "depot.lock.json"
    sentinel = b'{"sentinel":"keep-me"}'
    active_lock.write_bytes(sentinel)

    # 1. Tampered snapshot digest
    bad_snap = snap.to_dict()
    bad_snap["snapshot_digest"] = "0" * 96
    bad_snap_path = tmp_path / "snaps" / "bad.json"
    bad_snap_path.write_text(json.dumps(bad_snap), encoding="utf-8")

    rc_tamper_snap = main(
        [
            "restore",
            "--snapshot",
            str(bad_snap_path),
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc_tamper_snap != 0
    err_snap = json.loads(capsys.readouterr().err)
    assert err_snap["error_code"] == SNAPSHOT_DIGEST_MISMATCH
    assert active_lock.read_bytes() == sentinel

    # 2. Missing pack blob
    empty_blobs = tmp_path / "empty_blobs"
    empty_blobs.mkdir()
    rc_missing = main(
        [
            "restore",
            "--snapshot",
            str(snap_path),
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(empty_blobs),
            "--json",
        ]
    )
    assert rc_missing != 0
    err_missing = json.loads(capsys.readouterr().err)
    assert err_missing["error_code"] == PACK_BLOB_MISSING
    assert active_lock.read_bytes() == sentinel

    # 3. Tampered pack blob
    (blob_dir / "pack-sec.pack").write_bytes(b"corrupted-bytes")
    rc_tamper_blob = main(
        [
            "restore",
            "--snapshot",
            str(snap_path),
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc_tamper_blob != 0
    err_blob = json.loads(capsys.readouterr().err)
    assert err_blob["error_code"] == PACK_DIGEST_MISMATCH
    assert active_lock.read_bytes() == sentinel


def test_capture_list_restore_round_trip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Full capture -> list -> restore round-trip restores exact lockfile bytes."""
    packs = {"widget": b"widget-v1-blob"}
    blob_dir = _populate_blob_store(tmp_path / "blobs", packs)
    lock_data = _make_lockfile(packs)
    active_lock = tmp_path / "depot.lock.json"
    active_lock.write_text(json.dumps(lock_data), encoding="utf-8")
    snaps_dir = tmp_path / "snapshots"

    rc_cap = main(
        [
            "capture",
            "--lockfile",
            str(active_lock),
            "--snapshots-dir",
            str(snaps_dir),
            "--snapshot-id",
            "snap-roundtrip",
            "--json",
        ]
    )
    assert rc_cap == 0
    cap_res = json.loads(capsys.readouterr().out)
    assert cap_res["ok"] is True
    assert cap_res["snapshot_id"] == "snap-roundtrip"
    assert len(cap_res["snapshot_digest"]) == 96

    # Corrupt active lockfile
    active_lock.write_bytes(b"{corrupt")

    rc_list = main(["list", "--snapshots-dir", str(snaps_dir), "--blob-store", str(blob_dir), "--json"])
    assert rc_list == 0
    list_res = json.loads(capsys.readouterr().out)
    assert list_res["verified_count"] == 1
    assert list_res["snapshots"][0]["snapshot_id"] == "snap-roundtrip"

    rc_res = main(
        [
            "restore",
            "--snapshots-dir",
            str(snaps_dir),
            "--latest",
            "--lockfile",
            str(active_lock),
            "--blob-store",
            str(blob_dir),
            "--json",
        ]
    )
    assert rc_res == 0
    res_payload = json.loads(capsys.readouterr().out)
    assert res_payload["rolled_back"] is True
    assert json.loads(active_lock.read_text(encoding="utf-8")) == lock_data


def test_path_traversal_rejected_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Path traversal segments are rejected fail closed."""
    rc = main(["list", "--snapshots-dir", str(tmp_path / ".." / "escape"), "--json"])
    assert rc != 0
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert err["error_code"] == PATH_TRAVERSAL
