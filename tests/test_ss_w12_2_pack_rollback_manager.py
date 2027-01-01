"""Behavioral and adversarial tests for SS-W12-2 pack rollback manager."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.registry.pack_rollback_manager import (
    LOCKFILE_SCHEMA_VERSION,
    PACK_BLOB_MISSING,
    PACK_DIGEST_MISMATCH,
    ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
    SNAPSHOT_DIGEST_MISMATCH,
    SNAPSHOT_MALFORMED,
    RollbackSnapshot,
    capture_rollback_snapshot,
    compute_snapshot_digest,
    execute_deterministic_rollback,
    verify_rollback_snapshot,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_SCHEMA_VERSION,
    LOCKFILE_MALFORMED,
    capture_verified_rollback_snapshot,
    verify_krl_and_lockfile,
    verify_rollback_snapshot_integrity,
)


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_lockfile(packs: dict[str, bytes]) -> dict[str, Any]:
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            pack_id: {
                "version": "1.0.0",
                "sha384": _sha384(blob),
            }
            for pack_id, blob in packs.items()
        },
    }


def test_deterministic_rollback_restores_prior_pins_with_dir_blob_store(
    tmp_path: Path,
) -> None:
    """Capture snapshot -> upgrade lockfile -> rollback restores exact SHA-384 pins."""
    pack_a_v1 = b"pack-alpha-v1-payload"
    pack_b_v1 = b"pack-beta-v1-payload"
    v1_blobs = {"pack-alpha": pack_a_v1, "pack-beta": pack_b_v1}
    v1_lockfile = _make_lockfile(v1_blobs)

    active_lockfile = tmp_path / "depot.lock.json"
    active_lockfile.write_text(
        json.dumps(v1_lockfile, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )

    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    (blob_dir / "pack-alpha.pack").write_bytes(pack_a_v1)
    (blob_dir / "pack-beta.pack").write_bytes(pack_b_v1)

    snapshot = capture_rollback_snapshot(
        active_lockfile,
        snapshot_id="snap-v1",
        created_at="2027-01-01T00:00:00+00:00",
    )
    assert snapshot.schema_version == ROLLBACK_SNAPSHOT_SCHEMA_VERSION
    assert snapshot.pinned_digests_dict() == {
        "pack-alpha": _sha384(pack_a_v1),
        "pack-beta": _sha384(pack_b_v1),
    }

    # Mutate active lockfile to upgraded v2
    v2_lockfile = _make_lockfile(
        {"pack-alpha": b"pack-alpha-v2-payload", "pack-beta": b"pack-beta-v2-payload"}
    )
    active_lockfile.write_text(json.dumps(v2_lockfile), encoding="utf-8")

    receipt = execute_deterministic_rollback(snapshot, active_lockfile, blob_dir)
    assert receipt.rolled_back is True
    assert receipt.error_code is None
    assert receipt.snapshot_id == "snap-v1"
    assert receipt.verified_pack_ids == ("pack-alpha", "pack-beta")

    restored = json.loads(active_lockfile.read_text(encoding="utf-8"))
    assert restored == v1_lockfile

    # Atomic swap must leave zero temp files in parent directory
    leftover_tmps = list(tmp_path.glob(".rollback-lock-*.tmp"))
    assert leftover_tmps == []


def test_deterministic_rollback_with_mapping_blob_store(tmp_path: Path) -> None:
    """Rollback works with an in-memory Mapping[str, bytes] blob store."""
    blobs = {"pack-core": b"core-v1-bytes"}
    v1_lockfile = _make_lockfile(blobs)
    active_lockfile = tmp_path / "depot.lock.json"
    active_lockfile.write_text(json.dumps({"schema_version": "mutated"}), encoding="utf-8")

    snapshot = capture_rollback_snapshot(v1_lockfile, snapshot_id="snap-map")
    receipt = execute_deterministic_rollback(snapshot, active_lockfile, blobs)
    assert receipt.rolled_back is True
    assert json.loads(active_lockfile.read_text(encoding="utf-8")) == v1_lockfile


def test_adversarial_tampered_snapshot_digest_fails_closed(tmp_path: Path) -> None:
    """Tampered snapshot_digest is rejected and active lockfile stays untouched."""
    blobs = {"pack-a": b"payload-a"}
    v1_lockfile = _make_lockfile(blobs)
    snapshot = capture_rollback_snapshot(v1_lockfile, snapshot_id="snap-tamper-digest")

    active_lockfile = tmp_path / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched"}'
    active_lockfile.write_bytes(sentinel_bytes)

    tampered = snapshot.to_dict()
    tampered["snapshot_digest"] = "0" * 96

    receipt = execute_deterministic_rollback(tampered, active_lockfile, blobs)
    assert receipt.rolled_back is False
    assert receipt.error_code == SNAPSHOT_DIGEST_MISMATCH
    assert active_lockfile.read_bytes() == sentinel_bytes


def test_adversarial_tampered_lockfile_data_fails_closed(tmp_path: Path) -> None:
    """Tampering with lockfile_data without updating digest fails closed."""
    blobs = {"pack-a": b"payload-a"}
    v1_lockfile = _make_lockfile(blobs)
    snapshot = capture_rollback_snapshot(v1_lockfile, snapshot_id="snap-tamper-data")

    active_lockfile = tmp_path / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched"}'
    active_lockfile.write_bytes(sentinel_bytes)

    tampered = snapshot.to_dict()
    tampered["lockfile_data"]["entries"]["pack-a"]["version"] = "9.9.9-evil"

    receipt = execute_deterministic_rollback(tampered, active_lockfile, blobs)
    assert receipt.rolled_back is False
    assert receipt.error_code == SNAPSHOT_DIGEST_MISMATCH
    assert active_lockfile.read_bytes() == sentinel_bytes


def test_adversarial_tampered_pack_blob_fails_closed(tmp_path: Path) -> None:
    """Corrupted pack blob bytes fail closed with PACK_DIGEST_MISMATCH."""
    blobs = {"pack-a": b"good-payload-a"}
    v1_lockfile = _make_lockfile(blobs)
    snapshot = capture_rollback_snapshot(v1_lockfile, snapshot_id="snap-bad-blob")

    active_lockfile = tmp_path / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched"}'
    active_lockfile.write_bytes(sentinel_bytes)

    corrupted_store = {"pack-a": b"evil-payload-a"}
    receipt = execute_deterministic_rollback(snapshot, active_lockfile, corrupted_store)
    assert receipt.rolled_back is False
    assert receipt.error_code == PACK_DIGEST_MISMATCH
    assert active_lockfile.read_bytes() == sentinel_bytes


def test_adversarial_missing_pack_blob_fails_closed(tmp_path: Path) -> None:
    """Missing pinned pack blob fails closed with PACK_BLOB_MISSING."""
    blobs = {"pack-a": b"payload-a", "pack-b": b"payload-b"}
    v1_lockfile = _make_lockfile(blobs)
    snapshot = capture_rollback_snapshot(v1_lockfile, snapshot_id="snap-missing-blob")

    active_lockfile = tmp_path / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched"}'
    active_lockfile.write_bytes(sentinel_bytes)

    incomplete_store = {"pack-a": b"payload-a"}
    receipt = execute_deterministic_rollback(snapshot, active_lockfile, incomplete_store)
    assert receipt.rolled_back is False
    assert receipt.error_code == PACK_BLOB_MISSING
    assert active_lockfile.read_bytes() == sentinel_bytes


def test_malformed_snapshot_and_lockfile_rejected() -> None:
    """Malformed snapshots and lockfiles fail closed."""
    with pytest.raises(ValueError, match="schema_version"):
        capture_rollback_snapshot({"schema_version": "bad", "entries": {}})

    ok, err_code, _reason, ids = verify_rollback_snapshot({"schema_version": "bad"})
    assert ok is False
    assert err_code == SNAPSHOT_MALFORMED
    assert ids == ()

    # Verify compute_snapshot_digest determinism
    blobs = {"pack-x": b"x"}
    lf = _make_lockfile(blobs)
    snap = capture_rollback_snapshot(lf, snapshot_id="s1", created_at="2027-01-01T00:00:00Z")
    recomputed = compute_snapshot_digest(
        snap.schema_version,
        snap.snapshot_id,
        snap.created_at,
        snap.lockfile_data,
        snap.pinned_digests,
    )
    assert recomputed == snap.snapshot_digest
    assert RollbackSnapshot.from_dict(snap.to_dict()) == snap


def test_krl_lockfile_verifier_integration() -> None:
    """Integration with capture_verified_rollback_snapshot, verify_rollback_snapshot_integrity, and verify_krl_and_lockfile."""
    blobs = {"pack-sec": b"secure-pack-bytes"}
    lockfile = _make_lockfile(blobs)
    krl = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": ["key-revoked-01"],
    }

    # Valid KRL + capture
    res, snap = capture_verified_rollback_snapshot(
        lockfile,
        krl=krl,
        key_id="key-good-01",
        snapshot_id="snap-krl-ok",
    )
    assert res.valid is True
    assert res.key_id == "key-good-01"
    assert res.verified_digests == ("sha384",)
    assert snap is not None

    # Revoked KRL fails closed on capture
    rev_res, rev_snap = capture_verified_rollback_snapshot(
        lockfile,
        krl=krl,
        key_id="key-revoked-01",
    )
    assert rev_res.valid is False
    assert rev_res.error_code == KEY_REVOKED
    assert rev_snap is None

    # Malformed lockfile fails closed on capture
    bad_res, bad_snap = capture_verified_rollback_snapshot({"schema_version": "bad"})
    assert bad_res.valid is False
    assert bad_res.error_code == LOCKFILE_MALFORMED
    assert bad_snap is None

    # Valid integrity check
    int_ok = verify_rollback_snapshot_integrity(
        snap,
        blob_store=blobs,
        krl=krl,
        key_id="key-good-01",
    )
    assert int_ok.valid is True
    assert int_ok.verified_digests == ("sha384",)

    # Tampered snapshot integrity check
    tampered = snap.to_dict()
    tampered["snapshot_digest"] = "f" * 96
    int_bad = verify_rollback_snapshot_integrity(tampered, blob_store=blobs)
    assert int_bad.valid is False
    assert int_bad.error_code == SNAPSHOT_DIGEST_MISMATCH

    # Revoked KRL integrity check
    int_rev = verify_rollback_snapshot_integrity(
        snap,
        blob_store=blobs,
        krl=krl,
        key_id="key-revoked-01",
    )
    assert int_rev.valid is False
    assert int_rev.error_code == KEY_REVOKED

    # Existing verify_krl_and_lockfile still works seamlessly
    existing_res = verify_krl_and_lockfile(
        pack_id="pack-sec",
        krl=krl,
        key_id="key-good-01",
        lockfile=lockfile,
        payload_bytes=blobs["pack-sec"],
    )
    assert existing_res.valid is True
    assert existing_res.verified_digests == ("sha384",)
