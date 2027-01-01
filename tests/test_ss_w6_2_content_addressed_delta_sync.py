"""Tests for content-addressed SHA-384 delta sync protocol (#165)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from smartscript_depot.feed.attestation import (
    build_bundle_attestation,
    compute_attestation_delta_sync_plan,
)
from smartscript_depot.feed.content_addressed_delta_sync import (
    DELTA_SYNC_SCHEMA_VERSION,
    BlobDigestMismatchError,
    DeltaSyncPlan,
    build_want_have_payload,
    commit_verified_blobs,
    compute_delta_sync_plan,
    validate_sha384_hex,
    verify_and_commit_blob,
)


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _synthetic_sha384(index: int, *, variant: int = 0) -> str:
    return f"{variant:016x}{index:080x}"


def test_delta_sync_10k_packs_performance_and_correctness() -> None:
    """Diffing two 10,000-pack SHA-384 maps with 5 changes completes in <25ms."""
    pack_count = 10_000
    changed_indices = (3, 42, 1337, 5000, 9999)

    local_map = {f"pack-{i:05d}": _synthetic_sha384(i, variant=1) for i in range(pack_count)}
    remote_map = dict(local_map)
    expected_fetch: list[str] = []
    expected_prune: list[str] = []

    for idx in changed_indices:
        key = f"pack-{idx:05d}"
        old_digest = local_map[key]
        new_digest = _synthetic_sha384(idx, variant=2)
        remote_map[key] = new_digest
        expected_fetch.append(new_digest)
        expected_prune.append(old_digest)

    t0 = time.perf_counter()
    plan = compute_delta_sync_plan(local_map, remote_map)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert isinstance(plan, DeltaSyncPlan)
    assert len(plan.to_fetch) == 5
    assert len(plan.to_prune) == 5
    assert plan.unchanged_count == 9_995
    assert plan.to_fetch == tuple(sorted(expected_fetch))
    assert plan.to_prune == tuple(sorted(expected_prune))
    assert plan.missing_digests == plan.to_fetch
    assert plan.obsolete_digests == plan.to_prune
    assert plan.to_dict() == {
        "to_fetch": list(plan.to_fetch),
        "to_prune": list(plan.to_prune),
        "unchanged_count": 9_995,
    }
    assert elapsed_ms < 25.0, f"10K delta sync took {elapsed_ms:.2f}ms (budget: <25ms)"


def test_delta_sync_obsolete_digests_and_set_inputs() -> None:
    """Removed digests appear deterministically in to_prune for set/iterable inputs."""
    d1 = _sha384(b"pack-alpha")
    d2 = _sha384(b"pack-beta")
    d3 = _sha384(b"pack-gamma")
    d4 = _sha384(b"pack-delta")

    plan = compute_delta_sync_plan({d1, d2, d3}, [d2, d4])
    assert plan.to_fetch == (d4,)
    assert plan.to_prune == tuple(sorted((d1, d3)))
    assert plan.unchanged_count == 1

    payload = build_want_have_payload({d1, d2, d3}, [d2, d4])
    assert payload == {
        "schema_version": DELTA_SYNC_SCHEMA_VERSION,
        "want": [d4],
        "prune": sorted((d1, d3)),
        "unchanged_count": 1,
    }


def test_validate_sha384_hex_rejects_invalid_inputs() -> None:
    """Invalid SHA-384 hex strings fail closed with ValueError."""
    valid = _sha384(b"valid")
    assert validate_sha384_hex(valid) == valid

    for bad in ("", "abc", valid.upper(), valid[:-1], f"{valid}0", "z" * 96):
        with pytest.raises(ValueError, match="96-character lowercase hex"):
            validate_sha384_hex(bad)

    with pytest.raises(ValueError, match="expected a mapping or iterable"):
        compute_delta_sync_plan(valid, [valid])  # type: ignore[arg-type]


def test_verify_and_commit_blob_adversarial_1_byte_corruption(tmp_path: Path) -> None:
    """1-byte corruption raises BlobDigestMismatchError and leaves destination untouched."""
    original = b"smartscript-depot-content-addressed-payload-v1"
    expected_digest = _sha384(original)
    corrupted = bytearray(original)
    corrupted[len(corrupted) // 2] ^= 0x01
    corrupted_bytes = bytes(corrupted)

    # Case 1: non-existent destination remains non-existent with zero temp files
    new_dest = tmp_path / "new_blob.bin"
    with pytest.raises(BlobDigestMismatchError, match="SHA-384 digest mismatch"):
        verify_and_commit_blob(new_dest, corrupted_bytes, expected_digest)
    assert not new_dest.exists()
    assert list(tmp_path.iterdir()) == []

    # Case 2: existing valid destination retains exact original bytes
    existing_dest = tmp_path / "existing_blob.bin"
    existing_dest.write_bytes(original)
    with pytest.raises(BlobDigestMismatchError, match="SHA-384 digest mismatch"):
        verify_and_commit_blob(existing_dest, corrupted_bytes, expected_digest)
    assert existing_dest.read_bytes() == original
    assert [p.name for p in tmp_path.iterdir()] == ["existing_blob.bin"]


def test_verify_and_commit_blob_valid_atomic_commit(tmp_path: Path) -> None:
    """Valid SHA-384 blob commits atomically and matches exact bytes."""
    payload = b"deterministic-mirror-pack-bytes"
    digest = _sha384(payload)
    dest = tmp_path / "blobs" / digest

    committed_digest = verify_and_commit_blob(dest, payload, digest)
    assert committed_digest == digest
    assert dest.read_bytes() == payload
    assert [p.name for p in dest.parent.iterdir()] == [digest]


def test_commit_verified_blobs_batch_and_fail_closed(tmp_path: Path) -> None:
    """Batch commit writes all valid blobs and aborts cleanly on any corrupted blob."""
    p1 = b"blob-one"
    p2 = b"blob-two"
    d1 = _sha384(p1)
    d2 = _sha384(p2)

    committed = commit_verified_blobs(tmp_path / "store", {d2: p2, d1: p1})
    assert [p.name for p in committed] == sorted((d1, d2))
    assert (tmp_path / "store" / d1).read_bytes() == p1
    assert (tmp_path / "store" / d2).read_bytes() == p2

    corrupted_store = tmp_path / "corrupted_store"
    with pytest.raises(BlobDigestMismatchError):
        commit_verified_blobs(corrupted_store, {d1: p1, d2: b"tampered"})
    assert list(corrupted_store.iterdir()) == []


def test_attestation_delta_sync_wiring() -> None:
    """attestation.py delegates cleanly to content_addressed_delta_sync and fails closed."""
    manifest = {
        "schema_version": "index.v1",
        "packs": [
            {"pack_id": "alpha", "sha256": hashlib.sha256(b"alpha").hexdigest()},
            {"pack_id": "beta", "sha256": hashlib.sha256(b"beta").hexdigest()},
        ],
    }
    local_att = build_bundle_attestation(manifest)
    remote_att = build_bundle_attestation(manifest)

    d_alpha = _sha384(b"alpha-v1")
    d_beta_v1 = _sha384(b"beta-v1")
    d_beta_v2 = _sha384(b"beta-v2")

    plan = compute_attestation_delta_sync_plan(
        local_att,
        remote_att,
        local_sha384_digests={"alpha": d_alpha, "beta": d_beta_v1},
        remote_sha384_digests={"alpha": d_alpha, "beta": d_beta_v2},
    )
    assert plan.to_fetch == (d_beta_v2,)
    assert plan.to_prune == (d_beta_v1,)
    assert plan.unchanged_count == 1

    # Fail-closed when SHA-384 digests are missing or invalid
    with pytest.raises(ValueError, match="96-character lowercase hex"):
        compute_attestation_delta_sync_plan(local_att, remote_att)

    with pytest.raises(ValueError, match="invalid SHA-384 digest"):
        compute_attestation_delta_sync_plan(
            local_att,
            remote_att,
            local_sha384_digests={"alpha": "not-a-sha384"},
            remote_sha384_digests={"alpha": d_alpha},
        )
