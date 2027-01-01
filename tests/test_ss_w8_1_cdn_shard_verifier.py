"""Tests for SS-W8-1: Multi-region CDN index shard and SHA-384 Merkle range-proof verifier."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.feed.index_manifest import (
    build_depot_index_manifest,
    generate_manifest_shard_range_proof,
    verify_manifest_shard_range_proof,
)
from smartscript_depot.mirror.cdn_shard_verifier import (
    CDN_SHARD_PROOF_SCHEMA_VERSION,
    EMPTY_MERKLE_ROOT,
    CdnShardRangeProof,
    RangeProofNode,
    compute_shard_merkle_root,
    generate_cdn_shard_range_proof,
    verify_cdn_shard_range_proof,
)


def _make_mapping_entries(count: int) -> list[dict[str, Any]]:
    return [
        {
            "pack_id": f"pack-{idx:03d}",
            "version": f"1.0.{idx}",
            "trust_tier": "official",
            "capabilities": [f"cap-{idx % 3}"],
        }
        for idx in range(count)
    ]


def _flip_hex_char(digest: str) -> str:
    replacement = "0" if digest[0] != "0" else "1"
    return replacement + digest[1:]


# ---------------------------------------------------------------------------
# 1. Valid regional shard slices
# ---------------------------------------------------------------------------


def test_empty_sequence_returns_empty_merkle_root() -> None:
    assert compute_shard_merkle_root([]) == EMPTY_MERKLE_ROOT


@pytest.mark.parametrize("tree_size", [1, 2, 3, 5, 7, 9, 13, 17])
def test_valid_single_leading_trailing_middle_and_full_slices(tree_size: int) -> None:
    entries = _make_mapping_entries(tree_size)
    expected_root = compute_shard_merkle_root(entries)

    slices: set[tuple[int, int]] = {
        (0, 1),  # single-entry leading
        (tree_size - 1, tree_size),  # single-entry trailing
        (0, tree_size),  # full-range [0, n)
    }
    if tree_size >= 2:
        k = max(1, tree_size // 2)
        slices.add((0, k))  # leading [0, k)
        slices.add((tree_size - k, tree_size))  # trailing [n-k, n)
    if tree_size >= 3:
        slices.add((1, tree_size - 1))  # multi-entry middle
        mid = tree_size // 2
        slices.add((mid, mid + 1))  # single-entry middle

    for start_index, end_index in sorted(slices):
        proof = generate_cdn_shard_range_proof(entries, start_index, end_index)
        assert proof.schema_version == CDN_SHARD_PROOF_SCHEMA_VERSION
        assert proof.root_sha384 == expected_root
        assert proof.total_entries == tree_size
        assert proof.start_index == start_index
        assert proof.end_index == end_index

        shard_slice = entries[start_index:end_index]
        receipt = verify_cdn_shard_range_proof(
            expected_root,
            tree_size,
            start_index,
            shard_slice,
            proof,
            verified_at_utc="2027-01-01T00:00:00+00:00",
        )
        assert receipt.valid is True
        assert receipt.errors == ()
        assert receipt.computed_root_sha384 == expected_root
        assert receipt.expected_root_sha384 == expected_root
        assert receipt.verified_entry_count == len(shard_slice)
        assert receipt.start_index == start_index
        assert receipt.end_index == end_index


@pytest.mark.parametrize(
    "entries",
    [
        [f"entry-{idx}".encode() for idx in range(7)],
        [f"entry-str-{idx}" for idx in range(7)],
        _make_mapping_entries(7),
    ],
    ids=["bytes", "str", "mapping"],
)
def test_valid_entry_types_bytes_str_and_mapping(
    entries: list[bytes] | list[str] | list[dict[str, Any]],
) -> None:
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 5)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        entries[2:5],
        proof,
    )
    assert receipt.valid is True
    assert receipt.errors == ()
    assert receipt.computed_root_sha384 == expected_root


def test_proof_to_dict_round_trip_verification() -> None:
    entries = _make_mapping_entries(13)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 3, 9)

    proof_dict = proof.to_dict()
    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        3,
        entries[3:9],
        proof_dict,
    )
    assert receipt.valid is True
    assert receipt.errors == ()
    assert receipt.computed_root_sha384 == expected_root
    assert receipt.to_dict()["valid"] is True


# ---------------------------------------------------------------------------
# 2. Adversarial falsification
# ---------------------------------------------------------------------------


def test_adversarial_one_byte_tamper_inside_shard_entry() -> None:
    entries = [f"payload-{idx:02d}".encode() for idx in range(9)]
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 6)

    tampered_slice = list(entries[2:6])
    original = bytearray(tampered_slice[1])
    original[-1] ^= 0x01
    tampered_slice[1] = bytes(original)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        tampered_slice,
        proof,
    )
    assert receipt.valid is False
    assert "MERKLE_ROOT_MISMATCH" in receipt.errors
    assert receipt.verified_entry_count == 0


def test_adversarial_dropped_entry_causes_proof_range_mismatch() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 6)

    dropped_slice = entries[2:5]  # missing 1 entry
    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        dropped_slice,
        proof,
    )
    assert receipt.valid is False
    assert "PROOF_RANGE_MISMATCH" in receipt.errors


def test_adversarial_reordered_entries_cause_merkle_root_mismatch() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 6)

    reordered_slice = list(entries[2:6])
    reordered_slice[0], reordered_slice[1] = reordered_slice[1], reordered_slice[0]

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        reordered_slice,
        proof,
    )
    assert receipt.valid is False
    assert "MERKLE_ROOT_MISMATCH" in receipt.errors


@pytest.mark.parametrize(
    ("start_index", "slice_len"),
    [
        (-1, 2),
        (8, 2),  # end_index = 10 > 9
        (9, 1),  # end_index = 10 > 9
    ],
    ids=["negative_start", "end_exceeds_total", "start_at_total"],
)
def test_adversarial_out_of_bounds_range(start_index: int, slice_len: int) -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 0, 2)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        start_index,
        entries[:slice_len],
        proof,
    )
    assert receipt.valid is False
    assert "OUT_OF_BOUNDS_RANGE" in receipt.errors


def test_adversarial_corrupted_left_boundary_sibling_hash() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 3, 6)
    assert len(proof.left_boundary) >= 1

    corrupted_left = (
        replace(
            proof.left_boundary[0],
            hash_sha384=_flip_hex_char(proof.left_boundary[0].hash_sha384),
        ),
        *proof.left_boundary[1:],
    )
    bad_proof = replace(proof, left_boundary=corrupted_left)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        3,
        entries[3:6],
        bad_proof,
    )
    assert receipt.valid is False
    assert "MERKLE_ROOT_MISMATCH" in receipt.errors


def test_adversarial_corrupted_right_boundary_sibling_hash() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 5)
    assert len(proof.right_boundary) >= 1

    corrupted_right = (
        replace(
            proof.right_boundary[0],
            hash_sha384=_flip_hex_char(proof.right_boundary[0].hash_sha384),
        ),
        *proof.right_boundary[1:],
    )
    bad_proof = replace(proof, right_boundary=corrupted_right)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        entries[2:5],
        bad_proof,
    )
    assert receipt.valid is False
    assert "MERKLE_ROOT_MISMATCH" in receipt.errors


def test_adversarial_missing_left_boundary_node() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 3, 6)
    assert len(proof.left_boundary) >= 1

    bad_proof = replace(proof, left_boundary=proof.left_boundary[1:])
    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        3,
        entries[3:6],
        bad_proof,
    )
    assert receipt.valid is False
    assert any(err.startswith("MISSING_LEFT_BOUNDARY_NODE") for err in receipt.errors)


def test_adversarial_missing_right_boundary_node() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 5)
    assert len(proof.right_boundary) >= 1

    bad_proof = replace(proof, right_boundary=proof.right_boundary[1:])
    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        entries[2:5],
        bad_proof,
    )
    assert receipt.valid is False
    assert any(err.startswith("MISSING_RIGHT_BOUNDARY_NODE") for err in receipt.errors)


def test_adversarial_extra_unexpected_boundary_node() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 5)

    extra_node = RangeProofNode(
        level=99,
        index=0,
        side="right",
        hash_sha384="a" * 96,
    )
    bad_proof = replace(proof, right_boundary=(*proof.right_boundary, extra_node))

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        2,
        entries[2:5],
        bad_proof,
    )
    assert receipt.valid is False
    assert "UNEXPECTED_BOUNDARY_NODES" in receipt.errors


def test_adversarial_stale_mismatched_root_digest() -> None:
    entries = _make_mapping_entries(9)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 2, 5)
    stale_root = _flip_hex_char(expected_root)

    receipt = verify_cdn_shard_range_proof(
        stale_root,
        len(entries),
        2,
        entries[2:5],
        proof,
    )
    assert receipt.valid is False
    assert "PROOF_ROOT_MISMATCH" in receipt.errors


def test_adversarial_empty_shard_slice() -> None:
    entries = _make_mapping_entries(5)
    expected_root = compute_shard_merkle_root(entries)
    proof = generate_cdn_shard_range_proof(entries, 0, 2)

    receipt = verify_cdn_shard_range_proof(
        expected_root,
        len(entries),
        0,
        [],
        proof,
    )
    assert receipt.valid is False
    assert "EMPTY_SHARD_SLICE" in receipt.errors


@pytest.mark.parametrize(
    "bad_root",
    [
        "a" * 64,  # wrong length (SHA-256 instead of SHA-384)
        "g" * 96,  # non-hex characters
        "A" * 96,  # uppercase hex
    ],
    ids=["wrong_length", "non_hex", "uppercase"],
)
def test_adversarial_invalid_expected_root_format(bad_root: str) -> None:
    entries = _make_mapping_entries(5)
    proof = generate_cdn_shard_range_proof(entries, 1, 3)

    receipt = verify_cdn_shard_range_proof(
        bad_root,
        len(entries),
        1,
        entries[1:3],
        proof,
    )
    assert receipt.valid is False
    assert "INVALID_EXPECTED_ROOT_FORMAT" in receipt.errors


# ---------------------------------------------------------------------------
# 3. End-to-end integration with index_manifest.py
# ---------------------------------------------------------------------------


def test_index_manifest_shard_merkle_root_end_to_end(tmp_path: Path) -> None:
    for idx in range(7):
        pack_file = tmp_path / f"pack_{idx:02d}.smartscript.json"
        pack_doc = {
            "id": f"depot.pack.{idx:02d}",
            "version": f"1.{idx}.0",
            "schema_version": "smartscript.v1",
            "trust_tier": "official",
            "abilities": [f"ability.{idx}"],
        }
        pack_file.write_text(json.dumps(pack_doc, indent=2), encoding="utf-8")

    manifest = build_depot_index_manifest(
        tmp_path,
        depot_version="0.6.0",
        generated_utc="2027-01-01T00:00:00Z",
        include_shard_merkle_root=True,
    )
    assert "shard_merkle_root" in manifest
    shard_root = manifest["shard_merkle_root"]
    packs = manifest["packs"]
    assert len(packs) == 7

    proof: CdnShardRangeProof = generate_manifest_shard_range_proof(manifest, 2, 5)
    receipt = verify_manifest_shard_range_proof(
        shard_root,
        len(packs),
        2,
        packs[2:5],
        proof,
    )
    assert receipt.valid is True
    assert receipt.errors == ()
    assert receipt.computed_root_sha384 == shard_root

    tampered_shard = copy.deepcopy(packs[2:5])
    tampered_shard[1]["trust_tier"] = "untrusted"
    tampered_receipt = verify_manifest_shard_range_proof(
        shard_root,
        len(packs),
        2,
        tampered_shard,
        proof,
    )
    assert tampered_receipt.valid is False
    assert "MERKLE_ROOT_MISMATCH" in tampered_receipt.errors
