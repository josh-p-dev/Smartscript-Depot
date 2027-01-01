"""Adversarial unit and integration tests for the RFC-6962-style SHA-384 revocation transparency log."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from smartscript_depot.security.revocation_transparency_log import (
    EMPTY_TREE_ROOT_SHA384,
    LEAF_PREFIX,
    NODE_PREFIX,
    SHA384_HEX_LEN,
    TRANSPARENCY_LOG_SCHEMA_VERSION,
    ConsistencyProof,
    ConsistencyProofError,
    InclusionProof,
    InclusionProofError,
    RevocationTransparencyLog,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    build_consistency_proof,
    build_inclusion_proof,
    canonical_revocation_leaf_bytes,
    compute_merkle_root,
    hash_leaf,
    hash_node,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from smartscript_depot.verification.certificate import (
    seal_proof_certificate,
    verify_certificate_revocation_transparency,
    verify_proof_certificate,
)


def _make_entry(idx: int, *, status: str = "revoked") -> dict[str, Any]:
    return {
        "event_id": f"krl-event-{idx:03d}",
        "key_id": f"key-{idx:03d}",
        "status": status,
        "seq": idx,
    }


def _flip_hex(digest: str) -> str:
    first = "0" if digest[0] != "0" else "1"
    return first + digest[1:]


def _seal_test_certificate(key: str) -> Any:
    manifest = {"manifest_id": "m-rtl-001", "nodes": []}
    effect_res = {"ok": True, "inferred_effects": ["read"], "declared_effects": ["read"]}
    taint_res = {"ok": True, "violations": [], "warnings": []}
    bounds_res = {
        "ok": True,
        "max_depth_bound": 2,
        "max_cost_usd_bound": 0.05,
        "max_s2_calls_bound": 1,
    }
    return seal_proof_certificate(
        manifest_id="m-rtl-001",
        manifest=manifest,
        effect_result=effect_res,
        taint_result=taint_res,
        bounds_result=bounds_res,
        key=key,
        issued_at_utc="2027-01-01T00:00:00Z",
    )


def test_schema_constants_and_domain_separation() -> None:
    assert TRANSPARENCY_LOG_SCHEMA_VERSION == "depot.security.revocation_transparency_log.v1"
    assert SHA384_HEX_LEN == 96
    assert LEAF_PREFIX == b"\x00"
    assert NODE_PREFIX == b"\x01"
    assert EMPTY_TREE_ROOT_SHA384 == hashlib.sha384(b"").hexdigest()
    assert compute_merkle_root([]) == EMPTY_TREE_ROOT_SHA384

    leaf_hash = hash_leaf(b"x")
    assert leaf_hash == hashlib.sha384(b"\x00x").hexdigest()
    assert compute_merkle_root([b"x"]) == leaf_hash

    left = hash_leaf(b"left")
    right = hash_leaf(b"right")
    node_hash = hash_node(left, right)
    assert node_hash == hashlib.sha384(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()
    assert hash_leaf(bytes.fromhex(left) + bytes.fromhex(right)) != node_hash
    assert leaf_hash != hash_node(leaf_hash, leaf_hash)


def test_valid_checkpoint_growth_and_inclusion_across_sizes() -> None:
    all_entries = [_make_entry(i) for i in range(15)]
    log = RevocationTransparencyLog(registry_id="krl-main")
    checkpoints: dict[int, TransparencyLogCheckpoint] = {0: log.checkpoint(timestamp_utc="2027-01-01T00:00:00Z")}

    for entry in all_entries:
        idx = log.append(entry)
        assert idx == log.tree_size - 1
        checkpoints[log.tree_size] = log.checkpoint(timestamp_utc=f"2027-01-01T00:00:{log.tree_size:02d}Z")

    # 0 -> N and N -> N
    for n in (0, 1, 2, 3, 4, 5, 7, 8, 12, 15):
        assert verify_consistency_proof(checkpoints[0], checkpoints[n], ())
        assert verify_consistency_proof(checkpoints[n], checkpoints[n], ())

    # Power-of-2 and non-power-of-2 old_size to larger sizes including N -> N+3
    old_sizes = (1, 2, 3, 4, 5, 6, 7, 8)
    for old_size in old_sizes:
        for new_size in (old_size + 1, old_size + 3, 12, 15):
            if new_size > 15:
                continue
            proof = build_consistency_proof(all_entries[:new_size], old_size, new_size)
            assert verify_consistency_proof(checkpoints[old_size], checkpoints[new_size], proof)
            cproof = log.consistency_proof(old_size, new_size)
            assert isinstance(cproof, ConsistencyProof)
            assert verify_consistency_proof(checkpoints[old_size], checkpoints[new_size], cproof.proof_path)

    # Verify inclusion for every leaf in the final tree
    final_cp = checkpoints[15]
    for idx, entry in enumerate(all_entries):
        inc = log.inclusion_proof(idx)
        assert isinstance(inc, InclusionProof)
        assert verify_inclusion_proof(entry, idx, final_cp.tree_size, inc.audit_path, final_cp)
        assert verify_inclusion_proof(
            canonical_revocation_leaf_bytes(entry),
            idx,
            final_cp.tree_size,
            inc.audit_path,
            final_cp.root_hash,
        )


def test_consistency_rejects_removed_or_mutated_earlier_leaf() -> None:
    entries = [_make_entry(i) for i in range(6)]
    old_log = RevocationTransparencyLog(registry_id="krl-main", leaves=entries[:4])
    old_cp = old_log.checkpoint()

    # Removed an earlier revocation leaf (un-revoking)
    removed_entries = entries[:1] + entries[2:]
    removed_log = RevocationTransparencyLog(registry_id="krl-main", leaves=removed_entries)
    removed_cp = removed_log.checkpoint()
    removed_proof = build_consistency_proof(removed_entries, 4, len(removed_entries))
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(old_cp, removed_cp, removed_proof)

    # Mutated an earlier revocation leaf
    mutated_entries = list(entries)
    mutated_entries[1] = _make_entry(1, status="active")
    mutated_log = RevocationTransparencyLog(registry_id="krl-main", leaves=mutated_entries)
    mutated_cp = mutated_log.checkpoint()
    mutated_proof = build_consistency_proof(mutated_entries, 4, len(mutated_entries))
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(old_cp, mutated_cp, mutated_proof)


def test_consistency_adversarial_failures() -> None:
    entries = [_make_entry(i) for i in range(7)]
    log = RevocationTransparencyLog(registry_id="krl-main", leaves=entries)
    cp0 = RevocationTransparencyLog(registry_id="krl-main").checkpoint()
    cp3 = RevocationTransparencyLog(registry_id="krl-main", leaves=entries[:3]).checkpoint()
    cp7 = log.checkpoint()
    valid_proof = build_consistency_proof(entries, 3, 7)

    # Shrinking tree
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp7, cp3, valid_proof)

    # Tampered proof hash
    tampered = (_flip_hex(valid_proof[0]), *valid_proof[1:])
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp3, cp7, tampered)

    # Truncated consistency proof
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp3, cp7, valid_proof[:-1])

    # Extra trailing consistency proof hash
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp3, cp7, (*valid_proof, EMPTY_TREE_ROOT_SHA384))

    # Non-empty proof for 0 -> N and N -> N
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp0, cp7, (EMPTY_TREE_ROOT_SHA384,))
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp7, cp7, (EMPTY_TREE_ROOT_SHA384,))

    # Malformed / uppercase / short hex
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp3, cp7, (valid_proof[0].upper(), *valid_proof[1:]))
    with pytest.raises(ConsistencyProofError):
        verify_consistency_proof(cp3, cp7, ("abcd", *valid_proof[1:]))

    # raise_on_error=False returns False
    assert verify_consistency_proof(cp3, cp7, tampered, raise_on_error=False) is False
    assert verify_consistency_proof(cp7, cp3, valid_proof, raise_on_error=False) is False


def test_inclusion_adversarial_failures() -> None:
    entries = [_make_entry(i) for i in range(6)]
    log = RevocationTransparencyLog(registry_id="krl-main", leaves=entries)
    cp = log.checkpoint()
    valid_path = build_inclusion_proof(entries, 2)

    # Tampered proof hash
    tampered = (_flip_hex(valid_path[0]), *valid_path[1:])
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size, tampered, cp)
    assert verify_inclusion_proof(entries[2], 2, cp.tree_size, tampered, cp, raise_on_error=False) is False

    # Wrong leaf bytes
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(_make_entry(999), 2, cp.tree_size, valid_path, cp)

    # Wrong leaf index
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 3, cp.tree_size, valid_path, cp)

    # Negative / out-of-range index
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], -1, cp.tree_size, valid_path, cp)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], cp.tree_size, cp.tree_size, valid_path, cp)

    # Wrong tree size (checkpoint size mismatch and RFC-9162 structural mismatch)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size + 1, valid_path, cp)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size + 3, valid_path, cp.root_hash)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size - 1, valid_path, cp)

    # Truncated / extra trailing audit path hash
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size, valid_path[:-1], cp)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size, (*valid_path, EMPTY_TREE_ROOT_SHA384), cp)

    # Malformed hex
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size, (valid_path[0].upper(), *valid_path[1:]), cp)

    # bool passed as index / tree_size
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], True, cp.tree_size, valid_path, cp)
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 0, True, valid_path, cp.root_hash)

    # str passed as audit_path
    with pytest.raises(InclusionProofError):
        verify_inclusion_proof(entries[2], 2, cp.tree_size, valid_path[0], cp)  # type: ignore[arg-type]


def test_checkpoint_roundtrip_and_validation() -> None:
    cp = TransparencyLogCheckpoint(
        tree_size=0,
        root_hash=EMPTY_TREE_ROOT_SHA384,
        registry_id="krl-main",
        timestamp_utc="2027-01-01T00:00:00Z",
        checkpoint_id="cp-0",
    )
    data = cp.to_dict()
    assert TransparencyLogCheckpoint.from_dict(data) == cp

    # size=0 with wrong root
    with pytest.raises(TransparencyLogError):
        TransparencyLogCheckpoint(tree_size=0, root_hash=_flip_hex(EMPTY_TREE_ROOT_SHA384))

    # bad hex
    with pytest.raises(TransparencyLogError):
        TransparencyLogCheckpoint(tree_size=1, root_hash="not-hex")

    # bool size
    with pytest.raises(TransparencyLogError):
        TransparencyLogCheckpoint(tree_size=True, root_hash=EMPTY_TREE_ROOT_SHA384)

    # negative size
    with pytest.raises(TransparencyLogError):
        TransparencyLogCheckpoint(tree_size=-1, root_hash=EMPTY_TREE_ROOT_SHA384)


def test_certificate_revocation_transparency_integration() -> None:
    key = "test-hmac-key-for-rtl-integration"
    cert = _seal_test_certificate(key)
    entries = [_make_entry(i) for i in range(6)]
    old_log = RevocationTransparencyLog(registry_id="krl-main", leaves=entries[:3])
    old_cp = old_log.checkpoint(timestamp_utc="2027-01-01T00:00:03Z")
    new_log = RevocationTransparencyLog(registry_id="krl-main", leaves=entries)
    new_cp = new_log.checkpoint(timestamp_utc="2027-01-01T00:00:06Z")
    cproof = new_log.consistency_proof(3, 6)
    inc = new_log.inclusion_proof(4)

    # Valid certificate + valid consistency & inclusion proofs
    assert verify_certificate_revocation_transparency(
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=cproof.proof_path,
        revocation_log_inclusion_leaf=entries[4],
        revocation_log_inclusion_index=4,
        revocation_log_inclusion_proof=inc.audit_path,
    )
    assert verify_proof_certificate(
        cert,
        key=key,
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=cproof.proof_path,
        revocation_log_inclusion_leaf=entries[4],
        revocation_log_inclusion_index=4,
        revocation_log_inclusion_proof=inc.audit_path,
    )

    # Tampered / rewritten KRL history
    assert not verify_proof_certificate(
        cert,
        key=key,
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=(_flip_hex(cproof.proof_path[0]), *cproof.proof_path[1:]),
    )

    # Invalid inclusion proof
    assert not verify_proof_certificate(
        cert,
        key=key,
        revocation_log_checkpoint=new_cp,
        revocation_log_inclusion_leaf=entries[4],
        revocation_log_inclusion_index=4,
        revocation_log_inclusion_proof=(_flip_hex(inc.audit_path[0]), *inc.audit_path[1:]),
    )

    # Missing paired argument
    assert not verify_proof_certificate(
        cert,
        key=key,
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
    )

    # Malformed checkpoint dict
    assert not verify_proof_certificate(
        cert,
        key=key,
        revocation_log_checkpoint={"tree_size": -1, "root_hash": "bad"},
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=cproof.proof_path,
    )
