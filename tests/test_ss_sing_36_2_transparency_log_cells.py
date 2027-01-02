"""Behavioral and adversarial tests for SS-SING-36-2 (#585): transparency log cell decomposition."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.security import revocation_transparency_log as facade
from smartscript_depot.security._transparency_log_cells import checkpoint_io, merkle_proofs, models
from smartscript_depot.security.revocation_transparency_log import (
    CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
    EMPTY_TREE_ROOT_SHA384,
    LEAF_PREFIX,
    NODE_PREFIX,
    SHA384_HEX_LEN,
    TRANSPARENCY_LOG_SCHEMA_VERSION,
    CheckpointIntegrityError,
    ConsistencyProofError,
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
    load_checkpoint_from_disk,
    save_checkpoint_to_disk,
    verify_consistency_proof,
    verify_inclusion_proof,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FACADE_PATH = _REPO_ROOT / "src" / "smartscript_depot" / "security" / "revocation_transparency_log.py"
_CELLS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "security" / "_transparency_log_cells"
_INVENTED_CAP_RE = re.compile(r"\b(HARD_CAP_\w+|MAX_WORKERS|MAX_TABS|clamp_\w+_concurrency)\b")
_STDLIB_MODULES = sys.stdlib_module_names


def _make_entry(idx: int, *, status: str = "revoked") -> dict[str, Any]:
    return {
        "event_id": f"ev-{idx:03d}",
        "key_id": f"key-{idx:03d}",
        "status": status,
        "seq": idx,
    }


def _flip_hex(digest: str) -> str:
    return ("0" if digest[0] != "0" else "1") + digest[1:]


def test_facade_loc_ceiling_cell_layout_and_stdlib_purity() -> None:
    """Facade stays <= 450 LOC and all cells are pure stdlib with zero fractalpus/invented caps."""
    loc = len(_FACADE_PATH.read_text(encoding="utf-8").splitlines())
    assert loc <= 450, f"revocation_transparency_log.py exceeded 450 LOC ceiling: {loc}"

    expected_cells = ("__init__.py", "models.py", "merkle_proofs.py", "checkpoint_io.py")
    for name in expected_cells:
        assert (_CELLS_DIR / name).is_file(), f"Missing cell file: {name}"

    assert facade.TransparencyLogError is models.TransparencyLogError
    assert facade.InclusionProofError is models.InclusionProofError
    assert facade.ConsistencyProofError is models.ConsistencyProofError
    assert facade.CheckpointIntegrityError is models.CheckpointIntegrityError
    assert facade.SplitViewDetectedError is models.SplitViewDetectedError
    assert facade.TransparencyLogCheckpoint is models.TransparencyLogCheckpoint
    assert facade.InclusionProof is models.InclusionProof
    assert facade.ConsistencyProof is models.ConsistencyProof
    assert facade.WitnessVerificationResult is models.WitnessVerificationResult

    assert facade.canonical_revocation_leaf_bytes is merkle_proofs.canonical_revocation_leaf_bytes
    assert facade.hash_leaf is merkle_proofs.hash_leaf
    assert facade.hash_node is merkle_proofs.hash_node
    assert facade.compute_merkle_root is merkle_proofs.compute_merkle_root
    assert facade.build_inclusion_proof is merkle_proofs.build_inclusion_proof
    assert facade.build_consistency_proof is merkle_proofs.build_consistency_proof
    assert facade.verify_inclusion_proof is merkle_proofs.verify_inclusion_proof
    assert facade.verify_consistency_proof is merkle_proofs.verify_consistency_proof

    assert facade.save_checkpoint_to_disk is checkpoint_io.save_checkpoint_to_disk
    assert facade.load_checkpoint_from_disk is checkpoint_io.load_checkpoint_from_disk

    for sym in facade.__all__:
        assert hasattr(facade, sym), f"Missing facade export: {sym}"
        assert getattr(facade, sym) is not None, f"Facade export is None: {sym}"

    for py_file in [_FACADE_PATH, *sorted(_CELLS_DIR.glob("*.py"))]:
        source = py_file.read_text(encoding="utf-8")
        assert "fractalpus" not in source.lower(), f"Forbidden coupling in {py_file.name}"
        assert _INVENTED_CAP_RE.search(source) is None, f"Invented cap token in {py_file.name}"

        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top in _STDLIB_MODULES or top == "smartscript_depot", (
                        f"Non-stdlib import {alias.name!r} in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                assert top in _STDLIB_MODULES or top == "smartscript_depot", (
                    f"Non-stdlib import from {node.module!r} in {py_file.name}"
                )


def test_byte_identical_merkle_roots_and_proofs_facade_vs_cell() -> None:
    """Facade and merkle_proofs cell produce byte-identical hashes and proofs across tree sizes."""
    assert TRANSPARENCY_LOG_SCHEMA_VERSION == "depot.security.revocation_transparency_log.v1"
    assert CHECKPOINT_ENVELOPE_SCHEMA_VERSION == "depot.security.revocation_checkpoint_envelope.v1"
    assert LEAF_PREFIX == b"\x00"
    assert NODE_PREFIX == b"\x01"
    assert SHA384_HEX_LEN == 96
    assert EMPTY_TREE_ROOT_SHA384 == hashlib.sha384(b"").hexdigest()

    leaves = [_make_entry(i) for i in range(13)]
    assert compute_merkle_root([]) == merkle_proofs.compute_merkle_root([]) == EMPTY_TREE_ROOT_SHA384

    for size in (1, 2, 3, 5, 8, 13):
        subset = leaves[:size]
        facade_root = compute_merkle_root(subset)
        cell_root = merkle_proofs.compute_merkle_root(subset)
        assert facade_root == cell_root
        assert len(facade_root) == SHA384_HEX_LEN

        # Verify byte-identical leaf/node domain separation against raw hashlib SHA-384
        raw_leaf = canonical_revocation_leaf_bytes(subset[0])
        assert hash_leaf(raw_leaf) == merkle_proofs.hash_leaf(raw_leaf) == hashlib.sha384(b"\x00" + raw_leaf).hexdigest()
        if size >= 2:
            lh = hash_leaf(canonical_revocation_leaf_bytes(subset[0]))
            rh = hash_leaf(canonical_revocation_leaf_bytes(subset[1]))
            expected_node = hashlib.sha384(b"\x01" + bytes.fromhex(lh) + bytes.fromhex(rh)).hexdigest()
            assert hash_node(lh, rh) == merkle_proofs.hash_node(lh, rh) == expected_node

        for idx in (0, size // 2, size - 1):
            facade_inc = build_inclusion_proof(subset, idx)
            cell_inc = merkle_proofs.build_inclusion_proof(subset, idx)
            assert facade_inc == cell_inc
            assert verify_inclusion_proof(subset[idx], idx, size, facade_inc, facade_root)
            assert merkle_proofs.verify_inclusion_proof(subset[idx], idx, size, cell_inc, cell_root)

    for old_size, new_size in ((0, 5), (1, 5), (3, 8), (4, 13), (8, 13), (13, 13)):
        facade_cons = build_consistency_proof(leaves[:new_size], old_size, new_size)
        cell_cons = merkle_proofs.build_consistency_proof(leaves[:new_size], old_size, new_size)
        assert facade_cons == cell_cons

        old_cp = TransparencyLogCheckpoint(tree_size=old_size, root_hash=compute_merkle_root(leaves[:old_size]))
        new_cp = TransparencyLogCheckpoint(tree_size=new_size, root_hash=compute_merkle_root(leaves[:new_size]))
        assert verify_consistency_proof(old_cp, new_cp, facade_cons)
        assert merkle_proofs.verify_consistency_proof(old_cp, new_cp, cell_cons)


def test_checkpoint_io_byte_identical_envelope(tmp_path: Path) -> None:
    """Facade and checkpoint_io cell persist byte-identical SHA-384 envelopes."""
    log = RevocationTransparencyLog(registry_id="krl-cells", leaves=[_make_entry(i) for i in range(4)])
    cp = log.checkpoint(timestamp_utc="2027-01-02T00:00:00Z", checkpoint_id="cp-4")

    p_facade = tmp_path / "facade_cp.json"
    p_cell = tmp_path / "cell_cp.json"
    save_checkpoint_to_disk(cp, p_facade)
    checkpoint_io.save_checkpoint_to_disk(cp, p_cell)

    assert p_facade.read_bytes() == p_cell.read_bytes()
    assert load_checkpoint_from_disk(p_facade) == cp
    assert checkpoint_io.load_checkpoint_from_disk(p_cell) == cp


def test_adversarial_tampered_leaf_and_truncated_consistency_proofs() -> None:
    """Tampered leaf hashes and truncated consistency proofs fail closed."""
    leaves = [_make_entry(i) for i in range(9)]
    log = RevocationTransparencyLog(registry_id="krl-adv", leaves=leaves)
    cp4 = RevocationTransparencyLog(registry_id="krl-adv", leaves=leaves[:4]).checkpoint(
        timestamp_utc="2027-01-02T00:00:04Z"
    )
    cp5 = RevocationTransparencyLog(registry_id="krl-adv", leaves=leaves[:5]).checkpoint(
        timestamp_utc="2027-01-02T00:00:05Z"
    )
    cp9 = log.checkpoint(timestamp_utc="2027-01-02T00:00:09Z")

    # Tampered leaf content / flipped hash at valid index
    inc = log.inclusion_proof(3)
    tampered_leaf = _make_entry(3, status="active")
    with pytest.raises((InclusionProofError, TransparencyLogError)):
        verify_inclusion_proof(tampered_leaf, 3, cp9.tree_size, inc.audit_path, cp9)
    with pytest.raises((InclusionProofError, TransparencyLogError)):
        verify_inclusion_proof(
            leaves[3],
            3,
            cp9.tree_size,
            (_flip_hex(inc.audit_path[0]), *inc.audit_path[1:]),
            cp9,
        )
    with pytest.raises((InclusionProofError, TransparencyLogError)):
        verify_inclusion_proof(leaves[3], 3, cp9.tree_size, inc.audit_path, _flip_hex(cp9.root_hash))

    # Truncated consistency proofs (both power-of-2 and non-power-of-2 old_size)
    cons_4_9 = build_consistency_proof(leaves, 4, 9)
    cons_5_9 = build_consistency_proof(leaves, 5, 9)
    assert len(cons_4_9) >= 2
    assert len(cons_5_9) >= 2

    with pytest.raises((ConsistencyProofError, TransparencyLogError)):
        verify_consistency_proof(cp4, cp9, cons_4_9[:-1])
    with pytest.raises((ConsistencyProofError, TransparencyLogError)):
        verify_consistency_proof(cp5, cp9, cons_5_9[:-1])
    with pytest.raises((ConsistencyProofError, TransparencyLogError)):
        verify_consistency_proof(cp5, cp9, ())
    with pytest.raises((ConsistencyProofError, TransparencyLogError)):
        verify_consistency_proof(cp5, cp9, (*cons_5_9, EMPTY_TREE_ROOT_SHA384))
    with pytest.raises((ConsistencyProofError, TransparencyLogError)):
        verify_consistency_proof(cp5, cp9, (_flip_hex(cons_5_9[0]), *cons_5_9[1:]))


def test_adversarial_corrupted_checkpoint_signatures_fail_closed(tmp_path: Path) -> None:
    """Corrupted checkpoint integrity envelopes and payloads raise CheckpointIntegrityError."""
    log = RevocationTransparencyLog(registry_id="krl-sig", leaves=[_make_entry(i) for i in range(3)])
    cp = log.checkpoint(timestamp_utc="2027-01-02T00:00:00Z", checkpoint_id="cp-sig")
    good_path = tmp_path / "good.json"
    save_checkpoint_to_disk(cp, good_path)
    envelope = json.loads(good_path.read_text(encoding="utf-8"))

    # 1. Single-char flip in SHA-384 integrity signature
    bad_sig = dict(envelope)
    bad_sig["integrity_sha384"] = _flip_hex(envelope["integrity_sha384"])
    p_bad_sig = tmp_path / "bad_sig.json"
    p_bad_sig.write_text(json.dumps(bad_sig), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError, match="integrity mismatch"):
        load_checkpoint_from_disk(p_bad_sig)

    # 2. Missing integrity_sha384
    missing_sig = {k: v for k, v in envelope.items() if k != "integrity_sha384"}
    p_missing_sig = tmp_path / "missing_sig.json"
    p_missing_sig.write_text(json.dumps(missing_sig), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(p_missing_sig)

    # 3. Wrong schema_version
    bad_schema = dict(envelope)
    bad_schema["schema_version"] = "depot.security.bogus.v0"
    p_bad_schema = tmp_path / "bad_schema.json"
    p_bad_schema.write_text(json.dumps(bad_schema), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError, match="schema_version"):
        load_checkpoint_from_disk(p_bad_schema)

    # 4. Valid digest over invalid empty-tree checkpoint payload
    invalid_cp_dict = {
        "schema_version": TRANSPARENCY_LOG_SCHEMA_VERSION,
        "tree_size": 0,
        "root_hash": _flip_hex(EMPTY_TREE_ROOT_SHA384),
        "registry_id": "krl-sig",
        "timestamp_utc": "2027-01-02T00:00:00Z",
        "checkpoint_id": "cp-bad",
    }
    resigned = {
        "schema_version": CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
        "checkpoint": invalid_cp_dict,
        "integrity_sha384": hashlib.sha384(
            json.dumps(invalid_cp_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest(),
    }
    p_resigned = tmp_path / "resigned_bad_cp.json"
    p_resigned.write_text(json.dumps(resigned), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(p_resigned)

    # 5. Non-object JSON, malformed JSON, missing file
    p_list = tmp_path / "list.json"
    p_list.write_text("[]", encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(p_list)

    p_trunc = tmp_path / "truncated.json"
    p_trunc.write_bytes(good_path.read_bytes()[:24])
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(p_trunc)

    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(tmp_path / "does_not_exist.json")
