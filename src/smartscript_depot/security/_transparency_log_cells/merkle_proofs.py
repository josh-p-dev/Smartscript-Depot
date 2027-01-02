"""Pure RFC-6962 / RFC-9162 SHA-384 Merkle hashing, inclusion, and consistency proofs."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from typing import Any

from smartscript_depot.security._transparency_log_cells.models import (
    EMPTY_TREE_ROOT_SHA384,
    LEAF_PREFIX,
    NODE_PREFIX,
    ConsistencyProofError,
    InclusionProofError,
    LeafInput,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    _coerce_checkpoint,
    _require_hash_sequence,
    _require_non_neg_int,
    _require_sha384_hex,
)


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        msg = f"Expected integer > 1, got {n}"
        raise TransparencyLogError(msg)
    return 1 << ((n - 1).bit_length() - 1)


def canonical_revocation_leaf_bytes(entry: LeafInput) -> bytes:
    """Serialize a revocation log entry into canonical bytes for hashing."""
    if isinstance(entry, bytes):
        return entry
    if isinstance(entry, (bytearray, memoryview)):
        return bytes(entry)
    if isinstance(entry, str):
        return entry.encode("utf-8")
    if isinstance(entry, Mapping):
        try:
            encoded = json.dumps(
                entry,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
        except (TypeError, ValueError) as exc:
            msg = f"Failed to canonicalize mapping leaf entry: {exc}"
            raise TransparencyLogError(msg) from exc
        return encoded.encode("ascii")
    msg = f"Unsupported leaf entry type: {type(entry).__name__}"
    raise TransparencyLogError(msg)


def hash_leaf(leaf_bytes: bytes) -> str:
    """Compute RFC-6962 domain-separated SHA-384 leaf hash."""
    if not isinstance(leaf_bytes, (bytes, bytearray, memoryview)):
        msg = "leaf_bytes must be bytes-like"
        raise TransparencyLogError(msg)
    return hashlib.sha384(LEAF_PREFIX + bytes(leaf_bytes)).hexdigest()


def hash_node(left_hex: str, right_hex: str) -> str:
    """Compute RFC-6962 domain-separated SHA-384 interior node hash."""
    left = _require_sha384_hex(left_hex, "left_hex")
    right = _require_sha384_hex(right_hex, "right_hex")
    return hashlib.sha384(NODE_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def _leaf_hashes(leaves: Sequence[LeafInput]) -> list[str]:
    if isinstance(leaves, (str, bytes, bytearray, memoryview)) or not isinstance(leaves, Sequence):
        msg = "leaves must be a sequence"
        raise TransparencyLogError(msg)
    return [hash_leaf(canonical_revocation_leaf_bytes(entry)) for entry in leaves]


def _mth(hashes: Sequence[str]) -> str:
    n = len(hashes)
    if n == 0:
        return EMPTY_TREE_ROOT_SHA384
    if n == 1:
        return hashes[0]
    k = _largest_power_of_two_less_than(n)
    return hash_node(_mth(hashes[:k]), _mth(hashes[k:]))


def _build_path(hashes: Sequence[str], m: int) -> list[str]:
    n = len(hashes)
    if n <= 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if m < k:
        path = _build_path(hashes[:k], m)
        path.append(_mth(hashes[k:]))
        return path
    path = _build_path(hashes[k:], m - k)
    path.append(_mth(hashes[:k]))
    return path


def _subproof(m: int, hashes: Sequence[str], start_is_old_root: bool) -> list[str]:
    n = len(hashes)
    if m == n:
        return [] if start_is_old_root else [_mth(hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        proof = _subproof(m, hashes[:k], start_is_old_root)
        proof.append(_mth(hashes[k:]))
        return proof
    proof = _subproof(m - k, hashes[k:], False)
    proof.append(_mth(hashes[:k]))
    return proof


def compute_merkle_root(leaves: Sequence[LeafInput]) -> str:
    """Compute the RFC-6962 SHA-384 Merkle tree root hash for the given leaves."""
    return _mth(_leaf_hashes(leaves))


def build_inclusion_proof(leaves: Sequence[LeafInput], leaf_index: int) -> tuple[str, ...]:
    """Build an RFC-6962 / RFC-9162 inclusion proof for ``leaf_index``."""
    hashes = _leaf_hashes(leaves)
    idx = _require_non_neg_int(leaf_index, "leaf_index", InclusionProofError)
    if not hashes:
        msg = "Cannot build inclusion proof for an empty tree"
        raise InclusionProofError(msg)
    if idx >= len(hashes):
        msg = f"leaf_index ({idx}) out of bounds for tree_size ({len(hashes)})"
        raise InclusionProofError(msg)
    return tuple(_build_path(hashes, idx))


def build_consistency_proof(
    leaves: Sequence[LeafInput],
    old_size: int,
    new_size: int | None = None,
) -> tuple[str, ...]:
    """Build an RFC-6962 / RFC-9162 consistency proof from ``old_size`` to ``new_size``."""
    hashes = _leaf_hashes(leaves)
    m = _require_non_neg_int(old_size, "old_size", ConsistencyProofError)
    n = len(hashes) if new_size is None else _require_non_neg_int(new_size, "new_size", ConsistencyProofError)
    if n > len(hashes):
        msg = f"new_size ({n}) exceeds available leaves ({len(hashes)})"
        raise ConsistencyProofError(msg)
    if m > n:
        msg = f"old_size ({m}) must be <= new_size ({n})"
        raise ConsistencyProofError(msg)
    if m == 0 or m == n:
        return ()
    return tuple(_subproof(m, hashes[:n], True))


def verify_inclusion_proof(
    leaf: LeafInput,
    leaf_index: int,
    tree_size: int,
    audit_path: Sequence[str],
    root_hash: str | TransparencyLogCheckpoint,
    *,
    raise_on_error: bool = True,
) -> bool:
    """Verify an RFC-9162 §2.1.3.2 Merkle inclusion proof against a root hash or checkpoint."""
    try:
        idx = _require_non_neg_int(leaf_index, "leaf_index", InclusionProofError)
        size = _require_non_neg_int(tree_size, "tree_size", InclusionProofError)
        if size < 1:
            msg = f"tree_size must be >= 1, got {size}"
            raise InclusionProofError(msg)
        if idx >= size:
            msg = f"leaf_index ({idx}) must be < tree_size ({size})"
            raise InclusionProofError(msg)

        if isinstance(root_hash, TransparencyLogCheckpoint):
            if size != root_hash.tree_size:
                msg = f"tree_size ({size}) does not match checkpoint tree_size ({root_hash.tree_size})"
                raise InclusionProofError(msg)
            expected_root = root_hash.root_hash
        else:
            expected_root = _require_sha384_hex(root_hash, "root_hash", InclusionProofError)

        path = _require_hash_sequence(audit_path, "audit_path", InclusionProofError)
        fn = idx
        sn = size - 1
        r = hash_leaf(canonical_revocation_leaf_bytes(leaf))

        for step in path:
            if sn == 0:
                msg = "Inclusion proof contains trailing extra hashes"
                raise InclusionProofError(msg)
            if (fn & 1) == 1 or fn == sn:
                r = hash_node(step, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = hash_node(r, step)
            fn >>= 1
            sn >>= 1

        if sn != 0:
            msg = "Inclusion proof is truncated"
            raise InclusionProofError(msg)
        if not hmac.compare_digest(r, expected_root):
            msg = "Inclusion proof root hash mismatch"
            raise InclusionProofError(msg)
        return True
    except TransparencyLogError as exc:
        if raise_on_error:
            if isinstance(exc, InclusionProofError):
                raise
            raise InclusionProofError(str(exc)) from exc
        return False


def verify_consistency_proof(
    old_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any],
    new_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any],
    consistency_proof: Sequence[str],
    *,
    raise_on_error: bool = True,
) -> bool:
    """Verify an RFC-9162 §2.1.4.2 Merkle consistency proof between two checkpoints."""
    try:
        old_cp = _coerce_checkpoint(old_checkpoint, "old_checkpoint")
        new_cp = _coerce_checkpoint(new_checkpoint, "new_checkpoint")
        old_size = old_cp.tree_size
        new_size = new_cp.tree_size
        old_root = old_cp.root_hash
        new_root = new_cp.root_hash

        if old_size > new_size:
            msg = f"old_size ({old_size}) must be <= new_size ({new_size})"
            raise ConsistencyProofError(msg)

        path = _require_hash_sequence(consistency_proof, "consistency_proof", ConsistencyProofError)

        if old_size == 0:
            if not hmac.compare_digest(old_root, EMPTY_TREE_ROOT_SHA384):
                msg = "Empty old checkpoint must have EMPTY_TREE_ROOT_SHA384"
                raise ConsistencyProofError(msg)
            if path:
                msg = "Consistency proof from empty tree must be empty"
                raise ConsistencyProofError(msg)
            if new_size == 0 and not hmac.compare_digest(new_root, EMPTY_TREE_ROOT_SHA384):
                msg = "Empty new checkpoint must have EMPTY_TREE_ROOT_SHA384"
                raise ConsistencyProofError(msg)
            return True

        if old_size == new_size:
            if path:
                msg = "Consistency proof between equal tree sizes must be empty"
                raise ConsistencyProofError(msg)
            if not hmac.compare_digest(old_root, new_root):
                msg = "Root hash mismatch for equal tree sizes"
                raise ConsistencyProofError(msg)
            return True

        if not path:
            msg = "Consistency proof must be non-empty when 0 < old_size < new_size"
            raise ConsistencyProofError(msg)

        effective_path = (old_root, *path) if _is_power_of_two(old_size) else path
        fn = old_size - 1
        sn = new_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        fr = effective_path[0]
        sr = effective_path[0]
        for step in effective_path[1:]:
            if sn == 0:
                msg = "Consistency proof contains trailing extra hashes"
                raise ConsistencyProofError(msg)
            if (fn & 1) == 1 or fn == sn:
                fr = hash_node(step, fr)
                sr = hash_node(step, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = hash_node(sr, step)
            fn >>= 1
            sn >>= 1

        if sn != 0:
            msg = "Consistency proof is truncated"
            raise ConsistencyProofError(msg)
        if not hmac.compare_digest(fr, old_root):
            msg = "Consistency proof failed to reproduce old_root"
            raise ConsistencyProofError(msg)
        if not hmac.compare_digest(sr, new_root):
            msg = "Consistency proof failed to reproduce new_root"
            raise ConsistencyProofError(msg)
        return True
    except TransparencyLogError as exc:
        if raise_on_error:
            if isinstance(exc, ConsistencyProofError):
                raise
            raise ConsistencyProofError(str(exc)) from exc
        return False
