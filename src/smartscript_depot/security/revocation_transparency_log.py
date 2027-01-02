"""RFC-6962 / RFC-9162 style SHA-384 append-only Merkle revocation transparency log."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TRANSPARENCY_LOG_SCHEMA_VERSION = "depot.security.revocation_transparency_log.v1"
CHECKPOINT_ENVELOPE_SCHEMA_VERSION = "depot.security.revocation_checkpoint_envelope.v1"
SHA384_HEX_LEN = 96
EMPTY_TREE_ROOT_SHA384 = hashlib.sha384(b"").hexdigest()
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

_LOWER_HEX_CHARS = frozenset("0123456789abcdef")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

__all__ = [
    "CHECKPOINT_ENVELOPE_SCHEMA_VERSION",
    "EMPTY_TREE_ROOT_SHA384",
    "LEAF_PREFIX",
    "NODE_PREFIX",
    "SHA384_HEX_LEN",
    "TRANSPARENCY_LOG_SCHEMA_VERSION",
    "CheckpointIntegrityError",
    "ConsistencyProof",
    "ConsistencyProofError",
    "InclusionProof",
    "InclusionProofError",
    "RevocationTransparencyLog",
    "SplitViewDetectedError",
    "TransparencyLogCheckpoint",
    "TransparencyLogError",
    "WitnessVerificationResult",
    "build_consistency_proof",
    "build_inclusion_proof",
    "canonical_revocation_leaf_bytes",
    "compute_merkle_root",
    "fetch_witness_checkpoint_and_proof",
    "hash_leaf",
    "hash_node",
    "load_checkpoint_from_disk",
    "save_checkpoint_to_disk",
    "verify_consistency_proof",
    "verify_inclusion_proof",
    "verify_witness_against_checkpoint",
]

LeafInput = Mapping[str, Any] | str | bytes | bytearray | memoryview


class TransparencyLogError(ValueError):
    """Base error for revocation transparency log validation and proof failures."""


class InclusionProofError(TransparencyLogError):
    """Raised when a Merkle inclusion proof is malformed or fails verification."""


class ConsistencyProofError(TransparencyLogError):
    """Raised when a Merkle consistency proof is malformed or fails verification."""


class CheckpointIntegrityError(TransparencyLogError):
    """Raised when a persisted transparency log checkpoint fails integrity verification."""


class SplitViewDetectedError(ConsistencyProofError):
    """Raised when a remote witness equivocates or serves inconsistent history."""


@dataclass(frozen=True, slots=True)
class WitnessVerificationResult:
    """Outcome of verifying a remote witness against a trusted local checkpoint."""

    consistent: bool
    split_view_detected: bool
    reason: str
    local_tree_size: int
    remote_tree_size: int
    local_root_hash: str
    remote_root_hash: str
    witness_url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "consistent": self.consistent,
            "split_view_detected": self.split_view_detected,
            "reason": self.reason,
            "local_tree_size": self.local_tree_size,
            "remote_tree_size": self.remote_tree_size,
            "local_root_hash": self.local_root_hash,
            "remote_root_hash": self.remote_root_hash,
            "witness_url": self.witness_url,
        }


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        msg = f"Expected integer > 1, got {n}"
        raise TransparencyLogError(msg)
    return 1 << ((n - 1).bit_length() - 1)


def _require_non_neg_int(
    value: Any,
    name: str,
    exc_cls: type[TransparencyLogError] = TransparencyLogError,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"{name} must be a non-boolean integer"
        raise exc_cls(msg)
    if value < 0:
        msg = f"{name} must be >= 0, got {value}"
        raise exc_cls(msg)
    return value


def _require_sha384_hex(
    value: Any,
    name: str,
    exc_cls: type[TransparencyLogError] = TransparencyLogError,
) -> str:
    if not isinstance(value, str):
        msg = f"{name} must be a SHA-384 hex string"
        raise exc_cls(msg)
    if len(value) != SHA384_HEX_LEN or any(ch not in _LOWER_HEX_CHARS for ch in value):
        msg = f"{name} must be a {SHA384_HEX_LEN}-char lowercase hexadecimal SHA-384 digest"
        raise exc_cls(msg)
    return value


def _require_hash_sequence(
    value: Any,
    name: str,
    exc_cls: type[TransparencyLogError],
) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)) or not isinstance(value, Sequence):
        msg = f"{name} must be a sequence of SHA-384 hex digests"
        raise exc_cls(msg)
    return tuple(_require_sha384_hex(item, f"{name}[{idx}]", exc_cls) for idx, item in enumerate(value))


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


@dataclass(frozen=True, slots=True)
class TransparencyLogCheckpoint:
    """Signed or verified Merkle tree head checkpoint."""

    tree_size: int
    root_hash: str
    registry_id: str = ""
    timestamp_utc: str = ""
    checkpoint_id: str = ""

    def __post_init__(self) -> None:
        size = _require_non_neg_int(self.tree_size, "tree_size")
        root = _require_sha384_hex(self.root_hash, "root_hash")
        if size == 0 and not hmac.compare_digest(root, EMPTY_TREE_ROOT_SHA384):
            msg = "Empty tree (tree_size == 0) must use EMPTY_TREE_ROOT_SHA384"
            raise TransparencyLogError(msg)
        if not isinstance(self.registry_id, str):
            msg = "registry_id must be a string"
            raise TransparencyLogError(msg)
        if not isinstance(self.timestamp_utc, str):
            msg = "timestamp_utc must be a string"
            raise TransparencyLogError(msg)
        if not isinstance(self.checkpoint_id, str):
            msg = "checkpoint_id must be a string"
            raise TransparencyLogError(msg)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": TRANSPARENCY_LOG_SCHEMA_VERSION,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "registry_id": self.registry_id,
            "timestamp_utc": self.timestamp_utc,
            "checkpoint_id": self.checkpoint_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TransparencyLogCheckpoint:
        if not isinstance(data, Mapping):
            msg = "checkpoint data must be a mapping"
            raise TransparencyLogError(msg)
        if "tree_size" not in data or "root_hash" not in data:
            msg = "checkpoint data must contain 'tree_size' and 'root_hash'"
            raise TransparencyLogError(msg)
        return cls(
            tree_size=data["tree_size"],
            root_hash=data["root_hash"],
            registry_id=data.get("registry_id", ""),
            timestamp_utc=data.get("timestamp_utc", ""),
            checkpoint_id=data.get("checkpoint_id", ""),
        )


@dataclass(frozen=True, slots=True)
class InclusionProof:
    """Merkle inclusion proof for a single leaf in a transparency log."""

    leaf_index: int
    tree_size: int
    audit_path: tuple[str, ...]
    root_hash: str = ""

    def __post_init__(self) -> None:
        leaf_index = _require_non_neg_int(self.leaf_index, "leaf_index", InclusionProofError)
        tree_size = _require_non_neg_int(self.tree_size, "tree_size", InclusionProofError)
        if tree_size < 1:
            msg = f"tree_size must be >= 1, got {tree_size}"
            raise InclusionProofError(msg)
        if leaf_index >= tree_size:
            msg = f"leaf_index ({leaf_index}) must be < tree_size ({tree_size})"
            raise InclusionProofError(msg)
        path = _require_hash_sequence(self.audit_path, "audit_path", InclusionProofError)
        object.__setattr__(self, "audit_path", path)
        if self.root_hash != "":
            _require_sha384_hex(self.root_hash, "root_hash", InclusionProofError)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": TRANSPARENCY_LOG_SCHEMA_VERSION,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "audit_path": list(self.audit_path),
            "root_hash": self.root_hash,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InclusionProof:
        if not isinstance(data, Mapping):
            msg = "inclusion proof data must be a mapping"
            raise InclusionProofError(msg)
        for key in ("leaf_index", "tree_size", "audit_path"):
            if key not in data:
                msg = f"inclusion proof data missing required key '{key}'"
                raise InclusionProofError(msg)
        return cls(
            leaf_index=data["leaf_index"],
            tree_size=data["tree_size"],
            audit_path=tuple(data["audit_path"])
            if not isinstance(data["audit_path"], (str, bytes, bytearray, memoryview))
            and isinstance(data["audit_path"], Sequence)
            else data["audit_path"],
            root_hash=data.get("root_hash", ""),
        )


@dataclass(frozen=True, slots=True)
class ConsistencyProof:
    """Merkle consistency proof between two append-only tree checkpoints."""

    old_size: int
    new_size: int
    proof_path: tuple[str, ...]
    old_root_hash: str = ""
    new_root_hash: str = ""

    def __post_init__(self) -> None:
        old_size = _require_non_neg_int(self.old_size, "old_size", ConsistencyProofError)
        new_size = _require_non_neg_int(self.new_size, "new_size", ConsistencyProofError)
        if old_size > new_size:
            msg = f"old_size ({old_size}) must be <= new_size ({new_size})"
            raise ConsistencyProofError(msg)
        path = _require_hash_sequence(self.proof_path, "proof_path", ConsistencyProofError)
        object.__setattr__(self, "proof_path", path)
        if self.old_root_hash != "":
            _require_sha384_hex(self.old_root_hash, "old_root_hash", ConsistencyProofError)
        if self.new_root_hash != "":
            _require_sha384_hex(self.new_root_hash, "new_root_hash", ConsistencyProofError)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": TRANSPARENCY_LOG_SCHEMA_VERSION,
            "old_size": self.old_size,
            "new_size": self.new_size,
            "proof_path": list(self.proof_path),
            "old_root_hash": self.old_root_hash,
            "new_root_hash": self.new_root_hash,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ConsistencyProof:
        if not isinstance(data, Mapping):
            msg = "consistency proof data must be a mapping"
            raise ConsistencyProofError(msg)
        for key in ("old_size", "new_size", "proof_path"):
            if key not in data:
                msg = f"consistency proof data missing required key '{key}'"
                raise ConsistencyProofError(msg)
        return cls(
            old_size=data["old_size"],
            new_size=data["new_size"],
            proof_path=tuple(data["proof_path"])
            if not isinstance(data["proof_path"], (str, bytes, bytearray, memoryview))
            and isinstance(data["proof_path"], Sequence)
            else data["proof_path"],
            old_root_hash=data.get("old_root_hash", ""),
            new_root_hash=data.get("new_root_hash", ""),
        )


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


def _coerce_checkpoint(
    value: TransparencyLogCheckpoint | Mapping[str, Any],
    name: str,
) -> TransparencyLogCheckpoint:
    if isinstance(value, TransparencyLogCheckpoint):
        return value
    if isinstance(value, Mapping):
        try:
            return TransparencyLogCheckpoint.from_dict(value)
        except TransparencyLogError as exc:
            msg = f"Invalid {name}: {exc}"
            raise ConsistencyProofError(msg) from exc
    msg = f"{name} must be a TransparencyLogCheckpoint or mapping"
    raise ConsistencyProofError(msg)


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


class RevocationTransparencyLog:
    """In-memory append-only Merkle revocation transparency log."""

    def __init__(self, registry_id: str = "", leaves: Iterable[LeafInput] = ()) -> None:
        if not isinstance(registry_id, str):
            msg = "registry_id must be a string"
            raise TransparencyLogError(msg)
        self._registry_id = registry_id
        self._leaf_hashes: list[str] = []
        for entry in leaves:
            self.append(entry)

    def append(self, entry: LeafInput) -> int:
        """Append a revocation entry and return its zero-based leaf index."""
        leaf_index = len(self._leaf_hashes)
        self._leaf_hashes.append(hash_leaf(canonical_revocation_leaf_bytes(entry)))
        return leaf_index

    @property
    def tree_size(self) -> int:
        return len(self._leaf_hashes)

    @property
    def root_hash(self) -> str:
        return _mth(self._leaf_hashes)

    def checkpoint(
        self,
        timestamp_utc: str | None = None,
        checkpoint_id: str = "",
    ) -> TransparencyLogCheckpoint:
        ts = datetime.now(UTC).isoformat() if timestamp_utc is None else timestamp_utc
        return TransparencyLogCheckpoint(
            tree_size=self.tree_size,
            root_hash=self.root_hash,
            registry_id=self._registry_id,
            timestamp_utc=ts,
            checkpoint_id=checkpoint_id,
        )

    def inclusion_proof(self, leaf_index: int) -> InclusionProof:
        idx = _require_non_neg_int(leaf_index, "leaf_index", InclusionProofError)
        size = len(self._leaf_hashes)
        if size == 0:
            msg = "Cannot build inclusion proof for an empty tree"
            raise InclusionProofError(msg)
        if idx >= size:
            msg = f"leaf_index ({idx}) out of bounds for tree_size ({size})"
            raise InclusionProofError(msg)
        return InclusionProof(
            leaf_index=idx,
            tree_size=size,
            audit_path=tuple(_build_path(self._leaf_hashes, idx)),
            root_hash=_mth(self._leaf_hashes),
        )

    def consistency_proof(self, old_size: int, new_size: int | None = None) -> ConsistencyProof:
        m = _require_non_neg_int(old_size, "old_size", ConsistencyProofError)
        total = len(self._leaf_hashes)
        n = total if new_size is None else _require_non_neg_int(new_size, "new_size", ConsistencyProofError)
        if n > total:
            msg = f"new_size ({n}) exceeds tree_size ({total})"
            raise ConsistencyProofError(msg)
        if m > n:
            msg = f"old_size ({m}) must be <= new_size ({n})"
            raise ConsistencyProofError(msg)
        proof_path = () if (m == 0 or m == n) else tuple(_subproof(m, self._leaf_hashes[:n], True))
        return ConsistencyProof(
            old_size=m,
            new_size=n,
            proof_path=proof_path,
            old_root_hash=_mth(self._leaf_hashes[:m]),
            new_root_hash=_mth(self._leaf_hashes[:n]),
        )


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def save_checkpoint_to_disk(
    checkpoint: TransparencyLogCheckpoint,
    path: str | Path,
) -> Path:
    """Atomically persist a transparency log checkpoint with a SHA-384 integrity envelope."""
    if not isinstance(checkpoint, TransparencyLogCheckpoint):
        msg = "checkpoint must be a TransparencyLogCheckpoint"
        raise CheckpointIntegrityError(msg)

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    cp_dict = checkpoint.to_dict()
    integrity_sha384 = hashlib.sha384(_canonical_json_bytes(cp_dict)).hexdigest()
    envelope = {
        "schema_version": CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
        "checkpoint": cp_dict,
        "integrity_sha384": integrity_sha384,
    }
    envelope_bytes = _canonical_json_bytes(envelope)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".checkpoint.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(envelope_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Failed to atomically persist checkpoint to {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc
    return target


def load_checkpoint_from_disk(path: str | Path) -> TransparencyLogCheckpoint:
    """Load and SHA-384 verify a persisted transparency log checkpoint, failing closed."""
    target = Path(path)
    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        msg = f"Failed to read checkpoint file {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc

    try:
        envelope = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed JSON in checkpoint file {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc

    if not isinstance(envelope, Mapping):
        msg = "Checkpoint envelope must be a JSON object"
        raise CheckpointIntegrityError(msg)
    if envelope.get("schema_version") != CHECKPOINT_ENVELOPE_SCHEMA_VERSION:
        msg = "Checkpoint envelope schema_version mismatch"
        raise CheckpointIntegrityError(msg)

    cp_dict = envelope.get("checkpoint")
    if not isinstance(cp_dict, Mapping):
        msg = "Checkpoint envelope missing valid 'checkpoint' object"
        raise CheckpointIntegrityError(msg)

    recorded_digest = _require_sha384_hex(
        envelope.get("integrity_sha384"),
        "integrity_sha384",
        CheckpointIntegrityError,
    )
    computed_digest = hashlib.sha384(_canonical_json_bytes(cp_dict)).hexdigest()
    if not hmac.compare_digest(computed_digest, recorded_digest):
        msg = (
            "Checkpoint SHA-384 integrity mismatch: "
            f"expected {recorded_digest}, got {computed_digest}"
        )
        raise CheckpointIntegrityError(msg)

    try:
        return TransparencyLogCheckpoint.from_dict(cp_dict)
    except TransparencyLogError as exc:
        msg = f"Invalid checkpoint payload: {exc}"
        raise CheckpointIntegrityError(msg) from exc


def _validate_witness_url(witness_url: str, *, allow_loopback_only: bool) -> str:
    if not isinstance(witness_url, str) or not witness_url:
        msg = "witness_url must be a non-empty URL string"
        raise TransparencyLogError(msg)
    parsed = urllib.parse.urlparse(witness_url)
    allowed_schemes = ("http",) if allow_loopback_only else ("http", "https")
    if parsed.scheme not in allowed_schemes:
        msg = f"Unsupported witness URL scheme: {parsed.scheme!r}"
        raise TransparencyLogError(msg)
    host = parsed.hostname or ""
    if allow_loopback_only and host not in _LOOPBACK_HOSTS:
        msg = f"Non-loopback witness host rejected: {host!r}"
        raise TransparencyLogError(msg)
    if not host:
        msg = "witness_url must include a host"
        raise TransparencyLogError(msg)
    return witness_url


def fetch_witness_checkpoint_and_proof(
    witness_url: str,
    old_size: int,
    *,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
) -> tuple[TransparencyLogCheckpoint, ConsistencyProof]:
    """Fetch a remote witness checkpoint and consistency proof over HTTP(S)."""
    validated_url = _validate_witness_url(witness_url, allow_loopback_only=allow_loopback_only)
    m = _require_non_neg_int(old_size, "old_size", ConsistencyProofError)

    parsed = urllib.parse.urlparse(validated_url)
    query_items = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query_items = [(k, v) for k, v in query_items if k != "old_size"]
    query_items.append(("old_size", str(m)))
    request_url = urllib.parse.urlunparse(
        parsed._replace(query=urllib.parse.urlencode(query_items))
    )

    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPHandler()]
    if parsed.scheme == "https":
        handlers.append(urllib.request.HTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(request_url, timeout=timeout_s) as response:
            status = getattr(response, "status", 200)
            status = getattr(response, "status", 200)
            if status != 200:
                msg = f"Witness returned HTTP {status}"
                raise TransparencyLogError(msg)
            body = response.read()
    except urllib.error.HTTPError as exc:
        msg = f"Witness HTTP error {exc.code}: {exc.reason}"
        raise TransparencyLogError(msg) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        msg = f"Witness transport error for {request_url}: {exc}"
        raise TransparencyLogError(msg) from exc

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed JSON response from witness {request_url}: {exc}"
        raise TransparencyLogError(msg) from exc

    if not isinstance(payload, Mapping):
        msg = "Witness response must be a JSON object"
        raise TransparencyLogError(msg)
    if "checkpoint" not in payload or "consistency_proof" not in payload:
        msg = "Witness response missing 'checkpoint' or 'consistency_proof'"
        raise TransparencyLogError(msg)

    remote_cp = TransparencyLogCheckpoint.from_dict(payload["checkpoint"])
    proof = ConsistencyProof.from_dict(payload["consistency_proof"])
    return remote_cp, proof


def verify_witness_against_checkpoint(
    local_checkpoint: TransparencyLogCheckpoint,
    witness_url: str,
    *,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
    raise_on_split_view: bool = True,
) -> WitnessVerificationResult:
    """Verify a remote HTTP witness against a local persisted checkpoint.

    Detects rollback, same-size root equivocation, and inconsistent append-only
    history proofs, failing closed with ``SplitViewDetectedError`` by default.
    """
    local_cp = _coerce_checkpoint(local_checkpoint, "local_checkpoint")
    remote_cp, proof = fetch_witness_checkpoint_and_proof(
        witness_url,
        local_cp.tree_size,
        timeout_s=timeout_s,
        allow_loopback_only=allow_loopback_only,
    )

    split_reason: str | None = None
    if remote_cp.tree_size < local_cp.tree_size:
        split_reason = "witness_tree_size_rollback"
    elif remote_cp.tree_size == local_cp.tree_size and not hmac.compare_digest(
        remote_cp.root_hash, local_cp.root_hash
    ):
        split_reason = "equivocating_root_same_size"
    elif proof.old_size != local_cp.tree_size or proof.new_size != remote_cp.tree_size:
        split_reason = "consistency_proof_size_mismatch"
    elif not verify_consistency_proof(
        local_cp,
        remote_cp,
        proof.proof_path,
        raise_on_error=False,
    ):
        split_reason = "consistency_proof_invalid"

    if split_reason is not None:
        result = WitnessVerificationResult(
            consistent=False,
            split_view_detected=True,
            reason=split_reason,
            local_tree_size=local_cp.tree_size,
            remote_tree_size=remote_cp.tree_size,
            local_root_hash=local_cp.root_hash,
            remote_root_hash=remote_cp.root_hash,
            witness_url=witness_url,
        )
        if raise_on_split_view:
            msg = (
                f"Split-view detected from witness {witness_url}: {split_reason} "
                f"(local_size={local_cp.tree_size}, remote_size={remote_cp.tree_size}, "
                f"local_root={local_cp.root_hash[:16]}, remote_root={remote_cp.root_hash[:16]})"
            )
            raise SplitViewDetectedError(msg)
        return result

    return WitnessVerificationResult(
        consistent=True,
        split_view_detected=False,
        reason="consistent_append_only",
        local_tree_size=local_cp.tree_size,
        remote_tree_size=remote_cp.tree_size,
        local_root_hash=local_cp.root_hash,
        remote_root_hash=remote_cp.root_hash,
        witness_url=witness_url,
    )
