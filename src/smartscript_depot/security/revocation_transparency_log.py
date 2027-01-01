"""RFC-6962 / RFC-9162 style SHA-384 append-only Merkle revocation transparency log."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

TRANSPARENCY_LOG_SCHEMA_VERSION = "depot.security.revocation_transparency_log.v1"
SHA384_HEX_LEN = 96
EMPTY_TREE_ROOT_SHA384 = hashlib.sha384(b"").hexdigest()
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

_LOWER_HEX_CHARS = frozenset("0123456789abcdef")

__all__ = [
    "EMPTY_TREE_ROOT_SHA384",
    "LEAF_PREFIX",
    "NODE_PREFIX",
    "SHA384_HEX_LEN",
    "TRANSPARENCY_LOG_SCHEMA_VERSION",
    "ConsistencyProof",
    "ConsistencyProofError",
    "InclusionProof",
    "InclusionProofError",
    "RevocationTransparencyLog",
    "TransparencyLogCheckpoint",
    "TransparencyLogError",
    "build_consistency_proof",
    "build_inclusion_proof",
    "canonical_revocation_leaf_bytes",
    "compute_merkle_root",
    "hash_leaf",
    "hash_node",
    "verify_consistency_proof",
    "verify_inclusion_proof",
]

LeafInput = Mapping[str, Any] | str | bytes | bytearray | memoryview


class TransparencyLogError(ValueError):
    """Base error for revocation transparency log validation and proof failures."""


class InclusionProofError(TransparencyLogError):
    """Raised when a Merkle inclusion proof is malformed or fails verification."""


class ConsistencyProofError(TransparencyLogError):
    """Raised when a Merkle consistency proof is malformed or fails verification."""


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
