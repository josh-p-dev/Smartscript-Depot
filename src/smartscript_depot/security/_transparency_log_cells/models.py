"""Constants, exceptions, validation helpers, and immutable data models for the revocation transparency log."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

TRANSPARENCY_LOG_SCHEMA_VERSION = "depot.security.revocation_transparency_log.v1"
CHECKPOINT_ENVELOPE_SCHEMA_VERSION = "depot.security.revocation_checkpoint_envelope.v1"
SHA384_HEX_LEN = 96
EMPTY_TREE_ROOT_SHA384 = hashlib.sha384(b"").hexdigest()
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

_LOWER_HEX_CHARS = frozenset("0123456789abcdef")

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
