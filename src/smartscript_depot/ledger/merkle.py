"""Content-addressed Execution Merkle DAG for SmartScript Depot.

Pure Python 3.11+ standard-library implementation providing deterministic canonical
hashing, domain-separated Merkle trees, O(log N) inclusion proofs, and causal DAG
verification for SmartScript execution ledgers.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import math
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePath
from typing import Any, Literal

MERKLE_SCHEMA_VERSION = "merkle_dag.v1"
MERKLE_PROOF_SCHEMA_VERSION = "merkle_proof.v1"
LEAF_DOMAIN_PREFIX = b"\x00smartscript.merkle.leaf.v1:"
NODE_DOMAIN_PREFIX = b"\x01smartscript.merkle.node.v1:"

_EMPTY_ROOT_SENTINEL = b"smartscript.merkle.empty.v1"
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

__all__ = [
    "LEAF_DOMAIN_PREFIX",
    "MERKLE_PROOF_SCHEMA_VERSION",
    "MERKLE_SCHEMA_VERSION",
    "NODE_DOMAIN_PREFIX",
    "ExecutionMerkleDAG",
    "InclusionProofStep",
    "MerkleInclusionProof",
    "MerkleIntegrityError",
    "MerkleNode",
    "build_inclusion_proof",
    "canonical_bytes",
    "compute_memo_key",
    "compute_merkle_root",
    "hash_merkle_leaf",
    "hash_merkle_pair",
    "normalize_effect_row",
    "sha256_digest",
    "verify_inclusion_proof",
]


class MerkleIntegrityError(ValueError):
    """Raised on tamper detection, invalid SHA-256 hex, or broken DAG invariants."""


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_sha256_hex(value: Any, *, field_name: str = "digest") -> str:
    if not _is_valid_sha256_hex(value):
        raise MerkleIntegrityError(f"Invalid SHA-256 hex digest for {field_name}: {value!r}")
    return value.lower()


def normalize_effect_row(effect_row: Sequence[str] | str | None) -> tuple[str, ...]:
    """Normalize an effect row into a deduplicated, sorted tuple of lowercase strings."""
    if effect_row is None:
        return ("read_only",)
    raw_items: Sequence[str] = (effect_row,) if isinstance(effect_row, str) else effect_row
    cleaned = {str(item).strip().lower() for item in raw_items if str(item).strip()}
    if not cleaned:
        return ("read_only",)
    return tuple(sorted(cleaned))


def _canonical_json_str(normalized: Any) -> str:
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _normalize_for_canonical(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float is not permitted in canonical_bytes: {value!r}")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes_hex__": bytes(value).hex()}
    if isinstance(value, PurePath):
        return value.as_posix()
    if isinstance(value, Mapping):
        return {str(k): _normalize_for_canonical(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (set, frozenset)):
        normalized_items = [_normalize_for_canonical(item) for item in value]
        normalized_items.sort(key=_canonical_json_str)
        return normalized_items
    if isinstance(value, (list, tuple)):
        return [_normalize_for_canonical(item) for item in value]
    to_dict_fn = getattr(value, "to_dict", None)
    if callable(to_dict_fn) and not isinstance(value, type):
        return _normalize_for_canonical(to_dict_fn())
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _normalize_for_canonical(dataclasses.asdict(value))
    raise TypeError(f"Unsupported type for canonical_bytes: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """Serialize any supported Python value to deterministic UTF-8 canonical JSON bytes."""
    normalized = _normalize_for_canonical(value)
    return _canonical_json_str(normalized).encode("utf-8")


def sha256_digest(value: Any) -> str:
    """Return 64-character lowercase hex SHA-256 digest of bytes or canonicalized value."""
    raw = bytes(value) if isinstance(value, (bytes, bytearray)) else canonical_bytes(value)
    return hashlib.sha256(raw).hexdigest()


def hash_merkle_leaf(payload: Any) -> str:
    """Return domain-separated SHA-256 Merkle leaf digest."""
    raw = bytes(payload) if isinstance(payload, (bytes, bytearray)) else canonical_bytes(payload)
    return hashlib.sha256(LEAF_DOMAIN_PREFIX + raw).hexdigest()


def hash_merkle_pair(left_hex: str, right_hex: str) -> str:
    """Return domain-separated SHA-256 internal Merkle node digest for a child pair."""
    left = _validate_sha256_hex(left_hex, field_name="left_hex")
    right = _validate_sha256_hex(right_hex, field_name="right_hex")
    return hashlib.sha256(NODE_DOMAIN_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def compute_memo_key(op_hash: str, input_hash: str) -> str:
    """Compute deterministic memoization key from operation and input digests."""
    return sha256_digest({"input_hash": input_hash, "op_hash": op_hash})


@dataclass(frozen=True)
class MerkleNode:
    """Immutable content-addressed execution step node in a Merkle DAG."""

    node_hash: str
    step_id: str
    step_index: int
    input_hash: str
    op_hash: str
    effect_row: tuple[str, ...] = ("read_only",)
    output_hash: str = ""
    parent_hashes: tuple[str, ...] = ()
    idempotent: bool = False
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    provenance: str = "s0_deterministic"
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        *,
        step_id: str,
        step_index: int,
        input_hash: str,
        op_hash: str,
        effect_row: Sequence[str] | str = ("read_only",),
        output_hash: str,
        parent_hashes: Sequence[str] = (),
        idempotent: bool = False,
        latency_ms: float = 0.0,
        cost_usd: float = 0.0,
        provenance: str = "s0_deterministic",
        metadata: Mapping[str, Any] | None = None,
    ) -> MerkleNode:
        norm_input = _validate_sha256_hex(input_hash, field_name="input_hash")
        norm_op = _validate_sha256_hex(op_hash, field_name="op_hash")
        norm_output = _validate_sha256_hex(output_hash, field_name="output_hash")
        norm_parents = tuple(_validate_sha256_hex(h, field_name="parent_hash") for h in parent_hashes)
        norm_effects = normalize_effect_row(effect_row)
        meta_copy = dict(metadata) if metadata is not None else {}

        draft = cls(
            node_hash="",
            step_id=str(step_id),
            step_index=int(step_index),
            input_hash=norm_input,
            op_hash=norm_op,
            effect_row=norm_effects,
            output_hash=norm_output,
            parent_hashes=norm_parents,
            idempotent=bool(idempotent),
            latency_ms=float(latency_ms),
            cost_usd=float(cost_usd),
            provenance=str(provenance),
            metadata=meta_copy,
        )
        computed_hash = draft.expected_hash()
        return dataclasses.replace(draft, node_hash=computed_hash)

    def canonical_envelope(self) -> dict[str, Any]:
        """Return the content-addressed fields committed into node_hash."""
        return {
            "step_id": self.step_id,
            "step_index": self.step_index,
            "input_hash": self.input_hash,
            "op_hash": self.op_hash,
            "effect_row": list(self.effect_row),
            "output_hash": self.output_hash,
            "parent_hashes": list(self.parent_hashes),
            "idempotent": bool(self.idempotent),
        }

    def expected_hash(self) -> str:
        return hash_merkle_leaf(self.canonical_envelope())

    def verify(self) -> bool:
        """Verify structural digest validity and content-addressed node_hash without raising."""
        try:
            if isinstance(self.step_index, bool) or not isinstance(self.step_index, int) or self.step_index < 0:
                return False
            if not _is_valid_sha256_hex(self.node_hash):
                return False
            if not _is_valid_sha256_hex(self.input_hash):
                return False
            if not _is_valid_sha256_hex(self.op_hash):
                return False
            if not _is_valid_sha256_hex(self.output_hash):
                return False
            if not isinstance(self.parent_hashes, tuple):
                return False
            if any(not _is_valid_sha256_hex(parent) for parent in self.parent_hashes):
                return False
            return hmac.compare_digest(self.node_hash, self.expected_hash())
        except (TypeError, ValueError, AttributeError, MerkleIntegrityError):
            return False

    def assert_valid(self) -> None:
        if not self.verify():
            raise MerkleIntegrityError(
                f"MerkleNode integrity check failed for step_id={self.step_id!r}, step_index={self.step_index!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_hash": self.node_hash,
            "step_id": self.step_id,
            "step_index": self.step_index,
            "input_hash": self.input_hash,
            "op_hash": self.op_hash,
            "effect_row": list(self.effect_row),
            "output_hash": self.output_hash,
            "parent_hashes": list(self.parent_hashes),
            "idempotent": bool(self.idempotent),
            "latency_ms": float(self.latency_ms),
            "cost_usd": float(self.cost_usd),
            "provenance": self.provenance,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleNode:
        raw_effects = data.get("effect_row", ("read_only",))
        raw_parents = data.get("parent_hashes", ())
        raw_metadata = data.get("metadata")
        return cls(
            node_hash=str(data.get("node_hash", "")),
            step_id=str(data.get("step_id", "")),
            step_index=int(data.get("step_index", 0)),
            input_hash=str(data.get("input_hash", "")),
            op_hash=str(data.get("op_hash", "")),
            effect_row=tuple(str(item) for item in raw_effects)
            if not isinstance(raw_effects, str)
            else normalize_effect_row(raw_effects),
            output_hash=str(data.get("output_hash", "")),
            parent_hashes=tuple(str(h) for h in raw_parents),
            idempotent=bool(data.get("idempotent", False)),
            latency_ms=float(data.get("latency_ms", 0.0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            provenance=str(data.get("provenance", "s0_deterministic")),
            metadata=dict(raw_metadata) if isinstance(raw_metadata, Mapping) else {},
        )


@dataclass(frozen=True)
class InclusionProofStep:
    """Single sibling step along a binary Merkle inclusion proof path."""

    sibling_hash: str
    position: Literal["left", "right"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "sibling_hash": self.sibling_hash,
            "position": self.position,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InclusionProofStep:
        return cls(
            sibling_hash=str(data["sibling_hash"]),
            position=data["position"],
        )


@dataclass(frozen=True)
class MerkleInclusionProof:
    """O(log N) Merkle inclusion proof for a single leaf hash."""

    leaf_hash: str
    leaf_index: int
    tree_size: int
    root_hash: str
    steps: tuple[InclusionProofStep, ...]
    schema_version: str = MERKLE_PROOF_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "leaf_hash": self.leaf_hash,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "steps": [step.to_dict() for step in self.steps],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleInclusionProof:
        raw_steps = data.get("steps", ())
        steps = tuple(
            step if isinstance(step, InclusionProofStep) else InclusionProofStep.from_dict(step) for step in raw_steps
        )
        return cls(
            leaf_hash=str(data["leaf_hash"]),
            leaf_index=int(data["leaf_index"]),
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            steps=steps,
            schema_version=str(data.get("schema_version", MERKLE_PROOF_SCHEMA_VERSION)),
        )


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute binary Merkle root over leaf hashes with odd-leaf duplication."""
    if not leaf_hashes:
        return sha256_digest(_EMPTY_ROOT_SENTINEL)

    level = [_validate_sha256_hex(h, field_name="leaf_hash") for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [hash_merkle_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def build_inclusion_proof(leaf_hashes: Sequence[str], target_index: int) -> MerkleInclusionProof:
    """Build an O(log N) binary Merkle inclusion proof for target_index."""
    if not leaf_hashes:
        raise ValueError("Cannot build inclusion proof for an empty Merkle tree")
    if isinstance(target_index, bool) or not isinstance(target_index, int):
        raise IndexError(f"target_index must be an int, got {target_index!r}")
    if target_index < 0 or target_index >= len(leaf_hashes):
        raise IndexError(f"target_index {target_index} out of range for tree size {len(leaf_hashes)}")

    level = [_validate_sha256_hex(h, field_name="leaf_hash") for h in leaf_hashes]
    leaf_hash = level[target_index]
    tree_size = len(level)
    idx = target_index
    steps: list[InclusionProofStep] = []

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if idx % 2 == 0:
            steps.append(InclusionProofStep(sibling_hash=level[idx + 1], position="right"))
        else:
            steps.append(InclusionProofStep(sibling_hash=level[idx - 1], position="left"))
        level = [hash_merkle_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2

    return MerkleInclusionProof(
        leaf_hash=leaf_hash,
        leaf_index=target_index,
        tree_size=tree_size,
        root_hash=level[0],
        steps=tuple(steps),
    )


def verify_inclusion_proof(proof: MerkleInclusionProof, expected_root: str | None = None) -> bool:
    """Verify a MerkleInclusionProof without raising on malformed or tampered inputs."""
    try:
        if not isinstance(proof, MerkleInclusionProof):
            return False
        if isinstance(proof.tree_size, bool) or not isinstance(proof.tree_size, int) or proof.tree_size <= 0:
            return False
        if (
            isinstance(proof.leaf_index, bool)
            or not isinstance(proof.leaf_index, int)
            or proof.leaf_index < 0
            or proof.leaf_index >= proof.tree_size
        ):
            return False
        if not _is_valid_sha256_hex(proof.leaf_hash) or not _is_valid_sha256_hex(proof.root_hash):
            return False

        target_root = proof.root_hash if expected_root is None else expected_root
        if not _is_valid_sha256_hex(target_root):
            return False

        expected_steps = 0 if proof.tree_size == 1 else (proof.tree_size - 1).bit_length()
        if not isinstance(proof.steps, (tuple, list)) or len(proof.steps) != expected_steps:
            return False

        current = proof.leaf_hash.lower()
        idx = proof.leaf_index
        for step in proof.steps:
            if not isinstance(step, InclusionProofStep):
                return False
            if step.position not in ("left", "right"):
                return False
            expected_position = "right" if (idx & 1) == 0 else "left"
            if step.position != expected_position:
                return False
            if not _is_valid_sha256_hex(step.sibling_hash):
                return False
            if step.position == "right":
                current = hash_merkle_pair(current, step.sibling_hash)
            else:
                current = hash_merkle_pair(step.sibling_hash, current)
            idx >>= 1

        return hmac.compare_digest(current, target_root.lower())
    except (TypeError, ValueError, AttributeError, MerkleIntegrityError):
        return False


class ExecutionMerkleDAG:
    """Append-only execution Merkle DAG with causal lineage and inclusion proofs."""

    def __init__(self, run_id: str = "", nodes: Sequence[MerkleNode] = (), *, verify: bool = True) -> None:
        self._run_id: str = str(run_id)
        self._nodes: list[MerkleNode] = []
        self._by_hash: dict[str, MerkleNode] = {}
        self._by_step_id: dict[str, MerkleNode] = {}

        for node in nodes:
            self._nodes.append(node)
            self._by_hash[node.node_hash] = node
            self._by_step_id[node.step_id] = node

        if verify and self._nodes:
            self.assert_integrity()

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def nodes(self) -> tuple[MerkleNode, ...]:
        return tuple(self._nodes)

    @property
    def leaf_hashes(self) -> tuple[str, ...]:
        return tuple(node.node_hash for node in self._nodes)

    @property
    def root_hash(self) -> str:
        return compute_merkle_root(self.leaf_hashes)

    @property
    def root(self) -> str:
        return self.root_hash

    def compute_root(self) -> str:
        return self.root_hash

    def append(self, node: MerkleNode, *, verify_parents: bool = True) -> MerkleNode:
        node.assert_valid()
        expected_index = len(self._nodes)
        if node.step_index != expected_index:
            raise MerkleIntegrityError(
                f"Out-of-order step_index: expected {expected_index}, got {node.step_index}"
            )
        if node.node_hash in self._by_hash:
            raise MerkleIntegrityError(f"Duplicate node_hash: {node.node_hash}")
        if verify_parents:
            for parent_hash in node.parent_hashes:
                if parent_hash == node.node_hash or parent_hash not in self._by_hash:
                    raise MerkleIntegrityError(
                        f"Missing or invalid parent_hash {parent_hash!r} for step_id={node.step_id!r}"
                    )

        self._nodes.append(node)
        self._by_hash[node.node_hash] = node
        self._by_step_id[node.step_id] = node
        return node

    def append_step(
        self,
        *,
        step_id: str,
        input_data: Any = None,
        input_hash: str | None = None,
        op_spec: Any = None,
        op_hash: str | None = None,
        effect_row: Sequence[str] | str = ("read_only",),
        output_data: Any = None,
        output_hash: str | None = None,
        parent_hashes: Sequence[str] | None = None,
        idempotent: bool = False,
        latency_ms: float = 0.0,
        cost_usd: float = 0.0,
        provenance: str = "s0_deterministic",
        metadata: Mapping[str, Any] | None = None,
    ) -> MerkleNode:
        resolved_input_hash = input_hash if input_hash is not None else sha256_digest(input_data)
        resolved_op_hash = op_hash if op_hash is not None else sha256_digest(op_spec)
        resolved_output_hash = output_hash if output_hash is not None else sha256_digest(output_data)
        if parent_hashes is None:
            resolved_parents: Sequence[str] = () if not self._nodes else (self._nodes[-1].node_hash,)
        else:
            resolved_parents = parent_hashes

        node = MerkleNode.create(
            step_id=step_id,
            step_index=len(self._nodes),
            input_hash=resolved_input_hash,
            op_hash=resolved_op_hash,
            effect_row=effect_row,
            output_hash=resolved_output_hash,
            parent_hashes=resolved_parents,
            idempotent=idempotent,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
            provenance=provenance,
            metadata=metadata,
        )
        return self.append(node)

    def get_node(self, node_hash: str) -> MerkleNode | None:
        return self._by_hash.get(node_hash)

    def get_by_step_id(self, step_id: str) -> MerkleNode | None:
        return self._by_step_id.get(step_id)

    def get_by_index(self, step_index: int) -> MerkleNode:
        if isinstance(step_index, bool) or not isinstance(step_index, int):
            raise IndexError(f"step_index must be an int, got {step_index!r}")
        if step_index < 0 or step_index >= len(self._nodes):
            raise IndexError(f"step_index {step_index} out of range for DAG of size {len(self._nodes)}")
        return self._nodes[step_index]

    def _resolve_index(self, target: int | str) -> int:
        if isinstance(target, int) and not isinstance(target, bool):
            if target < 0 or target >= len(self._nodes):
                raise IndexError(f"step_index {target} out of range for DAG of size {len(self._nodes)}")
            return target
        if isinstance(target, str):
            for idx, node in enumerate(self._nodes):
                if node.node_hash == target:
                    return idx
            for idx, node in enumerate(self._nodes):
                if node.step_id == target:
                    return idx
            raise KeyError(f"Target step not found in DAG: {target!r}")
        raise KeyError(f"Unsupported target identifier: {target!r}")

    def build_inclusion_proof(self, target: int | str) -> MerkleInclusionProof:
        idx = self._resolve_index(target)
        return build_inclusion_proof(self.leaf_hashes, idx)

    def verify_inclusion_proof(self, proof: MerkleInclusionProof) -> bool:
        return verify_inclusion_proof(proof, expected_root=self.root_hash)

    def verify_integrity(self) -> bool:
        try:
            self.assert_integrity()
            return True
        except MerkleIntegrityError:
            return False

    def assert_integrity(self) -> None:
        seen_hashes: set[str] = set()
        for idx, node in enumerate(self._nodes):
            node.assert_valid()
            if node.step_index != idx:
                raise MerkleIntegrityError(
                    f"Non-contiguous step_index at position {idx}: got {node.step_index}"
                )
            if node.node_hash in seen_hashes:
                raise MerkleIntegrityError(f"Duplicate node_hash at position {idx}: {node.node_hash}")
            for parent_hash in node.parent_hashes:
                if parent_hash not in seen_hashes:
                    raise MerkleIntegrityError(
                        f"Broken causal parent chain at step_index={idx}: parent {parent_hash!r} not seen earlier"
                    )
            seen_hashes.add(node.node_hash)

        if self._nodes:
            root = self.root_hash
            leaves = self.leaf_hashes
            for idx in range(len(self._nodes)):
                proof = build_inclusion_proof(leaves, idx)
                if not verify_inclusion_proof(proof, expected_root=root):
                    raise MerkleIntegrityError(f"Inclusion proof verification failed at step_index={idx}")

    def causal_cone(self, start_step: int | str) -> tuple[MerkleNode, ...]:
        start_idx = self._resolve_index(start_step)
        start_node = self._nodes[start_idx]
        cone_hashes: set[str] = {start_node.node_hash}
        cone_nodes: dict[int, MerkleNode] = {start_idx: start_node}

        changed = True
        while changed:
            changed = False
            for idx, node in enumerate(self._nodes):
                if idx in cone_nodes:
                    continue
                if any(parent in cone_hashes for parent in node.parent_hashes):
                    cone_hashes.add(node.node_hash)
                    cone_nodes[idx] = node
                    changed = True

        return tuple(cone_nodes[idx] for idx in sorted(cone_nodes))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MERKLE_SCHEMA_VERSION,
            "run_id": self._run_id,
            "root_hash": self.root_hash,
            "nodes": [node.to_dict() for node in self._nodes],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, verify: bool = True) -> ExecutionMerkleDAG:
        run_id = str(data.get("run_id", ""))
        raw_nodes = data.get("nodes", ())
        nodes = [
            node if isinstance(node, MerkleNode) else MerkleNode.from_dict(node)
            for node in raw_nodes
        ]
        dag = cls(run_id=run_id, nodes=nodes, verify=verify)
        if verify:
            expected_root = data.get("root_hash")
            if expected_root is not None and (
                not _is_valid_sha256_hex(expected_root)
                or not hmac.compare_digest(expected_root.lower(), dag.root_hash)
            ):
                raise MerkleIntegrityError(
                    f"DAG root_hash mismatch: expected {expected_root!r}, computed {dag.root_hash!r}"
                )
        return dag

    def __len__(self) -> int:
        return len(self._nodes)

    def __iter__(self) -> Iterator[MerkleNode]:
        return iter(self._nodes)
