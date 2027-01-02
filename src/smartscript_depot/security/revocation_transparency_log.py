"""RFC-6962 / RFC-9162 style SHA-384 append-only Merkle revocation transparency log."""

from __future__ import annotations

import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime

from smartscript_depot.security._transparency_log_cells.checkpoint_io import (
    _canonical_json_bytes,
    load_checkpoint_from_disk,
    save_checkpoint_to_disk,
)
from smartscript_depot.security._transparency_log_cells.merkle_proofs import (
    _build_path,
    _is_power_of_two,
    _largest_power_of_two_less_than,
    _leaf_hashes,
    _mth,
    _subproof,
    build_consistency_proof,
    build_inclusion_proof,
    canonical_revocation_leaf_bytes,
    compute_merkle_root,
    hash_leaf,
    hash_node,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from smartscript_depot.security._transparency_log_cells.models import (
    CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
    EMPTY_TREE_ROOT_SHA384,
    LEAF_PREFIX,
    NODE_PREFIX,
    SHA384_HEX_LEN,
    TRANSPARENCY_LOG_SCHEMA_VERSION,
    CheckpointIntegrityError,
    ConsistencyProof,
    ConsistencyProofError,
    InclusionProof,
    InclusionProofError,
    LeafInput,
    SplitViewDetectedError,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    WitnessVerificationResult,
    _coerce_checkpoint,
    _require_hash_sequence,
    _require_non_neg_int,
    _require_sha384_hex,
)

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

# Retain internal cell helper bindings on the facade for compatibility.
_INTERNAL_REEXPORTS = (
    _canonical_json_bytes,
    _build_path,
    _is_power_of_two,
    _largest_power_of_two_less_than,
    _leaf_hashes,
    _subproof,
    _require_hash_sequence,
    _require_sha384_hex,
)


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
