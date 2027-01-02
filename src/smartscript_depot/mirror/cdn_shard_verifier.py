"""Multi-region CDN index shard and SHA-384 Merkle range-proof verifier.

Generates and verifies compact binary SHA-384 Merkle range proofs over
contiguous index shard slices ``[start_index, end_index)`` without requiring
the full depot catalog. Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from smartscript_depot.mirror.airgap_merkle_verifier import (
    EMPTY_MERKLE_ROOT,
    INTERNAL_DOMAIN_PREFIX,
    compute_internal_hash,
)
from smartscript_depot.mirror.mirror_backpressure_controller import BackpressureDecision

CDN_SHARD_PROOF_SCHEMA_VERSION = "cdn_shard_merkle_range_proof.v1"
CDN_SHARD_LEAF_DOMAIN_PREFIX = b"\x03cdn-shard-leaf\x00"

_SHA384_LOWER_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


@dataclass(frozen=True)
class RangeProofNode:
    """Single boundary sibling hash in a Merkle range proof."""

    level: int
    index: int
    side: Literal["left", "right"]
    hash_sha384: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "index": self.index,
            "side": self.side,
            "hash_sha384": self.hash_sha384,
        }


@dataclass(frozen=True)
class CdnShardRangeProof:
    """Compact SHA-384 Merkle range proof for a contiguous shard slice."""

    schema_version: str
    root_sha384: str
    total_entries: int
    start_index: int
    end_index: int
    left_boundary: tuple[RangeProofNode, ...]
    right_boundary: tuple[RangeProofNode, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "root_sha384": self.root_sha384,
            "total_entries": self.total_entries,
            "start_index": self.start_index,
            "end_index": self.end_index,
            "left_boundary": [node.to_dict() for node in self.left_boundary],
            "right_boundary": [node.to_dict() for node in self.right_boundary],
        }


@dataclass(frozen=True)
class CdnShardVerificationReceipt:
    """Fail-closed verification receipt for a CDN index shard slice."""

    valid: bool
    computed_root_sha384: str
    expected_root_sha384: str
    total_entries: int
    start_index: int
    end_index: int
    verified_entry_count: int
    verified_at_utc: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "computed_root_sha384": self.computed_root_sha384,
            "expected_root_sha384": self.expected_root_sha384,
            "total_entries": self.total_entries,
            "start_index": self.start_index,
            "end_index": self.end_index,
            "verified_entry_count": self.verified_entry_count,
            "verified_at_utc": self.verified_at_utc,
            "errors": list(self.errors),
        }


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_sha384_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA384_LOWER_HEX_RE.match(value))


def canonical_shard_entry_bytes(entry: Mapping[str, Any]) -> bytes:
    """Serialize a shard entry mapping to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        entry,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_shard_leaf_hash(entry: Mapping[str, Any] | bytes | str) -> str:
    """Compute a domain-separated SHA-384 hex digest for a shard entry."""
    if isinstance(entry, Mapping):
        payload = canonical_shard_entry_bytes(entry)
    elif isinstance(entry, bytes):
        payload = entry
    elif isinstance(entry, str):
        payload = entry.encode("utf-8")
    else:
        msg = f"Unsupported shard entry type: {type(entry).__name__}"
        raise TypeError(msg)
    return hashlib.sha384(CDN_SHARD_LEAF_DOMAIN_PREFIX + payload).hexdigest()


def compute_shard_merkle_root(entries: Sequence[Mapping[str, Any] | bytes | str]) -> str:
    """Compute the binary SHA-384 Merkle root over ``entries``.

    Returns ``EMPTY_MERKLE_ROOT`` for an empty sequence. Odd levels duplicate
    the final node, matching ``airgap_merkle_verifier.compute_merkle_root``.
    """
    if not entries:
        return EMPTY_MERKLE_ROOT

    level = [compute_shard_leaf_hash(entry) for entry in entries]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            compute_internal_hash(level[idx], level[idx + 1])
            for idx in range(0, len(level), 2)
        ]
    return level[0]


def generate_cdn_shard_range_proof(
    all_entries: Sequence[Mapping[str, Any] | bytes | str],
    start_index: int,
    end_index: int,
) -> CdnShardRangeProof:
    """Generate a compact SHA-384 Merkle range proof for ``all_entries[start_index:end_index]``."""
    if not _is_strict_int(start_index) or not _is_strict_int(end_index):
        msg = "start_index and end_index must be integers"
        raise ValueError(msg)
    total_entries = len(all_entries)
    if total_entries == 0 or not (0 <= start_index < end_index <= total_entries):
        msg = (
            f"Invalid shard range [{start_index}, {end_index}) "
            f"for total_entries={total_entries}"
        )
        raise ValueError(msg)

    level = [compute_shard_leaf_hash(entry) for entry in all_entries]
    lo = start_index
    hi = end_index - 1
    left_boundary: list[RangeProofNode] = []
    right_boundary: list[RangeProofNode] = []
    lvl = 0

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if lo % 2 == 1:
            left_boundary.append(
                RangeProofNode(
                    level=lvl,
                    index=lo - 1,
                    side="left",
                    hash_sha384=level[lo - 1],
                )
            )
        if hi % 2 == 0:
            right_boundary.append(
                RangeProofNode(
                    level=lvl,
                    index=hi + 1,
                    side="right",
                    hash_sha384=level[hi + 1],
                )
            )
        level = [
            compute_internal_hash(level[idx], level[idx + 1])
            for idx in range(0, len(level), 2)
        ]
        lo //= 2
        hi //= 2
        lvl += 1

    return CdnShardRangeProof(
        schema_version=CDN_SHARD_PROOF_SCHEMA_VERSION,
        root_sha384=level[0],
        total_entries=total_entries,
        start_index=start_index,
        end_index=end_index,
        left_boundary=tuple(left_boundary),
        right_boundary=tuple(right_boundary),
    )


def _parse_boundary_nodes(
    raw_nodes: Any,
    expected_side: Literal["left", "right"],
    errors: list[str],
) -> tuple[RangeProofNode, ...]:
    if not isinstance(raw_nodes, list | tuple):
        errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_LIST")
        return ()

    parsed: list[RangeProofNode] = []
    for item in raw_nodes:
        if isinstance(item, RangeProofNode):
            node = item
        elif isinstance(item, Mapping):
            lvl = item.get("level")
            idx = item.get("index")
            side = item.get("side")
            digest = item.get("hash_sha384")
            if not _is_strict_int(lvl) or lvl < 0 or not _is_strict_int(idx) or idx < 0:
                errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_COORDS")
                continue
            if side != expected_side:
                errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_SIDE")
                continue
            if not _is_valid_sha384_hex(digest):
                errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_HASH")
                continue
            node = RangeProofNode(
                level=lvl,
                index=idx,
                side=expected_side,
                hash_sha384=digest,
            )
        else:
            errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_TYPE")
            continue

        if node.side != expected_side:
            errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_SIDE")
            continue
        if not _is_strict_int(node.level) or node.level < 0 or not _is_strict_int(node.index) or node.index < 0:
            errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_COORDS")
            continue
        if not _is_valid_sha384_hex(node.hash_sha384):
            errors.append(f"INVALID_{expected_side.upper()}_BOUNDARY_NODE_HASH")
            continue
        parsed.append(node)
    return tuple(parsed)


def _coerce_range_proof(
    range_proof: CdnShardRangeProof | Mapping[str, Any],
    errors: list[str],
) -> CdnShardRangeProof | None:
    if isinstance(range_proof, CdnShardRangeProof):
        left = _parse_boundary_nodes(range_proof.left_boundary, "left", errors)
        right = _parse_boundary_nodes(range_proof.right_boundary, "right", errors)
        return CdnShardRangeProof(
            schema_version=range_proof.schema_version,
            root_sha384=range_proof.root_sha384,
            total_entries=range_proof.total_entries,
            start_index=range_proof.start_index,
            end_index=range_proof.end_index,
            left_boundary=left,
            right_boundary=right,
        )

    if not isinstance(range_proof, Mapping):
        errors.append("INVALID_RANGE_PROOF_TYPE")
        return None

    schema_version = range_proof.get("schema_version")
    root_sha384 = range_proof.get("root_sha384")
    total_entries = range_proof.get("total_entries")
    start_index = range_proof.get("start_index")
    end_index = range_proof.get("end_index")

    if not isinstance(schema_version, str):
        errors.append("INVALID_PROOF_SCHEMA_VERSION")
        schema_version = ""
    if not isinstance(root_sha384, str):
        errors.append("INVALID_PROOF_ROOT_FORMAT")
        root_sha384 = ""
    if not _is_strict_int(total_entries):
        errors.append("INVALID_PROOF_TOTAL_ENTRIES")
        total_entries = -1
    if not _is_strict_int(start_index) or not _is_strict_int(end_index):
        errors.append("INVALID_PROOF_RANGE_BOUNDS")
        start_index = -1
        end_index = -1

    left = _parse_boundary_nodes(range_proof.get("left_boundary"), "left", errors)
    right = _parse_boundary_nodes(range_proof.get("right_boundary"), "right", errors)
    return CdnShardRangeProof(
        schema_version=schema_version,
        root_sha384=root_sha384,
        total_entries=total_entries,
        start_index=start_index,
        end_index=end_index,
        left_boundary=left,
        right_boundary=right,
    )


def _index_boundary_nodes(
    nodes: tuple[RangeProofNode, ...],
    side_label: str,
    errors: list[str],
) -> dict[tuple[int, int], RangeProofNode]:
    indexed: dict[tuple[int, int], RangeProofNode] = {}
    for node in nodes:
        key = (node.level, node.index)
        if key in indexed:
            errors.append(f"DUPLICATE_{side_label}_BOUNDARY_NODE:level={node.level},index={node.index}")
        else:
            indexed[key] = node
    return indexed


def _reconstruct_root(
    leaf_hashes: list[str],
    total_entries: int,
    start_index: int,
    end_index: int,
    proof: CdnShardRangeProof,
    errors: list[str],
) -> str:
    left_map = _index_boundary_nodes(proof.left_boundary, "LEFT", errors)
    right_map = _index_boundary_nodes(proof.right_boundary, "RIGHT", errors)
    if errors:
        return ""

    current = list(leaf_hashes)
    tree_size = total_entries
    lo = start_index
    hi = end_index - 1
    lvl = 0

    while tree_size > 1:
        if lo % 2 == 1:
            left_node = left_map.pop((lvl, lo - 1), None)
            if left_node is None:
                errors.append(f"MISSING_LEFT_BOUNDARY_NODE:level={lvl},index={lo - 1}")
                return ""
            current.insert(0, left_node.hash_sha384)
        if hi % 2 == 0:
            right_node = right_map.pop((lvl, hi + 1), None)
            if right_node is None:
                errors.append(f"MISSING_RIGHT_BOUNDARY_NODE:level={lvl},index={hi + 1}")
                return ""
            current.append(right_node.hash_sha384)

        current = [
            compute_internal_hash(current[idx], current[idx + 1])
            for idx in range(0, len(current), 2)
        ]
        tree_size = (tree_size + 1) // 2
        lo //= 2
        hi //= 2
        lvl += 1

    if left_map or right_map:
        errors.append("UNEXPECTED_BOUNDARY_NODES")

    return current[0] if current else ""


def verify_cdn_shard_range_proof(
    expected_root_sha384: str,
    total_entries: int,
    start_index: int,
    entries: Sequence[Mapping[str, Any] | bytes | str],
    range_proof: CdnShardRangeProof | Mapping[str, Any],
    *,
    verified_at_utc: str | None = None,
    backpressure_decision: BackpressureDecision | None = None,
) -> CdnShardVerificationReceipt:
    """Verify a CDN index shard slice against ``expected_root_sha384`` fail-closed."""
    timestamp = verified_at_utc or datetime.now(UTC).isoformat()
    if backpressure_decision is not None and not backpressure_decision.allow:
        entry_count = len(entries) if hasattr(entries, "__len__") else 0
        end_index = start_index + entry_count if _is_strict_int(start_index) else -1
        return CdnShardVerificationReceipt(
            valid=False,
            computed_root_sha384="",
            expected_root_sha384=expected_root_sha384 if isinstance(expected_root_sha384, str) else "",
            total_entries=total_entries if _is_strict_int(total_entries) else 0,
            start_index=start_index if _is_strict_int(start_index) else -1,
            end_index=end_index,
            verified_entry_count=0,
            verified_at_utc=timestamp,
            errors=(f"MIRROR_BACKPRESSURE_ACTIVE:{backpressure_decision.reason}",),
        )
    errors: list[str] = []

    if not _is_valid_sha384_hex(expected_root_sha384):
        errors.append("INVALID_EXPECTED_ROOT_FORMAT")
    if not _is_strict_int(total_entries) or total_entries < 1:
        errors.append("INVALID_TOTAL_ENTRIES")
    if not entries:
        errors.append("EMPTY_SHARD_SLICE")

    entry_count = len(entries)
    end_index = start_index + entry_count if _is_strict_int(start_index) else -1
    if (
        not _is_strict_int(start_index)
        or start_index < 0
        or (_is_strict_int(total_entries) and total_entries >= 1 and end_index > total_entries)
    ):
        errors.append("OUT_OF_BOUNDS_RANGE")

    proof = _coerce_range_proof(range_proof, errors)
    if proof is not None:
        if proof.schema_version != CDN_SHARD_PROOF_SCHEMA_VERSION:
            errors.append("INVALID_PROOF_SCHEMA_VERSION")
        if not _is_valid_sha384_hex(proof.root_sha384):
            errors.append("INVALID_PROOF_ROOT_FORMAT")
        elif _is_valid_sha384_hex(expected_root_sha384) and not hmac.compare_digest(
            proof.root_sha384, expected_root_sha384
        ):
            errors.append("PROOF_ROOT_MISMATCH")
        if proof.total_entries != total_entries:
            errors.append("PROOF_TOTAL_ENTRIES_MISMATCH")
        if proof.start_index != start_index or proof.end_index != end_index:
            errors.append("PROOF_RANGE_MISMATCH")

    if errors or proof is None:
        return CdnShardVerificationReceipt(
            valid=False,
            computed_root_sha384="",
            expected_root_sha384=expected_root_sha384 if isinstance(expected_root_sha384, str) else "",
            total_entries=total_entries if _is_strict_int(total_entries) else 0,
            start_index=start_index if _is_strict_int(start_index) else -1,
            end_index=end_index,
            verified_entry_count=0,
            verified_at_utc=timestamp,
            errors=tuple(errors),
        )

    try:
        leaf_hashes = [compute_shard_leaf_hash(entry) for entry in entries]
    except TypeError:
        return CdnShardVerificationReceipt(
            valid=False,
            computed_root_sha384="",
            expected_root_sha384=expected_root_sha384,
            total_entries=total_entries,
            start_index=start_index,
            end_index=end_index,
            verified_entry_count=0,
            verified_at_utc=timestamp,
            errors=("INVALID_SHARD_ENTRY_TYPE",),
        )

    computed_root = _reconstruct_root(
        leaf_hashes,
        total_entries,
        start_index,
        end_index,
        proof,
        errors,
    )
    if computed_root and not hmac.compare_digest(computed_root, expected_root_sha384):
        errors.append("MERKLE_ROOT_MISMATCH")

    valid = not errors and bool(computed_root)
    return CdnShardVerificationReceipt(
        valid=valid,
        computed_root_sha384=computed_root,
        expected_root_sha384=expected_root_sha384,
        total_entries=total_entries,
        start_index=start_index,
        end_index=end_index,
        verified_entry_count=entry_count if valid else 0,
        verified_at_utc=timestamp,
        errors=tuple(errors),
    )


@dataclass(frozen=True)
class CdnShardHttpFetchReceipt:
    """Fail-closed receipt for multi-edge HTTP CDN shard fetch and verification."""

    valid: bool
    selected_edge_url: str | None
    attempted_edges: tuple[str, ...]
    failed_edges: tuple[tuple[str, str], ...]
    failover_used: bool
    verification_receipt: CdnShardVerificationReceipt | None
    response_sha384: str
    fetched_at_utc: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "selected_edge_url": self.selected_edge_url,
            "attempted_edges": list(self.attempted_edges),
            "failed_edges": [
                {"edge_url": edge_url, "reason": reason}
                for edge_url, reason in self.failed_edges
            ],
            "failover_used": self.failover_used,
            "verification_receipt": (
                self.verification_receipt.to_dict()
                if self.verification_receipt is not None
                else None
            ),
            "response_sha384": self.response_sha384,
            "fetched_at_utc": self.fetched_at_utc,
            "errors": list(self.errors),
        }


def _validate_edge_url(edge_url: str, *, allow_loopback_only: bool) -> str | None:
    parsed = urllib.parse.urlparse(edge_url)
    if parsed.scheme not in {"http", "https"}:
        return f"UNSUPPORTED_EDGE_SCHEME:{parsed.scheme or 'missing'}"
    if not parsed.hostname:
        return "MISSING_EDGE_HOSTNAME"
    if allow_loopback_only and parsed.hostname != "127.0.0.1":
        return f"NON_LOOPBACK_EDGE_HOST:{parsed.hostname}"
    return None


def _build_shard_request_url(edge_url: str, shard_path: str) -> str:
    base = edge_url.rstrip("/")
    suffix = shard_path if shard_path.startswith("/") else f"/{shard_path}"
    return f"{base}{suffix}"


def _fetch_single_edge_bytes(
    full_url: str,
    *,
    timeout_s: float,
) -> tuple[bytes | None, str | None, str | None]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
    )
    try:
        with opener.open(full_url, timeout=timeout_s) as response:
            body = response.read()
            header_sha384 = response.headers.get("X-Depot-Shard-SHA384")
    except urllib.error.HTTPError as exc:
        return None, None, f"HTTP_ERROR:{exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, None, f"TRANSPORT_ERROR:{type(exc).__name__}"
    return body, header_sha384, None


def _parse_and_verify_edge_body(
    body: bytes,
    header_sha384: str | None,
    *,
    expected_root_sha384: str,
    total_entries: int,
    start_index: int,
    verified_at_utc: str,
    backpressure_decision: BackpressureDecision | None,
) -> tuple[CdnShardVerificationReceipt | None, str, str | None]:
    response_sha384 = hashlib.sha384(body).hexdigest()
    if header_sha384 is not None:
        normalized_header = header_sha384.strip().lower()
        if not _is_valid_sha384_hex(normalized_header) or not hmac.compare_digest(
            normalized_header, response_sha384
        ):
            return None, response_sha384, "HEADER_SHA384_MISMATCH"

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, response_sha384, "MALFORMED_SHARD_JSON"

    if not isinstance(payload, Mapping):
        return None, response_sha384, "INVALID_SHARD_PAYLOAD_SCHEMA"

    entries = payload.get("entries")
    range_proof = payload.get("range_proof")
    if not isinstance(entries, list) or not isinstance(range_proof, Mapping):
        return None, response_sha384, "INVALID_SHARD_PAYLOAD_SCHEMA"

    receipt = verify_cdn_shard_range_proof(
        expected_root_sha384,
        total_entries,
        start_index,
        entries,
        range_proof,
        verified_at_utc=verified_at_utc,
        backpressure_decision=backpressure_decision,
    )
    if not receipt.valid:
        joined = ",".join(receipt.errors) or "UNKNOWN"
        return receipt, response_sha384, f"MERKLE_PROOF_INVALID:{joined}"
    return receipt, response_sha384, None


def fetch_and_verify_cdn_shard_http(
    edge_urls: Sequence[str],
    *,
    expected_root_sha384: str,
    total_entries: int,
    start_index: int,
    shard_path: str,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
    verified_at_utc: str | None = None,
    backpressure_decision: BackpressureDecision | None = None,
) -> CdnShardHttpFetchReceipt:
    """Fetch a CDN index shard over HTTP(S) with fail-closed multi-edge failover."""
    timestamp = verified_at_utc or datetime.now(UTC).isoformat()
    if backpressure_decision is not None and not backpressure_decision.allow:
        return CdnShardHttpFetchReceipt(
            valid=False,
            selected_edge_url=None,
            attempted_edges=(),
            failed_edges=(),
            failover_used=False,
            verification_receipt=None,
            response_sha384="",
            fetched_at_utc=timestamp,
            errors=(f"MIRROR_BACKPRESSURE_ACTIVE:{backpressure_decision.reason}",),
        )

    if not edge_urls:
        return CdnShardHttpFetchReceipt(
            valid=False,
            selected_edge_url=None,
            attempted_edges=(),
            failed_edges=(),
            failover_used=False,
            verification_receipt=None,
            response_sha384="",
            fetched_at_utc=timestamp,
            errors=("NO_EDGE_URLS_PROVIDED",),
        )

    attempted_edges: list[str] = []
    failed_edges: list[tuple[str, str]] = []
    last_receipt: CdnShardVerificationReceipt | None = None

    for edge_url in edge_urls:
        attempted_edges.append(edge_url)
        url_error = _validate_edge_url(edge_url, allow_loopback_only=allow_loopback_only)
        if url_error is not None:
            failed_edges.append((edge_url, url_error))
            continue

        full_url = _build_shard_request_url(edge_url, shard_path)
        body, header_sha384, fetch_error = _fetch_single_edge_bytes(
            full_url,
            timeout_s=timeout_s,
        )
        if fetch_error is not None or body is None:
            failed_edges.append((edge_url, fetch_error or "EMPTY_RESPONSE"))
            continue

        receipt, response_sha384, verify_error = _parse_and_verify_edge_body(
            body,
            header_sha384,
            expected_root_sha384=expected_root_sha384,
            total_entries=total_entries,
            start_index=start_index,
            verified_at_utc=timestamp,
            backpressure_decision=backpressure_decision,
        )
        if receipt is not None:
            last_receipt = receipt
        if verify_error is None and receipt is not None:
            return CdnShardHttpFetchReceipt(
                valid=True,
                selected_edge_url=edge_url,
                attempted_edges=tuple(attempted_edges),
                failed_edges=tuple(failed_edges),
                failover_used=bool(failed_edges),
                verification_receipt=receipt,
                response_sha384=response_sha384,
                fetched_at_utc=timestamp,
                errors=(),
            )
        failed_edges.append((edge_url, verify_error or "VERIFICATION_FAILED"))

    return CdnShardHttpFetchReceipt(
        valid=False,
        selected_edge_url=None,
        attempted_edges=tuple(attempted_edges),
        failed_edges=tuple(failed_edges),
        failover_used=len(attempted_edges) > 1,
        verification_receipt=last_receipt,
        response_sha384="",
        fetched_at_utc=timestamp,
        errors=tuple(f"{edge}:{reason}" for edge, reason in failed_edges),
    )


__all__ = [
    "CDN_SHARD_LEAF_DOMAIN_PREFIX",
    "CDN_SHARD_PROOF_SCHEMA_VERSION",
    "EMPTY_MERKLE_ROOT",
    "INTERNAL_DOMAIN_PREFIX",
    "CdnShardHttpFetchReceipt",
    "CdnShardRangeProof",
    "CdnShardVerificationReceipt",
    "RangeProofNode",
    "canonical_shard_entry_bytes",
    "compute_internal_hash",
    "compute_shard_leaf_hash",
    "compute_shard_merkle_root",
    "fetch_and_verify_cdn_shard_http",
    "generate_cdn_shard_range_proof",
    "verify_cdn_shard_range_proof",
]
