"""Offline content-addressed SHA-384 delta deduplication optimizer.

Pure Python 3.11+ stdlib implementation that deduplicates identical content
blobs across multi-pack offline delta bundles using SHA-384 digests, computes
canonical bundle integrity digests, and reconstructs packs fail-closed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "DELTA_DEDUP_BUNDLE_SCHEMA_VERSION",
    "DeduplicatedDeltaBundle",
    "DeltaDedupError",
    "DeltaDedupIntegrityError",
    "DeltaDedupMissingBlobError",
    "DeltaDedupReceipt",
    "optimize_offline_delta_bundle",
    "reconstruct_from_dedup_bundle",
]

DELTA_DEDUP_BUNDLE_SCHEMA_VERSION = "delta_dedup_bundle.v1"

_SHA384_HEX_LEN = 96
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


class DeltaDedupError(ValueError):
    """Base fail-closed error for delta deduplication operations."""


class DeltaDedupIntegrityError(DeltaDedupError):
    """Raised when a blob digest, manifest digest, or bundle digest fails verification."""


class DeltaDedupMissingBlobError(DeltaDedupError):
    """Raised when a manifest references a content blob missing from the bundle."""


def _validate_sha384_digest(digest: Any, *, field_name: str) -> str:
    if (
        not isinstance(digest, str)
        or len(digest) != _SHA384_HEX_LEN
        or _SHA384_HEX_RE.match(digest) is None
    ):
        msg = f"{field_name}: must be a 96-character lowercase hex SHA-384 digest"
        raise DeltaDedupIntegrityError(msg)
    return digest


def _compute_bundle_sha384(
    schema_version: str,
    pack_manifests: tuple[tuple[str, tuple[tuple[str, str], ...]], ...],
    blobs: tuple[tuple[str, bytes], ...],
) -> str:
    canonical_payload = {
        "schema_version": schema_version,
        "pack_manifests": [
            [pack_id, [[file_path, digest] for file_path, digest in files]]
            for pack_id, files in pack_manifests
        ],
        "blob_digests": [[digest, len(data)] for digest, data in blobs],
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


@dataclass(frozen=True)
class DeduplicatedDeltaBundle:
    """Canonical deduplicated offline delta bundle with SHA-384 integrity."""

    schema_version: str
    pack_manifests: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]
    blobs: tuple[tuple[str, bytes], ...]
    bundle_sha384: str

    def pack_manifest_dict(self) -> dict[str, dict[str, str]]:
        """Return pack manifests as ``{pack_id: {file_path: sha384_hex}}``."""
        return {
            pack_id: dict(files)
            for pack_id, files in self.pack_manifests
        }

    def blobs_dict(self) -> dict[str, bytes]:
        """Return content blobs as ``{sha384_hex: raw_bytes}``."""
        return dict(self.blobs)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-serializable dictionary representation."""
        return {
            "schema_version": self.schema_version,
            "pack_manifests": {
                pack_id: dict(files)
                for pack_id, files in self.pack_manifests
            },
            "blobs": {
                digest: base64.b64encode(data).decode("ascii")
                for digest, data in self.blobs
            },
            "bundle_sha384": self.bundle_sha384,
        }


@dataclass(frozen=True)
class DeltaDedupReceipt:
    """Deduplication summary receipt for an offline delta bundle.

    ``dedup_ratio`` is ``round(bytes_saved / raw_bytes, 6)`` when
    ``raw_bytes > 0`` else ``0.0`` (higher values indicate greater savings).
    """

    schema_version: str
    total_packs: int
    total_files: int
    unique_blobs: int
    raw_bytes: int
    dedup_bytes: int
    bytes_saved: int
    dedup_ratio: float
    bundle_sha384: str
    generated_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "schema_version": self.schema_version,
            "total_packs": self.total_packs,
            "total_files": self.total_files,
            "unique_blobs": self.unique_blobs,
            "raw_bytes": self.raw_bytes,
            "dedup_bytes": self.dedup_bytes,
            "bytes_saved": self.bytes_saved,
            "dedup_ratio": self.dedup_ratio,
            "bundle_sha384": self.bundle_sha384,
            "generated_at_utc": self.generated_at_utc,
        }


def optimize_offline_delta_bundle(
    packs: Mapping[str, Mapping[str, bytes]],
    *,
    generated_at_utc: str | None = None,
) -> tuple[DeduplicatedDeltaBundle, DeltaDedupReceipt]:
    """Deduplicate identical content blobs across offline delta packs.

    Validates all pack IDs, file paths, and byte payloads, canonicalizes
    ordering, computes SHA-384 digests, and returns ``(bundle, receipt)``.
    """
    if not isinstance(packs, Mapping):
        msg = "packs: must be a mapping of pack_id -> {file_path: bytes}"
        raise DeltaDedupError(msg)

    timestamp = (
        generated_at_utc
        if generated_at_utc is not None
        else datetime.now(tz=UTC).isoformat()
    )
    if not isinstance(timestamp, str) or not timestamp.strip():
        msg = "generated_at_utc: must be a non-empty ISO-8601 UTC string"
        raise DeltaDedupError(msg)

    blob_store: dict[str, bytes] = {}
    pack_manifest_entries: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    total_files = 0
    raw_bytes = 0

    for pack_id in sorted(packs):
        if not isinstance(pack_id, str) or not pack_id:
            msg = f"pack_id: must be a non-empty string, got {pack_id!r}"
            raise DeltaDedupError(msg)
        files = packs[pack_id]
        if not isinstance(files, Mapping):
            msg = f"packs[{pack_id!r}]: must be a mapping of file_path -> bytes"
            raise DeltaDedupError(msg)

        file_entries: list[tuple[str, str]] = []
        for file_path in sorted(files):
            if not isinstance(file_path, str) or not file_path or "\x00" in file_path:
                msg = f"packs[{pack_id!r}]: invalid file_path {file_path!r}"
                raise DeltaDedupError(msg)
            data = files[file_path]
            if not isinstance(data, bytes):
                msg = (
                    f"packs[{pack_id!r}][{file_path!r}]: expected bytes, "
                    f"got {type(data).__name__}"
                )
                raise DeltaDedupError(msg)

            digest = hashlib.sha384(data).hexdigest()
            existing = blob_store.get(digest)
            if existing is not None:
                if not hmac.compare_digest(existing, data):
                    msg = f"SHA-384 collision detected for digest {digest}"
                    raise DeltaDedupIntegrityError(msg)
            else:
                blob_store[digest] = data

            file_entries.append((file_path, digest))
            total_files += 1
            raw_bytes += len(data)

        pack_manifest_entries.append((pack_id, tuple(file_entries)))

    canonical_manifests = tuple(pack_manifest_entries)
    canonical_blobs = tuple((digest, blob_store[digest]) for digest in sorted(blob_store))
    bundle_sha384 = _compute_bundle_sha384(
        DELTA_DEDUP_BUNDLE_SCHEMA_VERSION,
        canonical_manifests,
        canonical_blobs,
    )

    bundle = DeduplicatedDeltaBundle(
        schema_version=DELTA_DEDUP_BUNDLE_SCHEMA_VERSION,
        pack_manifests=canonical_manifests,
        blobs=canonical_blobs,
        bundle_sha384=bundle_sha384,
    )

    dedup_bytes = sum(len(data) for _, data in canonical_blobs)
    bytes_saved = raw_bytes - dedup_bytes
    dedup_ratio = round(bytes_saved / raw_bytes, 6) if raw_bytes > 0 else 0.0

    receipt = DeltaDedupReceipt(
        schema_version=DELTA_DEDUP_BUNDLE_SCHEMA_VERSION,
        total_packs=len(canonical_manifests),
        total_files=total_files,
        unique_blobs=len(canonical_blobs),
        raw_bytes=raw_bytes,
        dedup_bytes=dedup_bytes,
        bytes_saved=bytes_saved,
        dedup_ratio=dedup_ratio,
        bundle_sha384=bundle_sha384,
        generated_at_utc=timestamp,
    )
    return bundle, receipt


def reconstruct_from_dedup_bundle(
    bundle: DeduplicatedDeltaBundle,
) -> dict[str, dict[str, bytes]]:
    """Fail-closed reconstruction of all packs from a deduplicated delta bundle."""
    if not isinstance(bundle, DeduplicatedDeltaBundle):
        msg = "bundle: expected DeduplicatedDeltaBundle instance"
        raise DeltaDedupError(msg)

    if bundle.schema_version != DELTA_DEDUP_BUNDLE_SCHEMA_VERSION:
        msg = (
            f"Unsupported bundle schema_version {bundle.schema_version!r}; "
            f"expected {DELTA_DEDUP_BUNDLE_SCHEMA_VERSION!r}"
        )
        raise DeltaDedupIntegrityError(msg)

    expected_bundle_sha = _validate_sha384_digest(
        bundle.bundle_sha384,
        field_name="bundle_sha384",
    )
    actual_bundle_sha = _compute_bundle_sha384(
        bundle.schema_version,
        bundle.pack_manifests,
        bundle.blobs,
    )
    if not hmac.compare_digest(actual_bundle_sha, expected_bundle_sha):
        msg = (
            f"bundle_sha384 mismatch: expected {expected_bundle_sha}, "
            f"computed {actual_bundle_sha}"
        )
        raise DeltaDedupIntegrityError(msg)

    verified_blobs: dict[str, bytes] = {}
    for digest, data in bundle.blobs:
        valid_digest = _validate_sha384_digest(digest, field_name="blob digest")
        if not isinstance(data, bytes):
            msg = f"blob[{valid_digest}]: expected bytes, got {type(data).__name__}"
            raise DeltaDedupIntegrityError(msg)
        actual_digest = hashlib.sha384(data).hexdigest()
        if not hmac.compare_digest(actual_digest, valid_digest):
            msg = (
                f"Blob SHA-384 mismatch for {valid_digest}: "
                f"computed {actual_digest}"
            )
            raise DeltaDedupIntegrityError(msg)
        verified_blobs[valid_digest] = data

    reconstructed: dict[str, dict[str, bytes]] = {}
    for pack_id, files in sorted(bundle.pack_manifests, key=lambda item: item[0]):
        pack_files: dict[str, bytes] = {}
        for file_path, raw_digest in sorted(files, key=lambda item: item[0]):
            valid_digest = _validate_sha384_digest(
                raw_digest,
                field_name=f"pack_manifests[{pack_id!r}][{file_path!r}]",
            )
            blob_bytes = verified_blobs.get(valid_digest)
            if blob_bytes is None:
                msg = (
                    f"Missing content blob {valid_digest} referenced by "
                    f"pack {pack_id!r} file {file_path!r}"
                )
                raise DeltaDedupMissingBlobError(msg)
            actual_digest = hashlib.sha384(blob_bytes).hexdigest()
            if not hmac.compare_digest(actual_digest, valid_digest):
                msg = (
                    f"Reconstructed blob SHA-384 mismatch for {pack_id!r}/{file_path!r}: "
                    f"expected {valid_digest}, got {actual_digest}"
                )
                raise DeltaDedupIntegrityError(msg)
            pack_files[file_path] = blob_bytes
        reconstructed[pack_id] = pack_files

    return reconstructed
