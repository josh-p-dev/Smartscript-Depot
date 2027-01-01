"""Content-addressed SHA-384 delta sync protocol for 10K+ pack mirrors.

Pure Python 3.11+ stdlib implementation computing O(N) set-difference
``want``/``have`` sync plans and performing fail-closed, digest-verified
atomic blob commits.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.mirror.delta_dedup_optimizer import (
    DeduplicatedDeltaBundle,
    DeltaDedupReceipt,
    optimize_offline_delta_bundle,
    reconstruct_from_dedup_bundle,
)

__all__ = [
    "DELTA_SYNC_SCHEMA_VERSION",
    "BlobDigestMismatchError",
    "DeduplicatedDeltaBundle",
    "DeltaDedupReceipt",
    "DeltaSyncPlan",
    "build_want_have_payload",
    "commit_verified_blobs",
    "compute_delta_sync_plan",
    "optimize_delta_sync_bundle",
    "optimize_offline_delta_bundle",
    "reconstruct_delta_sync_bundle",
    "reconstruct_from_dedup_bundle",
    "validate_sha384_hex",
    "verify_and_commit_blob",
]

DELTA_SYNC_SCHEMA_VERSION = "delta-sync.v1"

_SHA384_HEX_LEN = 96
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX_LOWER_ALL_RE = re.compile(r"^[0-9a-f]*$")


class BlobDigestMismatchError(ValueError):
    """Raised fail-closed when a blob's SHA-384 digest does not match expected."""


@dataclass(frozen=True)
class DeltaSyncPlan:
    """Deterministic content-addressed mirror delta sync plan."""

    to_fetch: tuple[str, ...]
    to_prune: tuple[str, ...]
    unchanged_count: int

    @property
    def missing_digests(self) -> tuple[str, ...]:
        """Return deterministic sorted SHA-384 digests missing locally."""
        return self.to_fetch

    @property
    def obsolete_digests(self) -> tuple[str, ...]:
        """Return deterministic sorted SHA-384 digests obsolete locally."""
        return self.to_prune

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this plan."""
        return {
            "to_fetch": list(self.to_fetch),
            "to_prune": list(self.to_prune),
            "unchanged_count": self.unchanged_count,
        }


def validate_sha384_hex(digest: Any, *, field_name: str = "sha384") -> str:
    """Validate and return a 96-character lowercase hex SHA-384 digest."""
    if (
        not isinstance(digest, str)
        or len(digest) != _SHA384_HEX_LEN
        or _SHA384_HEX_RE.match(digest) is None
    ):
        msg = f"{field_name}: must be a 96-character lowercase hex SHA-384 digest"
        raise ValueError(msg)
    return digest


def _extract_digest_set(
    digests: Mapping[str, str] | Iterable[str],
    *,
    field_name: str,
) -> set[str]:
    if isinstance(digests, str | bytes):
        msg = f"{field_name}: expected a mapping or iterable of SHA-384 digests, not {type(digests).__name__}"
        raise ValueError(msg)  # noqa: TRY004

    return set(digests.values()) if isinstance(digests, Mapping) else set(digests)


def _validate_digest_set(digests: set[Any], *, field_name: str) -> None:
    if not digests:
        return
    if (
        all(type(item) is str and len(item) == _SHA384_HEX_LEN for item in digests)
        and _HEX_LOWER_ALL_RE.fullmatch("".join(digests)) is not None
    ):
        return
    match_fn = _SHA384_HEX_RE.match
    for item in digests:
        if not isinstance(item, str) or len(item) != _SHA384_HEX_LEN or match_fn(item) is None:
            msg = f"{field_name}: invalid SHA-384 digest {item!r} (expected 96 lowercase hex chars)"
            raise ValueError(msg)


def compute_delta_sync_plan(
    local_digests: Mapping[str, str] | Iterable[str],
    remote_digests: Mapping[str, str] | Iterable[str],
) -> DeltaSyncPlan:
    """Compute an O(N) SHA-384 ``want``/``have`` delta sync plan.

    Accepts either ``Mapping[str, str]`` (e.g. ``pack_id -> sha384_hex``) or
    any ``Set``/``Iterable`` of 96-character lowercase hex SHA-384 digests.
    """
    have = _extract_digest_set(local_digests, field_name="local_digests")
    want = _extract_digest_set(remote_digests, field_name="remote_digests")

    union = have | want
    if not (
        all(type(item) is str and len(item) == _SHA384_HEX_LEN for item in union)
        and _HEX_LOWER_ALL_RE.fullmatch("".join(union)) is not None
    ):
        _validate_digest_set(have, field_name="local_digests")
        _validate_digest_set(want, field_name="remote_digests")

    to_fetch = tuple(sorted(want - have))
    to_prune = tuple(sorted(have - want))
    unchanged_count = len(have & want)

    return DeltaSyncPlan(
        to_fetch=to_fetch,
        to_prune=to_prune,
        unchanged_count=unchanged_count,
    )


def build_want_have_payload(
    local_digests: Mapping[str, str] | Iterable[str],
    remote_digests: Mapping[str, str] | Iterable[str],
) -> dict[str, Any]:
    """Build a JSON-serializable ``want``/``have`` delta sync protocol payload."""
    plan = compute_delta_sync_plan(local_digests, remote_digests)
    return {
        "schema_version": DELTA_SYNC_SCHEMA_VERSION,
        "want": list(plan.to_fetch),
        "prune": list(plan.to_prune),
        "unchanged_count": plan.unchanged_count,
    }


def verify_and_commit_blob(
    dest_path: Path | str,
    payload: bytes,
    expected_sha384: str,
) -> str:
    """Verify a blob's SHA-384 digest and atomically commit it to ``dest_path``.

    Raises :class:`BlobDigestMismatchError` fail-closed before touching
    ``dest_path`` or creating any temporary files if the digest does not match.
    """
    expected = validate_sha384_hex(expected_sha384, field_name="expected_sha384")
    if not isinstance(payload, bytes):
        msg = f"payload: expected bytes, got {type(payload).__name__}"
        raise ValueError(msg)  # noqa: TRY004

    actual = hashlib.sha384(payload).hexdigest()
    if not hmac.compare_digest(actual, expected):
        msg = f"SHA-384 digest mismatch: expected {expected}, got {actual}"
        raise BlobDigestMismatchError(msg)

    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    return actual


def commit_verified_blobs(
    dest_dir: Path | str,
    fetched_blobs: Mapping[str, bytes],
) -> tuple[Path, ...]:
    """Verify and atomically commit a batch of SHA-384 content-addressed blobs.

    Validates all digests and path-safety constraints before writing any file.
    """
    if not isinstance(fetched_blobs, Mapping):
        msg = "fetched_blobs: must be a mapping of sha384_hex -> bytes"
        raise ValueError(msg)  # noqa: TRY004

    base_dir = Path(dest_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    verified_entries: list[tuple[str, Path, bytes]] = []
    for raw_digest in sorted(fetched_blobs):
        digest = validate_sha384_hex(raw_digest, field_name="fetched_blobs key")
        payload = fetched_blobs[raw_digest]
        if not isinstance(payload, bytes):
            msg = f"fetched_blobs[{digest!r}]: expected bytes, got {type(payload).__name__}"
            raise ValueError(msg)  # noqa: TRY004
        actual = hashlib.sha384(payload).hexdigest()
        if not hmac.compare_digest(actual, digest):
            msg = f"SHA-384 digest mismatch for {digest}: got {actual}"
            raise BlobDigestMismatchError(msg)
        target = (base_dir / digest).resolve()
        if target.parent != base_dir:
            msg = f"Path traversal detected for digest {digest!r}"
            raise ValueError(msg)
        verified_entries.append((digest, target, payload))

    committed: list[Path] = []
    for digest, target, payload in verified_entries:
        verify_and_commit_blob(target, payload, digest)
        committed.append(target)

    return tuple(committed)


def optimize_delta_sync_bundle(
    packs: Mapping[str, Mapping[str, bytes]],
    *,
    local_digests: Mapping[str, str] | Iterable[str] = (),
    generated_at_utc: str | None = None,
) -> tuple[DeduplicatedDeltaBundle, DeltaDedupReceipt, DeltaSyncPlan]:
    """Optimize packs into a deduplicated bundle and compute its delta sync plan."""
    bundle, receipt = optimize_offline_delta_bundle(
        packs,
        generated_at_utc=generated_at_utc,
    )
    remote_digests = tuple(digest for digest, _ in bundle.blobs)
    plan = compute_delta_sync_plan(local_digests, remote_digests)
    return bundle, receipt, plan


def reconstruct_delta_sync_bundle(
    bundle: DeduplicatedDeltaBundle,
) -> dict[str, dict[str, bytes]]:
    """Reconstruct packs from a deduplicated bundle with SHA-384 digest validation."""
    for digest, _ in bundle.blobs:
        validate_sha384_hex(digest, field_name="bundle.blobs digest")
    return reconstruct_from_dedup_bundle(bundle)
