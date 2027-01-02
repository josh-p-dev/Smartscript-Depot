"""Deterministic pack rollback snapshot and lockfile pinning manager.

Pure Python 3.11+ stdlib module providing fail-closed ``depot.lock.v1``
rollback snapshot capture, canonical SHA-384 integrity verification,
blob-store digest verification, and atomic lockfile rollback swaps.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROLLBACK_SNAPSHOT_SCHEMA_VERSION = "depot.rollback.v1"
LOCKFILE_SCHEMA_VERSION = "depot.lock.v1"

# Explicit fail-closed error codes
SNAPSHOT_MALFORMED = "SNAPSHOT_MALFORMED"
SNAPSHOT_DIGEST_MISMATCH = "SNAPSHOT_DIGEST_MISMATCH"
LOCKFILE_MALFORMED = "LOCKFILE_MALFORMED"
PACK_BLOB_MISSING = "PACK_BLOB_MISSING"
PACK_DIGEST_MISMATCH = "PACK_DIGEST_MISMATCH"
LOCKFILE_SWAP_FAILED = "LOCKFILE_SWAP_FAILED"

_SHA384_HEX_LEN = 96
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_sha384(value: Any) -> str | None:
    """Return lowercased 96-hex-char SHA-384 digest, or ``None`` if invalid."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if len(stripped) != _SHA384_HEX_LEN:
        return None
    if not all(ch in _HEX_DIGITS for ch in stripped):
        return None
    return stripped.lower()


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _load_json_mapping(source: Mapping[str, Any] | Path | str) -> dict[str, Any]:
    """Load a JSON object from a mapping or file path."""
    if isinstance(source, Mapping):
        return copy.deepcopy(dict(source))
    if isinstance(source, (Path, str)):
        raw_text = Path(source).read_text(encoding="utf-8")
        loaded = json.loads(raw_text)
        if not isinstance(loaded, Mapping):
            msg = "JSON root must be an object"
            raise TypeError(msg)
        return dict(loaded)
    msg = "Source must be a mapping or file path"
    raise ValueError(msg)


def _extract_pinned_digests(lockfile: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """Validate ``depot.lock.v1`` lockfile and return sorted ``(pack_id, sha384)`` pairs."""
    if lockfile.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        msg = "Invalid lockfile schema_version"
        raise ValueError(msg)

    entries_raw: Any = None
    if "entries" in lockfile:
        entries_raw = lockfile["entries"]
    elif "packs" in lockfile:
        entries_raw = lockfile["packs"]
    if not isinstance(entries_raw, Mapping) or not entries_raw:
        msg = "Lockfile must contain a non-empty entries or packs mapping"
        raise ValueError(msg)

    pinned: list[tuple[str, str]] = []
    for raw_pack_id, entry in entries_raw.items():
        if not isinstance(raw_pack_id, str) or not raw_pack_id.strip():
            msg = "Lockfile pack_id must be a non-empty string"
            raise ValueError(msg)
        if not isinstance(entry, Mapping):
            msg = "Lockfile entry must be a mapping"
            raise TypeError(msg)
        digest = _normalize_sha384(entry.get("sha384"))
        if digest is None:
            msg = "Lockfile entry missing valid 96-hex-char sha384"
            raise ValueError(msg)
        pinned.append((raw_pack_id.strip(), digest))

    pinned.sort(key=lambda item: item[0])
    return tuple(pinned)


def _normalize_pinned_pairs(
    pinned_digests: Mapping[str, str] | Sequence[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    """Normalize and sort ``(pack_id, sha384)`` pairs."""
    raw_items: list[tuple[Any, Any]]
    if isinstance(pinned_digests, Mapping):
        raw_items = list(pinned_digests.items())
    elif isinstance(pinned_digests, Sequence) and not isinstance(
        pinned_digests, (str, bytes)
    ):
        raw_items = []
        for item in pinned_digests:
            if not isinstance(item, Sequence) or len(item) != 2:
                msg = "Invalid pinned_digests pair"
                raise ValueError(msg)
            raw_items.append((item[0], item[1]))
    else:
        msg = "pinned_digests must be a mapping or sequence of pairs"
        raise TypeError(msg)

    if not raw_items:
        msg = "pinned_digests must not be empty"
        raise ValueError(msg)

    normalized: list[tuple[str, str]] = []
    for raw_pack_id, raw_digest in raw_items:
        if not isinstance(raw_pack_id, str) or not raw_pack_id.strip():
            msg = "Invalid pack_id in pinned_digests"
            raise ValueError(msg)
        digest = _normalize_sha384(raw_digest)
        if digest is None:
            msg = "Invalid sha384 in pinned_digests"
            raise ValueError(msg)
        normalized.append((raw_pack_id.strip(), digest))

    normalized.sort(key=lambda item: item[0])
    return tuple(normalized)


def compute_snapshot_digest(
    schema_version: str,
    snapshot_id: str,
    created_at: str,
    lockfile_data: Mapping[str, Any],
    pinned_digests: Mapping[str, str] | Sequence[tuple[str, str]],
) -> str:
    """Compute canonical SHA-384 hex digest over a rollback snapshot payload."""
    pairs = _normalize_pinned_pairs(pinned_digests)
    payload = {
        "schema_version": schema_version,
        "snapshot_id": snapshot_id,
        "created_at": created_at,
        "lockfile_data": dict(lockfile_data),
        "pinned_digests": dict(pairs),
    }
    return hashlib.sha384(_canonical_json_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class RollbackSnapshot:
    """Immutable, SHA-384-sealed rollback snapshot of a ``depot.lock.v1`` lockfile."""

    schema_version: str
    snapshot_id: str
    created_at: str
    lockfile_data: dict[str, Any]
    pinned_digests: tuple[tuple[str, str], ...]
    snapshot_digest: str

    def pinned_digests_dict(self) -> dict[str, str]:
        """Return pinned pack digests as a plain ``pack_id -> sha384`` dict."""
        return dict(self.pinned_digests)

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot to a plain JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "created_at": self.created_at,
            "lockfile_data": copy.deepcopy(self.lockfile_data),
            "pinned_digests": self.pinned_digests_dict(),
            "snapshot_digest": self.snapshot_digest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RollbackSnapshot:
        """Deserialize and structurally validate a ``RollbackSnapshot``."""
        if not isinstance(data, Mapping):
            msg = "Snapshot must be a mapping"
            raise TypeError(msg)

        schema_version = data.get("schema_version")
        if schema_version != ROLLBACK_SNAPSHOT_SCHEMA_VERSION:
            msg = "Invalid rollback snapshot schema_version"
            raise ValueError(msg)

        snapshot_id = data.get("snapshot_id")
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            msg = "Snapshot missing valid snapshot_id"
            raise ValueError(msg)

        created_at = data.get("created_at")
        if not isinstance(created_at, str) or not created_at.strip():
            msg = "Snapshot missing valid created_at"
            raise ValueError(msg)

        lockfile_data = data.get("lockfile_data")
        if not isinstance(lockfile_data, Mapping):
            msg = "Snapshot missing valid lockfile_data mapping"
            raise TypeError(msg)

        pinned_pairs = _normalize_pinned_pairs(data.get("pinned_digests"))  # type: ignore[arg-type]

        snapshot_digest = _normalize_sha384(data.get("snapshot_digest"))
        if snapshot_digest is None:
            msg = "Snapshot missing valid 96-hex-char snapshot_digest"
            raise ValueError(msg)

        return cls(
            schema_version=schema_version,
            snapshot_id=snapshot_id.strip(),
            created_at=created_at.strip(),
            lockfile_data=copy.deepcopy(dict(lockfile_data)),
            pinned_digests=pinned_pairs,
            snapshot_digest=snapshot_digest,
        )


@dataclass(frozen=True)
class RollbackReceipt:
    """Immutable receipt returned by ``execute_deterministic_rollback``."""

    rolled_back: bool
    snapshot_id: str | None
    restored_lockfile_path: str | None
    verified_pack_ids: tuple[str, ...]
    error_code: str | None
    reason: str
    executed_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain dictionary."""
        return {
            "rolled_back": self.rolled_back,
            "snapshot_id": self.snapshot_id,
            "restored_lockfile_path": self.restored_lockfile_path,
            "verified_pack_ids": list(self.verified_pack_ids),
            "error_code": self.error_code,
            "reason": self.reason,
            "executed_at": self.executed_at,
        }


def capture_rollback_snapshot(
    lockfile: Mapping[str, Any] | Path | str,
    *,
    snapshot_id: str | None = None,
    created_at: str | None = None,
) -> RollbackSnapshot:
    """Capture a SHA-384-sealed rollback snapshot from a ``depot.lock.v1`` lockfile."""
    lockfile_data = _load_json_mapping(lockfile)
    pinned_pairs = _extract_pinned_digests(lockfile_data)

    resolved_id = (
        snapshot_id.strip()
        if isinstance(snapshot_id, str) and snapshot_id.strip()
        else f"snap-{uuid.uuid4().hex[:16]}"
    )
    resolved_created_at = (
        created_at.strip()
        if isinstance(created_at, str) and created_at.strip()
        else _utc_now_iso()
    )

    digest = compute_snapshot_digest(
        ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
        resolved_id,
        resolved_created_at,
        lockfile_data,
        pinned_pairs,
    )
    return RollbackSnapshot(
        schema_version=ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
        snapshot_id=resolved_id,
        created_at=resolved_created_at,
        lockfile_data=lockfile_data,
        pinned_digests=pinned_pairs,
        snapshot_digest=digest,
    )


def _resolve_snapshot(
    snapshot: RollbackSnapshot | Mapping[str, Any] | Path | str,
) -> RollbackSnapshot:
    if isinstance(snapshot, RollbackSnapshot):
        return RollbackSnapshot.from_dict(snapshot.to_dict())
    raw = _load_json_mapping(snapshot)
    return RollbackSnapshot.from_dict(raw)


def _read_pack_blob(
    blob_store: Path | str | Mapping[str, bytes | Path],
    pack_id: str,
    expected_sha384: str,
) -> bytes | None:
    """Read pack blob bytes from a mapping or directory blob store."""
    if isinstance(blob_store, Mapping):
        if pack_id not in blob_store:
            return None
        entry = blob_store[pack_id]
        if isinstance(entry, bytes):
            return entry
        if isinstance(entry, Path):
            return entry.read_bytes() if entry.is_file() else None
        return None

    store_dir = Path(blob_store)
    if not store_dir.is_dir():
        return None
    for candidate_name in (f"{pack_id}.pack", pack_id, expected_sha384):
        candidate = store_dir / candidate_name
        if candidate.is_file():
            return candidate.read_bytes()
    return None


def _verify_blobs(
    pinned_digests: tuple[tuple[str, str], ...],
    blob_store: Path | str | Mapping[str, bytes | Path],
) -> tuple[bool, str | None, str, tuple[str, ...]]:
    verified_ids: list[str] = []
    for pack_id, expected_sha384 in pinned_digests:
        try:
            blob_bytes = _read_pack_blob(blob_store, pack_id, expected_sha384)
        except OSError:
            return (
                False,
                PACK_BLOB_MISSING,
                f"Failed to read blob for pack {pack_id!r}",
                (),
            )
        if blob_bytes is None:
            return (
                False,
                PACK_BLOB_MISSING,
                f"Missing pack blob for {pack_id!r}",
                (),
            )
        actual_sha384 = hashlib.sha384(blob_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha384, expected_sha384):
            return (
                False,
                PACK_DIGEST_MISMATCH,
                f"SHA-384 digest mismatch for pack {pack_id!r}",
                (),
            )
        verified_ids.append(pack_id)
    return (True, None, "Rollback snapshot verified", tuple(verified_ids))


def verify_rollback_snapshot(
    snapshot: RollbackSnapshot | Mapping[str, Any] | Path | str,
    blob_store: Path | str | Mapping[str, bytes | Path] | None = None,
) -> tuple[bool, str | None, str, tuple[str, ...]]:
    """Verify rollback snapshot structure, SHA-384 digest, and optional pack blobs."""
    try:
        resolved = _resolve_snapshot(snapshot)
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        return (False, SNAPSHOT_MALFORMED, str(exc), ())

    expected_digest = compute_snapshot_digest(
        resolved.schema_version,
        resolved.snapshot_id,
        resolved.created_at,
        resolved.lockfile_data,
        resolved.pinned_digests,
    )
    if not hmac.compare_digest(resolved.snapshot_digest, expected_digest):
        return (
            False,
            SNAPSHOT_DIGEST_MISMATCH,
            f"Snapshot digest mismatch for {resolved.snapshot_id!r}",
            (),
        )

    if blob_store is None:
        pack_ids = tuple(pack_id for pack_id, _ in resolved.pinned_digests)
        return (True, None, "Rollback snapshot verified", pack_ids)

    return _verify_blobs(resolved.pinned_digests, blob_store)


def _atomic_write_json(target_path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically write canonical JSON to *target_path* via temp file + fsync + replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = _canonical_json_bytes(payload)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_path.parent,
            prefix=".rollback-lock-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except OSError:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def execute_deterministic_rollback(
    snapshot: RollbackSnapshot | Mapping[str, Any] | Path | str,
    active_lockfile_path: Path | str,
    blob_store: Path | str | Mapping[str, bytes | Path],
) -> RollbackReceipt:
    """Verify snapshot + all pinned blobs, then atomically swap the active lockfile."""
    executed_at = _utc_now_iso()
    target_path = Path(active_lockfile_path)

    ok, err_code, reason, verified_ids = verify_rollback_snapshot(
        snapshot,
        blob_store=blob_store,
    )
    if not ok:
        snap_id = (
            snapshot.snapshot_id
            if isinstance(snapshot, RollbackSnapshot)
            else snapshot.get("snapshot_id")
            if isinstance(snapshot, Mapping)
            and isinstance(snapshot.get("snapshot_id"), str)
            else None
        )
        return RollbackReceipt(
            rolled_back=False,
            snapshot_id=snap_id,
            restored_lockfile_path=None,
            verified_pack_ids=(),
            error_code=err_code,
            reason=reason,
            executed_at=executed_at,
        )

    resolved = _resolve_snapshot(snapshot)
    try:
        _atomic_write_json(target_path, resolved.lockfile_data)
    except OSError as exc:
        return RollbackReceipt(
            rolled_back=False,
            snapshot_id=resolved.snapshot_id,
            restored_lockfile_path=None,
            verified_pack_ids=(),
            error_code=LOCKFILE_SWAP_FAILED,
            reason=f"Atomic lockfile swap failed: {exc}",
            executed_at=executed_at,
        )

    return RollbackReceipt(
        rolled_back=True,
        snapshot_id=resolved.snapshot_id,
        restored_lockfile_path=str(target_path),
        verified_pack_ids=verified_ids,
        error_code=None,
        reason="Deterministic rollback completed",
        executed_at=executed_at,
    )


_STRAY_TEMP_PREFIXES = (".rollback-lock-", ".upgrade-lock-")


def persist_rollback_snapshot(
    snapshot: RollbackSnapshot,
    snapshot_path: Path | str,
) -> Path:
    """Atomically persist *snapshot* as canonical JSON to *snapshot_path*."""
    target = Path(snapshot_path)
    _atomic_write_json(target, snapshot.to_dict())
    return target


def cleanup_stray_rollback_temp_files(directory: Path | str) -> tuple[str, ...]:
    """Remove interrupted rollback/upgrade partial temp files in *directory*.

    Scans strictly for files matching ``.rollback-lock-*.tmp`` or
    ``.upgrade-lock-*.tmp``, unlinks them, and returns their sorted filenames.
    """
    target_dir = Path(directory)
    if not target_dir.is_dir():
        return ()

    removed: list[str] = []
    for entry in sorted(target_dir.iterdir(), key=lambda p: p.name):
        if (
            entry.is_file()
            and entry.name.startswith(_STRAY_TEMP_PREFIXES)
            and entry.name.endswith(".tmp")
        ):
            entry.unlink(missing_ok=True)
            removed.append(entry.name)
    return tuple(removed)


def recover_interrupted_upgrade(
    snapshot: RollbackSnapshot | Mapping[str, Any] | Path | str,
    active_lockfile_path: Path | str,
    blob_store: Path | str | Mapping[str, bytes | Path],
    *,
    cleanup_temp_files: bool = True,
) -> RollbackReceipt:
    """Verify snapshot + blobs, atomically restore lockfile, and clean stray temps.

    Fails closed without mutating *active_lockfile_path* or removing stray
    temporary files when snapshot integrity or pinned blob verification fails.
    """
    receipt = execute_deterministic_rollback(
        snapshot,
        active_lockfile_path,
        blob_store,
    )
    if receipt.rolled_back and cleanup_temp_files:
        cleanup_stray_rollback_temp_files(Path(active_lockfile_path).parent)
        if isinstance(snapshot, (Path, str)):
            snap_parent = Path(snapshot).parent
            if snap_parent != Path(active_lockfile_path).parent:
                cleanup_stray_rollback_temp_files(snap_parent)
    return receipt
