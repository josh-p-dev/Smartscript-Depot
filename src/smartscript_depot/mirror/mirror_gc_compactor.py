"""Reference-counted content-addressable offline mirror GC and compactor.

Traces pinned lockfile roots to compute live SHA-384 blob reference counts,
fails closed without deleting anything if any pinned blob is missing or
corrupt, sweeps only unreferenced orphan blobs, performs deterministic post-GC
root verification, and emits an atomic compaction receipt.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.mirror.airgap_merkle_verifier import AirgapMirrorError
from smartscript_depot.mirror.smartscript_version_bloat_pruner import (
    VERSION_BLOAT_PRUNE_SCHEMA_VERSION,
    VersionBloatPruneError,
    VersionBloatPrunePlan,
    VersionBloatPruneReceipt,
    VersionRetentionPolicy,
    plan_version_bloat_prune,
    prune_and_verify_version_bloat,
)

MIRROR_GC_RECEIPT_SCHEMA_VERSION = "mirror_gc_receipt.v1"

_HASH_CHUNK_SIZE = 65536
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_LOCKFILE_LIST_KEYS: tuple[str, ...] = ("blobs", "entries", "members", "packs")


class MirrorGCError(AirgapMirrorError):
    """Base error for offline mirror GC and compaction failures."""


class MirrorGCRootIntegrityError(MirrorGCError):
    """Raised when a pinned lockfile root references a missing or corrupt blob."""


@dataclass(frozen=True)
class MirrorGCPlan:
    """Dry-run or pre-sweep plan for reference-counted mirror GC."""

    blobs_dir: str
    pinned_lockfile_count: int
    live_ref_counts: dict[str, int]
    live_blob_count: int
    orphan_blobs: tuple[str, ...]
    orphan_blob_count: int
    reclaimable_bytes: int
    live_bytes: int
    dry_run: bool
    errors: tuple[str, ...]

    @property
    def valid(self) -> bool:
        """Return ``True`` when all pinned roots are intact and safe to sweep."""
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "blobs_dir": self.blobs_dir,
            "pinned_lockfile_count": self.pinned_lockfile_count,
            "live_ref_counts": dict(sorted(self.live_ref_counts.items())),
            "live_blob_count": self.live_blob_count,
            "orphan_blobs": list(self.orphan_blobs),
            "orphan_blob_count": self.orphan_blob_count,
            "reclaimable_bytes": self.reclaimable_bytes,
            "live_bytes": self.live_bytes,
            "dry_run": self.dry_run,
            "valid": self.valid,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class MirrorGCReceipt:
    """Atomic receipt emitted after planning or executing mirror compaction."""

    schema_version: str
    ok: bool
    dry_run: bool
    aborted: bool
    blobs_dir: str
    pinned_lockfile_count: int
    live_blob_count: int
    deleted_blobs: tuple[str, ...]
    deleted_blob_count: int
    reclaimed_bytes: int
    post_gc_verified: bool
    live_ref_counts: dict[str, int]
    completed_utc: str
    errors: tuple[str, ...]
    receipt_sha384: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "aborted": self.aborted,
            "blobs_dir": self.blobs_dir,
            "pinned_lockfile_count": self.pinned_lockfile_count,
            "live_blob_count": self.live_blob_count,
            "deleted_blobs": list(self.deleted_blobs),
            "deleted_blob_count": self.deleted_blob_count,
            "reclaimed_bytes": self.reclaimed_bytes,
            "post_gc_verified": self.post_gc_verified,
            "live_ref_counts": dict(sorted(self.live_ref_counts.items())),
            "completed_utc": self.completed_utc,
            "errors": list(self.errors),
            "receipt_sha384": self.receipt_sha384,
        }


def _is_valid_sha384_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA384_HEX_RE.fullmatch(value))


def _sha384_file(file_path: Path) -> tuple[str, int]:
    hasher = hashlib.sha384()
    total_size = 0
    with file_path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_SIZE):
            hasher.update(chunk)
            total_size += len(chunk)
    return hasher.hexdigest(), total_size


def _canonical_receipt_bytes(payload: Mapping[str, Any]) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "receipt_sha384"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _compute_receipt_sha384(payload: Mapping[str, Any]) -> str:
    return hashlib.sha384(_canonical_receipt_bytes(payload)).hexdigest()


def _build_receipt(
    *,
    ok: bool,
    dry_run: bool,
    aborted: bool,
    blobs_dir: str,
    pinned_lockfile_count: int,
    live_blob_count: int,
    deleted_blobs: tuple[str, ...],
    reclaimed_bytes: int,
    post_gc_verified: bool,
    live_ref_counts: dict[str, int],
    completed_utc: str,
    errors: tuple[str, ...],
) -> MirrorGCReceipt:
    unsigned_payload: dict[str, Any] = {
        "schema_version": MIRROR_GC_RECEIPT_SCHEMA_VERSION,
        "ok": ok,
        "dry_run": dry_run,
        "aborted": aborted,
        "blobs_dir": blobs_dir,
        "pinned_lockfile_count": pinned_lockfile_count,
        "live_blob_count": live_blob_count,
        "deleted_blobs": list(deleted_blobs),
        "deleted_blob_count": len(deleted_blobs),
        "reclaimed_bytes": reclaimed_bytes,
        "post_gc_verified": post_gc_verified,
        "live_ref_counts": dict(sorted(live_ref_counts.items())),
        "completed_utc": completed_utc,
        "errors": list(errors),
    }
    receipt_sha384 = _compute_receipt_sha384(unsigned_payload)
    return MirrorGCReceipt(
        schema_version=MIRROR_GC_RECEIPT_SCHEMA_VERSION,
        ok=ok,
        dry_run=dry_run,
        aborted=aborted,
        blobs_dir=blobs_dir,
        pinned_lockfile_count=pinned_lockfile_count,
        live_blob_count=live_blob_count,
        deleted_blobs=deleted_blobs,
        deleted_blob_count=len(deleted_blobs),
        reclaimed_bytes=reclaimed_bytes,
        post_gc_verified=post_gc_verified,
        live_ref_counts=dict(sorted(live_ref_counts.items())),
        completed_utc=completed_utc,
        errors=errors,
        receipt_sha384=receipt_sha384,
    )


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True).encode("utf-8") + b"\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=".mirror_gc_receipt_",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            tmp_fh.write(raw)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _extract_digests_from_mapping(
    lockfile_obj: Mapping[str, Any],
    source_label: str,
    errors: list[str],
) -> list[str]:
    digests: list[str] = []
    direct = lockfile_obj.get("sha384")
    if isinstance(direct, str):
        if _is_valid_sha384_hex(direct):
            digests.append(direct)
        else:
            errors.append(f"lockfile {source_label}: invalid sha384 digest {direct!r}")

    for key in _LOCKFILE_LIST_KEYS:
        raw_items = lockfile_obj.get(key)
        if raw_items is None:
            continue
        if not isinstance(raw_items, list):
            errors.append(f"lockfile {source_label}: field {key!r} must be a list")
            continue
        for idx, item in enumerate(raw_items):
            if isinstance(item, str):
                if _is_valid_sha384_hex(item):
                    digests.append(item)
                else:
                    errors.append(
                        f"lockfile {source_label}: {key}[{idx}] invalid sha384 digest {item!r}"
                    )
            elif isinstance(item, Mapping):
                item_digest = item.get("sha384")
                if item_digest is None:
                    continue
                if _is_valid_sha384_hex(item_digest):
                    digests.append(item_digest)
                else:
                    errors.append(
                        f"lockfile {source_label}: {key}[{idx}].sha384 invalid digest "
                        f"{item_digest!r}"
                    )
            else:
                errors.append(
                    f"lockfile {source_label}: {key}[{idx}] must be a string or object"
                )
    return digests


def _load_lockfile_digests(
    pinned_lockfiles: Sequence[Path | str | Mapping[str, Any]],
    errors: list[str],
) -> dict[str, int]:
    ref_counts: dict[str, int] = {}
    for idx, source in enumerate(pinned_lockfiles):
        if isinstance(source, Mapping):
            digests = _extract_digests_from_mapping(source, f"#{idx}", errors)
        else:
            path = Path(source)
            label = path.name or f"#{idx}"
            try:
                raw_text = path.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"lockfile {label}: unable to read JSON ({exc})")
                continue
            if not isinstance(parsed, Mapping):
                errors.append(f"lockfile {label}: top-level JSON value must be an object")
                continue
            digests = _extract_digests_from_mapping(parsed, label, errors)

        for digest in digests:
            ref_counts[digest] = ref_counts.get(digest, 0) + 1
    return dict(sorted(ref_counts.items()))


def _verify_live_blobs(
    root: Path,
    ref_counts: Mapping[str, int],
    errors: list[str],
) -> int:
    live_bytes = 0
    for digest in sorted(ref_counts):
        candidate = root / digest
        if candidate.is_symlink():
            errors.append(f"live blob {digest}: symlink is forbidden")
            continue
        if not candidate.exists():
            errors.append(f"live blob {digest}: missing from blobs_dir")
            continue
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            errors.append(f"live blob {digest}: resolved path escapes blobs_dir")
            continue
        if not resolved.is_file():
            errors.append(f"live blob {digest}: is not a regular file")
            continue
        actual_digest, file_size = _sha384_file(resolved)
        if not hmac.compare_digest(actual_digest, digest):
            errors.append(
                f"live blob {digest}: sha384 mismatch (got {actual_digest})"
            )
            continue
        live_bytes += file_size
    return live_bytes


def plan_mirror_gc(
    blobs_dir: Path | str,
    pinned_lockfiles: Sequence[Path | str | Mapping[str, Any]],
    *,
    dry_run: bool = False,
) -> MirrorGCPlan:
    """Trace pinned lockfiles and build a reference-counted GC plan without deleting."""
    root = Path(blobs_dir).resolve()
    errors: list[str] = []

    if not root.is_dir():
        errors.append(f"blobs_dir does not exist or is not a directory: {blobs_dir}")
        return MirrorGCPlan(
            blobs_dir=str(root),
            pinned_lockfile_count=len(pinned_lockfiles),
            live_ref_counts={},
            live_blob_count=0,
            orphan_blobs=(),
            orphan_blob_count=0,
            reclaimable_bytes=0,
            live_bytes=0,
            dry_run=dry_run,
            errors=tuple(errors),
        )

    ref_counts = _load_lockfile_digests(pinned_lockfiles, errors)
    live_bytes = _verify_live_blobs(root, ref_counts, errors)

    orphan_blobs: list[str] = []
    reclaimable_bytes = 0
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            errors.append(f"blobs_dir entry {entry.name!r}: symlink is forbidden")
            continue
        if not entry.is_file():
            continue
        resolved = entry.resolve()
        if not resolved.is_relative_to(root):
            errors.append(f"blobs_dir entry {entry.name!r}: escapes blobs_dir")
            continue
        if entry.name not in ref_counts:
            orphan_blobs.append(entry.name)
            reclaimable_bytes += resolved.stat().st_size

    return MirrorGCPlan(
        blobs_dir=str(root),
        pinned_lockfile_count=len(pinned_lockfiles),
        live_ref_counts=ref_counts,
        live_blob_count=len(ref_counts),
        orphan_blobs=tuple(orphan_blobs),
        orphan_blob_count=len(orphan_blobs),
        reclaimable_bytes=reclaimable_bytes,
        live_bytes=live_bytes,
        dry_run=dry_run,
        errors=tuple(errors),
    )


def compact_offline_mirror(
    blobs_dir: Path | str,
    pinned_lockfiles: Sequence[Path | str | Mapping[str, Any]],
    *,
    dry_run: bool = False,
    receipt_path: Path | str | None = None,
    completed_utc: str | None = None,
) -> MirrorGCReceipt:
    """Safely compact an offline content-addressable mirror and emit an atomic receipt.

    Fails closed (deletes nothing) if any pinned lockfile references a missing
    or corrupt blob.
    """
    timestamp = completed_utc or datetime.now(UTC).isoformat()
    plan = plan_mirror_gc(blobs_dir, pinned_lockfiles, dry_run=dry_run)
    root = Path(plan.blobs_dir)

    if not plan.valid:
        receipt = _build_receipt(
            ok=False,
            dry_run=dry_run,
            aborted=True,
            blobs_dir=plan.blobs_dir,
            pinned_lockfile_count=plan.pinned_lockfile_count,
            live_blob_count=plan.live_blob_count,
            deleted_blobs=(),
            reclaimed_bytes=0,
            post_gc_verified=False,
            live_ref_counts=plan.live_ref_counts,
            completed_utc=timestamp,
            errors=plan.errors,
        )
        if receipt_path is not None:
            _atomic_write_json(Path(receipt_path), receipt.to_dict())
        return receipt

    if dry_run:
        receipt = _build_receipt(
            ok=True,
            dry_run=True,
            aborted=False,
            blobs_dir=plan.blobs_dir,
            pinned_lockfile_count=plan.pinned_lockfile_count,
            live_blob_count=plan.live_blob_count,
            deleted_blobs=(),
            reclaimed_bytes=0,
            post_gc_verified=True,
            live_ref_counts=plan.live_ref_counts,
            completed_utc=timestamp,
            errors=(),
        )
        if receipt_path is not None:
            _atomic_write_json(Path(receipt_path), receipt.to_dict())
        return receipt

    deleted: list[str] = []
    reclaimed_bytes = 0
    for name in plan.orphan_blobs:
        target = root / name
        if target.is_symlink() or not target.is_file():
            continue
        size_bytes = target.stat().st_size
        target.unlink()
        deleted.append(name)
        reclaimed_bytes += size_bytes

    post_errors: list[str] = []
    _verify_live_blobs(root, plan.live_ref_counts, post_errors)
    post_ok = not post_errors

    receipt = _build_receipt(
        ok=post_ok,
        dry_run=False,
        aborted=not post_ok,
        blobs_dir=plan.blobs_dir,
        pinned_lockfile_count=plan.pinned_lockfile_count,
        live_blob_count=plan.live_blob_count,
        deleted_blobs=tuple(deleted),
        reclaimed_bytes=reclaimed_bytes,
        post_gc_verified=post_ok,
        live_ref_counts=plan.live_ref_counts,
        completed_utc=timestamp,
        errors=tuple(post_errors),
    )
    if receipt_path is not None:
        _atomic_write_json(Path(receipt_path), receipt.to_dict())
    return receipt


__all__ = [
    "MIRROR_GC_RECEIPT_SCHEMA_VERSION",
    "VERSION_BLOAT_PRUNE_SCHEMA_VERSION",
    "MirrorGCError",
    "MirrorGCPlan",
    "MirrorGCReceipt",
    "MirrorGCRootIntegrityError",
    "VersionBloatPruneError",
    "VersionBloatPrunePlan",
    "VersionBloatPruneReceipt",
    "VersionRetentionPolicy",
    "compact_offline_mirror",
    "plan_mirror_gc",
    "plan_version_bloat_prune",
    "prune_and_verify_version_bloat",
]
