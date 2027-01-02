"""Offline air-gap content-addressed SHA-384 incremental delta patch builder and applier.

Packages deterministic ``tar.gz`` delta archives containing a canonical
``delta_manifest.json`` and deduplicated content-addressed blobs under
``blobs/<sha384>``. Applies patches transactionally with full pre-mutation
validation, archive path-security enforcement, constant-time digest checks,
and automatic rollback on post-apply Merkle root mismatch or I/O failure.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.mirror.airgap_merkle_verifier import (
    AirgapMirrorError,
    PathHygieneError,
    compute_merkle_root,
    scan_mirror_leaves,
    validate_relative_posix_path,
)

OFFLINE_DELTA_PATCH_SCHEMA_VERSION = "offline_delta_patch.v1"
DELTA_MANIFEST_NAME = "delta_manifest.json"

_BLOBS_PREFIX = "blobs"
_HASH_CHUNK_SIZE = 65536
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_VALID_ACTIONS: frozenset[str] = frozenset({"add", "modify"})
_ARCHIVE_FILE_MODE = 0o644


class DeltaPatchError(AirgapMirrorError):
    """Base error for offline delta patch build and apply failures."""


class DeltaBaseMismatchError(DeltaPatchError):
    """Raised when the mirror base Merkle root does not match expected or manifest root."""


class DeltaTargetMismatchError(DeltaPatchError):
    """Raised when the target Merkle root does not match expected or post-apply root."""


class DeltaIntegrityError(DeltaPatchError):
    """Raised when manifest schema, manifest hash, or blob integrity verification fails."""


class DeltaPathSecurityError(DeltaPatchError):
    """Raised when an archive member or manifest path violates confinement/security rules."""


@dataclass(frozen=True)
class DeltaBuildReceipt:
    """Structured receipt describing a built offline delta patch archive."""

    schema_version: str
    patch_path: str
    base_root_sha384: str
    target_root_sha384: str
    added_count: int
    modified_count: int
    removed_count: int
    blob_count: int
    patch_size_bytes: int
    created_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "patch_path": self.patch_path,
            "base_root_sha384": self.base_root_sha384,
            "target_root_sha384": self.target_root_sha384,
            "added_count": self.added_count,
            "modified_count": self.modified_count,
            "removed_count": self.removed_count,
            "blob_count": self.blob_count,
            "patch_size_bytes": self.patch_size_bytes,
            "created_utc": self.created_utc,
        }


@dataclass(frozen=True)
class DeltaApplyReceipt:
    """Structured receipt describing an applied offline delta patch."""

    applied: bool
    schema_version: str
    base_root_sha384: str
    target_root_sha384: str
    added_count: int
    modified_count: int
    removed_count: int
    verified_blob_count: int
    applied_utc: str
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "schema_version": self.schema_version,
            "base_root_sha384": self.base_root_sha384,
            "target_root_sha384": self.target_root_sha384,
            "added_count": self.added_count,
            "modified_count": self.modified_count,
            "removed_count": self.removed_count,
            "verified_blob_count": self.verified_blob_count,
            "applied_utc": self.applied_utc,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class _ValidatedEntry:
    path: str
    action: str
    sha384: str
    size_bytes: int


@dataclass(frozen=True)
class _StagedBlob:
    staged_path: Path
    sha384: str
    size_bytes: int


def _is_lowercase_sha384(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA384_HEX_RE.fullmatch(value))


def _canonical_manifest_bytes(payload: Mapping[str, Any]) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "manifest_sha384"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _compute_manifest_sha384(payload: Mapping[str, Any]) -> str:
    return hashlib.sha384(_canonical_manifest_bytes(payload)).hexdigest()


def _make_deterministic_tarinfo(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.size = size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = _ARCHIVE_FILE_MODE
    return info


def _add_deterministic_bytes(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = _make_deterministic_tarinfo(name, len(data))
    archive.addfile(info, io.BytesIO(data))


def _add_deterministic_file(archive: tarfile.TarFile, name: str, src_path: Path) -> None:
    file_size = src_path.stat().st_size
    info = _make_deterministic_tarinfo(name, file_size)
    with src_path.open("rb") as handle:
        archive.addfile(info, handle)


def _validate_archive_member(member: tarfile.TarInfo, seen_names: set[str]) -> str:
    name = member.name
    if (
        member.issym()
        or member.islnk()
        or member.isdev()
        or member.ischr()
        or member.isblk()
        or member.isfifo()
        or not member.isfile()
    ):
        raise DeltaPathSecurityError(f"Archive member is not a regular file: {name!r}")
    if member.size < 0:
        raise DeltaPathSecurityError(f"Archive member has negative size: {name!r}")
    if not isinstance(name, str) or not name:
        raise DeltaPathSecurityError("Archive member name must be a non-empty string")
    if "\x00" in name:
        raise DeltaPathSecurityError("Archive member name must not contain null bytes")
    if "\\" in name:
        raise DeltaPathSecurityError(f"Archive member name must use POSIX separators: {name!r}")
    if name.startswith("/"):
        raise DeltaPathSecurityError(f"Archive member name must be relative: {name!r}")
    if _DRIVE_LETTER_RE.match(name):
        raise DeltaPathSecurityError(f"Archive member name must not have a drive letter: {name!r}")

    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise DeltaPathSecurityError(f"Archive member name has unsafe segment: {name!r}")
    if name in seen_names:
        raise DeltaPathSecurityError(f"Duplicate archive member name: {name!r}")

    if name == DELTA_MANIFEST_NAME:
        seen_names.add(name)
        return name
    if len(parts) == 2 and parts[0] == _BLOBS_PREFIX and _is_lowercase_sha384(parts[1]):
        seen_names.add(name)
        return name

    raise DeltaPathSecurityError(f"Disallowed archive member path: {name!r}")


def _validate_manifest_path(raw_path: Any) -> str:
    try:
        return validate_relative_posix_path(raw_path)
    except PathHygieneError as exc:
        raise DeltaPathSecurityError(str(exc)) from exc


def _validate_manifest(
    raw_manifest: Any,
    staged_blobs: Mapping[str, _StagedBlob],
) -> tuple[str, str, list[_ValidatedEntry], list[str]]:
    if not isinstance(raw_manifest, Mapping):
        raise DeltaIntegrityError("Delta manifest must be a JSON object")

    schema_version = raw_manifest.get("schema_version")
    if schema_version != OFFLINE_DELTA_PATCH_SCHEMA_VERSION:
        raise DeltaIntegrityError(f"Unsupported delta manifest schema version: {schema_version!r}")

    declared_manifest_hash = raw_manifest.get("manifest_sha384")
    if not _is_lowercase_sha384(declared_manifest_hash):
        raise DeltaIntegrityError("Delta manifest is missing a valid lowercase SHA-384 manifest_sha384")
    computed_manifest_hash = _compute_manifest_sha384(raw_manifest)
    if not hmac.compare_digest(declared_manifest_hash, computed_manifest_hash):
        raise DeltaIntegrityError("Delta manifest SHA-384 digest mismatch")

    base_root = raw_manifest.get("base_root_sha384")
    target_root = raw_manifest.get("target_root_sha384")
    if not _is_lowercase_sha384(base_root):
        raise DeltaIntegrityError("Delta manifest base_root_sha384 must be a 96-char lowercase hex digest")
    if not _is_lowercase_sha384(target_root):
        raise DeltaIntegrityError("Delta manifest target_root_sha384 must be a 96-char lowercase hex digest")

    raw_entries = raw_manifest.get("entries")
    raw_removed = raw_manifest.get("removed")
    if not isinstance(raw_entries, list):
        raise DeltaIntegrityError("Delta manifest entries must be a list")
    if not isinstance(raw_removed, list):
        raise DeltaIntegrityError("Delta manifest removed must be a list")

    entries: list[_ValidatedEntry] = []
    entry_paths: set[str] = set()
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, Mapping):
            raise DeltaIntegrityError(f"Delta manifest entry at index {idx} must be an object")
        path = _validate_manifest_path(item.get("path"))
        if path in entry_paths:
            raise DeltaIntegrityError(f"Duplicate path in delta manifest entries: {path!r}")
        action = item.get("action")
        if action not in _VALID_ACTIONS:
            raise DeltaIntegrityError(f"Invalid delta entry action for {path!r}: {action!r}")
        sha384 = item.get("sha384")
        if not _is_lowercase_sha384(sha384):
            raise DeltaIntegrityError(f"Invalid SHA-384 digest for entry {path!r}")
        size_bytes = item.get("size_bytes")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise DeltaIntegrityError(f"Invalid size_bytes for entry {path!r}")
        if sha384 not in staged_blobs:
            raise DeltaIntegrityError(f"Missing referenced blob in patch archive: {sha384}")
        entry_paths.add(path)
        entries.append(_ValidatedEntry(path=path, action=action, sha384=sha384, size_bytes=size_bytes))

    removed: list[str] = []
    removed_paths: set[str] = set()
    for item in raw_removed:
        path = _validate_manifest_path(item)
        if path in removed_paths:
            raise DeltaIntegrityError(f"Duplicate path in delta manifest removed list: {path!r}")
        if path in entry_paths:
            raise DeltaIntegrityError(f"Path appears in both entries and removed: {path!r}")
        removed_paths.add(path)
        removed.append(path)

    return base_root, target_root, entries, removed


def _stage_archive_contents(
    patch_file: Path,
    staging_dir: Path,
) -> tuple[Any, dict[str, _StagedBlob]]:
    try:
        with tarfile.open(patch_file, mode="r:*") as archive:
            members = archive.getmembers()
            seen_names: set[str] = set()
            validated_members: list[tuple[str, tarfile.TarInfo]] = [
                (_validate_archive_member(member, seen_names), member) for member in members
            ]

            if DELTA_MANIFEST_NAME not in seen_names:
                raise DeltaIntegrityError(f"Patch archive is missing {DELTA_MANIFEST_NAME}")

            manifest_data: Any = None
            staged_blobs: dict[str, _StagedBlob] = {}

            for name, member in validated_members:
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise DeltaPathSecurityError(f"Archive member could not be read as a file: {name!r}")
                with extracted:
                    if name == DELTA_MANIFEST_NAME:
                        raw_bytes = extracted.read()
                        try:
                            manifest_data = json.loads(raw_bytes.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise DeltaIntegrityError(f"Invalid {DELTA_MANIFEST_NAME} JSON") from exc
                    else:
                        blob_digest = name.split("/", 1)[1]
                        staged_path = staging_dir / blob_digest
                        hasher = hashlib.sha384()
                        total_size = 0
                        with staged_path.open("wb") as out_fh:
                            while chunk := extracted.read(_HASH_CHUNK_SIZE):
                                hasher.update(chunk)
                                total_size += len(chunk)
                                out_fh.write(chunk)
                        actual_digest = hasher.hexdigest()
                        if not hmac.compare_digest(actual_digest, blob_digest):
                            raise DeltaIntegrityError(
                                f"Archive blob digest mismatch for {blob_digest}: got {actual_digest}"
                            )
                        staged_blobs[blob_digest] = _StagedBlob(
                            staged_path=staged_path,
                            sha384=actual_digest,
                            size_bytes=total_size,
                        )
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise DeltaPatchError(f"Failed to read delta patch archive: {exc}") from exc

    return manifest_data, staged_blobs


def _ensure_confined_target_path(root: Path, rel_posix: str) -> Path:
    current = root
    for part in rel_posix.split("/"):
        current = current / part
        if current.is_symlink():
            raise DeltaPathSecurityError(f"Refusing to traverse or overwrite symlink: {rel_posix!r}")
    resolved = current.resolve()
    if not resolved.is_relative_to(root):
        raise DeltaPathSecurityError(f"Target path escapes mirror root: {rel_posix!r}")
    return current


def _atomic_copy_file(src_path: Path, dest_path: Path) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=dest_path.parent,
            prefix=".delta_apply_",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            with src_path.open("rb") as src_fh:
                shutil.copyfileobj(src_fh, tmp_fh, length=_HASH_CHUNK_SIZE)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, dest_path)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _create_parent_dirs_tracked(
    dest_path: Path,
    root: Path,
    created_dirs: list[Path],
) -> None:
    missing: list[Path] = []
    parent = dest_path.parent
    while parent != root and not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir()
        created_dirs.append(directory)


def _rollback_transaction(
    backups: list[tuple[Path, Path]],
    created_files: list[Path],
    created_dirs: list[Path],
) -> None:
    for dest_path, backup_path in reversed(backups):
        if backup_path.exists():
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_copy_file(backup_path, dest_path)
    for created_file in reversed(created_files):
        created_file.unlink(missing_ok=True)
    for created_dir in reversed(created_dirs):
        try:
            created_dir.rmdir()
        except OSError:
            pass


def compute_mirror_root_sha384(mirror_dir: Path | str) -> str:
    """Compute the SHA-384 Merkle root for ``mirror_dir``."""
    leaves = scan_mirror_leaves(mirror_dir)
    return compute_merkle_root(leaves)


def build_offline_delta_patch(
    base_dir: Path | str,
    target_dir: Path | str,
    output_patch_path: Path | str,
    *,
    created_utc: str | None = None,
) -> DeltaBuildReceipt:
    """Build a deterministic content-addressed SHA-384 ``tar.gz`` delta patch."""
    base_root = Path(base_dir).resolve()
    target_root = Path(target_dir).resolve()
    output_path = Path(output_patch_path)

    base_leaves = scan_mirror_leaves(base_root)
    target_leaves = scan_mirror_leaves(target_root)

    base_root_sha384 = compute_merkle_root(base_leaves)
    target_root_sha384 = compute_merkle_root(target_leaves)

    base_map = {leaf.path: leaf for leaf in base_leaves}
    target_map = {leaf.path: leaf for leaf in target_leaves}

    entries: list[dict[str, Any]] = []
    blobs_by_sha: dict[str, Path] = {}
    added_count = 0
    modified_count = 0

    for path in sorted(target_map):
        target_leaf = target_map[path]
        base_leaf = base_map.get(path)
        if base_leaf is None:
            action = "add"
            added_count += 1
        elif base_leaf.file_sha384 != target_leaf.file_sha384:
            action = "modify"
            modified_count += 1
        else:
            continue

        src_file = (target_root / path).resolve()
        if not src_file.is_relative_to(target_root):
            raise DeltaPathSecurityError(f"Target source file escapes target root: {path!r}")
        size_bytes = src_file.stat().st_size
        entries.append(
            {
                "path": path,
                "action": action,
                "sha384": target_leaf.file_sha384,
                "size_bytes": size_bytes,
            }
        )
        blobs_by_sha.setdefault(target_leaf.file_sha384, src_file)

    removed = sorted(path for path in base_map if path not in target_map)
    timestamp = created_utc or datetime.now(UTC).isoformat()

    manifest: dict[str, Any] = {
        "schema_version": OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
        "created_utc": timestamp,
        "base_root_sha384": base_root_sha384,
        "target_root_sha384": target_root_sha384,
        "entries": entries,
        "removed": removed,
    }
    manifest["manifest_sha384"] = _compute_manifest_sha384(manifest)
    manifest_bytes = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=output_path.parent,
            prefix=".delta_patch_",
            suffix=".tmp",
            delete=False,
        ) as raw_fh:
            tmp_path = Path(raw_fh.name)
            with (
                gzip.GzipFile(fileobj=raw_fh, mode="wb", mtime=0, filename="") as gz_fh,
                tarfile.open(fileobj=gz_fh, mode="w") as archive,
            ):
                _add_deterministic_bytes(archive, DELTA_MANIFEST_NAME, manifest_bytes)
                for blob_sha384 in sorted(blobs_by_sha):
                    _add_deterministic_file(
                        archive,
                        f"{_BLOBS_PREFIX}/{blob_sha384}",
                        blobs_by_sha[blob_sha384],
                    )
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.replace(tmp_path, output_path)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    patch_size_bytes = output_path.stat().st_size
    return DeltaBuildReceipt(
        schema_version=OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
        patch_path=str(output_path),
        base_root_sha384=base_root_sha384,
        target_root_sha384=target_root_sha384,
        added_count=added_count,
        modified_count=modified_count,
        removed_count=len(removed),
        blob_count=len(blobs_by_sha),
        patch_size_bytes=patch_size_bytes,
        created_utc=timestamp,
    )


def apply_offline_delta_patch(
    mirror_dir: Path | str,
    patch_path: Path | str,
    *,
    expected_base_root_sha384: str | None = None,
    expected_target_root_sha384: str | None = None,
    applied_utc: str | None = None,
) -> DeltaApplyReceipt:
    """Validate and transactionally apply an offline SHA-384 delta patch to ``mirror_dir``."""
    root = Path(mirror_dir).resolve()
    if not root.is_dir():
        raise DeltaPatchError(f"Mirror directory does not exist or is not a directory: {mirror_dir}")

    patch_file = Path(patch_path)
    if not patch_file.is_file():
        raise DeltaPatchError(f"Delta patch file does not exist or is not a file: {patch_path}")

    actual_base_root = compute_mirror_root_sha384(root)

    with (
        tempfile.TemporaryDirectory(prefix="delta_stage_") as stage_dir_str,
        tempfile.TemporaryDirectory(prefix="delta_backup_") as backup_dir_str,
    ):
        stage_dir = Path(stage_dir_str)
        backup_dir = Path(backup_dir_str)

        raw_manifest, staged_blobs = _stage_archive_contents(patch_file, stage_dir)
        manifest_base_root, manifest_target_root, entries, removed = _validate_manifest(
            raw_manifest, staged_blobs
        )

        if not hmac.compare_digest(actual_base_root, manifest_base_root):
            raise DeltaBaseMismatchError(
                f"Mirror base root mismatch: actual {actual_base_root}, manifest {manifest_base_root}"
            )
        if expected_base_root_sha384 is not None and (
            not _is_lowercase_sha384(expected_base_root_sha384)
            or not hmac.compare_digest(actual_base_root, expected_base_root_sha384)
        ):
            raise DeltaBaseMismatchError(
                f"Mirror base root does not match expected root: {expected_base_root_sha384!r}"
            )

        if expected_target_root_sha384 is not None and (
            not _is_lowercase_sha384(expected_target_root_sha384)
            or not hmac.compare_digest(manifest_target_root, expected_target_root_sha384)
        ):
            raise DeltaTargetMismatchError(
                f"Manifest target root does not match expected root: {expected_target_root_sha384!r}"
            )

        verified_blobs: set[str] = set()
        for entry in entries:
            blob = staged_blobs[entry.sha384]
            if not hmac.compare_digest(blob.sha384, entry.sha384):
                raise DeltaIntegrityError(f"Blob digest mismatch for entry {entry.path!r}")
            if blob.size_bytes != entry.size_bytes:
                raise DeltaIntegrityError(
                    f"Blob size mismatch for entry {entry.path!r}: "
                    f"expected {entry.size_bytes}, got {blob.size_bytes}"
                )
            verified_blobs.add(entry.sha384)

        resolved_entries = [
            (entry, _ensure_confined_target_path(root, entry.path)) for entry in entries
        ]
        resolved_removed = [
            (rel_path, _ensure_confined_target_path(root, rel_path)) for rel_path in removed
        ]

        backups: list[tuple[Path, Path]] = []
        created_files: list[Path] = []
        created_dirs: list[Path] = []
        backup_counter = 0

        try:
            for entry, dest_path in resolved_entries:
                _create_parent_dirs_tracked(dest_path, root, created_dirs)
                if dest_path.exists():
                    backup_path = backup_dir / f"bak_{backup_counter}"
                    backup_counter += 1
                    shutil.copy2(dest_path, backup_path)
                    backups.append((dest_path, backup_path))
                else:
                    created_files.append(dest_path)
                _atomic_copy_file(staged_blobs[entry.sha384].staged_path, dest_path)

            for _rel_path, dest_path in resolved_removed:
                if dest_path.exists():
                    backup_path = backup_dir / f"bak_{backup_counter}"
                    backup_counter += 1
                    shutil.copy2(dest_path, backup_path)
                    backups.append((dest_path, backup_path))
                    dest_path.unlink()

            post_root = compute_mirror_root_sha384(root)
            if not hmac.compare_digest(post_root, manifest_target_root):
                raise DeltaTargetMismatchError(
                    f"Post-apply mirror root mismatch: actual {post_root}, expected {manifest_target_root}"
                )
        except DeltaPatchError:
            _rollback_transaction(backups, created_files, created_dirs)
            raise
        except OSError as exc:
            _rollback_transaction(backups, created_files, created_dirs)
            raise DeltaPatchError(f"Failed while applying delta patch: {exc}") from exc
        except BaseException:
            _rollback_transaction(backups, created_files, created_dirs)
            raise

    added_count = sum(1 for entry in entries if entry.action == "add")
    modified_count = sum(1 for entry in entries if entry.action == "modify")
    timestamp = applied_utc or datetime.now(UTC).isoformat()

    return DeltaApplyReceipt(
        applied=True,
        schema_version=OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
        base_root_sha384=manifest_base_root,
        target_root_sha384=manifest_target_root,
        added_count=added_count,
        modified_count=modified_count,
        removed_count=len(removed),
        verified_blob_count=len(verified_blobs),
        applied_utc=timestamp,
    )


def _validate_delta_patch_url(patch_url: str, *, allow_loopback_only: bool) -> str:
    if not isinstance(patch_url, str) or not patch_url or any(ch.isspace() for ch in patch_url):
        raise DeltaPathSecurityError(f"Invalid delta patch URL: {patch_url!r}")
    parsed = urllib.parse.urlparse(patch_url)
    if parsed.scheme not in {"http", "https"}:
        raise DeltaPathSecurityError(
            f"Unsupported delta patch URL scheme (only http/https allowed): {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise DeltaPathSecurityError(f"Delta patch URL is missing a hostname: {patch_url!r}")
    if allow_loopback_only and parsed.hostname != "127.0.0.1":
        raise DeltaPathSecurityError(
            f"Non-loopback delta patch host rejected (expected 127.0.0.1): {parsed.hostname!r}"
        )
    return parsed.scheme


def _download_http_delta_patch(
    patch_url: str,
    scheme: str,
    dest_path: Path,
    *,
    timeout_s: float,
) -> str:
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPHandler()]
    if scheme == "https":
        handlers.append(urllib.request.HTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    hasher = hashlib.sha384()
    try:
        with opener.open(patch_url, timeout=timeout_s) as response, dest_path.open("wb") as out_fh:
            while chunk := response.read(_HASH_CHUNK_SIZE):
                hasher.update(chunk)
                out_fh.write(chunk)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DeltaPatchError(f"Failed to fetch delta patch from {patch_url!r}: {exc}") from exc
    return hasher.hexdigest()


def fetch_and_apply_http_delta_patch(
    mirror_dir: Path | str,
    patch_url: str,
    *,
    expected_base_root_sha384: str | None = None,
    expected_target_root_sha384: str | None = None,
    expected_patch_sha384: str | None = None,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
    applied_utc: str | None = None,
) -> DeltaApplyReceipt:
    """Download an HTTP(S) SHA-384 delta patch to a temp dir and apply it fail-closed."""
    scheme = _validate_delta_patch_url(patch_url, allow_loopback_only=allow_loopback_only)
    if timeout_s <= 0:
        raise DeltaPatchError(f"timeout_s must be positive, got {timeout_s!r}")
    if expected_patch_sha384 is not None and not _is_lowercase_sha384(expected_patch_sha384):
        raise DeltaIntegrityError(
            f"expected_patch_sha384 must be a 96-char lowercase hex digest: {expected_patch_sha384!r}"
        )

    with tempfile.TemporaryDirectory(prefix="delta_http_dl_") as dl_dir_str:
        downloaded_patch = Path(dl_dir_str) / "downloaded_delta.tar.gz"
        actual_patch_sha384 = _download_http_delta_patch(
            patch_url,
            scheme,
            downloaded_patch,
            timeout_s=timeout_s,
        )
        if expected_patch_sha384 is not None and not hmac.compare_digest(
            actual_patch_sha384, expected_patch_sha384
        ):
            raise DeltaIntegrityError(
                f"Downloaded delta patch SHA-384 mismatch: "
                f"expected {expected_patch_sha384}, got {actual_patch_sha384}"
            )
        return apply_offline_delta_patch(
            mirror_dir,
            downloaded_patch,
            expected_base_root_sha384=expected_base_root_sha384,
            expected_target_root_sha384=expected_target_root_sha384,
            applied_utc=applied_utc,
        )


__all__ = [
    "DELTA_MANIFEST_NAME",
    "OFFLINE_DELTA_PATCH_SCHEMA_VERSION",
    "DeltaApplyReceipt",
    "DeltaBaseMismatchError",
    "DeltaBuildReceipt",
    "DeltaIntegrityError",
    "DeltaPatchError",
    "DeltaPathSecurityError",
    "DeltaTargetMismatchError",
    "apply_offline_delta_patch",
    "build_offline_delta_patch",
    "compute_mirror_root_sha384",
    "fetch_and_apply_http_delta_patch",
]
