"""Standalone atomic local mirror/pull CLI with SHA-384 integrity verification.

Pure Python 3.11+ stdlib operator CLI that mirrors pack artifacts and feed
manifests from a local source directory into a local mirror directory using
atomic staging, ``fsync``, constant-time ``SHA-384`` verification, and
fail-closed rollback with zero partial writes on failure.

Usage:
    pull <source> <dest> [--manifest <path>] [--prune] [--dry-run] [--json]
    sync <source> <dest> [--manifest <path>] [--prune] [--dry-run] [--json]
    verify <dest> [--manifest <path>] [--json]
    <source> <dest> [--manifest <path>] [--prune] [--dry-run] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MIRROR_CLI_SCHEMA_VERSION = "depot.mirror_cli.v1"
MIRROR_MANIFEST_SCHEMA_VERSION = "depot.mirror_manifest.v1"
DEFAULT_MANIFEST_FILENAME = "mirror-manifest.json"
AUTO_DETECT_MANIFEST_NAMES: tuple[str, ...] = (
    "mirror-manifest.json",
    "feed-manifest.json",
)

_HASH_CHUNK_SIZE = 65536
_SHA384_HEX_LEN = 96
_STAGE_PREFIX = ".mirror-stage-"
_BACKUP_PREFIX = ".mirror-backup-"
_SUBCOMMANDS = frozenset({"pull", "sync", "verify"})
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")

__all__ = [
    "AUTO_DETECT_MANIFEST_NAMES",
    "DEFAULT_MANIFEST_FILENAME",
    "MIRROR_CLI_SCHEMA_VERSION",
    "MIRROR_MANIFEST_SCHEMA_VERSION",
    "MirrorCLIError",
    "compute_manifest_sha384",
    "format_mirror_report",
    "main",
    "pull_local_mirror",
    "verify_local_mirror",
]


class MirrorCLIError(Exception):
    """Structured fail-closed error raised during mirror pull/verify operations."""

    def __init__(self, error_code: str, reason: str) -> None:
        super().__init__(reason)
        self.error_code = error_code
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _SyncPlan:
    source_root: Path
    dest_root: Path
    expected_digests: dict[str, str]
    added: tuple[str, ...]
    updated: tuple[str, ...]
    unchanged: tuple[str, ...]
    removed: tuple[str, ...]
    manifest: dict[str, Any]
    manifest_sha384: str


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _sha384_file(file_path: Path) -> str:
    hasher = hashlib.sha384()
    with file_path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_valid_sha384_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != _SHA384_HEX_LEN:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _validate_rel_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str):
        msg = f"Path must be a string, got {type(raw_path).__name__}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    if not raw_path:
        raise MirrorCLIError("PATH_TRAVERSAL", "Path must not be empty.")
    if "\x00" in raw_path:
        raise MirrorCLIError("PATH_TRAVERSAL", "Path must not contain null bytes.")
    if "\\" in raw_path:
        msg = f"Path must use POSIX separators only: {raw_path!r}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    if raw_path.startswith("/"):
        msg = f"Path must be relative, not absolute: {raw_path!r}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    if _DRIVE_LETTER_RE.match(raw_path):
        msg = f"Path must not include a drive letter: {raw_path!r}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    parts = raw_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        msg = f"Path contains unsafe or empty segment: {raw_path!r}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    return raw_path


def _resolve_confined_path(root: Path, rel_posix: str) -> Path:
    clean_path = _validate_rel_path(rel_posix)
    candidate = root.joinpath(*clean_path.split("/"))
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(root):
        msg = f"Resolved path escapes root: {clean_path!r}"
        raise MirrorCLIError("PATH_TRAVERSAL", msg)
    return resolved


def compute_manifest_sha384(manifest: Mapping[str, Any]) -> str:
    """Compute canonical SHA-384 seal for a mirror manifest excluding ``manifest_sha384``."""
    body = {k: v for k, v in manifest.items() if k != "manifest_sha384"}
    canonical = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _build_manifest_doc(expected_digests: Mapping[str, str]) -> tuple[dict[str, Any], str]:
    sorted_files = {k: expected_digests[k] for k in sorted(expected_digests)}
    manifest: dict[str, Any] = {
        "schema_version": MIRROR_MANIFEST_SCHEMA_VERSION,
        "digest_alg": "sha384",
        "file_count": len(sorted_files),
        "files": sorted_files,
    }
    seal = compute_manifest_sha384(manifest)
    manifest["manifest_sha384"] = seal
    return manifest, seal


def _parse_files_sequence(raw_files: Sequence[Any]) -> dict[str, str]:
    digests: dict[str, str] = {}
    for idx, entry in enumerate(raw_files):
        if not isinstance(entry, Mapping):
            msg = f"Manifest entry at index {idx} must be an object."
            raise MirrorCLIError("INVALID_MANIFEST", msg)
        raw_path = entry.get("path")
        raw_sha = entry.get("sha384") or entry.get("file_sha384")
        clean_path = _validate_rel_path(raw_path)
        if not _is_valid_sha384_hex(raw_sha):
            msg = f"Invalid SHA-384 digest for {clean_path!r}."
            raise MirrorCLIError("INVALID_MANIFEST", msg)
        if clean_path in digests:
            msg = f"Duplicate manifest entry for {clean_path!r}."
            raise MirrorCLIError("INVALID_MANIFEST", msg)
        digests[clean_path] = raw_sha.lower()
    return digests


def _parse_files_mapping(raw_files: Mapping[Any, Any]) -> dict[str, str]:
    digests: dict[str, str] = {}
    for raw_path, raw_sha in raw_files.items():
        clean_path = _validate_rel_path(raw_path)
        if not _is_valid_sha384_hex(raw_sha):
            msg = f"Invalid SHA-384 digest for {clean_path!r}."
            raise MirrorCLIError("INVALID_MANIFEST", msg)
        digests[clean_path] = raw_sha.lower()
    return digests


def _load_manifest_file(
    manifest_path: Path,
    *,
    verify_seal: bool = True,
) -> tuple[dict[str, str], str | None]:
    if not manifest_path.is_file():
        msg = f"Manifest file not found: {manifest_path}"
        raise MirrorCLIError("MANIFEST_NOT_FOUND", msg)

    try:
        parsed = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Failed to parse manifest JSON: {exc}"
        raise MirrorCLIError("INVALID_MANIFEST", msg) from exc

    if not isinstance(parsed, Mapping):
        raise MirrorCLIError("INVALID_MANIFEST", "Manifest JSON root must be an object.")

    declared_seal: str | None = None
    raw_seal = parsed.get("manifest_sha384")
    if raw_seal is not None:
        if not _is_valid_sha384_hex(raw_seal):
            raise MirrorCLIError("INVALID_MANIFEST", "Invalid manifest_sha384 seal format.")
        declared_seal = raw_seal.lower()
        if verify_seal:
            computed_seal = compute_manifest_sha384(parsed)
            if not hmac.compare_digest(computed_seal, declared_seal):
                raise MirrorCLIError(
                    "MANIFEST_SEAL_MISMATCH",
                    "Manifest SHA-384 seal does not match manifest contents.",
                )

    if "files" in parsed:
        raw_files = parsed["files"]
        if isinstance(raw_files, Mapping):
            digests = _parse_files_mapping(raw_files)
        elif isinstance(raw_files, Sequence) and not isinstance(raw_files, (str, bytes)):
            digests = _parse_files_sequence(raw_files)
        else:
            raise MirrorCLIError("INVALID_MANIFEST", "Manifest 'files' field must be a dict or list.")
    elif "leaves" in parsed:
        raw_leaves = parsed["leaves"]
        if not isinstance(raw_leaves, Sequence) or isinstance(raw_leaves, (str, bytes)):
            raise MirrorCLIError("INVALID_MANIFEST", "Manifest 'leaves' field must be a list.")
        digests = _parse_files_sequence(raw_leaves)
    else:
        digests = _parse_files_mapping(parsed)

    return dict(sorted(digests.items())), declared_seal


def _scan_directory_files(
    root: Path,
    *,
    exclude_names: frozenset[str] = frozenset(),
) -> dict[str, Path]:
    resolved_root = root.resolve()
    found: dict[str, Path] = {}
    for entry in resolved_root.rglob("*"):
        if entry.is_symlink():
            linked = entry.resolve(strict=False)
            if not linked.is_relative_to(resolved_root):
                msg = f"Symlink escapes directory root: {entry.name}"
                raise MirrorCLIError("PATH_TRAVERSAL", msg)
            if not linked.is_file():
                continue
        elif not entry.is_file():
            continue

        rel_posix = _validate_rel_path(entry.relative_to(resolved_root).as_posix())
        if rel_posix in exclude_names or entry.name in exclude_names:
            continue
        found[rel_posix] = entry
    return dict(sorted(found.items()))


def _detect_manifest(source_root: Path, explicit_manifest: str | Path | None) -> Path | None:
    if explicit_manifest is not None:
        return Path(explicit_manifest).resolve()
    for name in AUTO_DETECT_MANIFEST_NAMES:
        candidate = source_root / name
        if candidate.is_file():
            return candidate.resolve()
    return None


def _resolve_source_expectations(
    source_root: Path,
    explicit_manifest: str | Path | None,
) -> tuple[dict[str, str], str | None]:
    manifest_path = _detect_manifest(source_root, explicit_manifest)
    if manifest_path is not None:
        digests, seal = _load_manifest_file(manifest_path, verify_seal=True)
        return digests, seal

    scanned = _scan_directory_files(
        source_root,
        exclude_names=frozenset(AUTO_DETECT_MANIFEST_NAMES),
    )
    digests = {rel: _sha384_file(path) for rel, path in scanned.items()}
    return digests, None


def _verify_source_files(source_root: Path, expected_digests: Mapping[str, str]) -> int:
    verified = 0
    for rel_posix, expected_sha384 in expected_digests.items():
        source_file = _resolve_confined_path(source_root, rel_posix)
        if not source_file.exists():
            msg = f"Source file missing: {rel_posix}"
            raise MirrorCLIError("MISSING_SOURCE_FILE", msg)
        if not source_file.is_file():
            msg = f"Source path is not a regular file: {rel_posix}"
            raise MirrorCLIError("INVALID_SOURCE_FILE", msg)
        try:
            actual_sha384 = _sha384_file(source_file)
        except OSError as exc:
            msg = f"Failed to read source file {rel_posix}: {exc}"
            raise MirrorCLIError("SOURCE_READ_ERROR", msg) from exc
        if not hmac.compare_digest(actual_sha384, expected_sha384):
            msg = f"Source SHA-384 mismatch for {rel_posix}."
            raise MirrorCLIError("DIGEST_MISMATCH", msg)
        verified += 1
    return verified


def _compute_sync_diff(
    dest_root: Path,
    expected_digests: Mapping[str, str],
    *,
    prune: bool,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    existing: dict[str, Path] = {}
    if dest_root.is_dir():
        existing = _scan_directory_files(
            dest_root,
            exclude_names=frozenset({DEFAULT_MANIFEST_FILENAME}),
        )

    added: list[str] = []
    updated: list[str] = []
    unchanged: list[str] = []

    for rel_posix, expected_sha384 in expected_digests.items():
        dest_file = existing.get(rel_posix)
        if dest_file is None:
            added.append(rel_posix)
            continue
        try:
            dest_sha384 = _sha384_file(dest_file)
        except OSError:
            updated.append(rel_posix)
            continue
        if hmac.compare_digest(dest_sha384, expected_sha384):
            unchanged.append(rel_posix)
        else:
            updated.append(rel_posix)

    removed: list[str] = []
    if prune:
        removed = sorted(rel for rel in existing if rel not in expected_digests)

    return tuple(added), tuple(updated), tuple(unchanged), tuple(removed)


def _copy_with_fsync(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as src_handle, dst.open("wb") as dst_handle:
        while chunk := src_handle.read(_HASH_CHUNK_SIZE):
            dst_handle.write(chunk)
        dst_handle.flush()
        os.fsync(dst_handle.fileno())


def _write_json_with_fsync(dst: Path, payload: Mapping[str, Any]) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    with dst.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())


def _stage_and_verify(
    plan: _SyncPlan,
    stage_dir: Path,
    *,
    prune: bool,
) -> int:
    if not prune and plan.dest_root.is_dir():
        existing = _scan_directory_files(
            plan.dest_root,
            exclude_names=frozenset({DEFAULT_MANIFEST_FILENAME}),
        )
        for rel_posix, existing_file in existing.items():
            if rel_posix not in plan.expected_digests:
                staged_keep = _resolve_confined_path(stage_dir, rel_posix)
                _copy_with_fsync(existing_file, staged_keep)

    verified = 0
    for rel_posix, expected_sha384 in plan.expected_digests.items():
        source_file = _resolve_confined_path(plan.source_root, rel_posix)
        staged_file = _resolve_confined_path(stage_dir, rel_posix)
        try:
            _copy_with_fsync(source_file, staged_file)
            staged_sha384 = _sha384_file(staged_file)
        except OSError as exc:
            msg = f"Failed to stage file {rel_posix}: {exc}"
            raise MirrorCLIError("STAGE_WRITE_ERROR", msg) from exc
        if not hmac.compare_digest(staged_sha384, expected_sha384):
            msg = f"Staged SHA-384 mismatch for {rel_posix}."
            raise MirrorCLIError("DIGEST_MISMATCH", msg)
        verified += 1

    manifest_dest = stage_dir / DEFAULT_MANIFEST_FILENAME
    try:
        _write_json_with_fsync(manifest_dest, plan.manifest)
    except OSError as exc:
        msg = f"Failed to write staged manifest: {exc}"
        raise MirrorCLIError("STAGE_WRITE_ERROR", msg) from exc

    return verified


def _atomic_swap_directory(stage_dir: Path, dest_root: Path) -> None:
    if not dest_root.exists():
        os.rename(stage_dir, dest_root)
        return

    backup_dir = dest_root.parent / f"{_BACKUP_PREFIX}{secrets.token_hex(8)}"
    os.rename(dest_root, backup_dir)
    try:
        os.rename(stage_dir, dest_root)
    except OSError:
        if backup_dir.exists() and not dest_root.exists():
            os.rename(backup_dir, dest_root)
        raise
    else:
        shutil.rmtree(backup_dir, ignore_errors=True)


def _make_receipt(
    *,
    status: str,
    dry_run: bool,
    source: str,
    destination: str,
    synced_files: int = 0,
    added: Sequence[str] = (),
    updated: Sequence[str] = (),
    unchanged: Sequence[str] = (),
    removed: Sequence[str] = (),
    verified_count: int = 0,
    manifest_sha384: str = "",
    error_code: str | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": MIRROR_CLI_SCHEMA_VERSION,
        "status": status,
        "dry_run": dry_run,
        "source": source,
        "destination": destination,
        "synced_files": synced_files,
        "added": list(added),
        "updated": list(updated),
        "unchanged": list(unchanged),
        "removed": list(removed),
        "verified_count": verified_count,
        "manifest_sha384": manifest_sha384,
        "error_code": error_code,
        "reason": reason,
        "executed_at": _utc_now_iso(),
    }


def pull_local_mirror(
    source: str | Path,
    dest: str | Path,
    *,
    manifest: str | Path | None = None,
    prune: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Atomically mirror/pull pack artifacts from *source* into *dest*."""
    source_root = Path(source).resolve()
    dest_root = Path(dest).resolve()

    if not source_root.is_dir():
        msg = f"Source directory does not exist: {source}"
        raise MirrorCLIError("SOURCE_NOT_FOUND", msg)

    if dest_root.exists() and not dest_root.is_dir():
        msg = f"Destination path exists and is not a directory: {dest}"
        raise MirrorCLIError("INVALID_DESTINATION", msg)

    expected_digests, _declared_seal = _resolve_source_expectations(source_root, manifest)
    verified_count = _verify_source_files(source_root, expected_digests)
    added, updated, unchanged, removed = _compute_sync_diff(
        dest_root,
        expected_digests,
        prune=prune,
    )
    manifest_doc, manifest_seal = _build_manifest_doc(expected_digests)

    plan = _SyncPlan(
        source_root=source_root,
        dest_root=dest_root,
        expected_digests=expected_digests,
        added=added,
        updated=updated,
        unchanged=unchanged,
        removed=removed,
        manifest=manifest_doc,
        manifest_sha384=manifest_seal,
    )

    if dry_run:
        return _make_receipt(
            status="ok",
            dry_run=True,
            source=str(source_root),
            destination=str(dest_root),
            synced_files=len(expected_digests),
            added=plan.added,
            updated=plan.updated,
            unchanged=plan.unchanged,
            removed=plan.removed,
            verified_count=verified_count,
            manifest_sha384=plan.manifest_sha384,
        )

    dest_root.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(dir=str(dest_root.parent), prefix=_STAGE_PREFIX))
    swapped = False
    try:
        verified_count = _stage_and_verify(plan, stage_dir, prune=prune)
        _atomic_swap_directory(stage_dir, dest_root)
        swapped = True
    finally:
        if not swapped and stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    return _make_receipt(
        status="ok",
        dry_run=False,
        source=str(source_root),
        destination=str(dest_root),
        synced_files=len(expected_digests),
        added=plan.added,
        updated=plan.updated,
        unchanged=plan.unchanged,
        removed=plan.removed,
        verified_count=verified_count,
        manifest_sha384=plan.manifest_sha384,
    )


def verify_local_mirror(
    dest: str | Path,
    *,
    manifest: str | Path | None = None,
) -> dict[str, Any]:
    """Verify an existing local mirror directory's manifest and SHA-384 digests."""
    dest_root = Path(dest).resolve()
    if not dest_root.is_dir():
        msg = f"Mirror directory does not exist: {dest}"
        raise MirrorCLIError("MIRROR_NOT_FOUND", msg)

    manifest_path = (
        Path(manifest).resolve()
        if manifest is not None
        else dest_root / DEFAULT_MANIFEST_FILENAME
    )
    expected_digests, declared_seal = _load_manifest_file(manifest_path, verify_seal=True)
    verified_count = _verify_source_files(dest_root, expected_digests)
    effective_seal = declared_seal or _build_manifest_doc(expected_digests)[1]

    return _make_receipt(
        status="ok",
        dry_run=True,
        source=str(manifest_path),
        destination=str(dest_root),
        synced_files=len(expected_digests),
        unchanged=tuple(sorted(expected_digests)),
        verified_count=verified_count,
        manifest_sha384=effective_seal,
    )


def format_mirror_report(receipt: Mapping[str, Any]) -> str:
    """Render a concise plain-English summary of a mirror pull or verify receipt."""
    status = str(receipt.get("status", "unknown")).upper()
    dry_run = bool(receipt.get("dry_run", False))
    mode = "DRY-RUN" if dry_run else "LIVE"
    lines = [
        f"Mirror CLI: {status} ({mode}, {receipt.get('schema_version', '')})",
        f"  Source:          {receipt.get('source', '')}",
        f"  Destination:     {receipt.get('destination', '')}",
        f"  Synced Files:    {receipt.get('synced_files', 0)}",
        f"  Verified Count:  {receipt.get('verified_count', 0)}",
        (
            f"  Changes:         added={len(receipt.get('added', ()))}, "
            f"updated={len(receipt.get('updated', ()))}, "
            f"unchanged={len(receipt.get('unchanged', ()))}, "
            f"removed={len(receipt.get('removed', ()))}"
        ),
    ]
    seal = receipt.get("manifest_sha384")
    if seal:
        lines.append(f"  Manifest SHA384: {seal}")
    err_code = receipt.get("error_code")
    if err_code:
        lines.append(f"  Error Code:      {err_code}")
    reason = receipt.get("reason")
    if reason:
        lines.append(f"  Reason:          {reason}")
    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> tuple[str, list[str]]:
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token in _SUBCOMMANDS:
            return token, [*raw[:idx], *raw[idx + 1 :]]
        break
    return "pull", raw


def _build_pull_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-mirror pull",
        description="Atomically mirror/pull pack artifacts from a local feed directory.",
    )
    parser.add_argument("source_pos", nargs="?", default=None, help="Source feed directory.")
    parser.add_argument("dest_pos", nargs="?", default=None, help="Destination mirror directory.")
    parser.add_argument("--source", default=None, help="Source feed directory.")
    parser.add_argument("--dest", default=None, help="Destination mirror directory.")
    parser.add_argument(
        "--manifest",
        default=None,
        help="Optional explicit source manifest JSON path.",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Remove stale files in destination not present in source feed.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify source integrity and compute sync plan without mutating destination.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON receipt.",
    )
    return parser


def _build_verify_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-mirror verify",
        description="Verify a local mirror directory's manifest and SHA-384 digests.",
    )
    parser.add_argument("dest_pos", nargs="?", default=None, help="Mirror directory to verify.")
    parser.add_argument("--dest", default=None, help="Mirror directory to verify.")
    parser.add_argument(
        "--manifest",
        default=None,
        help="Optional explicit manifest JSON path (defaults to <dest>/mirror-manifest.json).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic canonical JSON receipt.",
    )
    return parser


def _emit_receipt(receipt: Mapping[str, Any], *, as_json: bool, stream: Any) -> None:
    if as_json:
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True), file=stream)
    else:
        print(format_mirror_report(receipt), file=stream)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone atomic local mirror/pull CLI."""
    command, rest = _normalize_argv(argv)
    as_json = "--json" in rest

    try:
        if command == "verify":
            args = _build_verify_parser().parse_args(rest)
            dest = args.dest or args.dest_pos
            if not dest:
                raise MirrorCLIError("MISSING_ARGUMENT", "Mirror destination directory is required.")
            receipt = verify_local_mirror(dest, manifest=args.manifest)
        else:
            args = _build_pull_parser().parse_args(rest)
            source = args.source or args.source_pos
            dest = args.dest or args.dest_pos
            if not source or not dest:
                raise MirrorCLIError(
                    "MISSING_ARGUMENT",
                    "Both source and destination directories are required.",
                )
            receipt = pull_local_mirror(
                source,
                dest,
                manifest=args.manifest,
                prune=bool(args.prune),
                dry_run=bool(args.dry_run),
            )
    except MirrorCLIError as exc:
        err_receipt = _make_receipt(
            status="error",
            dry_run="--dry-run" in rest,
            source="",
            destination="",
            error_code=exc.error_code,
            reason=exc.reason,
        )
        _emit_receipt(err_receipt, as_json=as_json, stream=sys.stderr)
        return 1
    except OSError as exc:
        err_receipt = _make_receipt(
            status="error",
            dry_run="--dry-run" in rest,
            source="",
            destination="",
            error_code="IO_ERROR",
            reason=str(exc),
        )
        _emit_receipt(err_receipt, as_json=as_json, stream=sys.stderr)
        return 1

    _emit_receipt(receipt, as_json=bool(args.json), stream=sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
