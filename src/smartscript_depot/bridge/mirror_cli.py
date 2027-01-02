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
import hmac
import json
import os
import secrets
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    is_valid_sha384_hex,
    resolve_confined_path,
    sha384_canonical_json,
    sha384_file,
    utc_now_iso,
    validate_safe_rel_path,
)

MIRROR_CLI_SCHEMA_VERSION = "depot.mirror_cli.v1"
MIRROR_MANIFEST_SCHEMA_VERSION = "depot.mirror_manifest.v1"
DEFAULT_MANIFEST_FILENAME = "mirror-manifest.json"
AUTO_DETECT_MANIFEST_NAMES: tuple[str, ...] = ("mirror-manifest.json", "feed-manifest.json")

_HASH_CHUNK_SIZE = 65536
_STAGE_PREFIX = ".mirror-stage-"
_BACKUP_PREFIX = ".mirror-backup-"
_SUBCOMMANDS = frozenset({"pull", "sync", "verify"})

__all__ = [
    "AUTO_DETECT_MANIFEST_NAMES", "DEFAULT_MANIFEST_FILENAME", "MIRROR_CLI_SCHEMA_VERSION",
    "MIRROR_MANIFEST_SCHEMA_VERSION", "MirrorCLIError", "compute_manifest_sha384",
    "format_mirror_report", "main", "pull_local_mirror", "verify_local_mirror",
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


def _validate_rel_path(raw_path: Any) -> str:
    try:
        return validate_safe_rel_path(raw_path)
    except (ValueError, TypeError) as exc:
        raise MirrorCLIError("PATH_TRAVERSAL", str(exc)) from exc


def _resolve_confined(root: Path, rel_posix: str) -> Path:
    try:
        return resolve_confined_path(root, rel_posix)
    except (ValueError, TypeError) as exc:
        raise MirrorCLIError("PATH_TRAVERSAL", str(exc)) from exc


def compute_manifest_sha384(manifest: Mapping[str, Any]) -> str:
    """Compute canonical SHA-384 seal for a mirror manifest excluding ``manifest_sha384``."""
    return sha384_canonical_json({k: v for k, v in manifest.items() if k != "manifest_sha384"})


def _build_manifest_doc(expected_digests: Mapping[str, str]) -> tuple[dict[str, Any], str]:
    sorted_files = dict(sorted(expected_digests.items()))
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
            raise MirrorCLIError("INVALID_MANIFEST", f"Manifest entry at index {idx} must be an object.")
        clean_path = _validate_rel_path(entry.get("path"))
        raw_sha = entry.get("sha384") or entry.get("file_sha384")
        if not is_valid_sha384_hex(raw_sha):
            raise MirrorCLIError("INVALID_MANIFEST", f"Invalid SHA-384 digest for {clean_path!r}.")
        if clean_path in digests:
            raise MirrorCLIError("INVALID_MANIFEST", f"Duplicate manifest entry for {clean_path!r}.")
        digests[clean_path] = str(raw_sha).lower()
    return digests


def _parse_files_mapping(raw_files: Mapping[Any, Any]) -> dict[str, str]:
    digests: dict[str, str] = {}
    for raw_path, raw_sha in raw_files.items():
        clean_path = _validate_rel_path(raw_path)
        if not is_valid_sha384_hex(raw_sha):
            raise MirrorCLIError("INVALID_MANIFEST", f"Invalid SHA-384 digest for {clean_path!r}.")
        digests[clean_path] = str(raw_sha).lower()
    return digests


def _load_manifest_file(manifest_path: Path, *, verify_seal: bool = True) -> tuple[dict[str, str], str | None]:
    if not manifest_path.is_file():
        raise MirrorCLIError("MANIFEST_NOT_FOUND", f"Manifest file not found: {manifest_path}")
    try:
        parsed = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MirrorCLIError("INVALID_MANIFEST", f"Failed to parse manifest JSON: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise MirrorCLIError("INVALID_MANIFEST", "Manifest JSON root must be an object.")

    declared_seal: str | None = None
    if (raw_seal := parsed.get("manifest_sha384")) is not None:
        if not is_valid_sha384_hex(raw_seal):
            raise MirrorCLIError("INVALID_MANIFEST", "Invalid manifest_sha384 seal format.")
        declared_seal = str(raw_seal).lower()
        if verify_seal and not hmac.compare_digest(compute_manifest_sha384(parsed), declared_seal):
            raise MirrorCLIError("MANIFEST_SEAL_MISMATCH", "Manifest SHA-384 seal does not match manifest contents.")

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


def _scan_directory_files(root: Path, *, exclude_names: frozenset[str] = frozenset()) -> dict[str, Path]:
    resolved_root = root.resolve()
    found: dict[str, Path] = {}
    for entry in resolved_root.rglob("*"):
        if entry.is_symlink():
            linked = entry.resolve(strict=False)
            if not linked.is_relative_to(resolved_root):
                raise MirrorCLIError("PATH_TRAVERSAL", f"Symlink escapes directory root: {entry.name}")
            if not linked.is_file():
                continue
        elif not entry.is_file():
            continue
        rel_posix = _validate_rel_path(entry.relative_to(resolved_root).as_posix())
        if rel_posix not in exclude_names and entry.name not in exclude_names:
            found[rel_posix] = entry
    return dict(sorted(found.items()))


def _resolve_source_expectations(source_root: Path, explicit_manifest: str | Path | None) -> tuple[dict[str, str], str | None]:
    manifest_path = (
        Path(explicit_manifest).resolve()
        if explicit_manifest is not None
        else next(((source_root / n).resolve() for n in AUTO_DETECT_MANIFEST_NAMES if (source_root / n).is_file()), None)
    )
    if manifest_path is not None:
        return _load_manifest_file(manifest_path, verify_seal=True)
    scanned = _scan_directory_files(source_root, exclude_names=frozenset(AUTO_DETECT_MANIFEST_NAMES))
    return {rel: sha384_file(path) for rel, path in scanned.items()}, None


def _verify_source_files(source_root: Path, expected_digests: Mapping[str, str]) -> int:
    for rel_posix, expected_sha384 in expected_digests.items():
        source_file = _resolve_confined(source_root, rel_posix)
        if not source_file.exists():
            raise MirrorCLIError("MISSING_SOURCE_FILE", f"Source file missing: {rel_posix}")
        if not source_file.is_file():
            raise MirrorCLIError("INVALID_SOURCE_FILE", f"Source path is not a regular file: {rel_posix}")
        try:
            actual_sha384 = sha384_file(source_file)
        except OSError as exc:
            raise MirrorCLIError("SOURCE_READ_ERROR", f"Failed to read source file {rel_posix}: {exc}") from exc
        if not hmac.compare_digest(actual_sha384, expected_sha384):
            raise MirrorCLIError("DIGEST_MISMATCH", f"Source SHA-384 mismatch for {rel_posix}.")
    return len(expected_digests)


def _compute_sync_diff(dest_root: Path, expected_digests: Mapping[str, str], *, prune: bool) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    existing = _scan_directory_files(dest_root, exclude_names=frozenset({DEFAULT_MANIFEST_FILENAME})) if dest_root.is_dir() else {}
    added, updated, unchanged = [], [], []
    for rel_posix, expected_sha384 in expected_digests.items():
        if (dest_file := existing.get(rel_posix)) is None:
            added.append(rel_posix)
            continue
        try:
            dest_sha384 = sha384_file(dest_file)
        except OSError:
            updated.append(rel_posix)
            continue
        (unchanged if hmac.compare_digest(dest_sha384, expected_sha384) else updated).append(rel_posix)
    removed = sorted(rel for rel in existing if rel not in expected_digests) if prune else []
    return tuple(added), tuple(updated), tuple(unchanged), tuple(removed)


def _copy_with_fsync(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as src_h, dst.open("wb") as dst_h:
        while chunk := src_h.read(_HASH_CHUNK_SIZE):
            dst_h.write(chunk)
        dst_h.flush()
        os.fsync(dst_h.fileno())


def _write_json_with_fsync(dst: Path, payload: Mapping[str, Any]) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    with dst.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())


def _stage_and_verify(plan: _SyncPlan, stage_dir: Path, *, prune: bool) -> int:
    if not prune and plan.dest_root.is_dir():
        for rel_posix, existing_file in _scan_directory_files(plan.dest_root, exclude_names=frozenset({DEFAULT_MANIFEST_FILENAME})).items():
            if rel_posix not in plan.expected_digests:
                _copy_with_fsync(existing_file, _resolve_confined(stage_dir, rel_posix))
    for rel_posix, expected_sha384 in plan.expected_digests.items():
        source_file, staged_file = _resolve_confined(plan.source_root, rel_posix), _resolve_confined(stage_dir, rel_posix)
        try:
            _copy_with_fsync(source_file, staged_file)
            staged_sha384 = sha384_file(staged_file)
        except OSError as exc:
            raise MirrorCLIError("STAGE_WRITE_ERROR", f"Failed to stage file {rel_posix}: {exc}") from exc
        if not hmac.compare_digest(staged_sha384, expected_sha384):
            raise MirrorCLIError("DIGEST_MISMATCH", f"Staged SHA-384 mismatch for {rel_posix}.")
    try:
        _write_json_with_fsync(stage_dir / DEFAULT_MANIFEST_FILENAME, plan.manifest)
    except OSError as exc:
        raise MirrorCLIError("STAGE_WRITE_ERROR", f"Failed to write staged manifest: {exc}") from exc
    return len(plan.expected_digests)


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
    shutil.rmtree(backup_dir, ignore_errors=True)


def _make_receipt(
    *, status: str, dry_run: bool, source: str, destination: str, synced_files: int = 0,
    added: Sequence[str] = (), updated: Sequence[str] = (), unchanged: Sequence[str] = (),
    removed: Sequence[str] = (), verified_count: int = 0, manifest_sha384: str = "",
    error_code: str | None = None, reason: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": MIRROR_CLI_SCHEMA_VERSION, "status": status, "dry_run": dry_run,
        "source": source, "destination": destination, "synced_files": synced_files,
        "added": list(added), "updated": list(updated), "unchanged": list(unchanged),
        "removed": list(removed), "verified_count": verified_count,
        "manifest_sha384": manifest_sha384, "error_code": error_code, "reason": reason,
        "executed_at": utc_now_iso(),
    }


def pull_local_mirror(
    source: str | Path, dest: str | Path, *, manifest: str | Path | None = None,
    prune: bool = False, dry_run: bool = False,
) -> dict[str, Any]:
    """Atomically mirror/pull pack artifacts from *source* into *dest*."""
    source_root, dest_root = Path(source).resolve(), Path(dest).resolve()
    if not source_root.is_dir():
        raise MirrorCLIError("SOURCE_NOT_FOUND", f"Source directory does not exist: {source}")
    if dest_root.exists() and not dest_root.is_dir():
        raise MirrorCLIError("INVALID_DESTINATION", f"Destination path exists and is not a directory: {dest}")

    expected_digests, _declared_seal = _resolve_source_expectations(source_root, manifest)
    verified_count = _verify_source_files(source_root, expected_digests)
    added, updated, unchanged, removed = _compute_sync_diff(dest_root, expected_digests, prune=prune)
    manifest_doc, manifest_seal = _build_manifest_doc(expected_digests)
    plan = _SyncPlan(source_root, dest_root, expected_digests, added, updated, unchanged, removed, manifest_doc, manifest_seal)

    if not dry_run:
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
        status="ok", dry_run=dry_run, source=str(source_root), destination=str(dest_root),
        synced_files=len(expected_digests), added=plan.added, updated=plan.updated,
        unchanged=plan.unchanged, removed=plan.removed, verified_count=verified_count,
        manifest_sha384=plan.manifest_sha384,
    )


def verify_local_mirror(dest: str | Path, *, manifest: str | Path | None = None) -> dict[str, Any]:
    """Verify an existing local mirror directory's manifest and SHA-384 digests."""
    dest_root = Path(dest).resolve()
    if not dest_root.is_dir():
        raise MirrorCLIError("MIRROR_NOT_FOUND", f"Mirror directory does not exist: {dest}")
    manifest_path = Path(manifest).resolve() if manifest is not None else dest_root / DEFAULT_MANIFEST_FILENAME
    expected_digests, declared_seal = _load_manifest_file(manifest_path, verify_seal=True)
    verified_count = _verify_source_files(dest_root, expected_digests)
    return _make_receipt(
        status="ok", dry_run=True, source=str(manifest_path), destination=str(dest_root),
        synced_files=len(expected_digests), unchanged=tuple(sorted(expected_digests)),
        verified_count=verified_count, manifest_sha384=declared_seal or _build_manifest_doc(expected_digests)[1],
    )


def format_mirror_report(receipt: Mapping[str, Any]) -> str:
    """Render a concise plain-English summary of a mirror pull or verify receipt."""
    mode = "DRY-RUN" if receipt.get("dry_run") else "LIVE"
    lines = [
        f"Mirror CLI: {str(receipt.get('status', 'unknown')).upper()} ({mode}, {receipt.get('schema_version', '')})",
        f"  Source:          {receipt.get('source', '')}",
        f"  Destination:     {receipt.get('destination', '')}",
        f"  Synced Files:    {receipt.get('synced_files', 0)}",
        f"  Verified Count:  {receipt.get('verified_count', 0)}",
        f"  Changes:         added={len(receipt.get('added', ()))}, updated={len(receipt.get('updated', ()))}, unchanged={len(receipt.get('unchanged', ()))}, removed={len(receipt.get('removed', ()))}",
    ]
    for key, label in (("manifest_sha384", "Manifest SHA384"), ("error_code", "Error Code"), ("reason", "Reason")):
        if val := receipt.get(key):
            lines.append(f"  {label + ':':<17}{val}")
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


def _build_parser(command: str) -> argparse.ArgumentParser:
    if command == "verify":
        p = argparse.ArgumentParser(prog="smartscript-depot-mirror verify", description="Verify a local mirror directory's manifest and SHA-384 digests.")
        p.add_argument("dest_pos", nargs="?", default=None, help="Mirror directory to verify.")
        p.add_argument("--dest", default=None, help="Mirror directory to verify.")
        p.add_argument("--manifest", default=None, help="Optional explicit manifest JSON path (defaults to <dest>/mirror-manifest.json).")
    else:
        p = argparse.ArgumentParser(prog="smartscript-depot-mirror pull", description="Atomically mirror/pull pack artifacts from a local feed directory.")
        p.add_argument("source_pos", nargs="?", default=None, help="Source feed directory.")
        p.add_argument("dest_pos", nargs="?", default=None, help="Destination mirror directory.")
        p.add_argument("--source", default=None, help="Source feed directory.")
        p.add_argument("--dest", default=None, help="Destination mirror directory.")
        p.add_argument("--manifest", default=None, help="Optional explicit source manifest JSON path.")
        p.add_argument("--prune", action="store_true", help="Remove stale files in destination not present in source feed.")
        p.add_argument("--dry-run", action="store_true", help="Verify source integrity and compute sync plan without mutating destination.")
    p.add_argument("--json", action="store_true", help="Emit deterministic canonical JSON receipt.")
    return p


def _emit_receipt(receipt: Mapping[str, Any], *, as_json: bool, stream: Any) -> None:
    print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True) if as_json else format_mirror_report(receipt), file=stream)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone atomic local mirror/pull CLI."""
    command, rest = _normalize_argv(argv)
    as_json = "--json" in rest
    try:
        args = _build_parser(command).parse_args(rest)
        if command == "verify":
            if not (dest := args.dest or args.dest_pos):
                raise MirrorCLIError("MISSING_ARGUMENT", "Mirror destination directory is required.")
            receipt = verify_local_mirror(dest, manifest=args.manifest)
        else:
            source, dest = args.source or args.source_pos, args.dest or args.dest_pos
            if not source or not dest:
                raise MirrorCLIError("MISSING_ARGUMENT", "Both source and destination directories are required.")
            receipt = pull_local_mirror(source, dest, manifest=args.manifest, prune=bool(args.prune), dry_run=bool(args.dry_run))
    except (MirrorCLIError, OSError) as exc:
        err_code = exc.error_code if isinstance(exc, MirrorCLIError) else "IO_ERROR"
        reason = exc.reason if isinstance(exc, MirrorCLIError) else str(exc)
        _emit_receipt(_make_receipt(status="error", dry_run="--dry-run" in rest, source="", destination="", error_code=err_code, reason=reason), as_json=as_json, stream=sys.stderr)
        return 1
    _emit_receipt(receipt, as_json=bool(args.json), stream=sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
