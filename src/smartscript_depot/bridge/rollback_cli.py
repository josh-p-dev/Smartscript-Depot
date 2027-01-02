"""Standalone pure-stdlib live pack version rollback CLI.

Backed by ``smartscript_depot.registry.pack_rollback_manager``, this operator
CLI provides deterministic inspection, SHA-384-sealed snapshot capture, and
fail-closed atomic lockfile rollback with optional dry-run verification:

  - ``list``: discover and verify ``depot.rollback.v1`` snapshots in a directory.
  - ``restore``: verify snapshot schema, SHA-384 digest, and pinned pack blobs
    before atomically swapping the active lockfile (or dry-run verify only).
  - ``capture``: seal and persist a new ``depot.rollback.v1`` snapshot from an
    active ``depot.lock.v1`` lockfile.

All operations fail closed with non-zero exit codes and structured error
receipts (when ``--json`` is requested) on malformed data, digest mismatches,
missing blobs, missing snapshot IDs, or path traversal attempts.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    SubparserSpec,
    emit_json_or_text,
    has_traversal_segments,
    run_cli_main,
    utc_now_iso,
)
from smartscript_depot.registry.pack_rollback_manager import (
    LOCKFILE_MALFORMED,
    ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
    SNAPSHOT_MALFORMED,
    RollbackSnapshot,
    capture_rollback_snapshot,
    execute_deterministic_rollback,
    persist_rollback_snapshot,
    recover_interrupted_upgrade,
    verify_rollback_snapshot,
)

ROLLBACK_CLI_SCHEMA_VERSION = "depot.rollback_cli.v1"

PATH_TRAVERSAL = "PATH_TRAVERSAL"
SNAPSHOT_NOT_FOUND = "SNAPSHOT_NOT_FOUND"
SNAPSHOT_DIR_NOT_FOUND = "SNAPSHOT_DIR_NOT_FOUND"
BLOB_STORE_NOT_FOUND = "BLOB_STORE_NOT_FOUND"
LOCKFILE_NOT_FOUND = "LOCKFILE_NOT_FOUND"
INVALID_ARGUMENTS = "INVALID_ARGUMENTS"

__all__ = [
    "PATH_TRAVERSAL",
    "ROLLBACK_CLI_SCHEMA_VERSION",
    "SNAPSHOT_NOT_FOUND",
    "capture_snapshot_command",
    "discover_snapshots",
    "format_capture_report",
    "format_list_report",
    "format_restore_report",
    "main",
    "restore_snapshot_command",
]


class _RollbackCliError(Exception):
    """Structured fail-closed CLI error."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _validate_safe_path(raw_path: str | Path, *, label: str) -> Path:
    if has_traversal_segments(str(raw_path)):
        raise _RollbackCliError(PATH_TRAVERSAL, f"Path traversal rejected for {label}: {raw_path}")
    return Path(raw_path)


def _read_snapshot_metadata(path: Path) -> tuple[str | None, str | None, list[str], str | None]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None, [], None
    if not isinstance(loaded, Mapping):
        return None, None, [], None

    def _clean(key: str, *, lower: bool = False) -> str | None:
        val = loaded.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower() if lower else val.strip()
        return None

    pinned = loaded.get("pinned_digests")
    pack_ids = sorted(str(k).strip() for k in pinned if str(k).strip()) if isinstance(pinned, Mapping) else []
    return _clean("snapshot_id"), _clean("created_at"), pack_ids, _clean("snapshot_digest", lower=True)


def _sort_snapshot_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with_ts = sorted(
        (i for i in entries if isinstance(i.get("created_at"), str) and i["created_at"]),
        key=lambda i: (str(i.get("snapshot_id") or ""), str(i["file_path"])),
    )
    with_ts.sort(key=lambda i: str(i["created_at"]), reverse=True)
    without_ts = sorted(
        (i for i in entries if not (isinstance(i.get("created_at"), str) and i["created_at"])),
        key=lambda i: (str(i.get("snapshot_id") or ""), str(i["file_path"])),
    )
    return [*with_ts, *without_ts]


def discover_snapshots(snapshots_dir: str | Path, *, blob_store: str | Path | None = None) -> dict[str, Any]:
    """Inspect and verify all ``*.json`` snapshots inside *snapshots_dir*."""
    target_dir = _validate_safe_path(snapshots_dir, label="snapshots_dir")
    if not target_dir.is_dir():
        raise _RollbackCliError(SNAPSHOT_DIR_NOT_FOUND, f"Snapshots directory does not exist: {snapshots_dir}")

    store_path: Path | None = None
    if blob_store is not None:
        store_path = _validate_safe_path(blob_store, label="blob_store")
        if not store_path.is_dir():
            raise _RollbackCliError(BLOB_STORE_NOT_FOUND, f"Blob store directory does not exist: {blob_store}")

    entries: list[dict[str, Any]] = []
    for candidate in sorted(target_dir.iterdir(), key=lambda p: p.name):
        if not candidate.is_file() or candidate.suffix != ".json":
            continue
        snap_id, created_at, pack_ids, digest = _read_snapshot_metadata(candidate)
        ok, err_code, reason, verified_ids = verify_rollback_snapshot(candidate, blob_store=store_path)
        entries.append({
            "snapshot_id": snap_id,
            "created_at": created_at,
            "pack_ids": list(verified_ids) if ok else pack_ids,
            "snapshot_digest": digest,
            "verified": bool(ok),
            "error_code": err_code,
            "reason": reason,
            "file_path": str(candidate),
        })

    ordered = _sort_snapshot_entries(entries)
    verified_count = sum(1 for item in ordered if item["verified"])
    return {
        "schema_version": ROLLBACK_CLI_SCHEMA_VERSION,
        "command": "list",
        "snapshot_schema_version": ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
        "checked_utc": utc_now_iso(),
        "ok": True,
        "snapshots_dir": str(target_dir),
        "blob_store": str(store_path) if store_path is not None else None,
        "total": len(ordered),
        "verified_count": verified_count,
        "failed_count": len(ordered) - verified_count,
        "snapshots": ordered,
    }


def _resolve_restore_target(*, snapshot: str | None, snapshots_dir: str | None, snapshot_id: str | None, latest: bool) -> Path:
    if snapshot is not None:
        if snapshots_dir is not None or snapshot_id is not None or latest:
            raise _RollbackCliError(INVALID_ARGUMENTS, "Cannot combine --snapshot with --snapshots-dir, --snapshot-id, or --latest.")
        target = _validate_safe_path(snapshot, label="snapshot")
        if not target.is_file():
            raise _RollbackCliError(SNAPSHOT_NOT_FOUND, f"Snapshot file does not exist: {snapshot}")
        return target
    if snapshots_dir is None:
        raise _RollbackCliError(INVALID_ARGUMENTS, "Specify --snapshot <file> or --snapshots-dir <dir> with --snapshot-id or --latest.")
    if bool(snapshot_id) == bool(latest):
        raise _RollbackCliError(INVALID_ARGUMENTS, "With --snapshots-dir, specify exactly one of --snapshot-id <id> or --latest.")

    snapshots = discover_snapshots(snapshots_dir)["snapshots"]
    if not snapshots:
        raise _RollbackCliError(SNAPSHOT_NOT_FOUND, f"No snapshot JSON files found in directory: {snapshots_dir}")
    if latest:
        return Path(str(snapshots[0]["file_path"]))

    wanted_id = (snapshot_id or "").strip()
    matches = [item for item in snapshots if item.get("snapshot_id") == wanted_id]
    if not matches:
        raise _RollbackCliError(SNAPSHOT_NOT_FOUND, f"Snapshot ID {wanted_id!r} not found in {snapshots_dir}")
    return Path(str(matches[0]["file_path"]))


def restore_snapshot_command(
    *,
    snapshot: str | None = None,
    snapshots_dir: str | None = None,
    snapshot_id: str | None = None,
    latest: bool = False,
    lockfile: str | Path,
    blob_store: str | Path,
    dry_run: bool = False,
    cleanup_temps: bool = True,
) -> tuple[dict[str, Any], int]:
    """Verify and optionally restore a target rollback snapshot."""
    target_snapshot = _resolve_restore_target(snapshot=snapshot, snapshots_dir=snapshots_dir, snapshot_id=snapshot_id, latest=latest)
    active_lockfile = _validate_safe_path(lockfile, label="lockfile")
    store_dir = _validate_safe_path(blob_store, label="blob_store")
    if not store_dir.is_dir():
        raise _RollbackCliError(BLOB_STORE_NOT_FOUND, f"Blob store directory does not exist: {blob_store}")

    snap_id_meta, created_at_meta, pack_ids_meta, digest_meta = _read_snapshot_metadata(target_snapshot)
    if dry_run:
        ok, err_code, reason, verified_ids = verify_rollback_snapshot(target_snapshot, blob_store=store_dir)
        return {
            "schema_version": ROLLBACK_CLI_SCHEMA_VERSION,
            "command": "restore",
            "checked_utc": utc_now_iso(),
            "ok": bool(ok),
            "dry_run": True,
            "rolled_back": False,
            "snapshot_id": snap_id_meta,
            "created_at": created_at_meta,
            "snapshot_digest": digest_meta,
            "snapshot_file": str(target_snapshot),
            "restored_lockfile_path": str(active_lockfile) if ok else None,
            "verified_pack_ids": list(verified_ids) if ok else [],
            "pack_ids": list(verified_ids) if ok else pack_ids_meta,
            "cleanup_temps": False,
            "error_code": err_code,
            "reason": reason,
        }, (0 if ok else 1)

    receipt = (
        recover_interrupted_upgrade(target_snapshot, active_lockfile, store_dir, cleanup_temp_files=True)
        if cleanup_temps
        else execute_deterministic_rollback(target_snapshot, active_lockfile, store_dir)
    )
    payload: dict[str, Any] = {
        "schema_version": ROLLBACK_CLI_SCHEMA_VERSION,
        "command": "restore",
        "checked_utc": utc_now_iso(),
        "ok": receipt.rolled_back,
        "dry_run": False,
        "cleanup_temps": bool(cleanup_temps),
        "snapshot_file": str(target_snapshot),
        "snapshot_digest": digest_meta,
        **receipt.to_dict(),
    }
    return payload, (0 if receipt.rolled_back else 1)


def capture_snapshot_command(
    *,
    lockfile: str | Path,
    output: str | Path | None = None,
    snapshots_dir: str | Path | None = None,
    snapshot_id: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Capture and atomically persist a SHA-384-sealed rollback snapshot."""
    if (output is None) == (snapshots_dir is None):
        raise _RollbackCliError(INVALID_ARGUMENTS, "Specify exactly one of --output <file> or --snapshots-dir <dir>.")
    lockfile_path = _validate_safe_path(lockfile, label="lockfile")
    if not lockfile_path.is_file():
        raise _RollbackCliError(LOCKFILE_NOT_FOUND, f"Lockfile does not exist: {lockfile}")

    try:
        snapshot: RollbackSnapshot = capture_rollback_snapshot(lockfile_path, snapshot_id=snapshot_id)
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        raise _RollbackCliError(LOCKFILE_MALFORMED, str(exc)) from exc

    if output is not None:
        dest_path = _validate_safe_path(output, label="output")
    else:
        out_dir = _validate_safe_path(str(snapshots_dir), label="snapshots_dir")
        dest_path = out_dir / f"{snapshot.snapshot_id.replace('/', '_').replace(chr(92), '_')}.rollback.json"

    persisted = persist_rollback_snapshot(snapshot, dest_path)
    return {
        "schema_version": ROLLBACK_CLI_SCHEMA_VERSION,
        "command": "capture",
        "snapshot_schema_version": snapshot.schema_version,
        "checked_utc": utc_now_iso(),
        "ok": True,
        "snapshot_id": snapshot.snapshot_id,
        "created_at": snapshot.created_at,
        "pack_ids": [pack_id for pack_id, _ in snapshot.pinned_digests],
        "snapshot_digest": snapshot.snapshot_digest,
        "file_path": str(persisted),
    }, 0


def format_list_report(result: Mapping[str, Any]) -> str:
    """Render a plain-English listing of discovered rollback snapshots."""
    lines = [f"Rollback Snapshots ({result['snapshot_schema_version']}): {result['verified_count']}/{result['total']} verified in {result['snapshots_dir']}"]
    snapshots = result.get("snapshots", [])
    if not snapshots:
        return "\n".join([*lines, "  (no snapshots found)"])
    for item in snapshots:
        status = "VERIFIED" if item["verified"] else f"FAILED ({item['error_code']})"
        packs = ", ".join(item.get("pack_ids") or ()) or "<none>"
        lines.append(f"  - [{status}] {item.get('snapshot_id') or '<unknown>'} | created={item.get('created_at') or '<unknown>'} | packs={packs}")
        lines.append(f"    digest={item.get('snapshot_digest') or '<none>'} | file={item['file_path']}")
    return "\n".join(lines)


def format_restore_report(result: Mapping[str, Any]) -> str:
    """Render a plain-English report for a rollback restore or dry-run."""
    prefix = "DRY-RUN" if result.get("dry_run") else "ROLLBACK"
    verdict = f"{prefix} {'VERIFIED' if result.get('ok') else 'FAILED'}" if result.get("dry_run") else f"{prefix} {'COMPLETE' if result.get('ok') else 'FAILED'}"
    lines = [f"{verdict}: snapshot={result.get('snapshot_id') or '<unknown>'}", f"  Snapshot File: {result.get('snapshot_file')}"]
    if result.get("restored_lockfile_path"):
        lines.append(f"  Lockfile:      {result['restored_lockfile_path']}")
    if result.get("verified_pack_ids"):
        lines.append(f"  Verified Packs:{', '.join(str(p) for p in result['verified_pack_ids'])}")
    for key, label in (("error_code", "  Error Code:    "), ("reason", "  Reason:        ")):
        if result.get(key):
            lines.append(f"{label}{result[key]}")
    return "\n".join(lines)


def format_capture_report(result: Mapping[str, Any]) -> str:
    """Render a plain-English summary for snapshot capture."""
    packs = ", ".join(str(p) for p in result.get("pack_ids") or ())
    return "\n".join([
        f"SNAPSHOT CAPTURED: {result['snapshot_id']}",
        f"  Created (UTC): {result['created_at']}",
        f"  Packs:         {packs}",
        f"  SHA-384:       {result['snapshot_digest']}",
        f"  File:          {result['file_path']}",
    ])


def _emit_rollback_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"schema_version": ROLLBACK_CLI_SCHEMA_VERSION, "checked_utc": utc_now_iso(), "ok": False, "error_code": error_code, "reason": message}
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def _resolve_list_dir(args: argparse.Namespace) -> str:
    if args.snapshots_dir_pos is not None and args.snapshots_dir_opt is not None:
        raise _RollbackCliError(INVALID_ARGUMENTS, "Provide either positional <snapshots_dir> or --snapshots-dir, not both.")
    chosen = args.snapshots_dir_opt if args.snapshots_dir_opt is not None else args.snapshots_dir_pos
    if chosen is None:
        raise _RollbackCliError(INVALID_ARGUMENTS, "A snapshots directory is required (<snapshots_dir> or --snapshots-dir).")
    return str(chosen)


def _handle_cli(args: argparse.Namespace) -> int:
    as_json = bool(args.json)
    try:
        if args.command == "list":
            result = discover_snapshots(_resolve_list_dir(args), blob_store=args.blob_store)
            emit_json_or_text(result, as_json=as_json, plain_formatter=format_list_report)
            return 0
        if args.command == "restore":
            result, exit_code = restore_snapshot_command(
                snapshot=args.snapshot, snapshots_dir=args.snapshots_dir, snapshot_id=args.snapshot_id,
                latest=bool(args.latest), lockfile=args.lockfile, blob_store=args.blob_store,
                dry_run=bool(args.dry_run), cleanup_temps=bool(args.cleanup_temps),
            )
            if exit_code == 0:
                emit_json_or_text(result, as_json=as_json, plain_formatter=format_restore_report)
            else:
                rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True) if as_json else format_restore_report(result)
                print(rendered, file=sys.stderr)
            return exit_code
        result, exit_code = capture_snapshot_command(
            lockfile=args.lockfile, output=args.output, snapshots_dir=args.snapshots_dir, snapshot_id=args.snapshot_id
        )
        emit_json_or_text(result, as_json=as_json, plain_formatter=format_capture_report)
        return exit_code
    except _RollbackCliError as exc:
        return _emit_rollback_error(exc.error_code, exc.message, as_json=as_json)
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        return _emit_rollback_error(SNAPSHOT_MALFORMED, str(exc), as_json=as_json)


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-rollback",
    description="Live pack version rollback snapshot inspection, capture, and restore CLI.",
    handler=_handle_cli,
    json_help="Emit deterministic JSON receipt.",
    subparsers=(
        SubparserSpec(
            name="list",
            help="List and verify rollback snapshots in a directory.",
            add_json=True,
            args=(
                (("snapshots_dir_pos",), {"nargs": "?", "default": None, "help": "Directory containing rollback snapshot JSON files."}),
                (("--snapshots-dir",), {"dest": "snapshots_dir_opt", "default": None, "help": "Directory containing rollback snapshot JSON files."}),
                (("--blob-store",), {"default": None, "help": "Optional blob store directory to verify pinned pack blobs."}),
            ),
        ),
        SubparserSpec(
            name="restore",
            help="Verify and atomically restore a rollback snapshot to the active lockfile.",
            add_json=True,
            args=(
                (("--snapshot",), {"default": None, "help": "Path to a specific rollback snapshot JSON file."}),
                (("--snapshots-dir",), {"default": None, "help": "Directory containing rollback snapshot JSON files."}),
                (("--snapshot-id",), {"default": None, "help": "Snapshot ID to select from --snapshots-dir."}),
                (("--latest",), {"action": "store_true", "help": "Select the newest snapshot from --snapshots-dir."}),
                (("--lockfile",), {"required": True, "help": "Path to the active depot.lock.v1 lockfile to restore."}),
                (("--blob-store",), {"required": True, "help": "Path to the pack blob store directory for SHA-384 verification."}),
                (("--dry-run",), {"action": "store_true", "help": "Verify snapshot and pack blobs without modifying the lockfile or temp files."}),
                (("--cleanup-temps",), {"action": "store_true", "default": True, "help": "Clean up stray .rollback-lock-*.tmp / .upgrade-lock-*.tmp files (default)."}),
                (("--no-cleanup-temps",), {"dest": "cleanup_temps", "action": "store_false", "help": "Do not clean up stray temporary lockfile files after rollback."}),
            ),
        ),
        SubparserSpec(
            name="capture",
            help="Capture and persist a SHA-384-sealed rollback snapshot from a lockfile.",
            add_json=True,
            args=(
                (("--lockfile",), {"required": True, "help": "Path to the source depot.lock.v1 lockfile."}),
                (("--output",), {"default": None, "help": "Destination path for the snapshot JSON file."}),
                (("--snapshots-dir",), {"default": None, "help": "Directory in which to store <snapshot_id>.rollback.json."}),
                (("--snapshot-id",), {"default": None, "help": "Optional explicit snapshot ID."}),
            ),
        ),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone live pack version rollback CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
