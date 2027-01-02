"""Standalone deterministic v1 pack manifest to FIPS 205 PackEnvelopeV2 upgrader CLI.

Upgrades legacy v1 SmartScript pack manifests to ``PackEnvelopeV2`` format with
``SHA-384`` payload digests and UTC timestamps (``datetime.UTC``). Supports
``--dry-run`` unified diffs, atomic ``.bak`` backups, optional ``--output``
destination paths, idempotent already-v2 detection, plain-English summaries,
and deterministic ``--json`` output.

Note: Upgrading computes the deterministic ``SHA-384`` content digest and sets
``alg="slh-dsa-shake-256f"``; it does not forge a cryptographic signature.
``signature_b64`` is left empty until signed with a real FIPS 205 SLH-DSA key.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    SUPPORTED_DIGEST_ALGS,
    PackEnvelopeV2,
    compute_payload_digest,
)

MIGRATE_SCHEMA_VERSION = "depot.migrate.v1"

STATUS_MIGRATED = "migrated"
STATUS_DRY_RUN = "dry_run"
STATUS_ALREADY_V2 = "already_v2"

DEFAULT_MANIFEST_CANDIDATES: tuple[str, ...] = (
    "pack.json",
    "manifest.json",
    "smartscript.json",
    "envelope.json",
)

LEGACY_V1_SCHEMA_VERSIONS: frozenset[str] = frozenset(
    {"1", "1.0", "v1", "smartscript.v1", "depot.pack.v1"}
)
V2_SCHEMA_VERSIONS: frozenset[str] = frozenset(
    {PACK_ENVELOPE_SCHEMA_VERSION, "2", "v2", "smartscript.v2", "depot.pack.v2"}
)
_ENVELOPE_METADATA_KEYS: frozenset[str] = frozenset(
    {"pqc_envelope", "envelope", "signature", "signature_b64", "created_utc"}
)

__all__ = [
    "DEFAULT_MANIFEST_CANDIDATES",
    "LEGACY_V1_SCHEMA_VERSIONS",
    "MIGRATE_SCHEMA_VERSION",
    "STATUS_ALREADY_V2",
    "STATUS_DRY_RUN",
    "STATUS_MIGRATED",
    "V2_SCHEMA_VERSIONS",
    "MigrateError",
    "format_migration_report",
    "main",
    "migrate_manifest_file",
    "resolve_manifest_path",
    "upgrade_v1_manifest",
]


class MigrateError(RuntimeError):
    """Fail-closed migration error carrying a stable machine-readable code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Atomic write failed for {target}: {exc}"
        raise MigrateError("write_error", msg) from exc


def _backup_path_for(target: Path) -> Path:
    return target.with_name(f"{target.name}.bak")


def _normalize_timestamp_utc(timestamp_utc: str | None) -> str:
    if timestamp_utc is None:
        return datetime.now(UTC).isoformat().replace("+00:00", "Z")
    raw = timestamp_utc.strip()
    if not raw:
        msg = "Timestamp must not be empty."
        raise MigrateError("invalid_timestamp", msg)
    iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError as exc:
        msg = f"Invalid ISO-8601 UTC timestamp {timestamp_utc!r}: {exc}"
        raise MigrateError("invalid_timestamp", msg) from exc
    if parsed.tzinfo is None:
        msg = f"Timestamp {timestamp_utc!r} must include a timezone offset or trailing 'Z'."
        raise MigrateError("invalid_timestamp", msg)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json_bytes(data: Mapping[str, Any]) -> bytes:
    text = json.dumps(dict(data), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("utf-8")


def _unified_diff_text(
    original_text: str,
    upgraded_text: str,
    *,
    fromfile: str,
    tofile: str,
) -> str:
    diff_lines = difflib.unified_diff(
        original_text.splitlines(),
        upgraded_text.splitlines(),
        fromfile=fromfile,
        tofile=tofile,
        lineterm="",
    )
    return "\n".join(diff_lines)


def resolve_manifest_path(target: str | Path) -> Path:
    """Resolve a manifest JSON file path from a file or directory target."""
    path = Path(target)
    if not path.exists():
        msg = f"Manifest path not found: {path}"
        raise MigrateError("missing_file", msg)
    if path.is_file():
        return path
    if not path.is_dir():
        msg = f"Manifest target is neither a file nor a directory: {path}"
        raise MigrateError("invalid_target", msg)

    for candidate_name in DEFAULT_MANIFEST_CANDIDATES:
        candidate = path / candidate_name
        if candidate.is_file():
            return candidate

    json_files = sorted(
        entry for entry in path.iterdir() if entry.is_file() and entry.suffix.lower() == ".json"
    )
    if len(json_files) == 1:
        return json_files[0]
    if not json_files:
        msg = f"No pack manifest JSON file found in directory: {path}"
        raise MigrateError("missing_manifest", msg)
    names = ", ".join(p.name for p in json_files)
    msg = f"Multiple JSON files found in directory {path}; specify one explicitly: {names}"
    raise MigrateError("ambiguous_manifest", msg)


def _is_v2_envelope_mapping(data: Mapping[str, Any]) -> bool:
    schema_version = str(data.get("schema_version", "")).strip()
    if schema_version not in V2_SCHEMA_VERSIONS:
        return False
    alg = str(data.get("alg", "")).strip()
    digest_alg = str(data.get("digest_alg", "")).strip().lower()
    payload_digest = str(data.get("payload_digest", "")).strip()
    return bool(alg and digest_alg in SUPPORTED_DIGEST_ALGS and payload_digest)


def _is_already_v2(data: Mapping[str, Any]) -> bool:
    if _is_v2_envelope_mapping(data):
        return True
    for key in ("pqc_envelope", "envelope"):
        embedded = data.get(key)
        if isinstance(embedded, Mapping) and _is_v2_envelope_mapping(embedded):
            return True
    return False


def _validate_v1_schema(data: Mapping[str, Any]) -> None:
    if not data:
        msg = "Empty manifest JSON object is not a valid legacy v1 pack manifest."
        raise MigrateError("invalid_schema", msg)

    raw_version = data.get("schema_version")
    if raw_version is not None:
        version_str = str(raw_version).strip()
        if version_str not in LEGACY_V1_SCHEMA_VERSIONS:
            msg = (
                f"Unsupported manifest schema_version {version_str!r}; "
                f"expected one of {sorted(LEGACY_V1_SCHEMA_VERSIONS)}."
            )
            raise MigrateError("invalid_schema", msg)

    has_identity = any(
        isinstance(data.get(field), str) and str(data.get(field)).strip()
        for field in ("id", "name")
    )
    has_payload = isinstance(data.get("payload"), Mapping) or isinstance(
        data.get("manifest"), Mapping
    )
    has_legacy_sig = isinstance(data.get("alg"), str) and bool(
        data.get("signature") or data.get("signature_b64")
    )
    if not (has_identity or has_payload or has_legacy_sig):
        msg = (
            "Invalid v1 pack manifest schema: expected non-empty 'id' or 'name', "
            "a 'payload'/'manifest' object, or a legacy signature envelope."
        )
        raise MigrateError("invalid_schema", msg)

    steps = data.get("steps")
    if steps is not None and not isinstance(steps, list):
        msg = "Invalid v1 pack manifest schema: 'steps' must be a list when present."
        raise MigrateError("invalid_schema", msg)


def _extract_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    nested_payload = data.get("payload")
    if isinstance(nested_payload, Mapping):
        return dict(nested_payload)
    nested_manifest = data.get("manifest")
    if isinstance(nested_manifest, Mapping):
        return dict(nested_manifest)
    return {key: value for key, value in data.items() if key not in _ENVELOPE_METADATA_KEYS}


def _extract_migrated_from(data: Mapping[str, Any]) -> dict[str, str]:
    info: dict[str, str] = {}
    raw_version = data.get("schema_version")
    if raw_version is not None and str(raw_version).strip():
        info["schema_version"] = str(raw_version).strip()
    raw_alg = data.get("alg")
    if isinstance(raw_alg, str) and raw_alg.strip():
        info["legacy_alg"] = raw_alg.strip().lower()
    raw_digest = data.get("digest_alg")
    if isinstance(raw_digest, str) and raw_digest.strip():
        info["legacy_digest_alg"] = raw_digest.strip().lower()
    return info


def upgrade_v1_manifest(
    data: Mapping[str, Any],
    *,
    timestamp_utc: str | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Upgrade a validated legacy v1 manifest mapping to ``PackEnvelopeV2`` format."""
    _validate_v1_schema(data)
    ts = _normalize_timestamp_utc(timestamp_utc)
    payload = _extract_payload(data)
    payload_digest = compute_payload_digest(payload, digest_alg=DEFAULT_DIGEST_ALG)

    resolved_key_id = (
        key_id.strip()
        if isinstance(key_id, str) and key_id.strip()
        else str(data.get("key_id") or "").strip()
    )
    envelope = PackEnvelopeV2(
        schema_version=PACK_ENVELOPE_SCHEMA_VERSION,
        alg=DEFAULT_PQC_ALG,
        digest_alg=DEFAULT_DIGEST_ALG,
        payload_digest=payload_digest,
        key_id=resolved_key_id,
        signature_b64="",
        created_utc=ts,
    )

    upgraded: dict[str, Any] = envelope.to_dict()
    upgraded["payload"] = payload
    migrated_from = _extract_migrated_from(data)
    if migrated_from:
        upgraded["migrated_from"] = migrated_from
    return upgraded


def _load_json_object(path: Path) -> tuple[bytes, str, dict[str, Any]]:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        msg = f"Failed to read manifest {path}: {exc}"
        raise MigrateError("read_error", msg) from exc
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        msg = f"Manifest {path.name} is not valid UTF-8: {exc}"
        raise MigrateError("malformed_json", msg) from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        msg = f"Malformed JSON in {path.name}: {exc}"
        raise MigrateError("malformed_json", msg) from exc
    if not isinstance(parsed, dict):
        msg = f"Manifest {path.name} must contain a top-level JSON object."
        raise MigrateError("invalid_schema", msg)
    return raw_bytes, raw_text, parsed


def migrate_manifest_file(
    target: str | Path,
    *,
    output_path: str | Path | None = None,
    dry_run: bool = False,
    no_backup: bool = False,
    timestamp_utc: str | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Migrate a legacy v1 pack manifest file (or directory) to ``PackEnvelopeV2``."""
    source_path = resolve_manifest_path(target)
    raw_bytes, raw_text, data = _load_json_object(source_path)
    dest_path = Path(output_path) if output_path is not None else source_path

    if _is_already_v2(data):
        existing_digest = str(
            data.get("payload_digest")
            or (
                data.get("pqc_envelope", {}).get("payload_digest")
                if isinstance(data.get("pqc_envelope"), Mapping)
                else ""
            )
            or (
                data.get("envelope", {}).get("payload_digest")
                if isinstance(data.get("envelope"), Mapping)
                else ""
            )
        )
        return {
            "ok": True,
            "schema_version": MIGRATE_SCHEMA_VERSION,
            "status": STATUS_ALREADY_V2,
            "source_path": str(source_path),
            "output_path": str(dest_path),
            "backup_path": None,
            "dry_run": dry_run,
            "changed": False,
            "envelope_schema_version": PACK_ENVELOPE_SCHEMA_VERSION,
            "alg": str(data.get("alg") or DEFAULT_PQC_ALG),
            "digest_alg": str(data.get("digest_alg") or DEFAULT_DIGEST_ALG),
            "payload_digest": existing_digest,
            "created_utc": str(data.get("created_utc") or ""),
            "diff": "",
            "message": f"Manifest {source_path.name} is already in PackEnvelopeV2 format; no changes made.",
        }

    upgraded = upgrade_v1_manifest(data, timestamp_utc=timestamp_utc, key_id=key_id)
    upgraded_bytes = _canonical_json_bytes(upgraded)
    upgraded_text = upgraded_bytes.decode("utf-8")
    diff_text = _unified_diff_text(
        raw_text,
        upgraded_text,
        fromfile=str(source_path),
        tofile=str(dest_path),
    )

    if dry_run:
        return {
            "ok": True,
            "schema_version": MIGRATE_SCHEMA_VERSION,
            "status": STATUS_DRY_RUN,
            "source_path": str(source_path),
            "output_path": str(dest_path),
            "backup_path": None,
            "dry_run": True,
            "changed": True,
            "envelope_schema_version": upgraded["schema_version"],
            "alg": upgraded["alg"],
            "digest_alg": upgraded["digest_alg"],
            "payload_digest": upgraded["payload_digest"],
            "created_utc": upgraded["created_utc"],
            "diff": diff_text,
            "message": f"Dry run complete for {source_path.name}; no files modified.",
        }

    backup_path: Path | None = None
    if dest_path.exists() and not no_backup:
        backup_target = _backup_path_for(dest_path)
        original_dest_bytes = raw_bytes if dest_path == source_path else dest_path.read_bytes()
        _atomic_write_bytes(backup_target, original_dest_bytes)
        backup_path = backup_target

    _atomic_write_bytes(dest_path, upgraded_bytes)

    return {
        "ok": True,
        "schema_version": MIGRATE_SCHEMA_VERSION,
        "status": STATUS_MIGRATED,
        "source_path": str(source_path),
        "output_path": str(dest_path),
        "backup_path": str(backup_path) if backup_path is not None else None,
        "dry_run": False,
        "changed": True,
        "envelope_schema_version": upgraded["schema_version"],
        "alg": upgraded["alg"],
        "digest_alg": upgraded["digest_alg"],
        "payload_digest": upgraded["payload_digest"],
        "created_utc": upgraded["created_utc"],
        "diff": diff_text,
        "message": f"Upgraded {source_path.name} to PackEnvelopeV2 ({upgraded['alg']} / {upgraded['digest_alg']}).",
    }


def format_migration_report(result: Mapping[str, Any]) -> str:
    """Render a plain-English summary for a migration result."""
    lines: list[str] = [
        f"Smartscript-Depot Pack Migration ({result['schema_version']})",
        f"Status: {result['status']}",
        f"Source: {result['source_path']}",
        f"Output: {result['output_path']}",
        f"Algorithm: {result['alg']} ({result['digest_alg']})",
    ]
    if result.get("payload_digest"):
        lines.append(f"SHA-384 Digest: {result['payload_digest']}")
    if result.get("created_utc"):
        lines.append(f"Timestamp (UTC): {result['created_utc']}")
    if result.get("backup_path"):
        lines.append(f"Backup: {result['backup_path']}")
    lines.append(str(result.get("message", "")))
    diff_text = str(result.get("diff", ""))
    if result.get("dry_run") and diff_text:
        lines.append("")
        lines.append(diff_text)
    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "migrate":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-migrate",
        description="Deterministically upgrade a legacy v1 pack manifest to FIPS 205 PackEnvelopeV2.",
    )
    parser.add_argument(
        "target",
        help="Path to a legacy v1 pack manifest JSON file or a directory containing one.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional destination path for the upgraded PackEnvelopeV2 JSON file.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print a unified diff without modifying any file on disk.",
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Do not write a .bak backup before overwriting an existing destination file.",
    )
    parser.add_argument(
        "--timestamp-utc",
        default=None,
        help="Optional ISO-8601 UTC timestamp for deterministic reproducible output.",
    )
    parser.add_argument(
        "--key-id",
        default=None,
        help="Optional signer key_id to record in the upgraded PackEnvelopeV2.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON output.",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript v1 -> PackEnvelopeV2 migration CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        result = migrate_manifest_file(
            args.target,
            output_path=args.output,
            dry_run=bool(args.dry_run),
            no_backup=bool(args.no_backup),
            timestamp_utc=args.timestamp_utc,
            key_id=args.key_id,
        )
    except MigrateError as exc:
        return _emit_error(exc.error_code, str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_migration_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
