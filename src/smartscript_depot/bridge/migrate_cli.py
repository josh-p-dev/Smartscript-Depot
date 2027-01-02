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
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    atomic_write_bytes,
    emit_json_or_text,
    run_cli_main,
    utc_now_iso,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    SUPPORTED_DIGEST_ALGS,
    PackEnvelopeV2,
    compute_payload_digest,
)

MIGRATE_SCHEMA_VERSION = "depot.migrate.v1"
STATUS_MIGRATED, STATUS_DRY_RUN, STATUS_ALREADY_V2 = "migrated", "dry_run", "already_v2"
DEFAULT_MANIFEST_CANDIDATES: tuple[str, ...] = ("pack.json", "manifest.json", "smartscript.json", "envelope.json")
LEGACY_V1_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1", "1.0", "v1", "smartscript.v1", "depot.pack.v1"})
V2_SCHEMA_VERSIONS: frozenset[str] = frozenset({PACK_ENVELOPE_SCHEMA_VERSION, "2", "v2", "smartscript.v2", "depot.pack.v2"})
_ENVELOPE_METADATA_KEYS: frozenset[str] = frozenset({"pqc_envelope", "envelope", "signature", "signature_b64", "created_utc"})

__all__ = [
    "DEFAULT_MANIFEST_CANDIDATES", "LEGACY_V1_SCHEMA_VERSIONS", "MIGRATE_SCHEMA_VERSION",
    "STATUS_ALREADY_V2", "STATUS_DRY_RUN", "STATUS_MIGRATED", "V2_SCHEMA_VERSIONS",
    "MigrateError", "format_migration_report", "main", "migrate_manifest_file",
    "resolve_manifest_path", "upgrade_v1_manifest",
]


class MigrateError(RuntimeError):
    """Fail-closed migration error carrying a stable machine-readable code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _write_bytes(target: Path, data: bytes) -> None:
    try:
        atomic_write_bytes(target, data, fsync=True)
    except OSError as exc:
        msg = f"Atomic write failed for {target}: {exc}"
        raise MigrateError("write_error", msg) from exc


def _normalize_timestamp_utc(timestamp_utc: str | None) -> str:
    if timestamp_utc is None:
        return utc_now_iso()
    raw = timestamp_utc.strip()
    if not raw:
        raise MigrateError("invalid_timestamp", "Timestamp must not be empty.")
    try:
        parsed = datetime.fromisoformat(raw[:-1] + "+00:00" if raw.endswith("Z") else raw)
    except ValueError as exc:
        msg = f"Invalid ISO-8601 UTC timestamp {timestamp_utc!r}: {exc}"
        raise MigrateError("invalid_timestamp", msg) from exc
    if parsed.tzinfo is None:
        msg = f"Timestamp {timestamp_utc!r} must include a timezone offset or trailing 'Z'."
        raise MigrateError("invalid_timestamp", msg)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def resolve_manifest_path(target: str | Path) -> Path:
    """Resolve a manifest JSON file path from a file or directory target."""
    path = Path(target)
    if not path.exists():
        raise MigrateError("missing_file", f"Manifest path not found: {path}")
    if path.is_file():
        return path
    if not path.is_dir():
        raise MigrateError("invalid_target", f"Manifest target is neither a file nor a directory: {path}")
    for name in DEFAULT_MANIFEST_CANDIDATES:
        if (candidate := path / name).is_file():
            return candidate
    json_files = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() == ".json")
    if len(json_files) == 1:
        return json_files[0]
    if not json_files:
        raise MigrateError("missing_manifest", f"No pack manifest JSON file found in directory: {path}")
    names = ", ".join(p.name for p in json_files)
    raise MigrateError("ambiguous_manifest", f"Multiple JSON files found in directory {path}; specify one explicitly: {names}")


def _is_v2_envelope_mapping(data: Mapping[str, Any]) -> bool:
    return (
        str(data.get("schema_version", "")).strip() in V2_SCHEMA_VERSIONS
        and bool(str(data.get("alg", "")).strip())
        and str(data.get("digest_alg", "")).strip().lower() in SUPPORTED_DIGEST_ALGS
        and bool(str(data.get("payload_digest", "")).strip())
    )


def _is_already_v2(data: Mapping[str, Any]) -> bool:
    return _is_v2_envelope_mapping(data) or any(
        isinstance(e := data.get(k), Mapping) and _is_v2_envelope_mapping(e)
        for k in ("pqc_envelope", "envelope")
    )


def _validate_v1_schema(data: Mapping[str, Any]) -> None:
    if not data:
        raise MigrateError("invalid_schema", "Empty manifest JSON object is not a valid legacy v1 pack manifest.")
    if (raw_version := data.get("schema_version")) is not None and (vs := str(raw_version).strip()) not in LEGACY_V1_SCHEMA_VERSIONS:
        raise MigrateError("invalid_schema", f"Unsupported manifest schema_version {vs!r}; expected one of {sorted(LEGACY_V1_SCHEMA_VERSIONS)}.")
    has_identity = any(isinstance(data.get(f), str) and str(data.get(f)).strip() for f in ("id", "name"))
    has_payload = isinstance(data.get("payload"), Mapping) or isinstance(data.get("manifest"), Mapping)
    has_legacy_sig = isinstance(data.get("alg"), str) and bool(data.get("signature") or data.get("signature_b64"))
    if not (has_identity or has_payload or has_legacy_sig):
        raise MigrateError(
            "invalid_schema",
            "Invalid v1 pack manifest schema: expected non-empty 'id' or 'name', a 'payload'/'manifest' object, or a legacy signature envelope.",
        )
    if (steps := data.get("steps")) is not None and not isinstance(steps, list):
        raise MigrateError("invalid_schema", "Invalid v1 pack manifest schema: 'steps' must be a list when present.")


def _extract_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    for key in ("payload", "manifest"):
        if isinstance(nested := data.get(key), Mapping):
            return dict(nested)
    return {k: v for k, v in data.items() if k not in _ENVELOPE_METADATA_KEYS}


def _extract_migrated_from(data: Mapping[str, Any]) -> dict[str, str]:
    info: dict[str, str] = {}
    if (rv := data.get("schema_version")) is not None and str(rv).strip():
        info["schema_version"] = str(rv).strip()
    for src_key, dst_key in (("alg", "legacy_alg"), ("digest_alg", "legacy_digest_alg")):
        if isinstance(val := data.get(src_key), str) and val.strip():
            info[dst_key] = val.strip().lower()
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
    resolved_key_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else str(data.get("key_id") or "").strip()
    envelope = PackEnvelopeV2(
        schema_version=PACK_ENVELOPE_SCHEMA_VERSION,
        alg=DEFAULT_PQC_ALG,
        digest_alg=DEFAULT_DIGEST_ALG,
        payload_digest=compute_payload_digest(payload, digest_alg=DEFAULT_DIGEST_ALG),
        key_id=resolved_key_id,
        signature_b64="",
        created_utc=ts,
    )
    upgraded: dict[str, Any] = {**envelope.to_dict(), "payload": payload}
    if migrated_from := _extract_migrated_from(data):
        upgraded["migrated_from"] = migrated_from
    return upgraded


def _load_json_object(path: Path) -> tuple[bytes, str, dict[str, Any]]:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise MigrateError("read_error", f"Failed to read manifest {path}: {exc}") from exc
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise MigrateError("malformed_json", f"Manifest {path.name} is not valid UTF-8: {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise MigrateError("malformed_json", f"Malformed JSON in {path.name}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MigrateError("invalid_schema", f"Manifest {path.name} must contain a top-level JSON object.")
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

    def _result(status: str, *, changed: bool, backup: Path | None, env: Mapping[str, Any], diff: str, msg: str, is_dry: bool) -> dict[str, Any]:
        return {
            "ok": True,
            "schema_version": MIGRATE_SCHEMA_VERSION,
            "status": status,
            "source_path": str(source_path),
            "output_path": str(dest_path),
            "backup_path": str(backup) if backup is not None else None,
            "dry_run": is_dry,
            "changed": changed,
            "envelope_schema_version": env["schema_version"],
            "alg": env["alg"],
            "digest_alg": env["digest_alg"],
            "payload_digest": env["payload_digest"],
            "created_utc": env["created_utc"],
            "diff": diff,
            "message": msg,
        }

    if _is_already_v2(data):
        existing_digest = str(
            data.get("payload_digest")
            or (data["pqc_envelope"].get("payload_digest") if isinstance(data.get("pqc_envelope"), Mapping) else "")
            or (data["envelope"].get("payload_digest") if isinstance(data.get("envelope"), Mapping) else "")
        )
        return _result(
            STATUS_ALREADY_V2, changed=False, backup=None, diff="", is_dry=dry_run,
            env={
                "schema_version": PACK_ENVELOPE_SCHEMA_VERSION,
                "alg": str(data.get("alg") or DEFAULT_PQC_ALG),
                "digest_alg": str(data.get("digest_alg") or DEFAULT_DIGEST_ALG),
                "payload_digest": existing_digest,
                "created_utc": str(data.get("created_utc") or ""),
            },
            msg=f"Manifest {source_path.name} is already in PackEnvelopeV2 format; no changes made.",
        )

    upgraded = upgrade_v1_manifest(data, timestamp_utc=timestamp_utc, key_id=key_id)
    upgraded_text = json.dumps(upgraded, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    upgraded_bytes = upgraded_text.encode("utf-8")
    diff_text = "\n".join(difflib.unified_diff(raw_text.splitlines(), upgraded_text.splitlines(), fromfile=str(source_path), tofile=str(dest_path), lineterm=""))
    if dry_run:
        return _result(
            STATUS_DRY_RUN, changed=True, backup=None, env=upgraded, diff=diff_text, is_dry=True,
            msg=f"Dry run complete for {source_path.name}; no files modified.",
        )

    backup_path: Path | None = None
    if dest_path.exists() and not no_backup:
        backup_path = dest_path.with_name(f"{dest_path.name}.bak")
        _write_bytes(backup_path, raw_bytes if dest_path == source_path else dest_path.read_bytes())
    _write_bytes(dest_path, upgraded_bytes)
    return _result(
        STATUS_MIGRATED, changed=True, backup=backup_path, env=upgraded, diff=diff_text, is_dry=False,
        msg=f"Upgraded {source_path.name} to PackEnvelopeV2 ({upgraded['alg']} / {upgraded['digest_alg']}).",
    )


def format_migration_report(result: Mapping[str, Any]) -> str:
    """Render a plain-English summary for a migration result."""
    lines = [
        f"Smartscript-Depot Pack Migration ({result['schema_version']})",
        f"Status: {result['status']}",
        f"Source: {result['source_path']}",
        f"Output: {result['output_path']}",
        f"Algorithm: {result['alg']} ({result['digest_alg']})",
    ]
    for key, label in (("payload_digest", "SHA-384 Digest"), ("created_utc", "Timestamp (UTC)"), ("backup_path", "Backup")):
        if result.get(key):
            lines.append(f"{label}: {result[key]}")
    lines.append(str(result.get("message", "")))
    if result.get("dry_run") and (diff_text := str(result.get("diff", ""))):
        lines.extend(("", diff_text))
    return "\n".join(lines)


def _handle_migrate(args: argparse.Namespace) -> int:
    result = migrate_manifest_file(
        args.target, output_path=args.output, dry_run=bool(args.dry_run),
        no_backup=bool(args.no_backup), timestamp_utc=args.timestamp_utc, key_id=args.key_id,
    )
    emit_json_or_text(result, as_json=bool(args.json), plain_formatter=format_migration_report)
    return 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-migrate",
    description="Deterministically upgrade a legacy v1 pack manifest to FIPS 205 PackEnvelopeV2.",
    handler=_handle_migrate,
    subcommand="migrate",
    add_json=True,
    error_types=(MigrateError,),
    args=(
        (("target",), {"help": "Path to a legacy v1 pack manifest JSON file or a directory containing one."}),
        (("-o", "--output"), {"default": None, "help": "Optional destination path for the upgraded PackEnvelopeV2 JSON file."}),
        (("--dry-run",), {"action": "store_true", "help": "Print a unified diff without modifying any file on disk."}),
        (("--no-backup",), {"action": "store_true", "help": "Do not write a .bak backup before overwriting an existing destination file."}),
        (("--timestamp-utc",), {"default": None, "help": "Optional ISO-8601 UTC timestamp for deterministic reproducible output."}),
        (("--key-id",), {"default": None, "help": "Optional signer key_id to record in the upgraded PackEnvelopeV2."}),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript v1 -> PackEnvelopeV2 migration CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
