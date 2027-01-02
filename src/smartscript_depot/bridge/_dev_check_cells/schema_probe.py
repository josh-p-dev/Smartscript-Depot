"""Manifest schema validation and Bucket-A hygiene scanning probes."""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    find_envelope_sidecar,
    locate_manifest_in_dir,
    sha384_bytes,
    sha384_canonical_json,
)
from smartscript_depot.bridge._dev_check_cells._common import elapsed_ms, make_check
from smartscript_depot.bridge.scaffold_cli import scan_text_for_hygiene_violations
from smartscript_depot.core.dag import DagManifest, DagValidationError

_SKIP_DIR_NAMES: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache"})
_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".whl",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
    }
)
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
_VALID_SCHEMA_PREFIX = "smartscript."


def locate_manifest(target: Path) -> tuple[Path | None, Path, str | None]:
    """Return ``(manifest_path, pack_root, error_message)`` for *target*."""
    if not target.exists():
        return None, target, f"Target path does not exist: {target.name}"
    if target.is_file():
        return target, target.parent, None
    if not target.is_dir():
        return None, target, f"Target path is neither a file nor a directory: {target.name}"
    found = locate_manifest_in_dir(target)
    if found is not None:
        return found, target, None
    return None, target, f"No SmartScript JSON manifest found in directory '{target.name}'."


def _validate_manifest_fields(parsed: dict[str, Any]) -> tuple[list[str], DagManifest | None]:
    """Validate top-level manifest fields and construct a ``DagManifest`` when valid."""
    errors: list[str] = []

    schema_version = parsed.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip().startswith(
        _VALID_SCHEMA_PREFIX
    ):
        errors.append(f"schema_version must start with '{_VALID_SCHEMA_PREFIX}'")

    pack_id = parsed.get("id")
    if not isinstance(pack_id, str) or not pack_id.strip():
        errors.append("missing non-empty 'id'")

    pack_name = parsed.get("name")
    if not isinstance(pack_name, str) or not pack_name.strip():
        errors.append("missing non-empty 'name'")

    version = parsed.get("version")
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version.strip()):
        errors.append("'version' must be a valid semver string (e.g. 0.1.0)")

    steps = parsed.get("steps")
    if not isinstance(steps, list):
        errors.append("'steps' must be a JSON array")

    manifest_obj: DagManifest | None = None
    if not errors:
        try:
            manifest_obj = DagManifest.from_dict(parsed)
        except DagValidationError as exc:
            errors.append(str(exc))

    return errors, manifest_obj


def check_manifest_schema(
    manifest_path: Path | None,
    locate_error: str | None,
) -> tuple[dict[str, Any], bytes | None, dict[str, Any] | None, DagManifest | None]:
    """Validate manifest JSON syntax, required fields, semver, and ``DagManifest`` schema."""
    start_ns = time.perf_counter_ns()

    def _res(
        status: str,
        message: str,
        fix_hint: str,
        sha: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        return make_check(
            "manifest_schema",
            "Manifest Schema Validation",
            status,
            message,
            fix_hint,
            elapsed_ms(start_ns),
            sha,
            evidence,
        )

    if manifest_path is None:
        return (
            _res(
                "fail",
                locate_error or "Manifest file could not be located.",
                "Provide a pack directory containing a *.smartscript.json or manifest.json file.",
                "",
                {"manifest_found": False},
            ),
            None,
            None,
            None,
        )

    try:
        raw_bytes = manifest_path.read_bytes()
    except OSError as exc:
        return (
            _res(
                "fail",
                f"Could not read manifest '{manifest_path.name}': {exc}",
                "Ensure the manifest file exists and has read permissions.",
                "",
                {"manifest_found": True, "manifest_name": manifest_path.name},
            ),
            None,
            None,
            None,
        )

    raw_digest = sha384_bytes(raw_bytes)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return (
            _res(
                "fail",
                f"Invalid JSON in '{manifest_path.name}': {exc}",
                "Fix JSON syntax and ensure the manifest is UTF-8 encoded.",
                raw_digest,
                {"manifest_name": manifest_path.name, "json_valid": False},
            ),
            raw_bytes,
            None,
            None,
        )

    if not isinstance(parsed, dict):
        return (
            _res(
                "fail",
                "Manifest root must be a JSON object.",
                "Wrap the manifest fields in a top-level JSON object ({...}).",
                raw_digest,
                {"manifest_name": manifest_path.name, "json_valid": True},
            ),
            raw_bytes,
            None,
            None,
        )

    canonical_digest = sha384_canonical_json(parsed)
    errors, manifest_obj = _validate_manifest_fields(parsed)
    if errors or manifest_obj is None:
        schema_version = parsed.get("schema_version")
        return (
            _res(
                "fail",
                f"Manifest validation failed: {'; '.join(errors)}.",
                "Add valid schema_version ('smartscript.v2.1'), id, name, semver version, and steps list.",
                canonical_digest,
                {
                    "manifest_name": manifest_path.name,
                    "errors": errors,
                    "schema_version": str(schema_version) if schema_version is not None else "",
                },
            ),
            raw_bytes,
            parsed,
            None,
        )

    return (
        _res(
            "pass",
            (
                f"Manifest '{manifest_obj.id}' v{manifest_obj.version} "
                f"({manifest_obj.schema_version}, {len(manifest_obj.steps)} step(s)) is valid."
            ),
            "",
            canonical_digest,
            {
                "manifest_name": manifest_path.name,
                "id": manifest_obj.id,
                "version": manifest_obj.version,
                "schema_version": manifest_obj.schema_version,
                "step_count": len(manifest_obj.steps),
            },
        ),
        raw_bytes,
        parsed,
        manifest_obj,
    )


def iter_scannable_files(target: Path, pack_root: Path) -> list[Path]:
    """Return sorted text-scannable files belonging to *target* or *pack_root*."""
    if target.is_file():
        files = [target]
        sidecar = find_envelope_sidecar(target)
        if sidecar is not None:
            files.append(sidecar)
        return files
    if not pack_root.is_dir():
        return []

    collected: list[Path] = []
    for path in sorted(pack_root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in _BINARY_EXTENSIONS:
            continue
        collected.append(path)
    return collected


def check_bucket_a_hygiene(target: Path, pack_root: Path) -> dict[str, Any]:
    """Scan pack files for Bucket-A secret tokens and local host-path leaks."""
    start_ns = time.perf_counter_ns()
    files = iter_scannable_files(target, pack_root)
    if not files:
        return make_check(
            check_id="bucket_a_hygiene",
            title="Bucket-A Hygiene Scanning",
            status="fail",
            message="No pack files found to scan for hygiene violations.",
            fix_hint="Verify the pack path exists and contains readable manifest or source files.",
            elapsed=elapsed_ms(start_ns),
            sha384="",
            evidence={"files_scanned": 0, "violations": []},
        )

    violations: list[str] = []
    digest_hasher = hashlib.sha384()
    scanned_count = 0

    for file_path in files:
        try:
            rel_label = file_path.relative_to(pack_root).as_posix()
        except ValueError:
            rel_label = file_path.name
        try:
            raw_bytes = file_path.read_bytes()
            text = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned_count += 1
        digest_hasher.update(rel_label.encode("utf-8"))
        digest_hasher.update(b"\x00")
        digest_hasher.update(hashlib.sha384(raw_bytes).digest())
        violations.extend(scan_text_for_hygiene_violations(text, label=rel_label))

    scan_digest = digest_hasher.hexdigest()
    if violations:
        preview = "; ".join(violations[:3])
        extra = f" (+{len(violations) - 3} more)" if len(violations) > 3 else ""
        return make_check(
            check_id="bucket_a_hygiene",
            title="Bucket-A Hygiene Scanning",
            status="fail",
            message=f"Found {len(violations)} Bucket-A hygiene violation(s): {preview}{extra}.",
            fix_hint="Remove hardcoded local host paths and secret tokens from pack files before publishing.",
            elapsed=elapsed_ms(start_ns),
            sha384=scan_digest,
            evidence={
                "files_scanned": scanned_count,
                "violation_count": len(violations),
                "violations": violations,
            },
        )

    return make_check(
        check_id="bucket_a_hygiene",
        title="Bucket-A Hygiene Scanning",
        status="pass",
        message=f"Scanned {scanned_count} file(s) with 0 secret or host-path hygiene hits.",
        fix_hint="",
        elapsed=elapsed_ms(start_ns),
        sha384=scan_digest,
        evidence={"files_scanned": scanned_count, "violation_count": 0, "violations": []},
    )
