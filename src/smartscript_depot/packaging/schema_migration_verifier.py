"""Deterministic pack manifest schema migration and compatibility verifier.

Pure Python 3.11+ stdlib only. Supports deterministic, lossless, idempotent
forward migrations across ``v1 -> v2 -> v2.1`` with canonical SHA-384 digests.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "LATEST_SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "SchemaMigrationReceipt",
    "migrate_pack_manifest",
    "verify_schema_migration_compatibility",
]

SUPPORTED_SCHEMA_VERSIONS: tuple[str, ...] = ("v1", "v2", "v2.1")
LATEST_SCHEMA_VERSION: str = "v2.1"

_CANONICAL_SEPARATORS = (",", ":")


def _canonical_json(payload: Any) -> str:
    """Serialize *payload* to deterministic canonical JSON, rejecting NaN/Infinity."""
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=_CANONICAL_SEPARATORS,
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        msg = f"Manifest contains non-JSON-serializable or non-finite values: {exc}"
        raise ValueError(msg) from exc


def _sha384_hex(payload: Any) -> str:
    """Return the lowercase SHA-384 hex digest of the canonical JSON of *payload*."""
    return hashlib.sha384(_canonical_json(payload).encode("utf-8")).hexdigest()


def _freeze_value(value: Any) -> Any:
    """Deep-copy JSON-compatible structures while rejecting non-finite floats."""
    if isinstance(value, float):
        if not math.isfinite(value):
            msg = f"Non-finite float value is not permitted: {value!r}"
            raise ValueError(msg)
        return value
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, Mapping):
        return {str(k): _freeze_value(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_freeze_value(item) for item in value]
    msg = f"Unsupported non-JSON-compatible value of type {type(value).__name__}"
    raise ValueError(msg)


def _validate_manifest_root(manifest: Any, target_version: Any) -> tuple[str, str, int, int]:
    """Validate manifest root type, schema versions, and migration direction."""
    if not isinstance(manifest, Mapping):
        msg = "Manifest must be a mapping."
        raise ValueError(msg)  # noqa: TRY004
    if not isinstance(target_version, str) or target_version not in SUPPORTED_SCHEMA_VERSIONS:
        msg = f"Unsupported target_version: {target_version!r}. Expected one of {SUPPORTED_SCHEMA_VERSIONS}."
        raise ValueError(msg)

    src_version = manifest.get("schema_version")
    if not isinstance(src_version, str) or not src_version.strip():
        msg = "Manifest field 'schema_version' must be a non-empty string."
        raise ValueError(msg)
    if src_version not in SUPPORTED_SCHEMA_VERSIONS:
        msg = f"Unsupported source schema_version: {src_version!r}. Expected one of {SUPPORTED_SCHEMA_VERSIONS}."
        raise ValueError(msg)

    src_idx = SUPPORTED_SCHEMA_VERSIONS.index(src_version)
    target_idx = SUPPORTED_SCHEMA_VERSIONS.index(target_version)
    if src_idx > target_idx:
        msg = f"Schema downgrade from {src_version!r} to {target_version!r} is not supported."
        raise ValueError(msg)

    return src_version, target_version, src_idx, target_idx


def _validate_manifest_fields(manifest: Mapping[str, Any]) -> None:
    """Validate required identity, steps, capabilities, and metadata fields."""
    name = manifest.get("name")
    pack_id = manifest.get("id")
    has_name = isinstance(name, str) and bool(name.strip())
    has_id = isinstance(pack_id, str) and bool(pack_id.strip())
    if not (has_name or has_id):
        msg = "Manifest must include a non-empty string 'name' or 'id' field."
        raise ValueError(msg)

    steps = manifest.get("steps")
    if not isinstance(steps, list | tuple):
        msg = "Manifest field 'steps' must be a list or tuple."
        raise ValueError(msg)  # noqa: TRY004

    if (
        "capabilities" in manifest
        and manifest["capabilities"] is not None
        and not isinstance(manifest["capabilities"], list | tuple)
    ):
        msg = "Manifest field 'capabilities' must be a list or tuple when present."
        raise ValueError(msg)

    if (
        "metadata" in manifest
        and manifest["metadata"] is not None
        and not isinstance(manifest["metadata"], Mapping)
    ):
        msg = "Manifest field 'metadata' must be a mapping when present."
        raise ValueError(msg)


def _step_v1_to_v2(manifest: dict[str, Any]) -> dict[str, Any]:
    """Losslessly migrate a manifest from schema ``v1`` to ``v2``."""
    migrated = dict(manifest)
    migrated["schema_version"] = "v2"
    migrated["steps"] = list(migrated["steps"])
    if migrated.get("capabilities") is None:
        migrated["capabilities"] = []
    else:
        migrated["capabilities"] = list(migrated["capabilities"])
    return migrated


def _step_v2_to_v2_1(manifest: dict[str, Any]) -> dict[str, Any]:
    """Losslessly migrate a manifest from schema ``v2`` to ``v2.1``."""
    migrated = dict(manifest)
    migrated["schema_version"] = "v2.1"
    if migrated.get("metadata") is None:
        migrated["metadata"] = {}
    else:
        migrated["metadata"] = dict(migrated["metadata"])
    if migrated.get("capabilities") is None:
        migrated["capabilities"] = []
    else:
        migrated["capabilities"] = list(migrated["capabilities"])
    return migrated


@dataclass(frozen=True)
class SchemaMigrationReceipt:
    """Immutable receipt describing the result of a schema migration verification."""

    source_version: str
    target_version: str
    compatible: bool
    idempotent: bool
    canonical_digest: str
    migrated_digest: str
    migration_path: tuple[str, ...]
    preserved_fields: tuple[str, ...]
    errors: tuple[str, ...]
    migrated_manifest: dict[str, Any] | None
    verified_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this receipt to a plain JSON-compatible dictionary."""
        return {
            "source_version": self.source_version,
            "target_version": self.target_version,
            "compatible": self.compatible,
            "idempotent": self.idempotent,
            "canonical_digest": self.canonical_digest,
            "migrated_digest": self.migrated_digest,
            "migration_path": list(self.migration_path),
            "preserved_fields": list(self.preserved_fields),
            "errors": list(self.errors),
            "migrated_manifest": (
                dict(self.migrated_manifest) if self.migrated_manifest is not None else None
            ),
            "verified_at_utc": self.verified_at_utc,
        }


def migrate_pack_manifest(
    manifest: Mapping[str, Any],
    *,
    target_version: str = LATEST_SCHEMA_VERSION,
) -> dict[str, Any]:
    """Migrate a pack manifest forward to *target_version* deterministically.

    Raises ``ValueError`` on malformed input, unsupported versions, downgrades,
    or non-JSON-serializable/non-finite values.
    """
    _, resolved_target, src_idx, target_idx = _validate_manifest_root(manifest, target_version)
    _validate_manifest_fields(manifest)

    current: dict[str, Any] = _freeze_value(manifest)
    # Validate canonical serialization before applying migration steps.
    _canonical_json(current)

    for step_idx in range(src_idx, target_idx):
        pair = (SUPPORTED_SCHEMA_VERSIONS[step_idx], SUPPORTED_SCHEMA_VERSIONS[step_idx + 1])
        if pair == ("v1", "v2"):
            current = _step_v1_to_v2(current)
        elif pair == ("v2", "v2.1"):
            current = _step_v2_to_v2_1(current)

    current["schema_version"] = resolved_target
    _canonical_json(current)
    return current


def _verify_preserved_fields(
    original: dict[str, Any],
    migrated: dict[str, Any],
) -> tuple[tuple[str, ...], list[str]]:
    """Verify lossless preservation of all non-schema_version fields."""
    preserved: list[str] = []
    errors: list[str] = []
    standard_optional = {"capabilities", "metadata"}

    for key, original_value in original.items():
        if key == "schema_version":
            continue
        if key in standard_optional and original_value is None:
            continue
        if key not in migrated:
            errors.append(f"Field {key!r} was dropped during migration.")
            continue
        if _canonical_json(original_value) != _canonical_json(migrated[key]):
            errors.append(f"Field {key!r} was modified during migration.")
            continue
        preserved.append(key)

    return tuple(sorted(preserved)), errors


def verify_schema_migration_compatibility(
    manifest: Any,
    *,
    target_version: str = LATEST_SCHEMA_VERSION,
) -> SchemaMigrationReceipt:
    """Verify forward schema migration compatibility and idempotence.

    Never raises on malformed manifests; returns a ``SchemaMigrationReceipt``
    with ``compatible=False`` and diagnostic ``errors`` instead.
    """
    verified_at = datetime.now(UTC).isoformat()
    raw_source = ""
    if isinstance(manifest, Mapping) and isinstance(manifest.get("schema_version"), str):
        raw_source = manifest["schema_version"]
    raw_target = target_version if isinstance(target_version, str) else str(target_version)

    try:
        src_version, resolved_target, src_idx, target_idx = _validate_manifest_root(
            manifest,
            target_version,
        )
        migration_path = SUPPORTED_SCHEMA_VERSIONS[src_idx : target_idx + 1]
        original_frozen: dict[str, Any] = _freeze_value(manifest)

        migrated_once = migrate_pack_manifest(manifest, target_version=resolved_target)
        migrated_twice = migrate_pack_manifest(migrated_once, target_version=resolved_target)

        digest_once = _sha384_hex(migrated_once)
        digest_twice = _sha384_hex(migrated_twice)
        idempotent = digest_once == digest_twice

        preserved_fields, errors = _verify_preserved_fields(original_frozen, migrated_once)
        if not idempotent:
            errors.append(
                "Migration is not idempotent: canonical SHA-384 digest changed on second pass."
            )

        compatible = idempotent and not errors
        return SchemaMigrationReceipt(
            source_version=src_version,
            target_version=resolved_target,
            compatible=compatible,
            idempotent=idempotent,
            canonical_digest=digest_once if compatible else "",
            migrated_digest=digest_once if compatible else "",
            migration_path=migration_path,
            preserved_fields=preserved_fields,
            errors=tuple(errors),
            migrated_manifest=migrated_once if compatible else None,
            verified_at_utc=verified_at,
        )
    except (ValueError, TypeError) as exc:
        return SchemaMigrationReceipt(
            source_version=raw_source,
            target_version=raw_target,
            compatible=False,
            idempotent=False,
            canonical_digest="",
            migrated_digest="",
            migration_path=(),
            preserved_fields=(),
            errors=(str(exc),),
            migrated_manifest=None,
            verified_at_utc=verified_at,
        )
