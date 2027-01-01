"""Deterministic canonical JSON serialization, SHA-256 hashing, and HMAC signing."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from typing import Any

__all__ = [
    "DEFAULT_HMAC_KEY",
    "HMAC_KEY_ENV_VAR",
    "canonical_json_bytes",
    "canonical_json_str",
    "canonicalize_and_verify_manifest",
    "resolve_hmac_key",
    "sha256_canonical",
    "sha384_canonical",
    "sign_hmac",
    "verify_hmac",
]

DEFAULT_HMAC_KEY = "smartscript-depot-default-key"
HMAC_KEY_ENV_VAR = "SMARTSCRIPT_DEPOT_HMAC_KEY"


def _normalize_container(val: Any, _seen: frozenset[int]) -> Any:
    """Normalize compound/container objects with cycle detection."""
    obj_id = id(val)
    if obj_id in _seen:
        return f"<cycle:{type(val).__name__}>"
    next_seen = _seen | {obj_id}
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        to_dict = getattr(val, "to_dict", None)
        if callable(to_dict):
            return _normalize_for_json(to_dict(), next_seen)
        return {
            f.name: _normalize_for_json(getattr(val, f.name), next_seen)
            for f in dataclasses.fields(val)
        }
    if isinstance(val, Mapping):
        return {str(k): _normalize_for_json(v, next_seen) for k, v in val.items()}
    if isinstance(val, set | frozenset):
        normalized = [_normalize_for_json(item, next_seen) for item in val]
        return sorted(
            normalized,
            key=lambda item: json.dumps(
                item,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ),
        )
    return [_normalize_for_json(v, next_seen) for v in val]


def _normalize_for_json(val: Any, _seen: frozenset[int] = frozenset()) -> Any:
    """Recursively normalize arbitrary Python objects into JSON-serializable structures."""
    result: Any
    if val is None or isinstance(val, bool | int | float | str):
        result = val
    elif isinstance(val, bytes | bytearray):
        result = {"__bytes_hex__": bytes(val).hex()}
    elif isinstance(val, os.PathLike):
        result = str(val)
    elif (dataclasses.is_dataclass(val) and not isinstance(val, type)) or isinstance(
        val, Mapping | set | frozenset | tuple | list
    ):
        result = _normalize_container(val, _seen)
    else:
        result = str(val)
    return result


def canonical_json_str(obj: Any) -> str:
    """Serialize *obj* to a deterministic canonical JSON string."""
    return json.dumps(
        _normalize_for_json(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 encoded canonical JSON bytes."""
    return canonical_json_str(obj).encode("utf-8")


def sha256_canonical(obj: Any) -> str:
    """Return the hex-encoded SHA-256 digest of the canonical JSON of *obj*."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha384_canonical(obj: Any) -> str:
    """Return the hex-encoded SHA-384 digest of the canonical JSON of *obj*."""
    return hashlib.sha384(canonical_json_bytes(obj)).hexdigest()


def canonicalize_and_verify_manifest(
    manifest: Any,
    *,
    target_version: str = "v2.1",
) -> tuple[str, dict[str, Any]]:
    """Verify, migrate, and canonicalize a pack manifest to *target_version*."""
    from smartscript_depot.packaging.schema_migration_verifier import (
        verify_schema_migration_compatibility,
    )

    receipt = verify_schema_migration_compatibility(manifest, target_version=target_version)
    if not receipt.compatible or receipt.migrated_manifest is None:
        msg = f"Manifest schema migration failed: {'; '.join(receipt.errors)}"
        raise ValueError(msg)
    return (receipt.canonical_digest, receipt.migrated_manifest)


def resolve_hmac_key(
    key: str | bytes | None = None,
    *,
    allow_default: bool = True,
) -> bytes:
    """Resolve an HMAC key to bytes, optionally falling back to env/default."""
    if key is None:
        if allow_default:
            return os.environ.get(HMAC_KEY_ENV_VAR, DEFAULT_HMAC_KEY).encode("utf-8")
        msg = "HMAC key must be non-empty"
        raise ValueError(msg)
    if isinstance(key, bytes):
        if not allow_default and (not key or not key.strip()):
            msg = "HMAC key must be non-empty"
            raise ValueError(msg)
        return key
    if isinstance(key, str):
        if not allow_default and not key.strip():
            msg = "HMAC key must be non-empty"
            raise ValueError(msg)
        return key.encode("utf-8")
    msg = "HMAC key must be str or bytes"
    raise ValueError(msg)


def sign_hmac(
    payload: Any,
    key: str | bytes | None = None,
    *,
    allow_default: bool = True,
) -> str:
    """Compute a hex-encoded HMAC-SHA256 signature for *payload*."""
    secret = resolve_hmac_key(key, allow_default=allow_default)
    message = payload if isinstance(payload, bytes) else canonical_json_bytes(payload)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_hmac(
    payload: Any,
    sig: str,
    key: str | bytes | None = None,
    *,
    allow_default: bool = True,
) -> bool:
    """Verify an HMAC-SHA256 signature in constant time."""
    if not isinstance(sig, str) or not sig:
        return False
    try:
        expected = sign_hmac(payload, key=key, allow_default=allow_default)
    except ValueError:
        return False
    return hmac.compare_digest(expected, sig)
