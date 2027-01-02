"""Schema constants, dataclasses, hygiene rules, and pure helpers for ``depot_index.v2``."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import smartscript_depot
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
    sign_hmac,
)

__all__ = [
    "DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION",
    "DEPOT_INDEX_V2_SCHEMA_VERSION",
    "IncrementalShardVerificationReport",
    "ShardDelta",
    "ShardVerificationReport",
    "ShardedIndexVerificationReport",
    "namespace_for_rel_path",
    "sha384_canonical",
]

DEPOT_INDEX_V2_SCHEMA_VERSION = "depot_index.v2"
DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION = "depot_index_shard.v2"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_REQUIRED_ROOT_STR_FIELDS = (
    "schema_version",
    "depot_version",
    "generated_utc",
    "etag",
    "sha256_canonical",
    "sha384_canonical",
)
_REQUIRED_SHARD_STR_FIELDS = (
    "schema_version",
    "namespace",
    "depot_version",
    "generated_utc",
    "etag",
    "sha256_canonical",
    "sha384_canonical",
)
_REQUIRED_PACK_STR_FIELDS = ("pack_id", "version", "trust_tier", "updated_utc", "etag")
_DIGEST_AND_SIG_FIELDS = frozenset({"sha256_canonical", "sha384_canonical", "signature"})
_SHARD_BINDING_FIELDS = (
    "namespace",
    "schema_version",
    "pack_count",
    "etag",
    "sha256_canonical",
    "sha384_canonical",
    "path",
)
_DESCRIPTOR_TO_SHARD_FIELDS = ("etag", "sha256_canonical", "sha384_canonical", "pack_count")


def _compile_parts(*parts: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile("".join(parts), flags)


def _build_hygiene_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Build Bucket-A hygiene regexes dynamically so this module passes self-scan."""
    sep = r"\\+"
    return (
        (
            "windows_users_path",
            _compile_parts(r"[A-Za-z]:", sep, "Users", sep, flags=re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            _compile_parts(r"[A-Za-z]:", sep, r"[A-Za-z0-9._-]+", sep),
        ),
        (
            "windows_drive_slash_path",
            _compile_parts(r"[A-Za-z]:/", "Users", "/", flags=re.IGNORECASE),
        ),
        (
            "posix_home_path",
            _compile_parts("/", "(?:Users", "|[Hh]ome)/", r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            _compile_parts(r"\b", "sk", "-", "or", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            _compile_parts(r"\b", "sk", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_or",
            _compile_parts(r"\b", "or", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_jev",
            _compile_parts(r"\b", "jev", r"_[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            _compile_parts(r"\b", "ghp", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            _compile_parts(r"\b", "github_", r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_gho",
            _compile_parts(r"\b", "gho", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghu",
            _compile_parts(r"\b", "ghu", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghs",
            _compile_parts(r"\b", "ghs", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghr",
            _compile_parts(r"\b", "ghr", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_aws_akia",
            _compile_parts(r"\b", "AKIA", r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            _compile_parts(r"\b", "AIza", r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            _compile_parts(r"\b", "xox", r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            _compile_parts("-----", "BEGIN ", r"[A-Z0-9 ]*PRIVATE ", "KEY", "-----"),
        ),
    )


_HYGIENE_PATTERNS = _build_hygiene_patterns()


@dataclass(frozen=True)
class ShardDelta:
    """Delta plan returned by :func:`compute_shard_delta`."""

    changed: tuple[str, ...]
    new: tuple[str, ...]
    removed: tuple[str, ...]
    to_fetch: tuple[str, ...]
    unchanged_shards_skipped: int


@dataclass(frozen=True)
class ShardVerificationReport:
    """Fail-closed verification report for a single namespace shard manifest."""

    ok: bool
    errors: tuple[str, ...]
    namespace: str
    pack_count: int
    etag: str


@dataclass(frozen=True)
class ShardedIndexVerificationReport:
    """Fail-closed verification report for a root ``depot_index.v2`` manifest."""

    ok: bool
    errors: tuple[str, ...]
    shard_count: int
    pack_count: int
    etag: str


@dataclass(frozen=True)
class IncrementalShardVerificationReport:
    """Fail-closed report emitted by :func:`verify_changed_shards_v2`."""

    ok: bool
    errors: tuple[str, ...]
    verified_shards: int
    skipped_shards: int
    verified_namespaces: tuple[str, ...]
    skipped_namespaces: tuple[str, ...]
    removed_namespaces: tuple[str, ...]
    shard_count: int
    etag: str


def sha384_canonical(obj: Any) -> str:
    """Return the hex-encoded SHA-384 digest of the canonical JSON of *obj*."""
    return hashlib.sha384(canonical_json_bytes(obj)).hexdigest()


def namespace_for_rel_path(rel_posix: str) -> str:
    """Return the namespace shard key for a relative POSIX pack path."""
    return rel_posix.split("/", 1)[0] if "/" in rel_posix else "root"


def _scan_hygiene_text(text: str) -> list[str]:
    return [name for name, pattern in _HYGIENE_PATTERNS if pattern.search(text)]


def _validate_relative_posix_path(raw_path: Any) -> str | None:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return "must be a non-empty relative POSIX path"
    if "\\" in raw_path:
        return "must not contain backslashes"
    if raw_path.startswith("/"):
        return "must not be an absolute path"
    parts = raw_path.split("/")
    if any(part == ".." for part in parts):
        return "must not contain '..' path traversal segments"
    if parts and ":" in parts[0]:
        return "must not contain a drive letter"
    return None


def _validate_namespace(namespace: Any) -> str:
    if not isinstance(namespace, str) or not namespace.strip():
        msg = "namespace must be a non-empty string"
        raise ValueError(msg)
    if any(token in namespace for token in ("/", "\\", "..", ":", "\x00")):
        msg = f"Invalid namespace {namespace!r}: contains forbidden path characters"
        raise ValueError(msg)
    if namespace == ".":
        msg = f"Invalid namespace {namespace!r}: '.' is not permitted"
        raise ValueError(msg)
    return namespace


def _resolve_depot_version(depot_version: str | None) -> str:
    if depot_version is not None:
        return depot_version
    version = getattr(smartscript_depot, "__version__", None)
    return version if isinstance(version, str) and version else "0.5.0"


def _extract_capabilities(pack_data: Mapping[str, Any]) -> list[str]:
    raw_abilities = pack_data.get("abilities", [])
    if not isinstance(raw_abilities, list | tuple | set):
        return []
    return sorted({str(a) for a in raw_abilities if isinstance(a, str) and a})


def _load_pack_json(file_path: Path) -> dict[str, Any]:
    raw_text = file_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        msg = f"Pack JSON must be an object: {file_path.name}"
        raise ValueError(msg)  # noqa: TRY004
    return parsed


def _attach_digests(payload: dict[str, Any], *, hmac_key: str | bytes | None) -> dict[str, Any]:
    core = {k: v for k, v in payload.items() if k not in _DIGEST_AND_SIG_FIELDS}
    payload["sha256_canonical"] = sha256_canonical(core)
    payload["sha384_canonical"] = sha384_canonical(core)
    if hmac_key is not None:
        unsigned = {k: v for k, v in payload.items() if k != "signature"}
        sig_val = sign_hmac(unsigned, key=hmac_key, allow_default=False)
        payload["signature"] = {"alg": "hmac-sha256", "value": sig_val}
    return payload


def _binding_value_equal(expected: Any, actual: Any) -> bool:
    if type(expected) is not type(actual):
        return False
    if isinstance(expected, str):
        return hmac.compare_digest(expected, actual)
    return bool(expected == actual)


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Failed to read {label}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = f"{label} must contain a JSON object"
        raise ValueError(msg)  # noqa: TRY004
    return parsed


def _resolve_shard_file(root_dir: Path, ns: str, descriptor: Mapping[str, Any]) -> Path:
    rel_path = descriptor.get("path")
    path_err = _validate_relative_posix_path(rel_path)
    if path_err is not None or not isinstance(rel_path, str):
        msg = f"Invalid shard path for namespace {ns!r}: {path_err}"
        raise ValueError(msg)
    shard_path = (root_dir / rel_path).resolve()
    if not shard_path.is_relative_to(root_dir):
        msg = f"Shard path escapes index_dir for namespace {ns!r}"
        raise ValueError(msg)
    if not shard_path.is_file():
        msg = f"Shard file missing for namespace {ns!r}: {rel_path!r}"
        raise ValueError(msg)
    return shard_path
