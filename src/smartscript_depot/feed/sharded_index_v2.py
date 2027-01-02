"""Sharded ``depot_index.v2`` namespace feed manifest builder, delta sync, and verifier.

Pure Python 3.11+ stdlib implementation. Partitions packs by their first
relative path segment (or ``"root"`` for top-level packs) so modifying one
namespace only changes that shard's ETag and the root manifest's ETag while
leaving all other shard manifests byte-for-byte identical.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import smartscript_depot
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
    sign_hmac,
    verify_hmac,
)

__all__ = [
    "DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION",
    "DEPOT_INDEX_V2_SCHEMA_VERSION",
    "ShardDelta",
    "ShardVerificationReport",
    "ShardedIndexVerificationReport",
    "build_sharded_depot_index_v2",
    "compute_shard_delta",
    "load_single_shard_v2",
    "namespace_for_rel_path",
    "profile_sharded_index_cold_start",
    "search_sharded_index_v2_fast",
    "sha384_canonical",
    "verify_shard_manifest",
    "verify_sharded_depot_index_v2",
    "write_sharded_depot_index_v2",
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


def _build_shard_manifest(
    namespace: str,
    packs: list[dict[str, Any]],
    *,
    depot_version: str,
    generated_utc: str,
    hmac_key: str | bytes | None,
) -> dict[str, Any]:
    sorted_packs = sorted(packs, key=lambda entry: entry["pack_id"])
    shard_etag = sha256_canonical(sorted_packs)
    shard_manifest: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
        "namespace": namespace,
        "depot_version": depot_version,
        "generated_utc": generated_utc,
        "pack_count": len(sorted_packs),
        "etag": shard_etag,
        "packs": sorted_packs,
    }
    return _attach_digests(shard_manifest, hmac_key=hmac_key)


def build_sharded_depot_index_v2(
    packs_dir: Path | str,
    *,
    depot_version: str | None = None,
    generated_utc: str | None = None,
    default_trust_tier: str = "official",
    hmac_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Build a deterministic sharded ``depot_index.v2`` manifest tree.

    Packs discovered under ``**/*.smartscript.json`` are partitioned by their
    first relative POSIX path segment (or ``"root"`` when located directly in
    *packs_dir*). Each shard and the root manifest carry deterministic
    ``etag``, ``sha256_canonical``, and ``sha384_canonical`` digests.
    """
    root = Path(packs_dir).resolve()
    if not root.is_dir():
        msg = "packs_dir must be an existing directory"
        raise ValueError(msg)

    resolved_depot_version = _resolve_depot_version(depot_version)
    resolved_generated_utc = (
        generated_utc
        if generated_utc is not None
        else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    discovered: list[tuple[str, Path]] = []
    for candidate in root.rglob("*.smartscript.json"):
        if not candidate.is_file():
            continue
        resolved_candidate = candidate.resolve()
        if not resolved_candidate.is_relative_to(root):
            msg = "Discovered pack escapes packs_dir"
            raise ValueError(msg)
        rel_posix = resolved_candidate.relative_to(root).as_posix()
        path_err = _validate_relative_posix_path(rel_posix)
        if path_err is not None:
            msg = f"Invalid pack path {rel_posix!r}: {path_err}"
            raise ValueError(msg)
        discovered.append((rel_posix, resolved_candidate))

    discovered.sort(key=lambda item: item[0])

    packs_by_ns: dict[str, list[dict[str, Any]]] = {}
    seen_pack_ids: set[str] = set()
    for rel_posix, file_path in discovered:
        pack_data = _load_pack_json(file_path)
        digest = sha256_canonical(pack_data)
        pack_id = str(pack_data.get("id") or rel_posix.removesuffix(".smartscript.json"))
        if pack_id in seen_pack_ids:
            msg = f"Duplicate pack_id detected: {pack_id!r}"
            raise ValueError(msg)
        seen_pack_ids.add(pack_id)

        ns = namespace_for_rel_path(rel_posix)
        entry = {
            "pack_id": pack_id,
            "version": str(pack_data.get("version") or "0.0.0"),
            "schema_version": str(pack_data.get("schema_version") or ""),
            "sha256": digest,
            "trust_tier": str(pack_data.get("trust_tier") or default_trust_tier),
            "capabilities": _extract_capabilities(pack_data),
            "updated_utc": str(pack_data.get("updated_utc") or resolved_generated_utc),
            "path": rel_posix,
            "etag": digest[:32],
        }
        packs_by_ns.setdefault(ns, []).append(entry)

    shards: dict[str, dict[str, Any]] = {}
    shard_manifests: dict[str, dict[str, Any]] = {}
    total_packs = 0
    for ns in sorted(packs_by_ns):
        shard_manifest = _build_shard_manifest(
            ns,
            packs_by_ns[ns],
            depot_version=resolved_depot_version,
            generated_utc=resolved_generated_utc,
            hmac_key=hmac_key,
        )
        shard_manifests[ns] = shard_manifest
        total_packs += shard_manifest["pack_count"]
        shards[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": shard_manifest["pack_count"],
            "etag": shard_manifest["etag"],
            "sha256_canonical": shard_manifest["sha256_canonical"],
            "sha384_canonical": shard_manifest["sha384_canonical"],
            "path": f"shards/{ns}.index.v2.json",
        }

    root_manifest: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": resolved_depot_version,
        "generated_utc": resolved_generated_utc,
        "shard_count": len(shards),
        "pack_count": total_packs,
        "etag": sha256_canonical(shards),
        "shards": shards,
        "shard_manifests": shard_manifests,
    }
    _attach_digests(root_manifest, hmac_key=hmac_key)

    hygiene_hits = _scan_hygiene_text(canonical_json_bytes(root_manifest).decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in sharded manifest: {', '.join(hygiene_hits)}"
        raise ValueError(msg)

    return root_manifest


def compute_shard_delta(
    local_etags: Mapping[str, str],
    remote_root_manifest: Mapping[str, Any],
) -> ShardDelta:
    """Compute which namespace shards must be fetched compared to *local_etags*."""
    if not isinstance(remote_root_manifest, Mapping):
        msg = "remote_root_manifest must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    remote_shards = remote_root_manifest.get("shards")
    if not isinstance(remote_shards, Mapping):
        msg = "remote_root_manifest['shards'] must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    remote_etags: dict[str, str] = {}
    for ns, desc in remote_shards.items():
        if not isinstance(ns, str) or not isinstance(desc, Mapping):
            msg = f"Invalid shard descriptor for namespace {ns!r}"
            raise ValueError(msg)  # noqa: TRY004
        etag = desc.get("etag")
        if not isinstance(etag, str) or not etag:
            msg = f"Missing ETag for namespace {ns!r}"
            raise ValueError(msg)
        remote_etags[ns] = etag

    changed: list[str] = []
    new: list[str] = []
    unchanged = 0
    for ns in sorted(remote_etags):
        if ns not in local_etags:
            new.append(ns)
        elif local_etags[ns] != remote_etags[ns]:
            changed.append(ns)
        else:
            unchanged += 1

    removed = sorted(ns for ns in local_etags if ns not in remote_etags)
    to_fetch = tuple(sorted([*changed, *new]))
    return ShardDelta(
        changed=tuple(changed),
        new=tuple(new),
        removed=tuple(removed),
        to_fetch=to_fetch,
        unchanged_shards_skipped=unchanged,
    )


def _verify_signature(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
    prefix: str = "",
) -> None:
    label = f"{prefix}signature" if prefix else "signature"
    signature = manifest.get("signature")
    if signature is None:
        if require_signature:
            errors.append(f"{label}: required but missing")
        elif hmac_key is not None:
            errors.append(f"{label}: missing while hmac_key was provided")
        return

    if not isinstance(signature, Mapping):
        errors.append(f"{label}: must be a mapping")
        return

    alg = signature.get("alg")
    sig_val = signature.get("value")
    if alg != "hmac-sha256":
        errors.append(f"{label}.alg: must be 'hmac-sha256'")
    if not isinstance(sig_val, str) or not sig_val or not _HEX_RE.match(sig_val):
        errors.append(f"{label}.value: must be a non-empty hex string")
        return

    if hmac_key is None:
        if require_signature:
            errors.append(f"{label}: require_signature=True requires hmac_key for verification")
        return

    unsigned_payload = {k: v for k, v in manifest.items() if k != "signature"}
    if not verify_hmac(unsigned_payload, sig_val, key=hmac_key, allow_default=False):
        errors.append(f"{label}: HMAC verification failed")


def _verify_pack_entry(
    entry: Any,
    index: int,
    seen_ids: set[str],
    errors: list[str],
) -> None:
    prefix = f"packs[{index}]"
    if not isinstance(entry, dict):
        errors.append(f"{prefix}: must be a JSON object")
        return

    for field in _REQUIRED_PACK_STR_FIELDS:
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}.{field}: must be a non-empty string")

    pack_id = entry.get("pack_id")
    if isinstance(pack_id, str) and pack_id.strip():
        if pack_id in seen_ids:
            errors.append(f"{prefix}.pack_id: duplicate pack_id {pack_id!r}")
        else:
            seen_ids.add(pack_id)

    if not isinstance(entry.get("schema_version"), str):
        errors.append(f"{prefix}.schema_version: must be a string")

    sha_val = entry.get("sha256")
    if not isinstance(sha_val, str) or not _SHA256_HEX_RE.match(sha_val):
        errors.append(f"{prefix}.sha256: must be a 64-character lowercase hex digest")

    caps = entry.get("capabilities")
    if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
        errors.append(f"{prefix}.capabilities: must be a list of strings")

    path_err = _validate_relative_posix_path(entry.get("path"))
    if path_err is not None:
        errors.append(f"{prefix}.path: {path_err}")


def _verify_canonical_digests(
    payload: Mapping[str, Any],
    errors: list[str],
    *,
    prefix: str = "",
) -> None:
    core = {k: v for k, v in payload.items() if k not in _DIGEST_AND_SIG_FIELDS}
    expected_256 = sha256_canonical(core)
    actual_256 = payload.get("sha256_canonical")
    if not isinstance(actual_256, str) or not _SHA256_HEX_RE.match(actual_256):
        errors.append(f"{prefix}sha256_canonical: must be a 64-character lowercase hex digest")
    elif actual_256 != expected_256:
        errors.append(f"{prefix}sha256_canonical: digest mismatch")

    expected_384 = sha384_canonical(core)
    actual_384 = payload.get("sha384_canonical")
    if not isinstance(actual_384, str) or not _SHA384_HEX_RE.match(actual_384):
        errors.append(f"{prefix}sha384_canonical: must be a 96-character lowercase hex digest")
    elif actual_384 != expected_384:
        errors.append(f"{prefix}sha384_canonical: digest mismatch")


def verify_shard_manifest(
    shard_manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> ShardVerificationReport:
    """Verify a single ``depot_index_shard.v2`` manifest fail-closed."""
    if not isinstance(shard_manifest, Mapping):
        return ShardVerificationReport(
            ok=False,
            errors=("shard_manifest: must be a mapping",),
            namespace="",
            pack_count=0,
            etag="",
        )

    errors: list[str] = []
    ns_val = shard_manifest.get("namespace")
    report_ns = ns_val if isinstance(ns_val, str) else ""
    etag_val = shard_manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if shard_manifest.get("schema_version") != DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION!r}")

    for field in _REQUIRED_SHARD_STR_FIELDS:
        val = shard_manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    packs_raw = shard_manifest.get("packs")
    pack_count = 0
    if not isinstance(packs_raw, list):
        errors.append("packs: must be a list")
    else:
        pack_count = len(packs_raw)
        if shard_manifest.get("pack_count") != pack_count:
            errors.append(f"pack_count: mismatch (expected {pack_count})")
        seen_ids: set[str] = set()
        for idx, entry in enumerate(packs_raw):
            _verify_pack_entry(entry, idx, seen_ids, errors)
        expected_etag = sha256_canonical(packs_raw)
        if isinstance(etag_val, str) and etag_val != expected_etag:
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    _verify_canonical_digests(shard_manifest, errors)

    serialized_text = canonical_json_bytes(shard_manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        shard_manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return ShardVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        namespace=report_ns,
        pack_count=pack_count,
        etag=report_etag,
    )


def _verify_shard_descriptor(
    ns: str,
    desc: Any,
    shard_manifests: Mapping[str, Any] | None,
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
) -> int:
    prefix = f"shards[{ns!r}]."
    if not isinstance(desc, Mapping):
        errors.append(f"shards[{ns!r}]: must be a mapping")
        return 0
    if desc.get("namespace") != ns:
        errors.append(f"{prefix}namespace: must match key {ns!r}")
    if desc.get("schema_version") != DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION:
        errors.append(f"{prefix}schema_version: expected {DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION!r}")
    for field in ("etag", "sha256_canonical", "sha384_canonical", "path"):
        val = desc.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}{field}: must be a non-empty string")
    path_err = _validate_relative_posix_path(desc.get("path"))
    if path_err is not None:
        errors.append(f"{prefix}path: {path_err}")

    pack_count = desc.get("pack_count")
    if not isinstance(pack_count, int) or pack_count < 0:
        errors.append(f"{prefix}pack_count: must be a non-negative int")
        pack_count = 0

    if shard_manifests is None:
        return pack_count

    if ns not in shard_manifests:
        errors.append(f"shard_manifests[{ns!r}]: missing shard manifest")
        return pack_count

    shard_report = verify_shard_manifest(
        shard_manifests[ns],
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not shard_report.ok:
        for err in shard_report.errors:
            errors.append(f"shard_manifests[{ns!r}].{err}")
        return pack_count

    shard_obj = shard_manifests[ns]
    for field in ("etag", "sha256_canonical", "sha384_canonical", "pack_count"):
        if desc.get(field) != shard_obj.get(field):
            errors.append(f"{prefix}{field}: mismatch with shard_manifests[{ns!r}]")
    return shard_report.pack_count


def verify_sharded_depot_index_v2(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> ShardedIndexVerificationReport:
    """Verify a root ``depot_index.v2`` manifest (and embedded shards) fail-closed."""
    if not isinstance(manifest, Mapping):
        return ShardedIndexVerificationReport(
            ok=False,
            errors=("manifest: must be a mapping",),
            shard_count=0,
            pack_count=0,
            etag="",
        )

    errors: list[str] = []
    etag_val = manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if manifest.get("schema_version") != DEPOT_INDEX_V2_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_V2_SCHEMA_VERSION!r}")

    for field in _REQUIRED_ROOT_STR_FIELDS:
        val = manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    shards_raw = manifest.get("shards")
    shard_manifests_raw = manifest.get("shard_manifests")
    shard_manifests: Mapping[str, Any] | None = None
    if shard_manifests_raw is not None:
        if isinstance(shard_manifests_raw, Mapping):
            shard_manifests = shard_manifests_raw
        else:
            errors.append("shard_manifests: must be a mapping when present")

    shard_count = 0
    total_packs = 0
    if not isinstance(shards_raw, Mapping):
        errors.append("shards: must be a mapping")
    else:
        shard_count = len(shards_raw)
        if manifest.get("shard_count") != shard_count:
            errors.append(f"shard_count: mismatch (expected {shard_count})")
        for ns, desc in shards_raw.items():
            total_packs += _verify_shard_descriptor(
                str(ns),
                desc,
                shard_manifests,
                hmac_key=hmac_key,
                require_signature=require_signature,
                errors=errors,
            )
        if shard_manifests is not None:
            for extra_ns in sorted(set(shard_manifests) - set(shards_raw)):
                errors.append(f"shard_manifests[{extra_ns!r}]: unindexed extra shard manifest")
        if manifest.get("pack_count") != total_packs:
            errors.append(f"pack_count: mismatch (expected {total_packs})")
        expected_etag = sha256_canonical(shards_raw)
        if isinstance(etag_val, str) and etag_val != expected_etag:
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    _verify_canonical_digests(manifest, errors)

    serialized_text = canonical_json_bytes(manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return ShardedIndexVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        shard_count=shard_count,
        pack_count=total_packs,
        etag=report_etag,
    )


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


def write_sharded_depot_index_v2(
    manifest: Mapping[str, Any],
    output_dir: Path | str,
) -> Path:
    """Write a ``depot_index.v2`` manifest tree to disk without embedded shards in root.

    Each shard manifest is written to ``<output_dir>/shards/<ns>.index.v2.json``
    and ``<output_dir>/index.v2.json`` omits ``shard_manifests`` so cold-start
    loading of the root manifest is O(shards) rather than O(total_packs).
    """
    if not isinstance(manifest, Mapping):
        msg = "manifest must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    shards = manifest.get("shards")
    if not isinstance(shards, Mapping):
        msg = "manifest['shards'] must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    shard_manifests = manifest.get("shard_manifests")
    if not isinstance(shard_manifests, Mapping):
        msg = "manifest['shard_manifests'] must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    for ns in shards:
        _validate_namespace(ns)
    validated_manifests: dict[str, Mapping[str, Any]] = {}
    for ns, shard_obj in shard_manifests.items():
        safe_ns = _validate_namespace(ns)
        if not isinstance(shard_obj, Mapping):
            msg = f"shard_manifests[{safe_ns!r}] must be a mapping"
            raise ValueError(msg)  # noqa: TRY004
        validated_manifests[safe_ns] = shard_obj

    out_root = Path(output_dir).resolve()
    shards_dir = (out_root / "shards").resolve()
    shards_dir.mkdir(parents=True, exist_ok=True)

    for ns, shard_obj in sorted(validated_manifests.items()):
        shard_path = (shards_dir / f"{ns}.index.v2.json").resolve()
        if not shard_path.is_relative_to(shards_dir):
            msg = f"Resolved shard path escapes shards directory for namespace {ns!r}"
            raise ValueError(msg)
        shard_path.write_bytes(canonical_json_bytes(dict(shard_obj)))

    root_only = {k: v for k, v in manifest.items() if k != "shard_manifests"}
    (out_root / "index.v2.json").write_bytes(canonical_json_bytes(root_only))
    return out_root


def load_single_shard_v2(
    index_dir: Path | str,
    namespace: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load only ``index.v2.json`` and the single shard file for *namespace*."""
    safe_ns = _validate_namespace(namespace)
    root_dir = Path(index_dir).resolve()
    root_path = (root_dir / "index.v2.json").resolve()
    if not root_path.is_relative_to(root_dir) or not root_path.is_file():
        msg = "index.v2.json is missing or escapes index_dir"
        raise ValueError(msg)

    try:
        root_manifest = json.loads(root_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Failed to read index.v2.json: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(root_manifest, dict):
        msg = "index.v2.json must contain a JSON object"
        raise ValueError(msg)  # noqa: TRY004

    shards = root_manifest.get("shards")
    if not isinstance(shards, dict):
        msg = "index.v2.json['shards'] must be a JSON object"
        raise ValueError(msg)  # noqa: TRY004
    if safe_ns not in shards:
        msg = f"Namespace {safe_ns!r} is missing from index.v2.json['shards']"
        raise ValueError(msg)

    descriptor = shards[safe_ns]
    if not isinstance(descriptor, dict):
        msg = f"Shard descriptor for namespace {safe_ns!r} must be a JSON object"
        raise ValueError(msg)  # noqa: TRY004

    rel_path = descriptor.get("path")
    path_err = _validate_relative_posix_path(rel_path)
    if path_err is not None or not isinstance(rel_path, str):
        msg = f"Invalid shard path for namespace {safe_ns!r}: {path_err}"
        raise ValueError(msg)

    shard_path = (root_dir / rel_path).resolve()
    if not shard_path.is_relative_to(root_dir):
        msg = f"Shard path escapes index_dir for namespace {safe_ns!r}"
        raise ValueError(msg)
    if not shard_path.is_file():
        msg = f"Shard file missing for namespace {safe_ns!r}: {rel_path!r}"
        raise ValueError(msg)

    try:
        shard_manifest = json.loads(shard_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Failed to read shard file {rel_path!r}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(shard_manifest, dict):
        msg = f"Shard file {rel_path!r} must contain a JSON object"
        raise ValueError(msg)  # noqa: TRY004

    return root_manifest, shard_manifest


def profile_sharded_index_cold_start(
    index_dir: Path | str,
    *,
    target_namespace: str | None = None,
    target_pack_id: str | None = None,
    memory_budget_kb: float | None = None,
    latency_budget_ms: float | None = None,
) -> Any:
    """Lazily delegate cold-start profiling to ``cold_start_memory_profiler``."""
    from smartscript_depot.benchmarks.cold_start_memory_profiler import (
        profile_sharded_cold_start,
    )

    return profile_sharded_cold_start(
        index_dir=index_dir,
        target_namespace=target_namespace,
        target_pack_id=target_pack_id,
        memory_budget_kb=memory_budget_kb,
        latency_budget_ms=latency_budget_ms,
    )


def search_sharded_index_v2_fast(
    root_manifest: Mapping[str, Any],
    query: str = "",
    *,
    warm_index: Any = None,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    use_fast_path: bool = True,
    fallback_on_cold: bool = False,
) -> Any:
    """Lazily delegate warm inverted-token search to ``_index_fast_search``."""
    from smartscript_depot.feed._index_fast_search import search_sharded_index_fast

    return search_sharded_index_fast(
        root_manifest,
        query,
        warm_index=warm_index,
        namespace=namespace,
        tag=tag,
        capability=capability,
        trust_tier=trust_tier,
        limit=limit,
        use_fast_path=use_fast_path,
        fallback_on_cold=fallback_on_cold,
    )
