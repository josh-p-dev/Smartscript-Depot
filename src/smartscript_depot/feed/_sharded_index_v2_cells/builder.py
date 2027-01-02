"""Shard manifest builder, delta planner, writer, and single-shard loader."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical

from .models import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    ShardDelta,
    _attach_digests,
    _extract_capabilities,
    _load_pack_json,
    _read_json_object,
    _resolve_depot_version,
    _resolve_shard_file,
    _scan_hygiene_text,
    _validate_namespace,
    _validate_relative_posix_path,
    namespace_for_rel_path,
)

__all__ = [
    "build_sharded_depot_index_v2",
    "compute_shard_delta",
    "load_single_shard_v2",
    "write_sharded_depot_index_v2",
]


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


def _discover_pack_files(root: Path) -> list[tuple[str, Path]]:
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
    return discovered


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

    packs_by_ns: dict[str, list[dict[str, Any]]] = {}
    seen_pack_ids: set[str] = set()
    for rel_posix, file_path in _discover_pack_files(root):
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

    root_manifest = _read_json_object(root_path, "index.v2.json")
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

    shard_path = _resolve_shard_file(root_dir, safe_ns, descriptor)
    shard_manifest = _read_json_object(shard_path, f"shard file {descriptor['path']!r}")
    return root_manifest, shard_manifest
