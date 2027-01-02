"""O(1) inverted query engine and incremental single-shard re-indexer for ``depot_index.v2``.

Pure Python 3.11+ stdlib implementation. Provides constant-time lookups by URI,
digest (SHA-256 / ETag), namespace, and tag/capability over 10,000+ sharded
packs, plus fail-closed incremental single-shard re-indexing that leaves all
untouched namespace shards byte-for-byte identical.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed._index_fast_search import (
    FAST_SEARCH_SCHEMA_VERSION,
    FastSearchHit,
    FastSearchReceipt,
    InvertedPackSearchIndex,
    compute_catalog_dir_mtime_ns,
    compute_manifest_fingerprint,
    search_catalog_dir_fast,
    search_federated_packs_fast,
    search_sharded_index_fast,
)
from smartscript_depot.feed.sharded_index_v2 import (
    _DIGEST_AND_SIG_FIELDS,
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    _attach_digests,
    _build_shard_manifest,
    _resolve_depot_version,
    _scan_hygiene_text,
    _validate_relative_posix_path,
    namespace_for_rel_path,
    sha384_canonical,
)

__all__ = [
    "FAST_SEARCH_SCHEMA_VERSION",
    "FastSearchHit",
    "FastSearchReceipt",
    "FederatedMirrorRegistry",
    "IncrementalReindexReceipt",
    "InvertedPackSearchIndex",
    "MirrorAttemptReceipt",
    "MirrorResolutionReceipt",
    "OrgMirrorEndpoint",
    "ShardedIndexQueryEngine",
    "compute_catalog_dir_mtime_ns",
    "compute_manifest_fingerprint",
    "incremental_reindex_pack",
    "search_catalog_dir_fast",
    "search_federated_packs_fast",
    "search_sharded_index_fast",
    "verify_sharded_manifest_sha384",
]

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_REQUIRED_PACK_STR_FIELDS = ("pack_id", "version", "trust_tier", "updated_utc", "etag")
_DEPOT_SCHEME = "depot://"


@dataclass(frozen=True)
class OrgMirrorEndpoint:
    """Federated organization mirror endpoint for ``depot_index.v2`` resolution."""

    org_id: str
    mirror_id: str
    priority: int = 0
    loader: Callable[[], Mapping[str, Any]] | None = None
    root_manifest: Mapping[str, Any] | None = None
    available: bool = True


@dataclass(frozen=True)
class MirrorAttemptReceipt:
    """Audit record for a single federated mirror resolution attempt."""

    org_id: str
    mirror_id: str
    ok: bool
    root_sha384: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize attempt receipt to a JSON-compatible dictionary."""
        return {
            "org_id": self.org_id,
            "mirror_id": self.mirror_id,
            "ok": self.ok,
            "root_sha384": self.root_sha384,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class MirrorResolutionReceipt:
    """Fail-closed resolution receipt across prioritized federated org mirrors."""

    resolved: bool
    selected_org_id: str | None
    selected_mirror_id: str | None
    root_sha384: str
    expected_root_sha384: str | None
    failover_triggered: bool
    attempts: tuple[MirrorAttemptReceipt, ...]
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize resolution receipt to a JSON-compatible dictionary."""
        return {
            "resolved": self.resolved,
            "selected_org_id": self.selected_org_id,
            "selected_mirror_id": self.selected_mirror_id,
            "root_sha384": self.root_sha384,
            "expected_root_sha384": self.expected_root_sha384,
            "failover_triggered": self.failover_triggered,
            "attempts": [attempt.to_dict() for attempt in self.attempts],
            "failure_reason": self.failure_reason,
        }


def _compute_canonical_sha384(payload: Mapping[str, Any]) -> str:
    core = {k: v for k, v in payload.items() if k not in _DIGEST_AND_SIG_FIELDS}
    return sha384_canonical(core)


def _verify_shards_sha384(
    shards: Mapping[str, Any],
    shard_manifests: Mapping[str, Any],
) -> str | None:
    extra_namespaces = sorted(set(shard_manifests) - set(shards))
    if extra_namespaces:
        return f"unindexed_shard_manifests: {extra_namespaces[0]!r}"

    for ns, desc in shards.items():
        if not isinstance(desc, Mapping):
            return f"invalid_shard_descriptor: {ns!r}"
        shard_obj = shard_manifests.get(ns)
        if not isinstance(shard_obj, Mapping):
            return f"missing_or_invalid_shard_manifest: {ns!r}"
        desc_digest = desc.get("sha384_canonical")
        if not isinstance(desc_digest, str) or not _SHA384_HEX_RE.match(desc_digest):
            return f"invalid_shard_descriptor_sha384: {ns!r}"
        shard_digest = shard_obj.get("sha384_canonical")
        if not isinstance(shard_digest, str) or not _SHA384_HEX_RE.match(shard_digest):
            return f"invalid_shard_manifest_sha384: {ns!r}"
        computed_shard = _compute_canonical_sha384(shard_obj)
        if computed_shard != shard_digest:
            return f"shard_manifest_sha384_mismatch: {ns!r}"
        if computed_shard != desc_digest:
            return f"shard_descriptor_sha384_mismatch: {ns!r}"
    return None


def verify_sharded_manifest_sha384(
    root_manifest: Mapping[str, Any],
    *,
    expected_root_sha384: str | None = None,
) -> tuple[bool, str, str | None]:
    """Verify canonical SHA-384 digests across a root ``depot_index.v2`` manifest and all shards."""
    try:
        shards, shard_manifests = _validate_root_manifest(root_manifest)
    except ValueError as exc:
        return False, "", f"invalid_root_manifest: {exc}"

    shard_err = _verify_shards_sha384(shards, shard_manifests)
    if shard_err is not None:
        return False, "", shard_err

    computed_root = _compute_canonical_sha384(root_manifest)
    declared_root = root_manifest.get("sha384_canonical")
    if not isinstance(declared_root, str) or not _SHA384_HEX_RE.match(declared_root):
        return False, computed_root, "invalid_root_sha384"
    if computed_root != declared_root:
        return False, computed_root, "root_sha384_mismatch"
    if expected_root_sha384 is not None and computed_root != expected_root_sha384:
        return False, computed_root, "expected_root_sha384_mismatch"
    return True, computed_root, None


@dataclass(frozen=True)
class IncrementalReindexReceipt:
    """Receipt returned by :meth:`ShardedIndexQueryEngine.apply_pack_update`."""

    affected_namespaces: tuple[str, ...]
    untouched_namespaces: tuple[str, ...]
    root_etag: str
    pack_count: int
    shard_count: int
    removed: bool
    root_manifest: dict[str, Any]


def _normalize_uri(uri: str) -> str:
    stripped = uri.strip()
    if stripped.lower().startswith(_DEPOT_SCHEME):
        return _DEPOT_SCHEME + stripped[len(_DEPOT_SCHEME) :]
    return stripped


def _extract_entry_tags(entry: Mapping[str, Any]) -> frozenset[str]:
    tags: set[str] = set()
    for field in ("capabilities", "tags"):
        raw = entry.get(field)
        if isinstance(raw, list | tuple | set):
            for item in raw:
                if isinstance(item, str) and item:
                    tags.add(item)
    return frozenset(tags)


def _entry_uri_keys(namespace: str, pack_id: str) -> frozenset[str]:
    keys = {
        pack_id,
        f"{_DEPOT_SCHEME}{pack_id}",
        f"{_DEPOT_SCHEME}{namespace}/{pack_id}",
    }
    return frozenset(keys)


def _validate_root_manifest(root_manifest: Any) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    if not isinstance(root_manifest, Mapping):
        msg = "root_manifest must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    if root_manifest.get("schema_version") != DEPOT_INDEX_V2_SCHEMA_VERSION:
        msg = f"root_manifest.schema_version must be {DEPOT_INDEX_V2_SCHEMA_VERSION!r}"
        raise ValueError(msg)
    shards = root_manifest.get("shards")
    if not isinstance(shards, Mapping):
        msg = "root_manifest['shards'] must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    shard_manifests = root_manifest.get("shard_manifests")
    if not isinstance(shard_manifests, Mapping):
        msg = "root_manifest['shard_manifests'] must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    return shards, shard_manifests


def _validate_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        msg = f"pack_entry.{field_name} must be a list of strings"
        raise ValueError(msg)
    return list(value)


def _validate_pack_entry(pack_entry: Any, *, remove: bool) -> dict[str, Any]:
    if not isinstance(pack_entry, Mapping):
        msg = "pack_entry must be a mapping"
        raise ValueError(msg)  # noqa: TRY004

    pack_id = pack_entry.get("pack_id")
    if not isinstance(pack_id, str) or not pack_id.strip():
        msg = "pack_entry.pack_id must be a non-empty string"
        raise ValueError(msg)

    raw_path = pack_entry.get("path")
    path_err = _validate_relative_posix_path(raw_path)
    if path_err is not None:
        msg = f"pack_entry.path: {path_err}"
        raise ValueError(msg)
    assert isinstance(raw_path, str)

    if remove:
        hygiene_hits = _scan_hygiene_text(f"{pack_id}\n{raw_path}")
        if hygiene_hits:
            msg = f"Bucket-A hygiene violation in pack_entry: {', '.join(hygiene_hits)}"
            raise ValueError(msg)
        return {"pack_id": pack_id, "path": raw_path}

    for field in _REQUIRED_PACK_STR_FIELDS:
        val = pack_entry.get(field)
        if not isinstance(val, str) or not val.strip():
            msg = f"pack_entry.{field} must be a non-empty string"
            raise ValueError(msg)

    schema_version = pack_entry.get("schema_version", "")
    if not isinstance(schema_version, str):
        msg = "pack_entry.schema_version must be a string"
        raise ValueError(msg)  # noqa: TRY004

    sha_val = pack_entry.get("sha256")
    if not isinstance(sha_val, str) or not _SHA256_HEX_RE.match(sha_val):
        msg = "pack_entry.sha256 must be a 64-character lowercase hex digest"
        raise ValueError(msg)

    capabilities = _validate_str_list(pack_entry.get("capabilities"), "capabilities")

    normalized: dict[str, Any] = {
        "pack_id": pack_id,
        "version": str(pack_entry["version"]),
        "schema_version": schema_version,
        "sha256": sha_val,
        "trust_tier": str(pack_entry["trust_tier"]),
        "capabilities": capabilities,
        "updated_utc": str(pack_entry["updated_utc"]),
        "path": raw_path,
        "etag": str(pack_entry["etag"]),
    }

    if "tags" in pack_entry:
        normalized["tags"] = _validate_str_list(pack_entry["tags"], "tags")

    hygiene_hits = _scan_hygiene_text(canonical_json_bytes(normalized).decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in pack_entry: {', '.join(hygiene_hits)}"
        raise ValueError(msg)

    return normalized


def _find_existing_namespaces_for_pack(
    shard_manifests: Mapping[str, Any],
    pack_id: str,
) -> list[str]:
    found: list[str] = []
    for ns, shard_obj in shard_manifests.items():
        if not isinstance(shard_obj, Mapping):
            continue
        packs = shard_obj.get("packs")
        if not isinstance(packs, list):
            continue
        if any(isinstance(p, Mapping) and p.get("pack_id") == pack_id for p in packs):
            found.append(str(ns))
    return found


def incremental_reindex_pack(
    root_manifest: Mapping[str, Any],
    pack_entry: Mapping[str, Any],
    *,
    remove: bool = False,
    depot_version: str | None = None,
    generated_utc: str | None = None,
    hmac_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Incrementally add, update, or remove a single pack in a ``depot_index.v2`` tree.

    Recomputes ONLY the affected namespace shard(s) and the root manifest's
    ETag and canonical digests. All untouched shard manifests and descriptors
    are preserved as-is without rebuilding.
    """
    existing_shards, existing_shard_manifests = _validate_root_manifest(root_manifest)
    normalized_entry = _validate_pack_entry(pack_entry, remove=remove)
    pack_id = normalized_entry["pack_id"]
    target_ns = namespace_for_rel_path(normalized_entry["path"])

    resolved_depot_version = (
        depot_version
        if depot_version is not None
        else str(root_manifest.get("depot_version") or _resolve_depot_version(None))
    )
    resolved_generated_utc = (
        generated_utc
        if generated_utc is not None
        else str(
            root_manifest.get("generated_utc")
            or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
    )

    existing_ns_list = _find_existing_namespaces_for_pack(existing_shard_manifests, pack_id)
    affected_ns: set[str] = {target_ns, *existing_ns_list}

    new_shards: dict[str, dict[str, Any]] = {}
    new_shard_manifests: dict[str, dict[str, Any]] = {}

    for ns in sorted(set(existing_shards) | affected_ns):
        if ns not in affected_ns:
            new_shards[ns] = existing_shards[ns]
            new_shard_manifests[ns] = existing_shard_manifests[ns]
            continue

        existing_shard = existing_shard_manifests.get(ns)
        current_packs: list[dict[str, Any]] = []
        if isinstance(existing_shard, Mapping) and isinstance(existing_shard.get("packs"), list):
            current_packs = [
                p
                for p in existing_shard["packs"]
                if isinstance(p, dict) and p.get("pack_id") != pack_id
            ]

        if not remove and ns == target_ns:
            current_packs.append(normalized_entry)

        if not current_packs:
            continue

        rebuilt_shard = _build_shard_manifest(
            ns,
            current_packs,
            depot_version=resolved_depot_version,
            generated_utc=resolved_generated_utc,
            hmac_key=hmac_key,
        )
        new_shard_manifests[ns] = rebuilt_shard

        existing_desc = existing_shards.get(ns)
        shard_path = (
            existing_desc["path"]
            if isinstance(existing_desc, Mapping) and isinstance(existing_desc.get("path"), str)
            else f"shards/{ns}.index.v2.json"
        )
        new_shards[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": rebuilt_shard["pack_count"],
            "etag": rebuilt_shard["etag"],
            "sha256_canonical": rebuilt_shard["sha256_canonical"],
            "sha384_canonical": rebuilt_shard["sha384_canonical"],
            "path": shard_path,
        }

    total_packs = sum(desc["pack_count"] for desc in new_shards.values())
    new_root: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": resolved_depot_version,
        "generated_utc": resolved_generated_utc,
        "shard_count": len(new_shards),
        "pack_count": total_packs,
        "etag": sha256_canonical(new_shards),
        "shards": new_shards,
        "shard_manifests": new_shard_manifests,
    }
    return _attach_digests(new_root, hmac_key=hmac_key)


class ShardedIndexQueryEngine:
    """In-memory O(1) inverted query engine over a ``depot_index.v2`` manifest."""

    def __init__(self, root_manifest: Mapping[str, Any]) -> None:
        shards, shard_manifests = _validate_root_manifest(root_manifest)
        self._root_manifest: dict[str, Any] = dict(root_manifest)
        self._root_manifest["shards"] = dict(shards)
        self._root_manifest["shard_manifests"] = dict(shard_manifests)

        self._by_pack_id: dict[str, dict[str, Any]] = {}
        self._by_uri: dict[str, str] = {}
        self._by_sha256: dict[str, set[str]] = {}
        self._by_etag: dict[str, set[str]] = {}
        self._by_namespace: dict[str, set[str]] = {}
        self._by_tag: dict[str, set[str]] = {}

        self._pack_namespace: dict[str, str] = {}
        self._pack_tags: dict[str, frozenset[str]] = {}
        self._pack_uris: dict[str, frozenset[str]] = {}
        self._fast_search_index: InvertedPackSearchIndex | None = None
        self._catalog_dir: Path | None = None

        for ns, shard_obj in shard_manifests.items():
            if not isinstance(shard_obj, Mapping):
                continue
            packs = shard_obj.get("packs")
            if not isinstance(packs, list):
                continue
            for entry in packs:
                if isinstance(entry, dict) and isinstance(entry.get("pack_id"), str):
                    self._index_pack(str(ns), entry)

    @classmethod
    def from_catalog_dir(cls, catalog_dir: Path | str) -> ShardedIndexQueryEngine:
        """Load a ``depot_index.v2`` catalog directory (``index.v2.json`` + shards)."""
        root_dir = Path(catalog_dir).resolve()
        if not root_dir.is_dir():
            msg = "catalog_dir must be an existing directory"
            raise ValueError(msg)

        root_file = root_dir / "index.v2.json"
        if not root_file.is_file():
            msg = "catalog_dir is missing index.v2.json"
            raise ValueError(msg)

        root_data = json.loads(root_file.read_text(encoding="utf-8"))
        if not isinstance(root_data, dict):
            msg = "index.v2.json must contain a JSON object"
            raise ValueError(msg)  # noqa: TRY004

        shards = root_data.get("shards")
        if not isinstance(shards, Mapping):
            msg = "index.v2.json['shards'] must be a mapping"
            raise ValueError(msg)  # noqa: TRY004

        shard_manifests: dict[str, dict[str, Any]] = {}
        for ns, desc in shards.items():
            if not isinstance(desc, Mapping):
                msg = f"Invalid shard descriptor for namespace {ns!r}"
                raise ValueError(msg)  # noqa: TRY004
            rel_path = desc.get("path")
            path_err = _validate_relative_posix_path(rel_path)
            if path_err is not None:
                msg = f"Invalid shard path for namespace {ns!r}: {path_err}"
                raise ValueError(msg)
            assert isinstance(rel_path, str)
            shard_file = (root_dir / rel_path).resolve()
            if not shard_file.is_relative_to(root_dir):
                msg = f"Shard path escapes catalog_dir for namespace {ns!r}"
                raise ValueError(msg)
            if not shard_file.is_file():
                msg = f"Missing shard file for namespace {ns!r}: {rel_path}"
                raise ValueError(msg)
            shard_obj = json.loads(shard_file.read_text(encoding="utf-8"))
            if not isinstance(shard_obj, dict):
                msg = f"Shard file for namespace {ns!r} must contain a JSON object"
                raise ValueError(msg)  # noqa: TRY004
            shard_manifests[str(ns)] = shard_obj

        root_data["shard_manifests"] = shard_manifests
        engine = cls(root_data)
        engine._catalog_dir = root_dir
        return engine

    @classmethod
    def from_federated_mirrors(
        cls,
        mirrors: Sequence[OrgMirrorEndpoint],
        *,
        expected_root_sha384: str | None = None,
    ) -> tuple[ShardedIndexQueryEngine, MirrorResolutionReceipt]:
        """Resolve and verify a federated sharded index across prioritized org mirrors."""
        engine, receipt = FederatedMirrorRegistry(mirrors).resolve(
            expected_root_sha384=expected_root_sha384,
        )
        if engine is None:
            msg = receipt.failure_reason or "all_mirrors_failed"
            raise RuntimeError(msg)
        return engine, receipt

    @property
    def pack_count(self) -> int:
        """Total number of indexed packs."""
        return len(self._by_pack_id)

    @property
    def shard_count(self) -> int:
        """Total number of namespace shards."""
        return len(self._root_manifest["shards"])

    @property
    def root_etag(self) -> str:
        """Current root manifest ETag."""
        return str(self._root_manifest.get("etag", ""))

    @property
    def root_manifest(self) -> dict[str, Any]:
        """Current ``depot_index.v2`` root manifest."""
        return self._root_manifest

    def _index_pack(self, namespace: str, entry: dict[str, Any]) -> None:
        pack_id = entry["pack_id"]
        self._by_pack_id[pack_id] = entry
        self._pack_namespace[pack_id] = namespace

        uri_keys = _entry_uri_keys(namespace, pack_id)
        self._pack_uris[pack_id] = uri_keys
        for key in uri_keys:
            self._by_uri[key] = pack_id

        sha_val = entry.get("sha256")
        if isinstance(sha_val, str) and sha_val:
            self._by_sha256.setdefault(sha_val, set()).add(pack_id)

        etag_val = entry.get("etag")
        if isinstance(etag_val, str) and etag_val:
            self._by_etag.setdefault(etag_val, set()).add(pack_id)

        self._by_namespace.setdefault(namespace, set()).add(pack_id)

        tags = _extract_entry_tags(entry)
        self._pack_tags[pack_id] = tags
        for tag in tags:
            self._by_tag.setdefault(tag, set()).add(pack_id)

    def _unindex_pack(self, pack_id: str) -> None:
        old_entry = self._by_pack_id.pop(pack_id, None)
        if old_entry is None:
            return

        old_ns = self._pack_namespace.pop(pack_id, None)
        if old_ns is not None:
            ns_bucket = self._by_namespace.get(old_ns)
            if ns_bucket is not None:
                ns_bucket.discard(pack_id)
                if not ns_bucket:
                    del self._by_namespace[old_ns]

        for key in self._pack_uris.pop(pack_id, ()):
            if self._by_uri.get(key) == pack_id:
                del self._by_uri[key]

        old_sha = old_entry.get("sha256")
        if isinstance(old_sha, str) and old_sha in self._by_sha256:
            sha_bucket = self._by_sha256[old_sha]
            sha_bucket.discard(pack_id)
            if not sha_bucket:
                del self._by_sha256[old_sha]

        old_etag = old_entry.get("etag")
        if isinstance(old_etag, str) and old_etag in self._by_etag:
            etag_bucket = self._by_etag[old_etag]
            etag_bucket.discard(pack_id)
            if not etag_bucket:
                del self._by_etag[old_etag]

        for tag in self._pack_tags.pop(pack_id, ()):
            tag_bucket = self._by_tag.get(tag)
            if tag_bucket is not None:
                tag_bucket.discard(pack_id)
                if not tag_bucket:
                    del self._by_tag[tag]

    def _resolve_digest_ids(self, digest: str) -> set[str]:
        normalized = digest.strip().lower()
        if not normalized:
            return set()
        if normalized in self._by_sha256:
            return set(self._by_sha256[normalized])
        if normalized in self._by_etag:
            return set(self._by_etag[normalized])
        return set()

    def get_by_uri(self, uri: str) -> dict[str, Any] | None:
        """O(1) lookup by ``depot://<namespace>/<pack_id>``, ``depot://<pack_id>``, or ``pack_id``."""
        if not isinstance(uri, str) or not uri.strip():
            return None
        pack_id = self._by_uri.get(_normalize_uri(uri))
        if pack_id is None:
            return None
        return self._by_pack_id.get(pack_id)

    def get_by_digest(self, digest: str) -> dict[str, Any] | None:
        """O(1) lookup by 64-char lowercase SHA-256 hex digest or ETag."""
        if not isinstance(digest, str) or not digest.strip():
            return None
        ids = self._resolve_digest_ids(digest)
        if not ids:
            return None
        return self._by_pack_id[min(ids)]

    def query_by_namespace(self, namespace: str) -> tuple[dict[str, Any], ...]:
        """O(1) lookup returning all packs in *namespace*, sorted by ``pack_id``."""
        if not isinstance(namespace, str) or not namespace:
            return ()
        ids = self._by_namespace.get(namespace)
        if not ids:
            return ()
        return tuple(self._by_pack_id[pid] for pid in sorted(ids))

    def query_by_tag(self, tag: str) -> tuple[dict[str, Any], ...]:
        """O(1) lookup returning all packs matching *tag* in ``tags`` or ``capabilities``."""
        if not isinstance(tag, str) or not tag:
            return ()
        ids = self._by_tag.get(tag)
        if not ids:
            return ()
        return tuple(self._by_pack_id[pid] for pid in sorted(ids))

    def query(
        self,
        *,
        uri: str | None = None,
        namespace: str | None = None,
        tag: str | None = None,
        digest: str | None = None,
    ) -> tuple[dict[str, Any], ...]:
        """Combined O(1) inverted-index intersection query."""
        candidate_sets: list[set[str]] = []

        if uri is not None:
            pid = self._by_uri.get(_normalize_uri(uri)) if isinstance(uri, str) else None
            candidate_sets.append({pid} if pid is not None else set())

        if namespace is not None:
            candidate_sets.append(set(self._by_namespace.get(namespace, ())))

        if tag is not None:
            candidate_sets.append(set(self._by_tag.get(tag, ())))

        if digest is not None:
            candidate_sets.append(
                self._resolve_digest_ids(digest) if isinstance(digest, str) else set()
            )

        if not candidate_sets:
            return tuple(self._by_pack_id[pid] for pid in sorted(self._by_pack_id))

        candidate_sets.sort(key=len)
        matched = candidate_sets[0]
        for other in candidate_sets[1:]:
            if not matched:
                return ()
            matched &= other

        return tuple(self._by_pack_id[pid] for pid in sorted(matched))

    def apply_pack_update(
        self,
        pack_entry: Mapping[str, Any],
        *,
        remove: bool = False,
        depot_version: str | None = None,
        generated_utc: str | None = None,
        hmac_key: str | bytes | None = None,
    ) -> IncrementalReindexReceipt:
        """Fail-closed incremental single-shard re-index synchronized with the in-memory index."""
        old_shards = self._root_manifest["shards"]
        old_ns_set = set(old_shards)

        updated_root = incremental_reindex_pack(
            self._root_manifest,
            pack_entry,
            remove=remove,
            depot_version=depot_version,
            generated_utc=generated_utc,
            hmac_key=hmac_key,
        )

        pack_id = str(pack_entry["pack_id"])
        target_ns = namespace_for_rel_path(str(pack_entry["path"]))
        old_pack_ns = self._pack_namespace.get(pack_id)

        affected_set: set[str] = {target_ns}
        if old_pack_ns is not None:
            affected_set.add(old_pack_ns)
        untouched_set = (old_ns_set | set(updated_root["shards"])) - affected_set

        self._unindex_pack(pack_id)
        if not remove:
            new_shard = updated_root["shard_manifests"][target_ns]
            stored_entry = next(
                p for p in new_shard["packs"] if p["pack_id"] == pack_id
            )
            self._index_pack(target_ns, stored_entry)

        self._root_manifest = updated_root
        self._fast_search_index = None

        return IncrementalReindexReceipt(
            affected_namespaces=tuple(sorted(affected_set)),
            untouched_namespaces=tuple(sorted(untouched_set)),
            root_etag=updated_root["etag"],
            pack_count=updated_root["pack_count"],
            shard_count=updated_root["shard_count"],
            removed=remove,
            root_manifest=updated_root,
        )


    def warm_search_index(self) -> InvertedPackSearchIndex:
        """Build or refresh the warm inverted-token search index for this engine."""
        digest = compute_manifest_fingerprint(self._root_manifest)
        mtime_ns = (
            compute_catalog_dir_mtime_ns(self._catalog_dir)
            if self._catalog_dir is not None and self._catalog_dir.is_dir()
            else None
        )
        if self._fast_search_index is not None and self._fast_search_index.is_fresh(
            expected_digest=digest,
            expected_mtime_ns=mtime_ns,
        ):
            return self._fast_search_index
        rebuilt = InvertedPackSearchIndex.from_root_manifest(
            self._root_manifest,
            source_mtime_ns=mtime_ns,
            scope="local",
        )
        self._fast_search_index = rebuilt
        return rebuilt

    def search_fast(
        self,
        query: str = "",
        *,
        namespace: str | None = None,
        tag: str | None = None,
        capability: str | None = None,
        trust_tier: str | None = None,
        limit: int | None = None,
        use_fast_path: bool = True,
        fallback_on_cold: bool = False,
    ) -> FastSearchReceipt:
        """Sub-50ms warm inverted-token pack search with freshness check and clean fallback."""
        mtime_ns = (
            compute_catalog_dir_mtime_ns(self._catalog_dir)
            if self._catalog_dir is not None and self._catalog_dir.is_dir()
            else None
        )
        receipt, updated_index = search_sharded_index_fast(
            self._root_manifest,
            query,
            warm_index=self._fast_search_index,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            use_fast_path=use_fast_path,
            fallback_on_cold=fallback_on_cold,
            source_mtime_ns=mtime_ns,
        )
        if updated_index is not None:
            self._fast_search_index = updated_index
        return receipt


class FederatedMirrorRegistry:
    """Priority-ordered multi-org mirror resolver with SHA-384 fail-closed verification."""

    def __init__(self, mirrors: Sequence[OrgMirrorEndpoint]) -> None:
        self._mirrors: tuple[OrgMirrorEndpoint, ...] = tuple(
            sorted(mirrors, key=lambda m: (m.priority, m.org_id, m.mirror_id))
        )
        self._fast_search_index: InvertedPackSearchIndex | None = None

    def resolve(
        self,
        *,
        expected_root_sha384: str | None = None,
    ) -> tuple[ShardedIndexQueryEngine | None, MirrorResolutionReceipt]:
        """Resolve the highest-priority valid mirror, failing over on unavailable or corrupt mirrors."""
        if not self._mirrors:
            return None, MirrorResolutionReceipt(
                resolved=False,
                selected_org_id=None,
                selected_mirror_id=None,
                root_sha384="",
                expected_root_sha384=expected_root_sha384,
                failover_triggered=False,
                attempts=(),
                failure_reason="no_mirrors_configured",
            )

        attempts: list[MirrorAttemptReceipt] = []
        for mirror in self._mirrors:
            if not mirror.available:
                attempts.append(
                    MirrorAttemptReceipt(
                        org_id=mirror.org_id,
                        mirror_id=mirror.mirror_id,
                        ok=False,
                        root_sha384="",
                        failure_reason="mirror_unavailable",
                    )
                )
                continue

            manifest, fetch_err = self._load_mirror_manifest(mirror)
            if fetch_err is not None or manifest is None:
                attempts.append(
                    MirrorAttemptReceipt(
                        org_id=mirror.org_id,
                        mirror_id=mirror.mirror_id,
                        ok=False,
                        root_sha384="",
                        failure_reason=fetch_err or "mirror_missing_manifest",
                    )
                )
                continue

            ok, computed_sha384, verify_err = verify_sharded_manifest_sha384(
                manifest,
                expected_root_sha384=expected_root_sha384,
            )
            if not ok:
                attempts.append(
                    MirrorAttemptReceipt(
                        org_id=mirror.org_id,
                        mirror_id=mirror.mirror_id,
                        ok=False,
                        root_sha384=computed_sha384,
                        failure_reason=verify_err or "sha384_verification_failed",
                    )
                )
                continue

            engine = ShardedIndexQueryEngine(manifest)
            attempts.append(
                MirrorAttemptReceipt(
                    org_id=mirror.org_id,
                    mirror_id=mirror.mirror_id,
                    ok=True,
                    root_sha384=computed_sha384,
                    failure_reason=None,
                )
            )
            return engine, MirrorResolutionReceipt(
                resolved=True,
                selected_org_id=mirror.org_id,
                selected_mirror_id=mirror.mirror_id,
                root_sha384=computed_sha384,
                expected_root_sha384=expected_root_sha384,
                failover_triggered=len(attempts) > 1,
                attempts=tuple(attempts),
                failure_reason=None,
            )

        last_reason = attempts[-1].failure_reason or "all_mirrors_failed"
        return None, MirrorResolutionReceipt(
            resolved=False,
            selected_org_id=None,
            selected_mirror_id=None,
            root_sha384="",
            expected_root_sha384=expected_root_sha384,
            failover_triggered=len(attempts) > 1,
            attempts=tuple(attempts),
            failure_reason=f"all_mirrors_failed: {last_reason}",
        )

    @staticmethod
    def _load_mirror_manifest(
        mirror: OrgMirrorEndpoint,
    ) -> tuple[Mapping[str, Any] | None, str | None]:
        if mirror.loader is not None:
            try:
                return mirror.loader(), None
            except (OSError, RuntimeError, ValueError, TypeError) as exc:
                return None, f"mirror_fetch_error: {exc}"
        if mirror.root_manifest is not None:
            return mirror.root_manifest, None
        return None, "mirror_missing_manifest"

    def search_fast(
        self,
        query: str = "",
        *,
        namespace: str | None = None,
        tag: str | None = None,
        capability: str | None = None,
        trust_tier: str | None = None,
        limit: int | None = None,
        use_fast_path: bool = True,
        verify_sha384: bool = False,
    ) -> FastSearchReceipt:
        """Search packs across all available federated mirrors with deterministic ranking."""
        sources: list[tuple[str, str, Mapping[str, Any]]] = []
        for mirror in self._mirrors:
            if not mirror.available:
                continue
            manifest, fetch_err = self._load_mirror_manifest(mirror)
            if fetch_err is not None or manifest is None:
                continue
            if verify_sha384:
                ok, _sha, _err = verify_sharded_manifest_sha384(manifest)
                if not ok:
                    continue
            sources.append((mirror.org_id, mirror.mirror_id, manifest))

        receipt, updated_index = search_federated_packs_fast(
            sources,
            query,
            warm_index=self._fast_search_index,
            namespace=namespace,
            tag=tag,
            capability=capability,
            trust_tier=trust_tier,
            limit=limit,
            use_fast_path=use_fast_path,
        )
        if updated_index is not None:
            self._fast_search_index = updated_index
        return receipt
