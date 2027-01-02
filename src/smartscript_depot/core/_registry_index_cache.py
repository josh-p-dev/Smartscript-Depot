"""Pure-stdlib mtime-fingerprinted lazy index cache for ``PackRegistry``.

Separates structural directory indexing (``depot://`` URI -> pack ``Path``) from
lazy JSON manifest metadata parsing (``id``, ``version``, ``ability``) so that:

- Single-URI lookups (``resolve_uri``) scan only the target namespace root once
  and never read or JSON-parse any manifest files.
- Repeated ``list_packs()`` calls reuse cached metadata and assembled entry
  snapshots when directory/file fingerprints are unchanged.
- Modifying, adding, or deleting a pack invalidates only the affected root and
  re-parses only the changed file(s).
- Telemetry tracks honest hits, misses, invalidations, root scans, manifest
  parses, and elapsed durations measured via ``time.perf_counter()``.
"""

from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# (st_mtime_ns, st_size, st_ino, st_ctime_ns)
FileStamp = tuple[int, int, int, int]
EntryStamp = tuple[str, FileStamp]
RootFingerprint = tuple[bool, FileStamp | None, tuple[EntryStamp, ...], tuple[EntryStamp, ...]]

_BROKEN_STAMP: FileStamp = (-1, -1, -1, -1)
_SMARTSCRIPT_SUFFIX = ".smartscript.json"
_JSON_SUFFIX = ".json"
_DIR_MANIFEST_SUFFIX = "/manifest.smartscript.json"
_ROOT_MANIFEST_NAME = "manifest.smartscript.json"
_IS_WINDOWS = os.name == "nt"


def _matches_json_suffix(name: str) -> bool:
    if _IS_WINDOWS:
        return name.lower().endswith(_JSON_SUFFIX)
    return name.endswith(_JSON_SUFFIX)


def _stamp_from_stat(st: os.stat_result) -> FileStamp:
    return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)


def _pack_name_from_rel(rel_posix: str) -> str:
    if rel_posix.endswith(_SMARTSCRIPT_SUFFIX):
        return rel_posix.removesuffix(_SMARTSCRIPT_SUFFIX)
    if _IS_WINDOWS and rel_posix.lower().endswith(_SMARTSCRIPT_SUFFIX):
        return rel_posix[: -len(_SMARTSCRIPT_SUFFIX)]
    if rel_posix.endswith(_JSON_SUFFIX):
        return rel_posix.removesuffix(_JSON_SUFFIX)
    if _IS_WINDOWS and rel_posix.lower().endswith(_JSON_SUFFIX):
        return rel_posix[: -len(_JSON_SUFFIX)]
    return rel_posix


def _has_traversal_or_absolute(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if ".." in normalized.split("/"):
        return True
    return Path(name).is_absolute()


def _parse_pack_metadata(path: Path) -> tuple[str | None, str, str]:
    """Parse ``(id, version, ability)`` from a JSON manifest file."""
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        return (None, "0.0.0", "")
    if not isinstance(data, dict):
        return (None, "0.1.0", "")
    raw_id = data.get("id")
    pack_id = str(raw_id) if raw_id else None
    version = str(data.get("version", "0.1.0"))
    ability = str(data.get("ability", ""))
    return (pack_id, version, ability)


@dataclass(frozen=True, slots=True)
class IndexedPackFile:
    """Structural record for a discovered pack JSON file (no manifest parse)."""

    namespace: str
    pack_name: str
    uri: str
    rel_posix: str
    path: Path
    resolved_path: Path
    stamp: FileStamp


@dataclass(frozen=True, slots=True)
class _CachedRootIndex:
    """Cached directory fingerprint and URI/name lookup tables for one root."""

    namespace: str
    root: Path
    fingerprint: RootFingerprint
    files: tuple[IndexedPackFile, ...]
    uri_to_path: dict[str, Path]
    exact_rel_map: dict[str, Path]
    bare_name_map: dict[str, Path]


def _scan_root_fingerprint(root: Path) -> RootFingerprint:
    """Compute a deterministic stat fingerprint of *root* without reading files."""
    try:
        root_stat = os.stat(root)
    except OSError:
        return (False, None, (), ())
    if not stat.S_ISDIR(root_stat.st_mode):
        return (False, None, (), ())

    root_stamp = _stamp_from_stat(root_stat)
    dir_stamps: list[EntryStamp] = []
    file_stamps: list[EntryStamp] = []
    visited_symlink_dirs: set[str] = set()
    stack: list[tuple[Path, str]] = [(root, "")]

    while stack:
        current_dir, rel_prefix = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    rel_posix = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                    is_sym = entry.is_symlink()
                    try:
                        st = entry.stat(follow_symlinks=is_sym)
                        stamp = _stamp_from_stat(st)
                    except OSError:
                        if _matches_json_suffix(entry.name):
                            file_stamps.append((rel_posix, _BROKEN_STAMP))
                        continue

                    if stat.S_ISDIR(st.st_mode):
                        dir_stamps.append((rel_posix, stamp))
                        if is_sym:
                            real_dir = os.path.realpath(entry.path)
                            if real_dir in visited_symlink_dirs:
                                continue
                            visited_symlink_dirs.add(real_dir)
                        stack.append((Path(entry.path), rel_posix))
                    elif stat.S_ISREG(st.st_mode) and _matches_json_suffix(entry.name):
                        file_stamps.append((rel_posix, stamp))
        except OSError:
            continue

    dir_stamps.sort()
    file_stamps.sort()
    return (True, root_stamp, tuple(dir_stamps), tuple(file_stamps))


def _register_bare_name_alias(
    bare_name_map: dict[str, Path],
    rel_posix: str,
    path: Path,
    *,
    is_smartscript: bool,
) -> None:
    if is_smartscript:
        stem = _pack_name_from_rel(rel_posix)
        bare_name_map[stem] = path
        if rel_posix.endswith(_DIR_MANIFEST_SUFFIX):
            parent_rel = rel_posix.removesuffix(_DIR_MANIFEST_SUFFIX)
            bare_name_map.setdefault(parent_rel, path)
        elif rel_posix == _ROOT_MANIFEST_NAME:
            bare_name_map.setdefault("", path)
        return
    stem = _pack_name_from_rel(rel_posix)
    bare_name_map.setdefault(stem, path)


def _build_root_index(namespace: str, root: Path, fingerprint: RootFingerprint) -> _CachedRootIndex:
    """Materialize lookup tables for *root* from a computed fingerprint."""
    exists, _root_stamp, _dir_stamps, file_stamps = fingerprint
    if not exists or not file_stamps:
        return _CachedRootIndex(
            namespace=namespace,
            root=root,
            fingerprint=fingerprint,
            files=(),
            uri_to_path={},
            exact_rel_map={},
            bare_name_map={},
        )

    files: list[IndexedPackFile] = []
    uri_to_path: dict[str, Path] = {}
    exact_rel_map: dict[str, Path] = {}
    bare_name_map: dict[str, Path] = {}
    # Three-tier priority matching PackRegistry._candidate_paths:
    # 1. <name>.smartscript.json, 2. <name>.json, 3. <name>/manifest.smartscript.json.
    deferred_json: list[tuple[str, Path]] = []
    deferred_dir_manifests: list[tuple[str, Path]] = []

    for rel_posix, stamp in file_stamps:
        if stamp == _BROKEN_STAMP:
            continue
        path = root.joinpath(*rel_posix.split("/"))
        resolved = path.resolve()
        pack_name = _pack_name_from_rel(rel_posix)
        uri = f"depot://{namespace}/{pack_name}"
        files.append(
            IndexedPackFile(
                namespace=namespace,
                pack_name=pack_name,
                uri=uri,
                rel_posix=rel_posix,
                path=path,
                resolved_path=resolved,
                stamp=stamp,
            )
        )
        exact_rel_map[rel_posix] = path
        if _IS_WINDOWS:
            exact_rel_map.setdefault(rel_posix.lower(), path)
        uri_to_path[f"depot://{namespace}/{rel_posix}"] = path
        is_smartscript = (
            rel_posix.lower().endswith(_SMARTSCRIPT_SUFFIX)
            if _IS_WINDOWS
            else rel_posix.endswith(_SMARTSCRIPT_SUFFIX)
        )
        if is_smartscript:
            uri_to_path[uri] = path
            stem = _pack_name_from_rel(rel_posix)
            bare_name_map[stem] = path
            if rel_posix.endswith(_DIR_MANIFEST_SUFFIX) or rel_posix == _ROOT_MANIFEST_NAME:
                deferred_dir_manifests.append((rel_posix, path))
        else:
            uri_to_path.setdefault(uri, path)
            deferred_json.append((rel_posix, path))

    for rel_posix, path in deferred_json:
        _register_bare_name_alias(bare_name_map, rel_posix, path, is_smartscript=False)

    for rel_posix, path in deferred_dir_manifests:
        if rel_posix.endswith(_DIR_MANIFEST_SUFFIX):
            parent_rel = rel_posix.removesuffix(_DIR_MANIFEST_SUFFIX)
            bare_name_map.setdefault(parent_rel, path)
        elif rel_posix == _ROOT_MANIFEST_NAME:
            bare_name_map.setdefault("", path)

    if _IS_WINDOWS:
        # Support case-insensitive bare lookups on Windows while keeping exact hits fastest.
        for key, path in list(bare_name_map.items()):
            bare_name_map.setdefault(key.lower(), path)

    return _CachedRootIndex(
        namespace=namespace,
        root=root,
        fingerprint=fingerprint,
        files=tuple(files),
        uri_to_path=uri_to_path,
        exact_rel_map=exact_rel_map,
        bare_name_map=bare_name_map,
    )


def _lookup_in_root_index(index: _CachedRootIndex, name: str) -> Path | None:
    clean = name.strip().strip("/")
    if _IS_WINDOWS:
        clean = clean.replace("\\", "/")
    if not clean:
        return None
    if _matches_json_suffix(clean):
        hit = index.exact_rel_map.get(clean)
        if hit is not None or not _IS_WINDOWS:
            return hit
        return index.exact_rel_map.get(clean.lower())
    hit = index.bare_name_map.get(clean)
    if hit is not None or not _IS_WINDOWS:
        return hit
    return index.bare_name_map.get(clean.lower())


class PackIndexCache:
    """Lazy mtime-fingerprinted directory index and metadata cache."""

    def __init__(self) -> None:
        self._root_indexes: dict[tuple[str, Path], _CachedRootIndex] = {}
        self._meta_cache: dict[Path, tuple[FileStamp, tuple[str | None, str, str]]] = {}
        self._last_list_fingerprint: tuple[tuple[str, Path, RootFingerprint], ...] | None = None
        self._last_list_entries: list[dict[str, Any]] = []
        self._hits = 0
        self._misses = 0
        self._invalidations = 0
        self._resolve_hits = 0
        self._resolve_misses = 0
        self._list_hits = 0
        self._list_misses = 0
        self._root_scans = 0
        self._manifests_parsed = 0
        self._last_elapsed_ms = 0.0
        self._total_elapsed_ms = 0.0

    def _record_elapsed(self, started: float) -> None:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._last_elapsed_ms = elapsed_ms
        self._total_elapsed_ms += elapsed_ms

    def invalidate(self) -> None:
        """Clear cached root indexes, parsed metadata, and list snapshots."""
        self._root_indexes.clear()
        self._meta_cache.clear()
        self._last_list_fingerprint = None
        self._last_list_entries = []

    def _refresh_root(self, namespace: str, root: Path, *, is_resolve: bool) -> _CachedRootIndex:
        key = (namespace, root)
        fingerprint = _scan_root_fingerprint(root)
        self._root_scans += 1
        existing = self._root_indexes.get(key)
        if existing is not None and existing.fingerprint == fingerprint:
            self._hits += 1
            if is_resolve:
                self._resolve_hits += 1
            return existing

        if existing is not None:
            self._invalidations += 1
        self._misses += 1
        if is_resolve:
            self._resolve_misses += 1
        rebuilt = _build_root_index(namespace, root, fingerprint)
        self._root_indexes[key] = rebuilt
        return rebuilt

    def resolve_in_roots(
        self,
        roots_by_ns: Mapping[str, list[Path]],
        remainder: str,
    ) -> tuple[bool, Path | None]:
        """Resolve a ``depot://`` URI remainder using lazy per-root indexes.

        Returns ``(handled, path)``. ``handled`` is ``False`` only when *remainder*
        contains traversal or absolute segments that require caller fallback.
        """
        started = time.perf_counter()
        try:
            if "/" in remainder:
                ns, name = remainder.split("/", 1)
                if not name:
                    return (True, None)
                if _has_traversal_or_absolute(name):
                    return (False, None)
                for root in roots_by_ns.get(ns, []):
                    idx = self._refresh_root(ns, root, is_resolve=True)
                    hit = _lookup_in_root_index(idx, name)
                    if hit is not None:
                        return (True, hit)
                return (True, None)

            if _has_traversal_or_absolute(remainder):
                return (False, None)
            for ns, roots in roots_by_ns.items():
                for root in roots:
                    idx = self._refresh_root(ns, root, is_resolve=True)
                    hit = _lookup_in_root_index(idx, remainder)
                    if hit is not None:
                        return (True, hit)
            return (True, None)
        finally:
            self._record_elapsed(started)

    def _get_metadata(self, item: IndexedPackFile) -> tuple[str | None, str, str]:
        cached = self._meta_cache.get(item.resolved_path)
        if cached is not None and cached[0] == item.stamp:
            return cached[1]
        parsed = _parse_pack_metadata(item.path)
        self._manifests_parsed += 1
        self._meta_cache[item.resolved_path] = (item.stamp, parsed)
        return parsed

    def list_packs(self, roots_by_ns: Mapping[str, list[Path]]) -> list[dict[str, Any]]:
        """List all discoverable packs, reusing cached metadata for unchanged files."""
        started = time.perf_counter()
        try:
            composite_fp: list[tuple[str, Path, RootFingerprint]] = []
            refreshed_roots: list[_CachedRootIndex] = []
            for ns, roots in sorted(roots_by_ns.items()):
                for root in roots:
                    idx = self._refresh_root(ns, root, is_resolve=False)
                    composite_fp.append((ns, root, idx.fingerprint))
                    refreshed_roots.append(idx)

            fp_tuple = tuple(composite_fp)
            if self._last_list_fingerprint is not None and self._last_list_fingerprint == fp_tuple:
                self._list_hits += 1
                return [dict(entry) for entry in self._last_list_entries]

            if self._last_list_fingerprint is not None:
                self._invalidations += 1
            self._list_misses += 1

            entries: list[dict[str, Any]] = []
            seen_paths: set[Path] = set()
            live_meta_keys: set[Path] = set()
            for idx in refreshed_roots:
                for item in idx.files:
                    if item.resolved_path in seen_paths:
                        continue
                    seen_paths.add(item.resolved_path)
                    live_meta_keys.add(item.resolved_path)
                    raw_id, version, ability = self._get_metadata(item)
                    pack_id = raw_id if raw_id else f"{item.namespace}/{item.pack_name}"
                    entries.append(
                        {
                            "namespace": item.namespace,
                            "uri": item.uri,
                            "id": pack_id,
                            "version": version,
                            "ability": ability,
                            "path": str(item.path),
                        }
                    )

            stale_keys = set(self._meta_cache) - live_meta_keys
            for key in stale_keys:
                del self._meta_cache[key]

            self._last_list_fingerprint = fp_tuple
            self._last_list_entries = entries
            return [dict(entry) for entry in entries]
        finally:
            self._record_elapsed(started)

    def telemetry(self) -> dict[str, Any]:
        """Return deterministic telemetry counters and timing measurements."""
        indexed_uris = sum(len(idx.uri_to_path) for idx in self._root_indexes.values())
        return {
            "hits": self._hits,
            "misses": self._misses,
            "invalidations": self._invalidations,
            "resolve_hits": self._resolve_hits,
            "resolve_misses": self._resolve_misses,
            "list_hits": self._list_hits,
            "list_misses": self._list_misses,
            "root_scans": self._root_scans,
            "manifests_parsed": self._manifests_parsed,
            "indexed_roots": len(self._root_indexes),
            "indexed_uris": indexed_uris,
            "elapsed_ms": round(self._last_elapsed_ms, 6),
            "last_elapsed_ms": round(self._last_elapsed_ms, 6),
            "total_elapsed_ms": round(self._total_elapsed_ms, 6),
        }
