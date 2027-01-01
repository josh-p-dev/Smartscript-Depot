"""Deterministic SmartScripts version-bloat pruning and retention verifier.

Inspects downstream versioned pack store directories, preserves active,
lockfile-pinned, and latest-N versions per pack using deterministic version
ordering (never mtime), fails closed when pinned versions are missing or when
the post-prune footprint still exceeds a caller-supplied bloat threshold, and
emits a SHA-384-digested receipt.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

VERSION_BLOAT_PRUNE_SCHEMA_VERSION = "version_bloat_prune_receipt.v1"

_VERSION_SEGMENT_RE = re.compile(r"(\d+|[A-Za-z]+)")
_LOCKFILE_LIST_KEYS: tuple[str, ...] = ("entries", "members", "packs")
_LOCKFILE_ID_KEYS: tuple[str, ...] = ("pack_id", "id", "name")


class VersionBloatPruneError(Exception):
    """Base error for version-bloat pruning and retention verification."""


def _normalize_version_map(
    raw: Mapping[str, str | Sequence[str] | set[str] | frozenset[str]],
) -> dict[str, tuple[str, ...]]:
    normalized: dict[str, tuple[str, ...]] = {}
    for pack_id, value in sorted(raw.items()):
        if not isinstance(pack_id, str) or not pack_id.strip():
            raise ValueError(f"pack_id must be a non-empty string, got {pack_id!r}")
        if isinstance(value, str):
            versions = (value,) if value.strip() else ()
        else:
            versions = tuple(sorted({v for v in value if isinstance(v, str) and v.strip()}))
        if versions:
            normalized[pack_id] = versions
    return normalized


@dataclass(frozen=True)
class VersionRetentionPolicy:
    """Retention policy governing deterministic version-bloat pruning."""

    keep_latest_per_pack: int = 2
    bloat_threshold_bytes: int | None = None
    pinned_versions: Mapping[str, str | Sequence[str] | set[str] | frozenset[str]] = field(
        default_factory=dict
    )
    active_versions: Mapping[str, str | Sequence[str] | set[str] | frozenset[str]] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:
        if isinstance(self.keep_latest_per_pack, bool) or self.keep_latest_per_pack < 0:
            raise ValueError(
                f"keep_latest_per_pack must be a non-negative integer, got {self.keep_latest_per_pack!r}"
            )
        if self.bloat_threshold_bytes is not None and (
            isinstance(self.bloat_threshold_bytes, bool) or self.bloat_threshold_bytes < 0
        ):
            raise ValueError(
                f"bloat_threshold_bytes must be a non-negative integer or None, got {self.bloat_threshold_bytes!r}"
            )
        object.__setattr__(self, "pinned_versions", _normalize_version_map(self.pinned_versions))
        object.__setattr__(self, "active_versions", _normalize_version_map(self.active_versions))


@dataclass(frozen=True)
class VersionBloatPrunePlan:
    """Dry-run plan produced before deleting any versioned pack entries."""

    store_root: str
    pack_versions: dict[str, tuple[str, ...]]
    retained_versions: dict[str, tuple[str, ...]]
    pruned_candidates: dict[str, tuple[str, ...]]
    missing_pinned_versions: dict[str, tuple[str, ...]]
    reclaimable_bytes: int
    post_prune_total_bytes: int
    bloat_threshold_bytes: int | None
    within_bloat_threshold: bool
    dry_run: bool
    errors: tuple[str, ...]

    @property
    def valid(self) -> bool:
        """Return ``True`` when there are no integrity or missing-pin errors."""
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "store_root": self.store_root,
            "pack_versions": {k: list(v) for k, v in sorted(self.pack_versions.items())},
            "retained_versions": {k: list(v) for k, v in sorted(self.retained_versions.items())},
            "pruned_candidates": {k: list(v) for k, v in sorted(self.pruned_candidates.items())},
            "missing_pinned_versions": {
                k: list(v) for k, v in sorted(self.missing_pinned_versions.items())
            },
            "reclaimable_bytes": self.reclaimable_bytes,
            "post_prune_total_bytes": self.post_prune_total_bytes,
            "bloat_threshold_bytes": self.bloat_threshold_bytes,
            "within_bloat_threshold": self.within_bloat_threshold,
            "dry_run": self.dry_run,
            "valid": self.valid,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class VersionBloatPruneReceipt:
    """Structured receipt emitted after planning or executing version-bloat pruning."""

    schema_version: str
    ok: bool
    dry_run: bool
    aborted: bool
    store_root: str
    pruned_count: int
    retained_count: int
    pruned_versions: dict[str, tuple[str, ...]]
    retained_versions: dict[str, tuple[str, ...]]
    reclaimed_bytes: int
    post_prune_total_bytes: int
    bloat_threshold_bytes: int | None
    within_bloat_threshold: bool
    missing_pinned_versions: dict[str, tuple[str, ...]]
    completed_utc: str
    errors: tuple[str, ...]
    sha384_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "aborted": self.aborted,
            "store_root": self.store_root,
            "pruned_count": self.pruned_count,
            "retained_count": self.retained_count,
            "pruned_versions": {k: list(v) for k, v in sorted(self.pruned_versions.items())},
            "retained_versions": {k: list(v) for k, v in sorted(self.retained_versions.items())},
            "reclaimed_bytes": self.reclaimed_bytes,
            "post_prune_total_bytes": self.post_prune_total_bytes,
            "bloat_threshold_bytes": self.bloat_threshold_bytes,
            "within_bloat_threshold": self.within_bloat_threshold,
            "missing_pinned_versions": {
                k: list(v) for k, v in sorted(self.missing_pinned_versions.items())
            },
            "completed_utc": self.completed_utc,
            "errors": list(self.errors),
            "sha384_digest": self.sha384_digest,
        }


def _canonical_receipt_bytes(payload: Mapping[str, Any]) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "sha384_digest"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _compute_sha384_digest(payload: Mapping[str, Any]) -> str:
    return hashlib.sha384(_canonical_receipt_bytes(payload)).hexdigest()


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True).encode("utf-8") + b"\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent,
            prefix=".version_bloat_prune_receipt_",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            tmp_fh.write(raw)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _version_sort_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Build a deterministic comparison key for a version string (never mtime)."""
    stripped = version.removeprefix("v")
    parts: list[tuple[int, int | str]] = []
    for token in _VERSION_SEGMENT_RE.findall(stripped):
        if token.isdigit():
            parts.append((1, int(token)))
        else:
            parts.append((0, token.lower()))
    parts.append((0, version))
    return tuple(parts)


def _extract_pins_from_mapping(
    lockfile_obj: Mapping[str, Any],
    source_label: str,
    errors: list[str],
) -> dict[str, set[str]]:
    pins: dict[str, set[str]] = {}

    raw_pinned = lockfile_obj.get("pinned_versions")
    if isinstance(raw_pinned, Mapping):
        for pack_id, value in raw_pinned.items():
            if not isinstance(pack_id, str) or not pack_id.strip():
                errors.append(f"lockfile {source_label}: invalid pack_id {pack_id!r}")
                continue
            if isinstance(value, str) and value.strip():
                pins.setdefault(pack_id, set()).add(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and item.strip():
                        pins.setdefault(pack_id, set()).add(item)
                    else:
                        errors.append(
                            f"lockfile {source_label}: pinned_versions[{pack_id!r}] has invalid version {item!r}"
                        )
            else:
                errors.append(
                    f"lockfile {source_label}: pinned_versions[{pack_id!r}] must be a string or list"
                )
    elif raw_pinned is not None:
        errors.append(f"lockfile {source_label}: field 'pinned_versions' must be an object")

    for key in _LOCKFILE_LIST_KEYS:
        raw_items = lockfile_obj.get(key)
        if raw_items is None:
            continue
        if not isinstance(raw_items, list):
            errors.append(f"lockfile {source_label}: field {key!r} must be a list")
            continue
        for idx, item in enumerate(raw_items):
            if not isinstance(item, Mapping):
                continue
            pack_id: str | None = None
            for id_key in _LOCKFILE_ID_KEYS:
                candidate = item.get(id_key)
                if isinstance(candidate, str) and candidate.strip():
                    pack_id = candidate
                    break
            version = item.get("version")
            if pack_id is not None and isinstance(version, str) and version.strip():
                pins.setdefault(pack_id, set()).add(version)
            elif pack_id is not None and version is not None:
                errors.append(
                    f"lockfile {source_label}: {key}[{idx}].version must be a non-empty string"
                )

    return pins


def _merge_pinned_versions(
    policy: VersionRetentionPolicy,
    lockfiles: Sequence[Path | str | Mapping[str, Any]],
    errors: list[str],
) -> dict[str, set[str]]:
    merged: dict[str, set[str]] = {
        pack_id: set(versions) for pack_id, versions in policy.pinned_versions.items()
    }
    for idx, source in enumerate(lockfiles):
        if isinstance(source, Mapping):
            extracted = _extract_pins_from_mapping(source, f"#{idx}", errors)
        else:
            path = Path(source)
            label = path.name or f"#{idx}"
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"lockfile {label}: unable to read JSON ({exc})")
                continue
            if not isinstance(parsed, Mapping):
                errors.append(f"lockfile {label}: top-level JSON value must be an object")
                continue
            extracted = _extract_pins_from_mapping(parsed, label, errors)
        for pack_id, versions in extracted.items():
            merged.setdefault(pack_id, set()).update(versions)
    return merged


def _entry_size_bytes(path: Path, root: Path, errors: list[str]) -> int:
    if path.is_symlink():
        errors.append(f"store entry {path.name!r}: symlink is forbidden")
        return 0
    resolved = path.resolve()
    if not resolved.is_relative_to(root):
        errors.append(f"store entry {path.name!r}: resolved path escapes store_root")
        return 0
    if resolved.is_file():
        return resolved.stat().st_size
    if not resolved.is_dir():
        return 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        current_dir = Path(dirpath)
        for dirname in list(dirnames):
            child = current_dir / dirname
            if child.is_symlink():
                errors.append(f"store entry {child.name!r}: symlink inside pack version is forbidden")
                dirnames.remove(dirname)
        for filename in filenames:
            child = current_dir / filename
            if child.is_symlink():
                errors.append(f"store entry {child.name!r}: symlink inside pack version is forbidden")
                continue
            child_resolved = child.resolve()
            if not child_resolved.is_relative_to(root):
                errors.append(f"store entry {filename!r}: resolved path escapes store_root")
                continue
            total += child_resolved.stat().st_size
    return total


def _discover_store_entries(
    root: Path,
    errors: list[str],
) -> tuple[dict[str, dict[str, Path]], dict[str, dict[str, int]]]:
    entries: dict[str, dict[str, Path]] = {}
    sizes: dict[str, dict[str, int]] = {}

    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.is_symlink():
            errors.append(f"store entry {child.name!r}: symlink is forbidden")
            continue
        if "@" in child.name:
            pack_id, version = child.name.split("@", 1)
            if pack_id and version:
                size_bytes = _entry_size_bytes(child, root, errors)
                entries.setdefault(pack_id, {})[version] = child
                sizes.setdefault(pack_id, {})[version] = size_bytes
                continue
        if not child.is_dir():
            continue
        pack_id = child.name
        for ver_entry in sorted(child.iterdir(), key=lambda p: p.name):
            if ver_entry.is_symlink():
                errors.append(f"store entry {pack_id}/{ver_entry.name}: symlink is forbidden")
                continue
            size_bytes = _entry_size_bytes(ver_entry, root, errors)
            entries.setdefault(pack_id, {})[ver_entry.name] = ver_entry
            sizes.setdefault(pack_id, {})[ver_entry.name] = size_bytes

    return entries, sizes


def _measure_total_store_bytes(root: Path, errors: list[str]) -> int:
    total = 0
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.is_symlink():
            errors.append(f"store entry {child.name!r}: symlink is forbidden")
            continue
        total += _entry_size_bytes(child, root, errors)
    return total


def _build_receipt(
    *,
    ok: bool,
    dry_run: bool,
    aborted: bool,
    store_root: str,
    pruned_versions: Mapping[str, tuple[str, ...]],
    retained_versions: Mapping[str, tuple[str, ...]],
    reclaimed_bytes: int,
    post_prune_total_bytes: int,
    bloat_threshold_bytes: int | None,
    within_bloat_threshold: bool,
    missing_pinned_versions: Mapping[str, tuple[str, ...]],
    completed_utc: str,
    errors: tuple[str, ...],
) -> VersionBloatPruneReceipt:
    pruned_sorted = {k: tuple(sorted(v)) for k, v in sorted(pruned_versions.items()) if v}
    retained_sorted = {k: tuple(sorted(v)) for k, v in sorted(retained_versions.items()) if v}
    missing_sorted = {k: tuple(sorted(v)) for k, v in sorted(missing_pinned_versions.items()) if v}
    pruned_count = sum(len(v) for v in pruned_sorted.values())
    retained_count = sum(len(v) for v in retained_sorted.values())

    unsigned_payload: dict[str, Any] = {
        "schema_version": VERSION_BLOAT_PRUNE_SCHEMA_VERSION,
        "ok": ok,
        "dry_run": dry_run,
        "aborted": aborted,
        "store_root": store_root,
        "pruned_count": pruned_count,
        "retained_count": retained_count,
        "pruned_versions": {k: list(v) for k, v in pruned_sorted.items()},
        "retained_versions": {k: list(v) for k, v in retained_sorted.items()},
        "reclaimed_bytes": reclaimed_bytes,
        "post_prune_total_bytes": post_prune_total_bytes,
        "bloat_threshold_bytes": bloat_threshold_bytes,
        "within_bloat_threshold": within_bloat_threshold,
        "missing_pinned_versions": {k: list(v) for k, v in missing_sorted.items()},
        "completed_utc": completed_utc,
        "errors": list(errors),
    }
    sha384_digest = _compute_sha384_digest(unsigned_payload)
    return VersionBloatPruneReceipt(
        schema_version=VERSION_BLOAT_PRUNE_SCHEMA_VERSION,
        ok=ok,
        dry_run=dry_run,
        aborted=aborted,
        store_root=store_root,
        pruned_count=pruned_count,
        retained_count=retained_count,
        pruned_versions=pruned_sorted,
        retained_versions=retained_sorted,
        reclaimed_bytes=reclaimed_bytes,
        post_prune_total_bytes=post_prune_total_bytes,
        bloat_threshold_bytes=bloat_threshold_bytes,
        within_bloat_threshold=within_bloat_threshold,
        missing_pinned_versions=missing_sorted,
        completed_utc=completed_utc,
        errors=errors,
        sha384_digest=sha384_digest,
    )


def plan_version_bloat_prune(
    store_root: Path | str,
    policy: VersionRetentionPolicy | None = None,
    *,
    lockfiles: Sequence[Path | str | Mapping[str, Any]] = (),
    dry_run: bool = True,
) -> VersionBloatPrunePlan:
    """Inspect a versioned pack store and return a deterministic dry-run prune plan.

    Preserves active versions, lockfile-pinned versions (even when older by
    mtime), and the latest ``policy.keep_latest_per_pack`` versions per pack.
    Fails closed when any pinned version is missing from disk.
    """
    active_policy = policy if policy is not None else VersionRetentionPolicy()
    root = Path(store_root).resolve()
    errors: list[str] = []

    if not root.is_dir():
        errors.append(f"store_root does not exist or is not a directory: {store_root}")
        return VersionBloatPrunePlan(
            store_root=str(root),
            pack_versions={},
            retained_versions={},
            pruned_candidates={},
            missing_pinned_versions={},
            reclaimable_bytes=0,
            post_prune_total_bytes=0,
            bloat_threshold_bytes=active_policy.bloat_threshold_bytes,
            within_bloat_threshold=(active_policy.bloat_threshold_bytes is None),
            dry_run=dry_run,
            errors=tuple(errors),
        )

    pinned_map = _merge_pinned_versions(active_policy, lockfiles, errors)
    entries, sizes = _discover_store_entries(root, errors)

    pack_versions: dict[str, tuple[str, ...]] = {}
    retained_versions: dict[str, tuple[str, ...]] = {}
    pruned_candidates: dict[str, tuple[str, ...]] = {}
    missing_pinned: dict[str, tuple[str, ...]] = {}

    total_bytes = 0
    reclaimable_bytes = 0

    all_pack_ids = sorted(set(entries) | set(pinned_map) | set(active_policy.active_versions))
    for pack_id in all_pack_ids:
        existing_map = entries.get(pack_id, {})
        existing_sizes = sizes.get(pack_id, {})
        ordered_desc = sorted(existing_map.keys(), key=_version_sort_key, reverse=True)
        if ordered_desc:
            pack_versions[pack_id] = tuple(ordered_desc)

        pinned_for_pack = pinned_map.get(pack_id, set())
        active_for_pack = set(active_policy.active_versions.get(pack_id, ()))

        missing_for_pack = sorted(v for v in pinned_for_pack if v not in existing_map)
        if missing_for_pack:
            missing_pinned[pack_id] = tuple(missing_for_pack)
            for missing_ver in missing_for_pack:
                errors.append(f"pinned version missing from store: {pack_id}@{missing_ver}")

        latest_n = ordered_desc[: active_policy.keep_latest_per_pack]
        keep_set = {
            v for v in (pinned_for_pack | active_for_pack | set(latest_n)) if v in existing_map
        }
        prune_list = [v for v in ordered_desc if v not in keep_set]

        if keep_set:
            retained_versions[pack_id] = tuple(sorted(keep_set, key=_version_sort_key, reverse=True))
        if prune_list:
            pruned_candidates[pack_id] = tuple(prune_list)

        for ver in ordered_desc:
            size_bytes = existing_sizes.get(ver, 0)
            total_bytes += size_bytes
            if ver not in keep_set:
                reclaimable_bytes += size_bytes

    post_prune_total_bytes = total_bytes - reclaimable_bytes
    within_threshold = (
        active_policy.bloat_threshold_bytes is None
        or post_prune_total_bytes <= active_policy.bloat_threshold_bytes
    )

    return VersionBloatPrunePlan(
        store_root=str(root),
        pack_versions=pack_versions,
        retained_versions=retained_versions,
        pruned_candidates=pruned_candidates,
        missing_pinned_versions=missing_pinned,
        reclaimable_bytes=reclaimable_bytes,
        post_prune_total_bytes=post_prune_total_bytes,
        bloat_threshold_bytes=active_policy.bloat_threshold_bytes,
        within_bloat_threshold=within_threshold,
        dry_run=dry_run,
        errors=tuple(errors),
    )


def _delete_entry(target: Path, root: Path) -> bool:
    if target.is_symlink():
        return False
    resolved = target.resolve()
    if not resolved.is_relative_to(root):
        return False
    if resolved.is_file():
        resolved.unlink()
        return True
    if resolved.is_dir():
        shutil.rmtree(resolved)
        return True
    return False


def prune_and_verify_version_bloat(
    store_root: Path | str,
    policy: VersionRetentionPolicy | None = None,
    *,
    lockfiles: Sequence[Path | str | Mapping[str, Any]] = (),
    dry_run: bool = False,
    receipt_path: Path | str | None = None,
    completed_utc: str | None = None,
) -> VersionBloatPruneReceipt:
    """Prune unpinned superseded pack versions and verify post-prune bloat threshold.

    Fails closed without deleting anything if any pinned version is missing or
    if plan validation fails. When ``dry_run=False``, removes only unpinned
    superseded entries, re-measures post-prune bytes on disk, and fails closed
    if the post-prune footprint exceeds ``policy.bloat_threshold_bytes``.
    """
    active_policy = policy if policy is not None else VersionRetentionPolicy()
    timestamp = completed_utc or datetime.now(UTC).isoformat()
    plan = plan_version_bloat_prune(
        store_root,
        active_policy,
        lockfiles=lockfiles,
        dry_run=dry_run,
    )
    root = Path(plan.store_root)

    if not plan.valid:
        receipt = _build_receipt(
            ok=False,
            dry_run=dry_run,
            aborted=True,
            store_root=plan.store_root,
            pruned_versions={},
            retained_versions=plan.retained_versions,
            reclaimed_bytes=0,
            post_prune_total_bytes=plan.post_prune_total_bytes + plan.reclaimable_bytes,
            bloat_threshold_bytes=active_policy.bloat_threshold_bytes,
            within_bloat_threshold=False,
            missing_pinned_versions=plan.missing_pinned_versions,
            completed_utc=timestamp,
            errors=plan.errors,
        )
        if receipt_path is not None:
            _atomic_write_json(Path(receipt_path), receipt.to_dict())
        return receipt

    if dry_run:
        dry_errors: list[str] = []
        if not plan.within_bloat_threshold:
            dry_errors.append(
                f"post-prune footprint {plan.post_prune_total_bytes} bytes exceeds "
                f"bloat_threshold_bytes {active_policy.bloat_threshold_bytes}"
            )
        receipt = _build_receipt(
            ok=plan.within_bloat_threshold,
            dry_run=True,
            aborted=not plan.within_bloat_threshold,
            store_root=plan.store_root,
            pruned_versions={},
            retained_versions=plan.retained_versions,
            reclaimed_bytes=0,
            post_prune_total_bytes=plan.post_prune_total_bytes,
            bloat_threshold_bytes=active_policy.bloat_threshold_bytes,
            within_bloat_threshold=plan.within_bloat_threshold,
            missing_pinned_versions=plan.missing_pinned_versions,
            completed_utc=timestamp,
            errors=tuple(dry_errors),
        )
        if receipt_path is not None:
            _atomic_write_json(Path(receipt_path), receipt.to_dict())
        return receipt

    post_errors: list[str] = []
    entries, sizes = _discover_store_entries(root, post_errors)
    pruned_actual: dict[str, list[str]] = {}
    reclaimed_bytes = 0

    for pack_id, versions in sorted(plan.pruned_candidates.items()):
        pack_entries = entries.get(pack_id, {})
        pack_sizes = sizes.get(pack_id, {})
        for ver in versions:
            target = pack_entries.get(ver)
            if target is None:
                continue
            size_bytes = pack_sizes.get(ver, 0)
            if _delete_entry(target, root):
                pruned_actual.setdefault(pack_id, []).append(ver)
                reclaimed_bytes += size_bytes

    post_prune_total_bytes = _measure_total_store_bytes(root, post_errors)
    within_threshold = (
        active_policy.bloat_threshold_bytes is None
        or post_prune_total_bytes <= active_policy.bloat_threshold_bytes
    )
    if not within_threshold:
        post_errors.append(
            f"post-prune footprint {post_prune_total_bytes} bytes exceeds "
            f"bloat_threshold_bytes {active_policy.bloat_threshold_bytes}"
        )

    ok = not post_errors and within_threshold
    receipt = _build_receipt(
        ok=ok,
        dry_run=False,
        aborted=not ok,
        store_root=plan.store_root,
        pruned_versions={k: tuple(v) for k, v in pruned_actual.items()},
        retained_versions=plan.retained_versions,
        reclaimed_bytes=reclaimed_bytes,
        post_prune_total_bytes=post_prune_total_bytes,
        bloat_threshold_bytes=active_policy.bloat_threshold_bytes,
        within_bloat_threshold=within_threshold,
        missing_pinned_versions=plan.missing_pinned_versions,
        completed_utc=timestamp,
        errors=tuple(post_errors),
    )
    if receipt_path is not None:
        _atomic_write_json(Path(receipt_path), receipt.to_dict())
    return receipt


__all__ = [
    "VERSION_BLOAT_PRUNE_SCHEMA_VERSION",
    "VersionBloatPruneError",
    "VersionBloatPrunePlan",
    "VersionBloatPruneReceipt",
    "VersionRetentionPolicy",
    "plan_version_bloat_prune",
    "prune_and_verify_version_bloat",
]
