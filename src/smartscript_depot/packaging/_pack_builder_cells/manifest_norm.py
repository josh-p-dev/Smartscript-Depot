"""Manifest canonicalization, safe pack tree walking, and CycloneDX SBOM diffing.

Pure Python 3.11+ stdlib only. Validates relative POSIX archive paths, walks
source trees without following symlinks, records normalized SHA-384 manifest
entries, and diffs CycloneDX SBOM manifests for third-party drift.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_NORMALIZED_DIR_MODE = 0o755
_NORMALIZED_FILE_MODE = 0o644
UTF8_BOM = b"\xef\xbb\xbf"
_LOCAL_PURL_ECOSYSTEMS: frozenset[str] = frozenset(
    {"stdlib", "python-stdlib", "generic", "smartscript"}
)


class PackBuildError(ValueError):
    """Raised when a pack source directory cannot be safely archived."""


@dataclass(frozen=True)
class PackManifestEntry:
    """Single regular file recorded in a reproducible pack archive."""

    path: str
    size_bytes: int
    sha384: str
    mode: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize manifest entry into a JSON-compatible dictionary."""
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "sha384": self.sha384,
            "mode": self.mode,
        }


@dataclass(frozen=True)
class ComponentChange:
    """Single component addition, removal, or field drift in an SBOM diff."""

    identity: str
    name: str
    group: str
    purl: str
    change_type: str
    old_version: str | None
    new_version: str | None
    changed_fields: tuple[str, ...]
    is_third_party: bool
    risk_flag: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize component change into a JSON-compatible dictionary."""
        return {
            "identity": self.identity,
            "name": self.name,
            "group": self.group,
            "purl": self.purl,
            "change_type": self.change_type,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "changed_fields": list(self.changed_fields),
            "is_third_party": self.is_third_party,
            "risk_flag": self.risk_flag,
        }


@dataclass(frozen=True)
class SbomDiffReport:
    """Structured CycloneDX SBOM diff audit report."""

    ok: bool
    added: tuple[ComponentChange, ...]
    removed: tuple[ComponentChange, ...]
    changed: tuple[ComponentChange, ...]
    unexpected_third_party: tuple[str, ...]
    findings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize SBOM diff report into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "added": [item.to_dict() for item in self.added],
            "removed": [item.to_dict() for item in self.removed],
            "changed": [item.to_dict() for item in self.changed],
            "unexpected_third_party": list(self.unexpected_third_party),
            "findings": list(self.findings),
        }


def _validate_rel_posix(rel_posix: str) -> None:
    """Reject absolute paths, null bytes, or parent-directory traversal segments."""
    if not rel_posix or "\x00" in rel_posix or rel_posix.startswith("/"):
        raise PackBuildError(f"Unsafe archive member path: {rel_posix!r}")
    parts = rel_posix.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise PackBuildError(f"Unsafe path traversal segment in archive path: {rel_posix!r}")


def _collect_pack_tree(
    root: Path,
    *,
    reject_utf8_bom: bool = False,
) -> tuple[list[tuple[str, bool, bytes | None]], list[PackManifestEntry]]:
    """Walk ``root`` safely without following symlinks and collect sorted entries."""
    collected: list[tuple[str, bool, bytes | None]] = []
    manifest_entries: list[PackManifestEntry] = []

    def _walk(current: Path, rel_prefix: str) -> None:
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            rel_posix = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            _validate_rel_posix(rel_posix)
            st = os.lstat(entry.path)
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise PackBuildError(
                    f"Symlinks are not permitted in reproducible packs: {rel_posix}"
                )
            if stat.S_ISDIR(mode):
                collected.append((rel_posix, True, None))
                _walk(Path(entry.path), rel_posix)
            elif stat.S_ISREG(mode):
                raw_bytes = Path(entry.path).read_bytes()
                if reject_utf8_bom and raw_bytes.startswith(UTF8_BOM):
                    raise PackBuildError(
                        f"UTF-8 BOM detected in reproducible pack file: {rel_posix}"
                    )
                digest = hashlib.sha384(raw_bytes).hexdigest()
                collected.append((rel_posix, False, raw_bytes))
                manifest_entries.append(
                    PackManifestEntry(
                        path=rel_posix,
                        size_bytes=len(raw_bytes),
                        sha384=digest,
                        mode=_NORMALIZED_FILE_MODE,
                    )
                )
            else:
                raise PackBuildError(
                    f"Unsupported special file in reproducible pack: {rel_posix}"
                )

    _walk(root, "")
    collected.sort(key=lambda item: item[0])
    manifest_entries.sort(key=lambda item: item.path)
    return collected, manifest_entries


def _load_sbom_json(
    source: Mapping[str, Any] | Path | str,
    label: str,
) -> tuple[Mapping[str, Any] | None, str | None]:
    """Load a CycloneDX SBOM mapping from a dict or JSON file path."""
    if isinstance(source, Mapping):
        return source, None
    if not isinstance(source, (Path, str)):
        return None, f"Unsupported {label} SBOM type: {type(source).__name__}."
    path = Path(source)
    if not path.is_file():
        return None, f"{label} SBOM file not found: {source}."
    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"{label} SBOM is not valid JSON: {exc}."
    if not isinstance(parsed, Mapping):
        return None, f"{label} SBOM JSON root must be an object."
    return parsed, None


def _component_identity(comp: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Return ``(identity, name, group, purl)`` for a CycloneDX component."""
    raw_name = comp.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) else ""
    raw_group = comp.get("group")
    group = raw_group.strip() if isinstance(raw_group, str) else ""
    raw_purl = comp.get("purl")
    purl = raw_purl.strip() if isinstance(raw_purl, str) else ""
    if purl:
        identity = purl
    elif group:
        identity = f"{group}:{name}"
    else:
        identity = name
    return identity, name, group, purl


def _normalize_hashes(comp: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """Normalize CycloneDX component hashes into a sorted tuple of pairs."""
    raw_hashes = comp.get("hashes")
    if not isinstance(raw_hashes, Sequence) or isinstance(raw_hashes, (str, bytes)):
        return ()
    pairs: list[tuple[str, str]] = []
    for entry in raw_hashes:
        if not isinstance(entry, Mapping):
            continue
        alg = entry.get("alg")
        content = entry.get("content")
        if isinstance(alg, str) and isinstance(content, str):
            pairs.append((alg.strip().upper(), content.strip().lower()))
    return tuple(sorted(pairs))


def _normalize_licenses(comp: Mapping[str, Any]) -> tuple[str, ...]:
    """Normalize CycloneDX component licenses into a sorted tuple of strings."""
    raw_licenses = comp.get("licenses")
    if not isinstance(raw_licenses, Sequence) or isinstance(raw_licenses, (str, bytes)):
        return ()
    items: list[str] = []
    for entry in raw_licenses:
        if isinstance(entry, str) and entry.strip():
            items.append(entry.strip())
            continue
        if not isinstance(entry, Mapping):
            continue
        expr = entry.get("expression")
        if isinstance(expr, str) and expr.strip():
            items.append(expr.strip())
            continue
        lic = entry.get("license")
        if isinstance(lic, Mapping):
            lic_id = lic.get("id")
            lic_name = lic.get("name")
            if isinstance(lic_id, str) and lic_id.strip():
                items.append(lic_id.strip())
            elif isinstance(lic_name, str) and lic_name.strip():
                items.append(lic_name.strip())
    return tuple(sorted(items))


def _is_external_purl(purl: str) -> bool:
    """Return True if PURL belongs to an external third-party ecosystem."""
    if not purl.startswith("pkg:"):
        return False
    ecosystem = purl[4:].split("/", 1)[0].strip().lower()
    return bool(ecosystem) and ecosystem not in _LOCAL_PURL_ECOSYSTEMS


def _is_third_party_component(
    *,
    identity: str,
    name: str,
    group: str,
    purl: str,
    allowed_groups: frozenset[str],
    allowed_identities: frozenset[str],
) -> bool:
    """Classify whether a CycloneDX component is third-party."""
    if identity in allowed_identities:
        return False
    if group and group.lower() in allowed_groups:
        return False
    if _is_external_purl(purl):
        return True
    lower_name = name.lower()
    if lower_name in allowed_groups:
        return False
    return not any(
        lower_name.startswith((f"{grp}.", f"{grp}-", f"{grp}_", f"{grp}/"))
        for grp in allowed_groups
    )


def _index_components(
    sbom: Mapping[str, Any],
    label: str,
) -> tuple[dict[str, Mapping[str, Any]] | None, str | None]:
    """Index CycloneDX components by canonical identity."""
    raw_components = sbom.get("components")
    if not isinstance(raw_components, Sequence) or isinstance(raw_components, (str, bytes)):
        return None, f"{label} SBOM 'components' must be a list."
    indexed: dict[str, Mapping[str, Any]] = {}
    for idx, comp in enumerate(raw_components):
        if not isinstance(comp, Mapping):
            return None, f"{label} SBOM component at index {idx} is not an object."
        identity, _, _, _ = _component_identity(comp)
        if not identity:
            return None, f"{label} SBOM component at index {idx} is missing an identity."
        indexed[identity] = comp
    return indexed, None


def _compare_component_fields(
    old_comp: Mapping[str, Any],
    new_comp: Mapping[str, Any],
) -> tuple[str, ...]:
    """Return sorted field names that changed between two component snapshots."""
    changed: list[str] = []
    if old_comp.get("version") != new_comp.get("version"):
        changed.append("version")
    if _normalize_hashes(old_comp) != _normalize_hashes(new_comp):
        changed.append("hashes")
    if _normalize_licenses(old_comp) != _normalize_licenses(new_comp):
        changed.append("licenses")
    if old_comp.get("purl") != new_comp.get("purl"):
        changed.append("purl")
    if old_comp.get("type") != new_comp.get("type"):
        changed.append("type")
    return tuple(changed)


def diff_cyclonedx_sboms(
    old_sbom: Mapping[str, Any] | Path | str,
    new_sbom: Mapping[str, Any] | Path | str,
    *,
    allowed_first_party_groups: Sequence[str] = (
        "smartscript-depot",
        "smartscript_depot",
    ),
    allowed_identities: Sequence[str] = (),
    fail_on_new_third_party: bool = True,
) -> SbomDiffReport:
    """Diff two CycloneDX SBOMs and flag unexpected third-party dependencies."""
    old_data, old_err = _load_sbom_json(old_sbom, "Baseline")
    new_data, new_err = _load_sbom_json(new_sbom, "Target")
    load_errors = [err for err in (old_err, new_err) if err is not None]
    if load_errors or old_data is None or new_data is None:
        return SbomDiffReport(
            ok=False,
            added=(),
            removed=(),
            changed=(),
            unexpected_third_party=(),
            findings=tuple(load_errors),
        )

    old_map, old_idx_err = _index_components(old_data, "Baseline")
    new_map, new_idx_err = _index_components(new_data, "Target")
    idx_errors = [err for err in (old_idx_err, new_idx_err) if err is not None]
    if idx_errors or old_map is None or new_map is None:
        return SbomDiffReport(
            ok=False,
            added=(),
            removed=(),
            changed=(),
            unexpected_third_party=(),
            findings=tuple(idx_errors),
        )

    allowed_groups = frozenset(g.strip().lower() for g in allowed_first_party_groups if g.strip())
    allowed_ids = frozenset(i.strip() for i in allowed_identities if i.strip())

    added: list[ComponentChange] = []
    removed: list[ComponentChange] = []
    changed: list[ComponentChange] = []
    unexpected_third_party: list[str] = []
    findings: list[str] = []

    for identity in sorted(new_map.keys() - old_map.keys()):
        comp = new_map[identity]
        _, name, group, purl = _component_identity(comp)
        new_ver = comp.get("version")
        third_party = _is_third_party_component(
            identity=identity,
            name=name,
            group=group,
            purl=purl,
            allowed_groups=allowed_groups,
            allowed_identities=allowed_ids,
        )
        risk_flag = "unexpected_third_party" if third_party else None
        added.append(
            ComponentChange(
                identity=identity,
                name=name,
                group=group,
                purl=purl,
                change_type="added",
                old_version=None,
                new_version=str(new_ver) if new_ver is not None else None,
                changed_fields=(),
                is_third_party=third_party,
                risk_flag=risk_flag,
            )
        )
        if third_party:
            unexpected_third_party.append(identity)
            findings.append(
                f"Unexpected third-party dependency introduced: '{identity}'."
            )

    for identity in sorted(old_map.keys() - new_map.keys()):
        comp = old_map[identity]
        _, name, group, purl = _component_identity(comp)
        old_ver = comp.get("version")
        third_party = _is_third_party_component(
            identity=identity,
            name=name,
            group=group,
            purl=purl,
            allowed_groups=allowed_groups,
            allowed_identities=allowed_ids,
        )
        removed.append(
            ComponentChange(
                identity=identity,
                name=name,
                group=group,
                purl=purl,
                change_type="removed",
                old_version=str(old_ver) if old_ver is not None else None,
                new_version=None,
                changed_fields=(),
                is_third_party=third_party,
                risk_flag=None,
            )
        )

    for identity in sorted(old_map.keys() & new_map.keys()):
        old_comp = old_map[identity]
        new_comp = new_map[identity]
        diff_fields = _compare_component_fields(old_comp, new_comp)
        if not diff_fields:
            continue
        _, name, group, purl = _component_identity(new_comp)
        old_ver = old_comp.get("version")
        new_ver = new_comp.get("version")
        third_party = _is_third_party_component(
            identity=identity,
            name=name,
            group=group,
            purl=purl,
            allowed_groups=allowed_groups,
            allowed_identities=allowed_ids,
        )
        changed.append(
            ComponentChange(
                identity=identity,
                name=name,
                group=group,
                purl=purl,
                change_type="changed",
                old_version=str(old_ver) if old_ver is not None else None,
                new_version=str(new_ver) if new_ver is not None else None,
                changed_fields=diff_fields,
                is_third_party=third_party,
                risk_flag=None,
            )
        )

    ok = not (fail_on_new_third_party and bool(unexpected_third_party))
    return SbomDiffReport(
        ok=ok,
        added=tuple(added),
        removed=tuple(removed),
        changed=tuple(changed),
        unexpected_third_party=tuple(unexpected_third_party),
        findings=tuple(findings),
    )


__all__ = [
    "UTF8_BOM",
    "ComponentChange",
    "PackBuildError",
    "PackManifestEntry",
    "SbomDiffReport",
    "diff_cyclonedx_sboms",
]
