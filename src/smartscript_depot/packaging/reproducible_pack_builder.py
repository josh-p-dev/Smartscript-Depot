"""Deterministic reproducible pack tarball builder and CycloneDX SBOM diff auditor.

Pure Python 3.11+ stdlib only. Produces bit-for-bit reproducible ``.tar.gz``
archives across operating systems, file mtimes, and runs, and audits CycloneDX
SBOM diffs for newly introduced third-party dependencies or metadata drift.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import stat
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.packaging.semantic_diff_detector import (
    PackContractSnapshot,
    SemanticChange,
    SemanticDiffReport,
    detect_semantic_breaking_changes,
)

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
class ReproduciblePackReceipt:
    """Receipt returned after building a deterministic pack tarball."""

    archive_path: str
    sha384: str
    size_bytes: int
    file_count: int
    manifest_entries: tuple[PackManifestEntry, ...]
    built_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt into a JSON-compatible dictionary."""
        return {
            "archive_path": self.archive_path,
            "sha384": self.sha384,
            "size_bytes": self.size_bytes,
            "file_count": self.file_count,
            "manifest_entries": [entry.to_dict() for entry in self.manifest_entries],
            "built_at_utc": self.built_at_utc,
        }


@dataclass(frozen=True)
class ReproduciblePackVerification:
    """Result of verifying an existing pack tarball against its source directory."""

    ok: bool
    actual_sha384: str
    rebuilt_sha384: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "actual_sha384": self.actual_sha384,
            "rebuilt_sha384": self.rebuilt_sha384,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class PackZeroBomReceipt:
    """Result of scanning a pack tree or tarball for UTF-8 BOM prefixes."""

    ok: bool
    scanned_files: int
    bom_paths: tuple[str, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize zero-BOM verification receipt into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "scanned_files": self.scanned_files,
            "bom_paths": list(self.bom_paths),
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class CrossBuildReproducibilityReceipt:
    """Result of a cross-build on-disk reproducible pack tarball comparison."""

    ok: bool
    bit_identical: bool
    build_a_sha384: str
    build_b_sha384: str
    archive_size_bytes: int
    file_count: int
    zero_bom_verified: bool
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize cross-build receipt into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "bit_identical": self.bit_identical,
            "build_a_sha384": self.build_a_sha384,
            "build_b_sha384": self.build_b_sha384,
            "archive_size_bytes": self.archive_size_bytes,
            "file_count": self.file_count,
            "zero_bom_verified": self.zero_bom_verified,
            "errors": list(self.errors),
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


def _build_tarball_bytes(
    source_dir: Path | str,
    *,
    reject_utf8_bom: bool = False,
) -> tuple[bytes, tuple[PackManifestEntry, ...]]:
    """Build deterministic ``.tar.gz`` bytes and manifest entries in memory."""
    src_path = Path(source_dir)
    if not src_path.exists() or not src_path.is_dir():
        raise PackBuildError(
            f"Source directory does not exist or is not a directory: {source_dir}"
        )
    resolved_root = src_path.resolve(strict=True)
    collected, manifest_entries = _collect_pack_tree(
        resolved_root,
        reject_utf8_bom=reject_utf8_bom,
    )

    gz_buf = io.BytesIO()
    with (
        gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=gz_buf,
            mtime=0,
            compresslevel=9,
        ) as gz_file,
        tarfile.open(
            fileobj=gz_file,
            mode="w",
            format=tarfile.PAX_FORMAT,
        ) as tar,
    ):
        for rel_posix, is_dir, raw_bytes in collected:
            info = tarfile.TarInfo(name=rel_posix)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.pax_headers = {}
            if is_dir:
                info.type = tarfile.DIRTYPE
                info.mode = _NORMALIZED_DIR_MODE
                info.size = 0
                tar.addfile(info)
            else:
                assert raw_bytes is not None
                info.type = tarfile.REGTYPE
                info.mode = _NORMALIZED_FILE_MODE
                info.size = len(raw_bytes)
                tar.addfile(info, io.BytesIO(raw_bytes))

    return gz_buf.getvalue(), tuple(manifest_entries)


def build_reproducible_pack_tarball(
    source_dir: Path | str,
    output_path: Path | str,
    *,
    built_at_utc: str | None = None,
    reject_utf8_bom: bool = False,
) -> ReproduciblePackReceipt:
    """Build a bit-for-bit reproducible ``.tar.gz`` archive from ``source_dir``."""
    archive_bytes, manifest_entries = _build_tarball_bytes(
        source_dir,
        reject_utf8_bom=reject_utf8_bom,
    )
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(archive_bytes)

    archive_sha384 = hashlib.sha384(archive_bytes).hexdigest()
    timestamp = (
        built_at_utc
        if built_at_utc is not None
        else datetime.now(UTC).isoformat()
    )
    return ReproduciblePackReceipt(
        archive_path=str(out_path),
        sha384=archive_sha384,
        size_bytes=len(archive_bytes),
        file_count=len(manifest_entries),
        manifest_entries=manifest_entries,
        built_at_utc=timestamp,
    )


def verify_reproducible_pack_tarball(
    source_dir: Path | str,
    archive_path: Path | str,
    *,
    expected_sha384: str | None = None,
    reject_utf8_bom: bool = False,
) -> ReproduciblePackVerification:
    """Verify that ``archive_path`` matches a fresh deterministic rebuild."""
    arch_path = Path(archive_path)
    if not arch_path.is_file():
        return ReproduciblePackVerification(
            ok=False,
            actual_sha384="",
            rebuilt_sha384="",
            errors=(f"Archive file does not exist: {archive_path}",),
        )

    actual_bytes = arch_path.read_bytes()
    actual_sha384 = hashlib.sha384(actual_bytes).hexdigest()

    try:
        rebuilt_bytes, _ = _build_tarball_bytes(
            source_dir,
            reject_utf8_bom=reject_utf8_bom,
        )
    except PackBuildError as exc:
        return ReproduciblePackVerification(
            ok=False,
            actual_sha384=actual_sha384,
            rebuilt_sha384="",
            errors=(str(exc),),
        )

    rebuilt_sha384 = hashlib.sha384(rebuilt_bytes).hexdigest()
    errors: list[str] = []

    if not hmac.compare_digest(actual_sha384, rebuilt_sha384) or actual_bytes != rebuilt_bytes:
        errors.append(
            f"Archive is not reproducible: actual sha384={actual_sha384} "
            f"!= rebuilt sha384={rebuilt_sha384}."
        )

    if expected_sha384 is not None:
        normalized_expected = expected_sha384.strip().lower()
        if not hmac.compare_digest(actual_sha384, normalized_expected):
            errors.append(
                f"Archive sha384 mismatch: actual={actual_sha384} "
                f"!= expected={normalized_expected}."
            )

    return ReproduciblePackVerification(
        ok=len(errors) == 0,
        actual_sha384=actual_sha384,
        rebuilt_sha384=rebuilt_sha384,
        errors=tuple(errors),
    )


def verify_pack_tree_zero_bom(source_dir: Path | str) -> PackZeroBomReceipt:
    """Scan an on-disk pack tree and fail closed if any regular file starts with UTF-8 BOM."""
    src_path = Path(source_dir)
    if not src_path.exists() or not src_path.is_dir():
        return PackZeroBomReceipt(
            ok=False,
            scanned_files=0,
            bom_paths=(),
            errors=(f"Source directory does not exist or is not a directory: {source_dir}",),
        )
    try:
        resolved_root = src_path.resolve(strict=True)
        collected, _ = _collect_pack_tree(resolved_root, reject_utf8_bom=False)
    except (PackBuildError, OSError) as exc:
        return PackZeroBomReceipt(
            ok=False,
            scanned_files=0,
            bom_paths=(),
            errors=(str(exc),),
        )

    scanned_files = 0
    bom_paths: list[str] = []
    for rel_posix, is_dir, raw_bytes in collected:
        if is_dir or raw_bytes is None:
            continue
        scanned_files += 1
        if raw_bytes.startswith(UTF8_BOM):
            bom_paths.append(rel_posix)

    bom_paths.sort()
    errors = tuple(
        f"UTF-8 BOM detected in reproducible pack file: {path}" for path in bom_paths
    )
    return PackZeroBomReceipt(
        ok=len(bom_paths) == 0 and not errors,
        scanned_files=scanned_files,
        bom_paths=tuple(bom_paths),
        errors=errors,
    )


def verify_tarball_zero_bom(archive_path: Path | str) -> PackZeroBomReceipt:
    """Inspect a ``.tar.gz`` archive on disk and fail closed on any UTF-8 BOM member."""
    arch_path = Path(archive_path)
    if not arch_path.is_file():
        return PackZeroBomReceipt(
            ok=False,
            scanned_files=0,
            bom_paths=(),
            errors=(f"Archive file does not exist: {archive_path}",),
        )

    scanned_files = 0
    bom_paths: list[str] = []
    errors: list[str] = []
    try:
        with tarfile.open(arch_path, mode="r:gz") as tar:
            for member in tar.getmembers():
                try:
                    _validate_rel_posix(member.name)
                except PackBuildError as exc:
                    errors.append(str(exc))
                    continue
                if not member.isfile():
                    continue
                scanned_files += 1
                extracted = tar.extractfile(member)
                if extracted is None:
                    errors.append(f"Unable to read archive member: {member.name}")
                    continue
                prefix = extracted.read(len(UTF8_BOM))
                if prefix.startswith(UTF8_BOM):
                    bom_paths.append(member.name)
    except (tarfile.TarError, OSError, EOFError) as exc:
        errors.append(f"Failed to inspect tarball {archive_path}: {exc}")

    bom_paths.sort()
    for path in bom_paths:
        errors.append(f"UTF-8 BOM detected in tarball member: {path}")

    return PackZeroBomReceipt(
        ok=len(bom_paths) == 0 and not errors,
        scanned_files=scanned_files,
        bom_paths=tuple(bom_paths),
        errors=tuple(errors),
    )


def verify_cross_build_reproducibility(
    source_dir_a: Path | str,
    source_dir_b: Path | str,
    output_dir: Path | str,
    *,
    reject_utf8_bom: bool = True,
) -> CrossBuildReproducibilityReceipt:
    """Build two on-disk tarballs from separate trees and prove byte-for-byte parity."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_a = out_dir / "build_a.tar.gz"
    archive_b = out_dir / "build_b.tar.gz"

    errors: list[str] = []
    try:
        receipt_a = build_reproducible_pack_tarball(
            source_dir_a,
            archive_a,
            reject_utf8_bom=reject_utf8_bom,
        )
    except (PackBuildError, OSError) as exc:
        errors.append(f"Build A failed: {exc}")
        return CrossBuildReproducibilityReceipt(
            ok=False,
            bit_identical=False,
            build_a_sha384="",
            build_b_sha384="",
            archive_size_bytes=0,
            file_count=0,
            zero_bom_verified=False,
            errors=tuple(errors),
        )

    try:
        build_reproducible_pack_tarball(
            source_dir_b,
            archive_b,
            reject_utf8_bom=reject_utf8_bom,
        )
    except (PackBuildError, OSError) as exc:
        errors.append(f"Build B failed: {exc}")
        return CrossBuildReproducibilityReceipt(
            ok=False,
            bit_identical=False,
            build_a_sha384=receipt_a.sha384,
            build_b_sha384="",
            archive_size_bytes=receipt_a.size_bytes,
            file_count=receipt_a.file_count,
            zero_bom_verified=False,
            errors=tuple(errors),
        )

    bytes_a = archive_a.read_bytes()
    bytes_b = archive_b.read_bytes()
    sha384_a = hashlib.sha384(bytes_a).hexdigest()
    sha384_b = hashlib.sha384(bytes_b).hexdigest()

    digest_match = hmac.compare_digest(sha384_a, sha384_b)
    bit_identical = digest_match and bytes_a == bytes_b
    if not bit_identical:
        errors.append(
            f"Cross-build archives diverged: build_a={sha384_a} != build_b={sha384_b}."
        )

    zero_bom_verified = False
    if reject_utf8_bom:
        bom_a = verify_tarball_zero_bom(archive_a)
        bom_b = verify_tarball_zero_bom(archive_b)
        zero_bom_verified = bom_a.ok and bom_b.ok
        if not bom_a.ok:
            errors.extend(f"Build A zero-BOM check failed: {err}" for err in bom_a.errors)
        if not bom_b.ok:
            errors.extend(f"Build B zero-BOM check failed: {err}" for err in bom_b.errors)

    ok = bit_identical and (zero_bom_verified if reject_utf8_bom else True) and not errors
    return CrossBuildReproducibilityReceipt(
        ok=ok,
        bit_identical=bit_identical,
        build_a_sha384=sha384_a,
        build_b_sha384=sha384_b,
        archive_size_bytes=len(bytes_a),
        file_count=receipt_a.file_count,
        zero_bom_verified=zero_bom_verified,
        errors=tuple(errors),
    )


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


def verify_pack_semantic_compatibility(
    baseline_manifest: PackContractSnapshot | Mapping[str, Any] | Path | str,
    target_manifest: PackContractSnapshot | Mapping[str, Any] | Path | str,
    *,
    computed_at_utc: str | None = None,
) -> SemanticDiffReport:
    """Verify semantic compatibility between two pack contract manifests."""
    return detect_semantic_breaking_changes(
        baseline_manifest,
        target_manifest,
        computed_at_utc=computed_at_utc,
    )


__all__ = [
    "UTF8_BOM",
    "ComponentChange",
    "CrossBuildReproducibilityReceipt",
    "PackBuildError",
    "PackContractSnapshot",
    "PackManifestEntry",
    "PackZeroBomReceipt",
    "ReproduciblePackReceipt",
    "ReproduciblePackVerification",
    "SbomDiffReport",
    "SemanticChange",
    "SemanticDiffReport",
    "build_reproducible_pack_tarball",
    "detect_semantic_breaking_changes",
    "diff_cyclonedx_sboms",
    "verify_cross_build_reproducibility",
    "verify_pack_semantic_compatibility",
    "verify_pack_tree_zero_bom",
    "verify_reproducible_pack_tarball",
    "verify_tarball_zero_bom",
]
