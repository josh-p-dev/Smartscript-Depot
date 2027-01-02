"""Deterministic offline air-gapped mirror bundle exporter and path-safe verifier.

Pure Python 3.11+ stdlib implementation. Produces byte-for-byte reproducible
``.tar.gz`` mirror bundles containing sharded ``depot_index.v2`` files, packs,
optional KRL files, optional PQC envelopes, and a canonical
``bundle_manifest.json`` with per-member SHA-384 digests.

Verification and extraction are strictly fail-closed and never invoke
``tarfile.extractall()``.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import re
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import smartscript_depot
from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.mirror.mirror_gc_compactor import (
    MirrorGCPlan,
    MirrorGCReceipt,
    compact_offline_mirror,
    plan_mirror_gc,
)

__all__ = [
    "AIRGAP_BUNDLE_SCHEMA_VERSION",
    "BUNDLE_MANIFEST_NAME",
    "AirgapBundleExportReceipt",
    "AirgapBundleVerificationReport",
    "MirrorGCPlan",
    "MirrorGCReceipt",
    "compact_offline_mirror",
    "export_airgap_mirror_bundle",
    "extract_airgap_mirror_bundle",
    "fetch_and_extract_http_airgap_bundle",
    "plan_mirror_gc",
    "verify_airgap_mirror_bundle",
]

AIRGAP_BUNDLE_SCHEMA_VERSION = "airgap_mirror_bundle.v1"
BUNDLE_MANIFEST_NAME = "bundle_manifest.json"
_DEFAULT_GENERATED_UTC = "1970-01-01T00:00:00Z"
_HASH_CHUNK_SIZE = 65536
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


@dataclass(frozen=True)
class AirgapBundleVerificationReport:
    """Fail-closed verification report for an air-gapped mirror bundle."""

    valid: bool
    errors: tuple[str, ...]
    member_count: int
    manifest_sha384: str
    bundle_sha384: str


@dataclass(frozen=True)
class AirgapBundleExportReceipt:
    """Receipt returned after exporting an air-gapped mirror bundle."""

    bundle_path: str
    member_count: int
    manifest_sha384: str
    bundle_sha384: str
    size_bytes: int


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


sha384_hex = _sha384_hex


def _resolve_depot_version(depot_version: str | None) -> str:
    if depot_version is not None:
        return depot_version
    version = getattr(smartscript_depot, "__version__", None)
    return version if isinstance(version, str) and version else "0.5.0"


def _validate_member_path(raw_path: Any) -> str | None:
    """Return an error message if *raw_path* is not a safe relative POSIX path."""
    if not isinstance(raw_path, str) or not raw_path or not raw_path.strip():
        return "must be a non-empty relative POSIX path"
    if "\x00" in raw_path:
        return "must not contain null bytes"
    if "\\" in raw_path:
        return "must not contain backslashes"
    if raw_path.startswith("/"):
        return "must not be an absolute path"
    parts = raw_path.split("/")
    if any(part == "" for part in parts):
        return "must not contain empty path segments"
    if any(part in {".", ".."} for part in parts):
        return "must not contain '.' or '..' path segments"
    if ":" in parts[0]:
        return "must not contain a drive prefix"
    return None


validate_member_path = _validate_member_path


def _add_member(
    members: dict[str, tuple[bytes, str]],
    rel_posix: str,
    data: bytes,
    kind: str,
) -> None:
    path_err = _validate_member_path(rel_posix)
    if path_err is not None:
        msg = f"Invalid bundle member path {rel_posix!r}: {path_err}"
        raise ValueError(msg)
    if rel_posix == BUNDLE_MANIFEST_NAME:
        msg = f"Member path collides with reserved {BUNDLE_MANIFEST_NAME!r}"
        raise ValueError(msg)
    if rel_posix in members:
        msg = f"Duplicate bundle member path: {rel_posix!r}"
        raise ValueError(msg)
    members[rel_posix] = (data, kind)


def _collect_directory_members(
    directory: Path | str,
    *,
    prefix: str,
    kind: str,
    members: dict[str, tuple[bytes, str]],
) -> None:
    root = Path(directory).resolve()
    if not root.is_dir():
        msg = f"{prefix}_dir must be an existing directory"
        raise ValueError(msg)
    files: list[tuple[str, Path]] = []
    for candidate in root.rglob("*"):
        if candidate.is_symlink():
            msg = f"Symlinks are not permitted in {prefix}_dir: {candidate.name}"
            raise ValueError(msg)
        if not candidate.is_file():
            continue
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            msg = f"File escapes {prefix}_dir: {candidate.name}"
            raise ValueError(msg)
        rel_posix = f"{prefix}/{resolved.relative_to(root).as_posix()}"
        files.append((rel_posix, resolved))
    files.sort(key=lambda item: item[0])
    for rel_posix, file_path in files:
        _add_member(members, rel_posix, file_path.read_bytes(), kind)


def _collect_file_list_members(
    paths: Sequence[Path | str],
    *,
    prefix: str,
    kind: str,
    members: dict[str, tuple[bytes, str]],
) -> None:
    resolved_items: list[tuple[str, Path]] = []
    for raw in paths:
        path = Path(raw)
        if path.is_symlink():
            msg = f"Symlinks are not permitted in {kind} paths: {path.name}"
            raise ValueError(msg)
        resolved = path.resolve()
        if not resolved.is_file():
            msg = f"{kind} path must be an existing file: {path.name}"
            raise ValueError(msg)
        resolved_items.append((f"{prefix}/{resolved.name}", resolved))
    resolved_items.sort(key=lambda item: item[0])
    for rel_posix, file_path in resolved_items:
        _add_member(members, rel_posix, file_path.read_bytes(), kind)


def _collect_extra_members(
    extra_members: Mapping[str, bytes | Path | str],
    members: dict[str, tuple[bytes, str]],
) -> None:
    for rel_posix in sorted(extra_members):
        payload = extra_members[rel_posix]
        if isinstance(payload, bytes):
            data = payload
        else:
            file_path = Path(payload)
            if file_path.is_symlink() or not file_path.is_file():
                msg = f"Extra member source must be a regular file: {rel_posix!r}"
                raise ValueError(msg)
            data = file_path.read_bytes()
        _add_member(members, rel_posix, data, "extra")


def _write_deterministic_tar_gz(entries: Sequence[tuple[str, bytes]]) -> bytes:
    """Serialize sorted ``(posix_path, data)`` pairs to a reproducible ``.tar.gz``."""
    raw_buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz_file,
        tarfile.open(mode="w", fileobj=gz_file, format=tarfile.USTAR_FORMAT) as tf,
    ):
        for rel_posix, data in sorted(entries, key=lambda item: item[0]):
            info = tarfile.TarInfo(name=rel_posix)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            tf.addfile(info, io.BytesIO(data))
    return raw_buf.getvalue()


write_deterministic_tar_gz = _write_deterministic_tar_gz


def export_airgap_mirror_bundle(
    output_path: Path | str,
    *,
    index_dir: Path | str | None = None,
    packs_dir: Path | str | None = None,
    krl_paths: Sequence[Path | str] | None = None,
    envelope_paths: Sequence[Path | str] | None = None,
    extra_members: Mapping[str, bytes | Path | str] | None = None,
    depot_version: str | None = None,
    generated_utc: str | None = None,
) -> AirgapBundleExportReceipt:
    """Export a deterministic, self-contained offline ``.tar.gz`` mirror bundle."""
    members: dict[str, tuple[bytes, str]] = {}
    if index_dir is not None:
        _collect_directory_members(index_dir, prefix="index", kind="index", members=members)
    if packs_dir is not None:
        _collect_directory_members(packs_dir, prefix="packs", kind="pack", members=members)
    if krl_paths is not None:
        _collect_file_list_members(krl_paths, prefix="krl", kind="krl", members=members)
    if envelope_paths is not None:
        _collect_file_list_members(
            envelope_paths,
            prefix="envelopes",
            kind="envelope",
            members=members,
        )
    if extra_members is not None:
        _collect_extra_members(extra_members, members)

    sorted_paths = sorted(members)
    manifest_members = [
        {
            "path": rel_posix,
            "sha384": _sha384_hex(members[rel_posix][0]),
            "size_bytes": len(members[rel_posix][0]),
            "kind": members[rel_posix][1],
        }
        for rel_posix in sorted_paths
    ]
    manifest_obj: dict[str, Any] = {
        "schema_version": AIRGAP_BUNDLE_SCHEMA_VERSION,
        "depot_version": _resolve_depot_version(depot_version),
        "generated_utc": (
            generated_utc if generated_utc is not None else _DEFAULT_GENERATED_UTC
        ),
        "member_count": len(manifest_members),
        "members": manifest_members,
    }
    manifest_bytes = canonical_json_bytes(manifest_obj)
    manifest_sha384 = _sha384_hex(manifest_bytes)

    archive_entries: list[tuple[str, bytes]] = [(BUNDLE_MANIFEST_NAME, manifest_bytes)]
    archive_entries.extend((rel_posix, members[rel_posix][0]) for rel_posix in sorted_paths)
    archive_bytes = _write_deterministic_tar_gz(archive_entries)

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(archive_bytes)

    return AirgapBundleExportReceipt(
        bundle_path=out_path.as_posix(),
        member_count=len(manifest_members),
        manifest_sha384=manifest_sha384,
        bundle_sha384=_sha384_hex(archive_bytes),
        size_bytes=len(archive_bytes),
    )


def _read_tar_members_strict(
    raw_bytes: bytes,
    errors: list[str],
) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    seen_normalized: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                raw_name = member.name
                path_err = _validate_member_path(raw_name)
                if path_err is not None:
                    errors.append(f"member {raw_name!r}: {path_err}")
                    continue
                if not member.isreg():
                    errors.append(
                        f"member {raw_name!r}: non-regular file type {member.type!r} is forbidden"
                    )
                    continue
                normalized = PurePosixPath(raw_name).as_posix()
                if raw_name in extracted or normalized in seen_normalized:
                    errors.append(f"member {raw_name!r}: duplicate archive member")
                    continue
                seen_normalized.add(normalized)
                handle = tf.extractfile(member)
                if handle is None:
                    errors.append(f"member {raw_name!r}: unable to read regular file stream")
                    continue
                extracted[raw_name] = handle.read()
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, OSError, EOFError) as exc:
        errors.append(f"archive: corrupted or unreadable tar.gz ({exc})")
    return extracted


def _parse_manifest_entries(
    manifest_obj: Mapping[str, Any],
    errors: list[str],
) -> dict[str, tuple[str, int]]:
    if manifest_obj.get("schema_version") != AIRGAP_BUNDLE_SCHEMA_VERSION:
        errors.append(
            f"manifest.schema_version: expected {AIRGAP_BUNDLE_SCHEMA_VERSION!r}"
        )
    raw_members = manifest_obj.get("members")
    if not isinstance(raw_members, list):
        errors.append("manifest.members: must be a list")
        return {}

    expected_count = manifest_obj.get("member_count")
    if (
        expected_count is not None
        and (isinstance(expected_count, bool) or expected_count != len(raw_members))
    ):
        errors.append("manifest.member_count: does not match len(members)")

    expected: dict[str, tuple[str, int]] = {}
    for idx, entry in enumerate(raw_members):
        prefix = f"manifest.members[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: must be a JSON object")
            continue
        rel_path = entry.get("path")
        path_err = _validate_member_path(rel_path)
        if path_err is not None or not isinstance(rel_path, str):
            errors.append(f"{prefix}.path: {path_err or 'must be a string'}")
            continue
        if rel_path == BUNDLE_MANIFEST_NAME:
            errors.append(f"{prefix}.path: must not list {BUNDLE_MANIFEST_NAME!r}")
            continue
        if rel_path in expected:
            errors.append(f"{prefix}.path: duplicate manifest entry {rel_path!r}")
            continue
        digest = entry.get("sha384")
        if not isinstance(digest, str) or not _SHA384_HEX_RE.match(digest):
            errors.append(f"{prefix}.sha384: must be a 96-character lowercase hex digest")
            continue
        size_bytes = entry.get("size_bytes")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            errors.append(f"{prefix}.size_bytes: must be a non-negative integer")
            continue
        expected[rel_path] = (digest, size_bytes)
    return expected


def _inspect_and_verify_bundle(
    bundle_path: Path | str,
) -> tuple[AirgapBundleVerificationReport, dict[str, bytes]]:
    path = Path(bundle_path)
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        report = AirgapBundleVerificationReport(
            valid=False,
            errors=(f"bundle: unable to read archive ({exc})",),
            member_count=0,
            manifest_sha384="",
            bundle_sha384="",
        )
        return report, {}

    bundle_sha384 = _sha384_hex(raw_bytes)
    errors: list[str] = []
    extracted = _read_tar_members_strict(raw_bytes, errors)

    if BUNDLE_MANIFEST_NAME not in extracted:
        errors.append(f"manifest: missing {BUNDLE_MANIFEST_NAME!r}")
        report = AirgapBundleVerificationReport(
            valid=False,
            errors=tuple(errors),
            member_count=0,
            manifest_sha384="",
            bundle_sha384=bundle_sha384,
        )
        return report, {}

    manifest_bytes = extracted[BUNDLE_MANIFEST_NAME]
    manifest_sha384 = _sha384_hex(manifest_bytes)
    try:
        manifest_obj = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"manifest: invalid JSON ({exc})")
        report = AirgapBundleVerificationReport(
            valid=False,
            errors=tuple(errors),
            member_count=0,
            manifest_sha384=manifest_sha384,
            bundle_sha384=bundle_sha384,
        )
        return report, {}

    if not isinstance(manifest_obj, dict):
        errors.append("manifest: top-level JSON value must be an object")
        report = AirgapBundleVerificationReport(
            valid=False,
            errors=tuple(errors),
            member_count=0,
            manifest_sha384=manifest_sha384,
            bundle_sha384=bundle_sha384,
        )
        return report, {}

    expected_members = _parse_manifest_entries(manifest_obj, errors)
    actual_paths = {name for name in extracted if name != BUNDLE_MANIFEST_NAME}
    expected_paths = set(expected_members)

    for missing in sorted(expected_paths - actual_paths):
        errors.append(f"member {missing!r}: listed in manifest but missing from archive")
    for extra in sorted(actual_paths - expected_paths):
        errors.append(f"member {extra!r}: present in archive but unlisted in manifest")

    for rel_path in sorted(expected_paths & actual_paths):
        expected_digest, expected_size = expected_members[rel_path]
        data = extracted[rel_path]
        if len(data) != expected_size:
            errors.append(
                f"member {rel_path!r}: size mismatch "
                f"(expected {expected_size}, got {len(data)})"
            )
        actual_digest = _sha384_hex(data)
        if actual_digest != expected_digest:
            errors.append(
                f"member {rel_path!r}: sha384 mismatch "
                f"(expected {expected_digest}, got {actual_digest})"
            )

    report = AirgapBundleVerificationReport(
        valid=not errors,
        errors=tuple(errors),
        member_count=len(expected_members),
        manifest_sha384=manifest_sha384,
        bundle_sha384=bundle_sha384,
    )
    return report, extracted


def verify_airgap_mirror_bundle(
    bundle_path: Path | str,
) -> AirgapBundleVerificationReport:
    """Verify an air-gapped mirror bundle fail-closed without extracting it."""
    report, _ = _inspect_and_verify_bundle(bundle_path)
    return report


def extract_airgap_mirror_bundle(
    bundle_path: Path | str,
    dest_dir: Path | str,
) -> AirgapBundleVerificationReport:
    """Verify an entire bundle fail-closed, then extract all files safely.

    Zero bytes are written to *dest_dir* if verification fails. Never invokes
    ``tarfile.extractall()``.
    """
    report, extracted = _inspect_and_verify_bundle(bundle_path)
    if not report.valid:
        return report

    dest_root = Path(dest_dir).resolve()
    planned_writes: list[tuple[Path, bytes]] = []
    for rel_posix in sorted(extracted):
        target = (dest_root / rel_posix).resolve()
        if not target.is_relative_to(dest_root):
            return AirgapBundleVerificationReport(
                valid=False,
                errors=(f"member {rel_posix!r}: resolved target escapes dest_dir",),
                member_count=report.member_count,
                manifest_sha384=report.manifest_sha384,
                bundle_sha384=report.bundle_sha384,
            )
        planned_writes.append((target, extracted[rel_posix]))

    dest_root.mkdir(parents=True, exist_ok=True)
    for target, data in planned_writes:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    return report


def _validate_bundle_url(
    bundle_url: str,
    *,
    allow_loopback_only: bool,
) -> tuple[str | None, str | None]:
    if not isinstance(bundle_url, str) or not bundle_url.strip():
        return None, "url: must be a non-empty http or https URL"
    parsed = urllib.parse.urlsplit(bundle_url)
    if parsed.scheme not in {"http", "https"}:
        return None, f"url: unsupported scheme {parsed.scheme!r} (only http/https allowed)"
    if not parsed.hostname:
        return None, "url: missing hostname"
    if allow_loopback_only and parsed.hostname != "127.0.0.1":
        return (
            None,
            f"url: non-loopback host rejected (expected 127.0.0.1): {parsed.hostname!r}",
        )
    return parsed.scheme, None


def _download_http_airgap_bundle(
    bundle_url: str,
    scheme: str,
    dest_path: Path,
    *,
    timeout_s: float,
) -> tuple[str | None, str | None]:
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPHandler()]
    if scheme == "https":
        handlers.append(urllib.request.HTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    hasher = hashlib.sha384()
    try:
        with opener.open(bundle_url, timeout=timeout_s) as response, dest_path.open("wb") as out_fh:
            while chunk := response.read(_HASH_CHUNK_SIZE):
                hasher.update(chunk)
                out_fh.write(chunk)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, f"http: failed to fetch bundle ({exc})"
    return hasher.hexdigest(), None


def fetch_and_extract_http_airgap_bundle(
    bundle_url: str,
    dest_dir: Path | str,
    *,
    expected_bundle_sha384: str | None = None,
    expected_manifest_sha384: str | None = None,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
) -> AirgapBundleVerificationReport:
    """Fetch an air-gap bundle over HTTP(S), verify SHA-384, and extract fail-closed.

    Downloads into an isolated temporary directory and verifies archive integrity,
    manifest validity, member paths, and optional SHA-384 expectations before
    writing a single byte to *dest_dir*. On any error, *dest_dir* remains untouched.
    """
    scheme, url_err = _validate_bundle_url(
        bundle_url,
        allow_loopback_only=allow_loopback_only,
    )
    if url_err is not None or scheme is None:
        return AirgapBundleVerificationReport(
            valid=False,
            errors=(url_err or "url: invalid bundle URL",),
            member_count=0,
            manifest_sha384="",
            bundle_sha384="",
        )
    if timeout_s <= 0:
        return AirgapBundleVerificationReport(
            valid=False,
            errors=(f"timeout_s: must be positive, got {timeout_s!r}",),
            member_count=0,
            manifest_sha384="",
            bundle_sha384="",
        )
    if expected_bundle_sha384 is not None and not _SHA384_HEX_RE.match(expected_bundle_sha384):
        return AirgapBundleVerificationReport(
            valid=False,
            errors=("expected_bundle_sha384: must be a 96-character lowercase hex digest",),
            member_count=0,
            manifest_sha384="",
            bundle_sha384="",
        )
    if expected_manifest_sha384 is not None and not _SHA384_HEX_RE.match(expected_manifest_sha384):
        return AirgapBundleVerificationReport(
            valid=False,
            errors=("expected_manifest_sha384: must be a 96-character lowercase hex digest",),
            member_count=0,
            manifest_sha384="",
            bundle_sha384="",
        )

    with tempfile.TemporaryDirectory(prefix="airgap_bundle_http_dl_") as dl_dir_str:
        downloaded_bundle = Path(dl_dir_str) / "downloaded_bundle.tar.gz"
        actual_bundle_sha384, dl_err = _download_http_airgap_bundle(
            bundle_url,
            scheme,
            downloaded_bundle,
            timeout_s=timeout_s,
        )
        if dl_err is not None or actual_bundle_sha384 is None:
            return AirgapBundleVerificationReport(
                valid=False,
                errors=(dl_err or "http: download failed",),
                member_count=0,
                manifest_sha384="",
                bundle_sha384="",
            )
        if expected_bundle_sha384 is not None and not hmac.compare_digest(
            actual_bundle_sha384,
            expected_bundle_sha384,
        ):
            return AirgapBundleVerificationReport(
                valid=False,
                errors=(
                    (
                        "bundle: sha384 mismatch "
                        f"(expected {expected_bundle_sha384}, got {actual_bundle_sha384})"
                    ),
                ),
                member_count=0,
                manifest_sha384="",
                bundle_sha384=actual_bundle_sha384,
            )
        report, _ = _inspect_and_verify_bundle(downloaded_bundle)
        if not report.valid:
            return report
        if expected_manifest_sha384 is not None and not hmac.compare_digest(
            report.manifest_sha384,
            expected_manifest_sha384,
        ):
            return AirgapBundleVerificationReport(
                valid=False,
                errors=(
                    (
                        "manifest: sha384 mismatch "
                        f"(expected {expected_manifest_sha384}, got {report.manifest_sha384})"
                    ),
                ),
                member_count=report.member_count,
                manifest_sha384=report.manifest_sha384,
                bundle_sha384=report.bundle_sha384,
            )
        return extract_airgap_mirror_bundle(downloaded_bundle, dest_dir)
