"""Signed offline ``.sspack`` archive export, verification, and atomic import.

Pure Python 3.11+ stdlib implementation supporting both deterministic
``tar.gz`` and ``zip`` containers with canonical JSON manifests and
HMAC-SHA-384 signature envelopes.

Verification and import are strictly fail-closed and never invoke
``tarfile.extractall()`` or ``zipfile.extractall()``.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.feed.airgap_mirror_bundle import (
    sha384_hex,
    validate_member_path,
    write_deterministic_tar_gz,
)

__all__ = [
    "SSPACK_MANIFEST_NAME",
    "SSPACK_SCHEMA_VERSION",
    "SSPACK_SIGNATURE_ALG",
    "SSPACK_SIGNATURE_NAME",
    "SSPACK_SIGNATURE_SCHEMA_VERSION",
    "SSPackExportReceipt",
    "SSPackVerificationReport",
    "export_sspack",
    "import_sspack",
    "verify_sspack",
]

SSPACK_SCHEMA_VERSION = "sspack.v1"
SSPACK_SIGNATURE_SCHEMA_VERSION = "sspack_signature.v1"
SSPACK_MANIFEST_NAME = "sspack_manifest.json"
SSPACK_SIGNATURE_NAME = "sspack_signature.json"
SSPACK_SIGNATURE_ALG = "hmac-sha384"

_DEFAULT_GENERATED_UTC = "1970-01-01T00:00:00Z"
_ZIP_FIXED_DATE_TIME = (1980, 1, 1, 0, 0, 0)
_ZIP_REGULAR_FILE_ATTR = 0o100644 << 16
_GZIP_MAGIC = b"\x1f\x8b"
_ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06")
_RESERVED_NAMES = frozenset({SSPACK_MANIFEST_NAME, SSPACK_SIGNATURE_NAME})
_SUPPORTED_FORMATS = frozenset({"tar.gz", "zip"})
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


@dataclass(frozen=True)
class SSPackExportReceipt:
    """Receipt returned after exporting a signed ``.sspack`` archive."""

    archive_path: str
    archive_format: str
    pack_id: str
    version: str
    member_count: int
    manifest_sha384: str
    archive_sha384: str
    signature_sha384: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this export receipt to a JSON-friendly dictionary."""
        return {
            "archive_path": self.archive_path,
            "archive_format": self.archive_format,
            "pack_id": self.pack_id,
            "version": self.version,
            "member_count": self.member_count,
            "manifest_sha384": self.manifest_sha384,
            "archive_sha384": self.archive_sha384,
            "signature_sha384": self.signature_sha384,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class SSPackVerificationReport:
    """Fail-closed verification report for a signed ``.sspack`` archive."""

    valid: bool
    errors: tuple[str, ...]
    pack_id: str
    version: str
    archive_format: str
    member_count: int
    manifest_sha384: str
    archive_sha384: str
    signature_verified: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this verification report to a JSON-friendly dictionary."""
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "pack_id": self.pack_id,
            "version": self.version,
            "archive_format": self.archive_format,
            "member_count": self.member_count,
            "manifest_sha384": self.manifest_sha384,
            "archive_sha384": self.archive_sha384,
            "signature_verified": self.signature_verified,
        }


def _normalize_signing_key(signing_key: bytes | str) -> bytes:
    if isinstance(signing_key, bytes):
        if not signing_key:
            msg = "signing_key must not be empty"
            raise ValueError(msg)
        return signing_key
    if isinstance(signing_key, str):
        if not signing_key or not signing_key.strip():
            msg = "signing_key must not be empty"
            raise ValueError(msg)
        return signing_key.encode("utf-8")
    msg = "signing_key must be non-empty bytes or str"
    raise ValueError(msg)


def _validate_non_empty_label(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        msg = f"{name} must be a non-empty string"
        raise ValueError(msg)
    return value


def _add_member(collector: dict[str, bytes], rel_posix: str, data: bytes) -> None:
    path_err = validate_member_path(rel_posix)
    if path_err is not None:
        msg = f"Invalid archive member path {rel_posix!r}: {path_err}"
        raise ValueError(msg)
    if rel_posix in _RESERVED_NAMES:
        msg = f"Member path collides with reserved {rel_posix!r}"
        raise ValueError(msg)
    normalized = PurePosixPath(rel_posix).as_posix()
    if rel_posix in collector or normalized in collector:
        msg = f"Duplicate archive member path: {rel_posix!r}"
        raise ValueError(msg)
    collector[rel_posix] = data


def _collect_pack_dir(pack_dir: Path | str, collector: dict[str, bytes]) -> None:
    root = Path(pack_dir).resolve()
    if not root.is_dir():
        msg = "pack_dir must be an existing directory"
        raise ValueError(msg)
    items: list[tuple[str, Path]] = []
    for candidate in root.rglob("*"):
        if candidate.is_symlink():
            msg = f"Symlinks are not permitted in pack_dir: {candidate.name}"
            raise ValueError(msg)
        if not candidate.is_file():
            continue
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            msg = f"File escapes pack_dir: {candidate.name}"
            raise ValueError(msg)
        items.append((resolved.relative_to(root).as_posix(), resolved))
    items.sort(key=lambda item: item[0])
    for rel_posix, file_path in items:
        _add_member(collector, rel_posix, file_path.read_bytes())


def _collect_explicit_members(
    members: Mapping[str, bytes | Path | str],
    collector: dict[str, bytes],
) -> None:
    for rel_posix in sorted(members):
        payload = members[rel_posix]
        if isinstance(payload, bytes):
            data = payload
        elif isinstance(payload, (Path, str)):
            file_path = Path(payload)
            if file_path.is_symlink() or not file_path.is_file():
                msg = f"Member source must be a regular file: {rel_posix!r}"
                raise ValueError(msg)
            data = file_path.read_bytes()
        else:
            msg = f"Member payload for {rel_posix!r} must be bytes, Path, or str"
            raise TypeError(msg)
        _add_member(collector, rel_posix, data)


def _write_deterministic_zip(entries: Sequence[tuple[str, bytes]]) -> bytes:
    raw_buf = io.BytesIO()
    with zipfile.ZipFile(raw_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix, data in sorted(entries, key=lambda item: item[0]):
            info = zipfile.ZipInfo(filename=rel_posix, date_time=_ZIP_FIXED_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = _ZIP_REGULAR_FILE_ATTR
            zf.writestr(info, data)
    return raw_buf.getvalue()


def _sign_envelope(unsigned_envelope: Mapping[str, Any], key_bytes: bytes) -> str:
    return hmac.new(
        key_bytes,
        canonical_json_bytes(unsigned_envelope),
        hashlib.sha384,
    ).hexdigest()


def _write_file_atomic(out_path: Path, data: bytes) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sspack_out_", dir=out_path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        tmp_path.replace(out_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def export_sspack(
    output_path: Path | str,
    *,
    signing_key: bytes | str,
    pack_dir: Path | str | None = None,
    members: Mapping[str, bytes | Path | str] | None = None,
    pack_id: str = "unnamed-pack",
    version: str = "0.0.0",
    archive_format: str = "tar.gz",
    key_id: str = "default",
    generated_utc: str | None = None,
) -> SSPackExportReceipt:
    """Export a deterministic, HMAC-SHA-384 signed ``.sspack`` archive."""
    key_bytes = _normalize_signing_key(signing_key)
    validated_pack_id = _validate_non_empty_label(pack_id, "pack_id")
    validated_version = _validate_non_empty_label(version, "version")
    validated_key_id = _validate_non_empty_label(key_id, "key_id")
    if archive_format not in _SUPPORTED_FORMATS:
        msg = f"Unsupported archive_format {archive_format!r} (expected 'tar.gz' or 'zip')"
        raise ValueError(msg)

    timestamp = generated_utc if generated_utc is not None else _DEFAULT_GENERATED_UTC
    _validate_non_empty_label(timestamp, "generated_utc")

    collected: dict[str, bytes] = {}
    if pack_dir is not None:
        _collect_pack_dir(pack_dir, collected)
    if members is not None:
        _collect_explicit_members(members, collected)

    sorted_paths = sorted(collected)
    manifest_members = [
        {
            "path": rel_posix,
            "sha384": sha384_hex(collected[rel_posix]),
            "size_bytes": len(collected[rel_posix]),
        }
        for rel_posix in sorted_paths
    ]
    manifest_obj: dict[str, Any] = {
        "schema_version": SSPACK_SCHEMA_VERSION,
        "pack_id": validated_pack_id,
        "version": validated_version,
        "archive_format": archive_format,
        "generated_utc": timestamp,
        "member_count": len(manifest_members),
        "members": manifest_members,
    }
    manifest_bytes = canonical_json_bytes(manifest_obj)
    manifest_sha384 = sha384_hex(manifest_bytes)

    unsigned_envelope: dict[str, Any] = {
        "schema_version": SSPACK_SIGNATURE_SCHEMA_VERSION,
        "alg": SSPACK_SIGNATURE_ALG,
        "key_id": validated_key_id,
        "manifest_sha384": manifest_sha384,
        "pack_id": validated_pack_id,
        "version": validated_version,
        "member_count": len(manifest_members),
        "signed_utc": timestamp,
    }
    signature_envelope: dict[str, Any] = {
        **unsigned_envelope,
        "signature": _sign_envelope(unsigned_envelope, key_bytes),
    }
    signature_bytes = canonical_json_bytes(signature_envelope)
    signature_sha384 = sha384_hex(signature_bytes)

    archive_entries: list[tuple[str, bytes]] = [
        (SSPACK_MANIFEST_NAME, manifest_bytes),
        (SSPACK_SIGNATURE_NAME, signature_bytes),
    ]
    archive_entries.extend((rel_posix, collected[rel_posix]) for rel_posix in sorted_paths)
    archive_bytes = (
        write_deterministic_tar_gz(archive_entries)
        if archive_format == "tar.gz"
        else _write_deterministic_zip(archive_entries)
    )

    out_path = Path(output_path)
    _write_file_atomic(out_path, archive_bytes)

    return SSPackExportReceipt(
        archive_path=out_path.as_posix(),
        archive_format=archive_format,
        pack_id=validated_pack_id,
        version=validated_version,
        member_count=len(manifest_members),
        manifest_sha384=manifest_sha384,
        archive_sha384=sha384_hex(archive_bytes),
        signature_sha384=signature_sha384,
        size_bytes=len(archive_bytes),
    )


def _detect_archive_format(
    raw_bytes: bytes,
    explicit_format: str | None,
) -> tuple[str | None, str | None]:
    if explicit_format is not None:
        if explicit_format not in _SUPPORTED_FORMATS:
            return None, f"archive_format: unsupported format {explicit_format!r}"
        return explicit_format, None
    if raw_bytes.startswith(_GZIP_MAGIC):
        return "tar.gz", None
    if raw_bytes.startswith(_ZIP_MAGIC_PREFIXES):
        return "zip", None
    return (
        None,
        "archive: unable to detect supported archive format (expected tar.gz or zip)",
    )


def _read_tar_members_strict(raw_bytes: bytes, errors: list[str]) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    seen_normalized: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                raw_name = member.name
                path_err = validate_member_path(raw_name)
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


def _read_zip_members_strict(raw_bytes: bytes, errors: list[str]) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    seen_normalized: set[str] = set()
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r") as zf:
            for info in zf.infolist():
                raw_name = info.filename
                path_err = validate_member_path(raw_name)
                if path_err is not None:
                    errors.append(f"member {raw_name!r}: {path_err}")
                    continue
                if info.is_dir():
                    errors.append(f"member {raw_name!r}: directory entries are forbidden")
                    continue
                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                if file_type != 0 and not stat.S_ISREG(mode):
                    errors.append(
                        f"member {raw_name!r}: non-regular zip entry mode {oct(file_type)} is forbidden"
                    )
                    continue
                normalized = PurePosixPath(raw_name).as_posix()
                if raw_name in extracted or normalized in seen_normalized:
                    errors.append(f"member {raw_name!r}: duplicate archive member")
                    continue
                seen_normalized.add(normalized)
                extracted[raw_name] = zf.read(info)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError, EOFError) as exc:
        errors.append(f"archive: corrupted or unreadable zip ({exc})")
    return extracted


def _parse_json_object(
    raw_bytes: bytes,
    label: str,
    errors: list[str],
) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"{label}: invalid JSON ({exc})")
        return None
    if not isinstance(parsed, dict):
        errors.append(f"{label}: top-level JSON value must be an object")
        return None
    return parsed


def _parse_manifest(
    manifest_obj: Mapping[str, Any],
    archive_format: str,
    errors: list[str],
) -> tuple[str, str, dict[str, tuple[str, int]]]:
    if manifest_obj.get("schema_version") != SSPACK_SCHEMA_VERSION:
        errors.append(f"manifest.schema_version: expected {SSPACK_SCHEMA_VERSION!r}")

    pack_id = manifest_obj.get("pack_id")
    if not isinstance(pack_id, str) or not pack_id.strip():
        errors.append("manifest.pack_id: must be a non-empty string")
        pack_id = ""

    version = manifest_obj.get("version")
    if not isinstance(version, str) or not version.strip():
        errors.append("manifest.version: must be a non-empty string")
        version = ""

    manifest_format = manifest_obj.get("archive_format")
    if manifest_format != archive_format:
        errors.append(
            f"manifest.archive_format: expected {archive_format!r}, got {manifest_format!r}"
        )

    raw_members = manifest_obj.get("members")
    if not isinstance(raw_members, list):
        errors.append("manifest.members: must be a list")
        return pack_id, version, {}

    expected_count = manifest_obj.get("member_count")
    if isinstance(expected_count, bool) or expected_count != len(raw_members):
        errors.append("manifest.member_count: does not match len(members)")

    expected: dict[str, tuple[str, int]] = {}
    for idx, entry in enumerate(raw_members):
        prefix = f"manifest.members[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: must be a JSON object")
            continue
        rel_path = entry.get("path")
        path_err = validate_member_path(rel_path)
        if path_err is not None or not isinstance(rel_path, str):
            errors.append(f"{prefix}.path: {path_err or 'must be a string'}")
            continue
        if rel_path in _RESERVED_NAMES:
            errors.append(f"{prefix}.path: must not list reserved {rel_path!r}")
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
    return pack_id, version, expected


def _verify_signature_envelope(
    sig_obj: Mapping[str, Any],
    *,
    key_bytes: bytes,
    manifest_sha384: str,
    pack_id: str,
    version: str,
    member_count: int,
    errors: list[str],
) -> bool:
    sig_errors: list[str] = []
    if sig_obj.get("schema_version") != SSPACK_SIGNATURE_SCHEMA_VERSION:
        sig_errors.append(
            f"signature.schema_version: expected {SSPACK_SIGNATURE_SCHEMA_VERSION!r}"
        )
    if sig_obj.get("alg") != SSPACK_SIGNATURE_ALG:
        sig_errors.append(f"signature.alg: expected {SSPACK_SIGNATURE_ALG!r}")

    key_id = sig_obj.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        sig_errors.append("signature.key_id: must be a non-empty string")
    signed_utc = sig_obj.get("signed_utc")
    if not isinstance(signed_utc, str) or not signed_utc.strip():
        sig_errors.append("signature.signed_utc: must be a non-empty string")

    sig_manifest_sha384 = sig_obj.get("manifest_sha384")
    if not isinstance(sig_manifest_sha384, str) or not hmac.compare_digest(
        sig_manifest_sha384,
        manifest_sha384,
    ):
        sig_errors.append("signature.manifest_sha384: does not match manifest sha384")
    if sig_obj.get("pack_id") != pack_id:
        sig_errors.append("signature.pack_id: does not match manifest pack_id")
    if sig_obj.get("version") != version:
        sig_errors.append("signature.version: does not match manifest version")
    sig_member_count = sig_obj.get("member_count")
    if isinstance(sig_member_count, bool) or sig_member_count != member_count:
        sig_errors.append("signature.member_count: does not match manifest member_count")

    provided_sig = sig_obj.get("signature")
    if not isinstance(provided_sig, str) or not _SHA384_HEX_RE.match(provided_sig):
        sig_errors.append("signature.signature: must be a 96-character lowercase hex digest")
    else:
        unsigned_envelope = {k: v for k, v in sig_obj.items() if k != "signature"}
        expected_sig = _sign_envelope(unsigned_envelope, key_bytes)
        if not hmac.compare_digest(provided_sig, expected_sig):
            sig_errors.append("signature.signature: HMAC-SHA384 verification failed")

    errors.extend(sig_errors)
    return not sig_errors


def _verify_payload_members(
    expected_members: Mapping[str, tuple[str, int]],
    extracted: Mapping[str, bytes],
    errors: list[str],
) -> None:
    actual_paths = {name for name in extracted if name not in _RESERVED_NAMES}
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
        actual_digest = sha384_hex(data)
        if not hmac.compare_digest(actual_digest, expected_digest):
            errors.append(
                f"member {rel_path!r}: sha384 mismatch "
                f"(expected {expected_digest}, got {actual_digest})"
            )


def _failure_report(
    error_message: str,
    *,
    archive_format: str = "",
    archive_sha384: str = "",
) -> SSPackVerificationReport:
    return SSPackVerificationReport(
        valid=False,
        errors=(error_message,),
        pack_id="",
        version="",
        archive_format=archive_format,
        member_count=0,
        manifest_sha384="",
        archive_sha384=archive_sha384,
        signature_verified=False,
    )


def _inspect_and_verify_sspack(
    archive_path: Path | str,
    *,
    signing_key: bytes | str,
    expected_manifest_sha384: str | None = None,
    expected_archive_sha384: str | None = None,
    archive_format: str | None = None,
) -> tuple[SSPackVerificationReport, dict[str, bytes]]:
    try:
        key_bytes = _normalize_signing_key(signing_key)
    except ValueError as exc:
        return _failure_report(f"signing_key: {exc}"), {}

    try:
        raw_bytes = Path(archive_path).read_bytes()
    except OSError as exc:
        return _failure_report(f"archive: unable to read archive ({exc})"), {}

    archive_sha384 = sha384_hex(raw_bytes)
    errors: list[str] = []

    if expected_archive_sha384 is not None:
        if not _SHA384_HEX_RE.match(expected_archive_sha384):
            errors.append("expected_archive_sha384: must be a 96-character lowercase hex digest")
        elif not hmac.compare_digest(archive_sha384, expected_archive_sha384):
            errors.append(
                "archive: sha384 mismatch "
                f"(expected {expected_archive_sha384}, got {archive_sha384})"
            )

    detected_format, fmt_err = _detect_archive_format(raw_bytes, archive_format)
    if fmt_err is not None or detected_format is None:
        errors.append(fmt_err or "archive: unsupported format")
        return (
            SSPackVerificationReport(
                valid=False,
                errors=tuple(errors),
                pack_id="",
                version="",
                archive_format="",
                member_count=0,
                manifest_sha384="",
                archive_sha384=archive_sha384,
                signature_verified=False,
            ),
            {},
        )

    extracted = (
        _read_tar_members_strict(raw_bytes, errors)
        if detected_format == "tar.gz"
        else _read_zip_members_strict(raw_bytes, errors)
    )

    if SSPACK_MANIFEST_NAME not in extracted:
        errors.append(f"manifest: missing {SSPACK_MANIFEST_NAME!r}")
        return (
            SSPackVerificationReport(
                valid=False,
                errors=tuple(errors),
                pack_id="",
                version="",
                archive_format=detected_format,
                member_count=0,
                manifest_sha384="",
                archive_sha384=archive_sha384,
                signature_verified=False,
            ),
            {},
        )

    manifest_bytes = extracted[SSPACK_MANIFEST_NAME]
    manifest_sha384 = sha384_hex(manifest_bytes)
    if expected_manifest_sha384 is not None:
        if not _SHA384_HEX_RE.match(expected_manifest_sha384):
            errors.append("expected_manifest_sha384: must be a 96-character lowercase hex digest")
        elif not hmac.compare_digest(manifest_sha384, expected_manifest_sha384):
            errors.append(
                "manifest: sha384 mismatch "
                f"(expected {expected_manifest_sha384}, got {manifest_sha384})"
            )

    manifest_obj = _parse_json_object(manifest_bytes, "manifest", errors)
    if manifest_obj is None:
        return (
            SSPackVerificationReport(
                valid=False,
                errors=tuple(errors),
                pack_id="",
                version="",
                archive_format=detected_format,
                member_count=0,
                manifest_sha384=manifest_sha384,
                archive_sha384=archive_sha384,
                signature_verified=False,
            ),
            {},
        )

    pack_id, version, expected_members = _parse_manifest(manifest_obj, detected_format, errors)

    signature_verified = False
    if SSPACK_SIGNATURE_NAME not in extracted:
        errors.append(f"signature: missing {SSPACK_SIGNATURE_NAME!r}")
    else:
        sig_obj = _parse_json_object(extracted[SSPACK_SIGNATURE_NAME], "signature", errors)
        if sig_obj is not None:
            signature_verified = _verify_signature_envelope(
                sig_obj,
                key_bytes=key_bytes,
                manifest_sha384=manifest_sha384,
                pack_id=pack_id,
                version=version,
                member_count=len(expected_members),
                errors=errors,
            )

    _verify_payload_members(expected_members, extracted, errors)

    payloads = {
        name: data for name, data in extracted.items() if name not in _RESERVED_NAMES
    }
    report = SSPackVerificationReport(
        valid=not errors and signature_verified,
        errors=tuple(errors),
        pack_id=pack_id,
        version=version,
        archive_format=detected_format,
        member_count=len(expected_members),
        manifest_sha384=manifest_sha384,
        archive_sha384=archive_sha384,
        signature_verified=signature_verified,
    )
    return report, payloads


def verify_sspack(
    archive_path: Path | str,
    *,
    signing_key: bytes | str,
    expected_manifest_sha384: str | None = None,
    expected_archive_sha384: str | None = None,
    archive_format: str | None = None,
) -> SSPackVerificationReport:
    """Verify a signed ``.sspack`` archive fail-closed without extracting it."""
    report, _ = _inspect_and_verify_sspack(
        archive_path,
        signing_key=signing_key,
        expected_manifest_sha384=expected_manifest_sha384,
        expected_archive_sha384=expected_archive_sha384,
        archive_format=archive_format,
    )
    return report


def import_sspack(
    archive_path: Path | str,
    dest_dir: Path | str,
    *,
    signing_key: bytes | str,
    expected_manifest_sha384: str | None = None,
    expected_archive_sha384: str | None = None,
    archive_format: str | None = None,
) -> SSPackVerificationReport:
    """Verify a signed ``.sspack`` archive fail-closed, then atomically import it.

    Excludes ``sspack_manifest.json`` and ``sspack_signature.json`` so the
    imported directory matches the exported pack contents. Zero bytes are written
    if verification fails. Never invokes ``extractall()``.
    """
    report, payloads = _inspect_and_verify_sspack(
        archive_path,
        signing_key=signing_key,
        expected_manifest_sha384=expected_manifest_sha384,
        expected_archive_sha384=expected_archive_sha384,
        archive_format=archive_format,
    )
    if not report.valid:
        return report

    dest_root = Path(dest_dir).resolve()
    planned: list[str] = []
    for rel_posix in sorted(payloads):
        target = (dest_root / rel_posix).resolve()
        if not target.is_relative_to(dest_root):
            return SSPackVerificationReport(
                valid=False,
                errors=(f"member {rel_posix!r}: resolved target escapes dest_dir",),
                pack_id=report.pack_id,
                version=report.version,
                archive_format=report.archive_format,
                member_count=report.member_count,
                manifest_sha384=report.manifest_sha384,
                archive_sha384=report.archive_sha384,
                signature_verified=report.signature_verified,
            )
        planned.append(rel_posix)

    dest_root.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".sspack_stage_", dir=dest_root.parent))
    try:
        stage_root = stage_dir.resolve()
        for rel_posix in planned:
            stage_target = (stage_root / rel_posix).resolve()
            if not stage_target.is_relative_to(stage_root):
                msg = f"member {rel_posix!r}: staged target escapes staging directory"
                raise ValueError(msg)
            stage_target.parent.mkdir(parents=True, exist_ok=True)
            data = payloads[rel_posix]
            stage_target.write_bytes(data)
            written = stage_target.read_bytes()
            if len(written) != len(data) or not hmac.compare_digest(
                sha384_hex(written),
                sha384_hex(data),
            ):
                msg = f"member {rel_posix!r}: staging integrity check failed"
                raise OSError(msg)

        if not dest_root.exists():
            stage_root.rename(dest_root)
        else:
            for rel_posix in planned:
                src_file = (stage_root / rel_posix).resolve()
                dst_file = (dest_root / rel_posix).resolve()
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                src_file.replace(dst_file)
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    return report
