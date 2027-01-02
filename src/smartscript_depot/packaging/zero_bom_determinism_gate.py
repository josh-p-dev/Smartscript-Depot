"""Deterministic cross-platform tarball verification and zero-BOM gate.

Pure Python 3.11+ stdlib implementation that verifies archive integrity,
POSIX path hygiene, normalized tar metadata, deterministic member ordering,
zero UTF-8 BOM payloads, and optional zero CRLF line endings.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import re
import tarfile
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "DeterminismGateReceipt",
    "DeterminismViolation",
    "build_deterministic_tarball_bytes",
    "verify_tarball_determinism_and_zero_bom",
]

_GZIP_MAGIC = b"\x1f\x8b"
_UTF8_BOM = b"\xef\xbb\xbf"
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED_NAME_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])$"
)
_DEFAULT_FILE_MODE = 0o644
_GZIP_COMPRESSLEVEL = 9


@dataclass(frozen=True)
class DeterminismViolation:
    """Single determinism or hygiene violation discovered in a tarball."""

    code: str
    member_path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-serializable representation of this violation."""
        return {
            "code": self.code,
            "member_path": self.member_path,
            "message": self.message,
        }


@dataclass(frozen=True)
class DeterminismGateReceipt:
    """Structured result emitted by the determinism and zero-BOM gate."""

    deterministic: bool
    sha384: str
    member_count: int
    bom_violations: tuple[str, ...]
    violations: tuple[DeterminismViolation, ...]
    checked_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this receipt."""
        return {
            "deterministic": self.deterministic,
            "sha384": self.sha384,
            "member_count": self.member_count,
            "bom_violations": list(self.bom_violations),
            "violations": [violation.to_dict() for violation in self.violations],
            "violation_codes": [violation.code for violation in self.violations],
            "checked_at_utc": self.checked_at_utc,
        }


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _load_raw_bytes(
    tarball: Path | str | bytes,
) -> tuple[bytes | None, DeterminismViolation | None]:
    if isinstance(tarball, bytes):
        return tarball, None
    path = Path(tarball)
    if not path.exists():
        return None, DeterminismViolation(
            code="ARCHIVE_NOT_FOUND",
            member_path=str(path),
            message="Tarball path does not exist.",
        )
    if not path.is_file():
        return None, DeterminismViolation(
            code="ARCHIVE_UNREADABLE",
            member_path=str(path),
            message="Tarball path is not a regular file.",
        )
    try:
        return path.read_bytes(), None
    except OSError as exc:
        return None, DeterminismViolation(
            code="ARCHIVE_UNREADABLE",
            member_path=str(path),
            message=f"Failed to read tarball: {exc}",
        )


def _decompress_if_gzip(raw_bytes: bytes) -> tuple[bytes | None, str | None]:
    if raw_bytes.startswith(_GZIP_MAGIC):
        try:
            return gzip.decompress(raw_bytes), None
        except (OSError, EOFError, ValueError) as exc:
            return None, f"Failed to decompress gzip archive: {exc}"
    return raw_bytes, None


def _check_windows_reserved_names(name: str, trimmed: str) -> list[DeterminismViolation]:
    violations: list[DeterminismViolation] = []
    for segment in re.split(r"[/\\]", trimmed):
        if not segment or segment in {".", ".."}:
            continue
        stem = segment.split(":", 1)[0].split(".", 1)[0].rstrip(" .").upper()
        if _WINDOWS_RESERVED_NAME_RE.match(stem):
            violations.append(
                DeterminismViolation(
                    code="WINDOWS_RESERVED_NAME",
                    member_path=name,
                    message=(
                        f"Member path segment {segment!r} uses a Windows reserved "
                        "device name."
                    ),
                )
            )
    return violations


def _check_member_path(name: str, *, is_dir: bool) -> list[DeterminismViolation]:
    violations: list[DeterminismViolation] = []
    if "\\" in name:
        violations.append(
            DeterminismViolation(
                code="BACKSLASH_PATH",
                member_path=name,
                message="Member path contains backslash separator.",
            )
        )
    if name.startswith("/") or _WINDOWS_DRIVE_RE.match(name):
        violations.append(
            DeterminismViolation(
                code="ABSOLUTE_PATH",
                member_path=name,
                message="Member path must be relative POSIX.",
            )
        )
    trimmed = name[:-1] if is_dir and name.endswith("/") else name
    if "\x00" in name or not trimmed:
        violations.append(
            DeterminismViolation(
                code="PATH_TRAVERSAL",
                member_path=name,
                message="Member path contains null byte or empty path.",
            )
        )
        return violations
    segments = trimmed.split("/")
    if any(seg in {"", ".", ".."} for seg in segments):
        violations.append(
            DeterminismViolation(
                code="PATH_TRAVERSAL",
                member_path=name,
                message="Member path contains traversal or empty segment.",
            )
        )
    violations.extend(_check_windows_reserved_names(name, trimmed))
    return violations


def _check_case_collision(
    name: str,
    *,
    is_dir: bool,
    seen_case_names: dict[str, str],
    seen_case_dirs: dict[str, str],
) -> DeterminismViolation | None:
    trimmed = name[:-1] if is_dir and name.endswith("/") else name
    norm_path = unicodedata.normalize("NFC", trimmed.replace("\\", "/"))
    case_key = norm_path.casefold()
    existing = seen_case_names.get(case_key)
    collision: DeterminismViolation | None = None
    if existing is not None and existing != name:
        collision = DeterminismViolation(
            code="CASE_COLLISION",
            member_path=name,
            message=f"Member path collides under case-folding with {existing!r}.",
        )
    elif existing is None:
        seen_case_names[case_key] = name

    parts = [part for part in norm_path.split("/") if part and part not in {".", ".."}]
    dir_parts = parts if is_dir else parts[:-1]
    for idx in range(1, len(dir_parts) + 1):
        prefix = "/".join(dir_parts[:idx])
        prefix_key = prefix.casefold()
        existing_dir = seen_case_dirs.get(prefix_key)
        if existing_dir is None:
            seen_case_dirs[prefix_key] = prefix
        elif existing_dir != prefix and collision is None:
            collision = DeterminismViolation(
                code="CASE_COLLISION",
                member_path=name,
                message=(
                    f"Directory prefix {prefix!r} collides under case-folding with "
                    f"{existing_dir!r}."
                ),
            )
    return collision


def _resolve_relative_segments(
    start: list[str],
    rel_path: str,
) -> list[str] | None:
    resolved = list(start)
    for seg in rel_path.split("/"):
        if seg in {"", "."}:
            continue
        if seg == "..":
            if not resolved:
                return None
            resolved.pop()
        else:
            resolved.append(seg)
    return resolved


def _check_link_escape(member: tarfile.TarInfo) -> DeterminismViolation | None:
    if not (member.issym() or member.islnk()):
        return None
    target = member.linkname
    if "\x00" in target:
        return DeterminismViolation(
            code="LINK_ESCAPE",
            member_path=member.name,
            message="Link target contains null byte.",
        )
    norm_target = target.replace("\\", "/")
    if norm_target.startswith("/") or _WINDOWS_DRIVE_RE.match(target):
        return DeterminismViolation(
            code="LINK_ESCAPE",
            member_path=member.name,
            message=f"Link target {target!r} escapes archive root via absolute path.",
        )

    base: list[str] = []
    if member.issym():
        norm_name = member.name.replace("\\", "/").rstrip("/")
        parent = "/".join(norm_name.split("/")[:-1])
        resolved_base = _resolve_relative_segments([], parent)
        if resolved_base is None:
            return DeterminismViolation(
                code="LINK_ESCAPE",
                member_path=member.name,
                message="Symlink path itself escapes archive root.",
            )
        base = resolved_base

    if _resolve_relative_segments(base, norm_target) is None:
        return DeterminismViolation(
            code="LINK_ESCAPE",
            member_path=member.name,
            message=f"Link target {target!r} resolves outside archive root.",
        )
    return None


def _check_member_metadata(member: tarfile.TarInfo) -> list[DeterminismViolation]:
    name = member.name
    checks = (
        (member.mtime != 0, "NONZERO_MTIME", "Member mtime must be 0."),
        (member.uid != 0, "NONZERO_UID", "Member uid must be 0."),
        (member.gid != 0, "NONZERO_GID", "Member gid must be 0."),
        (member.uname != "", "NON_NORMALIZED_UNAME", "Member uname must be empty."),
        (member.gname != "", "NON_NORMALIZED_GNAME", "Member gname must be empty."),
    )
    return [
        DeterminismViolation(code=code, member_path=name, message=msg)
        for failed, code, msg in checks
        if failed
    ]


def _check_file_payload(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    check_crlf: bool,
) -> tuple[list[DeterminismViolation], bool]:
    violations: list[DeterminismViolation] = []
    has_bom = False
    try:
        extracted = archive.extractfile(member)
        if extracted is None:
            violations.append(
                DeterminismViolation(
                    code="ARCHIVE_UNREADABLE",
                    member_path=member.name,
                    message="Could not extract regular file member.",
                )
            )
            return violations, False
        payload = extracted.read()
    except (tarfile.TarError, OSError, EOFError) as exc:
        violations.append(
            DeterminismViolation(
                code="ARCHIVE_UNREADABLE",
                member_path=member.name,
                message=f"Failed to read member payload: {exc}",
            )
        )
        return violations, False

    if payload.startswith(_UTF8_BOM):
        has_bom = True
        violations.append(
            DeterminismViolation(
                code="UTF8_BOM_DETECTED",
                member_path=member.name,
                message="Regular file starts with a UTF-8 BOM.",
            )
        )

    if check_crlf and b"\x00" not in payload and b"\r\n" in payload:
        try:
            payload.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            violations.append(
                DeterminismViolation(
                    code="CRLF_LINE_ENDING",
                    member_path=member.name,
                    message="UTF-8 text file contains CRLF line endings.",
                )
            )
    return violations, has_bom


def _inspect_tar_bytes(
    tar_bytes: bytes,
    *,
    check_crlf: bool,
) -> tuple[int, list[str], list[DeterminismViolation]]:
    violations: list[DeterminismViolation] = []
    bom_violations: list[str] = []
    seen_names: set[str] = set()
    seen_case_names: dict[str, str] = {}
    seen_case_dirs: dict[str, str] = {}
    prev_name: str | None = None
    member_count = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
            for member in archive.getmembers():
                member_count += 1
                name = member.name
                violations.extend(_check_member_path(name, is_dir=member.isdir()))
                case_violation = _check_case_collision(
                    name,
                    is_dir=member.isdir(),
                    seen_case_names=seen_case_names,
                    seen_case_dirs=seen_case_dirs,
                )
                if case_violation is not None:
                    violations.append(case_violation)
                if name in seen_names:
                    violations.append(
                        DeterminismViolation(
                            code="DUPLICATE_MEMBER",
                            member_path=name,
                            message="Duplicate archive member name.",
                        )
                    )
                else:
                    if prev_name is not None and name < prev_name:
                        violations.append(
                            DeterminismViolation(
                                code="UNSORTED_MEMBER",
                                member_path=name,
                                message="Archive members are not in sorted order.",
                            )
                        )
                    seen_names.add(name)
                    prev_name = name

                violations.extend(_check_member_metadata(member))
                link_violation = _check_link_escape(member)
                if link_violation is not None:
                    violations.append(link_violation)
                if not (member.isfile() or member.isdir()):
                    violations.append(
                        DeterminismViolation(
                            code="UNSUPPORTED_MEMBER_TYPE",
                            member_path=name,
                            message="Only regular files and directories are allowed.",
                        )
                    )
                elif member.isfile():
                    payload_violations, has_bom = _check_file_payload(
                        archive,
                        member,
                        check_crlf=check_crlf,
                    )
                    violations.extend(payload_violations)
                    if has_bom:
                        bom_violations.append(name)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        violations.append(
            DeterminismViolation(
                code="ARCHIVE_UNREADABLE",
                member_path="",
                message=f"Failed to read tar stream: {exc}",
            )
        )

    return member_count, bom_violations, violations


def verify_tarball_determinism_and_zero_bom(
    tarball: Path | str | bytes,
    *,
    expected_sha384: str | None = None,
    check_crlf: bool = True,
    checked_at_utc: str | None = None,
) -> DeterminismGateReceipt:
    """Verify that a ``.tar`` or ``.tar.gz`` archive is deterministic and BOM-free."""
    timestamp = checked_at_utc if checked_at_utc is not None else _utc_now_iso()
    raw_bytes, load_error = _load_raw_bytes(tarball)
    if load_error is not None or raw_bytes is None:
        violations = (load_error,) if load_error is not None else ()
        return DeterminismGateReceipt(
            deterministic=False,
            sha384="",
            member_count=0,
            bom_violations=(),
            violations=violations,
            checked_at_utc=timestamp,
        )

    sha384 = hashlib.sha384(raw_bytes).hexdigest()
    violations: list[DeterminismViolation] = []
    if expected_sha384 is not None and not hmac.compare_digest(
        sha384, expected_sha384.lower()
    ):
        violations.append(
            DeterminismViolation(
                code="SHA384_MISMATCH",
                member_path="",
                message="Archive SHA-384 digest does not match expected digest.",
            )
        )

    tar_bytes, decompress_error = _decompress_if_gzip(raw_bytes)
    if decompress_error is not None or tar_bytes is None:
        violations.append(
            DeterminismViolation(
                code="ARCHIVE_UNREADABLE",
                member_path="",
                message=decompress_error or "Failed to decompress archive.",
            )
        )
        return DeterminismGateReceipt(
            deterministic=False,
            sha384=sha384,
            member_count=0,
            bom_violations=(),
            violations=tuple(violations),
            checked_at_utc=timestamp,
        )

    member_count, bom_violations, tar_violations = _inspect_tar_bytes(
        tar_bytes,
        check_crlf=check_crlf,
    )
    violations.extend(tar_violations)
    return DeterminismGateReceipt(
        deterministic=len(violations) == 0,
        sha384=sha384,
        member_count=member_count,
        bom_violations=tuple(bom_violations),
        violations=tuple(violations),
        checked_at_utc=timestamp,
    )


def build_deterministic_tarball_bytes(entries: Sequence[tuple[str, bytes]]) -> bytes:
    """Build a deterministic ``.tar.gz`` archive from ``(posix_path, payload)`` pairs."""
    sorted_entries = sorted(entries, key=lambda item: item[0])
    seen_names: set[str] = set()
    for name, payload in sorted_entries:
        path_violations = _check_member_path(name, is_dir=False)
        if path_violations:
            raise ValueError(f"Unsafe member path {name!r}: {path_violations[0].code}")
        if name in seen_names:
            raise ValueError(f"Duplicate member path: {name!r}")
        if payload.startswith(_UTF8_BOM):
            raise ValueError(f"UTF-8 BOM detected in member payload: {name!r}")
        seen_names.add(name)

    tar_buf = io.BytesIO()
    with tarfile.open(
        fileobj=tar_buf,
        mode="w:",
        format=tarfile.PAX_FORMAT,
    ) as archive:
        for name, payload in sorted_entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = _DEFAULT_FILE_MODE
            archive.addfile(info, io.BytesIO(payload))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(
        fileobj=gz_buf,
        filename="",
        mode="wb",
        mtime=0,
        compresslevel=_GZIP_COMPRESSLEVEL,
    ) as gz_file:
        gz_file.write(tar_buf.getvalue())
    return gz_buf.getvalue()
