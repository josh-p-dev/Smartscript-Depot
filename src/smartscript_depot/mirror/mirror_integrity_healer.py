"""Deterministic offline pack mirror health checker and SHA-384 auto-repairer.

Inspects an air-gapped mirror directory against an expected Merkle manifest or
path-to-SHA-384 mapping, quarantines corrupt blobs outside the mirror tree,
and atomically heals corrupt or missing blobs from verified replica directories.
Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from smartscript_depot.mirror.airgap_merkle_verifier import (
    PathHygieneError,
    validate_relative_posix_path,
)

BlobHealthStatus = Literal[
    "healthy",
    "missing",
    "corrupt",
    "healed",
    "unhealed",
    "path_rejected",
]

_HASH_CHUNK_SIZE = 65536
_SHA384_HEX_LEN = 96
_LOOPBACK_HOST = "127.0.0.1"
_ALLOWED_REPLICA_SCHEMES = frozenset({"http", "https"})


@dataclass(frozen=True)
class MirrorBlobHealthEntry:
    """Health and repair outcome for a single expected mirror blob."""

    path: str
    expected_sha384: str
    actual_sha384: str | None
    status: BlobHealthStatus
    quarantine_path: str | None
    repaired_from: str | None
    error: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "expected_sha384": self.expected_sha384,
            "actual_sha384": self.actual_sha384,
            "status": self.status,
            "quarantine_path": self.quarantine_path,
            "repaired_from": self.repaired_from,
            "error": self.error,
        }


@dataclass(frozen=True)
class MirrorHealReceipt:
    """Structured receipt summarizing mirror integrity verification and healing."""

    healthy: bool
    scanned_count: int
    healthy_count: int
    corrupt_detected_count: int
    missing_detected_count: int
    healed_count: int
    unhealed_count: int
    quarantined_paths: tuple[str, ...]
    unhealed_paths: tuple[str, ...]
    rejected_paths: tuple[str, ...]
    entries: tuple[MirrorBlobHealthEntry, ...]
    completed_utc: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "scanned_count": self.scanned_count,
            "healthy_count": self.healthy_count,
            "corrupt_detected_count": self.corrupt_detected_count,
            "missing_detected_count": self.missing_detected_count,
            "healed_count": self.healed_count,
            "unhealed_count": self.unhealed_count,
            "quarantined_paths": list(self.quarantined_paths),
            "unhealed_paths": list(self.unhealed_paths),
            "rejected_paths": list(self.rejected_paths),
            "entries": [entry.to_dict() for entry in self.entries],
            "completed_utc": self.completed_utc,
            "errors": list(self.errors),
        }


def _sha384_file(file_path: Path) -> str:
    hasher = hashlib.sha384()
    with file_path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_valid_sha384_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != _SHA384_HEX_LEN:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _extract_from_manifest_leaves(
    leaves: Any,
) -> tuple[list[tuple[str, str]], list[str]]:
    if not isinstance(leaves, Sequence) or isinstance(leaves, (str, bytes, bytearray)):
        return ([], ["INVALID_MANIFEST_LEAVES"])

    items: list[tuple[str, str]] = []
    errors: list[str] = []
    seen_paths: set[str] = set()
    for idx, leaf in enumerate(leaves):
        if not isinstance(leaf, Mapping):
            errors.append(f"INVALID_MANIFEST_LEAF:{idx}")
            continue
        raw_path = leaf.get("path")
        raw_sha = leaf.get("file_sha384")
        if not isinstance(raw_path, str):
            errors.append(f"INVALID_MANIFEST_LEAF_PATH:{idx}")
            continue
        if not _is_valid_sha384_hex(raw_sha):
            errors.append(f"INVALID_EXPECTED_SHA384:{raw_path}")
            continue
        if raw_path in seen_paths:
            errors.append(f"DUPLICATE_MANIFEST_LEAF:{raw_path}")
            continue
        seen_paths.add(raw_path)
        items.append((raw_path, raw_sha.lower()))
    return (items, errors)


def _extract_expected_entries(
    manifest_or_expected: Mapping[str, Any],
) -> tuple[list[tuple[str, str]], list[str]]:
    if not isinstance(manifest_or_expected, Mapping):
        return ([], ["INVALID_EXPECTED_MAPPING"])

    if "leaves" in manifest_or_expected and not _is_valid_sha384_hex(
        manifest_or_expected["leaves"]
    ):
        items, errors = _extract_from_manifest_leaves(manifest_or_expected["leaves"])
    else:
        items = []
        errors = []
        for raw_path, raw_sha in manifest_or_expected.items():
            if not isinstance(raw_path, str):
                errors.append(f"INVALID_EXPECTED_PATH:{type(raw_path).__name__}")
                continue
            if not _is_valid_sha384_hex(raw_sha):
                errors.append(f"INVALID_EXPECTED_SHA384:{raw_path}")
                continue
            items.append((raw_path, raw_sha.lower()))

    items.sort(key=lambda pair: pair[0])
    return (items, errors)


def _resolve_confined_path(root: Path, rel_posix: str) -> Path:
    clean_path = validate_relative_posix_path(rel_posix)
    candidate = root.joinpath(*clean_path.split("/"))
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(root):
        raise PathHygieneError(f"Resolved path escapes root: {clean_path!r}")
    return resolved


def _quarantine_blob(
    source_path: Path,
    rel_posix: str,
    quarantine_root: Path,
) -> Path:
    dest = _resolve_confined_path(quarantine_root, rel_posix)
    if dest.exists() or dest.is_symlink():
        counter = 1
        while True:
            numbered = dest.parent / f"{dest.name}.{counter}"
            if not numbered.exists() and not numbered.is_symlink():
                dest = numbered
                break
            counter += 1
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, dest)
    return dest


def _find_verified_replica(
    rel_posix: str,
    expected_sha384: str,
    replica_roots: Sequence[Path],
) -> Path | None:
    for replica_root in replica_roots:
        try:
            candidate = _resolve_confined_path(replica_root, rel_posix)
        except PathHygieneError:
            continue
        if not candidate.is_file():
            continue
        try:
            replica_sha = _sha384_file(candidate)
        except OSError:
            continue
        if hmac.compare_digest(replica_sha, expected_sha384):
            return candidate
    return None


def _atomic_write_from_source(source_path: Path, target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_path.parent,
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            with source_path.open("rb") as src_file:
                while chunk := src_file.read(_HASH_CHUNK_SIZE):
                    tmp_file.write(chunk)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _empty_failed_receipt(errors: Sequence[str]) -> MirrorHealReceipt:
    return MirrorHealReceipt(
        healthy=False,
        scanned_count=0,
        healthy_count=0,
        corrupt_detected_count=0,
        missing_detected_count=0,
        healed_count=0,
        unhealed_count=0,
        quarantined_paths=(),
        unhealed_paths=(),
        rejected_paths=(),
        entries=(),
        completed_utc=datetime.now(UTC).isoformat(),
        errors=tuple(errors),
    )


def _validate_replica_url(url: str, *, allow_loopback_only: bool) -> str:
    if not isinstance(url, str) or not url:
        raise ValueError("Replica URL must be a non-empty string")
    if any(ch.isspace() for ch in url):
        raise ValueError(f"Replica URL contains whitespace: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in _ALLOWED_REPLICA_SCHEMES:
        raise ValueError(f"Disallowed replica URL scheme: {parsed.scheme!r}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Replica URL missing hostname: {url!r}")
    if allow_loopback_only and hostname != _LOOPBACK_HOST:
        raise ValueError(
            f"Non-loopback replica URL rejected when allow_loopback_only=True: {hostname!r}"
        )
    if parsed.query or parsed.fragment:
        raise ValueError(f"Replica URL must not include query or fragment: {url!r}")
    return url.rstrip("/")


def _build_replica_candidate_url(base_url: str, rel_posix: str) -> str:
    quoted_rel = urllib.parse.quote(rel_posix, safe="/")
    return f"{base_url.rstrip('/')}/{quoted_rel}"


def _build_no_proxy_opener(scheme: str) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
    ]
    if scheme.lower() == "https":
        handlers.append(urllib.request.HTTPSHandler())
    return urllib.request.build_opener(*handlers)


def _stream_and_verify_http_replica(
    candidate_url: str,
    expected_sha384: str,
    target_path: Path,
    *,
    timeout_s: float,
    dry_run: bool,
) -> bool:
    parsed = urllib.parse.urlsplit(candidate_url)
    if parsed.scheme.lower() not in _ALLOWED_REPLICA_SCHEMES:
        return False
    opener = _build_no_proxy_opener(parsed.scheme)
    tmp_path: Path | None = None
    try:
        with opener.open(candidate_url, timeout=timeout_s) as response:
            status = getattr(response, "status", None)
            if status is not None and status != 200:
                return False
            hasher = hashlib.sha384()
            if dry_run:
                while chunk := response.read(_HASH_CHUNK_SIZE):
                    hasher.update(chunk)
                return hmac.compare_digest(hasher.hexdigest(), expected_sha384)

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target_path.parent,
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                while chunk := response.read(_HASH_CHUNK_SIZE):
                    hasher.update(chunk)
                    tmp_file.write(chunk)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

        if not hmac.compare_digest(hasher.hexdigest(), expected_sha384):
            tmp_path.unlink(missing_ok=True)
            return False

        os.replace(tmp_path, target_path)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError, TimeoutError, ValueError):
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        return False
    else:
        return True


def _attempt_http_repair(
    clean_path: str,
    expected_sha384: str,
    actual_sha384: str | None,
    target_path: Path,
    *,
    quarantine_path: str | None,
    replica_urls: Sequence[str],
    timeout_s: float,
    dry_run: bool,
) -> tuple[MirrorBlobHealthEntry, str | None] | None:
    for base_url in replica_urls:
        candidate_url = _build_replica_candidate_url(base_url, clean_path)
        if _stream_and_verify_http_replica(
            candidate_url,
            expected_sha384,
            target_path,
            timeout_s=timeout_s,
            dry_run=dry_run,
        ):
            if dry_run:
                pending_status: BlobHealthStatus = "missing" if actual_sha384 is None else "corrupt"
                return (
                    MirrorBlobHealthEntry(
                        path=clean_path,
                        expected_sha384=expected_sha384,
                        actual_sha384=actual_sha384,
                        status=pending_status,
                        quarantine_path=None,
                        repaired_from=candidate_url,
                        error=None,
                    ),
                    None,
                )
            return (
                MirrorBlobHealthEntry(
                    path=clean_path,
                    expected_sha384=expected_sha384,
                    actual_sha384=actual_sha384,
                    status="healed",
                    quarantine_path=quarantine_path,
                    repaired_from=candidate_url,
                    error=None,
                ),
                None,
            )
    return None


def _attempt_repair(
    clean_path: str,
    expected_sha384: str,
    actual_sha384: str | None,
    target_path: Path,
    *,
    quarantine_path: str | None,
    replica_roots: Sequence[Path],
    replica_urls: Sequence[str],
    timeout_s: float,
    dry_run: bool,
) -> tuple[MirrorBlobHealthEntry, str | None]:
    replica_source = _find_verified_replica(clean_path, expected_sha384, replica_roots)
    if replica_source is not None:
        if dry_run:
            pending_status: BlobHealthStatus = "missing" if actual_sha384 is None else "corrupt"
            return (
                MirrorBlobHealthEntry(
                    path=clean_path,
                    expected_sha384=expected_sha384,
                    actual_sha384=actual_sha384,
                    status=pending_status,
                    quarantine_path=None,
                    repaired_from=str(replica_source),
                    error=None,
                ),
                None,
            )

        try:
            _atomic_write_from_source(replica_source, target_path)
        except OSError as exc:
            err = f"REPAIR_WRITE_FAILED:{clean_path}:{exc}"
            return (
                MirrorBlobHealthEntry(
                    path=clean_path,
                    expected_sha384=expected_sha384,
                    actual_sha384=actual_sha384,
                    status="unhealed",
                    quarantine_path=quarantine_path,
                    repaired_from=None,
                    error=err,
                ),
                err,
            )

        return (
            MirrorBlobHealthEntry(
                path=clean_path,
                expected_sha384=expected_sha384,
                actual_sha384=actual_sha384,
                status="healed",
                quarantine_path=quarantine_path,
                repaired_from=str(replica_source),
                error=None,
            ),
            None,
        )

    if replica_urls:
        http_result = _attempt_http_repair(
            clean_path,
            expected_sha384,
            actual_sha384,
            target_path,
            quarantine_path=quarantine_path,
            replica_urls=replica_urls,
            timeout_s=timeout_s,
            dry_run=dry_run,
        )
        if http_result is not None:
            return http_result

    err = f"UNHEALED_BLOB:{clean_path}"
    return (
        MirrorBlobHealthEntry(
            path=clean_path,
            expected_sha384=expected_sha384,
            actual_sha384=actual_sha384,
            status="unhealed",
            quarantine_path=quarantine_path,
            repaired_from=None,
            error=err,
        ),
        err,
    )


def _process_expected_blob(
    raw_path: str,
    expected_sha384: str,
    *,
    mirror_root: Path,
    quarantine_root: Path,
    replica_roots: Sequence[Path],
    replica_urls: Sequence[str],
    timeout_s: float,
    dry_run: bool,
) -> tuple[MirrorBlobHealthEntry, bool, bool, str | None]:
    """Process one expected blob.

    Returns ``(entry, is_corrupt, is_missing, error_message)``.
    """
    try:
        clean_path = validate_relative_posix_path(raw_path)
        target_path = _resolve_confined_path(mirror_root, clean_path)
    except PathHygieneError as exc:
        err = f"PATH_REJECTED:{raw_path}:{exc}"
        return (
            MirrorBlobHealthEntry(
                path=raw_path,
                expected_sha384=expected_sha384,
                actual_sha384=None,
                status="path_rejected",
                quarantine_path=None,
                repaired_from=None,
                error=err,
            ),
            False,
            False,
            err,
        )

    if not target_path.exists() and not target_path.is_symlink():
        entry, err = _attempt_repair(
            clean_path,
            expected_sha384,
            None,
            target_path,
            quarantine_path=None,
            replica_roots=replica_roots,
            replica_urls=replica_urls,
            timeout_s=timeout_s,
            dry_run=dry_run,
        )
        return (entry, False, True, err)

    if not target_path.is_file():
        err = f"PATH_REJECTED:{clean_path}:not a regular file"
        return (
            MirrorBlobHealthEntry(
                path=clean_path,
                expected_sha384=expected_sha384,
                actual_sha384=None,
                status="path_rejected",
                quarantine_path=None,
                repaired_from=None,
                error=err,
            ),
            False,
            False,
            err,
        )

    actual_sha384 = _sha384_file(target_path)
    if hmac.compare_digest(actual_sha384, expected_sha384):
        return (
            MirrorBlobHealthEntry(
                path=clean_path,
                expected_sha384=expected_sha384,
                actual_sha384=actual_sha384,
                status="healthy",
                quarantine_path=None,
                repaired_from=None,
                error=None,
            ),
            False,
            False,
            None,
        )

    quarantine_path_str: str | None = None
    if not dry_run:
        quarantined = _quarantine_blob(target_path, clean_path, quarantine_root)
        quarantine_path_str = str(quarantined)

    entry, err = _attempt_repair(
        clean_path,
        expected_sha384,
        actual_sha384,
        target_path,
        quarantine_path=quarantine_path_str,
        replica_roots=replica_roots,
        replica_urls=replica_urls,
        timeout_s=timeout_s,
        dry_run=dry_run,
    )
    return (entry, True, False, err)


def heal_offline_mirror_integrity(
    mirror_dir: Path | str,
    manifest_or_expected: Mapping[str, Any],
    *,
    replica_dirs: Sequence[Path | str] = (),
    replica_urls: Sequence[str] = (),
    quarantine_dir: Path | str | None = None,
    dry_run: bool = False,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
) -> MirrorHealReceipt:
    """Verify an offline mirror directory and auto-repair corrupt or missing blobs."""
    mirror_root = Path(mirror_dir).resolve()
    if not mirror_root.is_dir():
        return _empty_failed_receipt([f"MIRROR_DIR_MISSING:{mirror_dir}"])

    validated_replica_urls: list[str] = []
    url_errors: list[str] = []
    for raw_url in replica_urls:
        try:
            validated_replica_urls.append(
                _validate_replica_url(raw_url, allow_loopback_only=allow_loopback_only)
            )
        except ValueError as exc:
            url_errors.append(f"INVALID_REPLICA_URL:{exc}")
    if url_errors:
        return _empty_failed_receipt(url_errors)

    expected_items, parse_errors = _extract_expected_entries(manifest_or_expected)
    quarantine_root = (
        Path(quarantine_dir).resolve()
        if quarantine_dir is not None
        else mirror_root.parent / f".{mirror_root.name}.quarantine"
    )
    replica_roots = [Path(replica_dir).resolve() for replica_dir in replica_dirs]

    entries: list[MirrorBlobHealthEntry] = []
    quarantined_paths: list[str] = []
    unhealed_paths: list[str] = []
    rejected_paths: list[str] = []
    errors: list[str] = list(parse_errors)

    healthy_count = 0
    corrupt_detected_count = 0
    missing_detected_count = 0
    healed_count = 0
    unhealed_count = 0

    for raw_path, expected_sha384 in expected_items:
        entry, is_corrupt, is_missing, err = _process_expected_blob(
            raw_path,
            expected_sha384,
            mirror_root=mirror_root,
            quarantine_root=quarantine_root,
            replica_roots=replica_roots,
            replica_urls=validated_replica_urls,
            timeout_s=timeout_s,
            dry_run=dry_run,
        )
        entries.append(entry)
        if is_corrupt:
            corrupt_detected_count += 1
        if is_missing:
            missing_detected_count += 1
        if entry.quarantine_path is not None:
            quarantined_paths.append(entry.quarantine_path)
        if err is not None:
            errors.append(err)

        if entry.status == "healthy":
            healthy_count += 1
        elif entry.status == "healed":
            healed_count += 1
        elif entry.status == "path_rejected":
            rejected_paths.append(entry.path)
            unhealed_paths.append(entry.path)
        else:
            unhealed_count += 1
            unhealed_paths.append(entry.path)

    healthy = unhealed_count == 0 and len(rejected_paths) == 0 and len(errors) == 0
    return MirrorHealReceipt(
        healthy=healthy,
        scanned_count=len(expected_items),
        healthy_count=healthy_count,
        corrupt_detected_count=corrupt_detected_count,
        missing_detected_count=missing_detected_count,
        healed_count=healed_count,
        unhealed_count=unhealed_count,
        quarantined_paths=tuple(quarantined_paths),
        unhealed_paths=tuple(unhealed_paths),
        rejected_paths=tuple(rejected_paths),
        entries=tuple(entries),
        completed_utc=datetime.now(UTC).isoformat(),
        errors=tuple(errors),
    )


def heal_offline_mirror_from_http_replicas(
    mirror_dir: Path | str,
    manifest_or_expected: Mapping[str, Any],
    *,
    replica_urls: Sequence[str],
    quarantine_dir: Path | str | None = None,
    dry_run: bool = False,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
) -> MirrorHealReceipt:
    """Verify an offline mirror and auto-repair corrupt or missing blobs via HTTP replicas."""
    return heal_offline_mirror_integrity(
        mirror_dir,
        manifest_or_expected,
        replica_urls=replica_urls,
        quarantine_dir=quarantine_dir,
        dry_run=dry_run,
        timeout_s=timeout_s,
        allow_loopback_only=allow_loopback_only,
    )


__all__ = [
    "MirrorBlobHealthEntry",
    "MirrorHealReceipt",
    "heal_offline_mirror_from_http_replicas",
    "heal_offline_mirror_integrity",
]
