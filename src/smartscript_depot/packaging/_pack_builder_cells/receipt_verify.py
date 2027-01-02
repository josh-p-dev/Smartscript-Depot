"""SHA-384 build-receipt verification, zero-BOM scanning, and cross-build checks.

Pure Python 3.11+ stdlib only. Verifies on-disk reproducible pack archives
against fresh deterministic rebuilds using constant-time digest comparisons.
"""

from __future__ import annotations

import hashlib
import hmac
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.packaging._pack_builder_cells.archive_writer import (
    _build_tarball_bytes,
    build_reproducible_pack_tarball,
)
from smartscript_depot.packaging._pack_builder_cells.manifest_norm import (
    UTF8_BOM,
    PackBuildError,
    _collect_pack_tree,
    _validate_rel_posix,
)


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


__all__ = [
    "CrossBuildReproducibilityReceipt",
    "PackZeroBomReceipt",
    "ReproduciblePackVerification",
    "verify_cross_build_reproducibility",
    "verify_pack_tree_zero_bom",
    "verify_reproducible_pack_tarball",
    "verify_tarball_zero_bom",
]
