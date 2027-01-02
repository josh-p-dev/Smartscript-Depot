"""Deterministic tar/gzip archive writer with normalized POSIX metadata.

Pure Python 3.11+ stdlib only. Produces bit-for-bit reproducible ``.tar.gz``
archives with normalized mtime, uid, gid, uname, gname, mode, and gzip headers.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.packaging._pack_builder_cells.manifest_norm import (
    _NORMALIZED_DIR_MODE,
    _NORMALIZED_FILE_MODE,
    PackBuildError,
    PackManifestEntry,
    _collect_pack_tree,
)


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


__all__ = [
    "ReproduciblePackReceipt",
    "build_reproducible_pack_tarball",
]
