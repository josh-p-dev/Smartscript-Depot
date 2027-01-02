"""Shared pure-stdlib helpers for SmartScript Depot benchmark crucibles."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DO_ROUTER_MAX_LOC: int = 250
SHA384_HEX_LEN: int = 96
HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")

_DO_ROUTER_REL_PARTS = ("src", "smartscript_depot", "meta", "do_router.py")


def build_crucible_parser(description: str, *, indent_default: int = 2) -> argparse.ArgumentParser:
    """Create a standard CLI argument parser with ``--indent`` for crucible modules."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--indent", type=int, default=indent_default)
    return parser


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize ``payload`` deterministically as canonical ASCII-escaped UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def count_do_router_loc(repo_root: Path | str | None = None) -> int:
    """Count lines in ``src/smartscript_depot/meta/do_router.py`` fail-closed."""
    if repo_root is not None:
        router_path = Path(repo_root).joinpath(*_DO_ROUTER_REL_PARTS)
    else:
        router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    try:
        if not router_path.is_file():
            return 0
        return len(router_path.read_text(encoding="utf-8").splitlines())
    except OSError:
        return 0


def count_stray_tmp_files(*roots: Path) -> int:
    """Count stray ``*.tmp`` files recursively under the provided directory roots."""
    total = 0
    for root in roots:
        if root.is_dir():
            total += sum(
                1 for entry in root.rglob("*") if entry.is_file() and entry.name.endswith(".tmp")
            )
    return total


def flip_single_byte(data: bytes) -> bytes:
    """Flip one bit in the middle byte of ``data`` (or return ``b'\\x01'`` if empty)."""
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def is_sha384_hex(digest: Any) -> bool:
    """Return True if ``digest`` is a 96-character lowercase hex SHA-384 string."""
    return (
        isinstance(digest, str)
        and len(digest) == SHA384_HEX_LEN
        and all(ch in HEX_CHARS for ch in digest)
    )


def sha384_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-384 digest of ``data``."""
    return hashlib.sha384(data).hexdigest()


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 ``Z`` string."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


__all__ = [
    "DO_ROUTER_MAX_LOC",
    "HEX_CHARS",
    "SHA384_HEX_LEN",
    "build_crucible_parser",
    "canonical_json_bytes",
    "count_do_router_loc",
    "count_stray_tmp_files",
    "flip_single_byte",
    "is_sha384_hex",
    "sha384_hex",
    "utc_now_iso",
]
