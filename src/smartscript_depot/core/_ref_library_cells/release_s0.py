"""Pure-stdlib deterministic S0 implementations for release_asset_verifier."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.core._ref_library_cells.coercion import _as_dict
from smartscript_depot.core.algebra import ExecContext

_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


def _parse_checksum_text(manifest_text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    invalid: list[str] = []
    for raw_line in manifest_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SHA256_LINE_RE.match(line)
        if not match:
            invalid.append(line)
            continue
        digest, filename = match.group(1).lower(), match.group(2).strip()
        entries[filename] = digest
    return entries, invalid


def _asset_sha256(asset: Mapping[str, Any]) -> str:
    raw_sha = asset.get("sha256")
    if isinstance(raw_sha, str) and raw_sha.strip():
        return raw_sha.strip().lower()
    content = asset.get("content")
    if isinstance(content, (bytes, bytearray)):
        return hashlib.sha256(content).hexdigest()
    path_val = asset.get("path")
    if path_val:
        file_path = Path(str(path_val))
        if file_path.is_file():
            return hashlib.sha256(file_path.read_bytes()).hexdigest()
    return ""


def _release_parse_manifest(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    manifest_text = str(data.get("manifest_text") or "")
    entries, invalid = _parse_checksum_text(manifest_text)
    out = dict(data)
    out.update(
        {
            "parsed_entries": entries,
            "invalid_lines": invalid,
            "entry_count": len(entries),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _release_verify_digests(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    raw_entries = data.get("parsed_entries")
    if isinstance(raw_entries, Mapping):
        expected_map = {str(k): str(v).lower() for k, v in raw_entries.items()}
        invalid: list[str] = list(data.get("invalid_lines") or ())
    else:
        expected_map, invalid = _parse_checksum_text(str(data.get("manifest_text") or ""))

    raw_assets = data.get("assets")
    actual_map: dict[str, str] = {}
    if isinstance(raw_assets, Sequence) and not isinstance(raw_assets, (str, bytes)):
        for asset in raw_assets:
            if isinstance(asset, Mapping) and asset.get("filename"):
                actual_map[str(asset["filename"])] = _asset_sha256(asset)

    mismatches = sorted(
        name
        for name, expected in expected_map.items()
        if name in actual_map and actual_map[name] != expected
    )
    missing = sorted(name for name in expected_map if name not in actual_map)
    extra = sorted(name for name in actual_map if name not in expected_map)
    verified = sum(
        1
        for name, expected in expected_map.items()
        if name in actual_map and actual_map[name] == expected
    )
    ok = bool(expected_map) and not mismatches and not missing and not extra and not invalid
    return {
        "ok": ok,
        "verified_count": verified,
        "mismatches": mismatches,
        "missing": missing,
        "extra": extra,
        "invalid_lines": invalid,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _release_check_completeness(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    filenames: list[str] = []
    raw_assets = data.get("assets")
    if isinstance(raw_assets, Sequence) and not isinstance(raw_assets, (str, bytes)):
        for asset in raw_assets:
            if isinstance(asset, Mapping) and asset.get("filename"):
                filenames.append(str(asset["filename"]))
    if not filenames and isinstance(data.get("parsed_entries"), Mapping):
        filenames = [str(k) for k in data["parsed_entries"]]

    has_wheel = any(name.endswith(".whl") for name in filenames)
    has_sdist = any(name.endswith(".tar.gz") for name in filenames)
    missing_types = [
        kind
        for kind, present in (("wheel", has_wheel), ("sdist", has_sdist))
        if not present
    ]
    expected_version = str(data.get("expected_version") or "").strip()
    version_mismatches: list[str] = []
    if expected_version:
        alt_ver = expected_version.replace("-", "_")
        for name in filenames:
            if (name.endswith((".whl", ".tar.gz"))) and (
                expected_version not in name and alt_ver not in name
            ):
                version_mismatches.append(name)

    complete = not missing_types and not version_mismatches
    return {
        "complete": complete,
        "has_wheel": has_wheel,
        "has_sdist": has_sdist,
        "missing_archive_types": missing_types,
        "version_mismatches": version_mismatches,
        "filenames": filenames,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


__all__ = [
    "_SHA256_LINE_RE",
    "_asset_sha256",
    "_parse_checksum_text",
    "_release_check_completeness",
    "_release_parse_manifest",
    "_release_verify_digests",
]
