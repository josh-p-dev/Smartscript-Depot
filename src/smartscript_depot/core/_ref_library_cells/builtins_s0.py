"""Pure-stdlib built-in S0 primitives and BUILTIN_S0_PRIMITIVES registry."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from smartscript_depot.core._ref_library_cells.coercion import _as_dict, extract_text
from smartscript_depot.core._ref_library_cells.hygiene_s0 import (
    _airlock_check_s0,
    _validate_contracts_s0,
)
from smartscript_depot.core.algebra import ExecContext

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PYTEST_NODEID_RE = re.compile(r"\bFAILED\s+([^\s]+\.py::[^\s]+)")
_ERROR_MARKERS: tuple[str, ...] = (
    "FAILED",
    "ERROR",
    "Traceback",
    "AssertionError",
    "Exception",
    "E   ",
    "exit code",
)


def _normalize_log_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw_text = extract_text(inp)
    normalized = _ANSI_RE.sub("", raw_text)
    lines = normalized.splitlines()
    out = _as_dict(inp)
    out.update(
        {
            "normalized_log": normalized,
            "lines": lines,
            "line_count": len(lines),
            "ansi_stripped": normalized != raw_text,
            "provenance": "s0_deterministic",
        }
    )
    return out


def _extract_signatures(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    if isinstance(inp, Mapping) and isinstance(inp.get("lines"), list):
        lines = [str(line) for line in inp["lines"]]
    else:
        lines = _ANSI_RE.sub("", extract_text(inp)).splitlines()

    error_lines = [line for line in lines if any(marker in line for marker in _ERROR_MARKERS)]
    sig_source = "\n".join(error_lines) if error_lines else "\n".join(lines)
    sig_sha = hashlib.sha256(sig_source.encode("utf-8")).hexdigest()

    reproducer = ""
    for line in error_lines:
        match = _PYTEST_NODEID_RE.search(line)
        if match:
            reproducer = f"pytest {match.group(1)}"
            break

    return {
        "error_lines": error_lines,
        "signature_sha256": sig_sha,
        "reproducer_command": reproducer,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _json_codec_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "encoded": json.dumps(inp, sort_keys=True, default=str),
        "provenance": "s0_deterministic",
    }


def _hash_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw = json.dumps(inp, sort_keys=True, default=str).encode("utf-8")
    return {
        "ok": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "verified": True,
        "provenance": "s0_deterministic",
    }


def _extract_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "keys": sorted(inp.keys()) if isinstance(inp, Mapping) else [],
        "provenance": "s0_deterministic",
    }


def _echo_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "echo": inp,
        "provenance": "s0_deterministic",
    }


BUILTIN_S0_PRIMITIVES: dict[str, Callable[..., Any]] = {
    "normalize_log_s0": _normalize_log_s0,
    "strip_ansi": _normalize_log_s0,
    "extract_signatures": _extract_signatures,
    "validate_contracts_s0": _validate_contracts_s0,
    "check_defensive_invariants_s0": _validate_contracts_s0,
    "airlock_check": _airlock_check_s0,
    "security_fence": _airlock_check_s0,
    "json_codec": _json_codec_s0,
    "hash_check": _hash_s0,
    "hash": _hash_s0,
    "extract": _extract_s0,
    "echo": _echo_s0,
}

__all__ = [
    "BUILTIN_S0_PRIMITIVES",
    "_ANSI_RE",
    "_ERROR_MARKERS",
    "_PYTEST_NODEID_RE",
    "_echo_s0",
    "_extract_s0",
    "_extract_signatures",
    "_hash_s0",
    "_json_codec_s0",
    "_normalize_log_s0",
]
