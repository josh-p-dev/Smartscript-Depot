"""Fail-closed secret/path airlock scrubbing helpers for MCP stdio responses."""

from __future__ import annotations

import contextlib
import json
import tempfile
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.config.secrets import (
    ConfigSecretLeakError,
    validate_no_secret_leaks,
)
from smartscript_depot.constitution.kernel import (
    AirlockScrubber,
    AirlockViolationError,
)

AIRLOCK_BLOCK_MESSAGE = (
    "AIRLOCK_VIOLATION: output blocked by fail-closed secret airlock"
)

_AIRLOCK_SCRUBBER = AirlockScrubber()


def _json_safe(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_json_safe(item) for item in sorted(value, key=str)]
    if isinstance(value, Path):
        return value.as_posix()
    return value


def _has_non_path_airlock_violation(value: Any) -> bool:
    return any(
        not marker.startswith("path:")
        for marker in _AIRLOCK_SCRUBBER.find_violations(value)
    )


def _sanitize_paths(text: str) -> str:
    """Replace local home and temp directory prefixes with neutral markers."""
    sanitized = text
    replacements: list[tuple[str, str]] = []

    with contextlib.suppress(Exception):
        home_path = Path.home()
        home_native = str(home_path)
        home_posix = home_path.as_posix()
        replacements.append((home_native.replace("\\", "\\\\"), "~"))
        replacements.append((home_native, "~"))
        replacements.append((home_posix, "~"))

    with contextlib.suppress(Exception):
        tmp_path = Path(tempfile.gettempdir())
        tmp_native = str(tmp_path)
        tmp_posix = tmp_path.as_posix()
        replacements.append((tmp_native.replace("\\", "\\\\"), "<tmp>"))
        replacements.append((tmp_native, "<tmp>"))
        replacements.append((tmp_posix, "<tmp>"))

    for raw_prefix, replacement in replacements:
        if raw_prefix:
            sanitized = sanitized.replace(raw_prefix, replacement)

    return _AIRLOCK_SCRUBBER.scrub_text(sanitized)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_paths(value)
    if isinstance(value, dict):
        return {k: _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _guard_output(payload: Any) -> str:
    """Validate payload against secret-leak and airlock guards, returning JSON text.

    Blocks secrets fail-closed before neutralizing benign home/temp paths via
    ``AirlockScrubber`` and asserting cleanliness with ``AirlockScrubber.assert_clean``.
    """
    safe_payload = _json_safe(payload)
    block_msg = "output blocked by fail-closed secret airlock"

    try:
        validate_no_secret_leaks(safe_payload)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError(block_msg) from exc

    if _has_non_path_airlock_violation(safe_payload):
        raise AirlockViolationError(block_msg)

    sanitized_payload = _sanitize_value(safe_payload)
    serialized = json.dumps(sanitized_payload, ensure_ascii=False, sort_keys=True)

    try:
        validate_no_secret_leaks(serialized)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError(block_msg) from exc

    try:
        _AIRLOCK_SCRUBBER.assert_clean(serialized)
    except AirlockViolationError as exc:
        raise AirlockViolationError(block_msg) from exc

    return serialized


def _safe_error_text(exc: Exception) -> str:
    """Return a sanitized error string that never leaks secrets or host paths."""
    if isinstance(exc, (AirlockViolationError, ConfigSecretLeakError)):
        return AIRLOCK_BLOCK_MESSAGE
    raw = f"{type(exc).__name__}: {exc}"
    try:
        validate_no_secret_leaks(raw)
    except ConfigSecretLeakError:
        return AIRLOCK_BLOCK_MESSAGE
    if _has_non_path_airlock_violation(raw):
        return AIRLOCK_BLOCK_MESSAGE
    sanitized = _sanitize_paths(raw)
    try:
        validate_no_secret_leaks(sanitized)
        _AIRLOCK_SCRUBBER.assert_clean(sanitized)
    except (AirlockViolationError, ConfigSecretLeakError):
        return AIRLOCK_BLOCK_MESSAGE
    return sanitized
