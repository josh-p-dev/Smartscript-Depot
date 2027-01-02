"""Secret resolution and leak-prevention guards for SmartScript Depot."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any

_logger = logging.getLogger(__name__)


class ConfigSecretLeakError(ValueError):
    """Raised when configuration data appears to contain a raw secret token."""


# Patterns use a negative lookbehind so substrings inside normal prose or
# model identifiers (e.g. "vendor/task-123456789012") do not false-positive.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sk-or-*", re.compile(r"(?<![A-Za-z0-9_-])sk-or-[A-Za-z0-9_-]{8,}")),
    ("sk-*", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{12,}")),
    ("or-*", re.compile(r"(?<![A-Za-z0-9_-])or-[A-Za-z0-9_-]{16,}")),
    ("jev_*", re.compile(r"(?<![A-Za-z0-9_-])jev_[A-Za-z0-9_-]{10,}")),
    ("ghp_*", re.compile(r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9]{12,}")),
    ("gho_*", re.compile(r"(?<![A-Za-z0-9_-])gho_[A-Za-z0-9]{12,}")),
    ("AIza*", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{16,}")),
    ("xoxb-*", re.compile(r"(?<![A-Za-z0-9_-])xoxb-[0-9A-Za-z-]{10,}")),
    ("xoxp-*", re.compile(r"(?<![A-Za-z0-9_-])xoxp-[0-9A-Za-z-]{10,}")),
    ("AKIA*", re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}")),
    ("github_pat_*", re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{12,}")),
    ("ghu_*", re.compile(r"(?<![A-Za-z0-9_-])ghu_[A-Za-z0-9]{12,}")),
    ("ghs_*", re.compile(r"(?<![A-Za-z0-9_-])ghs_[A-Za-z0-9]{12,}")),
    ("ghr_*", re.compile(r"(?<![A-Za-z0-9_-])ghr_[A-Za-z0-9]{12,}")),
    ("xoxa-*", re.compile(r"(?<![A-Za-z0-9_-])xoxa-[0-9A-Za-z-]{10,}")),
    ("pem-private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "bearer-token",
        re.compile(r"(?<![A-Za-z0-9_-])Bearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    ),
)

_SENSITIVE_ENV_KEY_MARKERS: tuple[str, ...] = (
    "_API_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSWORD",
    "_PRIVATE_KEY",
    "AUTHORIZATION",
    "CREDENTIAL",
    "BEARER",
)


def scrub_secrets(text: str) -> str:
    """Redact known raw secret token patterns from text."""
    if not text:
        return text

    scrubbed = text
    for label, pattern in _SECRET_PATTERNS:
        replacement = "Bearer [REDACTED]" if label == "bearer-token" else "[REDACTED]"
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed


def scrub_env(
    env: Mapping[str, str],
    *,
    preserve_keys: Collection[str] = (),
) -> dict[str, str]:
    """Return a copy of env with sensitive keys and secret values stripped."""
    preserved = set(preserve_keys)
    result: dict[str, str] = {}
    for key, value in env.items():
        if key in preserved:
            result[key] = value
            continue
        upper_key = key.upper()
        if any(marker in upper_key for marker in _SENSITIVE_ENV_KEY_MARKERS):
            continue
        if any(pattern.search(value) for _, pattern in _SECRET_PATTERNS):
            continue
        result[key] = value
    return result


def resolve_secret(
    env_var: str,
    keyring_service: str = "smartscript-depot",
) -> str | None:
    """Resolve a secret from the environment, falling back to optional keyring.

    Returns None if the variable is unset/empty or if keyring is unavailable.
    """
    if not env_var:
        return None

    value = os.environ.get(env_var)
    if value is not None and value.strip():
        return value

    try:
        import keyring  # type: ignore[import-not-found]
    except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        _logger.debug(
            "Optional keyring import unavailable for %s: %s",
            env_var,
            type(exc).__name__,
        )
        return None

    try:
        secret = keyring.get_password(keyring_service, env_var)
    except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        _logger.debug(
            "Keyring lookup failed for service=%s key=%s: %s",
            keyring_service,
            env_var,
            type(exc).__name__,
        )
        return None

    if isinstance(secret, str) and secret.strip():
        return secret
    return None


def _check_string(value: str, path: str) -> None:
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(value):
            location = path or "<root>"
            raise ConfigSecretLeakError(
                f"Potential raw secret detected at '{location}' "
                f"(matched token pattern '{label}'). "
                "Store secrets in environment variables or the OS keyring "
                "and reference them via api_key_env instead."
            )


def validate_no_secret_leaks(data: Any, path: str = "") -> None:
    """Recursively scan configuration data and raise on raw secret tokens.

    Environment variable names (e.g. OPENROUTER_API_KEY, JEV_API_KEY), URLs,
    model names, and ordinary prose are permitted. Raw token values are never
    echoed in raised error messages.
    """
    if isinstance(data, str):
        _check_string(data, path)
        return

    if isinstance(data, Mapping):
        for key, value in data.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}" if path else key_str
            _check_string(key_str, f"{child_path}<key>")
            validate_no_secret_leaks(value, child_path)
        return

    if isinstance(data, Sequence) and not isinstance(data, (bytes, bytearray)):
        for index, item in enumerate(data):
            child_path = f"{path}[{index}]" if path else f"[{index}]"
            validate_no_secret_leaks(item, child_path)
