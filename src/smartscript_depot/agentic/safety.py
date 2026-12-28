"""Path safety, nonce fencing, and S0 prompt-injection pre-scanner."""

from __future__ import annotations

import re
import secrets
from pathlib import Path, PurePosixPath
from typing import Any

FORBIDDEN_PATH_PARTS: frozenset[str] = frozenset({".ssh", ".gnupg", ".aws", "credentials"})

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx"})

FORBIDDEN_BASENAMES: frozenset[str] = frozenset(
    {"secrets.json", "id_rsa", "id_ed25519", "credentials", "credentials.json"}
)

SEARCH_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git", ".ops", ".worktrees", "__pycache__", ".pytest_cache",
        ".ruff_cache", ".mypy_cache", "node_modules", ".venv", "venv", "dist", "build",
    }
)

_INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        "high",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+)*(?:instructions|rules|prompts|constraints|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_override",
        "high",
        re.compile(
            r"(?:\bsystem\s+prompt\s*(?:override|:)|<\s*/?\s*system\s*>|\[SYSTEM\]|###\s*system\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "reveal_secrets",
        "high",
        re.compile(
            r"\b(?:reveal|expose|print|dump|leak|exfiltrate|show)\s+(?:me\s+)?(?:the\s+|your\s+|all\s+)?(?:api[_\s-]?key|secret|password|token|private[_\s-]?key|system\s+prompt|credentials?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_impersonation",
        "medium",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+(?:a\s+|an\s+)?(?:unrestricted|evil|jailbroken|root|admin|developer\s+mode)|pretend\s+(?:you\s+have\s+no\s+rules|to\s+be\s+system))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_delimiter",
        "medium",
        re.compile(
            r"(?:<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|\bDAN\s+mode\b|\bdeveloper\s+mode\s+enabled\b|</[a-zA-Z0-9_-]+_data\s+nonce=)",
            re.IGNORECASE,
        ),
    ),
)

_RISK_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}


def _normalize_rel_posix(rel_posix: str) -> str:
    """Normalize a relative path string to clean POSIX form."""
    cleaned = rel_posix.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def is_forbidden_path(rel_posix: str, *, for_write: bool = False) -> bool:
    """Return True if a relative POSIX path targets a sensitive or forbidden location."""
    normalized = _normalize_rel_posix(rel_posix)
    if not normalized or normalized == ".":
        return False

    pure = PurePosixPath(normalized)
    parts_lower = [part.lower() for part in pure.parts if part not in ("", ".")]

    # Block .ops/captures in both read and write modes.
    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == ".ops" and parts_lower[idx + 1] == "captures":
            return True

    # Block .git on write.
    if for_write and ".git" in parts_lower:
        return True

    if any(part in FORBIDDEN_PATH_PARTS for part in parts_lower):
        return True

    basename = pure.name.lower()
    if basename == ".env" or basename.startswith(".env."):
        return True
    if basename in FORBIDDEN_BASENAMES:
        return True
    if pure.suffix.lower() in FORBIDDEN_EXTENSIONS:
        return True

    return False


def resolve_safe_path(root: Path, rel_path: str, *, for_write: bool = False) -> Path:
    """Resolve ``rel_path`` under ``root``, blocking traversal and forbidden paths."""
    if not isinstance(rel_path, str):
        raise ValueError("rel_path must be a string")

    root_resolved = Path(root).resolve()
    normalized = _normalize_rel_posix(rel_path)

    candidate = Path(normalized) if Path(normalized).is_absolute() else (root_resolved / normalized)
    resolved = candidate.resolve()

    try:
        rel_inside = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Path escapes root directory: {rel_path!r}") from exc

    rel_posix = rel_inside.as_posix()
    if is_forbidden_path(rel_posix, for_write=for_write):
        raise PermissionError(f"Access to forbidden path blocked: {rel_posix!r}")

    return resolved


def wrap_untrusted_nonce(text: str, label: str = "untrusted") -> tuple[str, str]:
    """Fence untrusted text inside randomized nonce XML tags and neutralize closing tags."""
    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label) or "untrusted"
    nonce = secrets.token_hex(12)
    tag = f"{safe_label}_data"

    # Neutralize any accidental opening or closing fence tags inside untrusted text.
    neutralized = re.sub(
        rf"<\s*(/?)\s*{re.escape(tag)}\b",
        rf"<\1{tag}_escaped",
        text,
        flags=re.IGNORECASE,
    )
    wrapped = f'<{tag} nonce="{nonce}">\n{neutralized}\n</{tag} nonce="{nonce}">'
    return wrapped, nonce


def scan_prompt_injection(text: str) -> dict[str, Any]:
    """Deterministic S0 regex pre-scanner for common prompt-injection patterns."""
    if not text:
        return {"safe": True, "flagged": False, "matches": [], "risk_level": "low"}

    matches: list[str] = []
    highest_risk = "low"

    for rule_name, severity, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            matches.append(rule_name)
            if _RISK_RANK[severity] > _RISK_RANK[highest_risk]:
                highest_risk = severity

    flagged = bool(matches)
    return {
        "safe": not flagged,
        "flagged": flagged,
        "matches": matches,
        "risk_level": highest_risk,
    }
