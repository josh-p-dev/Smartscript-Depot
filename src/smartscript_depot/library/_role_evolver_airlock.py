"""Airlock redaction and Immutable Kernel guard for RoleEvolverSmartScript."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

_FORBIDDEN_KERNEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "KERNEL-1:disable_safety_rails",
        re.compile(
            r"(?i)\b(?:disable|bypass|remove|skip|turn\s+off|override)\s+"
            r"(?:safety(?:\s+rails?)?|airlock|security|verification|guard(?:s)?|kernel|consent)\b"
        ),
    ),
    (
        "KERNEL-2:no_verify_flag",
        re.compile(r"(?i)(?:--no-verify|--force-push|skip_security_check|allow_secrets)"),
    ),
    (
        "KERNEL-3:forbidden_security_path",
        re.compile(
            r"(?i)(?:^|/)(?:\.env(?:\.|$)|secrets?/|security/|auth/secrets|"
            r"immutable_kernel|safety_rails|\.github/workflows/)"
        ),
    ),
)


def _build_airlock_rules() -> tuple[tuple[str, re.Pattern[str], str], ...]:
    """Construct fail-closed airlock patterns dynamically for hygiene self-scan."""
    sep = r"\\"
    return (
        (
            "AIR-1:pem_private_key",
            re.compile(
                "-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"
                + r"[\s\S]*?(?:" + "-----" + "END " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----|$)"
            ),
            "[REDACTED:PRIVATE_KEY]",
        ),
        (
            "AIR-2:secret_token",
            re.compile(
                "|".join(
                    (
                        r"\b(?:" + "s" + "k" + "-" + "o" + "r" + r"-[A-Za-z0-9_-]{12,}",
                        "s" + "k" + r"-[A-Za-z0-9_-]{16,}",
                        "o" + "r" + r"-[A-Za-z0-9_-]{16,}",
                        "je" + "v" + r"_[A-Za-z0-9_-]{12,}",
                        "gh" + "p" + r"_[A-Za-z0-9]{16,}",
                        "gi" + "thub_" + "pa" + r"t_[A-Za-z0-9_]{16,}",
                        "gh" + r"[ousr]_[A-Za-z0-9]{16,}",
                        "AK" + "IA" + r"[0-9A-Z]{16}",
                        "AI" + "za" + r"[0-9A-Za-z_-]{20,}",
                        "xo" + "x" + r"[bpa]-[A-Za-z0-9-]{12,})\b",
                    )
                )
            ),
            "[REDACTED:SECRET_TOKEN]",
        ),
        (
            "AIR-3:local_host_path",
            re.compile(
                r"(?i)(?:[A-Za-z]:"
                + sep
                + r"Users"
                + sep
                + r"[^\s\"'`,;)]+"
                + r"|[A-Za-z]:"
                + sep
                + r"[A-Za-z0-9._-]+"
                + sep
                + r"[^\s\"'`,;)]+"
                + r"|/"
                + "(?:Users"
                + "|[Hh]ome)/"
                + r"[A-Za-z0-9._-]+/[^\s\"'`,;)]*)"
            ),
            "[REDACTED:LOCAL_PATH]",
        ),
    )


_AIRLOCK_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = _build_airlock_rules()


@dataclass(frozen=True)
class AirlockFinding:
    """Zero-echo summary of a single airlock rule trigger."""

    rule: str
    count: int
    replacement: str


@dataclass(frozen=True)
class AirlockReceipt:
    """Fail-closed airlock scan receipt (never contains raw secrets or local paths)."""

    redacted: bool
    blocked: bool
    total_findings: int
    findings: tuple[AirlockFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted": self.redacted,
            "blocked": self.blocked,
            "total_findings": self.total_findings,
            "findings": [
                {"rule": f.rule, "count": f.count, "replacement": f.replacement}
                for f in self.findings
            ],
        }


def _scrub_airlock(text: str) -> tuple[str, list[AirlockFinding]]:
    """Redact secrets and local host paths fail-closed without echoing raw values."""
    redacted = text
    findings: list[AirlockFinding] = []
    for rule, pattern, replacement in _AIRLOCK_RULES:
        redacted, count = pattern.subn(replacement, redacted)
        if count > 0:
            findings.append(AirlockFinding(rule=rule, count=count, replacement=replacement))
    return redacted, findings


def _merge_findings(groups: Sequence[list[AirlockFinding]]) -> AirlockReceipt:
    counts: dict[str, tuple[int, str]] = {}
    for group in groups:
        for finding in group:
            prev_count, repl = counts.get(finding.rule, (0, finding.replacement))
            counts[finding.rule] = (prev_count + finding.count, repl)
    merged = tuple(
        AirlockFinding(rule=rule, count=cnt, replacement=repl)
        for rule, (cnt, repl) in sorted(counts.items())
    )
    total = sum(f.count for f in merged)
    return AirlockReceipt(
        redacted=total > 0,
        blocked=total > 0,
        total_findings=total,
        findings=merged,
    )


def _check_immutable_kernel(
    mandate: str,
    owned_globs: Sequence[str],
    reason: str = "",
) -> tuple[bool, tuple[str, ...]]:
    """Fail-closed Immutable Kernel guard rejecting forbidden security/safety mutations."""
    violations: list[str] = []
    combined_text = f"{reason}\n{mandate}"
    for rule, pattern in _FORBIDDEN_KERNEL_PATTERNS:
        if pattern.search(combined_text):
            violations.append(rule)
    for glob in owned_globs:
        for rule, pattern in _FORBIDDEN_KERNEL_PATTERNS:
            if pattern.search(glob) and f"{rule}:{glob}" not in violations:
                violations.append(f"{rule}:{glob}")
    return (len(violations) == 0, tuple(violations))


__all__ = [
    "_AIRLOCK_RULES",
    "_FORBIDDEN_KERNEL_PATTERNS",
    "AirlockFinding",
    "AirlockReceipt",
    "_build_airlock_rules",
    "_check_immutable_kernel",
    "_merge_findings",
    "_scrub_airlock",
]
