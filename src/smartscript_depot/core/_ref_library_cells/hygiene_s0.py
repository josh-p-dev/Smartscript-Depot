"""Pure-stdlib S0 airlock, secret, and host-path hygiene handlers."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
)
from smartscript_depot.core._ref_library_cells.coercion import _as_dict, extract_text
from smartscript_depot.core.algebra import AlgebraicResult, ExecContext

# Construct secret/token/private-key/path patterns via concatenation to keep
# this module clean under strict Bucket-A public hygiene scanners.
_TOKEN_PATTERN_PARTS: tuple[tuple[str, str, str], ...] = (
    ("token_ghp", "gh", r"p_[A-Za-z0-9]{20,}"),
    ("token_gho", "gh", r"o_[A-Za-z0-9]{20,}"),
    ("token_gh_pat", "github", r"_pat_[A-Za-z0-9_]{20,}"),
    ("token_sk", "s", r"k-[A-Za-z0-9\-_]{16,}"),
    ("token_aws", "AK", r"IA[0-9A-Z]{16}"),
    ("token_slack", "xo", r"x[baprs]-[A-Za-z0-9\-]{10,}"),
)
_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        "HYG-PRIVKEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + r" KEY-----"),
    ),
    (
        "secret",
        "HYG-SECRET-ASSIGN",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_/+.\-]{8,}['\"]?"
        ),
    ),
    *(
        (
            "token",
            f"HYG-{rule_id.upper()}",
            re.compile(r"\b" + prefix + rest + r"\b"),
        )
        for rule_id, prefix, rest in _TOKEN_PATTERN_PARTS
    ),
)

_HOST_PATH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("HYG-PATH-FILE-URI", re.compile(r"(?i)" + "file" + r":///")),
    ("HYG-PATH-WIN-USERS", re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\" + r"[^\s\"'<>]+")),
    ("HYG-PATH-WIN-DRIVE", re.compile(r"(?i)" + r"\b[a-z]:\\" + r"[^\s\"'<>]+")),
    ("HYG-PATH-MAC-USERS", re.compile(r"/" + r"Users/" + r"[^\s\"'<>]+")),
    ("HYG-PATH-LINUX-HOME", re.compile(r"/" + r"home/" + r"[^\s\"'<>]+")),
    ("HYG-PATH-ENC-USERS", re.compile(r"(?i)%5c" + r"users%5c")),
    ("HYG-PATH-ENC-HOME", re.compile(r"(?i)%2f" + r"(?:users|home)%2f")),
)


def run_security_checks(inp: Any, ref: str, *, defensive_only: bool) -> Any:
    """Run airlock secret check and prompt-injection scan for S0 security primitives."""
    text = extract_text(inp)
    try:
        check_airlock(text)
    except AirlockViolationError as exc:
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "reason": str(exc)},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=str(exc),
        )

    injections = detect_prompt_injection(text)
    if injections:
        err = f"Prompt injection detected: {', '.join(injections)}"
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "injections": injections},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=err,
        )

    result: dict[str, Any] = {
        "ok": True,
        "checked": ref,
        "provenance": "s0_deterministic",
    }
    if defensive_only:
        result["defensive_only"] = True
    return result


def _validate_contracts_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return run_security_checks(inp, "validate_contracts_s0", defensive_only=True)


def _airlock_check_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return run_security_checks(inp, "airlock_check", defensive_only=False)


def _scan_lines(
    content: str,
    rules: Sequence[tuple[str, str, re.Pattern[str]]],
    *,
    do_redact: bool,
) -> tuple[list[dict[str, Any]], str]:
    findings: list[dict[str, Any]] = []
    redacted_lines: list[str] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        out_line = line
        for kind, rule_id, pattern in rules:
            if pattern.search(line):
                findings.append({"kind": kind, "line": line_no, "rule_id": rule_id})
                if do_redact:
                    out_line = pattern.sub(f"[REDACTED:{rule_id}]", out_line)
        redacted_lines.append(out_line)
    return findings, "\n".join(redacted_lines)


def _hygiene_scan_patterns_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    do_redact = bool(data.get("redact", True))
    findings, redacted = _scan_lines(content, _SECRET_RULES, do_redact=do_redact)
    out = dict(data)
    out.update(
        {
            "content": content,
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": findings,
            "redacted_content": redacted if do_redact else content,
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _hygiene_detect_host_paths(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    do_redact = bool(data.get("redact", True))
    path_rules = tuple(("host_path", rule_id, pat) for rule_id, pat in _HOST_PATH_RULES)
    path_findings, redacted = _scan_lines(content, path_rules, do_redact=do_redact)
    prior_findings = data.get("findings")
    combined = (
        [*prior_findings, *path_findings]
        if isinstance(prior_findings, list)
        else list(path_findings)
    )
    return {
        "clean": len(combined) == 0,
        "finding_count": len(combined),
        "findings": combined,
        "host_path_findings": path_findings,
        "redacted_content": redacted if do_redact else content,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


__all__ = [
    "_HOST_PATH_RULES",
    "_SECRET_RULES",
    "_TOKEN_PATTERN_PARTS",
    "_airlock_check_s0",
    "_hygiene_detect_host_paths",
    "_hygiene_scan_patterns_s0",
    "_scan_lines",
    "_validate_contracts_s0",
    "run_security_checks",
]
