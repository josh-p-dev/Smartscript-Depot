"""Actionable remediation diagnostics (`--json` + plain-English) for verification failures.

Pure Python 3.11+ stdlib drop-in module. Maps canonical verification failure
codes, common upstream verifier aliases, and raw error messages into structured,
JSON-serializable remediation records and human-readable guidance.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Canonical verification failure codes (SING-14A).
SIGNATURE_MISMATCH = "SIGNATURE_MISMATCH"
TRUST_KEY_MISSING = "TRUST_KEY_MISSING"
TRUST_KEY_REVOKED = "TRUST_KEY_REVOKED"
SCHEMA_MISMATCH = "SCHEMA_MISMATCH"
STEP_REF_MISSING = "STEP_REF_MISSING"
PQC_STRICT_VIOLATION = "PQC_STRICT_VIOLATION"
UNKNOWN_VERIFICATION_FAILURE = "UNKNOWN_VERIFICATION_FAILURE"

CANONICAL_FAILURE_CODES: tuple[str, ...] = (
    SIGNATURE_MISMATCH,
    TRUST_KEY_MISSING,
    TRUST_KEY_REVOKED,
    SCHEMA_MISMATCH,
    STEP_REF_MISSING,
    PQC_STRICT_VIOLATION,
)


@dataclass(frozen=True, slots=True)
class _DiagnosticTemplate:
    code: str
    severity: str
    field: str
    summary: str
    command_template: str
    aliases: tuple[str, ...]
    substrings: tuple[str, ...]


_TEMPLATES: tuple[_DiagnosticTemplate, ...] = (
    _DiagnosticTemplate(
        code=TRUST_KEY_REVOKED,
        severity="critical",
        field="key_id",
        summary=(
            "The signing key referenced by this artifact has been revoked and is no "
            "longer trusted. Re-sign the artifact with an active, non-revoked key."
        ),
        command_template=(
            "smartscript-depot trust list --key-id {key_id} "
            "&& smartscript-depot sign {target}"
        ),
        aliases=(
            "KEY_REVOKED",
            "SIGNING_KEY_REVOKED",
            "TRUST_ANCHOR_REVOKED",
            "REVOKED_KEY",
        ),
        substrings=(
            "revoked",
            "krl",
            "revocation list",
        ),
    ),
    _DiagnosticTemplate(
        code=TRUST_KEY_MISSING,
        severity="error",
        field="trust_key",
        summary=(
            "The public key or trust anchor required to verify this signature is "
            "missing from the local trust store. Import or pin the trusted key and re-verify."
        ),
        command_template=(
            "smartscript-depot trust add --key-id {key_id} "
            "&& smartscript-depot verify {target}"
        ),
        aliases=(
            "MISSING_TRUST_KEY",
            "TRUST_KEY_UNKNOWN",
            "UNKNOWN_KEY",
            "KEY_NOT_FOUND",
            "UNTRUSTED_KEY",
        ),
        substrings=(
            "missing trust key",
            "trust key missing",
            "unknown key",
            "untrusted",
            "key not found",
            "no trusted key",
            "missing key",
        ),
    ),
    _DiagnosticTemplate(
        code=SIGNATURE_MISMATCH,
        severity="error",
        field="signature_b64",
        summary=(
            "The cryptographic signature did not match the artifact payload. "
            "The file may have been modified after signing or signed with a different key."
        ),
        command_template="smartscript-depot sign {target} && smartscript-depot verify {target}",
        aliases=(
            "SIGNATURE_INVALID",
            "INVALID_SIGNATURE",
            "BAD_SIGNATURE",
            "SIG_MISMATCH",
            "HMAC_MISMATCH",
        ),
        substrings=(
            "signature mismatch",
            "signature invalid",
            "invalid signature",
            "bad signature",
            "sig mismatch",
            "hmac mismatch",
            "verification failed",
        ),
    ),
    _DiagnosticTemplate(
        code=PQC_STRICT_VIOLATION,
        severity="error",
        field="alg",
        summary=(
            "The artifact uses a legacy or non-post-quantum signature algorithm blocked "
            "by strict PQC policy. Re-sign or migrate the artifact to an approved PQC algorithm."
        ),
        command_template=(
            "smartscript-depot pqc migrate {target} --alg slh-dsa-sha2-128s "
            "&& smartscript-depot verify {target} --pqc-strict"
        ),
        aliases=(
            "DEPRECATED_ALG_BLOCKED",
            "UNSUPPORTED_ALG",
            "LEGACY_ALG_BLOCKED",
            "NON_PQC_ALG",
            "PQC_POLICY_VIOLATION",
        ),
        substrings=(
            "pqc_strict",
            "pqc strict",
            "deprecated_alg",
            "unsupported_alg",
            "ed25519",
            "legacy algorithm",
            "deprecated algorithm",
            "non-pqc",
        ),
    ),
    _DiagnosticTemplate(
        code=STEP_REF_MISSING,
        severity="error",
        field="steps",
        summary=(
            "A workflow step references another step, output, or artifact ID that does "
            "not exist. Fix the dangling reference or restore the missing step definition."
        ),
        command_template="smartscript-depot verify {target} --check-refs",
        aliases=(
            "MISSING_STEP_REF",
            "DANGLING_STEP_REF",
            "UNKNOWN_STEP_REF",
            "STEP_NOT_FOUND",
        ),
        substrings=(
            "step ref",
            "step_ref",
            "missing step",
            "dangling ref",
            "unknown step",
            "step not found",
        ),
    ),
    _DiagnosticTemplate(
        code=SCHEMA_MISMATCH,
        severity="error",
        field="schema_version",
        summary=(
            "The artifact structure, syntax, or schema_version does not match the "
            "expected contract. Fix the formatting or update the schema fields and re-verify."
        ),
        command_template="smartscript-depot verify {target} --explain-schema",
        aliases=(
            "INVALID_SCHEMA",
            "SCHEMA_INVALID",
            "SCHEMA_VERSION_MISMATCH",
            "INVALID_JSON",
            "SYNTAX_ERROR",
        ),
        substrings=(
            "schema_version",
            "schema mismatch",
            "schema",
            "json syntax",
            "python syntax",
            "syntax error",
            "invalid json",
            "malformed",
        ),
    ),
)

_BY_EXACT_CODE: dict[str, _DiagnosticTemplate] = {}
for _tpl in _TEMPLATES:
    _BY_EXACT_CODE[_tpl.code] = _tpl
    for _alias in _tpl.aliases:
        _BY_EXACT_CODE[_alias] = _tpl

_FALLBACK_SUMMARY = (
    "Verification failed with an unrecognized error code or message. "
    "Re-run verification in verbose JSON mode to inspect the raw failure details."
)
_FALLBACK_COMMAND_TEMPLATE = "smartscript-depot verify {target} --json"
_FALLBACK_FIELD = "verification"


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _quote_arg(value: str, fallback: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return fallback
    return shlex.quote(cleaned)


def _classify_template(raw: str) -> _DiagnosticTemplate | None:
    if not raw:
        return None
    normalized_upper = raw.upper()
    if normalized_upper in _BY_EXACT_CODE:
        return _BY_EXACT_CODE[normalized_upper]

    # Check exact alias token prefixes (e.g., "KEY_REVOKED: key-123").
    token = normalized_upper.split(":", 1)[0].split(" ", 1)[0].strip()
    if token in _BY_EXACT_CODE:
        return _BY_EXACT_CODE[token]

    normalized_lower = raw.lower()
    for tpl in _TEMPLATES:
        if any(needle in normalized_lower for needle in tpl.substrings):
            return tpl
    return None


def diagnose_verification_failure(
    error_code_or_message: Any,
    *,
    detail: str | None = None,
    target_path: str | None = None,
    pack_path: str | None = None,
    key_id: str | None = None,
    field: str | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    """Classify a verification failure and return a JSON-serializable diagnostic dict.

    Never raises on unknown, empty, or ``None`` error inputs.
    """
    primary = _clean_text(error_code_or_message)
    extra_detail = _clean_text(detail)
    combined = f"{primary} {extra_detail}".strip() if extra_detail else primary

    template = _classify_template(primary) or _classify_template(combined)

    target_value = _quote_arg(
        _clean_text(target_path) or _clean_text(pack_path),
        "<path>",
    )
    key_value = _quote_arg(_clean_text(key_id), "<key-id>")

    if template is not None:
        code = template.code
        resolved_severity = _clean_text(severity) or template.severity
        resolved_field = _clean_text(field) or template.field
        summary = template.summary
        remediation_command = template.command_template.format(
            target=target_value,
            key_id=key_value,
        )
        known_code = True
    else:
        code = UNKNOWN_VERIFICATION_FAILURE
        resolved_severity = _clean_text(severity) or "error"
        resolved_field = _clean_text(field) or _FALLBACK_FIELD
        summary = _FALLBACK_SUMMARY
        remediation_command = _FALLBACK_COMMAND_TEMPLATE.format(target=target_value)
        known_code = False

    record: dict[str, Any] = {
        "code": code,
        "severity": resolved_severity,
        "summary": summary,
        "remediation_command": remediation_command,
        "field": resolved_field,
        "known_code": known_code,
    }
    raw_detail = extra_detail or (primary if primary != code else "")
    if raw_detail:
        record["detail"] = raw_detail
    return record


def _format_single_diagnostic(diagnostic: Mapping[str, Any]) -> str:
    severity = _clean_text(diagnostic.get("severity")) or "error"
    code = _clean_text(diagnostic.get("code")) or UNKNOWN_VERIFICATION_FAILURE
    field = _clean_text(diagnostic.get("field")) or _FALLBACK_FIELD
    summary = _clean_text(diagnostic.get("summary")) or _FALLBACK_SUMMARY
    command = _clean_text(diagnostic.get("remediation_command")) or ""
    detail = _clean_text(diagnostic.get("detail"))

    lines = [
        f"[{severity.upper()}] {code} (field: {field})",
        f"  Summary: {summary}",
    ]
    if detail:
        lines.append(f"  Detail: {detail}")
    if command:
        lines.append(f"  Fix: {command}")
    return "\n".join(lines)


def format_diagnostic_text(
    diagnostic: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> str:
    """Render one diagnostic or a sequence of diagnostics as plain-English text."""
    if isinstance(diagnostic, Mapping):
        return _format_single_diagnostic(diagnostic)
    if not diagnostic:
        return ""
    return "\n\n".join(_format_single_diagnostic(item) for item in diagnostic)


def format_diagnostic_json(
    diagnostic: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    indent: int | None = 2,
) -> str:
    """Serialize one diagnostic or a sequence of diagnostics as canonical JSON."""
    payload: dict[str, Any] | list[dict[str, Any]]
    if isinstance(diagnostic, Mapping):
        payload = dict(diagnostic)
    else:
        payload = [dict(item) for item in diagnostic]
    return json.dumps(payload, indent=indent, sort_keys=True)


__all__ = [
    "CANONICAL_FAILURE_CODES",
    "PQC_STRICT_VIOLATION",
    "SCHEMA_MISMATCH",
    "SIGNATURE_MISMATCH",
    "STEP_REF_MISSING",
    "TRUST_KEY_MISSING",
    "TRUST_KEY_REVOKED",
    "UNKNOWN_VERIFICATION_FAILURE",
    "diagnose_verification_failure",
    "format_diagnostic_json",
    "format_diagnostic_text",
]
