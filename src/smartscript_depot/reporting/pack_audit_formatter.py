"""Plain-English pack audit report formatter for Goose surfaces."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

VALID_VERDICTS: tuple[str, ...] = ("PASS", "WARN", "BLOCK")
VERDICT_BADGES: dict[str, str] = {
    "PASS": "[PASS]",
    "WARN": "[WARN]",
    "BLOCK": "[BLOCK]",
}
_VALID_OUTPUT_FORMATS: frozenset[str] = frozenset({"markdown", "text"})
_BLOCKING_PROVENANCE_STATUSES: frozenset[str] = frozenset(
    {"failed", "invalid", "tampered"}
)
_UNTRUSTED_TIERS: frozenset[str] = frozenset({"unverified", "community"})

_UUID_RE = re.compile(
    r"(?:urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_ETA_RE = re.compile(
    r"(?:"
    r"\bETA\s*[:=]?\s*(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*[dhms]\s*)+|TBD|unknown|n/?a)\b"
    r"|\bestimated\s+time\s+(?:remaining|to\s+complete|of\s+arrival)\s*[:=]?\s*[^.,;\n)]*"
    r"|\bremaining\s*[:=]\s*(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*[dhms]\s*)+|TBD|unknown)\b"
    r")",
    re.IGNORECASE,
)
_EMPTY_BRACKETS_RE = re.compile(r"\(\s*\)|\[\s*\]|\{\s*\}")
_DANGLING_SEP_RE = re.compile(r"\s*([,;:])\s*(?=[,;:.)\]]|$)")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_EDGE_SEP_RE = re.compile(r"^[\s,;:\-|/]+|[\s,;:\-|/]+$")


def contains_disallowed_noise(text: str) -> tuple[str, ...]:
    """Return sorted unique noise tags found in ``text``."""
    hits: list[str] = []
    if _ETA_RE.search(text):
        hits.append("eta")
    if _UUID_RE.search(text):
        hits.append("uuid")
    return tuple(sorted(set(hits)))


def sanitize_plain_english(text: str) -> str:
    """Remove UUIDs and ETA displays while preserving readable plain English."""
    if not text:
        return ""
    cleaned = _UUID_RE.sub("", text)
    cleaned = _ETA_RE.sub("", cleaned)
    cleaned = _EMPTY_BRACKETS_RE.sub("", cleaned)
    cleaned = _DANGLING_SEP_RE.sub("", cleaned)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+([.,;!?])", r"\1", cleaned)
    return _EDGE_SEP_RE.sub("", cleaned.strip())


def _normalize_str_tuple(values: Sequence[str] | str | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        stripped = values.strip()
        return (stripped,) if stripped else ()
    return tuple(str(item).strip() for item in values if str(item).strip())


def _check_or_sanitize(text: str, *, strict: bool, field_name: str) -> str:
    if strict:
        noise = contains_disallowed_noise(text)
        if noise:
            msg = f"Field {field_name!r} contains disallowed noise: {', '.join(noise)}"
            raise ValueError(msg)
        return text.strip()
    return sanitize_plain_english(text)


def _check_or_sanitize_tuple(
    values: tuple[str, ...],
    *,
    strict: bool,
    field_name: str,
) -> tuple[str, ...]:
    result: list[str] = []
    for index, item in enumerate(values):
        cleaned = _check_or_sanitize(
            item,
            strict=strict,
            field_name=f"{field_name}[{index}]",
        )
        if cleaned:
            result.append(cleaned)
    return tuple(result)


@dataclass(frozen=True)
class PackAuditSummary:
    """Structured summary of a single pack audit for Goose reporting."""

    pack_id: str
    version: str = "0.0.0"
    verdict: str = "PASS"
    summary: str = ""
    trust_tier: str = "official"
    capabilities: tuple[str, ...] = ()
    provenance_status: str = "verified"
    provenance_notes: tuple[str, ...] = ()
    consent_verified: bool = False
    signature_verified: bool | None = None
    deprecation_advisories: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()
    namespace: str = ""
    audited_utc: str = ""

    def __post_init__(self) -> None:
        normalized_verdict = self.verdict.strip().upper()
        if normalized_verdict not in VALID_VERDICTS:
            msg = f"Invalid verdict {self.verdict!r}; expected one of {VALID_VERDICTS}"
            raise ValueError(msg)
        object.__setattr__(self, "verdict", normalized_verdict)
        object.__setattr__(self, "capabilities", _normalize_str_tuple(self.capabilities))
        object.__setattr__(
            self, "provenance_notes", _normalize_str_tuple(self.provenance_notes)
        )
        object.__setattr__(
            self,
            "deprecation_advisories",
            _normalize_str_tuple(self.deprecation_advisories),
        )
        object.__setattr__(self, "findings", _normalize_str_tuple(self.findings))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict with sanitized plain-English strings."""
        return {
            "pack_id": sanitize_plain_english(self.pack_id),
            "version": sanitize_plain_english(self.version),
            "verdict": self.verdict,
            "summary": sanitize_plain_english(self.summary),
            "trust_tier": sanitize_plain_english(self.trust_tier),
            "capabilities": [sanitize_plain_english(c) for c in self.capabilities],
            "provenance_status": sanitize_plain_english(self.provenance_status),
            "provenance_notes": [
                sanitize_plain_english(n) for n in self.provenance_notes
            ],
            "consent_verified": bool(self.consent_verified),
            "signature_verified": self.signature_verified,
            "deprecation_advisories": [
                sanitize_plain_english(a) for a in self.deprecation_advisories
            ],
            "findings": [sanitize_plain_english(f) for f in self.findings],
            "namespace": sanitize_plain_english(self.namespace),
            "audited_utc": sanitize_plain_english(self.audited_utc),
        }


def _signature_label(signature_verified: bool | None) -> str:
    if signature_verified is True:
        return "verified"
    if signature_verified is False:
        return "failed"
    return "not provided"


def _default_verdict_summary(verdict: str, pack_id: str) -> str:
    if verdict == "BLOCK":
        return f"Pack {pack_id} is blocked due to a provenance or signature failure."
    if verdict == "WARN":
        return f"Pack {pack_id} passed core checks with advisories or review findings."
    return f"Pack {pack_id} passed all audit checks."


def _assert_clean_rendered(rendered: str) -> None:
    noise = contains_disallowed_noise(rendered)
    if noise:
        msg = f"Rendered audit report contains disallowed noise: {', '.join(noise)}"
        raise ValueError(msg)


def _format_markdown_report(
    pack_id: str,
    version: str,
    verdict: str,
    summary_text: str,
    trust_tier: str,
    capabilities: tuple[str, ...],
    provenance_status: str,
    provenance_notes: tuple[str, ...],
    consent_verified: bool,
    signature_verified: bool | None,
    deprecation_advisories: tuple[str, ...],
    findings: tuple[str, ...],
    namespace: str,
    audited_utc: str,
) -> str:
    badge = VERDICT_BADGES[verdict]
    lines = [
        f"# {badge} Pack Audit: {pack_id}",
        "",
        f"- **Version:** {version}",
        f"- **Trust Tier:** {trust_tier}",
    ]
    if namespace:
        lines.append(f"- **Namespace:** {namespace}")
    if audited_utc:
        lines.append(f"- **Audited UTC:** {audited_utc}")

    lines.extend(["", "## Summary", "", summary_text or _default_verdict_summary(verdict, pack_id)])

    lines.extend(["", "## Capabilities", ""])
    if capabilities:
        lines.extend(f"- {cap}" for cap in capabilities)
    else:
        lines.append("- None declared.")

    lines.extend(
        [
            "",
            "## Provenance Health",
            "",
            f"- **Status:** {provenance_status}",
            f"- **Consent Sidecar:** {'verified' if consent_verified else 'not verified'}",
            f"- **Signature:** {_signature_label(signature_verified)}",
        ]
    )
    if provenance_notes:
        lines.extend(f"- **Note:** {note}" for note in provenance_notes)

    lines.extend(["", "## Deprecation Advisories", ""])
    if deprecation_advisories:
        lines.extend(f"- {adv}" for adv in deprecation_advisories)
    else:
        lines.append("- None.")

    lines.extend(["", "## Findings", ""])
    if findings:
        lines.extend(f"- {finding}" for finding in findings)
    else:
        lines.append("- No blocking or warning issues found.")

    return "\n".join(lines)


def _format_text_report(
    pack_id: str,
    version: str,
    verdict: str,
    summary_text: str,
    trust_tier: str,
    capabilities: tuple[str, ...],
    provenance_status: str,
    provenance_notes: tuple[str, ...],
    consent_verified: bool,
    signature_verified: bool | None,
    deprecation_advisories: tuple[str, ...],
    findings: tuple[str, ...],
    namespace: str,
    audited_utc: str,
) -> str:
    badge = VERDICT_BADGES[verdict]
    lines = [
        f"{badge} Pack Audit: {pack_id}",
        f"Version: {version}",
        f"Trust Tier: {trust_tier}",
    ]
    if namespace:
        lines.append(f"Namespace: {namespace}")
    if audited_utc:
        lines.append(f"Audited UTC: {audited_utc}")

    lines.extend(
        [
            "",
            "Summary:",
            summary_text or _default_verdict_summary(verdict, pack_id),
            "",
            "Capabilities:",
        ]
    )
    if capabilities:
        lines.extend(f"- {cap}" for cap in capabilities)
    else:
        lines.append("- None declared.")

    lines.extend(
        [
            "",
            "Provenance Health:",
            f"- Status: {provenance_status}",
            f"- Consent Sidecar: {'verified' if consent_verified else 'not verified'}",
            f"- Signature: {_signature_label(signature_verified)}",
        ]
    )
    if provenance_notes:
        lines.extend(f"- Note: {note}" for note in provenance_notes)

    lines.extend(["", "Deprecation Advisories:"])
    if deprecation_advisories:
        lines.extend(f"- {adv}" for adv in deprecation_advisories)
    else:
        lines.append("- None.")

    lines.extend(["", "Findings:"])
    if findings:
        lines.extend(f"- {finding}" for finding in findings)
    else:
        lines.append("- No blocking or warning issues found.")

    return "\n".join(lines)


def format_goose_pack_audit_report(
    summary: PackAuditSummary,
    *,
    output_format: str = "markdown",
    strict: bool = False,
) -> str:
    """Format a single pack audit summary for Goose-compatible display."""
    fmt = output_format.strip().lower()
    if fmt not in _VALID_OUTPUT_FORMATS:
        msg = f"Unsupported output_format {output_format!r}; expected 'markdown' or 'text'"
        raise ValueError(msg)

    pack_id = _check_or_sanitize(summary.pack_id, strict=strict, field_name="pack_id")
    version = _check_or_sanitize(summary.version, strict=strict, field_name="version")
    summary_text = _check_or_sanitize(
        summary.summary, strict=strict, field_name="summary"
    )
    trust_tier = _check_or_sanitize(
        summary.trust_tier, strict=strict, field_name="trust_tier"
    )
    capabilities = _check_or_sanitize_tuple(
        summary.capabilities, strict=strict, field_name="capabilities"
    )
    provenance_status = _check_or_sanitize(
        summary.provenance_status, strict=strict, field_name="provenance_status"
    )
    provenance_notes = _check_or_sanitize_tuple(
        summary.provenance_notes, strict=strict, field_name="provenance_notes"
    )
    deprecation_advisories = _check_or_sanitize_tuple(
        summary.deprecation_advisories,
        strict=strict,
        field_name="deprecation_advisories",
    )
    findings = _check_or_sanitize_tuple(
        summary.findings, strict=strict, field_name="findings"
    )
    namespace = _check_or_sanitize(
        summary.namespace, strict=strict, field_name="namespace"
    )
    audited_utc = _check_or_sanitize(
        summary.audited_utc, strict=strict, field_name="audited_utc"
    )

    renderer = _format_markdown_report if fmt == "markdown" else _format_text_report
    rendered = renderer(
        pack_id=pack_id,
        version=version,
        verdict=summary.verdict,
        summary_text=summary_text,
        trust_tier=trust_tier,
        capabilities=capabilities,
        provenance_status=provenance_status,
        provenance_notes=provenance_notes,
        consent_verified=summary.consent_verified,
        signature_verified=summary.signature_verified,
        deprecation_advisories=deprecation_advisories,
        findings=findings,
        namespace=namespace,
        audited_utc=audited_utc,
    )
    _assert_clean_rendered(rendered)
    return rendered


def format_catalog_audit_report(
    summaries: Sequence[PackAuditSummary],
    *,
    output_format: str = "markdown",
    strict: bool = False,
) -> str:
    """Format a deterministic catalog-wide audit report."""
    fmt = output_format.strip().lower()
    if fmt not in _VALID_OUTPUT_FORMATS:
        msg = f"Unsupported output_format {output_format!r}; expected 'markdown' or 'text'"
        raise ValueError(msg)

    ordered = sorted(summaries, key=lambda s: (s.namespace, s.pack_id, s.version))
    counts = {"PASS": 0, "WARN": 0, "BLOCK": 0}
    for item in ordered:
        counts[item.verdict] += 1

    if fmt == "markdown":
        header = [
            "# Catalog Audit Overview",
            "",
            f"- **Total Packs:** {len(ordered)}",
            f"- **PASS:** {counts['PASS']}",
            f"- **WARN:** {counts['WARN']}",
            f"- **BLOCK:** {counts['BLOCK']}",
        ]
    else:
        header = [
            "Catalog Audit Overview",
            f"Total Packs: {len(ordered)}",
            f"PASS: {counts['PASS']}",
            f"WARN: {counts['WARN']}",
            f"BLOCK: {counts['BLOCK']}",
        ]

    sections = ["\n".join(header)]
    for item in ordered:
        sections.append(
            format_goose_pack_audit_report(item, output_format=fmt, strict=strict)
        )

    separator = "\n\n---\n\n" if fmt == "markdown" else "\n\n"
    rendered = separator.join(sections)
    _assert_clean_rendered(rendered)
    return rendered


def build_pack_audit_summary_from_entry(
    entry: Mapping[str, Any],
    *,
    namespace: str = "",
    consent_verified: bool = False,
    signature_verified: bool | None = None,
    audited_utc: str = "",
    deprecation_advisories: Sequence[str] = (),
    findings: Sequence[str] = (),
) -> PackAuditSummary:
    """Build a ``PackAuditSummary`` from a catalog shard entry mapping."""
    pack_id = str(entry.get("pack_id", "")).strip()
    version = str(entry.get("version", "0.0.0")).strip() or "0.0.0"
    trust_tier = str(entry.get("trust_tier", "official")).strip() or "official"
    provenance_status = (
        str(entry.get("provenance_status", "verified")).strip() or "verified"
    )
    capabilities = _normalize_str_tuple(entry.get("capabilities"))
    provenance_notes = _normalize_str_tuple(entry.get("provenance_notes"))

    entry_advisories = list(_normalize_str_tuple(entry.get("deprecation_advisories")))
    if entry.get("deprecated"):
        deprecated_note = (
            str(entry["deprecated"]).strip()
            if isinstance(entry["deprecated"], str)
            else "This pack is marked deprecated."
        )
        if deprecated_note and deprecated_note not in entry_advisories:
            entry_advisories.append(deprecated_note)
    all_advisories = (*entry_advisories, *_normalize_str_tuple(deprecation_advisories))
    all_findings = _normalize_str_tuple(findings)

    status_lower = provenance_status.lower()
    tier_lower = trust_tier.lower()
    if status_lower in _BLOCKING_PROVENANCE_STATUSES or signature_verified is False:
        verdict = "BLOCK"
    elif (
        all_advisories
        or all_findings
        or (tier_lower in _UNTRUSTED_TIERS and not consent_verified)
    ):
        verdict = "WARN"
    else:
        verdict = "PASS"

    raw_summary = str(entry.get("summary", "")).strip()
    summary_text = raw_summary or _default_verdict_summary(verdict, pack_id or "pack")

    return PackAuditSummary(
        pack_id=pack_id,
        version=version,
        verdict=verdict,
        summary=summary_text,
        trust_tier=trust_tier,
        capabilities=capabilities,
        provenance_status=provenance_status,
        provenance_notes=provenance_notes,
        consent_verified=consent_verified,
        signature_verified=signature_verified,
        deprecation_advisories=all_advisories,
        findings=all_findings,
        namespace=namespace,
        audited_utc=audited_utc,
    )


def format_org_health_scorecard_report(
    scorecards: Sequence[Any],
    *,
    strict: bool = False,
) -> str:
    """Format organization health scorecards using a lazy import to avoid cycles."""
    from smartscript_depot.reporting.org_health_scorecard import (
        export_goose_org_health_summary,
    )

    return export_goose_org_health_summary(scorecards, strict=strict)
