"""Organization-level pack health scorecards and Goose summary export."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.reporting.pack_audit_formatter import (
    _assert_clean_rendered,
    _check_or_sanitize,
    _check_or_sanitize_tuple,
    _normalize_str_tuple,
    contains_disallowed_noise,
    sanitize_plain_english,
)

VALID_TRUST_TIERS: tuple[str, ...] = (
    "official",
    "verified",
    "partner",
    "community",
    "unverified",
)
VALID_PROVENANCE_STATUSES: tuple[str, ...] = (
    "verified",
    "attested",
    "unverified",
    "missing",
    "failed",
    "invalid",
    "tampered",
)
VALID_COMPATIBILITY_STATUSES: tuple[str, ...] = (
    "compatible",
    "degraded",
    "incompatible",
    "unknown",
)

_GRADE_A_MIN = 90.0
_GRADE_B_MIN = 80.0
_GRADE_C_MIN = 70.0
_GRADE_D_MIN = 60.0
_DIMENSION_COUNT = 4
_SCORE_DECIMALS = 2

_TRUST_SCORES: dict[str, float] = {
    "official": 100.0,
    "verified": 90.0,
    "partner": 80.0,
    "community": 60.0,
    "unverified": 25.0,
}
_PROVENANCE_SCORES: dict[str, float] = {
    "verified": 100.0,
    "attested": 85.0,
    "unverified": 50.0,
    "missing": 25.0,
    "failed": 0.0,
    "invalid": 0.0,
    "tampered": 0.0,
}
_COMPATIBILITY_SCORES: dict[str, float] = {
    "compatible": 100.0,
    "degraded": 65.0,
    "unknown": 40.0,
    "incompatible": 0.0,
}
_BLOCKING_PROVENANCE: frozenset[str] = frozenset({"failed", "invalid", "tampered"})
_UNTRUSTED_TIERS: frozenset[str] = frozenset({"community", "unverified"})
_ADVISORY_PENALTY = 15.0
_CONSENT_PENALTY = 15.0
_MIN_SCORE = 0.0


def score_to_grade(score: float) -> str:
    """Map a numeric 0-100 health score to a letter grade."""
    if score >= _GRADE_A_MIN:
        return "A"
    if score >= _GRADE_B_MIN:
        return "B"
    if score >= _GRADE_C_MIN:
        return "C"
    if score >= _GRADE_D_MIN:
        return "D"
    return "F"


@dataclass(frozen=True)
class OrgPackHealthInput:
    """Health input record for a single pack belonging to an organization."""

    org_id: str
    pack_id: str
    version: str = "0.0.0"
    trust_tier: str = "official"
    provenance_status: str = "verified"
    compatibility_status: str = "compatible"
    deprecation_advisories: tuple[str, ...] = ()
    deprecated: bool = False
    consent_verified: bool = True
    signature_verified: bool | None = True
    findings: tuple[str, ...] = ()
    summary: str = ""

    def __post_init__(self) -> None:
        org_id = self.org_id.strip()
        if not org_id:
            msg = "org_id must be a non-empty string."
            raise ValueError(msg)
        pack_id = self.pack_id.strip()
        if not pack_id:
            msg = "pack_id must be a non-empty string."
            raise ValueError(msg)

        trust_tier = self.trust_tier.strip().lower()
        if trust_tier not in VALID_TRUST_TIERS:
            msg = (
                f"Invalid trust_tier {self.trust_tier!r}; "
                f"expected one of {VALID_TRUST_TIERS}"
            )
            raise ValueError(msg)

        provenance_status = self.provenance_status.strip().lower()
        if provenance_status not in VALID_PROVENANCE_STATUSES:
            msg = (
                f"Invalid provenance_status {self.provenance_status!r}; "
                f"expected one of {VALID_PROVENANCE_STATUSES}"
            )
            raise ValueError(msg)

        compatibility_status = self.compatibility_status.strip().lower()
        if compatibility_status not in VALID_COMPATIBILITY_STATUSES:
            msg = (
                f"Invalid compatibility_status {self.compatibility_status!r}; "
                f"expected one of {VALID_COMPATIBILITY_STATUSES}"
            )
            raise ValueError(msg)

        object.__setattr__(self, "org_id", org_id)
        object.__setattr__(self, "pack_id", pack_id)
        object.__setattr__(self, "version", self.version.strip() or "0.0.0")
        object.__setattr__(self, "trust_tier", trust_tier)
        object.__setattr__(self, "provenance_status", provenance_status)
        object.__setattr__(self, "compatibility_status", compatibility_status)
        object.__setattr__(
            self,
            "deprecation_advisories",
            _normalize_str_tuple(self.deprecation_advisories),
        )
        object.__setattr__(self, "findings", _normalize_str_tuple(self.findings))
        object.__setattr__(self, "summary", self.summary.strip())


@dataclass(frozen=True)
class OrgHealthScorecard:
    """Aggregated health scorecard for an organization's packs."""

    org_id: str
    total_packs: int
    trust_score: float
    trust_grade: str
    deprecation_score: float
    deprecation_grade: str
    provenance_score: float
    provenance_grade: str
    compatibility_score: float
    compatibility_grade: str
    overall_score: float
    overall_grade: str
    passing_packs: int
    warning_packs: int
    blocking_packs: int
    deprecated_packs: int
    verified_provenance_packs: int
    compatible_packs: int
    generated_utc: str
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict with sanitized plain-English strings."""
        return {
            "org_id": sanitize_plain_english(self.org_id),
            "total_packs": self.total_packs,
            "trust_score": self.trust_score,
            "trust_grade": self.trust_grade,
            "deprecation_score": self.deprecation_score,
            "deprecation_grade": self.deprecation_grade,
            "provenance_score": self.provenance_score,
            "provenance_grade": self.provenance_grade,
            "compatibility_score": self.compatibility_score,
            "compatibility_grade": self.compatibility_grade,
            "overall_score": self.overall_score,
            "overall_grade": self.overall_grade,
            "passing_packs": self.passing_packs,
            "warning_packs": self.warning_packs,
            "blocking_packs": self.blocking_packs,
            "deprecated_packs": self.deprecated_packs,
            "verified_provenance_packs": self.verified_provenance_packs,
            "compatible_packs": self.compatible_packs,
            "generated_utc": sanitize_plain_english(self.generated_utc),
            "notes": [sanitize_plain_english(note) for note in self.notes],
        }


def _score_pack(item: OrgPackHealthInput) -> tuple[float, float, float, float]:
    trust = _TRUST_SCORES[item.trust_tier]
    if not item.consent_verified:
        trust = max(_MIN_SCORE, trust - _CONSENT_PENALTY)

    if item.deprecated:
        deprecation = 0.0
    elif item.deprecation_advisories:
        penalty = _ADVISORY_PENALTY * len(item.deprecation_advisories)
        deprecation = max(_MIN_SCORE, 100.0 - penalty)
    else:
        deprecation = 100.0

    provenance = (
        0.0
        if item.signature_verified is False
        else _PROVENANCE_SCORES[item.provenance_status]
    )
    compatibility = _COMPATIBILITY_SCORES[item.compatibility_status]
    return trust, deprecation, provenance, compatibility


def _classify_pack(item: OrgPackHealthInput) -> str:
    if (
        item.provenance_status in _BLOCKING_PROVENANCE
        or item.signature_verified is False
        or item.compatibility_status == "incompatible"
    ):
        return "BLOCK"
    if (
        item.deprecated
        or item.deprecation_advisories
        or item.findings
        or item.compatibility_status in {"degraded", "unknown"}
        or (item.trust_tier in _UNTRUSTED_TIERS and not item.consent_verified)
    ):
        return "WARN"
    return "PASS"


def _collect_notes(items: Sequence[OrgPackHealthInput]) -> tuple[str, ...]:
    seen: set[str] = set()
    notes: list[str] = []
    ordered_items = sorted(items, key=lambda p: (p.pack_id.lower(), p.pack_id, p.version))
    for item in ordered_items:
        candidates = (item.summary, *item.deprecation_advisories, *item.findings)
        for raw in candidates:
            cleaned = sanitize_plain_english(raw) if contains_disallowed_noise(raw) else raw.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                notes.append(cleaned)
    return tuple(notes)


def _build_scorecard(
    org_id: str,
    items: Sequence[OrgPackHealthInput],
    timestamp: str,
) -> OrgHealthScorecard:
    total = len(items)
    trust_sum = 0.0
    deprecation_sum = 0.0
    provenance_sum = 0.0
    compatibility_sum = 0.0
    passing = 0
    warning = 0
    blocking = 0
    deprecated_count = 0
    verified_prov_count = 0
    compatible_count = 0

    for item in items:
        trust, dep, prov, compat = _score_pack(item)
        trust_sum += trust
        deprecation_sum += dep
        provenance_sum += prov
        compatibility_sum += compat

        status = _classify_pack(item)
        if status == "PASS":
            passing += 1
        elif status == "WARN":
            warning += 1
        else:
            blocking += 1

        if item.deprecated:
            deprecated_count += 1
        if item.provenance_status == "verified" and item.signature_verified is not False:
            verified_prov_count += 1
        if item.compatibility_status == "compatible":
            compatible_count += 1

    trust_score = round(trust_sum / total, _SCORE_DECIMALS)
    deprecation_score = round(deprecation_sum / total, _SCORE_DECIMALS)
    provenance_score = round(provenance_sum / total, _SCORE_DECIMALS)
    compatibility_score = round(compatibility_sum / total, _SCORE_DECIMALS)
    overall_score = round(
        (trust_score + deprecation_score + provenance_score + compatibility_score)
        / _DIMENSION_COUNT,
        _SCORE_DECIMALS,
    )

    return OrgHealthScorecard(
        org_id=org_id,
        total_packs=total,
        trust_score=trust_score,
        trust_grade=score_to_grade(trust_score),
        deprecation_score=deprecation_score,
        deprecation_grade=score_to_grade(deprecation_score),
        provenance_score=provenance_score,
        provenance_grade=score_to_grade(provenance_score),
        compatibility_score=compatibility_score,
        compatibility_grade=score_to_grade(compatibility_score),
        overall_score=overall_score,
        overall_grade=score_to_grade(overall_score),
        passing_packs=passing,
        warning_packs=warning,
        blocking_packs=blocking,
        deprecated_packs=deprecated_count,
        verified_provenance_packs=verified_prov_count,
        compatible_packs=compatible_count,
        generated_utc=timestamp,
        notes=_collect_notes(items),
    )


def compute_org_health_scorecards(
    inputs: Sequence[OrgPackHealthInput],
    *,
    generated_utc: str | None = None,
) -> tuple[OrgHealthScorecard, ...]:
    """Compute deterministic organization health scorecards from pack inputs."""
    if not inputs:
        return ()

    timestamp = (
        generated_utc.strip()
        if generated_utc is not None
        else datetime.now(UTC).isoformat()
    )
    grouped: dict[str, list[OrgPackHealthInput]] = defaultdict(list)
    for item in inputs:
        grouped[item.org_id].append(item)

    ordered_orgs = sorted(grouped, key=lambda name: (name.lower(), name))
    return tuple(
        _build_scorecard(org_id, grouped[org_id], timestamp) for org_id in ordered_orgs
    )


def export_goose_org_health_summary(
    scorecards: Sequence[OrgHealthScorecard],
    *,
    strict: bool = False,
) -> str:
    """Render a deterministic plain-English Markdown summary for Goose surfaces."""
    if not scorecards:
        rendered = "# Organization Health Scorecards\n\nNo organizations to report."
        _assert_clean_rendered(rendered)
        return rendered

    ordered = sorted(scorecards, key=lambda sc: (sc.org_id.lower(), sc.org_id))
    sections: list[str] = ["# Organization Health Scorecards"]

    for card in ordered:
        org_id = _check_or_sanitize(card.org_id, strict=strict, field_name="org_id")
        generated_utc = _check_or_sanitize(
            card.generated_utc, strict=strict, field_name="generated_utc"
        )
        notes = _check_or_sanitize_tuple(card.notes, strict=strict, field_name="notes")

        lines = [
            f"## {org_id} ({card.overall_grade} - {card.overall_score:.2f})",
            "",
            (
                f"- **Total Packs:** {card.total_packs} "
                f"(PASS: {card.passing_packs}, WARN: {card.warning_packs}, BLOCK: {card.blocking_packs})"
            ),
            f"- **Trust:** {card.trust_score:.2f} ({card.trust_grade})",
            (
                f"- **Deprecation:** {card.deprecation_score:.2f} ({card.deprecation_grade}) "
                f"- Deprecated packs: {card.deprecated_packs}"
            ),
            (
                f"- **Provenance:** {card.provenance_score:.2f} ({card.provenance_grade}) "
                f"- Verified packs: {card.verified_provenance_packs}"
            ),
            (
                f"- **Compatibility:** {card.compatibility_score:.2f} ({card.compatibility_grade}) "
                f"- Compatible packs: {card.compatible_packs}"
            ),
        ]
        if generated_utc:
            lines.append(f"- **Generated UTC:** {generated_utc}")
        if notes:
            lines.extend(["", "### Notes", ""])
            lines.extend(f"- {note}" for note in notes)
        sections.append("\n".join(lines))

    rendered = "\n\n".join(sections)
    _assert_clean_rendered(rendered)
    return rendered
