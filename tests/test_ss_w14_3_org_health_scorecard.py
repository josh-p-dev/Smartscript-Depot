"""Behavioral and adversarial tests for organization health scorecards (SS-W14-3)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from smartscript_depot.reporting.org_health_scorecard import (
    OrgHealthScorecard,
    OrgPackHealthInput,
    compute_org_health_scorecards,
    export_goose_org_health_summary,
    score_to_grade,
)
from smartscript_depot.reporting.pack_audit_formatter import (
    format_org_health_scorecard_report,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
ETA_RE = re.compile(r"\b(?:eta\s*:|estimated\s+time\s+remaining)\b", re.IGNORECASE)
FIXED_UTC = "2027-01-01T00:00:00+00:00"
SYNTHETIC_UUID = "123e4567-e89b-12d3-a456-426614174000"


def _sample_inputs() -> list[OrgPackHealthInput]:
    return [
        # Healthy org (alpha-org)
        OrgPackHealthInput(
            org_id="alpha-org",
            pack_id="pack-alpha-1",
            version="1.0.0",
            trust_tier="official",
            provenance_status="verified",
            compatibility_status="compatible",
            deprecated=False,
            consent_verified=True,
            signature_verified=True,
            summary="Clean verified pack.",
        ),
        OrgPackHealthInput(
            org_id="alpha-org",
            pack_id="pack-alpha-2",
            version="1.2.0",
            trust_tier="verified",
            provenance_status="verified",
            compatibility_status="compatible",
            deprecated=False,
            consent_verified=True,
            signature_verified=True,
            summary="Second clean pack.",
        ),
        # Degraded org (beta-org)
        OrgPackHealthInput(
            org_id="beta-org",
            pack_id="pack-beta-1",
            version="0.9.0",
            trust_tier="partner",
            provenance_status="attested",
            compatibility_status="degraded",
            deprecation_advisories=("Legacy hook deprecated soon",),
            deprecated=False,
            consent_verified=True,
            signature_verified=True,
            findings=("Minor compatibility warning",),
        ),
        OrgPackHealthInput(
            org_id="beta-org",
            pack_id="pack-beta-2",
            version="0.8.0",
            trust_tier="community",
            provenance_status="unverified",
            compatibility_status="compatible",
            deprecated=True,
            consent_verified=True,
            signature_verified=False,
            findings=("Deprecated pack in use",),
        ),
        # Failing org (gamma-org)
        OrgPackHealthInput(
            org_id="gamma-org",
            pack_id="pack-gamma-1",
            version="0.1.0",
            trust_tier="unverified",
            provenance_status="tampered",
            compatibility_status="incompatible",
            deprecation_advisories=("End of life",),
            deprecated=True,
            consent_verified=False,
            signature_verified=False,
            findings=("Signature verification failed", "Tampered provenance"),
        ),
    ]


def test_score_to_grade_boundaries() -> None:
    assert score_to_grade(100.0) == "A"
    assert score_to_grade(90.0) == "A"
    assert score_to_grade(89.99) == "B"
    assert score_to_grade(80.0) == "B"
    assert score_to_grade(79.99) == "C"
    assert score_to_grade(70.0) == "C"
    assert score_to_grade(69.99) == "D"
    assert score_to_grade(60.0) == "D"
    assert score_to_grade(59.99) == "F"
    assert score_to_grade(0.0) == "F"


def test_compute_org_health_scorecards_empty_and_deterministic_sort() -> None:
    assert compute_org_health_scorecards(()) == ()

    ordered = _sample_inputs()
    reversed_inputs = list(reversed(ordered))
    first = compute_org_health_scorecards(ordered, generated_utc=FIXED_UTC)
    second = compute_org_health_scorecards(reversed_inputs, generated_utc=FIXED_UTC)

    assert [card.org_id for card in first] == ["alpha-org", "beta-org", "gamma-org"]
    assert first == second


def test_multi_org_aggregation_scores_grades_and_counts() -> None:
    scorecards = compute_org_health_scorecards(_sample_inputs(), generated_utc=FIXED_UTC)
    by_org = {card.org_id: card for card in scorecards}

    alpha = by_org["alpha-org"]
    assert alpha.total_packs == 2
    assert alpha.verified_provenance_packs == 2
    assert alpha.compatible_packs == 2
    assert alpha.deprecated_packs == 0
    assert alpha.passing_packs + alpha.warning_packs + alpha.blocking_packs == alpha.total_packs
    assert alpha.blocking_packs == 0
    assert alpha.overall_grade == score_to_grade(alpha.overall_score)
    assert alpha.trust_grade == score_to_grade(alpha.trust_score)
    assert alpha.deprecation_grade == score_to_grade(alpha.deprecation_score)
    assert alpha.provenance_grade == score_to_grade(alpha.provenance_score)
    assert alpha.compatibility_grade == score_to_grade(alpha.compatibility_score)

    beta = by_org["beta-org"]
    assert beta.total_packs == 2
    assert beta.deprecated_packs == 1
    assert beta.verified_provenance_packs == 0
    assert beta.compatible_packs == 1
    assert beta.passing_packs + beta.warning_packs + beta.blocking_packs == beta.total_packs

    gamma = by_org["gamma-org"]
    assert gamma.total_packs == 1
    assert gamma.deprecated_packs == 1
    assert gamma.verified_provenance_packs == 0
    assert gamma.compatible_packs == 0
    assert gamma.blocking_packs >= 1
    assert gamma.passing_packs + gamma.warning_packs + gamma.blocking_packs == gamma.total_packs

    assert alpha.overall_score > beta.overall_score > gamma.overall_score
    assert alpha.generated_utc == FIXED_UTC


@pytest.mark.parametrize(
    "kwargs",
    [
        {"org_id": "", "pack_id": "p1"},
        {"org_id": "   ", "pack_id": "p1"},
        {"org_id": "org1", "pack_id": ""},
        {"org_id": "org1", "pack_id": "   "},
        {"org_id": "org1", "pack_id": "p1", "trust_tier": "invalid-tier"},
        {"org_id": "org1", "pack_id": "p1", "provenance_status": "bogus"},
        {"org_id": "org1", "pack_id": "p1", "compatibility_status": "broken"},
    ],
)
def test_org_pack_health_input_validation_errors(kwargs: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        OrgPackHealthInput(**kwargs)


def test_scorecard_to_dict_is_json_serializable_and_sanitized() -> None:
    noisy_input = OrgPackHealthInput(
        org_id="noise-org",
        pack_id="noisy-pack",
        summary=f"Run {SYNTHETIC_UUID} ETA: 5m remaining",
        findings=(f"Issue {SYNTHETIC_UUID} estimated time remaining: 10 minutes",),
        deprecation_advisories=("Deprecated soon",),
    )
    (card,) = compute_org_health_scorecards([noisy_input], generated_utc=FIXED_UTC)
    payload = card.to_dict()

    dumped = json.dumps(payload, sort_keys=True)
    assert isinstance(dumped, str)
    assert payload["org_id"] == "noise-org"
    assert not UUID_RE.search(dumped)
    assert not ETA_RE.search(dumped)


def test_export_goose_org_health_summary_empty_and_deterministic() -> None:
    empty_md = export_goose_org_health_summary(())
    assert empty_md
    assert empty_md == export_goose_org_health_summary(())
    assert not UUID_RE.search(empty_md)
    assert not ETA_RE.search(empty_md)

    scorecards = compute_org_health_scorecards(_sample_inputs(), generated_utc=FIXED_UTC)
    md_a = export_goose_org_health_summary(scorecards)
    md_b = export_goose_org_health_summary(scorecards)
    assert md_a == md_b
    assert "alpha-org" in md_a
    assert "beta-org" in md_a
    assert "gamma-org" in md_a
    assert not UUID_RE.search(md_a)
    assert not ETA_RE.search(md_a)


def test_export_goose_org_health_summary_sanitizes_and_strict_raises() -> None:
    adversarial_card = OrgHealthScorecard(
        org_id="adv-org",
        total_packs=1,
        trust_score=80.0,
        trust_grade="B",
        deprecation_score=100.0,
        deprecation_grade="A",
        provenance_score=80.0,
        provenance_grade="B",
        compatibility_score=80.0,
        compatibility_grade="B",
        overall_score=85.0,
        overall_grade="B",
        passing_packs=1,
        warning_packs=0,
        blocking_packs=0,
        deprecated_packs=0,
        verified_provenance_packs=1,
        compatible_packs=1,
        generated_utc=FIXED_UTC,
        notes=(
            f"Trace {SYNTHETIC_UUID} ETA: 5m",
            "estimated time remaining: 10 minutes",
        ),
    )

    sanitized = export_goose_org_health_summary([adversarial_card], strict=False)
    assert not UUID_RE.search(sanitized)
    assert not ETA_RE.search(sanitized)

    with pytest.raises(ValueError):
        export_goose_org_health_summary([adversarial_card], strict=True)


def test_pack_audit_formatter_wiring() -> None:
    scorecards = compute_org_health_scorecards(_sample_inputs(), generated_utc=FIXED_UTC)
    direct = export_goose_org_health_summary(scorecards)
    wired = format_org_health_scorecard_report(scorecards)
    assert wired == direct


def test_repo_invariants_router_loc_and_zero_fractalpus_imports() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    import_hits = [
        path
        for path in src_root.rglob("*.py")
        if re.search(r"^\s*(?:import|from)\s+fractalpus\b", path.read_text(encoding="utf-8"), re.MULTILINE)
    ]
    assert import_hits == []
