"""Behavioral and adversarial falsification tests for depot://library/living-issue-auditor."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from smartscript_depot.core.algebra import Comb
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.living_issue_auditor import (
    LivingIssueAuditorSmartScript,
    LivingIssueAuditRequest,
    audit_living_issue,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-auditor.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-auditor.smartscript.consent.json"
)
MODULE_PATH = (
    REPO_ROOT / "src" / "smartscript_depot" / "library" / "living_issue_auditor.py"
)

_REPO_FILES = (
    "src/smartscript_depot/core/registry.py",
    "src/smartscript_depot/core/canonical.py",
    "src/smartscript_depot/library/intent_router.py",
    "tests/test_universal_community_packs_v070.py",
)

# Construct host-path patterns via concatenation to keep this test clean under public hygiene checks.
_HOST_PATH_PATTERNS = (
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)


def test_slop_500_word_boilerplate_rejected() -> None:
    """600-word generic ticket with fake path and proxy-only AC MUST fail SLOP-1 and SLOP-2."""
    filler_sentence = (
        "We should modernize the overall architecture and enhance reliability across "
        "multiple workflows so stakeholders experience smoother collaboration and "
        "stronger alignment with long term engineering vision and quality outcomes."
    )
    body = (
        "Update `src/better_system.py` to improve quality across the platform.\n\n"
        + " ".join([filler_sentence] * 18)
        + "\n\n## Acceptance Criteria\n"
        "- [ ] Tests pass\n"
        "- [ ] Code is clean\n"
        "- [ ] Works as expected\n"
        "- [ ] No regressions\n"
    )
    assert len(body.split()) >= 500

    request = LivingIssueAuditRequest(
        title="Improve overall platform quality",
        body=body,
        repo_files=_REPO_FILES,
    )
    report = audit_living_issue(request)

    failed_rules = {f.rule_id for f in report.findings if f.severity == "fail"}
    assert report.passed is False
    assert report.s0.slop1_grounded is False
    assert report.s0.slop2_observable_delta is False
    assert "SLOP-1" in failed_rules
    assert "SLOP-2" in failed_rules
    assert "tests pass" in report.s0.slop2_proxy_only_hits
    assert "code is clean" in report.s0.slop2_proxy_only_hits


def test_slop_repeated_siblings_blocked() -> None:
    """Two sibling sub-issues with >65% Jaccard overlap trigger SLOP-3."""
    shared_body = (
        "Update `src/smartscript_depot/core/registry.py` so `PackRegistry` validates "
        "manifest schema fields consistently during lookup across pack namespaces. "
        "Before: invalid manifest silently skipped. After: raises `ValueError` with "
        "clear diagnostic code and exits with status 1 in CLI validation commands."
    )
    sibling_a = f"{shared_body} Target namespace alpha pack metadata checks."
    sibling_b = f"{shared_body} Target namespace beta pack metadata checks."

    request = LivingIssueAuditRequest(
        title="Validate alpha pack manifest schema",
        body=sibling_a,
        repo_files=_REPO_FILES,
        sibling_bodies=(sibling_b,),
        parent_epic="#112",
    )
    report = audit_living_issue(request)

    assert report.passed is False
    assert report.s0.slop3_passed is False
    assert report.s0.slop3_max_sibling_jaccard > 0.65
    assert report.s0.slop3_duplicate_sibling_index == 0
    assert any(f.rule_id == "SLOP-3" for f in report.findings)


def test_slop_short_grounded_ticket_accepted() -> None:
    """Crisp ~90-word grounded bug ticket with concrete before/after output passes S0."""
    body = (
        "Bug in `src/smartscript_depot/core/registry.py` inside `resolve_uri`.\n\n"
        "Failing input: `depot://library/nonexistent-pack` with trailing slash.\n"
        "Before: raises unhandled `KeyError` and exits 2.\n"
        "After: raises `ValueError` mentioning `depot://library/nonexistent-pack` and exits 1.\n\n"
        "## Acceptance Criteria\n"
        "- [ ] `pytest -q tests/test_universal_community_packs_v070.py` passes with exit 0.\n"
        "- [ ] Calling `resolve_uri('depot://library/missing/')` raises `ValueError`.\n"
    )
    word_count = len(body.split())
    assert 40 <= word_count <= 150

    request = LivingIssueAuditRequest(
        title="Fix trailing-slash URI lookup in PackRegistry.resolve_uri",
        body=body,
        repo_files=_REPO_FILES,
        repo_symbols=("PackRegistry", "resolve_uri"),
    )
    report = audit_living_issue(request)

    assert report.passed is True
    assert report.s0.passed is True
    assert report.s0.slop1_grounded is True
    assert "src/smartscript_depot/core/registry.py" in report.s0.slop1_matched_artifacts
    assert report.s0.slop2_observable_delta is True
    assert report.s0.slop3_passed is True
    assert report.findings == ()


def test_slop_no_jev_key_honest_gear_receipt() -> None:
    """Unkeyed run reports honest s0_deterministic gear and skipped_no_key statuses."""
    request = LivingIssueAuditRequest(
        title="Validate canonical hashing",
        body=(
            "Check `src/smartscript_depot/core/canonical.py` `sha256_canonical`.\n"
            "Before: key ordering differed. After: returns identical 64-char sha256."
        ),
        repo_files=_REPO_FILES,
        repo_symbols=("sha256_canonical",),
    )
    report = audit_living_issue(request)

    assert report.gear_used == "s0_deterministic"
    assert report.provenance == "s0_deterministic"
    assert report.s1_status == "skipped_no_key"
    assert report.s2_status == "skipped_no_key"
    assert report.s1.status == "skipped_no_key"
    assert report.s2_remediations == ()


def test_pack_registry_resolves_and_consent_sha256_matches() -> None:
    """PackRegistry resolves the URI and consent.json pack_sha256 matches canonical hash."""
    registry = PackRegistry()
    resolved_path = registry.resolve_uri("depot://library/living-issue-auditor")
    manifest = registry.load_manifest("depot://library/living-issue-auditor")
    raw = json.loads(resolved_path.read_text(encoding="utf-8"))
    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))

    assert resolved_path == PACK_PATH
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw["uri"] == "depot://library/living-issue-auditor"
    assert raw["effect_row"] == ["read_only"]
    assert raw["maturity"]["provenance"] == "s0_deterministic"

    expected_sha = sha256_canonical(raw)
    assert consent["pack_sha256"] == expected_sha
    assert consent["source_repo_name"] == "josh-p-dev/Smartscript-Depot"
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_slop1_type_spike_and_new_module_exemptions() -> None:
    """SLOP-1 allows type:spike labels and new-module: under existing repo parent dirs."""
    spike_req = LivingIssueAuditRequest(
        title="Explore future indexing layout",
        body="Before: no benchmark exists. After: report latency delta in ms.",
        labels=("type:spike",),
        repo_files=_REPO_FILES,
    )
    assert audit_living_issue(spike_req).s0.slop1_grounded is True

    new_mod_req = LivingIssueAuditRequest(
        title="Add living issue auditor module",
        body=(
            "new-module: src/smartscript_depot/library/future_helper.py\n"
            "Before: missing helper. After: returns exit 0 from `pytest -q`."
        ),
        repo_files=_REPO_FILES,
    )
    assert audit_living_issue(new_mod_req).s0.slop1_grounded is True

    bad_new_mod_req = LivingIssueAuditRequest(
        title="Add helper in nonexistent dir",
        body=(
            "new-module: src/nowhere_land/future_helper.py\n"
            "Before: missing helper. After: returns exit 0 from `pytest -q`."
        ),
        repo_files=_REPO_FILES,
    )
    assert audit_living_issue(bad_new_mod_req).s0.slop1_grounded is False


def test_s1_cyclic_permutation_and_s2_remediation_with_clients() -> None:
    """Configured S1/S2 clients populate rubric fields, cyclic check, and remediations."""
    seen_orders: list[list[str]] = []

    def fake_s1(payload: dict[str, Any]) -> dict[str, Any]:
        seen_orders.append(payload["choices"])
        return {
            "title_echo_only": True,
            "boilerplate_ratio": 0.72,
            "grounded_in_repo_artifacts": False,
            "behavioral_ac": False,
        }

    def fake_s2(payload: dict[str, Any]) -> list[str]:
        rule_ids = [f["rule_id"] for f in payload["findings"]]
        return [f"Add concrete repo path and assertion for {','.join(rule_ids)}."]

    req = LivingIssueAuditRequest(
        title="Fix bug",
        body="Fix bug quickly.",
        repo_files=_REPO_FILES,
    )
    report = audit_living_issue(req, s1_client=fake_s1, s2_client=fake_s2)

    assert len(seen_orders) == 2
    assert seen_orders[0] != seen_orders[1]
    assert report.s1_status == "completed"
    assert report.s1.cyclic_permutation_consistent is True
    assert report.s1.title_echo_only is True
    assert report.s2_status == "completed"
    assert report.gear_used == "s2_remediation"
    assert report.provenance == "s2_remediation"
    assert len(report.s2_remediations) == 1
    assert report.passed is False


def test_algebraic_pipeline_and_public_hygiene() -> None:
    """Verify pipe -> fence(airlock) -> fanout -> store combinator and zero leaks."""
    auditor = LivingIssueAuditorSmartScript()
    expr = auditor.build_expr(lambda x, _ctx: x, lambda x, _ctx: x)

    assert isinstance(expr, Comb)
    assert expr.op == "pipe(pipe(fence:airlock,fanout(audit_slop_s0,audit_rubric_s1)),store:receipt)"

    for path in (MODULE_PATH, PACK_PATH, CONSENT_PATH):
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower()
        for pat in _HOST_PATH_PATTERNS:
            assert pat.search(text) is None, f"Host path leaked in {path.name}"
