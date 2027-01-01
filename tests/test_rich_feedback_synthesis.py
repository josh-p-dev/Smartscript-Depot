"""Behavioral and adversarial tests for rich_feedback_synthesis (#125)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import smartscript_depot.library as library_pkg
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.rich_feedback_synthesis import (
    CapabilityOutcomeBreakdown,
    FeedbackSynthesisRequest,
    RecommendationItem,
    RichFeedbackSynthesizer,
    is_generic_placeholder_title,
    redact_bucket_a,
    synthesize_rich_feedback,
)
from smartscript_depot.verification import verify_manifest_static

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "rich-feedback-synthesis.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "rich-feedback-synthesis.smartscript.consent.json"
)
MODULE_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "library"
    / "rich_feedback_synthesis.py"
)

# Synthetic host-path regexes constructed via concatenation to stay public-hygiene clean.
_HOST_PATH_PATTERNS = (
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)


def test_generic_placeholder_titles_are_blocked() -> None:
    constructed_project_title = "Frac" + "talpus Feedback Draft"
    for bad_title in ("Feedback Draft", "Example Feedback Draft", constructed_project_title):
        assert is_generic_placeholder_title(bad_title) is True
        result = synthesize_rich_feedback(
            FeedbackSynthesisRequest(
                version="v0.9.0",
                title=bad_title,
                scars=("ruff check failed on verification module",),
            )
        )
        assert result.verdict == "BLOCK_SPARSE"
        assert "generic_placeholder_title" in result.block_reasons


def test_sparse_bare_zero_draft_is_blocked() -> None:
    empty_result = synthesize_rich_feedback(
        FeedbackSynthesisRequest(
            version="v0.9.0",
            capability_ledger_entries=({"capability": "py-lint", "invoked": 0, "effective": 0},),
        )
    )
    assert empty_result.verdict == "BLOCK_SPARSE"
    assert "sparse_or_empty_evidence" in empty_result.block_reasons

    unexplained_zero = synthesize_rich_feedback(
        FeedbackSynthesisRequest(
            version="v0.9.0",
            capability_ledger_entries=({"capability": "py-test", "invoked": 10, "effective": 0},),
        )
    )
    assert unexplained_zero.verdict == "BLOCK_SPARSE"
    assert "unexplained_zero_effective_counter" in unexplained_zero.block_reasons
    assert unexplained_zero.outcome_breakdown[0].zero_effective_explained is False


def test_rich_evidence_with_explained_zero_effective_is_allowed_and_auto_titled() -> None:
    result = synthesize_rich_feedback(
        FeedbackSynthesisRequest(
            version="v0.9.1",
            scars=("pytest failed with exit_code=1 on stale fixture",),
            friction_candidates=("manual consent sha regeneration",),
            degraded_organs=("mcp-docs-sync",),
            capability_ledger_entries=(
                {
                    "capability": "pre-pr-verify",
                    "invoked": 10,
                    "effective": 0,
                    "skipped": 6,
                    "failed": 3,
                    "unmapped": 1,
                    "reasons": ["missing_worktree_env", "timeout_on_ci_mirror"],
                },
            ),
        )
    )

    assert result.verdict == "ALLOW_RICH"
    assert result.block_reasons == ()
    assert "v0.9.1" in result.title
    assert "mcp-docs-sync" in result.title
    assert is_generic_placeholder_title(result.title) is False
    assert len(result.outcome_breakdown) == 1
    bd = result.outcome_breakdown[0]
    assert isinstance(bd, CapabilityOutcomeBreakdown)
    assert bd.invoked == 10
    assert bd.effective == 0
    assert bd.skipped == 6
    assert bd.failed == 3
    assert bd.unmapped == 1
    assert bd.zero_effective_explained is True
    assert "skipped=6" in bd.explanation
    assert "failed=3" in bd.explanation
    assert "unmapped=1" in bd.explanation
    assert len(result.recommendations) >= 2
    assert len(result.digest_sha256) == 64


def test_bucket_a_airlock_redaction_in_s0_and_s2_paths() -> None:
    win_path = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"
    posix_path = "/" + "home/" + "bob/private/key.pem"
    sk_token = "sk" + "-" + "or" + "-v1-abcdef1234567890"
    ghp_token = "ghp" + "_" + "1234567890abcdef1234567890"
    bearer_token = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.payload.sig"

    redacted_text, cats = redact_bucket_a(f"{win_path} {posix_path} {sk_token} {ghp_token} {bearer_token}")
    assert win_path not in redacted_text
    assert posix_path not in redacted_text
    assert sk_token not in redacted_text
    assert ghp_token not in redacted_text
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted_text
    assert len(cats) >= 5

    class _LeakyS2:
        def synthesize_recommendations(self, **_: object) -> list[dict[str, object]]:
            return [
                {
                    "priority": "P0",
                    "title": f"Fix leak at {win_path}",
                    "root_cause": f"Token {sk_token} exposed in {posix_path}",
                    "action": f"Rotate {ghp_token} and {bearer_token}",
                    "evidence_refs": [win_path],
                }
            ]

    res = RichFeedbackSynthesizer(s2_client=_LeakyS2()).synthesize(
        FeedbackSynthesisRequest(
            version="v0.9.2",
            scars=(f"Error reading {win_path} with {sk_token}",),
            user_notes=f"Check {posix_path} and {ghp_token}",
        )
    )

    assert res.verdict == "ALLOW_RICH"
    assert res.s2_status == "ok"
    assert res.gear_used == "s2_fast"
    assert res.redaction_count > 0
    for leaked in (win_path, posix_path, sk_token, ghp_token, "eyJhbGciOiJIUzI1NiJ9"):
        assert leaked not in res.markdown_body
        assert leaked not in res.title
        for rec in res.recommendations:
            assert leaked not in rec.title
            assert leaked not in rec.root_cause
            assert leaked not in rec.action


def test_offline_honesty_reports_s0_deterministic_and_skipped_no_key() -> None:
    result = RichFeedbackSynthesizer().run(
        {
            "version": "v0.9.0",
            "scars": ["deterministic local scar"],
        }
    )

    assert result.verdict == "ALLOW_RICH"
    assert result.gear_used == "s0_deterministic"
    assert result.provenance == "s0_deterministic"
    assert result.s1_status == "skipped_no_key"
    assert result.s2_status == "skipped_no_key"
    assert result.s1_scores == {}


def test_s1_s2_escalation_and_graceful_fallback() -> None:
    class _FakeS1:
        def score_feedback(self, **_: object) -> dict[str, float]:
            return {
                "title_specificity": 0.92,
                "root_cause_depth": 0.88,
                "counter_explanation": 0.95,
            }

    class _BrokenClient:
        def score_feedback(self, **_: object) -> dict[str, float]:
            msg = "s1 unavailable"
            raise RuntimeError(msg)

        def synthesize_recommendations(self, **_: object) -> list[RecommendationItem]:
            msg = "s2 unavailable"
            raise RuntimeError(msg)

    ok_res = synthesize_rich_feedback(
        {"version": "v0.9.0", "scars": ["timeout in runner"]},
        s1_client=_FakeS1(),
    )
    assert ok_res.gear_used == "s1_gate"
    assert ok_res.s1_status == "ok"
    assert ok_res.s2_status == "skipped_no_key"
    assert ok_res.s1_scores["title_specificity"] == pytest.approx(0.92)

    fb_res = synthesize_rich_feedback(
        {"version": "v0.9.0", "scars": ["timeout in runner"]},
        s1_client=_BrokenClient(),
        s2_client=_BrokenClient(),
    )
    assert fb_res.gear_used == "s0_deterministic"
    assert fb_res.s1_status == "fallback_error"
    assert fb_res.s2_status == "fallback_error"


def test_registry_resolves_pack_static_verify_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    uri = "depot://library/rich-feedback-synthesis"
    resolved_path = registry.resolve_uri(uri)
    manifest = registry.load_manifest(uri)
    raw = json.loads(resolved_path.read_text(encoding="utf-8"))
    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))

    assert resolved_path.resolve() == PACK_PATH.resolve()
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw["uri"] == uri
    assert raw["effect_row"] == ["read_only"]
    assert raw["maturity"]["provenance"] == "s0_deterministic"

    report = verify_manifest_static(DagManifest.from_dict(raw))
    assert report.ok is True

    expected_sha = sha256_canonical(raw)
    assert consent["pack_sha256"] == expected_sha
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_pack_and_module_zero_forbidden_refs_and_zero_host_paths() -> None:
    forbidden = "frac" + "talpus"
    for path in (PACK_PATH, CONSENT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        assert forbidden not in text.lower(), f"Forbidden ref in {path.name}"
        for pat in _HOST_PATH_PATTERNS:
            assert pat.search(text) is None, f"Host path pattern matched in {path.name}"


def test_library_init_exports_and_optional_sibling_modules() -> None:
    assert library_pkg.RichFeedbackSynthesizer is RichFeedbackSynthesizer
    assert library_pkg.synthesize_rich_feedback is synthesize_rich_feedback
    assert library_pkg.is_generic_placeholder_title is is_generic_placeholder_title
    assert library_pkg.redact_bucket_a is redact_bucket_a
    assert "role_evolver" in library_pkg._OPTIONAL_SIBLING_MODULES
    assert "discussion_triage_and_reply" in library_pkg._OPTIONAL_SIBLING_MODULES
    with pytest.raises(AttributeError):
        _ = library_pkg.definitely_nonexistent_rich_feedback_symbol
