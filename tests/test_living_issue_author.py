"""Behavioral verification for `depot://library/living-issue-author` (#113)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.living_issue_author import (
    MANDATORY_SECTIONS,
    LivingIssueAuthorSmartScript,
    LivingIssueRequest,
    author_living_issue,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-author.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-author.smartscript.consent.json"
)


def _walk_expr_ops(node: dict[str, Any]) -> list[str]:
    ops: list[str] = []
    op = node.get("op")
    if isinstance(op, str):
        ops.append(op.lower())
    for step in node.get("steps", ()) or ():
        if isinstance(step, dict):
            ops.extend(_walk_expr_ops(step))
    for branch in node.get("branches", ()) or ():
        if isinstance(branch, dict):
            ops.extend(_walk_expr_ops(branch))
    body = node.get("body")
    if isinstance(body, dict):
        ops.extend(_walk_expr_ops(body))
    return ops


def test_offline_s0_scaffolds_all_six_sections_with_honest_provenance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        msg = "Outbound network access must never occur in offline S0 mode"
        raise AssertionError(msg)

    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    result = author_living_issue(
        title="Add deterministic cache invalidation",
        raw_notes="As a maintainer, I want deterministic invalidation so that stale reads never occur.",
        repo_context={"src/app/cache.py": "In-memory cache implementation"},
        kind="sub_issue",
        owned_globs=("src/app/cache.py",),
    )

    assert len(result.sections) == 6
    assert tuple(s.heading for s in result.sections) == MANDATORY_SECTIONS
    for heading in MANDATORY_SECTIONS:
        assert f"## {heading}" in result.markdown

    assert result.gear_used == "s0_deterministic"
    assert result.provenance == "s0_deterministic"
    assert result.s1_status == "skipped_no_key"
    assert result.s2_status == "skipped_no_key"
    assert result.s1_confidence is None
    assert "Architectural Design, Invariants & Rejected Alternatives" in result.missing_sections
    assert "Behavioral Acceptance Criteria & Adversarial Falsification Tests" in result.missing_sections
    assert any("missing_invariants" in item for item in result.needs_enrichment)
    assert result.airlock.redacted is False
    assert result.airlock.blocked is False


def test_airlock_redacts_synthetic_secret_and_host_path_zero_echo() -> None:
    fake_secret = "sk" + "-" + "or" + "-v1-" + ("a1b2c3d4" * 3)
    fake_win_path = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.env"
    fake_posix_path = "/" + "home" + "/" + "alice" + "/" + "private.pem"
    notes = (
        f"API_KEY={fake_secret}\n"
        f"Read config from {fake_win_path} and {fake_posix_path}\n"
        "Goal: ensure fail-closed redaction with zero echo."
    )

    result = author_living_issue(title="Airlock redaction check", raw_notes=notes)

    assert result.airlock.redacted is True
    assert result.airlock.blocked is True
    assert result.airlock.total_findings >= 3
    receipt_json = json.dumps(result.to_dict())
    assert fake_secret not in receipt_json
    assert fake_win_path not in receipt_json
    assert fake_posix_path not in receipt_json
    assert "alice" not in receipt_json


def test_ungrounded_file_paths_are_not_fabricated() -> None:
    supplied_path = "src/smartscript_depot/library/living_issue_author.py"
    hallucinated_path = "src/smartscript_depot/nonexistent/phantom_module.py"
    result = author_living_issue(
        title="Strict citation grounding",
        raw_notes=f"Problem observed around {hallucinated_path} and {supplied_path}.",
        repo_context={supplied_path: "Living issue author module"},
    )

    assert result.grounded_files == (supplied_path,)
    assert hallucinated_path in result.ungrounded_paths_ignored
    assert supplied_path not in result.ungrounded_paths_ignored
    problem_section = next(
        s for s in result.sections if s.heading == "Problem Context & Grounded Evidence"
    )
    assert f"- `{supplied_path}`" in problem_section.content
    assert f"- `{hallucinated_path}`" not in problem_section.content


def test_registry_resolution_manifest_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    resolved_path = registry.resolve_uri("depot://library/living-issue-author")
    manifest = registry.load_manifest("depot://library/living-issue-author")
    raw = json.loads(resolved_path.read_text(encoding="utf-8"))
    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))

    assert resolved_path.resolve() == PACK_PATH.resolve()
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw["uri"] == "depot://library/living-issue-author"
    assert raw["effect_row"] == ["read_only"]
    assert raw["maturity"]["provenance"] == "s0_deterministic"

    ops = _walk_expr_ops(raw["expr"])
    assert "pipe" in ops
    assert "fence" in ops
    assert "fanout" in ops
    assert "store" in ops

    expected_sha = sha256_canonical(raw)
    assert consent["pack_sha256"] == expected_sha
    assert consent["source_repo_name"] == "josh-p-dev/Smartscript-Depot"
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_injected_s1_and_s2_escalation_and_grounding_enforcement() -> None:
    supplied = "src/smartscript_depot/library/living_issue_author.py"
    invented = "src/smartscript_depot/invented/ghost.py"
    seen_s1_payloads: list[dict[str, Any]] = []
    seen_s2_payloads: list[dict[str, Any]] = []

    def _s1_gate(payload: dict[str, Any]) -> dict[str, Any]:
        seen_s1_payloads.append(payload)
        return {
            "confidence": 0.42,
            "hollow_sections": ["Architectural Design, Invariants & Rejected Alternatives"],
            "missing_signals": ["missing_invariants"],
        }

    def _s2_synth(payload: dict[str, Any]) -> dict[str, Any]:
        seen_s2_payloads.append(payload)
        return {
            "sections": {
                "Architectural Design, Invariants & Rejected Alternatives": (
                    f"Ground changes in {supplied}; avoid {invented}. Keep stdlib-only invariant."
                ),
            }
        }

    script = LivingIssueAuthorSmartScript()
    request = LivingIssueRequest(
        title="Escalate missing architecture",
        raw_notes="As a developer, I want specs grounded so that reviews are fast.",
        repo_context={supplied: "Author SmartScript module"},
        kind="issue",
        owned_globs=(supplied,),
    )
    result = script.author(request, s1_gate=_s1_gate, s2_synthesizer=_s2_synth)

    assert len(seen_s1_payloads) == 1
    assert len(seen_s2_payloads) == 1
    assert result.gear_used == "s2_fast"
    assert result.provenance == "s2_fast"
    assert result.s1_status == "evaluated"
    assert result.s2_status == "completed"
    assert result.s1_confidence == 0.42
    assert "Architectural Design, Invariants & Rejected Alternatives" not in result.missing_sections

    arch_section = next(
        s for s in result.sections if s.heading == "Architectural Design, Invariants & Rejected Alternatives"
    )
    assert arch_section.status == "enriched"
    assert supplied in arch_section.content
    assert invented not in arch_section.content
    assert "[ungrounded-path-omitted]" in arch_section.content


def test_injected_s1_high_confidence_skips_s2() -> None:
    s2_called = False

    def _s1_gate(_payload: dict[str, Any]) -> dict[str, Any]:
        return {"confidence": 0.95, "hollow_sections": [], "missing_signals": []}

    def _s2_synth(_payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal s2_called
        s2_called = True
        return {}

    result = author_living_issue(
        title="Already complete spec",
        raw_notes="As a user, I want clear specs so that work stays aligned.",
        s1_gate=_s1_gate,
        s2_synthesizer=_s2_synth,
    )

    assert s2_called is False
    assert result.gear_used == "s1_gate"
    assert result.provenance == "s1_gate"
    assert result.s1_status == "evaluated"
    assert result.s2_status == "not_needed"
    assert result.s1_confidence == 0.95
