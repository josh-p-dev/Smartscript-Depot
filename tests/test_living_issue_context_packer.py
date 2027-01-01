"""Behavioral and falsification tests for living_issue_context_packer (#116)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import smartscript_depot.library as library_pkg
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.living_issue_context_packer import (
    CommentRecord,
    ContextPackRequest,
    LivingIssueContextPacker,
    ParentEpic,
    SiblingIssue,
    pack_issue_context,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-context-packer.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-context-packer.smartscript.consent.json"
)
MODULE_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "library"
    / "living_issue_context_packer.py"
)

# Synthetic host-path regex constructed via concatenation to stay public-hygiene clean.
_HOST_PATH_PATTERNS = (
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)


def _has_balanced_fences(text: str) -> bool:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            count = len(stripped) - len(stripped.lstrip(ch))
            if not in_fence:
                in_fence = True
                fence_char = ch
                fence_len = count
            elif ch == fence_char and count >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
    return not in_fence


def test_l3_budget_ceiling_with_3000w_epic_and_50_comments() -> None:
    prose_3000w = " ".join(f"background{i}" for i in range(3000))
    code_block = "```python\ndef sample():\n    return 42\n"
    assertions = (
        "assertion_alpha_budget_holds",
        "assertion_beta_fences_closed",
        "assertion_gamma_digest_emitted",
    )
    body = (
        "## Problem Context\n"
        f"{prose_3000w}\n\n"
        f"{code_block}\n"
        "## Acceptance Criteria\n"
        + "\n".join(f"- [ ] {item}" for item in assertions)
    )
    comments = tuple(
        CommentRecord(
            author=f"bot{i}",
            body=f"status:in-progress transition update {i}",
            comment_id=f"c{i}",
        )
        if i % 2 == 0
        else CommentRecord(
            author=f"dev{i}",
            body=f"Decision: keep contract {i} immutable.",
            comment_id=f"c{i}",
        )
        for i in range(50)
    )
    epic = ParentEpic(
        number=112,
        title="Living Issue Graph Epic",
        body=prose_3000w,
        north_star="Zero naive context dumping across tiers.",
    )
    result = pack_issue_context(
        ContextPackRequest(
            target_issue_number=116,
            title="Context Packer",
            body=body,
            level="L3",
            comments=comments,
            parent_epic=epic,
        )
    )

    assert result.char_count <= 1000
    assert len(result.packed_text) <= 1000
    assert _has_balanced_fences(result.packed_text)
    for item in assertions:
        assert item in result.packed_text
    assert result.truncated is True
    assert "full_ref=#116" in result.packed_text


def test_no_mid_word_truncation_drops_acceptance_criteria() -> None:
    long_prose = " ".join(f"explanatorytoken{i}" for i in range(400))
    ac_1 = "MUST preserve zero dangling fences"
    ac_2 = "MUST compact problem prose before acceptance"
    body = (
        f"## Problem Context\n{long_prose}\n\n"
        f"## Acceptance Criteria\n- {ac_1}\n- {ac_2}\n"
    )
    result = pack_issue_context(
        ContextPackRequest(
            target_issue_number=201,
            title="Acceptance Priority",
            body=body,
            level="L3",
        )
    )

    assert ac_1 in result.packed_text
    assert ac_2 in result.packed_text
    assert result.char_count <= result.char_budget
    assert _has_balanced_fences(result.packed_text)
    # Ensure no partial explanatorytoken word fragment leaked from mid-word slicing.
    for token in result.packed_text.split():
        cleaned = token.strip(".,;:")
        if cleaned.startswith("explanatorytoken"):
            suffix = cleaned.removeprefix("explanatorytoken")
            assert suffix.isdigit()


def test_comment_transition_noise_collapsed() -> None:
    transitions = tuple(
        CommentRecord(
            author="board-bot",
            body=f"Moved to status:in-review step {i}",
            comment_id=f"t{i}",
        )
        for i in range(10)
    )
    decision = CommentRecord(
        author="architect",
        body="Decision: retain canonical digest hash for steady state.",
        comment_id="d1",
    )
    receipt = CommentRecord(
        author="ci",
        body="PR #120 merged commit abcdef1 verified green",
        comment_id="r1",
    )
    result = pack_issue_context(
        ContextPackRequest(
            target_issue_number=116,
            title="Noise Collapse",
            body="## Acceptance\n- Collapse transitions",
            level="L2",
            comments=(*transitions, decision, receipt),
        )
    )

    assert result.transitions_collapsed == 10
    assert result.decisions_kept == 2
    assert "transitions=10" in result.packed_text
    assert "retain canonical digest hash" in result.packed_text
    assert "PR #120" in result.packed_text


def test_unchanged_digest_deduplicates() -> None:
    req = ContextPackRequest(
        target_issue_number=116,
        title="Dedup Check",
        body="## Acceptance\n- Emits deterministic digest",
        level="L3",
    )
    first = pack_issue_context(req)
    second = pack_issue_context(
        ContextPackRequest(
            target_issue_number=req.target_issue_number,
            title=req.title,
            body=req.body,
            level=req.level,
            previous_digest_sha256=first.digest_sha256,
        )
    )

    assert first.unchanged is False
    assert len(first.digest_sha256) == 64
    assert second.unchanged is True
    assert second.digest_sha256 == first.digest_sha256
    assert second.char_count < 120
    assert "#116" in second.packed_text
    assert "unchanged" in second.packed_text


def test_registry_resolves_pack_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    uri = "depot://library/living-issue-context-packer"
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

    expected_sha = sha256_canonical(raw)
    assert consent["pack_sha256"] == expected_sha
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_role_scoped_projection_excludes_irrelevant_sections() -> None:
    body = (
        "## User Story\nAs a builder I pack context.\n\n"
        "## Problem Context\nHuge naive context dumps waste tokens.\n\n"
        "## Architecture\nPipe into airlock then fanout then store.\n\n"
        "## Invariants\n- Zero dangling fences\n\n"
        "## Rejected Alternatives\nNo raw body slicing.\n\n"
        "## Owned Globs\nsrc/smartscript_depot/library/living_issue_context_packer.py\n\n"
        "## Acceptance Criteria\n- Preserves atomic assertions\n\n"
        "## Falsification Tests\n- Test 3000w epic\n\n"
        "## Acceptance Proof\npytest passed\n\n"
        "## Drift Flags\nmaturity=0\n\n"
        "## PR Status\nPR #121 open\n\n"
        "## Dependencies\n#112, #113\n\n"
        "## North Star\nSurgical disclosure everywhere.\n\n"
        "## Decisions\nUse canonical sha256.\n"
    )
    builder = pack_issue_context(
        ContextPackRequest(target_issue_number=116, title="Roles", body=body, level="L2", role="builder")
    )
    assert "user_story" in builder.included_sections
    assert "invariants" in builder.included_sections
    assert "rejected_alternatives" in builder.included_sections
    assert "owned_globs" in builder.included_sections
    assert "acceptance" in builder.included_sections
    assert "problem_context" in builder.excluded_sections
    assert "pr_status" in builder.excluded_sections
    assert "Huge naive context dumps" not in builder.packed_text

    verifier = pack_issue_context(
        ContextPackRequest(target_issue_number=116, title="Roles", body=body, level="L2", role="verifier")
    )
    assert set(verifier.included_sections) == {"acceptance", "falsification", "invariants"}
    assert "user_story" in verifier.excluded_sections
    assert "architecture" in verifier.excluded_sections
    assert "As a builder" not in verifier.packed_text

    cos = pack_issue_context(
        ContextPackRequest(target_issue_number=116, title="Roles", body=body, level="L2", role="chief_of_staff")
    )
    assert set(cos.included_sections) == {"acceptance_proof", "drift_flags", "pr_status"}
    assert "acceptance" in cos.excluded_sections
    assert "falsification" in cos.excluded_sections

    architect = pack_issue_context(
        ContextPackRequest(target_issue_number=116, title="Roles", body=body, level="L2", role="architect")
    )
    assert "problem_context" in architect.included_sections
    assert "architecture" in architect.included_sections
    assert "invariants" in architect.included_sections
    assert "rejected_alternatives" in architect.included_sections
    assert "dependencies" in architect.included_sections
    assert "pr_status" in architect.excluded_sections

    coordinator = pack_issue_context(
        ContextPackRequest(target_issue_number=116, title="Roles", body=body, level="L2", role="coordinator")
    )
    assert set(coordinator.included_sections) == {"north_star", "decisions", "dependencies", "drift_flags"}
    assert "architecture" in coordinator.excluded_sections
    assert "falsification" in coordinator.excluded_sections


def test_sibling_filtering_drops_unrelated_siblings() -> None:
    siblings = (
        SiblingIssue(
            number=113,
            title="Related by number",
            owned_files=("src/smartscript_depot/other/a.py",),
        ),
        SiblingIssue(
            number=114,
            title="Overlapping owned file",
            owned_files=("src/smartscript_depot/library/__init__.py",),
        ),
        SiblingIssue(
            number=999,
            title="Completely unrelated sibling",
            owned_files=("docs/unrelated/guide.md",),
        ),
    )
    result = pack_issue_context(
        ContextPackRequest(
            target_issue_number=116,
            title="Sibling Filter",
            body="## Acceptance\n- Drops unrelated siblings",
            level="L2",
            owned_files=("src/smartscript_depot/library/*.py",),
            related_issues=(113,),
            siblings=siblings,
        )
    )

    assert 113 in result.included_siblings
    assert 114 in result.included_siblings
    assert 999 in result.dropped_siblings
    assert 999 not in result.included_siblings
    assert "Completely unrelated sibling" not in result.packed_text


def test_offline_honesty_reports_s0_deterministic_and_skipped_no_key() -> None:
    result = pack_issue_context(
        {
            "target_issue_number": 116,
            "title": "Offline Honesty",
            "body": "## Acceptance\n- Reports skipped_no_key when offline",
            "level": "L3",
        }
    )

    assert result.gear_used == "s0_deterministic"
    assert result.provenance == "s0_deterministic"
    assert result.s1_status == "skipped_no_key"
    assert result.s2_status == "skipped_no_key"


def test_s1_s2_escalation_and_graceful_fallback() -> None:
    class _FakeS1:
        def rank_siblings(self, *, target_issue_number: int, title: str, siblings: list[dict]) -> list[int]:
            assert target_issue_number == 116
            assert title
            return [s["number"] for s in reversed(siblings)]

    class _FakeS2:
        def draft_header(self, *, target_issue_number: int, title: str, drift_flags: list[str]) -> str:
            return f"#{target_issue_number} [S2] {title} ({','.join(drift_flags)})"

    packer = LivingIssueContextPacker(s1_client=_FakeS1(), s2_client=_FakeS2())
    res = packer.pack(
        ContextPackRequest(
            target_issue_number=116,
            title="Escalated",
            body="## Acceptance\n- Works with clients",
            level="L2",
            drift_flags=("maturity=0",),
            related_issues=(113, 114),
            siblings=(
                SiblingIssue(number=113, title="First"),
                SiblingIssue(number=114, title="Second"),
            ),
        )
    )
    assert res.gear_used == "s2_fast"
    assert res.s1_status == "ok"
    assert res.s2_status == "ok"
    assert res.included_siblings == (114, 113)

    class _BrokenClient:
        def rank_siblings(self, **_: object) -> list[int]:
            msg = "boom"
            raise RuntimeError(msg)

        def draft_header(self, **_: object) -> str:
            msg = "boom"
            raise RuntimeError(msg)

    fallback = LivingIssueContextPacker(s1_client=_BrokenClient(), s2_client=_BrokenClient()).pack(
        ContextPackRequest(
            target_issue_number=116,
            title="Fallback",
            body="## Acceptance\n- Survives client errors",
            level="L3",
        )
    )
    assert fallback.gear_used == "s0_deterministic"
    assert fallback.s1_status == "fallback_error"
    assert fallback.s2_status == "fallback_error"


def test_pack_and_module_zero_fractalpus_and_zero_host_paths() -> None:
    for path in (PACK_PATH, CONSENT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), f"Forbidden import/ref in {path.name}"
        for pat in _HOST_PATH_PATTERNS:
            assert pat.search(text) is None, f"Host path pattern matched in {path.name}"


def test_library_init_exports_context_packer_and_handles_missing_siblings() -> None:
    assert library_pkg.LivingIssueContextPacker is LivingIssueContextPacker
    assert library_pkg.pack_issue_context is pack_issue_context
    with pytest.raises(AttributeError):
        _ = library_pkg.definitely_nonexistent_living_issue_symbol
