"""Behavioral, re-export parity, and LOC budget tests for SS-SING-28B (#511)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from smartscript_depot.library import (
    _context_packer_filtering,
    _context_packer_markdown,
    _context_packer_models,
    living_issue_context_packer,
)
from smartscript_depot.library.living_issue_context_packer import (
    CommentRecord,
    ParentEpic,
    SiblingIssue,
    pack_issue_brief,
    pack_issue_context,
    render_issue_context,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
LIBRARY_DIR = REPO_ROOT / "src" / "smartscript_depot" / "library"
MAIN_MODULE = LIBRARY_DIR / "living_issue_context_packer.py"
CELL_MODULES = (
    LIBRARY_DIR / "_context_packer_models.py",
    LIBRARY_DIR / "_context_packer_markdown.py",
    LIBRARY_DIR / "_context_packer_filtering.py",
)

# Synthetic host-path regex constructed via concatenation to stay public-hygiene clean.
_HOST_PATH_PATTERNS = (
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)


def test_main_module_loc_budget_and_hygiene() -> None:
    line_count = len(MAIN_MODULE.read_text(encoding="utf-8").splitlines())
    assert line_count <= 550, f"Expected <= 550 LOC, got {line_count}"

    for path in (MAIN_MODULE, *CELL_MODULES):
        assert path.exists(), f"Missing module: {path.name}"
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), f"Forbidden import/ref in {path.name}"
        for pat in _HOST_PATH_PATTERNS:
            assert pat.search(text) is None, f"Host path pattern matched in {path.name}"


def test_reexport_parity_matches_extracted_cells() -> None:
    expected_exports = {
        "ROLE_PROJECTIONS",
        "TIER_CHAR_BUDGETS",
        "VALID_LEVELS",
        "VALID_ROLES",
        "CommentRecord",
        "ContextPackRequest",
        "ContextPackResult",
        "LivingIssueContextPacker",
        "ParentEpic",
        "SiblingIssue",
        "pack_issue_context",
        "pack_issue_brief",
        "render_issue_context",
    }
    assert expected_exports.issubset(set(living_issue_context_packer.__all__))

    for symbol in (
        "ROLE_PROJECTIONS",
        "TIER_CHAR_BUDGETS",
        "VALID_LEVELS",
        "VALID_ROLES",
        "CommentRecord",
        "ContextPackRequest",
        "ContextPackResult",
        "ParentEpic",
        "SiblingIssue",
    ):
        assert getattr(living_issue_context_packer, symbol) is getattr(_context_packer_models, symbol)


def test_models_cell_validation() -> None:
    assert _context_packer_models._normalize_level("l2") == "L2"
    assert _context_packer_models._normalize_level("Worker") == "worker"
    with pytest.raises(ValueError, match="Unsupported level"):
        _context_packer_models._normalize_level("L9")

    assert _context_packer_models._normalize_role(" Builder ") == "builder"
    assert _context_packer_models._normalize_role("") is None
    with pytest.raises(ValueError, match="Unsupported role"):
        _context_packer_models._normalize_role("unknown_role")

    assert _context_packer_models._resolve_budget("L3", None) == 1000
    assert _context_packer_models._resolve_budget("L3", 600) == 600
    with pytest.raises(ValueError, match="positive"):
        _context_packer_models._resolve_budget("L3", 0)


def test_markdown_cell_fences_and_atomic_assertions() -> None:
    unclosed = "```python\nprint(1)"
    balanced = _context_packer_markdown._ensure_balanced_fences(unclosed)
    assert balanced.endswith("\n```")

    sections = _context_packer_markdown._split_markdown_sections(
        "```md\n# not a heading\n## Acceptance Criteria\n- [x] keep atomic\n"
    )
    assert "acceptance" in sections
    items = _context_packer_markdown._extract_atomic_assertions(sections["acceptance"])
    assert items == ["- keep atomic"]

    block, truncated = _context_packer_markdown._format_section_block(
        "acceptance", "- alpha\n- beta", 100, preserve_atomic=True
    )
    assert not truncated
    assert block == "Acceptance: alpha; beta"


def test_filtering_cell_comments_and_siblings() -> None:
    comments = (
        CommentRecord(author="bot", body="status:in-progress"),
        CommentRecord(author="dev", body="Decision: keep pure stdlib."),
        CommentRecord(author="ci", body="PR #511 verified", is_pr_receipt=True),
    )
    decisions, transitions = _context_packer_filtering._partition_comments(comments)
    assert transitions == 1
    assert len(decisions) == 2

    assert _context_packer_filtering._paths_overlap(
        "src/smartscript_depot/library/*.py",
        "src/smartscript_depot/library/living_issue_context_packer.py",
    )
    assert not _context_packer_filtering._paths_overlap("docs/a.md", "src/b.py")

    kept, dropped = _context_packer_filtering._filter_relevant_siblings(
        (
            SiblingIssue(number=10, title="Overlap", owned_files=("src/lib/a.py",)),
            SiblingIssue(number=20, title="Related"),
            SiblingIssue(number=30, title="Unrelated", owned_files=("docs/x.md",)),
        ),
        owned_files=("src/lib/*.py",),
        related_issues=(20,),
    )
    assert [s.number for s in kept] == [10, 20]
    assert dropped == [30]


def test_zero_boilerplate_pack_and_render_helpers() -> None:
    body = "## Acceptance Criteria\n- Keep API parity\n## Problem Context\nSlim monolith."
    epic = ParentEpic(number=507, title="Epic 507", north_star="Modular library cells.")
    comment = CommentRecord(author="lead", body="Decision: split into 3 private cells.")
    sib = SiblingIssue(number=510, title="Companion", owned_files=("src/smartscript_depot/library/*.py",))

    brief = pack_issue_brief(
        511,
        "Slim Context Packer",
        body,
        level="L2",
        role="builder",
        owned_files=("src/smartscript_depot/library/living_issue_context_packer.py",),
        parent_epic=epic,
        comments=(comment,),
        siblings=(sib,),
    )
    explicit = pack_issue_context(
        {
            "target_issue_number": 511,
            "title": "Slim Context Packer",
            "body": body,
            "level": "L2",
            "role": "builder",
            "owned_files": ("src/smartscript_depot/library/living_issue_context_packer.py",),
            "parent_epic": epic,
            "comments": (comment,),
            "siblings": (sib,),
        }
    )
    assert brief == explicit
    assert brief.char_count <= 1800
    assert "Keep API parity" in brief.packed_text

    rendered = render_issue_context(511, "Slim Context Packer", body, level="L2", role="builder")
    assert isinstance(rendered, str)
    assert "#511 [L2/builder]" in rendered
    assert "Keep API parity" in rendered
