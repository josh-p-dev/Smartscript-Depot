"""Data models, budgets, and role projections for living-issue context packing."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

TIER_CHAR_BUDGETS: dict[str, int] = {
    "L0": 3200,
    "L1": 2400,
    "L2": 1800,
    "L3": 1000,
    "worker": 1000,
}

VALID_LEVELS: tuple[str, ...] = ("L0", "L1", "L2", "L3", "worker")
VALID_ROLES: tuple[str, ...] = (
    "builder",
    "verifier",
    "chief_of_staff",
    "architect",
    "coordinator",
)

ROLE_PROJECTIONS: dict[str, tuple[str, ...]] = {
    "builder": (
        "user_story",
        "invariants",
        "rejected_alternatives",
        "owned_globs",
        "acceptance",
    ),
    "verifier": (
        "acceptance",
        "falsification",
        "invariants",
    ),
    "chief_of_staff": (
        "acceptance_proof",
        "drift_flags",
        "pr_status",
    ),
    "architect": (
        "problem_context",
        "architecture",
        "invariants",
        "rejected_alternatives",
        "dependencies",
    ),
    "coordinator": (
        "north_star",
        "decisions",
        "dependencies",
        "drift_flags",
    ),
}

# Section priority when no role is specified (acceptance & invariants stay high).
_DEFAULT_SECTION_PRIORITY: tuple[str, ...] = (
    "acceptance",
    "invariants",
    "falsification",
    "user_story",
    "owned_globs",
    "decisions",
    "dependencies",
    "architecture",
    "rejected_alternatives",
    "acceptance_proof",
    "pr_status",
    "north_star",
    "problem_context",
    "drift_flags",
)

_SECTION_ALIASES: dict[str, str] = {
    "user story": "user_story",
    "story": "user_story",
    "goal": "user_story",
    "summary": "user_story",
    "problem": "problem_context",
    "problem context": "problem_context",
    "context": "problem_context",
    "background": "problem_context",
    "motivation": "problem_context",
    "architecture": "architecture",
    "architectural design": "architecture",
    "design": "architecture",
    "approach": "architecture",
    "implementation": "architecture",
    "implementation scope": "architecture",
    "scope": "architecture",
    "invariants": "invariants",
    "hard invariants": "invariants",
    "constraints": "invariants",
    "guardrails": "invariants",
    "rules": "invariants",
    "rejected alternatives": "rejected_alternatives",
    "alternatives considered": "rejected_alternatives",
    "non-goals": "rejected_alternatives",
    "non goals": "rejected_alternatives",
    "out of scope": "rejected_alternatives",
    "owned globs": "owned_globs",
    "owned files": "owned_globs",
    "assigned files": "owned_globs",
    "files": "owned_globs",
    "file scope": "owned_globs",
    "disjoint files": "owned_globs",
    "acceptance": "acceptance",
    "acceptance criteria": "acceptance",
    "behavioral acceptance": "acceptance",
    "behavioral acceptance criteria": "acceptance",
    "done criteria": "acceptance",
    "falsification": "falsification",
    "falsification tests": "falsification",
    "adversarial tests": "falsification",
    "verification tests": "falsification",
    "test plan": "falsification",
    "acceptance proof": "acceptance_proof",
    "proof": "acceptance_proof",
    "verification": "acceptance_proof",
    "verification evidence": "acceptance_proof",
    "receipts": "acceptance_proof",
    "test results": "acceptance_proof",
    "drift": "drift_flags",
    "drift flags": "drift_flags",
    "maturity": "drift_flags",
    "risks": "drift_flags",
    "risk": "drift_flags",
    "blockers": "drift_flags",
    "pr": "pr_status",
    "pr status": "pr_status",
    "status": "pr_status",
    "delivery status": "pr_status",
    "dependencies": "dependencies",
    "blocked by": "dependencies",
    "blocks": "dependencies",
    "related issues": "dependencies",
    "upstream": "dependencies",
    "downstream": "dependencies",
    "north star": "north_star",
    "parent epic": "north_star",
    "epic north star": "north_star",
    "mission": "north_star",
    "objective": "north_star",
    "decisions": "decisions",
    "decision log": "decisions",
    "key decisions": "decisions",
    "architectural decisions": "decisions",
}

_SECTION_LABELS: dict[str, str] = {
    "user_story": "User Story",
    "problem_context": "Problem",
    "architecture": "Architecture",
    "invariants": "Invariants",
    "rejected_alternatives": "Rejected",
    "owned_globs": "Owned",
    "acceptance": "Acceptance",
    "falsification": "Falsification",
    "acceptance_proof": "Proof",
    "drift_flags": "Drift",
    "pr_status": "PR/Status",
    "dependencies": "Deps",
    "north_star": "North Star",
    "decisions": "Decisions",
}

_HIGH_PRIORITY_SECTIONS: frozenset[str] = frozenset({"acceptance", "invariants", "falsification"})


@dataclass(frozen=True)
class CommentRecord:
    """Single issue comment for transition-noise collapsing and decision retention."""

    author: str
    body: str
    timestamp: str = ""
    comment_id: str = ""
    is_transition: bool | None = None
    is_pr_receipt: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "author": self.author,
            "body": self.body,
            "timestamp": self.timestamp,
            "comment_id": self.comment_id,
            "is_transition": self.is_transition,
            "is_pr_receipt": self.is_pr_receipt,
        }


@dataclass(frozen=True)
class ParentEpic:
    """Parent Epic metadata supplying North Star context."""

    number: int
    title: str
    body: str = ""
    north_star: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "title": self.title,
            "body": self.body,
            "north_star": self.north_star,
        }


@dataclass(frozen=True)
class SiblingIssue:
    """Sibling issue candidate for relevance-filtered boundary packing."""

    number: int
    title: str
    body: str = ""
    owned_files: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    status: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "title": self.title,
            "body": self.body,
            "owned_files": list(self.owned_files),
            "labels": list(self.labels),
            "status": self.status,
        }


@dataclass(frozen=True)
class ContextPackRequest:
    """Input payload for hierarchical living-issue context packing."""

    target_issue_number: int
    title: str
    body: str
    level: str = "L3"
    role: str | None = None
    char_budget: int | None = None
    owned_files: tuple[str, ...] = ()
    related_issues: tuple[int, ...] = ()
    drift_flags: tuple[str, ...] = ()
    pr_status: str = ""
    acceptance_proof: str = ""
    comments: tuple[CommentRecord, ...] = ()
    parent_epic: ParentEpic | None = None
    siblings: tuple[SiblingIssue, ...] = ()
    previous_digest_sha256: str | None = None
    full_ref: str | None = None

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ContextPackRequest:
        """Build a typed request from a JSON-compatible mapping."""
        comments_raw = data.get("comments") or ()
        comments = tuple(
            c
            if isinstance(c, CommentRecord)
            else CommentRecord(
                author=str(c.get("author", "")),
                body=str(c.get("body", "")),
                timestamp=str(c.get("timestamp", "")),
                comment_id=str(c.get("comment_id", "")),
                is_transition=c.get("is_transition"),
                is_pr_receipt=c.get("is_pr_receipt"),
            )
            for c in comments_raw
        )

        epic_raw = data.get("parent_epic")
        parent_epic: ParentEpic | None
        if isinstance(epic_raw, ParentEpic):
            parent_epic = epic_raw
        elif isinstance(epic_raw, Mapping):
            parent_epic = ParentEpic(
                number=int(epic_raw["number"]),
                title=str(epic_raw.get("title", "")),
                body=str(epic_raw.get("body", "")),
                north_star=str(epic_raw.get("north_star", "")),
            )
        else:
            parent_epic = None

        siblings_raw = data.get("siblings") or ()
        siblings = tuple(
            s
            if isinstance(s, SiblingIssue)
            else SiblingIssue(
                number=int(s["number"]),
                title=str(s.get("title", "")),
                body=str(s.get("body", "")),
                owned_files=tuple(str(p) for p in (s.get("owned_files") or ())),
                labels=tuple(str(lb) for lb in (s.get("labels") or ())),
                status=str(s.get("status", "")),
            )
            for s in siblings_raw
        )

        raw_budget = data.get("char_budget")
        char_budget = int(raw_budget) if raw_budget is not None else None
        raw_role = data.get("role")
        role = str(raw_role).strip().lower() if raw_role else None
        raw_full_ref = data.get("full_ref")
        full_ref = str(raw_full_ref) if raw_full_ref is not None else None
        raw_prev = data.get("previous_digest_sha256")
        previous_digest = str(raw_prev) if raw_prev else None

        return cls(
            target_issue_number=int(data["target_issue_number"]),
            title=str(data.get("title", "")),
            body=str(data.get("body", "")),
            level=str(data.get("level", "L3")),
            role=role,
            char_budget=char_budget,
            owned_files=tuple(str(p) for p in (data.get("owned_files") or ())),
            related_issues=tuple(int(n) for n in (data.get("related_issues") or ())),
            drift_flags=tuple(str(f) for f in (data.get("drift_flags") or ())),
            pr_status=str(data.get("pr_status", "")),
            acceptance_proof=str(data.get("acceptance_proof", "")),
            comments=comments,
            parent_epic=parent_epic,
            siblings=siblings,
            previous_digest_sha256=previous_digest,
            full_ref=full_ref,
        )


@dataclass(frozen=True)
class ContextPackResult:
    """Packed context artifact with honest gear provenance and citations."""

    packed_text: str
    char_count: int
    char_budget: int
    level: str
    role: str | None
    digest_sha256: str
    unchanged: bool
    truncated: bool
    full_ref: str
    citations: tuple[str, ...]
    included_sections: tuple[str, ...]
    excluded_sections: tuple[str, ...]
    included_siblings: tuple[int, ...]
    dropped_siblings: tuple[int, ...]
    transitions_collapsed: int
    decisions_kept: int
    gear_used: str = "s0_deterministic"
    provenance: str = "s0_deterministic"
    s1_status: str = "skipped_no_key"
    s2_status: str = "skipped_no_key"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packed_text": self.packed_text,
            "char_count": self.char_count,
            "char_budget": self.char_budget,
            "level": self.level,
            "role": self.role,
            "digest_sha256": self.digest_sha256,
            "unchanged": self.unchanged,
            "truncated": self.truncated,
            "full_ref": self.full_ref,
            "citations": list(self.citations),
            "included_sections": list(self.included_sections),
            "excluded_sections": list(self.excluded_sections),
            "included_siblings": list(self.included_siblings),
            "dropped_siblings": list(self.dropped_siblings),
            "transitions_collapsed": self.transitions_collapsed,
            "decisions_kept": self.decisions_kept,
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "metadata": dict(self.metadata),
        }


def _normalize_level(level: str) -> str:
    cleaned = level.strip()
    if cleaned.lower() == "worker":
        return "worker"
    upper = cleaned.upper()
    if upper in TIER_CHAR_BUDGETS:
        return upper
    msg = f"Unsupported level {level!r}; expected one of {VALID_LEVELS}"
    raise ValueError(msg)


def _normalize_role(role: str | None) -> str | None:
    if role is None:
        return None
    cleaned = role.strip().lower()
    if not cleaned:
        return None
    if cleaned in ROLE_PROJECTIONS:
        return cleaned
    msg = f"Unsupported role {role!r}; expected one of {VALID_ROLES}"
    raise ValueError(msg)


def _resolve_budget(level: str, char_budget: int | None) -> int:
    if char_budget is not None:
        if char_budget <= 0:
            msg = f"char_budget must be positive, got {char_budget}"
            raise ValueError(msg)
        return char_budget
    return TIER_CHAR_BUDGETS[level]
