"""3-Gear hierarchical context packer with role/level progressive disclosure."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.canonical import sha256_canonical

__all__ = [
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
]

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

_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_ATOMIC_LINE_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s*)?(.*\S)\s*$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s-]+")
_WHITESPACE_RE = re.compile(r"\s+")

_TRANSITION_NOISE_RE = re.compile(
    r"(?i)\b(?:"
    r"status\s*:\s*(?:todo|ready|in-progress|in-review|blocked|done|triage|backlog)"
    r"|moved\s+(?:to|from)"
    r"|transition(?:ed)?\s+(?:to|from|status)"
    r"|label(?:ed|s)?\s+(?:added|removed|updated)"
    r"|assigned\s+to"
    r"|unassigned"
    r"|claimed\s+(?:issue|ticket)"
    r"|reopened"
    r"|synced\s+board"
    r")\b"
)
_DECISION_OR_RECEIPT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:decision|decided|approved|rejected|invariant|blocker|pr\s*#|pull/|commit|sha|merged|receipt|verified|failing)\b"
    r"|https?://\S+"
    r"|#[0-9]+"
    r"|\b[0-9a-f]{7,40}\b"
    r")"
)

_HIGH_PRIORITY_SECTIONS: frozenset[str] = frozenset({"acceptance", "invariants", "falsification"})
_UNCHANGED_MAX_CHARS = 120
_MIN_HEADING_SPLIT_LEN = 2
_MAX_SIBLING_TITLE_CHARS = 48
_MAX_COMMENT_BODY_CHARS = 160
_MAX_HEADER_TITLE_CHARS = 72
_MIN_COMPACT_CONTENT_CHARS = 12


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


def _canonical_section_key(heading: str) -> str:
    cleaned = _NON_ALNUM_RE.sub(" ", heading.lower())
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if cleaned in _SECTION_ALIASES:
        return _SECTION_ALIASES[cleaned]
    for alias, key in _SECTION_ALIASES.items():
        if alias in cleaned:
            return key
    return cleaned.replace(" ", "_") or "general"


def _split_markdown_sections(body: str) -> dict[str, str]:
    """Split markdown into canonical sections without breaking fenced code blocks."""
    sections: dict[str, list[str]] = {}
    current_key = "problem_context"
    in_fence = False
    fence_marker = ""

    for line in body.splitlines():
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = marker[0] * len(marker)
            elif marker[0] == fence_marker[0] and len(marker) >= len(fence_marker):
                in_fence = False
                fence_marker = ""
            sections.setdefault(current_key, []).append(line)
            continue

        if not in_fence:
            heading_match = _HEADING_RE.match(line)
            if heading_match:
                current_key = _canonical_section_key(heading_match.group(2))
                sections.setdefault(current_key, [])
                continue
        else:
            # Recover from an unclosed code fence if a canonical section heading appears.
            heading_match = _HEADING_RE.match(line)
            if heading_match:
                maybe_key = _canonical_section_key(heading_match.group(2))
                if maybe_key in _SECTION_LABELS:
                    sections.setdefault(current_key, []).append(fence_marker)
                    in_fence = False
                    fence_marker = ""
                    current_key = maybe_key
                    sections.setdefault(current_key, [])
                    continue

        sections.setdefault(current_key, []).append(line)

    result: dict[str, str] = {}
    for key, lines in sections.items():
        text = "\n".join(lines).strip()
        if text:
            result[key] = text
    return result


def _ensure_balanced_fences(text: str) -> str:
    """Guarantee zero dangling markdown code fences in packed output."""
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in text.splitlines():
        fence_match = _FENCE_RE.match(line)
        if not fence_match:
            continue
        marker = fence_match.group(1)
        if not in_fence:
            in_fence = True
            fence_char = marker[0]
            fence_len = len(marker)
        elif marker[0] == fence_char and len(marker) >= fence_len:
            in_fence = False
            fence_char = ""
            fence_len = 0

    if not in_fence:
        return text
    closing = fence_char * fence_len
    return f"{text.rstrip()}\n{closing}"


def _extract_atomic_assertions(text: str) -> list[str]:
    """Extract bullet/checklist/numbered assertions as intact atomic lines."""
    items: list[str] = []
    for line in text.splitlines():
        match = _ATOMIC_LINE_RE.match(line)
        if match:
            content = _WHITESPACE_RE.sub(" ", match.group(1)).strip()
            if content:
                items.append(f"- {content}")
    if items:
        return items
    stripped = _WHITESPACE_RE.sub(" ", text).strip()
    return [stripped] if stripped else []


def _compact_prose_to_fit(text: str, max_chars: int) -> tuple[str, bool]:
    """Compact prose strictly on word boundaries; never leaves dangling fences."""
    if max_chars <= 0:
        return "", bool(text.strip())
    normalized = _WHITESPACE_RE.sub(" ", text).strip()
    if len(normalized) <= max_chars:
        return _ensure_balanced_fences(normalized), False

    if max_chars <= 3:
        return "", True

    candidate = normalized[: max_chars - 3]
    if " " in candidate:
        candidate = candidate.rsplit(" ", 1)[0].rstrip(" ,;:-")
    else:
        return "", True

    if not candidate:
        return "", True

    compacted = f"{candidate}..."
    compacted = _ensure_balanced_fences(compacted)
    if len(compacted) > max_chars:
        lines = compacted.splitlines()
        if len(lines) >= _MIN_HEADING_SPLIT_LEN and _FENCE_RE.match(lines[-1]):
            return "", True
        compacted = compacted[: max_chars - 3].rsplit(" ", 1)[0].rstrip() + "..."
    return compacted, True


def _is_transition_comment(comment: CommentRecord) -> bool:
    """Classify status-transition noise while protecting decisions and PR receipts."""
    if comment.is_pr_receipt is True:
        return False
    if comment.is_transition is True:
        return True
    body = comment.body.strip()
    if not body:
        return True
    if _DECISION_OR_RECEIPT_RE.search(body):
        return False
    if comment.is_transition is False:
        return False
    return bool(_TRANSITION_NOISE_RE.search(body))


def _paths_overlap(path_a: str, path_b: str) -> bool:
    norm_a = path_a.replace("\\", "/").lstrip("./").lower()
    norm_b = path_b.replace("\\", "/").lstrip("./").lower()
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b:
        return True
    if fnmatch.fnmatch(norm_a, norm_b) or fnmatch.fnmatch(norm_b, norm_a):
        return True
    prefix_a = norm_a.rstrip("*").rstrip("/")
    prefix_b = norm_b.rstrip("*").rstrip("/")
    return bool(
        prefix_a
        and prefix_b
        and (norm_a.startswith(prefix_b + "/") or norm_b.startswith(prefix_a + "/"))
    )


def _filter_relevant_siblings(
    siblings: Sequence[SiblingIssue],
    owned_files: Sequence[str],
    related_issues: Sequence[int],
) -> tuple[list[SiblingIssue], list[int]]:
    """Filter sibling issues by explicit related_issues or owned_files overlap."""
    related_set = set(related_issues)
    kept: list[SiblingIssue] = []
    dropped: list[int] = []
    for sib in siblings:
        is_related = sib.number in related_set
        has_file_overlap = any(
            _paths_overlap(a, b) for a in owned_files for b in sib.owned_files
        )
        if is_related or has_file_overlap:
            kept.append(sib)
        else:
            dropped.append(sib.number)
    return kept, dropped


def _enrich_sections_from_request(
    req: ContextPackRequest,
    parsed: dict[str, str],
) -> dict[str, str]:
    enriched = dict(parsed)
    if req.owned_files and "owned_globs" not in enriched:
        enriched["owned_globs"] = ", ".join(req.owned_files)
    if req.drift_flags and "drift_flags" not in enriched:
        enriched["drift_flags"] = "; ".join(req.drift_flags)
    if req.pr_status and "pr_status" not in enriched:
        enriched["pr_status"] = req.pr_status
    if req.acceptance_proof and "acceptance_proof" not in enriched:
        enriched["acceptance_proof"] = req.acceptance_proof
    if req.parent_epic is not None and "north_star" not in enriched:
        epic_text = req.parent_epic.north_star or req.parent_epic.title
        enriched["north_star"] = f"Epic #{req.parent_epic.number}: {epic_text}".strip()
    if req.related_issues and "dependencies" not in enriched:
        enriched["dependencies"] = ", ".join(f"#{n}" for n in req.related_issues)
    return enriched


def _partition_comments(
    comments: Sequence[CommentRecord],
) -> tuple[list[CommentRecord], int]:
    """Separate decision/PR-receipt comments from collapsible transition noise."""
    decisions: list[CommentRecord] = []
    transitions = 0
    for comment in comments:
        if _is_transition_comment(comment):
            transitions += 1
        else:
            decisions.append(comment)
    return decisions, transitions


def _rank_siblings_s1(
    s1_client: Any,
    req: ContextPackRequest,
    siblings: list[SiblingIssue],
) -> tuple[list[SiblingIssue], str]:
    """Optionally rank/filter siblings using an S1 client with honest fallback."""
    if s1_client is None:
        return siblings, "skipped_no_key"
    try:
        rank_fn = getattr(s1_client, "rank_siblings", None)
        if callable(rank_fn):
            ranked = rank_fn(
                target_issue_number=req.target_issue_number,
                title=req.title,
                siblings=[s.to_dict() for s in siblings],
            )
            if isinstance(ranked, Sequence) and not isinstance(ranked, str | bytes):
                by_num = {s.number: s for s in siblings}
                reordered = [by_num[int(n)] for n in ranked if int(n) in by_num]
                if reordered:
                    return reordered, "ok"
        return siblings, "ok"
    except Exception:  # noqa: BLE001 - graceful offline degradation
        return siblings, "fallback_error"


def _synthesize_header_s2(
    s2_client: Any,
    req: ContextPackRequest,
    default_header: str,
) -> tuple[str, str]:
    """Optionally draft a grounded header via S2 client with honest fallback."""
    if s2_client is None:
        return default_header, "skipped_no_key"
    try:
        synth_fn = getattr(s2_client, "draft_header", None)
        if callable(synth_fn):
            draft = synth_fn(
                target_issue_number=req.target_issue_number,
                title=req.title,
                drift_flags=list(req.drift_flags),
            )
            if isinstance(draft, str) and draft.strip():
                return _WHITESPACE_RE.sub(" ", draft).strip(), "ok"
        return default_header, "ok"
    except Exception:  # noqa: BLE001 - graceful offline degradation
        return default_header, "fallback_error"


def _format_section_block(
    key: str,
    raw_content: str,
    available_chars: int,
    *,
    preserve_atomic: bool = False,
) -> tuple[str, bool]:
    """Format a single section respecting budget without breaking words or fences."""
    label = _SECTION_LABELS.get(key, key.replace("_", " ").title())
    prefix = f"{label}: "
    if available_chars <= len(prefix) + _MIN_COMPACT_CONTENT_CHARS:
        return "", bool(raw_content.strip())

    if preserve_atomic:
        items = _extract_atomic_assertions(raw_content)
        compact_items = [item.removeprefix("- ").strip() for item in items]
        joined = "; ".join(compact_items)
        full_block = f"{label}: {joined}"
        if len(full_block) <= available_chars:
            return _ensure_balanced_fences(full_block), False
        kept_lines: list[str] = []
        used = len(label) + 1
        truncated = False
        for item in compact_items:
            sep = "; " if kept_lines else " "
            if used + len(sep) + len(item) <= available_chars:
                kept_lines.append(item)
                used += len(sep) + len(item)
            else:
                truncated = True
                break
        if kept_lines:
            block = f"{label}: {'; '.join(kept_lines)}"
            return _ensure_balanced_fences(block), truncated
        return "", True

    inner_budget = available_chars - len(prefix)
    compacted, truncated = _compact_prose_to_fit(raw_content, inner_budget)
    if not compacted:
        return "", True
    return _ensure_balanced_fences(f"{prefix}{compacted}"), truncated


def _compute_request_digest(
    req: ContextPackRequest,
    *,
    level: str,
    role: str | None,
    budget: int,
    projected_sections: dict[str, str],
    decision_comments: list[CommentRecord],
    transitions_collapsed: int,
    kept_siblings: list[SiblingIssue],
) -> str:
    payload = {
        "target_issue_number": req.target_issue_number,
        "title": req.title,
        "level": level,
        "role": role,
        "budget": budget,
        "drift_flags": list(req.drift_flags),
        "projected_sections": projected_sections,
        "decisions": [
            {"author": c.author, "body": c.body, "timestamp": c.timestamp}
            for c in decision_comments
        ],
        "transitions_collapsed": transitions_collapsed,
        "siblings": [s.number for s in kept_siblings],
    }
    return sha256_canonical(payload)


def _select_sections_for_role(
    enriched: dict[str, str],
    role: str | None,
) -> tuple[list[str], dict[str, str], tuple[str, ...]]:
    """Return ordered keys, projected section map, and excluded section keys."""
    if role is not None:
        allowed_order = ROLE_PROJECTIONS[role]
        projected = {k: enriched[k] for k in allowed_order if k in enriched and enriched[k].strip()}
        ordered_keys = [k for k in allowed_order if k in projected]
        excluded = tuple(sorted(k for k in enriched if k not in projected))
        return ordered_keys, projected, excluded

    ordered_keys = [k for k in _DEFAULT_SECTION_PRIORITY if k in enriched]
    for extra_key in sorted(enriched):
        if extra_key not in ordered_keys:
            ordered_keys.append(extra_key)
    projected = {k: enriched[k] for k in ordered_keys if enriched[k].strip()}
    return ordered_keys, projected, ()


class LivingIssueContextPacker:
    """Deterministic S0 + optional S1/S2 progressive-disclosure context packer."""

    pack_uri: str = "depot://library/living-issue-context-packer"

    def __init__(self, *, s1_client: Any = None, s2_client: Any = None) -> None:
        self._s1_client = s1_client
        self._s2_client = s2_client

    def pack(self, request: ContextPackRequest) -> ContextPackResult:
        """Pack an issue, its comments, parent epic, and siblings within budget."""
        level = _normalize_level(request.level)
        role = _normalize_role(request.role)
        budget = _resolve_budget(level, request.char_budget)
        full_ref = request.full_ref or f"#{request.target_issue_number}"

        parsed_sections = _split_markdown_sections(request.body)
        enriched_sections = _enrich_sections_from_request(request, parsed_sections)
        ordered_keys, projected_sections, excluded_sections = _select_sections_for_role(
            enriched_sections, role
        )

        decision_comments, transitions_collapsed = _partition_comments(request.comments)
        kept_siblings, dropped_sibling_nums = _filter_relevant_siblings(
            request.siblings, request.owned_files, request.related_issues
        )

        digest = _compute_request_digest(
            request,
            level=level,
            role=role,
            budget=budget,
            projected_sections=projected_sections,
            decision_comments=decision_comments,
            transitions_collapsed=transitions_collapsed,
            kept_siblings=kept_siblings,
        )

        if (
            request.previous_digest_sha256 is not None
            and request.previous_digest_sha256 == digest
        ):
            unchanged_text = f"#{request.target_issue_number} unchanged digest={digest[:12]} ref={full_ref}"
            if len(unchanged_text) >= _UNCHANGED_MAX_CHARS:
                unchanged_text = f"#{request.target_issue_number} unchanged {digest[:12]}"
            return ContextPackResult(
                packed_text=unchanged_text,
                char_count=len(unchanged_text),
                char_budget=budget,
                level=level,
                role=role,
                digest_sha256=digest,
                unchanged=True,
                truncated=False,
                full_ref=full_ref,
                citations=(full_ref,),
                included_sections=(),
                excluded_sections=excluded_sections,
                included_siblings=tuple(s.number for s in kept_siblings),
                dropped_siblings=tuple(dropped_sibling_nums),
                transitions_collapsed=transitions_collapsed,
                decisions_kept=0,
                gear_used="s0_deterministic",
                provenance="s0_deterministic",
                s1_status="skipped_no_key" if self._s1_client is None else "skipped_unchanged",
                s2_status="skipped_no_key" if self._s2_client is None else "skipped_unchanged",
                metadata={"deduplicated": True},
            )

        kept_siblings, s1_status = _rank_siblings_s1(self._s1_client, request, kept_siblings)

        role_tag = f"[{level}/{role}]" if role else f"[{level}]"
        short_title, title_truncated = _compact_prose_to_fit(
            request.title, _MAX_HEADER_TITLE_CHARS
        )
        default_header = f"#{request.target_issue_number} {role_tag} {short_title}".strip()
        header, s2_status = _synthesize_header_s2(self._s2_client, request, default_header)
        header, header_truncated = _compact_prose_to_fit(header, max(40, budget // 3))

        drift_line = ""
        if request.drift_flags:
            drift_raw = "; ".join(request.drift_flags)
            drift_line, _ = _compact_prose_to_fit(drift_raw, max(24, budget // 6))
            if drift_line:
                drift_line = f"Drift: {drift_line}"

        footer_pointer = f"full_ref={full_ref}"
        lines: list[str] = [header]
        if drift_line and self._fits(lines, drift_line, budget - len(footer_pointer) - 1):
            lines.append(drift_line)

        truncated = bool(title_truncated or header_truncated)
        included_sections: list[str] = []
        citations: list[str] = [f"#{request.target_issue_number}:header"]

        # Priority 1: acceptance / invariants / falsification atomic assertions first.
        priority_keys = [k for k in ordered_keys if k in _HIGH_PRIORITY_SECTIONS]
        secondary_keys = [k for k in ordered_keys if k not in _HIGH_PRIORITY_SECTIONS]

        for key in priority_keys:
            if key == "drift_flags" and drift_line:
                included_sections.append(key)
                citations.append(f"#{request.target_issue_number}:{key}")
                continue
            available = self._remaining_budget(lines, budget, reserve=len(footer_pointer) + 1)
            block, sec_trunc = _format_section_block(
                key,
                projected_sections[key],
                available,
                preserve_atomic=True,
            )
            if block:
                lines.append(block)
                included_sections.append(key)
                citations.append(f"#{request.target_issue_number}:{key}")
                if sec_trunc:
                    truncated = True
            else:
                truncated = True

        # Priority 2: remaining role-projected core sections in priority order.
        for key in secondary_keys:
            if key == "drift_flags" and drift_line:
                included_sections.append(key)
                citations.append(f"#{request.target_issue_number}:{key}")
                continue
            available = self._remaining_budget(lines, budget, reserve=len(footer_pointer) + 1)
            block, sec_trunc = _format_section_block(
                key,
                projected_sections[key],
                available,
                preserve_atomic=False,
            )
            if block:
                lines.append(block)
                included_sections.append(key)
                citations.append(f"#{request.target_issue_number}:{key}")
                if sec_trunc:
                    truncated = True
            else:
                truncated = True

        # Priority 3: newest relevant decision comments + collapsed transition count.
        decisions_kept = 0
        if transitions_collapsed > 0:
            t_line = f"Comments: transitions={transitions_collapsed}"
            if self._fits(lines, t_line, budget - len(footer_pointer) - 1):
                lines.append(t_line)
                citations.append(f"#{request.target_issue_number}:transitions")
            else:
                truncated = True

        for comment in reversed(decision_comments):
            available = self._remaining_budget(lines, budget, reserve=len(footer_pointer) + 1)
            if available < 24:
                truncated = True
                break
            snippet, c_trunc = _compact_prose_to_fit(
                comment.body, min(_MAX_COMMENT_BODY_CHARS, max(16, available - len(comment.author) - 6))
            )
            if not snippet:
                truncated = True
                continue
            author_label = comment.author or "user"
            c_line = f"@{author_label}: {snippet}"
            if self._fits(lines, c_line, budget - len(footer_pointer) - 1):
                lines.append(c_line)
                decisions_kept += 1
                if c_trunc:
                    truncated = True
                cite_suffix = comment.comment_id or f"comment_{decisions_kept}"
                citations.append(f"#{request.target_issue_number}:{cite_suffix}")
            else:
                truncated = True
                break

        # Priority 4: parent Epic North Star (if not already emitted via section).
        if request.parent_epic is not None and "north_star" not in included_sections and (
            role in (None, "coordinator")
        ):
            epic_text = request.parent_epic.north_star or request.parent_epic.title
            available = self._remaining_budget(lines, budget, reserve=len(footer_pointer) + 1)
            epic_compacted, e_trunc = _compact_prose_to_fit(epic_text, available - 18)
            if epic_compacted:
                e_line = f"Epic #{request.parent_epic.number}: {epic_compacted}"
                if self._fits(lines, e_line, budget - len(footer_pointer) - 1):
                    lines.append(e_line)
                    citations.append(f"#{request.parent_epic.number}:north_star")
                    if e_trunc:
                        truncated = True
                else:
                    truncated = True

        # Priority 5: relevant sibling boundaries.
        included_sibling_nums: list[int] = []
        if kept_siblings:
            sib_parts: list[str] = []
            for sib in kept_siblings:
                short_sib_title, s_trunc = _compact_prose_to_fit(sib.title, _MAX_SIBLING_TITLE_CHARS)
                token = f"#{sib.number} {short_sib_title}".strip()
                candidate = "Siblings: " + "; ".join([*sib_parts, token])
                if self._fits(lines, candidate, budget - len(footer_pointer) - 1):
                    sib_parts.append(token)
                    included_sibling_nums.append(sib.number)
                    citations.append(f"#{sib.number}:boundary")
                    if s_trunc:
                        truncated = True
                else:
                    truncated = True
                    break
            if sib_parts:
                lines.append("Siblings: " + "; ".join(sib_parts))

        if truncated and self._fits(lines, footer_pointer, budget):
            lines.append(footer_pointer)

        packed = _ensure_balanced_fences("\n".join(lines))
        if len(packed) > budget:
            # Last-resort fence-safe trim on lines from lowest priority up.
            while len(lines) > 1 and len(_ensure_balanced_fences("\n".join(lines))) > budget:
                lines.pop()
                truncated = True
            packed = _ensure_balanced_fences("\n".join(lines))
            if len(packed) > budget:
                packed, _ = _compact_prose_to_fit(packed, budget)
                packed = _ensure_balanced_fences(packed)

        gear_used = "s0_deterministic"
        provenance = "s0_deterministic"
        if s2_status == "ok":
            gear_used = "s2_fast"
            provenance = "s2_synthesized"
        elif s1_status == "ok":
            gear_used = "s1_gate"
            provenance = "s1_ranked"

        return ContextPackResult(
            packed_text=packed,
            char_count=len(packed),
            char_budget=budget,
            level=level,
            role=role,
            digest_sha256=digest,
            unchanged=False,
            truncated=truncated,
            full_ref=full_ref,
            citations=tuple(citations),
            included_sections=tuple(included_sections),
            excluded_sections=excluded_sections,
            included_siblings=tuple(included_sibling_nums or [s.number for s in kept_siblings]),
            dropped_siblings=tuple(dropped_sibling_nums),
            transitions_collapsed=transitions_collapsed,
            decisions_kept=decisions_kept,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            metadata={
                "deduplicated": False,
                "filtered_sibling_count": len(kept_siblings),
                "dropped_sibling_count": len(dropped_sibling_nums),
            },
        )

    def pack_dict(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Pack a JSON-compatible dictionary request and return a dictionary."""
        return self.pack(ContextPackRequest.from_mapping(payload)).to_dict()

    @staticmethod
    def _remaining_budget(lines: list[str], budget: int, *, reserve: int = 0) -> int:
        used = sum(len(line) for line in lines) + len(lines)
        return max(0, budget - reserve - used)

    @staticmethod
    def _fits(lines: list[str], new_line: str, budget: int) -> bool:
        sep = 1 if lines else 0
        used = sum(len(line) for line in lines) + max(0, len(lines) - 1)
        return used + sep + len(new_line) <= budget


def pack_issue_context(
    request: ContextPackRequest | Mapping[str, Any],
    *,
    s1_client: Any = None,
    s2_client: Any = None,
) -> ContextPackResult:
    """Convenience entrypoint for surgical role/level context packing."""
    req = request if isinstance(request, ContextPackRequest) else ContextPackRequest.from_mapping(request)
    return LivingIssueContextPacker(s1_client=s1_client, s2_client=s2_client).pack(req)
