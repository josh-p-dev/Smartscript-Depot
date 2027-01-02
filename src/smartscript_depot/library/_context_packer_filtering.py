"""Comment filtering, sibling relevance, digesting, and S1/S2 hooks."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Sequence
from typing import Any

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.library._context_packer_markdown import _WHITESPACE_RE
from smartscript_depot.library._context_packer_models import (
    _DEFAULT_SECTION_PRIORITY,
    ROLE_PROJECTIONS,
    CommentRecord,
    ContextPackRequest,
    SiblingIssue,
)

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
