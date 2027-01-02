"""3-Gear hierarchical context packer with role/level progressive disclosure."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from smartscript_depot.library._context_packer_filtering import (
    _compute_request_digest,
    _enrich_sections_from_request,
    _filter_relevant_siblings,
    _partition_comments,
    _rank_siblings_s1,
    _select_sections_for_role,
    _synthesize_header_s2,
)
from smartscript_depot.library._context_packer_markdown import (
    _compact_prose_to_fit,
    _ensure_balanced_fences,
    _format_section_block,
    _split_markdown_sections,
)
from smartscript_depot.library._context_packer_models import (
    _HIGH_PRIORITY_SECTIONS,
    ROLE_PROJECTIONS,
    TIER_CHAR_BUDGETS,
    VALID_LEVELS,
    VALID_ROLES,
    CommentRecord,
    ContextPackRequest,
    ContextPackResult,
    ParentEpic,
    SiblingIssue,
    _normalize_level,
    _normalize_role,
    _resolve_budget,
)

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
    "pack_issue_brief",
    "pack_issue_context",
    "render_issue_context",
]

_UNCHANGED_MAX_CHARS = 120
_MAX_SIBLING_TITLE_CHARS = 48
_MAX_COMMENT_BODY_CHARS = 160
_MAX_HEADER_TITLE_CHARS = 72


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

        if request.previous_digest_sha256 is not None and request.previous_digest_sha256 == digest:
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
        short_title, title_truncated = _compact_prose_to_fit(request.title, _MAX_HEADER_TITLE_CHARS)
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

        for group, preserve_atomic in ((priority_keys, True), (secondary_keys, False)):
            for key in group:
                if key == "drift_flags" and drift_line:
                    included_sections.append(key)
                    citations.append(f"#{request.target_issue_number}:{key}")
                    continue
                available = self._remaining_budget(lines, budget, reserve=len(footer_pointer) + 1)
                block, sec_trunc = _format_section_block(
                    key, projected_sections[key], available, preserve_atomic=preserve_atomic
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


def pack_issue_brief(
    target_issue_number: int,
    title: str,
    body: str,
    *,
    level: str = "L3",
    role: str | None = None,
    char_budget: int | None = None,
    owned_files: Sequence[str] = (),
    related_issues: Sequence[int] = (),
    drift_flags: Sequence[str] = (),
    pr_status: str = "",
    acceptance_proof: str = "",
    comments: Sequence[CommentRecord] = (),
    parent_epic: ParentEpic | None = None,
    siblings: Sequence[SiblingIssue] = (),
    previous_digest_sha256: str | None = None,
    full_ref: str | None = None,
    s1_client: Any = None,
    s2_client: Any = None,
) -> ContextPackResult:
    """Zero-boilerplate one-call helper returning a full ContextPackResult."""
    req = ContextPackRequest(
        target_issue_number=target_issue_number,
        title=title,
        body=body,
        level=level,
        role=role,
        char_budget=char_budget,
        owned_files=tuple(owned_files),
        related_issues=tuple(related_issues),
        drift_flags=tuple(drift_flags),
        pr_status=pr_status,
        acceptance_proof=acceptance_proof,
        comments=tuple(comments),
        parent_epic=parent_epic,
        siblings=tuple(siblings),
        previous_digest_sha256=previous_digest_sha256,
        full_ref=full_ref,
    )
    return pack_issue_context(req, s1_client=s1_client, s2_client=s2_client)


def render_issue_context(
    target_issue_number: int,
    title: str,
    body: str,
    *,
    level: str = "L3",
    role: str | None = None,
    char_budget: int | None = None,
    owned_files: Sequence[str] = (),
    related_issues: Sequence[int] = (),
    drift_flags: Sequence[str] = (),
    pr_status: str = "",
    acceptance_proof: str = "",
    comments: Sequence[CommentRecord] = (),
    parent_epic: ParentEpic | None = None,
    siblings: Sequence[SiblingIssue] = (),
    previous_digest_sha256: str | None = None,
    full_ref: str | None = None,
    s1_client: Any = None,
    s2_client: Any = None,
) -> str:
    """Zero-boilerplate helper returning the packed context text directly."""
    return pack_issue_brief(
        target_issue_number,
        title,
        body,
        level=level,
        role=role,
        char_budget=char_budget,
        owned_files=owned_files,
        related_issues=related_issues,
        drift_flags=drift_flags,
        pr_status=pr_status,
        acceptance_proof=acceptance_proof,
        comments=comments,
        parent_epic=parent_epic,
        siblings=siblings,
        previous_digest_sha256=previous_digest_sha256,
        full_ref=full_ref,
        s1_client=s1_client,
        s2_client=s2_client,
    ).packed_text
