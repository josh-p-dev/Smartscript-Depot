"""Lazy-delegated S0 handlers for issue and discussion library packs.

Zero eager imports of ``smartscript_depot.library.*`` occur at module load time;
each handler imports its target module only on first invocation.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from smartscript_depot.core._ref_library_cells.coercion import (
    _as_dict,
    _as_str_tuple,
    extract_text,
)
from smartscript_depot.core.algebra import ExecContext


def _discussion_airlock(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.discussion_triage_and_reply import run_airlock_checks

    data = _as_dict(inp)
    text = str(data.get("discussion_body") or data.get("reply_prose") or extract_text(inp))
    denylist = _as_str_tuple(data.get("private_repo_denylist"))
    findings = run_airlock_checks(text, private_repo_denylist=denylist)
    out = dict(data)
    out.update(
        {
            "airlock_clean": len(findings) == 0,
            "airlock_findings": [
                {"rule_id": f.rule_id, "reason": f.reason, "line_number": f.line_number}
                for f in findings
            ],
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _discussion_plan_reply_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.discussion_triage_and_reply import (
        DEFAULT_MARKER_PREFIX,
        DiscussionTriageAndReplySmartScript,
        ExistingComment,
    )

    data = _as_dict(inp)
    raw_comments = data.get("existing_comments") or ()
    comments = tuple(
        ExistingComment(str(c.get("comment_id", c.get("id", ""))), str(c.get("body", "")))
        for c in raw_comments
        if isinstance(c, Mapping)
    )
    result = DiscussionTriageAndReplySmartScript().triage_and_plan_reply(
        discussion_number=int(data.get("discussion_number") or 0),
        discussion_title=str(data.get("discussion_title") or ""),
        discussion_body=str(data.get("discussion_body") or ""),
        kind=str(data.get("kind") or "triage"),
        reply_prose=data.get("reply_prose"),
        tracking_ref=str(data.get("tracking_ref") or ""),
        existing_comments=comments,
        private_repo_denylist=_as_str_tuple(data.get("private_repo_denylist")),
        marker_prefix=str(data.get("marker_prefix") or DEFAULT_MARKER_PREFIX),
    )
    return result.to_dict()


def _build_audit_request(inp: Any) -> Any:
    from smartscript_depot.library.living_issue_auditor import LivingIssueAuditRequest

    data = _as_dict(inp)
    return LivingIssueAuditRequest(
        title=str(data.get("title") or ""),
        body=str(data.get("body") or ""),
        labels=_as_str_tuple(data.get("labels")),
        repo_files=_as_str_tuple(data.get("repo_files")),
        repo_symbols=_as_str_tuple(data.get("repo_symbols")),
        cli_verbs=_as_str_tuple(data.get("cli_verbs")),
        sibling_bodies=_as_str_tuple(data.get("sibling_bodies")),
        parent_epic=str(data["parent_epic"]) if data.get("parent_epic") else None,
    )


def _issue_auditor_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    title = str(data.get("title") or "").strip()
    body = str(data.get("body") or "").strip()
    out = dict(data)
    out.update(
        {
            "title": title,
            "body": body,
            "line_count": len(body.splitlines()) if body else 0,
            "word_count": len(f"{title} {body}".split()),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _issue_auditor_check_slop_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_auditor import LivingIssueAuditorSmartScript

    res = LivingIssueAuditorSmartScript().run_s0(_build_audit_request(inp))
    return {
        "passed": res.passed,
        "slop1_grounded": res.slop1_grounded,
        "slop1_matched_artifacts": list(res.slop1_matched_artifacts),
        "slop2_observable_delta": res.slop2_observable_delta,
        "slop2_matched_assertions": list(res.slop2_matched_assertions),
        "proxy_phrases_detected": list(res.slop2_proxy_only_hits),
        "slop3_no_repetition": res.slop3_passed,
        "unique_token_ratio": res.slop3_unique_token_ratio,
        "max_sibling_jaccard": res.slop3_max_sibling_jaccard,
        "findings": [
            {"rule_id": f.rule_id, "severity": f.severity, "message": f.message}
            for f in res.findings
        ],
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _author_issue_s0(inp: Any) -> Any:
    from smartscript_depot.library.living_issue_author import (
        LivingIssueAuthorSmartScript,
        LivingIssueRequest,
    )

    data = _as_dict(inp)
    raw_kind = str(data.get("kind") or "issue").strip().lower()
    kind = raw_kind if raw_kind in ("epic", "issue", "sub_issue") else "issue"
    raw_ctx = data.get("repo_context")
    repo_ctx = dict(raw_ctx) if isinstance(raw_ctx, Mapping) else {}
    req = LivingIssueRequest(
        title=str(data.get("title") or "Untitled"),
        raw_notes=str(data.get("raw_notes") or ""),
        repo_context=repo_ctx,
        kind=kind,  # type: ignore[arg-type]
        owned_globs=_as_str_tuple(data.get("owned_globs")),
    )
    return LivingIssueAuthorSmartScript().author(req)


def _issue_author_scaffold_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    res = _author_issue_s0(inp)
    out = _as_dict(inp)
    out.update(
        {
            "markdown": res.markdown,
            "missing_sections": list(res.missing_sections),
            "needs_enrichment": list(res.needs_enrichment),
            "grounded_citations": list(res.grounded_files),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _issue_author_citations_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    if isinstance(data.get("grounded_citations"), list):
        citations = list(data["grounded_citations"])
    else:
        citations = list(_author_issue_s0(inp).grounded_files)
    return {
        "grounded_citations": citations,
        "citation_count": len(citations),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _context_packer_project_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_context_packer import LivingIssueContextPacker

    data = _as_dict(inp)
    payload = dict(data)
    payload.setdefault("target_issue_number", 0)
    payload.setdefault("title", "")
    payload.setdefault("body", "")
    packed = LivingIssueContextPacker().pack_dict(payload)
    out = dict(data)
    out.update(packed)
    return out


def _context_packer_filter_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library._context_packer_filtering import (
        _filter_relevant_siblings,
        _partition_comments,
    )
    from smartscript_depot.library._context_packer_models import ContextPackRequest

    data = _as_dict(inp)
    payload = dict(data)
    payload.setdefault("target_issue_number", 0)
    payload.setdefault("title", "")
    payload.setdefault("body", "")
    req = ContextPackRequest.from_mapping(payload)
    decisions, collapsed = _partition_comments(req.comments)
    kept, dropped = _filter_relevant_siblings(req.siblings, req.owned_files, req.related_issues)
    return {
        "decisions_kept": len(decisions),
        "transitions_collapsed": collapsed,
        "included_siblings": [s.number for s in kept],
        "dropped_siblings": list(dropped),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _memory_sync_airlock(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_memory_sync import run_airlock_checks

    data = _as_dict(inp)
    text = str(data.get("notes_text") or data.get("issue_markdown") or extract_text(inp))
    findings = run_airlock_checks(text)
    out = dict(data)
    out.update(
        {
            "airlock_clean": len(findings) == 0,
            "airlock_findings": [
                {"rule_id": f.rule_id, "reason": f.reason, "line_number": f.line_number}
                for f in findings
            ],
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _memory_sync_extract_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_memory_sync import LivingIssueMemorySyncSmartScript

    data = _as_dict(inp)
    result = LivingIssueMemorySyncSmartScript().sync(
        issue_markdown=str(data.get("issue_markdown") or ""),
        notes_text=str(data.get("notes_text") or ""),
        pr_url=str(data.get("pr_url") or ""),
        pr_sha=str(data.get("pr_sha") or ""),
        changed_files=_as_str_tuple(data.get("changed_files")),
    )
    return result.to_dict()


__all__ = [
    "_author_issue_s0",
    "_build_audit_request",
    "_context_packer_filter_s0",
    "_context_packer_project_s0",
    "_discussion_airlock",
    "_discussion_plan_reply_s0",
    "_issue_auditor_check_slop_s0",
    "_issue_auditor_normalize_s0",
    "_issue_author_citations_s0",
    "_issue_author_scaffold_s0",
    "_memory_sync_airlock",
    "_memory_sync_extract_s0",
]
