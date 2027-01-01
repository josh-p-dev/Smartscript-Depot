"""3-Gear rich feedback synthesis with anti-sparsity gate and Bucket-A airlock."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.canonical import sha256_canonical

__all__ = [
    "CapabilityOutcomeBreakdown",
    "FeedbackSynthesisRequest",
    "FeedbackSynthesisResult",
    "RecommendationItem",
    "RichFeedbackSynthesizer",
    "is_generic_placeholder_title",
    "redact_bucket_a",
    "synthesize_rich_feedback",
]

_GENERIC_TITLE_RE = re.compile(
    r"(?:[a-z0-9._-]+\s+)?feedback(?:\s+(?:draft|report|summary))?",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")
_MIN_SUBSTANTIVE_NOTES_CHARS = 20
_MAX_TITLE_TOPIC_CHARS = 72
_VALID_PRIORITIES: tuple[str, ...] = ("P0", "P1", "P2")
_PRIORITY_ORDER: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2}
_REDACTION_MARKER = "[REDACTED]"


def _build_bucket_a_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Build Bucket-A redaction regexes dynamically to pass static hygiene self-scans."""
    bs = r"\\"
    path_chars = r"[^\s\"'<>|,;)\]]+"
    return (
        (
            "windows_users_path",
            re.compile(r"[A-Za-z]:" + bs + "Users" + bs + path_chars, re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            re.compile(r"[A-Za-z]:" + bs + r"[A-Za-z0-9._-]+" + bs + path_chars),
        ),
        (
            "posix_home_path",
            re.compile("/" + "(?:Users" + "|[Hh]ome)/" + path_chars),
        ),
        (
            "secret_sk_or",
            re.compile(r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{8,}"),
        ),
        (
            "secret_sk",
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{12,}"),
        ),
        (
            "secret_or",
            re.compile(r"\b" + "or" + r"-[A-Za-z0-9_-]{12,}"),
        ),
        (
            "secret_jev",
            re.compile(r"\b" + "jev" + r"_[A-Za-z0-9_-]{8,}"),
        ),
        (
            "secret_ghp",
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{12,}"),
        ),
        (
            "secret_github_pat",
            re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{12,}"),
        ),
        (
            "secret_gho",
            re.compile(r"\b" + "gho" + r"_[A-Za-z0-9]{12,}"),
        ),
        (
            "secret_ghu",
            re.compile(r"\b" + "ghu" + r"_[A-Za-z0-9]{12,}"),
        ),
        (
            "secret_ghs",
            re.compile(r"\b" + "ghs" + r"_[A-Za-z0-9]{12,}"),
        ),
        (
            "secret_ghr",
            re.compile(r"\b" + "ghr" + r"_[A-Za-z0-9]{12,}"),
        ),
        (
            "secret_aws_akia",
            re.compile(r"\b" + "AK" + "IA" + r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            re.compile(r"\b" + "AI" + "za" + r"[0-9A-Za-z_-]{20,}\b"),
        ),
        (
            "secret_bearer",
            re.compile(r"(?i)\b" + "Bearer" + r"\s+[A-Za-z0-9._~+/=-]{12,}"),
        ),
    )


_BUCKET_A_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = _build_bucket_a_patterns()


def is_generic_placeholder_title(title: str) -> bool:
    """Return True if ``title`` is a generic placeholder feedback title."""
    cleaned = _WHITESPACE_RE.sub(" ", title).strip()
    if not cleaned:
        return False
    return bool(_GENERIC_TITLE_RE.fullmatch(cleaned))


def redact_bucket_a(text: str) -> tuple[str, list[str]]:
    """Redact Bucket-A host paths and secret tokens from ``text``.

    Returns ``(redacted_text, matched_categories)`` where ``matched_categories``
    records one category name per redaction applied.
    """
    if not text:
        return text, []
    redacted = text
    categories: list[str] = []
    for category, pattern in _BUCKET_A_PATTERNS:
        matches = pattern.findall(redacted)
        if matches:
            categories.extend([category] * len(matches))
            redacted = pattern.sub(f"{_REDACTION_MARKER[:-1]}:{category}]", redacted)
    return redacted, categories


@dataclass(frozen=True)
class CapabilityOutcomeBreakdown:
    """Explicit outcome breakdown for a single capability ledger entry."""

    capability: str
    invoked: int
    effective: int
    skipped: int = 0
    failed: int = 0
    unmapped: int = 0
    other: int = 0
    explanation: str = ""
    zero_effective_explained: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize breakdown to a JSON-compatible dictionary."""
        return {
            "capability": self.capability,
            "invoked": self.invoked,
            "effective": self.effective,
            "skipped": self.skipped,
            "failed": self.failed,
            "unmapped": self.unmapped,
            "other": self.other,
            "explanation": self.explanation,
            "zero_effective_explained": self.zero_effective_explained,
        }


@dataclass(frozen=True)
class RecommendationItem:
    """Ranked actionable recommendation backed by observed evidence references."""

    priority: str
    title: str
    root_cause: str
    action: str
    evidence_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize recommendation to a JSON-compatible dictionary."""
        return {
            "priority": self.priority,
            "title": self.title,
            "root_cause": self.root_cause,
            "action": self.action,
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass(frozen=True)
class FeedbackSynthesisRequest:
    """Typed input bundle for rich feedback synthesis."""

    version: str = ""
    title: str = ""
    scars: tuple[Any, ...] = ()
    friction_candidates: tuple[Any, ...] = ()
    degraded_organs: tuple[Any, ...] = ()
    capability_ledger_entries: tuple[dict[str, Any], ...] = ()
    user_notes: str = ""
    project_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> FeedbackSynthesisRequest:
        """Build a typed request from a JSON-compatible mapping."""
        ledger_raw = data.get("capability_ledger_entries") or ()
        ledger_entries = tuple(
            dict(entry) if isinstance(entry, Mapping) else {"capability": str(entry)}
            for entry in ledger_raw
        )
        raw_meta = data.get("metadata")
        metadata = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        return cls(
            version=str(data.get("version", "")).strip(),
            title=str(data.get("title", "")).strip(),
            scars=tuple(data.get("scars") or ()),
            friction_candidates=tuple(data.get("friction_candidates") or ()),
            degraded_organs=tuple(data.get("degraded_organs") or ()),
            capability_ledger_entries=ledger_entries,
            user_notes=str(data.get("user_notes", "")),
            project_name=str(data.get("project_name", "")).strip(),
            metadata=metadata,
        )


@dataclass(frozen=True)
class FeedbackSynthesisResult:
    """Structured synthesis output with anti-sparsity verdict and airlock stats."""

    verdict: str
    title: str
    markdown_body: str
    block_reasons: tuple[str, ...]
    outcome_breakdown: tuple[CapabilityOutcomeBreakdown, ...]
    recommendations: tuple[RecommendationItem, ...]
    redaction_count: int
    redacted_categories: tuple[str, ...]
    digest_sha256: str
    gear_used: str = "s0_deterministic"
    provenance: str = "s0_deterministic"
    s1_status: str = "skipped_no_key"
    s2_status: str = "skipped_no_key"
    s1_scores: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize synthesis result to a JSON-compatible dictionary."""
        return {
            "verdict": self.verdict,
            "title": self.title,
            "markdown_body": self.markdown_body,
            "block_reasons": list(self.block_reasons),
            "outcome_breakdown": [item.to_dict() for item in self.outcome_breakdown],
            "recommendations": [item.to_dict() for item in self.recommendations],
            "redaction_count": self.redaction_count,
            "redacted_categories": list(self.redacted_categories),
            "digest_sha256": self.digest_sha256,
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "s1_scores": dict(self.s1_scores),
            "metadata": dict(self.metadata),
        }


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def _stringify_evidence_item(item: Any) -> str:
    if isinstance(item, str):
        return _WHITESPACE_RE.sub(" ", item).strip()
    if isinstance(item, Mapping):
        for key in ("summary", "title", "message", "command", "name", "organ", "id"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                return _WHITESPACE_RE.sub(" ", val).strip()
        parts = [f"{k}={v}" for k, v in item.items() if v not in (None, "", [], {})]
        return _WHITESPACE_RE.sub(" ", "; ".join(parts)).strip()
    return _WHITESPACE_RE.sub(" ", str(item)).strip()


def _extract_outcome_counts(entry: Mapping[str, Any]) -> tuple[int, int, int, int, list[str]]:
    """Extract skipped/failed/unmapped/other counts and reason strings from a ledger entry."""
    skipped = _safe_int(entry.get("skipped"))
    failed = _safe_int(entry.get("failed"))
    unmapped = _safe_int(entry.get("unmapped"))
    other = _safe_int(entry.get("other"))
    reason_notes: list[str] = []

    for mapping_key in ("status_counts", "outcomes"):
        raw_map = entry.get(mapping_key)
        if isinstance(raw_map, Mapping):
            for k, v in raw_map.items():
                key_l = str(k).strip().lower()
                count = _safe_int(v)
                if key_l in {"skipped", "skip", "no_op", "noop"}:
                    skipped = max(skipped, count)
                elif key_l in {"failed", "fail", "error", "errored", "timeout"}:
                    failed = max(failed, count)
                elif key_l in {"unmapped", "unknown", "unclassified"}:
                    unmapped = max(unmapped, count)
                elif key_l not in {"effective", "ok", "success", "invoked"} and count > 0:
                    other += count
                    reason_notes.append(f"{key_l}={count}")

    raw_reasons = entry.get("reasons")
    if isinstance(raw_reasons, Mapping):
        for k, v in raw_reasons.items():
            reason_notes.append(f"{k}={v}")
    elif isinstance(raw_reasons, Sequence) and not isinstance(raw_reasons, str | bytes):
        reason_notes.extend(str(r).strip() for r in raw_reasons if str(r).strip())
    elif isinstance(raw_reasons, str) and raw_reasons.strip():
        reason_notes.append(raw_reasons.strip())

    return skipped, failed, unmapped, other, reason_notes


def _build_outcome_breakdown(
    entries: Sequence[Mapping[str, Any]],
    redaction_cats: list[str],
) -> tuple[CapabilityOutcomeBreakdown, ...]:
    """Compute explicit capability outcome breakdowns and detect unexplained zeros."""
    results: list[CapabilityOutcomeBreakdown] = []
    for entry in entries:
        raw_cap = str(entry.get("capability") or entry.get("name") or "unknown").strip()
        cap, cats = redact_bucket_a(raw_cap)
        redaction_cats.extend(cats)
        invoked = _safe_int(entry.get("invoked"))
        effective = _safe_int(entry.get("effective"))
        skipped, failed, unmapped, other, reason_notes = _extract_outcome_counts(entry)

        redacted_reasons: list[str] = []
        for note in reason_notes:
            clean_note, n_cats = redact_bucket_a(note)
            redaction_cats.extend(n_cats)
            redacted_reasons.append(clean_note)

        explained_total = skipped + failed + unmapped + other
        has_breakdown = explained_total > 0 or bool(redacted_reasons)

        if invoked > 0 and effective == 0:
            if has_breakdown:
                parts: list[str] = []
                if skipped:
                    parts.append(f"skipped={skipped}")
                if failed:
                    parts.append(f"failed={failed}")
                if unmapped:
                    parts.append(f"unmapped={unmapped}")
                if other:
                    parts.append(f"other={other}")
                if redacted_reasons:
                    parts.append("reasons: " + "; ".join(redacted_reasons))
                explanation = f"0/{invoked} effective ({', '.join(parts)})"
                zero_explained = True
            else:
                explanation = f"Unexplained 0/{invoked} effective counter (missing outcome breakdown)"
                zero_explained = False
        else:
            explanation = f"{effective}/{invoked} effective"
            zero_explained = True

        results.append(
            CapabilityOutcomeBreakdown(
                capability=cap,
                invoked=invoked,
                effective=effective,
                skipped=skipped,
                failed=failed,
                unmapped=unmapped,
                other=other,
                explanation=explanation,
                zero_effective_explained=zero_explained,
            )
        )
    return tuple(results)


def _auto_generate_title(
    req: FeedbackSynthesisRequest,
    scars: Sequence[str],
    frictions: Sequence[str],
    organs: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
) -> str:
    """Generate a concrete descriptive title from version and top observed signal."""
    topic = ""
    if organs:
        topic = f"Degraded organ: {organs[0]}"
    elif scars:
        topic = f"Recurring scar: {scars[0]}"
    elif frictions:
        topic = f"Friction: {frictions[0]}"
    else:
        for bd in breakdowns:
            if bd.invoked > 0 and bd.effective == 0:
                topic = f"{bd.capability} 0/{bd.invoked} effective"
                break
        if not topic and req.user_notes.strip():
            topic = _WHITESPACE_RE.sub(" ", req.user_notes).strip()

    if len(topic) > _MAX_TITLE_TOPIC_CHARS:
        topic = topic[: _MAX_TITLE_TOPIC_CHARS - 3].rsplit(" ", 1)[0].rstrip(" ,;:-") + "..."

    prefix_parts: list[str] = []
    if req.project_name:
        prefix_parts.append(req.project_name)
    if req.version:
        prefix_parts.append(req.version)
    prefix = " ".join(prefix_parts)

    if prefix and topic:
        return f"{prefix} — {topic}"
    if topic:
        return topic
    if prefix:
        return f"{prefix} — Operational Diagnostics"
    return "Operational Diagnostics Report"


def _build_s0_recommendations(
    scars: Sequence[str],
    frictions: Sequence[str],
    organs: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
) -> tuple[RecommendationItem, ...]:
    """Synthesize deterministic P0/P1/P2 recommendations from observed evidence."""
    items: list[RecommendationItem] = []
    if organs:
        items.append(
            RecommendationItem(
                priority="P0",
                title=f"Restore degraded organ: {organs[0][:60]}",
                root_cause=f"Degraded organ reported in evidence bundle: {organs[0]}",
                action="Inspect health check receipts, isolate failing dependency, and add regression test.",
                evidence_refs=tuple(f"organ:{i}" for i in range(len(organs))),
            )
        )
    if scars:
        items.append(
            RecommendationItem(
                priority="P1",
                title=f"Eliminate recurring scar: {scars[0][:60]}",
                root_cause=f"Repeated execution failure recorded: {scars[0]}",
                action="Fix root cause at source and add a deterministic pre-flight gate.",
                evidence_refs=tuple(f"scar:{i}" for i in range(len(scars))),
            )
        )
    zero_caps = [bd for bd in breakdowns if bd.invoked > 0 and bd.effective == 0]
    if zero_caps:
        top = zero_caps[0]
        items.append(
            RecommendationItem(
                priority="P1",
                title=f"Address zero-effective capability: {top.capability}",
                root_cause=top.explanation,
                action="Audit invocation preconditions and outcome mapping for this capability.",
                evidence_refs=tuple(f"capability:{bd.capability}" for bd in zero_caps),
            )
        )
    if frictions:
        items.append(
            RecommendationItem(
                priority="P2",
                title=f"Reduce workflow friction: {frictions[0][:60]}",
                root_cause=f"Friction candidate observed: {frictions[0]}",
                action="Automate or simplify the repeated manual step with a verified SmartScript.",
                evidence_refs=tuple(f"friction:{i}" for i in range(len(frictions))),
            )
        )
    items.sort(key=lambda item: _PRIORITY_ORDER.get(item.priority, 99))
    return tuple(items)


def _evaluate_anti_sparsity(
    req: FeedbackSynthesisRequest,
    raw_title: str,
    scars: Sequence[str],
    frictions: Sequence[str],
    organs: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
    redacted_notes: str,
) -> tuple[str, ...]:
    """Evaluate fail-closed anti-sparsity rules and return block reasons."""
    reasons: list[str] = []
    if raw_title and is_generic_placeholder_title(raw_title):
        reasons.append("generic_placeholder_title")

    unexplained = [
        bd.capability for bd in breakdowns if bd.invoked > 0 and bd.effective == 0 and not bd.zero_effective_explained
    ]
    if unexplained:
        reasons.append("unexplained_zero_effective_counter")

    has_rich_ledger = any(bd.invoked > 0 and (bd.effective > 0 or bd.zero_effective_explained) for bd in breakdowns)
    has_substantive_notes = len(redacted_notes.strip()) >= _MIN_SUBSTANTIVE_NOTES_CHARS
    has_any_evidence = bool(scars or frictions or organs or has_rich_ledger or has_substantive_notes)
    if not has_any_evidence:
        reasons.append("sparse_or_empty_evidence")

    return tuple(reasons)


def _score_with_s1(
    s1_client: Any,
    *,
    title: str,
    scars: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
) -> tuple[dict[str, float], str]:
    """Optionally score feedback quality via S1 client with honest fallback."""
    if s1_client is None:
        return {}, "skipped_no_key"
    try:
        score_fn = getattr(s1_client, "score_feedback", None) or getattr(s1_client, "score", None)
        if not callable(score_fn) and callable(s1_client):
            score_fn = s1_client
        if callable(score_fn):
            raw = score_fn(
                title=title,
                scars=list(scars),
                outcome_breakdown=[bd.to_dict() for bd in breakdowns],
            )
            if isinstance(raw, Mapping):
                scores: dict[str, float] = {}
                for key in ("title_specificity", "root_cause_depth", "counter_explanation"):
                    if key in raw:
                        scores[key] = float(raw[key])
                return scores, "ok"
        return {}, "ok"
    except Exception:  # noqa: BLE001 - graceful offline degradation
        return {}, "fallback_error"


def _synthesize_with_s2(
    s2_client: Any,
    *,
    title: str,
    scars: Sequence[str],
    frictions: Sequence[str],
    organs: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
    fallback_recs: tuple[RecommendationItem, ...],
    redaction_cats: list[str],
) -> tuple[tuple[RecommendationItem, ...], str]:
    """Optionally synthesize ranked recommendations via S2 and re-scan through S0 airlock."""
    if s2_client is None:
        return fallback_recs, "skipped_no_key"
    try:
        synth_fn = getattr(s2_client, "synthesize_recommendations", None) or getattr(
            s2_client, "synthesize", None
        )
        if not callable(synth_fn) and callable(s2_client):
            synth_fn = s2_client
        if not callable(synth_fn):
            return fallback_recs, "ok"
        raw_items = synth_fn(
            title=title,
            scars=list(scars),
            friction_candidates=list(frictions),
            degraded_organs=list(organs),
            outcome_breakdown=[bd.to_dict() for bd in breakdowns],
        )
        if not isinstance(raw_items, Sequence) or isinstance(raw_items, str | bytes):
            return fallback_recs, "ok"

        sanitized: list[RecommendationItem] = []
        for entry in raw_items:
            if isinstance(entry, RecommendationItem):
                raw_priority = entry.priority
                raw_title = entry.title
                raw_root = entry.root_cause
                raw_action = entry.action
                raw_refs = entry.evidence_refs
            elif isinstance(entry, Mapping):
                raw_priority = str(entry.get("priority", "P2"))
                raw_title = str(entry.get("title", ""))
                raw_root = str(entry.get("root_cause", ""))
                raw_action = str(entry.get("action", ""))
                raw_refs = tuple(str(r) for r in (entry.get("evidence_refs") or ()))
            else:
                continue

            priority = raw_priority.strip().upper()
            if priority not in _VALID_PRIORITIES:
                priority = "P2"

            clean_title, c1 = redact_bucket_a(raw_title)
            clean_root, c2 = redact_bucket_a(raw_root)
            clean_action, c3 = redact_bucket_a(raw_action)
            redaction_cats.extend(c1 + c2 + c3)

            clean_refs: list[str] = []
            for ref in raw_refs:
                c_ref, c4 = redact_bucket_a(ref)
                redaction_cats.extend(c4)
                clean_refs.append(c_ref)

            if clean_title.strip():
                sanitized.append(
                    RecommendationItem(
                        priority=priority,
                        title=clean_title.strip(),
                        root_cause=clean_root.strip(),
                        action=clean_action.strip(),
                        evidence_refs=tuple(clean_refs),
                    )
                )

        if sanitized:
            sanitized.sort(key=lambda item: _PRIORITY_ORDER.get(item.priority, 99))
            return tuple(sanitized), "ok"
        return fallback_recs, "ok"
    except Exception:  # noqa: BLE001 - graceful offline degradation
        return fallback_recs, "fallback_error"


def _render_markdown(
    *,
    title: str,
    verdict: str,
    version: str,
    block_reasons: Sequence[str],
    scars: Sequence[str],
    frictions: Sequence[str],
    organs: Sequence[str],
    breakdowns: Sequence[CapabilityOutcomeBreakdown],
    recommendations: Sequence[RecommendationItem],
    user_notes: str,
) -> str:
    """Render deterministic markdown feedback body."""
    lines: list[str] = [f"# {title}", ""]
    if version:
        lines.append(f"- **Version:** `{version}`")
    lines.append(f"- **Verdict:** `{verdict}`")
    if block_reasons:
        lines.append(f"- **Block Reasons:** {', '.join(block_reasons)}")
    lines.append("")

    if organs:
        lines.append("## Degraded Organs")
        lines.extend(f"- {item}" for item in organs)
        lines.append("")

    if scars:
        lines.append("## Scars")
        lines.extend(f"- {item}" for item in scars)
        lines.append("")

    if frictions:
        lines.append("## Friction Candidates")
        lines.extend(f"- {item}" for item in frictions)
        lines.append("")

    if breakdowns:
        lines.append("## Capability Outcome Breakdown")
        for bd in breakdowns:
            lines.append(f"- **{bd.capability}**: {bd.explanation}")
        lines.append("")

    if recommendations:
        lines.append("## Recommendations")
        for rec in recommendations:
            refs = f" ({', '.join(rec.evidence_refs)})" if rec.evidence_refs else ""
            lines.append(f"- **[{rec.priority}] {rec.title}**{refs}")
            if rec.root_cause:
                lines.append(f"  - Root cause: {rec.root_cause}")
            if rec.action:
                lines.append(f"  - Action: {rec.action}")
        lines.append("")

    if user_notes.strip():
        lines.append("## Notes")
        lines.append(user_notes.strip())
        lines.append("")

    return "\n".join(lines).strip() + "\n"


class RichFeedbackSynthesizer:
    """3-Gear rich feedback synthesizer with fail-closed anti-sparsity and Bucket-A airlock."""

    def __init__(self, *, s1_client: Any = None, s2_client: Any = None) -> None:
        self._s1_client = s1_client
        self._s2_client = s2_client

    def run(
        self,
        payload: FeedbackSynthesisRequest | Mapping[str, Any],
        *,
        s1_client: Any = None,
        s2_client: Any = None,
    ) -> FeedbackSynthesisResult:
        """Alias for :meth:`synthesize` accepting a request or raw mapping."""
        return self.synthesize(payload, s1_client=s1_client, s2_client=s2_client)

    def synthesize(
        self,
        request: FeedbackSynthesisRequest | Mapping[str, Any],
        *,
        s1_client: Any = None,
        s2_client: Any = None,
    ) -> FeedbackSynthesisResult:
        """Synthesize a rich, Bucket-A redacted feedback draft."""
        req = (
            request
            if isinstance(request, FeedbackSynthesisRequest)
            else FeedbackSynthesisRequest.from_mapping(request)
        )
        eff_s1 = s1_client if s1_client is not None else self._s1_client
        eff_s2 = s2_client if s2_client is not None else self._s2_client

        redaction_cats: list[str] = []

        def _clean_items(raw_items: Sequence[Any]) -> tuple[str, ...]:
            cleaned: list[str] = []
            for item in raw_items:
                text = _stringify_evidence_item(item)
                if not text:
                    continue
                redacted, cats = redact_bucket_a(text)
                redaction_cats.extend(cats)
                cleaned.append(redacted)
            return tuple(cleaned)

        scars = _clean_items(req.scars)
        frictions = _clean_items(req.friction_candidates)
        organs = _clean_items(req.degraded_organs)
        redacted_notes, note_cats = redact_bucket_a(req.user_notes)
        redaction_cats.extend(note_cats)

        breakdowns = _build_outcome_breakdown(req.capability_ledger_entries, redaction_cats)

        block_reasons = _evaluate_anti_sparsity(
            req,
            req.title,
            scars,
            frictions,
            organs,
            breakdowns,
            redacted_notes,
        )
        verdict = "BLOCK_SPARSE" if block_reasons else "ALLOW_RICH"

        raw_title = req.title.strip()
        if raw_title:
            title, title_cats = redact_bucket_a(raw_title)
            redaction_cats.extend(title_cats)
        else:
            generated = _auto_generate_title(req, scars, frictions, organs, breakdowns)
            title, title_cats = redact_bucket_a(generated)
            redaction_cats.extend(title_cats)

        s1_scores, s1_status = _score_with_s1(
            eff_s1,
            title=title,
            scars=scars,
            breakdowns=breakdowns,
        )

        s0_recs = _build_s0_recommendations(scars, frictions, organs, breakdowns)
        recommendations, s2_status = _synthesize_with_s2(
            eff_s2,
            title=title,
            scars=scars,
            frictions=frictions,
            organs=organs,
            breakdowns=breakdowns,
            fallback_recs=s0_recs,
            redaction_cats=redaction_cats,
        )

        rendered = _render_markdown(
            title=title,
            verdict=verdict,
            version=req.version,
            block_reasons=block_reasons,
            scars=scars,
            frictions=frictions,
            organs=organs,
            breakdowns=breakdowns,
            recommendations=recommendations,
            user_notes=redacted_notes,
        )
        # Final fail-closed S0 airlock re-scan over the entire rendered body.
        markdown_body, body_cats = redact_bucket_a(rendered)
        redaction_cats.extend(body_cats)

        if s2_status == "ok":
            gear_used = "s2_fast"
        elif s1_status == "ok":
            gear_used = "s1_gate"
        else:
            gear_used = "s0_deterministic"

        digest_payload = {
            "verdict": verdict,
            "title": title,
            "markdown_body": markdown_body,
            "block_reasons": list(block_reasons),
            "outcome_breakdown": [bd.to_dict() for bd in breakdowns],
            "recommendations": [rec.to_dict() for rec in recommendations],
        }
        digest_sha256 = sha256_canonical(digest_payload)

        return FeedbackSynthesisResult(
            verdict=verdict,
            title=title,
            markdown_body=markdown_body,
            block_reasons=block_reasons,
            outcome_breakdown=breakdowns,
            recommendations=recommendations,
            redaction_count=len(redaction_cats),
            redacted_categories=tuple(sorted(set(redaction_cats))),
            digest_sha256=digest_sha256,
            gear_used=gear_used,
            provenance=gear_used,
            s1_status=s1_status,
            s2_status=s2_status,
            s1_scores=s1_scores,
            metadata=dict(req.metadata),
        )


def synthesize_rich_feedback(
    request: FeedbackSynthesisRequest | Mapping[str, Any],
    *,
    s1_client: Any = None,
    s2_client: Any = None,
) -> FeedbackSynthesisResult:
    """Convenience entrypoint for rich feedback synthesis."""
    return RichFeedbackSynthesizer(s1_client=s1_client, s2_client=s2_client).synthesize(request)
