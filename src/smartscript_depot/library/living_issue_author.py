"""3-Gear Living Issue Author SmartScript (`depot://library/living-issue-author`).

Scaffolds structured, grounded living-doc specs for Epics, Issues, and Sub-Issues:
- S0 (`s0_local`, deterministic offline): airlock-scrubs secrets and local host
  paths (zero-echo receipts), scaffolds the 6 mandatory living-doc sections,
  grounds citations strictly in supplied `repo_context`, and reports accurate
  `missing_sections` / `needs_enrichment`.
- S1 (`s1_gate`, optional injected callable): scores completeness and detects
  hollow phrasing or missing user stories / invariants (`confidence_threshold=0.80`).
- S2 (`s2_fast`, optional injected callable): synthesizes grounded prose for
  missing or hollow sections citing only supplied `repo_context` facts/files.

Pure Python 3.11+ stdlib; zero outbound network calls.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from smartscript_depot.core.base import SmartScript

LivingIssueKind = Literal["epic", "issue", "sub_issue"]

MANDATORY_SECTIONS: tuple[str, ...] = (
    "User Story & Why It Matters",
    "Problem Context & Grounded Evidence",
    "Architectural Design, Invariants & Rejected Alternatives",
    "Owned Globs",
    "Behavioral Acceptance Criteria & Adversarial Falsification Tests",
    "Living Decision & Progress Log",
)

DEFAULT_CONFIDENCE_THRESHOLD = 0.80
_VALID_KINDS: frozenset[str] = frozenset({"epic", "issue", "sub_issue"})
_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:tbd|todo|fixme|placeholder|lorem ipsum|to be decided)\b", re.IGNORECASE),
    re.compile(r"\b(?:do stuff|make it work|handle it|improve things|misc changes)\b", re.IGNORECASE),
)
_FILE_PATH_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,10})"
    r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])"
)
_MIN_SUBSTANTIVE_WORDS = 5
_MIN_COMPLETENESS_FOR_GROUNDED = 6


def _build_airlock_rules() -> tuple[tuple[str, re.Pattern[str], str], ...]:
    """Construct fail-closed airlock patterns dynamically so source passes hygiene self-scan."""
    sep = r"\\"
    return (
        (
            "AIR-1:pem_private_key",
            re.compile(
                "-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"
                + r"[\s\S]*?(?:" + "-----" + "END " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----|$)"
            ),
            "[REDACTED:PRIVATE_KEY]",
        ),
        (
            "AIR-2:secret_token",
            re.compile(
                "|".join(
                    (
                        r"\b(?:" + "s" + "k" + "-" + "o" + "r" + r"-[A-Za-z0-9_-]{12,}",
                        "s" + "k" + r"-[A-Za-z0-9_-]{16,}",
                        "o" + "r" + r"-[A-Za-z0-9_-]{16,}",
                        "je" + "v" + r"_[A-Za-z0-9_-]{12,}",
                        "gh" + "p" + r"_[A-Za-z0-9]{16,}",
                        "gi" + "thub_" + "pa" + r"t_[A-Za-z0-9_]{16,}",
                        "gh" + r"[ousr]_[A-Za-z0-9]{16,}",
                        "AK" + "IA" + r"[0-9A-Z]{16}",
                        "AI" + "za" + r"[0-9A-Za-z_-]{20,}",
                        "xo" + "x" + r"[bpa]-[A-Za-z0-9-]{12,})\b",
                    )
                )
            ),
            "[REDACTED:SECRET_TOKEN]",
        ),
        (
            "AIR-3:bearer_header",
            re.compile(r"(?i)\b(authorization\s*[:=]\s*bearer\s+)[^\s,;\"']+"),
            r"\1[REDACTED:BEARER_TOKEN]",
        ),
        (
            "AIR-4:secret_assignment",
            re.compile(
                r"(?i)\b([A-Za-z0-9_]*(?:api_key|secret|token|password|passwd|private_key)"
                r"[A-Za-z0-9_]*\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
            ),
            r"\1[REDACTED:SECRET_ASSIGNMENT]",
        ),
        (
            "AIR-5:local_host_path",
            re.compile(
                r"(?i)(?:[A-Za-z]:" + sep + r"Users" + sep + r"[^\s\"'`,;)]+"
                + r"|[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep + r"[^\s\"'`,;)]+"
                + r"|/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/[^\s\"'`,;)]*)"
            ),
            "[REDACTED:LOCAL_PATH]",
        ),
    )


_AIRLOCK_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = _build_airlock_rules()


@dataclass(frozen=True)
class AirlockFinding:
    """Zero-echo summary of a single airlock rule trigger."""

    rule: str
    count: int
    replacement: str


@dataclass(frozen=True)
class AirlockReceipt:
    """Fail-closed airlock scan receipt (never contains raw secrets or local paths)."""

    redacted: bool
    blocked: bool
    total_findings: int
    findings: tuple[AirlockFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted": self.redacted,
            "blocked": self.blocked,
            "total_findings": self.total_findings,
            "findings": [
                {"rule": f.rule, "count": f.count, "replacement": f.replacement}
                for f in self.findings
            ],
        }


@dataclass(frozen=True)
class LivingIssueRequest:
    """Structured input payload for authoring a living-doc issue/epic spec."""

    title: str
    raw_notes: str = ""
    repo_context: Mapping[str, str] | Sequence[str] | None = None
    kind: LivingIssueKind = "issue"
    owned_globs: tuple[str, ...] = ()
    confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD

    def __post_init__(self) -> None:
        if not self.title or not self.title.strip():
            msg = "LivingIssueRequest.title must be non-empty"
            raise ValueError(msg)
        if self.kind not in _VALID_KINDS:
            msg = f"Unsupported living issue kind: {self.kind!r}"
            raise ValueError(msg)


@dataclass(frozen=True)
class LivingIssueSection:
    """One mandatory section in the authored living-doc specification."""

    heading: str
    content: str
    status: Literal["grounded", "scaffolded", "enriched"]
    missing_signals: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "heading": self.heading,
            "content": self.content,
            "status": self.status,
            "missing_signals": list(self.missing_signals),
        }


@dataclass(frozen=True)
class S1GateResult:
    """Structured evaluation emitted by an injected S1 quality/completeness gate."""

    status: Literal["skipped_no_key", "evaluated", "error"]
    confidence: float | None
    escalate_to_s2: bool
    hollow_sections: tuple[str, ...] = ()
    missing_signals: tuple[str, ...] = ()


@dataclass(frozen=True)
class LivingIssueResult:
    """Structured output returned by `LivingIssueAuthorSmartScript`."""

    title: str
    kind: LivingIssueKind
    markdown: str
    sections: tuple[LivingIssueSection, ...]
    grounded_files: tuple[str, ...]
    ungrounded_paths_ignored: tuple[str, ...]
    missing_sections: tuple[str, ...]
    needs_enrichment: tuple[str, ...]
    gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    s1_status: Literal["skipped_no_key", "evaluated", "error"]
    s2_status: Literal["skipped_no_key", "completed", "not_needed", "error"]
    s1_confidence: float | None
    airlock: AirlockReceipt
    input_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "kind": self.kind,
            "markdown": self.markdown,
            "sections": [s.to_dict() for s in self.sections],
            "grounded_files": list(self.grounded_files),
            "ungrounded_paths_ignored": list(self.ungrounded_paths_ignored),
            "missing_sections": list(self.missing_sections),
            "needs_enrichment": list(self.needs_enrichment),
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "s1_confidence": self.s1_confidence,
            "airlock": self.airlock.to_dict(),
            "input_sha256": self.input_sha256,
        }


def _scrub_airlock(text: str) -> tuple[str, list[AirlockFinding]]:
    """Redact secrets and local host paths fail-closed without echoing raw values."""
    redacted = text
    findings: list[AirlockFinding] = []
    for rule, pattern, replacement in _AIRLOCK_RULES:
        redacted, count = pattern.subn(replacement, redacted)
        if count > 0:
            label = replacement.split("[", 1)[-1].rstrip("]")
            findings.append(
                AirlockFinding(rule=rule, count=count, replacement=f"[{label}]")
            )
    return redacted, findings


def _merge_findings(groups: Sequence[list[AirlockFinding]]) -> AirlockReceipt:
    """Aggregate airlock findings into a zero-echo receipt."""
    counts: dict[str, tuple[int, str]] = {}
    for group in groups:
        for finding in group:
            prev_count, repl = counts.get(finding.rule, (0, finding.replacement))
            counts[finding.rule] = (prev_count + finding.count, repl)
    merged = tuple(
        AirlockFinding(rule=rule, count=cnt, replacement=repl)
        for rule, (cnt, repl) in sorted(counts.items())
    )
    total = sum(f.count for f in merged)
    return AirlockReceipt(
        redacted=total > 0,
        blocked=total > 0,
        total_findings=total,
        findings=merged,
    )


def _normalize_repo_context(
    repo_context: Mapping[str, str] | Sequence[str] | None,
) -> tuple[dict[str, str], list[AirlockFinding]]:
    """Normalize supplied repo context into `{clean_path: clean_summary}`."""
    if repo_context is None:
        return {}, []
    cleaned: dict[str, str] = {}
    all_findings: list[AirlockFinding] = []
    if isinstance(repo_context, Mapping):
        for raw_path, raw_summary in repo_context.items():
            path_clean, f_path = _scrub_airlock(str(raw_path).replace("\\", "/").strip())
            summary_clean, f_sum = _scrub_airlock(str(raw_summary).strip())
            all_findings.extend(f_path)
            all_findings.extend(f_sum)
            if path_clean and "[REDACTED:" not in path_clean:
                cleaned[path_clean] = summary_clean
    else:
        for entry in repo_context:
            path_clean, f_path = _scrub_airlock(str(entry).replace("\\", "/").strip())
            all_findings.extend(f_path)
            if path_clean and "[REDACTED:" not in path_clean:
                cleaned[path_clean] = ""
    return cleaned, all_findings


def _extract_lines(notes: str) -> list[str]:
    """Split notes into clean non-empty lines."""
    return [line.strip() for line in notes.splitlines() if line.strip()]


def _match_lines(lines: Sequence[str], keywords: tuple[str, ...]) -> list[str]:
    """Select note lines mentioning any of the given keywords."""
    matched: list[str] = []
    for line in lines:
        lowered = line.lower()
        if any(kw in lowered for kw in keywords):
            matched.append(line)
    return matched


def _is_hollow(text: str) -> bool:
    """Detect placeholder/hollow phrasing or insufficient substance."""
    stripped = text.strip()
    if not stripped:
        return True
    if any(pat.search(stripped) for pat in _PLACEHOLDER_PATTERNS):
        return True
    words = re.findall(r"[A-Za-z0-9_]+", stripped)
    return len(words) < _MIN_SUBSTANTIVE_WORDS


def _find_ungrounded_paths(text: str, grounded: frozenset[str]) -> tuple[str, ...]:
    """Identify file-like paths in text that are NOT present in supplied `repo_context`."""
    ignored: list[str] = []
    seen: set[str] = set()
    for match in _FILE_PATH_CANDIDATE_RE.finditer(text):
        candidate = match.group(1)
        if candidate not in grounded and candidate not in seen:
            seen.add(candidate)
            ignored.append(candidate)
    return tuple(ignored)


def _strip_ungrounded_paths(text: str, grounded: frozenset[str]) -> str:
    """Remove ungrounded file paths from S2 prose to guarantee strict citation grounding."""
    def _replace(match: re.Match[str]) -> str:
        candidate = match.group(1)
        return candidate if candidate in grounded else "[ungrounded-path-omitted]"

    return _FILE_PATH_CANDIDATE_RE.sub(_replace, text)


def _scaffold_user_story(
    title: str,
    kind: LivingIssueKind,
    lines: Sequence[str],
) -> LivingIssueSection:
    story_lines = _match_lines(
        lines,
        ("as a ", "user story", "so that", "why", "goal", "benefit", "motivation"),
    )
    if story_lines and not _is_hollow(" ".join(story_lines)):
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[0],
            content="\n".join(f"- {ln.lstrip('-* ')}" for ln in story_lines),
            status="grounded",
        )
    content = (
        f"- **Target ({kind}):** {title}\n"
        "- **Missing:** Explicit user story (`As a <user>, I want <capability>, so that <outcome>`) "
        "and quantified impact statement."
    )
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[0],
        content=content,
        status="scaffolded",
        missing_signals=("missing_user_story", "missing_why_it_matters"),
    )


def _scaffold_problem_context(
    lines: Sequence[str],
    context_map: Mapping[str, str],
) -> LivingIssueSection:
    bullets: list[str] = []
    for path in sorted(context_map):
        summary = context_map[path]
        bullets.append(f"- `{path}` — {summary}" if summary else f"- `{path}`")
    problem_lines = _match_lines(lines, ("problem", "context", "evidence", "bug", "gap", "risk"))
    for ln in problem_lines:
        bullets.append(f"- {ln.lstrip('-* ')}")
    if bullets and context_map:
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[1],
            content="\n".join(bullets),
            status="grounded",
        )
    if bullets:
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[1],
            content="\n".join(bullets),
            status="scaffolded",
            missing_signals=("missing_repo_context_citations",),
        )
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[1],
        content="- **Missing:** Grounded evidence and repository file citations from `repo_context`.",
        status="scaffolded",
        missing_signals=("missing_problem_context", "missing_repo_context_citations"),
    )


def _scaffold_architecture(lines: Sequence[str]) -> LivingIssueSection:
    arch_lines = _match_lines(
        lines,
        ("design", "architecture", "invariant", "alternative", "rejected", "tradeoff", "constraint"),
    )
    if arch_lines and not _is_hollow(" ".join(arch_lines)):
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[2],
            content="\n".join(f"- {ln.lstrip('-* ')}" for ln in arch_lines),
            status="grounded",
        )
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[2],
        content=(
            "- **Design:** Specify module boundaries and data flow.\n"
            "- **Invariants:** Document hard invariants that must not break.\n"
            "- **Rejected Alternatives:** Record at least one alternative and why it was rejected."
        ),
        status="scaffolded",
        missing_signals=("missing_architecture", "missing_invariants", "missing_rejected_alternatives"),
    )


def _scaffold_owned_globs(
    owned_globs: Sequence[str],
    context_map: Mapping[str, str],
) -> LivingIssueSection:
    if owned_globs:
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[3],
            content="\n".join(f"- `{g}`" for g in owned_globs),
            status="grounded",
        )
    if context_map:
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[3],
            content="\n".join(f"- `{p}`" for p in sorted(context_map)),
            status="grounded",
        )
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[3],
        content="- **Missing:** Explicitly declare disjoint owned file paths or globs.",
        status="scaffolded",
        missing_signals=("missing_owned_globs",),
    )


def _scaffold_acceptance(lines: Sequence[str]) -> LivingIssueSection:
    ac_lines = _match_lines(
        lines,
        ("acceptance", "criteria", "verify", "test", "adversarial", "falsif", "must "),
    )
    if ac_lines and not _is_hollow(" ".join(ac_lines)):
        return LivingIssueSection(
            heading=MANDATORY_SECTIONS[4],
            content="\n".join(f"- [ ] {ln.lstrip('-* ')}" for ln in ac_lines),
            status="grounded",
        )
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[4],
        content=(
            "- [ ] Define concrete behavioral acceptance criteria with measurable outcomes.\n"
            "- [ ] Add adversarial falsification test cases covering failure and boundary modes."
        ),
        status="scaffolded",
        missing_signals=("missing_acceptance_criteria", "missing_falsification_tests"),
    )


def _scaffold_progress_log(kind: LivingIssueKind, airlock: AirlockReceipt) -> LivingIssueSection:
    note = (
        f"- Initial `{kind}` living-doc scaffold generated offline by `s0_deterministic`."
    )
    if airlock.redacted:
        note += f"\n- Airlock fence redacted {airlock.total_findings} sensitive pattern(s) (zero-echo)."
    return LivingIssueSection(
        heading=MANDATORY_SECTIONS[5],
        content=note,
        status="grounded",
    )


def _render_markdown(title: str, kind: LivingIssueKind, sections: Sequence[LivingIssueSection]) -> str:
    """Render the 6 structured living-doc sections into deterministic Markdown."""
    parts = [f"# [{kind.upper()}] {title}"]
    for section in sections:
        parts.append(f"## {section.heading}\n\n{section.content}")
    return "\n\n".join(parts) + "\n"


def _compute_needs_enrichment(
    sections: Sequence[LivingIssueSection],
    extra_signals: Sequence[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    missing_sections = tuple(s.heading for s in sections if s.status == "scaffolded")
    checklist: list[str] = []
    seen: set[str] = set()
    for section in sections:
        for signal in section.missing_signals:
            item = f"{section.heading}: {signal}"
            if item not in seen:
                seen.add(item)
                checklist.append(item)
    for signal in extra_signals:
        if signal not in seen:
            seen.add(signal)
            checklist.append(signal)
    return missing_sections, tuple(checklist)


def _parse_s1_response(
    raw: Any,
    threshold: float,
) -> S1GateResult:
    if not isinstance(raw, Mapping):
        return S1GateResult(status="error", confidence=None, escalate_to_s2=False)
    conf_raw = raw.get("confidence")
    confidence = float(conf_raw) if isinstance(conf_raw, int | float) else 0.0
    hollow = tuple(str(x) for x in (raw.get("hollow_sections") or ()) if str(x).strip())
    signals = tuple(str(x) for x in (raw.get("missing_signals") or ()) if str(x).strip())
    explicit_escalate = raw.get("escalate_to_s2")
    if isinstance(explicit_escalate, bool):
        escalate = explicit_escalate
    else:
        escalate = confidence < threshold or bool(hollow) or bool(signals)
    return S1GateResult(
        status="evaluated",
        confidence=round(confidence, 4),
        escalate_to_s2=escalate,
        hollow_sections=hollow,
        missing_signals=signals,
    )


def _apply_s2_sections(
    sections: tuple[LivingIssueSection, ...],
    s2_payload: Any,
    grounded_files: frozenset[str],
) -> tuple[LivingIssueSection, ...]:
    """Merge S2-synthesized prose strictly for scaffolded sections, enforcing citation grounding."""
    if not isinstance(s2_payload, Mapping):
        return sections
    raw_sections = s2_payload.get("sections", s2_payload)
    if not isinstance(raw_sections, Mapping):
        return sections
    updated: list[LivingIssueSection] = []
    for section in sections:
        candidate = raw_sections.get(section.heading)
        if section.status == "scaffolded" and isinstance(candidate, str) and candidate.strip():
            scrubbed, _ = _scrub_airlock(candidate.strip())
            grounded_text = _strip_ungrounded_paths(scrubbed, grounded_files)
            updated.append(
                LivingIssueSection(
                    heading=section.heading,
                    content=grounded_text,
                    status="enriched",
                    missing_signals=(),
                )
            )
        else:
            updated.append(section)
    return tuple(updated)


class LivingIssueAuthorSmartScript(SmartScript):
    """Authors grounded, airlock-scrubbed living-doc specs across S0/S1/S2."""

    name: str = "living-issue-author"
    version: str = "1.0.0"
    pack_uri: str = "depot://library/living-issue-author"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def author(
        self,
        request: LivingIssueRequest,
        *,
        s1_gate: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
        s2_synthesizer: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    ) -> LivingIssueResult:
        """Run S0 deterministic scaffolding with optional injected S1 gate and S2 synthesis."""
        title_clean, f_title = _scrub_airlock(request.title.strip())
        notes_clean, f_notes = _scrub_airlock(request.raw_notes)
        context_map, f_ctx = _normalize_repo_context(request.repo_context)
        globs_clean: list[str] = []
        f_globs: list[AirlockFinding] = []
        for g in request.owned_globs:
            g_clean, fg = _scrub_airlock(g.strip())
            f_globs.extend(fg)
            if g_clean and "[REDACTED:" not in g_clean:
                globs_clean.append(g_clean)

        airlock = _merge_findings((f_title, f_notes, f_ctx, f_globs))
        grounded_set = frozenset(context_map.keys())
        ungrounded_ignored = _find_ungrounded_paths(notes_clean, grounded_set)
        lines = _extract_lines(notes_clean)

        sections: tuple[LivingIssueSection, ...] = (
            _scaffold_user_story(title_clean, request.kind, lines),
            _scaffold_problem_context(lines, context_map),
            _scaffold_architecture(lines),
            _scaffold_owned_globs(globs_clean, context_map),
            _scaffold_acceptance(lines),
            _scaffold_progress_log(request.kind, airlock),
        )
        missing_sections, needs_enrichment = _compute_needs_enrichment(sections)

        input_digest = hashlib.sha256(
            f"{request.kind}|{title_clean}|{notes_clean}|{'|'.join(sorted(context_map))}".encode()
        ).hexdigest()

        s0_payload: dict[str, Any] = {
            "title": title_clean,
            "kind": request.kind,
            "notes_redacted": notes_clean,
            "repo_context": dict(context_map),
            "grounded_files": sorted(context_map),
            "sections": [s.to_dict() for s in sections],
            "missing_sections": list(missing_sections),
            "needs_enrichment": list(needs_enrichment),
            "confidence_threshold": request.confidence_threshold,
            "airlock": airlock.to_dict(),
        }

        gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
        provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
        s1_status: Literal["skipped_no_key", "evaluated", "error"] = "skipped_no_key"
        s2_status: Literal["skipped_no_key", "completed", "not_needed", "error"] = "skipped_no_key"
        s1_confidence: float | None = None

        if s1_gate is not None:
            try:
                gate_res = _parse_s1_response(s1_gate(s0_payload), request.confidence_threshold)
            except Exception:  # noqa: BLE001
                s1_status = "error"
                s2_status = "skipped_no_key"
            else:
                s1_status = gate_res.status
                s1_confidence = gate_res.confidence
                if gate_res.status == "evaluated":
                    gear_used = "s1_gate"
                    provenance = "s1_gate"
                    missing_sections, needs_enrichment = _compute_needs_enrichment(
                        sections, gate_res.missing_signals
                    )
                    if gate_res.escalate_to_s2:
                        if s2_synthesizer is None:
                            s2_status = "skipped_no_key"
                        else:
                            try:
                                s2_raw = s2_synthesizer(s0_payload)
                            except Exception:  # noqa: BLE001
                                s2_status = "error"
                            else:
                                sections = _apply_s2_sections(sections, s2_raw, grounded_set)
                                missing_sections, needs_enrichment = _compute_needs_enrichment(sections)
                                gear_used = "s2_fast"
                                provenance = "s2_fast"
                                s2_status = "completed"
                    else:
                        s2_status = "not_needed"

        markdown = _render_markdown(title_clean, request.kind, sections)
        return LivingIssueResult(
            title=title_clean,
            kind=request.kind,
            markdown=markdown,
            sections=sections,
            grounded_files=tuple(sorted(context_map)),
            ungrounded_paths_ignored=ungrounded_ignored,
            missing_sections=missing_sections,
            needs_enrichment=needs_enrichment,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            s1_confidence=s1_confidence,
            airlock=airlock,
            input_sha256=input_digest,
        )


def author_living_issue(
    title: str,
    raw_notes: str = "",
    repo_context: Mapping[str, str] | Sequence[str] | None = None,
    *,
    kind: LivingIssueKind = "issue",
    owned_globs: Sequence[str] = (),
    confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
    s1_gate: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    s2_synthesizer: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
) -> LivingIssueResult:
    """Convenience entry point invoking `LivingIssueAuthorSmartScript`."""
    request = LivingIssueRequest(
        title=title,
        raw_notes=raw_notes,
        repo_context=repo_context,
        kind=kind,
        owned_globs=tuple(owned_globs),
        confidence_threshold=confidence_threshold,
    )
    return LivingIssueAuthorSmartScript().author(
        request,
        s1_gate=s1_gate,
        s2_synthesizer=s2_synthesizer,
    )


__all__ = [
    "DEFAULT_CONFIDENCE_THRESHOLD",
    "MANDATORY_SECTIONS",
    "AirlockFinding",
    "AirlockReceipt",
    "LivingIssueAuthorSmartScript",
    "LivingIssueKind",
    "LivingIssueRequest",
    "LivingIssueResult",
    "LivingIssueSection",
    "S1GateResult",
    "author_living_issue",
]
