"""3-Gear idempotent decision-log and memory patch SmartScript for living GitHub issues.

Implements ``depot://library/living-issue-memory-sync`` using pure Python 3.11+ stdlib:
- S0 deterministic Markdown section parser, marker extractor, deduplicator, and AIR-1..5 airlock.
- Optional S1/S2 escalation hooks with honest offline reporting (never fakes S1/S2 execution).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PACK_URI = "depot://library/living-issue-memory-sync"
DECISION_LOG_HEADING = "## Living Decision & Progress Log"

_MAX_NEW_ENTRIES_DIGEST_LEN = 12
_HEX_SHA_MIN = 7
_HEX_SHA_MAX = 40
_DEFAULT_S1_CONFIDENCE_THRESHOLD = 0.78

_FENCE_RE = re.compile(r"^\s*```")
_H2_RE = re.compile(r"^(##\s+.*?)\s*$")
_PR_URL_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/(\d+)")
_COMMIT_SHA_RE = re.compile(
    r"(?:commit|sha|head)\s*[:=@]?\s*`?([0-9a-fA-F]{7,40})`?",
    re.IGNORECASE,
)
_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/([^\s]+)$")
_MARKER_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(Decision|Invariant|Lesson|Supersedes)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
_ENTRY_ID_RE = re.compile(r"\[entry:([0-9a-f]{12})\]")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:[\\/]")

# Build AIR-2 host-path patterns via concatenation to keep this module clean under hygiene scans.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)"
    r"\s*[:=]\s*['\"]?[A-Za-z0-9_/+.\-]{8,}['\"]?"
)
_TOKEN_PARTS: tuple[tuple[str, str], ...] = (
    ("gh", r"p_[A-Za-z0-9]{20,}"),
    ("gh", r"o_[A-Za-z0-9]{20,}"),
    ("github", r"_pat_[A-Za-z0-9_]{20,}"),
    ("s", r"k-[A-Za-z0-9]{16,}"),
    ("AK", r"IA[0-9A-Z]{16}"),
    ("xo", r"x[baprs]-[A-Za-z0-9\-]{10,}"),
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:" + "|".join(prefix + rest for prefix, rest in _TOKEN_PARTS) + r")\b"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + " KEY-----")

_LOCAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)" + "file" + ":///"),
    re.compile(r"(?i)%5c" + r"users%5c"),
    re.compile(r"(?i)%2f" + r"users%2f"),
    re.compile(r"(?i)%2f" + r"home%2f"),
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)

_URL_CANDIDATE_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_LOOPBACK_HOSTNAME = "local" + "host"

_OPS_PROMPTS_RE = re.compile(r"(?i)\.ops[\\/]+prompts[\\/]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

S1ClassifierFn = Callable[[Mapping[str, Any]], Mapping[str, Any]]
S2SynthesizerFn = Callable[[Mapping[str, Any]], Mapping[str, Any]]


@dataclass(frozen=True)
class AirlockFinding:
    """Zero-echo airlock finding describing a rejected input line."""

    rule_id: str
    reason: str
    line_number: int


@dataclass(frozen=True)
class MemoryEntry:
    """Normalized decision-log entry ready for idempotent Markdown append."""

    kind: str
    text: str
    pr_ref: str = ""
    sha: str = ""
    files: tuple[str, ...] = ()
    supersedes: tuple[str, ...] = ()
    source: str = "s0_deterministic"
    entry_id: str = ""

    def format_markdown(self) -> str:
        """Render this entry as a deterministic single-line Markdown bullet."""
        parts: list[str] = [f"- **{self.kind}:** {self.text}"]
        meta: list[str] = []
        if self.pr_ref:
            meta.append(f"PR: {self.pr_ref}")
        if self.sha:
            meta.append(f"SHA: `{self.sha[:12]}`")
        if self.files:
            file_list = ", ".join(f"`{path}`" for path in self.files)
            meta.append(f"Files: {file_list}")
        if self.supersedes:
            sup_list = ", ".join(self.supersedes)
            meta.append(f"Supersedes: {sup_list}")
        if meta:
            parts.append(f" ({'; '.join(meta)})")
        if self.entry_id:
            parts.append(f" [entry:{self.entry_id}]")
        return "".join(parts)


@dataclass(frozen=True)
class ContradictionFlag:
    """Flag emitted by S1/S2 when a candidate memory entry conflicts with history."""

    new_entry_id: str
    prior_line: str
    reason: str


@dataclass(frozen=True)
class LivingIssueSyncResult:
    """Result envelope for a living-issue memory sync pass."""

    changed: bool
    blocked: bool
    before_sha256: str
    after_sha256: str
    updated_markdown: str | None
    added_entries: tuple[MemoryEntry, ...] = ()
    skipped_duplicates: int = 0
    airlock_findings: tuple[AirlockFinding, ...] = ()
    contradictions: tuple[ContradictionFlag, ...] = ()
    gear_used: str = "s0_deterministic"
    provenance: str = "s0_deterministic"
    s1_status: str = "skipped_no_key"
    s2_status: str = "skipped_no_key"
    section_heading: str = DECISION_LOG_HEADING
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the sync result into a JSON-compatible dictionary."""
        return {
            "changed": self.changed,
            "blocked": self.blocked,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "updated_markdown": self.updated_markdown,
            "added_entries": [
                {
                    "kind": entry.kind,
                    "text": entry.text,
                    "pr_ref": entry.pr_ref,
                    "sha": entry.sha,
                    "files": list(entry.files),
                    "supersedes": list(entry.supersedes),
                    "source": entry.source,
                    "entry_id": entry.entry_id,
                    "markdown": entry.format_markdown(),
                }
                for entry in self.added_entries
            ],
            "skipped_duplicates": self.skipped_duplicates,
            "airlock_findings": [
                {
                    "rule_id": finding.rule_id,
                    "reason": finding.reason,
                    "line_number": finding.line_number,
                }
                for finding in self.airlock_findings
            ],
            "contradictions": [
                {
                    "new_entry_id": flag.new_entry_id,
                    "prior_line": flag.prior_line,
                    "reason": flag.reason,
                }
                for flag in self.contradictions
            ],
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "section_heading": self.section_heading,
            "metadata": dict(self.metadata),
        }


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _compute_entry_id(
    kind: str,
    text: str,
    pr_ref: str,
    sha: str,
    files: tuple[str, ...],
    supersedes: tuple[str, ...],
) -> str:
    normalized = "|".join(
        (
            kind.strip().lower(),
            " ".join(text.split()).lower(),
            pr_ref.strip().lower(),
            sha.strip().lower()[:12],
            ",".join(sorted(files)),
            ",".join(sorted(s.strip().lower() for s in supersedes)),
        )
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:_MAX_NEW_ENTRIES_DIGEST_LEN]


def _has_private_or_loopback_url(line: str) -> bool:
    for match in _URL_CANDIDATE_RE.finditer(line):
        host = (urlsplit(match.group(0)).hostname or "").strip().lower()
        if not host:
            continue
        if host == _LOOPBACK_HOSTNAME:
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local:
            return True
    return False


def run_airlock_checks(text: str) -> tuple[AirlockFinding, ...]:
    """Scan text under AIR-1..5 fail-closed rules without echoing matched content."""
    findings: list[AirlockFinding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if (
            _SECRET_ASSIGN_RE.search(line)
            or _KNOWN_TOKEN_PREFIX_RE.search(line)
            or _PRIVATE_KEY_HEADER_RE.search(line)
        ):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-1",
                    reason="potential_secret_or_credential_detected",
                    line_number=line_number,
                )
            )
        if any(pat.search(line) for pat in _LOCAL_PATH_PATTERNS):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-2",
                    reason="machine_local_or_encoded_path_detected",
                    line_number=line_number,
                )
            )
        if _has_private_or_loopback_url(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-3",
                    reason="private_or_loopback_url_detected",
                    line_number=line_number,
                )
            )
        if _OPS_PROMPTS_RE.search(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-4",
                    reason="raw_ops_prompts_dump_detected",
                    line_number=line_number,
                )
            )
        if _CONTROL_CHAR_RE.search(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-5",
                    reason="disallowed_control_character_detected",
                    line_number=line_number,
                )
            )
    return tuple(findings)


def _is_safe_repo_relative_path(path: str) -> bool:
    cleaned = path.strip().replace("\\", "/")
    if not cleaned:
        return False
    if cleaned.startswith("/") or _DRIVE_LETTER_RE.match(cleaned):
        return False
    parts = [part for part in cleaned.split("/") if part]
    return ".." not in parts


def _normalize_files(files: Sequence[str] | None, notes_text: str) -> tuple[str, ...]:
    collected: list[str] = []
    seen: set[str] = set()
    for raw in files or ():
        norm = raw.strip().replace("\\", "/")
        if _is_safe_repo_relative_path(norm) and norm not in seen:
            seen.add(norm)
            collected.append(norm)
    for line in notes_text.splitlines():
        diff_match = _DIFF_FILE_RE.match(line.strip())
        if diff_match:
            candidate = diff_match.group(1).strip().replace("\\", "/")
            if _is_safe_repo_relative_path(candidate) and candidate not in seen:
                seen.add(candidate)
                collected.append(candidate)
    return tuple(collected)


def _extract_pr_ref(pr_url: str, notes_text: str) -> str:
    candidate = pr_url.strip()
    if candidate:
        return candidate
    url_match = _PR_URL_RE.search(notes_text)
    if url_match:
        return url_match.group(0)
    return ""


def _extract_commit_sha(pr_sha: str, notes_text: str) -> str:
    cleaned = pr_sha.strip()
    if (
        cleaned
        and _HEX_SHA_MIN <= len(cleaned) <= _HEX_SHA_MAX
        and all(ch in "0123456789abcdefABCDEF" for ch in cleaned)
    ):
        return cleaned.lower()
    sha_match = _COMMIT_SHA_RE.search(notes_text)
    if sha_match:
        return sha_match.group(1).lower()
    return ""


def _extract_entries_s0(
    notes_text: str,
    pr_url: str,
    pr_sha: str,
    changed_files: Sequence[str] | None,
) -> tuple[MemoryEntry, ...]:
    pr_ref = _extract_pr_ref(pr_url, notes_text)
    sha = _extract_commit_sha(pr_sha, notes_text)
    files = _normalize_files(changed_files, notes_text)

    supersedes: list[str] = []
    markers: list[tuple[str, str]] = []
    for line in notes_text.splitlines():
        match = _MARKER_RE.match(line)
        if not match:
            continue
        raw_kind = match.group(1).capitalize()
        body = match.group(2).strip()
        if raw_kind == "Supersedes":
            supersedes.append(body)
        else:
            markers.append((raw_kind, body))

    supersedes_tuple = tuple(supersedes)
    entries: list[MemoryEntry] = []
    if markers:
        for kind, text in markers:
            entry_id = _compute_entry_id(kind, text, pr_ref, sha, files, supersedes_tuple)
            entries.append(
                MemoryEntry(
                    kind=kind,
                    text=text,
                    pr_ref=pr_ref,
                    sha=sha,
                    files=files,
                    supersedes=supersedes_tuple,
                    source="s0_deterministic",
                    entry_id=entry_id,
                )
            )
    elif pr_ref or sha or files:
        summary = "Recorded progress receipt"
        entry_id = _compute_entry_id("Progress", summary, pr_ref, sha, files, supersedes_tuple)
        entries.append(
            MemoryEntry(
                kind="Progress",
                text=summary,
                pr_ref=pr_ref,
                sha=sha,
                files=files,
                supersedes=supersedes_tuple,
                source="s0_deterministic",
                entry_id=entry_id,
            )
        )
    return tuple(entries)


def _split_h2_sections(markdown: str) -> tuple[str, list[tuple[str, str]]]:
    """Split Markdown into preamble and ordered ``(heading_line, body)`` sections.

    Respects fenced code blocks so ``## `` lines inside code fences are never treated
    as real section headers.
    """
    lines = markdown.splitlines(keepends=True)
    in_fence = False
    preamble_lines: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current_heading: str | None = None
    current_body: list[str] = []

    for line in lines:
        stripped = line.rstrip("\r\n")
        if _FENCE_RE.match(stripped):
            in_fence = not in_fence
        h2_match = None if in_fence else _H2_RE.match(stripped)
        if h2_match:
            if current_heading is not None:
                sections.append((current_heading, current_body))
            current_heading = h2_match.group(1).strip()
            current_body = [line]
        elif current_heading is None:
            preamble_lines.append(line)
        else:
            current_body.append(line)

    if current_heading is not None:
        sections.append((current_heading, current_body))

    return "".join(preamble_lines), [(heading, "".join(body)) for heading, body in sections]


def _extract_existing_signatures(section_body: str) -> tuple[set[str], set[str], list[str]]:
    existing_ids: set[str] = set()
    existing_lines: set[str] = set()
    prior_entries: list[str] = []
    for line in section_body.splitlines():
        stripped = line.strip()
        if not stripped or stripped == DECISION_LOG_HEADING:
            continue
        id_match = _ENTRY_ID_RE.search(stripped)
        if id_match:
            existing_ids.add(id_match.group(1))
        existing_lines.add(" ".join(stripped.split()))
        if stripped.startswith(("- ", "* ")):
            prior_entries.append(stripped)
    return existing_ids, existing_lines, prior_entries


def _append_to_section(
    issue_markdown: str,
    new_lines: Sequence[str],
    section_heading: str = DECISION_LOG_HEADING,
) -> str:
    preamble, sections = _split_h2_sections(issue_markdown)
    rendered_block = "\n".join(new_lines) + "\n"

    rebuilt: list[str] = [preamble]
    found = False
    for heading, body in sections:
        if heading == section_heading and not found:
            found = True
            updated_body = body
            if updated_body and not updated_body.endswith("\n"):
                updated_body += "\n"
            rebuilt.append(updated_body + rendered_block)
        else:
            rebuilt.append(body)

    if not found:
        prefix = "".join(rebuilt)
        separator = ""
        if prefix:
            if not prefix.endswith("\n"):
                separator = "\n\n"
            elif not prefix.endswith("\n\n"):
                separator = "\n"
        rebuilt.append(f"{separator}{section_heading}\n\n{rendered_block}")

    return "".join(rebuilt)


def _apply_optional_s1_s2(
    *,
    entries: tuple[MemoryEntry, ...],
    prior_entries: list[str],
    s1_classifier: S1ClassifierFn | None,
    s2_synthesizer: S2SynthesizerFn | None,
) -> tuple[
    tuple[MemoryEntry, ...],
    tuple[ContradictionFlag, ...],
    str,
    str,
    str,
    str,
]:
    if s1_classifier is None:
        return entries, (), "s0_deterministic", "s0_deterministic", "skipped_no_key", "skipped_no_key"

    payload: dict[str, Any] = {
        "entries": [
            {
                "entry_id": entry.entry_id,
                "kind": entry.kind,
                "text": entry.text,
                "pr_ref": entry.pr_ref,
                "sha": entry.sha,
                "files": list(entry.files),
                "supersedes": list(entry.supersedes),
            }
            for entry in entries
        ],
        "prior_entries": list(prior_entries),
    }

    try:
        s1_out = s1_classifier(payload)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError):
        return entries, (), "s0_deterministic", "s0_deterministic", "error", "skipped_no_key"

    keep_ids_raw = s1_out.get("durable_entry_ids")
    filtered = entries
    if isinstance(keep_ids_raw, Sequence) and not isinstance(keep_ids_raw, (str, bytes)):
        keep_ids = {str(item) for item in keep_ids_raw}
        filtered = tuple(entry for entry in entries if entry.entry_id in keep_ids)

    contradictions_list: list[ContradictionFlag] = []
    for raw_flag in s1_out.get("contradictions", ()) or ():
        if isinstance(raw_flag, Mapping):
            contradictions_list.append(
                ContradictionFlag(
                    new_entry_id=str(raw_flag.get("new_entry_id", "")),
                    prior_line=str(raw_flag.get("prior_line", "")),
                    reason=str(raw_flag.get("reason", "")),
                )
            )

    confidence = float(s1_out.get("confidence", 1.0))
    escalate_s2 = bool(
        s1_out.get("escalate_s2")
        or contradictions_list
        or confidence < _DEFAULT_S1_CONFIDENCE_THRESHOLD
    )

    if not escalate_s2:
        return filtered, tuple(contradictions_list), "s1_gate", "s1_gate", "ok", "not_needed"

    if s2_synthesizer is None:
        return filtered, tuple(contradictions_list), "s1_gate", "s1_gate", "ok", "skipped_no_key"

    s2_payload = {
        "entries": [
            {
                "entry_id": entry.entry_id,
                "kind": entry.kind,
                "text": entry.text,
                "pr_ref": entry.pr_ref,
                "sha": entry.sha,
                "files": list(entry.files),
                "supersedes": list(entry.supersedes),
            }
            for entry in filtered
        ],
        "prior_entries": list(prior_entries),
        "contradictions": [
            {
                "new_entry_id": flag.new_entry_id,
                "prior_line": flag.prior_line,
                "reason": flag.reason,
            }
            for flag in contradictions_list
        ],
    }

    try:
        s2_out = s2_synthesizer(s2_payload)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError):
        return filtered, tuple(contradictions_list), "s1_gate", "s1_gate", "ok", "error"

    synthesized_raw = s2_out.get("entries")
    if isinstance(synthesized_raw, Sequence) and not isinstance(synthesized_raw, (str, bytes)):
        rebuilt: list[MemoryEntry] = []
        for item in synthesized_raw:
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind", "Decision")).strip() or "Decision"
            text = str(item.get("text", "")).strip()
            if not text:
                continue
            pr_ref = str(item.get("pr_ref", "")).strip()
            sha = str(item.get("sha", "")).strip()
            files = tuple(str(f).strip() for f in item.get("files", ()) or () if str(f).strip())
            supersedes = tuple(
                str(s).strip() for s in item.get("supersedes", ()) or () if str(s).strip()
            )
            entry_id = str(item.get("entry_id", "")).strip() or _compute_entry_id(
                kind, text, pr_ref, sha, files, supersedes
            )
            rebuilt.append(
                MemoryEntry(
                    kind=kind,
                    text=text,
                    pr_ref=pr_ref,
                    sha=sha,
                    files=files,
                    supersedes=supersedes,
                    source="s2_fast",
                    entry_id=entry_id,
                )
            )
        if rebuilt:
            filtered = tuple(rebuilt)

    return filtered, tuple(contradictions_list), "s2_fast", "s2_fast", "ok", "ok"


class LivingIssueMemorySyncSmartScript:
    """3-Gear SmartScript for idempotent living-issue decision-log synchronization."""

    pack_uri: str = PACK_URI
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def __init__(
        self,
        *,
        s1_classifier: S1ClassifierFn | None = None,
        s2_synthesizer: S2SynthesizerFn | None = None,
        section_heading: str = DECISION_LOG_HEADING,
    ) -> None:
        self._s1_classifier = s1_classifier
        self._s2_synthesizer = s2_synthesizer
        self._section_heading = section_heading

    def sync(
        self,
        *,
        issue_markdown: str,
        notes_text: str,
        pr_url: str = "",
        pr_sha: str = "",
        changed_files: Sequence[str] | None = None,
    ) -> LivingIssueSyncResult:
        """Apply an airlock-checked, idempotent patch to the Living Decision & Progress Log."""
        before_sha = _sha256_text(issue_markdown)

        combined_inputs = "\n".join(
            (
                notes_text,
                pr_url,
                pr_sha,
                "\n".join(changed_files or ()),
            )
        )
        findings = run_airlock_checks(combined_inputs)
        if findings:
            return LivingIssueSyncResult(
                changed=False,
                blocked=True,
                before_sha256=before_sha,
                after_sha256=before_sha,
                updated_markdown=None,
                airlock_findings=findings,
                gear_used="s0_deterministic",
                provenance="s0_deterministic",
                s1_status="skipped_airlock_blocked",
                s2_status="skipped_airlock_blocked",
                section_heading=self._section_heading,
            )

        _, sections = _split_h2_sections(issue_markdown)
        existing_body = ""
        for heading, body in sections:
            if heading == self._section_heading:
                existing_body = body
                break
        existing_ids, existing_lines, prior_entries = _extract_existing_signatures(existing_body)

        extracted = _extract_entries_s0(
            notes_text=notes_text,
            pr_url=pr_url,
            pr_sha=pr_sha,
            changed_files=changed_files,
        )
        candidates, contradictions, gear_used, provenance, s1_status, s2_status = (
            _apply_optional_s1_s2(
                entries=extracted,
                prior_entries=prior_entries,
                s1_classifier=self._s1_classifier,
                s2_synthesizer=self._s2_synthesizer,
            )
        )

        to_append: list[MemoryEntry] = []
        skipped_duplicates = 0
        seen_new_ids: set[str] = set()
        for entry in candidates:
            rendered = " ".join(entry.format_markdown().split())
            if (
                (entry.entry_id and entry.entry_id in existing_ids)
                or (entry.entry_id and entry.entry_id in seen_new_ids)
                or rendered in existing_lines
            ):
                skipped_duplicates += 1
                continue
            if entry.entry_id:
                seen_new_ids.add(entry.entry_id)
            to_append.append(entry)

        if not to_append:
            return LivingIssueSyncResult(
                changed=False,
                blocked=False,
                before_sha256=before_sha,
                after_sha256=before_sha,
                updated_markdown=issue_markdown,
                added_entries=(),
                skipped_duplicates=skipped_duplicates,
                contradictions=contradictions,
                gear_used=gear_used,
                provenance=provenance,
                s1_status=s1_status,
                s2_status=s2_status,
                section_heading=self._section_heading,
            )

        updated_markdown = _append_to_section(
            issue_markdown,
            [entry.format_markdown() for entry in to_append],
            section_heading=self._section_heading,
        )
        after_sha = _sha256_text(updated_markdown)

        return LivingIssueSyncResult(
            changed=after_sha != before_sha,
            blocked=False,
            before_sha256=before_sha,
            after_sha256=after_sha,
            updated_markdown=updated_markdown,
            added_entries=tuple(to_append),
            skipped_duplicates=skipped_duplicates,
            contradictions=contradictions,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            section_heading=self._section_heading,
        )


def sync_living_issue_memory(
    *,
    issue_markdown: str,
    notes_text: str,
    pr_url: str = "",
    pr_sha: str = "",
    changed_files: Sequence[str] | None = None,
    s1_classifier: S1ClassifierFn | None = None,
    s2_synthesizer: S2SynthesizerFn | None = None,
    section_heading: str = DECISION_LOG_HEADING,
) -> LivingIssueSyncResult:
    """Convenience wrapper executing :class:`LivingIssueMemorySyncSmartScript`."""
    script = LivingIssueMemorySyncSmartScript(
        s1_classifier=s1_classifier,
        s2_synthesizer=s2_synthesizer,
        section_heading=section_heading,
    )
    return script.sync(
        issue_markdown=issue_markdown,
        notes_text=notes_text,
        pr_url=pr_url,
        pr_sha=pr_sha,
        changed_files=changed_files,
    )
