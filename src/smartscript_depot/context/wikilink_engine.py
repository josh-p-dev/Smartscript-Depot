"""Safe Auto-Wikilink Synthesis Engine for Obsidian vaults.

Pure Python 3.11+ stdlib implementation with deterministic protected-span
parsing, diff previews, fail-closed airlock verification, atomic file writes,
SHA-256 signed receipts, and lossless rollback.
"""

from __future__ import annotations

import bisect
import difflib
import hashlib
import hmac
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    canonical_json_bytes,
    check_airlock,
)

if TYPE_CHECKING:
    from smartscript_depot.context.knowledge_graph import GraphNode, VaultKnowledgeGraph

__all__ = [
    "SCHEMA_VERSION",
    "WikilinkProposal",
    "WikilinkDiffPreview",
    "RollbackEntry",
    "WikilinkApplyReceiptV1",
    "find_protected_spans",
    "AutoWikilinkEngine",
]

SCHEMA_VERSION = "wikilink_apply_receipt.v1"

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_WIKILINK_RE = re.compile(r"!?\[\[[^\[\]\r\n]+\]\]")
_MD_INLINE_LINK_RE = re.compile(r"!?\[[^\]\r\n]*\]\([^)\r\n]*\)")
_MD_REF_LINK_RE = re.compile(r"!?\[[^\]\r\n]*\]\[[^\]\r\n]*\]")
_MD_REF_DEF_RE = re.compile(r"^[ ]{0,3}\[[^\]]+\]:[ \t]*\S+.*$", re.MULTILINE)
_BARE_URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>()]+|mailto:[^\s<>()]+")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}[ \t]+.*$", re.MULTILINE)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".wikilink-",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


@dataclass(frozen=True)
class WikilinkProposal:
    """Proposed wikilink replacement inside a single vault note."""

    source_note_id: str
    source_rel_path: str
    target_note_id: str
    target_title: str
    matched_text: str
    replacement: str
    line_number: int
    start_offset: int
    end_offset: int
    confidence: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_note_id": self.source_note_id,
            "source_rel_path": self.source_rel_path,
            "target_note_id": self.target_note_id,
            "target_title": self.target_title,
            "matched_text": self.matched_text,
            "replacement": self.replacement,
            "line_number": self.line_number,
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "confidence": self.confidence,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class WikilinkDiffPreview:
    """Unified diff preview for all proposals targeting a single note."""

    source_note_id: str
    source_rel_path: str
    proposals: tuple[WikilinkProposal, ...]
    unified_diff: str
    original_sha256: str
    proposed_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_note_id": self.source_note_id,
            "source_rel_path": self.source_rel_path,
            "proposals": [p.to_dict() for p in self.proposals],
            "unified_diff": self.unified_diff,
            "original_sha256": self.original_sha256,
            "proposed_sha256": self.proposed_sha256,
        }


@dataclass(frozen=True)
class RollbackEntry:
    """In-memory rollback record for a modified vault note."""

    rel_path: str
    original_sha256: str
    new_sha256: str
    original_content: str

    def to_metadata_dict(self) -> dict[str, str]:
        return {
            "rel_path": self.rel_path,
            "original_sha256": self.original_sha256,
            "new_sha256": self.new_sha256,
        }


@dataclass(frozen=True)
class WikilinkApplyReceiptV1:
    """Deterministic, SHA-256 signed receipt for wikilink apply/dry-run."""

    schema_version: str = SCHEMA_VERSION
    dry_run: bool = True
    applied_files: tuple[str, ...] = ()
    skipped_files: tuple[str, ...] = ()
    proposals_count: int = 0
    previews: tuple[WikilinkDiffPreview, ...] = ()
    rollback_entries: tuple[RollbackEntry, ...] = ()
    airlock_verified: bool = True
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            payload = self.to_dict()
            payload.pop("sha256_digest", None)
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            object.__setattr__(self, "sha256_digest", digest)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "dry_run": self.dry_run,
            "applied_files": list(self.applied_files),
            "skipped_files": list(self.skipped_files),
            "proposals_count": self.proposals_count,
            "previews": [p.to_dict() for p in self.previews],
            "rollback_entries": [entry.to_metadata_dict() for entry in self.rollback_entries],
            "airlock_verified": self.airlock_verified,
            "sha256_digest": self.sha256_digest,
        }

    def verify_digest(self) -> bool:
        if not isinstance(self.sha256_digest, str) or not self.sha256_digest:
            return False
        payload = self.to_dict()
        payload.pop("sha256_digest", None)
        expected = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        return hmac.compare_digest(self.sha256_digest, expected)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted((s, e) for s, e in spans if e > s)
    if not ordered:
        return []
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _find_frontmatter_span(text: str) -> tuple[int, int] | None:
    pos = 1 if text.startswith("\ufeff") else 0
    lines = text[pos:].splitlines(keepends=True)
    if not lines:
        return None
    first_stripped = lines[0].rstrip("\r\n")
    if first_stripped.strip(" \t") != "---":
        return None
    offset = pos + len(lines[0])
    for line in lines[1:]:
        stripped = line.rstrip("\r\n").strip(" \t")
        offset += len(line)
        if stripped in ("---", "..."):
            return (0, offset)
    return None


def _find_fenced_code_spans(text: str, start_offset: int = 0) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    offset = start_offset
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_start = 0

    for line in text[start_offset:].splitlines(keepends=True):
        line_len = len(line)
        stripped_nl = line.rstrip("\r\n")
        if not in_fence:
            match = _FENCE_OPEN_RE.match(stripped_nl)
            if match:
                marker = match.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                # Backtick info strings cannot contain backticks in CommonMark.
                rest = stripped_nl[match.end() :]
                if fence_char == "`" and "`" in rest:
                    offset += line_len
                    continue
                in_fence = True
                fence_start = offset
        else:
            close_match = re.match(
                rf"^[ ]{{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$",
                stripped_nl,
            )
            if close_match:
                spans.append((fence_start, offset + line_len))
                in_fence = False
        offset += line_len

    if in_fence:
        spans.append((fence_start, len(text)))
    return spans


def _find_inline_code_spans(
    text: str,
    excluded: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    # Build editable segments outside excluded (frontmatter + fenced code)
    segments: list[tuple[int, int]] = []
    cursor = 0
    for ex_start, ex_end in excluded:
        if ex_start > cursor:
            segments.append((cursor, ex_start))
        cursor = max(cursor, ex_end)
    if cursor < len(text):
        segments.append((cursor, len(text)))

    for seg_start, seg_end in segments:
        i = seg_start
        while i < seg_end:
            if text[i] != "`":
                i += 1
                continue
            j = i
            while j < seg_end and text[j] == "`":
                j += 1
            tick_len = j - i
            # Search for matching run of exact length tick_len
            k = j
            found_end = -1
            while k < seg_end:
                if text[k] == "`":
                    m = k
                    while m < seg_end and text[m] == "`":
                        m += 1
                    if m - k == tick_len:
                        found_end = m
                        break
                    k = m
                else:
                    k += 1
            if found_end != -1:
                spans.append((i, found_end))
                i = found_end
            else:
                i = j
    return spans


def find_protected_spans(
    markdown_text: str,
    *,
    skip_headings: bool = True,
) -> list[tuple[int, int]]:
    """Return sorted, merged non-editable character intervals in Markdown."""
    if not markdown_text:
        return []

    spans: list[tuple[int, int]] = []

    # 1. YAML frontmatter
    fm_span = _find_frontmatter_span(markdown_text)
    body_start = 0
    if fm_span is not None:
        spans.append(fm_span)
        body_start = fm_span[1]

    # 2. Fenced code blocks
    fenced = _find_fenced_code_spans(markdown_text, start_offset=body_start)
    spans.extend(fenced)

    # 3. Inline code spans (outside frontmatter and fenced blocks)
    excluded = _merge_spans(spans)
    spans.extend(_find_inline_code_spans(markdown_text, excluded))

    # 4. Existing wikilinks (including embeds)
    for match in _WIKILINK_RE.finditer(markdown_text):
        spans.append((match.start(), match.end()))

    # 5. Markdown links, images, and reference definitions
    for pattern in (_MD_INLINE_LINK_RE, _MD_REF_LINK_RE, _MD_REF_DEF_RE):
        for match in pattern.finditer(markdown_text):
            spans.append((match.start(), match.end()))

    # 6. Bare URLs
    for match in _BARE_URL_RE.finditer(markdown_text):
        spans.append((match.start(), match.end()))

    # 7. HTML tags
    for match in _HTML_TAG_RE.finditer(markdown_text):
        spans.append((match.start(), match.end()))

    # 8. ATX headings
    if skip_headings:
        for match in _ATX_HEADING_RE.finditer(markdown_text):
            spans.append((match.start(), match.end()))

    return _merge_spans(spans)


def _overlaps_any(
    start: int,
    end: int,
    spans: list[tuple[int, int]],
    span_starts: list[int],
) -> bool:
    if not spans:
        return False
    idx = bisect.bisect_right(span_starts, start)
    if idx > 0 and spans[idx - 1][1] > start:
        return True
    if idx < len(spans) and spans[idx][0] < end:
        return True
    return False


class AutoWikilinkEngine:
    """Safe, deterministic auto-wikilink proposal, preview, apply, and rollback."""

    def __init__(
        self,
        graph: VaultKnowledgeGraph | Any,
        *,
        min_term_len: int = 3,
        max_links_per_target_per_note: int = 1,
        case_sensitive: bool = False,
        skip_headings: bool = True,
    ) -> None:
        self.graph = graph
        self.min_term_len = max(1, int(min_term_len))
        self.max_links_per_target_per_note = max(1, int(max_links_per_target_per_note))
        self.case_sensitive = bool(case_sensitive)
        self.skip_headings = bool(skip_headings)

    def _normalize_term(self, term: str) -> str:
        cleaned = term.strip()
        return cleaned if self.case_sensitive else cleaned.casefold()

    def _ensure_indexed(self) -> None:
        if not self.graph.nodes:
            self.graph.index(incremental=True)

    def _build_candidate_index(
        self,
    ) -> tuple[dict[str, tuple[str, str, str, float, str]], list[str]]:
        """Build unambiguous term -> (note_id, title, target_ref, confidence, reason)."""
        nodes: dict[str, GraphNode | Any] = self.graph.nodes

        # Determine which titles are unambiguous across the vault (case-insensitive)
        title_counts: dict[str, int] = {}
        for node in nodes.values():
            norm_title = str(node.title).strip().casefold()
            if norm_title:
                title_counts[norm_title] = title_counts.get(norm_title, 0) + 1

        # Collect per-note candidate terms keeping highest confidence per normalized term
        per_note_terms: dict[str, dict[str, tuple[str, float, str]]] = {}
        for node_id, node in nodes.items():
            best_for_node: dict[str, tuple[str, float, str]] = {}

            raw_candidates: list[tuple[str, float, str]] = []
            if node.title:
                raw_candidates.append((str(node.title), 0.95, "exact title match"))
            for alias in getattr(node, "aliases", ()) or ():
                if alias:
                    raw_candidates.append((str(alias), 0.90, "alias match"))
            rel_stem = Path(str(node.rel_path)).stem
            if rel_stem:
                raw_candidates.append((rel_stem, 0.85, "note stem match"))
            id_stem = Path(str(node_id)).name
            if id_stem and id_stem != rel_stem:
                raw_candidates.append((id_stem, 0.85, "note stem match"))

            for raw_term, conf, reason in raw_candidates:
                cleaned = raw_term.strip()
                if len(cleaned) < self.min_term_len:
                    continue
                key = self._normalize_term(cleaned)
                existing = best_for_node.get(key)
                if existing is None or conf > existing[1]:
                    best_for_node[key] = (cleaned, conf, reason)

            per_note_terms[node_id] = best_for_node

        # Track owners per normalized key to drop ambiguous terms across distinct notes
        term_owners: dict[str, list[tuple[str, str, float, str]]] = {}
        for node_id, terms_map in per_note_terms.items():
            for key, (raw_term, conf, reason) in terms_map.items():
                term_owners.setdefault(key, []).append((node_id, raw_term, conf, reason))

        unambiguous: dict[str, tuple[str, str, str, float, str]] = {}
        raw_terms: list[str] = []
        for key, owners in term_owners.items():
            if len(owners) != 1:
                continue
            node_id, raw_term, conf, reason = owners[0]
            node = nodes[node_id]
            title_str = str(node.title).strip()
            norm_title = title_str.casefold()
            target_ref = (
                title_str
                if title_str and title_counts.get(norm_title, 0) == 1
                else str(node.note_id)
            )
            unambiguous[key] = (str(node.note_id), title_str, target_ref, conf, reason)
            raw_terms.append(raw_term)

        # Longest terms first for deterministic greedy matching
        raw_terms.sort(key=lambda t: (-len(t), t))
        return unambiguous, raw_terms

    def _select_nodes(self, note_ids: Sequence[str] | None) -> list[Any]:
        if note_ids is None:
            return sorted(self.graph.nodes.values(), key=lambda n: str(n.rel_path))
        selected: list[Any] = []
        seen: set[str] = set()
        for nid in note_ids:
            if nid in seen:
                continue
            node = self.graph.get_node(nid)
            if node is not None:
                selected.append(node)
                seen.add(nid)
        selected.sort(key=lambda n: str(n.rel_path))
        return selected

    def propose(
        self,
        *,
        note_ids: Sequence[str] | None = None,
        min_confidence: float = 0.7,
    ) -> list[WikilinkProposal]:
        """Scan vault notes and return deterministic wikilink proposals."""
        self._ensure_indexed()
        candidates, raw_terms = self._build_candidate_index()
        if not raw_terms:
            return []

        flags = 0 if self.case_sensitive else re.IGNORECASE
        pattern = re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            + "|".join(re.escape(term) for term in raw_terms)
            + r")(?![A-Za-z0-9_])",
            flags,
        )

        vault_root = Path(self.graph.vault_root)
        proposals: list[WikilinkProposal] = []

        for node in self._select_nodes(note_ids):
            note_path = vault_root / str(node.rel_path)
            if not note_path.is_file():
                continue
            text = note_path.read_bytes().decode("utf-8")
            protected = find_protected_spans(text, skip_headings=self.skip_headings)
            protected_starts = [s for s, _ in protected]

            outgoing = set(getattr(node, "outgoing_note_ids", ()) or ())
            target_counts: dict[str, int] = {}
            accepted_spans: list[tuple[int, int]] = []

            for match in pattern.finditer(text):
                start, end = match.start(), match.end()
                if _overlaps_any(start, end, protected, protected_starts):
                    continue
                if any(not (end <= a_start or start >= a_end) for a_start, a_end in accepted_spans):
                    continue

                matched_text = match.group(0)
                key = self._normalize_term(matched_text)
                entry = candidates.get(key)
                if entry is None:
                    continue
                target_note_id, target_title, target_ref, confidence, reason = entry

                if target_note_id == node.note_id:
                    continue
                if target_note_id in outgoing:
                    continue
                if confidence < min_confidence:
                    continue
                if target_counts.get(target_note_id, 0) >= self.max_links_per_target_per_note:
                    continue

                replacement = (
                    f"[[{target_ref}]]"
                    if matched_text.lower() == target_ref.lower()
                    else f"[[{target_ref}|{matched_text}]]"
                )
                line_number = text.count("\n", 0, start) + 1

                proposals.append(
                    WikilinkProposal(
                        source_note_id=str(node.note_id),
                        source_rel_path=str(node.rel_path),
                        target_note_id=target_note_id,
                        target_title=target_title,
                        matched_text=matched_text,
                        replacement=replacement,
                        line_number=line_number,
                        start_offset=start,
                        end_offset=end,
                        confidence=confidence,
                        reason=reason,
                    )
                )
                accepted_spans.append((start, end))
                target_counts[target_note_id] = target_counts.get(target_note_id, 0) + 1

        proposals.sort(key=lambda p: (p.source_rel_path, p.start_offset))
        return proposals

    def _compute_previews_with_texts(
        self,
        proposals: Sequence[WikilinkProposal],
    ) -> list[tuple[WikilinkDiffPreview, Path, str, str]]:
        vault_root = Path(self.graph.vault_root)
        grouped: dict[str, list[WikilinkProposal]] = {}
        for proposal in proposals:
            grouped.setdefault(proposal.source_rel_path, []).append(proposal)

        results: list[tuple[WikilinkDiffPreview, Path, str, str]] = []
        for rel_path in sorted(grouped):
            file_proposals = sorted(grouped[rel_path], key=lambda p: p.start_offset)
            note_path = vault_root / rel_path
            original_text = note_path.read_bytes().decode("utf-8")

            proposed_text = original_text
            for prop in sorted(file_proposals, key=lambda p: p.start_offset, reverse=True):
                proposed_text = (
                    proposed_text[: prop.start_offset]
                    + prop.replacement
                    + proposed_text[prop.end_offset :]
                )

            diff_lines = difflib.unified_diff(
                original_text.splitlines(keepends=True),
                proposed_text.splitlines(keepends=True),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
            )
            preview = WikilinkDiffPreview(
                source_note_id=file_proposals[0].source_note_id,
                source_rel_path=rel_path,
                proposals=tuple(file_proposals),
                unified_diff="".join(diff_lines),
                original_sha256=_sha256_text(original_text),
                proposed_sha256=_sha256_text(proposed_text),
            )
            results.append((preview, note_path, original_text, proposed_text))
        return results

    def preview(
        self,
        proposals: Sequence[WikilinkProposal] | None = None,
        *,
        note_ids: Sequence[str] | None = None,
        min_confidence: float = 0.7,
    ) -> list[WikilinkDiffPreview]:
        """Generate unified diff previews without modifying any files."""
        resolved = (
            self.propose(note_ids=note_ids, min_confidence=min_confidence)
            if proposals is None
            else list(proposals)
        )
        return [item[0] for item in self._compute_previews_with_texts(resolved)]

    def apply(
        self,
        proposals: Sequence[WikilinkProposal] | None = None,
        *,
        dry_run: bool = True,
        note_ids: Sequence[str] | None = None,
        min_confidence: float = 0.7,
        enforce_airlock: bool = True,
    ) -> WikilinkApplyReceiptV1:
        """Apply wikilink proposals with fail-closed airlock and atomic writes."""
        resolved = (
            self.propose(note_ids=note_ids, min_confidence=min_confidence)
            if proposals is None
            else list(proposals)
        )
        computed = self._compute_previews_with_texts(resolved)
        previews = tuple(item[0] for item in computed)
        total_proposals = sum(len(p.proposals) for p in previews)

        if dry_run:
            return WikilinkApplyReceiptV1(
                dry_run=True,
                applied_files=(),
                skipped_files=tuple(p.source_rel_path for p in previews),
                proposals_count=total_proposals,
                previews=previews,
                rollback_entries=(),
                airlock_verified=True,
            )

        # Fail-closed airlock check across ALL modified files before ANY disk write
        if enforce_airlock:
            for preview, _, _, proposed_text in computed:
                try:
                    check_airlock(proposed_text)
                except AirlockViolationError as exc:
                    raise AirlockViolationError(
                        f"airlock blocked wikilink apply for '{preview.source_rel_path}': {exc.message}"
                    ) from exc

        applied_files: list[str] = []
        rollback_entries: list[RollbackEntry] = []

        for preview, note_path, original_text, proposed_text in computed:
            _atomic_write_text(note_path, proposed_text)
            applied_files.append(preview.source_rel_path)
            rollback_entries.append(
                RollbackEntry(
                    rel_path=preview.source_rel_path,
                    original_sha256=preview.original_sha256,
                    new_sha256=preview.proposed_sha256,
                    original_content=original_text,
                )
            )

        if applied_files:
            self.graph.index(incremental=True)

        return WikilinkApplyReceiptV1(
            dry_run=False,
            applied_files=tuple(applied_files),
            skipped_files=(),
            proposals_count=total_proposals,
            previews=previews,
            rollback_entries=tuple(rollback_entries),
            airlock_verified=bool(enforce_airlock),
        )

    def rollback(self, receipt: WikilinkApplyReceiptV1) -> list[str]:
        """Atomically restore all files recorded in a WikilinkApplyReceiptV1."""
        vault_root = Path(self.graph.vault_root)
        restored: list[str] = []

        for entry in receipt.rollback_entries:
            note_path = vault_root / entry.rel_path
            _atomic_write_text(note_path, entry.original_content)
            actual_sha = _sha256_text(note_path.read_bytes().decode("utf-8"))
            if actual_sha != entry.original_sha256:
                raise RuntimeError(
                    f"rollback SHA-256 mismatch for '{entry.rel_path}': "
                    f"expected {entry.original_sha256}, got {actual_sha}"
                )
            restored.append(entry.rel_path)

        if restored:
            self.graph.index(incremental=True)

        return sorted(restored)
