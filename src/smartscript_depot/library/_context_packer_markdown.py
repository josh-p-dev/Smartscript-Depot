"""Markdown section parsing, fence safety, and budget compaction helpers."""

from __future__ import annotations

import re

from smartscript_depot.library._context_packer_models import (
    _SECTION_ALIASES,
    _SECTION_LABELS,
)

_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_ATOMIC_LINE_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s*)?(.*\S)\s*$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s-]+")
_WHITESPACE_RE = re.compile(r"\s+")

_MIN_HEADING_SPLIT_LEN = 2
_MIN_COMPACT_CONTENT_CHARS = 12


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
