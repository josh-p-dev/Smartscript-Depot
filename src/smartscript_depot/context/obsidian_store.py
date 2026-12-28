"""Pure-stdlib Obsidian Markdown vault Store adapter with pre-exposure scoping.

Provides deterministic vault scanning, YAML-subset frontmatter parsing,
wikilink/tag extraction, bucket view construction with mixed-permission
local summary rebuilds, direct-leaf search, and independent note forgetting.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_FENCED_CODE_RE = re.compile(r"(```.*?```|~~~.*?~~~)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_WIKILINK_RE = re.compile(r"\[\[([^\[\]\n]+)\]\]")
_TAG_RE = re.compile(r"(?<![\w/&:])#([A-Za-z][A-Za-z0-9_/-]*)")
_H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
_SIGNAL_LINE_RE = re.compile(
    r"^(?:[-*]\s+)?([A-Za-z][A-Za-z0-9_.-]{0,63})\s*:\s*(.+?)\s*$"
)
_WORD_RE = re.compile(r"[a-z0-9]+")
_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+|\d+[eE][+-]?\d+)$")


@dataclass(frozen=True)
class VaultNote:
    """Parsed representation of a single Obsidian Markdown note."""

    note_id: str
    rel_path: str
    title: str
    scopes: tuple[str, ...]
    frontmatter: dict[str, Any]
    tags: tuple[str, ...]
    wikilinks: tuple[str, ...]
    body: str
    sha256: str
    as_of: str
    signals: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class BucketView:
    """Authorized view of a folder, tag, or scope bucket."""

    bucket_id: str
    name: str
    summary: str
    note_ids: tuple[str, ...]
    child_bucket_ids: tuple[str, ...]
    mixed_rebuilt: bool = False


@dataclass(frozen=True)
class _RawBucket:
    bucket_id: str
    name: str
    note_ids: tuple[str, ...]
    child_bucket_ids: tuple[str, ...]
    summary: str


def _strip_code(text: str) -> str:
    """Remove fenced and inline code spans before extracting links or tags."""
    without_fences = _FENCED_CODE_RE.sub(" ", text)
    return _INLINE_CODE_RE.sub(" ", without_fences)


def _split_inline_items(raw: str) -> list[str]:
    """Split a comma-separated inline list while respecting quotes."""
    items: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escape = False
    for ch in raw:
        if escape:
            current.append(ch)
            escape = False
            continue
        if ch == "\\" and quote == '"':
            current.append(ch)
            escape = True
            continue
        if quote is not None:
            current.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            current.append(ch)
            quote = ch
            continue
        if ch == ",":
            token = "".join(current).strip()
            if token:
                items.append(token)
            current = []
            continue
        current.append(ch)
    token = "".join(current).strip()
    if token:
        items.append(token)
    return items


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML-subset scalar value (bool, null, int, float, or str)."""
    value = raw.strip()
    if not value:
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == '"':
            inner = (
                inner.replace(r"\\", "\\")
                .replace(r'\"', '"')
                .replace(r"\n", "\n")
                .replace(r"\t", "\t")
            )
        else:
            inner = inner.replace("''", "'")
        return inner
    lower = value.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if _INT_RE.match(value):
        try:
            return int(value)
        except ValueError:
            return value
    if _FLOAT_RE.match(value):
        try:
            return float(value)
        except ValueError:
            return value
    return value


def _parse_value(raw: str) -> Any:
    """Parse a YAML-subset value, supporting inline lists `[a, b]`."""
    stripped = raw.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        inner = stripped[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_inline_items(inner)]
    return _parse_scalar(stripped)


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse YAML-subset frontmatter from Markdown text.

    Supports strings, ints/floats, bools, nulls, inline lists (`[a, b]`),
    block lists (`- item`), and simple block lists of mappings.

    Returns `(frontmatter_dict, body_without_frontmatter)`.
    """
    cleaned = text.lstrip("\ufeff")
    lines = cleaned.splitlines(keepends=True)
    if not lines:
        return {}, text

    first = lines[0].rstrip("\r\n").strip()
    if first != "---":
        return {}, text

    closing_idx: int | None = None
    for idx in range(1, len(lines)):
        marker = lines[idx].rstrip("\r\n").strip()
        if marker in ("---", "..."):
            closing_idx = idx
            break
    if closing_idx is None:
        return {}, text

    fm_lines = [line.rstrip("\r\n") for line in lines[1:closing_idx]]
    body = "".join(lines[closing_idx + 1 :])

    data: dict[str, Any] = {}
    i = 0
    n = len(fm_lines)
    while i < n:
        raw_line = fm_lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" not in raw_line:
            i += 1
            continue

        key_part, val_part = raw_line.split(":", 1)
        key = key_part.strip()
        if not key:
            i += 1
            continue
        val_stripped = val_part.strip()
        base_indent = _line_indent(raw_line)

        if val_stripped:
            data[key] = _parse_value(val_stripped)
            i += 1
            continue

        # Look ahead for a block list (`- item` or `- k: v` mapping entries).
        items: list[Any] = []
        j = i + 1
        while j < n:
            next_raw = fm_lines[j]
            next_stripped = next_raw.strip()
            if not next_stripped or next_stripped.startswith("#"):
                j += 1
                continue
            indent = _line_indent(next_raw)
            if indent < base_indent:
                break
            if indent == base_indent and not next_stripped.startswith("-"):
                break
            if next_stripped == "-" or next_stripped.startswith("- "):
                item_content = next_stripped[1:].strip()
                item_indent = indent
                if ":" in item_content and not (
                    item_content.startswith(('"', "'", "["))
                ):
                    mk, mv = item_content.split(":", 1)
                    mapping: dict[str, Any] = {mk.strip(): _parse_value(mv)}
                    k = j + 1
                    while k < n:
                        sub_raw = fm_lines[k]
                        sub_stripped = sub_raw.strip()
                        if not sub_stripped or sub_stripped.startswith("#"):
                            k += 1
                            continue
                        sub_indent = _line_indent(sub_raw)
                        if sub_indent <= item_indent:
                            break
                        if ":" in sub_stripped:
                            sk, sv = sub_stripped.split(":", 1)
                            mapping[sk.strip()] = _parse_value(sv)
                        k += 1
                    items.append(mapping)
                    j = k
                    continue
                items.append(_parse_value(item_content))
                j += 1
                continue
            break

        if items:
            data[key] = items
            i = j
        else:
            data[key] = None
            i += 1

    return data, body


def _normalize_wikilink_target(raw: str) -> str:
    target = raw.split("|", 1)[0].split("#", 1)[0].strip()
    target = target.replace("\\", "/")
    if target.lower().endswith(".md"):
        target = target[:-3]
    return target.strip("/")


def extract_wikilinks(text: str) -> tuple[str, ...]:
    """Extract normalized wikilink targets from Markdown text.

    Handles `[[Target]]`, `[[Target|Alias]]`, `[[Target#Heading]]`,
    and `[[Target#Heading|Alias]]`.
    """
    scrubbed = _strip_code(text)
    seen: dict[str, None] = {}
    for match in _WIKILINK_RE.finditer(scrubbed):
        target = _normalize_wikilink_target(match.group(1))
        if target and target not in seen:
            seen[target] = None
    return tuple(seen.keys())


def _normalize_tag(raw: str) -> str:
    return raw.strip().lstrip("#").rstrip("/-").lower()


def extract_tags(text: str) -> tuple[str, ...]:
    """Extract normalized inline `#tag` strings without leading `#`."""
    scrubbed = _strip_code(text)
    seen: dict[str, None] = {}
    for match in _TAG_RE.finditer(scrubbed):
        tag = _normalize_tag(match.group(1))
        if tag and tag not in seen:
            seen[tag] = None
    return tuple(seen.keys())


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = [p.strip() for p in re.split(r"[,\s]+", value) if p.strip()]
        return parts
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            if item is None:
                continue
            text = str(item).strip()
            if text:
                out.append(text)
        return out
    text = str(value).strip()
    return [text] if text else []


def _format_as_of(frontmatter: dict[str, Any], mtime: float) -> str:
    for key in ("as_of", "date", "updated"):
        raw = frontmatter.get(key)
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            return text
    return datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()


def _extract_signals(
    frontmatter: dict[str, Any], body: str
) -> tuple[dict[str, Any], ...]:
    signals: list[dict[str, Any]] = []

    raw_fm_signals = frontmatter.get("signals")
    if isinstance(raw_fm_signals, list):
        for entry in raw_fm_signals:
            if isinstance(entry, dict) and "field" in entry and "value" in entry:
                signals.append(dict(entry))

    lines = body.splitlines()
    in_fence = False
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith(("```", "~~~")):
            in_fence = not in_fence
            i += 1
            continue
        if in_fence or not line or line.startswith("#"):
            i += 1
            continue
        match = _SIGNAL_LINE_RE.match(line)
        if not match:
            i += 1
            continue
        field_name = match.group(1).strip()
        value_text = match.group(2).strip()
        if field_name.lower() in ("http", "https", "ftp", "mailto", "qualifier"):
            i += 1
            continue
        if value_text.startswith("//"):
            i += 1
            continue

        qualifier: str | None = None
        if "|" in value_text:
            left, right = value_text.split("|", 1)
            right_stripped = right.strip()
            if right_stripped.lower().startswith("qualifier:"):
                value_text = left.strip()
                qualifier = right_stripped.split(":", 1)[1].strip() or None
        elif i + 1 < len(lines):
            next_match = _SIGNAL_LINE_RE.match(lines[i + 1].strip())
            if next_match and next_match.group(1).strip().lower() == "qualifier":
                qualifier = next_match.group(2).strip() or None
                i += 1

        if value_text and len(value_text) <= 320:
            sig: dict[str, Any] = {
                "field": field_name,
                "value": value_text,
            }
            if qualifier is not None:
                sig["qualifier"] = qualifier
            signals.append(sig)
        i += 1

    return tuple(signals)


def _normalize_note_id(note_id: str) -> str:
    cleaned = note_id.strip().replace("\\", "/").strip("/")
    if cleaned.lower().endswith(".md"):
        cleaned = cleaned[:-3]
    return cleaned


def _summarize_notes(name: str, notes: list[VaultNote]) -> str:
    if not notes:
        return f"{name}: 0 notes."
    ordered = sorted(notes, key=lambda n: n.note_id)
    titles = ", ".join(n.title for n in ordered[:5])
    if len(ordered) > 5:
        titles = f"{titles}, ..."
    return f"{name} ({len(ordered)} note{'s' if len(ordered) != 1 else ''}): {titles}."


def _is_permitted(note: VaultNote, allowed_scopes: frozenset[str]) -> bool:
    return bool(set(note.scopes) & allowed_scopes)


class ObsidianVaultStore:
    """Read-oriented Obsidian Markdown vault adapter enforcing scope filtering."""

    def __init__(
        self,
        vault_root: Path | str,
        *,
        namespace: str = "taste",
        offline: bool = False,
    ) -> None:
        self._vault_root = Path(vault_root)
        self._namespace = namespace
        self._offline = offline
        self._notes: dict[str, VaultNote] = {}
        self._source_versions: dict[str, str] = {}
        self._buckets: dict[str, _RawBucket] = {}
        self._forgotten_ids: set[str] = set()
        self._index_revision: str = self._compute_revision()

    @property
    def namespace(self) -> str:
        return self._namespace

    @property
    def index_revision(self) -> str:
        return self._index_revision

    def is_available(self) -> bool:
        """Return False if offline mode is enabled or vault_root does not exist."""
        if self._offline:
            return False
        return self._vault_root.exists() and self._vault_root.is_dir()

    def _compute_revision(self) -> str:
        hasher = hashlib.sha256()
        for rel_path in sorted(self._source_versions):
            digest = self._source_versions[rel_path]
            hasher.update(f"{rel_path}\0{digest}\n".encode("utf-8"))
        for forgotten_id in sorted(self._forgotten_ids):
            hasher.update(f"forgotten\0{forgotten_id}\n".encode("utf-8"))
        return hasher.hexdigest()

    def _rebuild_buckets(self) -> None:
        folder_notes: dict[str, list[str]] = {}
        folder_children: dict[str, set[str]] = {}
        tag_notes: dict[str, list[str]] = {}
        scope_notes: dict[str, list[str]] = {}

        for note_id in sorted(self._notes):
            note = self._notes[note_id]
            parent = Path(note.rel_path).parent.as_posix()
            folder_key = "." if parent in ("", ".") else parent
            folder_notes.setdefault(folder_key, []).append(note_id)

            if folder_key != ".":
                parts = folder_key.split("/")
                for idx in range(len(parts)):
                    cur = "/".join(parts[: idx + 1])
                    folder_notes.setdefault(cur, [])
                    if idx > 0:
                        par = "/".join(parts[:idx])
                        folder_children.setdefault(par, set()).add(f"folder:{cur}")

            for tag in note.tags:
                tag_notes.setdefault(tag, []).append(note_id)
            for scope in note.scopes:
                scope_notes.setdefault(scope, []).append(note_id)

        raw_buckets: dict[str, _RawBucket] = {}

        for folder_key, nids in sorted(folder_notes.items()):
            bucket_id = f"folder:{folder_key}"
            name = "root" if folder_key == "." else folder_key
            unique_nids = tuple(sorted(set(nids)))
            child_ids = tuple(sorted(folder_children.get(folder_key, set())))
            notes_objs = [self._notes[nid] for nid in unique_nids]
            raw_buckets[bucket_id] = _RawBucket(
                bucket_id=bucket_id,
                name=name,
                note_ids=unique_nids,
                child_bucket_ids=child_ids,
                summary=_summarize_notes(name, notes_objs),
            )

        for tag, nids in sorted(tag_notes.items()):
            bucket_id = f"tag:{tag}"
            name = f"#{tag}"
            unique_nids = tuple(sorted(set(nids)))
            notes_objs = [self._notes[nid] for nid in unique_nids]
            raw_buckets[bucket_id] = _RawBucket(
                bucket_id=bucket_id,
                name=name,
                note_ids=unique_nids,
                child_bucket_ids=(),
                summary=_summarize_notes(name, notes_objs),
            )

        for scope, nids in sorted(scope_notes.items()):
            bucket_id = f"scope:{scope}"
            name = f"scope:{scope}"
            unique_nids = tuple(sorted(set(nids)))
            notes_objs = [self._notes[nid] for nid in unique_nids]
            raw_buckets[bucket_id] = _RawBucket(
                bucket_id=bucket_id,
                name=name,
                note_ids=unique_nids,
                child_bucket_ids=(),
                summary=_summarize_notes(name, notes_objs),
            )

        self._buckets = raw_buckets

    def refresh(self) -> str:
        """Scan `.md` files under `vault_root` and rebuild the in-memory index."""
        notes: dict[str, VaultNote] = {}
        versions: dict[str, str] = {}

        if self.is_available():
            root = self._vault_root.resolve()
            md_files = sorted(
                (p for p in root.rglob("*.md") if p.is_file()),
                key=lambda p: p.relative_to(root).as_posix(),
            )
            for path in md_files:
                rel_path = path.relative_to(root).as_posix()
                note_id = _normalize_note_id(rel_path)
                if note_id in self._forgotten_ids:
                    continue
                raw_bytes = path.read_bytes()
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                text = raw_bytes.decode("utf-8", errors="replace")
                frontmatter, body = parse_frontmatter(text)

                fm_tags = [_normalize_tag(t) for t in _coerce_str_list(frontmatter.get("tags"))]
                inline_tags = list(extract_tags(body))
                tag_seen: dict[str, None] = {}
                for t in fm_tags + inline_tags:
                    if t and t not in tag_seen:
                        tag_seen[t] = None
                tags = tuple(tag_seen.keys())

                wikilinks = extract_wikilinks(body)

                scope_seen: dict[str, None] = {}
                for s in _coerce_str_list(frontmatter.get("scopes")):
                    scope_seen.setdefault(s, None)
                for s in _coerce_str_list(frontmatter.get("scope")):
                    scope_seen.setdefault(s, None)
                for seg in Path(rel_path).parent.parts:
                    if seg and seg != ".":
                        scope_seen.setdefault(seg, None)
                for t in tags:
                    scope_seen.setdefault(t, None)
                scopes = tuple(scope_seen.keys())

                fm_title = frontmatter.get("title")
                if isinstance(fm_title, str) and fm_title.strip():
                    title = fm_title.strip()
                else:
                    h1_match = _H1_RE.search(body)
                    title = h1_match.group(1).strip() if h1_match else Path(rel_path).stem

                as_of = _format_as_of(frontmatter, path.stat().st_mtime)
                signals = _extract_signals(frontmatter, body)

                notes[note_id] = VaultNote(
                    note_id=note_id,
                    rel_path=rel_path,
                    title=title,
                    scopes=scopes,
                    frontmatter=frontmatter,
                    tags=tags,
                    wikilinks=wikilinks,
                    body=body,
                    sha256=sha256_hex,
                    as_of=as_of,
                    signals=signals,
                )
                versions[rel_path] = sha256_hex

        self._notes = notes
        self._source_versions = versions
        self._rebuild_buckets()
        self._index_revision = self._compute_revision()
        return self._index_revision

    def source_versions(
        self, allowed_scopes: frozenset[str] | None = None
    ) -> dict[str, str]:
        """Return a copy of `{rel_path: sha256}` filtered by `allowed_scopes`."""
        if allowed_scopes is None:
            return dict(self._source_versions)
        return {
            note.rel_path: note.sha256
            for note in self._notes.values()
            if _is_permitted(note, allowed_scopes)
        }

    def list_authorized_buckets(
        self, allowed_scopes: frozenset[str]
    ) -> list[BucketView]:
        """Return buckets visible under `allowed_scopes`.

        Invariant: access filtering runs before any bucket name, summary,
        count, link, or child ID is exposed. Buckets with zero permitted notes
        are omitted. Mixed-permission buckets have their summaries rebuilt
        locally from permitted notes only with `mixed_rebuilt=True`.
        """
        visible_map: dict[str, BucketView] = {}

        for bucket_id, raw in sorted(self._buckets.items()):
            permitted_notes: list[VaultNote] = []
            has_disallowed = False
            for nid in raw.note_ids:
                note = self._notes.get(nid)
                if note is None:
                    continue
                if _is_permitted(note, allowed_scopes):
                    permitted_notes.append(note)
                else:
                    has_disallowed = True

            if not permitted_notes:
                continue

            permitted_ids = tuple(sorted(n.note_id for n in permitted_notes))
            if has_disallowed:
                summary = _summarize_notes(raw.name, permitted_notes)
                mixed_rebuilt = True
            else:
                summary = raw.summary
                mixed_rebuilt = False

            visible_map[bucket_id] = BucketView(
                bucket_id=bucket_id,
                name=raw.name,
                summary=summary,
                note_ids=permitted_ids,
                child_bucket_ids=raw.child_bucket_ids,
                mixed_rebuilt=mixed_rebuilt,
            )

        # Strip child bucket IDs that are not themselves visible to this scope set.
        visible_ids = set(visible_map.keys())
        result: list[BucketView] = []
        for bucket_id in sorted(visible_map):
            view = visible_map[bucket_id]
            filtered_children = tuple(
                cid for cid in view.child_bucket_ids if cid in visible_ids
            )
            if filtered_children != view.child_bucket_ids:
                view = BucketView(
                    bucket_id=view.bucket_id,
                    name=view.name,
                    summary=view.summary,
                    note_ids=view.note_ids,
                    child_bucket_ids=filtered_children,
                    mixed_rebuilt=view.mixed_rebuilt,
                )
            result.append(view)
        return result

    def get_authorized_note(
        self, note_id: str, allowed_scopes: frozenset[str]
    ) -> VaultNote | None:
        """Return the note if it exists and is permitted by `allowed_scopes`."""
        normalized = _normalize_note_id(note_id)
        note = self._notes.get(normalized)
        if note is None:
            return None
        if not _is_permitted(note, allowed_scopes):
            return None
        return note

    def direct_leaf_search(
        self,
        query: str,
        allowed_scopes: frozenset[str],
        *,
        limit: int = 8,
    ) -> list[tuple[VaultNote, float]]:
        """Direct-leaf token-overlap and substring search over permitted notes only."""
        if limit <= 0:
            return []
        query_lower = query.strip().lower()
        if not query_lower:
            return []
        query_tokens = set(_WORD_RE.findall(query_lower))

        scored: list[tuple[VaultNote, float]] = []
        for note in self._notes.values():
            if not _is_permitted(note, allowed_scopes):
                continue

            title_lower = note.title.lower()
            id_lower = note.note_id.lower()
            tags_lower = " ".join(note.tags).lower()
            scopes_lower = " ".join(note.scopes).lower()
            links_lower = " ".join(note.wikilinks).lower()
            body_lower = note.body.lower()

            score = 0.0
            if query_lower in title_lower or query_lower in id_lower:
                score += 1.5
            if query_lower in tags_lower or query_lower in scopes_lower:
                score += 1.0
            if query_lower in body_lower:
                score += 0.6

            if query_tokens:
                title_tokens = set(_WORD_RE.findall(title_lower + " " + id_lower))
                meta_tokens = set(
                    _WORD_RE.findall(tags_lower + " " + scopes_lower + " " + links_lower)
                )
                body_tokens = set(_WORD_RE.findall(body_lower))
                denom = float(len(query_tokens))
                score += 1.2 * (len(query_tokens & title_tokens) / denom)
                score += 0.8 * (len(query_tokens & meta_tokens) / denom)
                score += 0.5 * (len(query_tokens & body_tokens) / denom)

            if score > 0.0:
                scored.append((note, round(score, 6)))

        scored.sort(key=lambda pair: (-pair[1], pair[0].note_id))
        return scored[:limit]

    def forget_note(self, note_id: str) -> bool:
        """Exclude a note in memory and bump `index_revision`."""
        normalized = _normalize_note_id(note_id)
        note = self._notes.pop(normalized, None)
        if note is None:
            return False
        self._forgotten_ids.add(normalized)
        self._source_versions.pop(note.rel_path, None)
        self._rebuild_buckets()
        self._index_revision = self._compute_revision()
        return True


__all__ = [
    "BucketView",
    "ObsidianVaultStore",
    "VaultNote",
    "extract_tags",
    "extract_wikilinks",
    "parse_frontmatter",
]
