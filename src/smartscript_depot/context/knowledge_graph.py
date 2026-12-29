"""Obsidian Vault Knowledge Graph & Personalized PageRank Cone Retrieval.

Pure Python 3.11+ standard library implementation providing:
- Pre-exposure scope & subtree filtering (`ScopeGrant`)
- Content-addressed incremental vault indexing (`VaultKnowledgeGraph`)
- Wikilink reference parsing & resolution (`WikilinkRef`, `parse_wikilink_refs`)
- Bi-directional Personalized PageRank & bounded-budget cone retrieval
- Fail-closed airlock scrubbing/rejection (`scrub_airlock_text`)
- Deterministic SHA-256 signed receipts (`KnowledgeConeReceiptV1`)
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    canonical_json_bytes,
    check_airlock,
)
from smartscript_depot.context.contracts import ContextGrant
from smartscript_depot.context.obsidian_store import (
    VaultNote,
    extract_tags,
    parse_frontmatter,
)
from smartscript_depot.core.mixins import AirgapSafeMixin

SCHEMA_VERSION = "knowledge_cone_receipt.v1"

_FENCED_CODE_RE = re.compile(r"(```.*?```|~~~.*?~~~)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_WIKILINK_RE = re.compile(r"\[\[([^\[\]\n]+)\]\]")
_H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
_WORD_RE = re.compile(r"[a-z0-9]+")

_AIRLOCK_SECRET_RE = re.compile(
    r"(?i)(?:sk-|ghp_|aiza|gho_|xoxb-|akia)[A-Za-z0-9_\-]*"
)
_AIRLOCK_WIN_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\users\\[^\s\"'<>|]*")
_AIRLOCK_POSIX_PATH_RE = re.compile(r"(?i)/(?:users|home)/[^\s\"'<>|]*")


def _normalize_rel_path(path: str) -> str:
    """Normalize a relative POSIX path without resolving `..` segments."""
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.strip("/")
    return cleaned


def _normalize_note_id(note_id: str) -> str:
    cleaned = _normalize_rel_path(note_id)
    if cleaned.lower().endswith(".md"):
        cleaned = cleaned[:-3]
    return cleaned


def _normalize_tag(raw: str) -> str:
    return raw.strip().lstrip("#").rstrip("/-").lower()


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p.strip() for p in re.split(r"[,\s]+", value) if p.strip()]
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


def _coerce_alias_list(frontmatter: dict[str, Any]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for key in ("alias", "aliases"):
        raw = frontmatter.get(key)
        if raw is None:
            continue
        if isinstance(raw, str):
            for part in raw.split(","):
                item = part.strip()
                if item and item not in seen:
                    seen[item] = None
        elif isinstance(raw, (list, tuple, set)):
            for entry in raw:
                if entry is None:
                    continue
                item = str(entry).strip()
                if item and item not in seen:
                    seen[item] = None
        else:
            item = str(raw).strip()
            if item and item not in seen:
                seen[item] = None
    return tuple(seen.keys())


def _format_as_of(frontmatter: dict[str, Any], mtime: float) -> str:
    for key in ("as_of", "date", "updated"):
        raw = frontmatter.get(key)
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            return text
    return datetime.fromtimestamp(mtime, tz=UTC).isoformat()


def _matches_subtree(norm_path: str, prefix: str) -> bool:
    norm_prefix = _normalize_rel_path(prefix)
    if not norm_prefix:
        return False
    return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")


@dataclass(frozen=True)
class ScopeGrant:
    """Pre-exposure path, subtree, and scope authorization policy."""

    allowed_scopes: frozenset[str] = frozenset()
    allowed_subtrees: tuple[str, ...] = ()
    denied_subtrees: tuple[str, ...] = ()
    allow_all_scopes: bool = False
    max_notes: int | None = None

    def permits_path(self, rel_path: str) -> bool:
        """Return True if *rel_path* is safe and permitted by subtree rules."""
        if not isinstance(rel_path, str):
            return False
        norm = _normalize_rel_path(rel_path)
        if not norm:
            return False
        segments = norm.split("/")
        if any(seg == ".." for seg in segments):
            return False
        for denied in self.denied_subtrees:
            if _matches_subtree(norm, denied):
                return False
        if self.allowed_subtrees:
            return any(_matches_subtree(norm, allowed) for allowed in self.allowed_subtrees)
        return True

    def permits_note(self, note: VaultNote) -> bool:
        """Return True if *note* passes both path and scope checks."""
        if not self.permits_path(note.rel_path):
            return False
        if self.allow_all_scopes:
            return True
        return bool(set(note.scopes) & self.allowed_scopes)

    @classmethod
    def from_context_grant(
        cls,
        grant: ContextGrant,
        *,
        allowed_subtrees: tuple[str, ...] = (),
        denied_subtrees: tuple[str, ...] = (),
    ) -> ScopeGrant:
        """Build a `ScopeGrant` from a `ContextGrant`."""
        return cls(
            allowed_scopes=grant.allowed_scopes,
            allowed_subtrees=tuple(allowed_subtrees),
            denied_subtrees=tuple(denied_subtrees),
            allow_all_scopes=False,
            max_notes=None,
        )

    @classmethod
    def permissive(cls, *, denied_subtrees: tuple[str, ...] = ()) -> ScopeGrant:
        """Return a grant permitting all scopes while honoring *denied_subtrees*."""
        return cls(
            allowed_scopes=frozenset(),
            allowed_subtrees=(),
            denied_subtrees=tuple(denied_subtrees),
            allow_all_scopes=True,
            max_notes=None,
        )


@dataclass(frozen=True)
class WikilinkRef:
    """Structured Obsidian wikilink reference."""

    raw: str
    target: str
    heading: str | None = None
    alias: str | None = None
    resolved_note_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "target": self.target,
            "heading": self.heading,
            "alias": self.alias,
            "resolved_note_id": self.resolved_note_id,
        }


def parse_wikilink_refs(text: str) -> tuple[WikilinkRef, ...]:
    """Parse structured `[[...]]` wikilinks, ignoring fenced and inline code."""
    without_fences = _FENCED_CODE_RE.sub(" ", text)
    scrubbed = _INLINE_CODE_RE.sub(" ", without_fences)

    seen: dict[tuple[str, str | None, str | None], WikilinkRef] = {}
    for match in _WIKILINK_RE.finditer(scrubbed):
        raw = match.group(0)
        inner = match.group(1)

        alias: str | None = None
        if "|" in inner:
            left, right = inner.split("|", 1)
            alias = right.strip() or None
        else:
            left = inner

        heading: str | None = None
        if "#" in left:
            target_raw, heading_raw = left.split("#", 1)
            heading = heading_raw.strip() or None
        else:
            target_raw = left

        target = _normalize_note_id(target_raw)
        if not target:
            continue

        key = (target, heading, alias)
        if key not in seen:
            seen[key] = WikilinkRef(
                raw=raw,
                target=target,
                heading=heading,
                alias=alias,
                resolved_note_id=None,
            )

    return tuple(seen.values())


def scrub_airlock_text(text: str) -> tuple[str, bool]:
    """Check *text* against the airlock and deterministically redact violations."""
    try:
        check_airlock(text)
        return text, False
    except AirlockViolationError:
        pass

    scrubbed = AirgapSafeMixin.redact_text(text)
    scrubbed = _AIRLOCK_SECRET_RE.sub("[REDACTED_SECRET]", scrubbed)
    scrubbed = _AIRLOCK_WIN_PATH_RE.sub("<HOME>", scrubbed)
    scrubbed = _AIRLOCK_POSIX_PATH_RE.sub("<HOME>", scrubbed)
    check_airlock(scrubbed)
    return scrubbed, True


@dataclass(frozen=True)
class GraphNode:
    """Indexed node in the Obsidian vault knowledge graph."""

    note_id: str
    rel_path: str
    title: str
    sha256: str
    scopes: tuple[str, ...]
    tags: tuple[str, ...]
    aliases: tuple[str, ...]
    frontmatter: dict[str, Any]
    outgoing_links: tuple[WikilinkRef, ...]
    outgoing_note_ids: tuple[str, ...]
    backlinks: tuple[str, ...]
    hub_centrality: float
    is_orphan: bool
    as_of: str
    body_excerpt: str
    body_char_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "note_id": self.note_id,
            "rel_path": self.rel_path,
            "title": self.title,
            "sha256": self.sha256,
            "scopes": list(self.scopes),
            "tags": list(self.tags),
            "aliases": list(self.aliases),
            "frontmatter": dict(self.frontmatter),
            "outgoing_links": [link.to_dict() for link in self.outgoing_links],
            "outgoing_note_ids": list(self.outgoing_note_ids),
            "backlinks": list(self.backlinks),
            "hub_centrality": self.hub_centrality,
            "is_orphan": self.is_orphan,
            "as_of": self.as_of,
            "body_excerpt": self.body_excerpt,
            "body_char_count": self.body_char_count,
        }


@dataclass(frozen=True)
class ConeEntry:
    """Single retrieved note entry inside a `KnowledgeConeReceiptV1`."""

    note_id: str
    rel_path: str
    title: str
    score: float
    ppr_score: float
    lexical_score: float
    s1_salience: float | None
    hop_distance: int
    matched_tags: tuple[str, ...]
    citation: str
    excerpt: str
    char_count: int
    airlock_redacted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "note_id": self.note_id,
            "rel_path": self.rel_path,
            "title": self.title,
            "score": self.score,
            "ppr_score": self.ppr_score,
            "lexical_score": self.lexical_score,
            "s1_salience": self.s1_salience,
            "hop_distance": self.hop_distance,
            "matched_tags": list(self.matched_tags),
            "citation": self.citation,
            "excerpt": self.excerpt,
            "char_count": self.char_count,
            "airlock_redacted": self.airlock_redacted,
        }


@dataclass(frozen=True)
class KnowledgeConeReceiptV1:
    """Deterministic SHA-256 signed receipt for a knowledge-cone retrieval."""

    schema_version: str = SCHEMA_VERSION
    query: str = ""
    seed_notes: tuple[str, ...] = ()
    max_hops: int = 3
    budget_chars: int = 8000
    used_chars: int = 0
    graph_revision: str = ""
    entries: tuple[ConeEntry, ...] = ()
    s1_reranked: bool = False
    airlock_scrubbed_count: int = 0
    provenance: str = "s0_deterministic"
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            digest = self._compute_digest()
            object.__setattr__(self, "sha256_digest", digest)

    def _unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "query": self.query,
            "seed_notes": list(self.seed_notes),
            "max_hops": self.max_hops,
            "budget_chars": self.budget_chars,
            "used_chars": self.used_chars,
            "graph_revision": self.graph_revision,
            "entries": [entry.to_dict() for entry in self.entries],
            "s1_reranked": self.s1_reranked,
            "airlock_scrubbed_count": self.airlock_scrubbed_count,
            "provenance": self.provenance,
        }

    def _compute_digest(self) -> str:
        return hashlib.sha256(canonical_json_bytes(self._unsigned_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        payload = self._unsigned_dict()
        payload["sha256_digest"] = self.sha256_digest
        return payload

    def verify_digest(self) -> bool:
        """Return True iff `sha256_digest` matches the canonical payload digest."""
        if not self.sha256_digest:
            return False
        expected = self._compute_digest()
        return hmac.compare_digest(self.sha256_digest, expected)


@dataclass
class _CachedFile:
    mtime_ns: int
    size: int
    sha256: str
    note: VaultNote
    wikilink_refs: tuple[WikilinkRef, ...]
    aliases: tuple[str, ...]


def _parse_vault_note(
    rel_path: str,
    raw_bytes: bytes,
    sha256_hex: str,
    mtime: float,
) -> tuple[VaultNote, tuple[WikilinkRef, ...], tuple[str, ...]]:
    note_id = _normalize_note_id(rel_path)
    text = raw_bytes.decode("utf-8", errors="replace")
    frontmatter, body = parse_frontmatter(text)

    fm_tags = [_normalize_tag(t) for t in _coerce_str_list(frontmatter.get("tags"))]
    inline_tags = list(extract_tags(body))
    tag_seen: dict[str, None] = {}
    for t in fm_tags + inline_tags:
        if t and t not in tag_seen:
            tag_seen[t] = None
    tags = tuple(tag_seen.keys())

    wikilink_refs = parse_wikilink_refs(body)
    wikilinks = tuple(dict.fromkeys(ref.target for ref in wikilink_refs))
    aliases = _coerce_alias_list(frontmatter)

    scope_seen: dict[str, None] = {}
    for s in _coerce_str_list(frontmatter.get("scopes")):
        scope_seen.setdefault(s, None)
    for s in _coerce_str_list(frontmatter.get("scope")):
        scope_seen.setdefault(s, None)
    parent_parts = Path(rel_path).parent.parts
    for seg in parent_parts:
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

    as_of = _format_as_of(frontmatter, mtime)
    note = VaultNote(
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
    )
    return note, wikilink_refs, aliases


def _extract_s1_score(raw: Any) -> float | None:
    """Extract a clamped [0.0, 1.0] float from an S1 salience callback result."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        if raw.strip().upper() == "INTELLIGENCE_UNAVAILABLE":
            return None
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val):
            return None
        return max(0.0, min(1.0, val))
    if isinstance(raw, dict):
        if str(raw.get("status", "")).upper() == "INTELLIGENCE_UNAVAILABLE":
            return None
        if str(raw.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE":
            return None
        for key in ("score", "probability", "salience"):
            if key in raw:
                return _extract_s1_score(raw[key])
    return None


class VaultKnowledgeGraph:
    """In-memory Obsidian vault knowledge graph with PPR cone retrieval."""

    def __init__(
        self,
        vault_root: Path | str,
        *,
        scope_grant: ScopeGrant | ContextGrant | None = None,
        airlock_mode: str = "redact",
    ) -> None:
        if airlock_mode not in ("redact", "reject"):
            raise ValueError(
                f"airlock_mode must be 'redact' or 'reject', got {airlock_mode!r}"
            )
        self.vault_root: Path = Path(vault_root)
        if scope_grant is None:
            self.scope_grant: ScopeGrant = ScopeGrant.permissive()
        elif isinstance(scope_grant, ContextGrant):
            self.scope_grant = ScopeGrant.from_context_grant(scope_grant)
        else:
            self.scope_grant = scope_grant
        self.airlock_mode: str = airlock_mode

        self._file_cache: dict[str, _CachedFile] = {}
        self._nodes: dict[str, GraphNode] = {}
        self._raw_bodies: dict[str, str] = {}
        self._tag_index: dict[str, tuple[str, ...]] = {}
        self._target_exact: dict[str, str] = {}
        self._target_lower: dict[str, str] = {}
        self._target_stem: dict[str, str] = {}
        self._target_title: dict[str, str] = {}
        self._target_alias: dict[str, str] = {}
        self._revision: str = hashlib.sha256(b"").hexdigest()
        self._indexed: bool = False

    @property
    def revision(self) -> str:
        return self._revision

    @property
    def nodes(self) -> dict[str, GraphNode]:
        return dict(self._nodes)

    def get_node(self, note_id: str) -> GraphNode | None:
        resolved = self.resolve_target(note_id)
        if resolved is None:
            return None
        return self._nodes.get(resolved)

    def get_raw_body(self, note_id: str) -> str | None:
        resolved = self.resolve_target(note_id)
        if resolved is None:
            return None
        return self._raw_bodies.get(resolved)

    def resolve_target(self, target: str) -> str | None:
        """Resolve a wikilink target, note_id, stem, title, or alias."""
        if not isinstance(target, str):
            return None
        raw = target.strip()
        if not raw:
            return None
        norm = _normalize_note_id(raw)
        if norm in self._target_exact:
            return self._target_exact[norm]
        lower_norm = norm.lower()
        if lower_norm in self._target_lower:
            return self._target_lower[lower_norm]
        if lower_norm in self._target_stem:
            return self._target_stem[lower_norm]
        lower_raw = raw.lower()
        if lower_raw in self._target_title:
            return self._target_title[lower_raw]
        if lower_norm in self._target_title:
            return self._target_title[lower_norm]
        if lower_raw in self._target_alias:
            return self._target_alias[lower_raw]
        if lower_norm in self._target_alias:
            return self._target_alias[lower_norm]
        return None

    def backlinks(self, note_id: str) -> tuple[str, ...]:
        node = self.get_node(note_id)
        return node.backlinks if node is not None else ()

    def outgoing(self, note_id: str) -> tuple[str, ...]:
        node = self.get_node(note_id)
        return node.outgoing_note_ids if node is not None else ()

    def orphan_notes(self) -> tuple[str, ...]:
        return tuple(
            nid for nid in sorted(self._nodes) if self._nodes[nid].is_orphan
        )

    def hub_notes(self, top_k: int = 10) -> list[tuple[str, float]]:
        if top_k <= 0:
            return []
        ranked = sorted(
            ((nid, node.hub_centrality) for nid, node in self._nodes.items()),
            key=lambda item: (-item[1], item[0]),
        )
        return ranked[:top_k]

    def notes_by_tag(self, tag: str) -> tuple[str, ...]:
        norm = _normalize_tag(tag)
        return self._tag_index.get(norm, ())

    def _compute_global_hub_centrality(
        self,
        outgoing_map: dict[str, tuple[str, ...]],
        backlinks_map: dict[str, tuple[str, ...]],
    ) -> dict[str, float]:
        node_ids = sorted(outgoing_map.keys())
        n = len(node_ids)
        if n == 0:
            return {}
        if n == 1:
            return {node_ids[0]: 0.0}

        # Global PageRank over bi-directional adjacency (outgoing=1.0, backlink=0.7)
        damping = 0.85
        pr: dict[str, float] = {nid: 1.0 / n for nid in node_ids}
        weighted_adj: dict[str, list[tuple[str, float]]] = {}
        weight_sums: dict[str, float] = {}
        degrees: dict[str, int] = {}

        for nid in node_ids:
            neighbors: dict[str, float] = {}
            for dst in outgoing_map[nid]:
                neighbors[dst] = neighbors.get(dst, 0.0) + 1.0
            for src in backlinks_map[nid]:
                neighbors[src] = neighbors.get(src, 0.0) + 0.7
            items = list(neighbors.items())
            weighted_adj[nid] = items
            weight_sums[nid] = sum(w for _, w in items)
            degrees[nid] = len(neighbors)

        base_teleport = (1.0 - damping) / n
        for _ in range(20):
            new_pr: dict[str, float] = {nid: base_teleport for nid in node_ids}
            dangling_mass = 0.0
            for nid in node_ids:
                w_sum = weight_sums[nid]
                if w_sum <= 0.0:
                    dangling_mass += pr[nid]
                    continue
                share = damping * pr[nid] / w_sum
                for dst, w in weighted_adj[nid]:
                    new_pr[dst] += share * w
            if dangling_mass > 0.0:
                dangling_share = damping * dangling_mass / n
                for nid in node_ids:
                    new_pr[nid] += dangling_share
            diff = sum(abs(new_pr[nid] - pr[nid]) for nid in node_ids)
            pr = new_pr
            if diff < 1e-6:
                break

        max_pr = max(pr.values()) if pr else 1.0
        max_deg = max(degrees.values()) if degrees else 1
        result: dict[str, float] = {}
        for nid in node_ids:
            norm_pr = (pr[nid] / max_pr) if max_pr > 0.0 else 0.0
            norm_deg = (degrees[nid] / max_deg) if max_deg > 0 else 0.0
            score = 0.5 * norm_pr + 0.5 * norm_deg
            result[nid] = round(max(0.0, min(1.0, score)), 6)
        return result

    def index(self, *, incremental: bool = True) -> dict[str, Any]:
        """Scan `vault_root` and build/update the in-memory knowledge graph."""
        parsed_count = 0
        cached_count = 0

        if not incremental:
            prev_keys = set(self._file_cache.keys())
            self._file_cache.clear()
        else:
            prev_keys = set(self._file_cache.keys())

        discovered: list[tuple[str, Path]] = []
        if self.vault_root.exists() and self.vault_root.is_dir():
            root = self.vault_root.resolve()
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                rel_dir = os.path.relpath(dirpath, root)
                rel_dir_posix = "" if rel_dir == "." else rel_dir.replace("\\", "/")
                for fname in sorted(filenames):
                    if not fname.lower().endswith(".md"):
                        continue
                    rel_path = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
                    if not self.scope_grant.permits_path(rel_path):
                        continue
                    discovered.append((rel_path, Path(dirpath) / fname))

        discovered.sort(key=lambda item: item[0])
        seen_paths: set[str] = set()
        permitted_entries: list[_CachedFile] = []

        for rel_path, full_path in discovered:
            seen_paths.add(rel_path)
            st = full_path.stat()
            existing = self._file_cache.get(rel_path)

            if (
                incremental
                and existing is not None
                and existing.mtime_ns == st.st_mtime_ns
                and existing.size == st.st_size
            ):
                entry = existing
                cached_count += 1
            else:
                raw_bytes = full_path.read_bytes()
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                if incremental and existing is not None and existing.sha256 == sha256_hex:
                    existing.mtime_ns = st.st_mtime_ns
                    existing.size = st.st_size
                    entry = existing
                    cached_count += 1
                else:
                    note, wikilink_refs, aliases = _parse_vault_note(
                        rel_path, raw_bytes, sha256_hex, st.st_mtime
                    )
                    entry = _CachedFile(
                        mtime_ns=st.st_mtime_ns,
                        size=st.st_size,
                        sha256=sha256_hex,
                        note=note,
                        wikilink_refs=wikilink_refs,
                        aliases=aliases,
                    )
                    self._file_cache[rel_path] = entry
                    parsed_count += 1

            if self.scope_grant.permits_note(entry.note):
                permitted_entries.append(entry)

        removed_keys = prev_keys - seen_paths
        for key in removed_keys:
            self._file_cache.pop(key, None)
        removed_count = len(removed_keys)

        if self.scope_grant.max_notes is not None and self.scope_grant.max_notes >= 0:
            permitted_entries = permitted_entries[: self.scope_grant.max_notes]

        # Build target resolution indices in deterministic sorted note_id order
        permitted_entries.sort(key=lambda e: e.note.note_id)
        self._target_exact = {}
        self._target_lower = {}
        self._target_stem = {}
        self._target_title = {}
        self._target_alias = {}

        for entry in permitted_entries:
            nid = entry.note.note_id
            self._target_exact[nid] = nid
            self._target_lower.setdefault(nid.lower(), nid)
            stem_lower = Path(nid).name.lower()
            self._target_stem.setdefault(stem_lower, nid)
            title_lower = entry.note.title.strip().lower()
            if title_lower:
                self._target_title.setdefault(title_lower, nid)
            for alias in entry.aliases:
                alias_lower = alias.strip().lower()
                if alias_lower:
                    self._target_alias.setdefault(alias_lower, nid)

        # Resolve wikilinks and compute adjacency
        resolved_links_map: dict[str, tuple[WikilinkRef, ...]] = {}
        outgoing_map: dict[str, tuple[str, ...]] = {}
        backlinks_acc: dict[str, list[str]] = {e.note.note_id: [] for e in permitted_entries}
        edge_count = 0

        for entry in permitted_entries:
            nid = entry.note.note_id
            resolved_refs: list[WikilinkRef] = []
            out_seen: dict[str, None] = {}
            for ref in entry.wikilink_refs:
                target_id = self.resolve_target(ref.target)
                resolved_refs.append(
                    WikilinkRef(
                        raw=ref.raw,
                        target=ref.target,
                        heading=ref.heading,
                        alias=ref.alias,
                        resolved_note_id=target_id,
                    )
                )
                if target_id is not None and target_id != nid and target_id not in out_seen:
                    out_seen[target_id] = None
                    backlinks_acc[target_id].append(nid)
            resolved_links_map[nid] = tuple(resolved_refs)
            out_ids = tuple(out_seen.keys())
            outgoing_map[nid] = out_ids
            edge_count += len(out_ids)

        backlinks_map: dict[str, tuple[str, ...]] = {
            nid: tuple(sorted(set(srcs))) for nid, srcs in backlinks_acc.items()
        }
        centrality_map = self._compute_global_hub_centrality(outgoing_map, backlinks_map)

        # Build GraphNodes, raw_bodies, tag_index, and revision hash
        nodes: dict[str, GraphNode] = {}
        raw_bodies: dict[str, str] = {}
        tag_acc: dict[str, list[str]] = {}
        rev_hasher = hashlib.sha256()
        orphan_count = 0

        for entry in permitted_entries:
            note = entry.note
            nid = note.note_id
            out_ids = outgoing_map[nid]
            bl_ids = backlinks_map[nid]
            is_orphan = len(out_ids) == 0 and len(bl_ids) == 0
            if is_orphan:
                orphan_count += 1

            raw_preview = note.body[:500]
            body_excerpt, _ = scrub_airlock_text(raw_preview)

            nodes[nid] = GraphNode(
                note_id=nid,
                rel_path=note.rel_path,
                title=note.title,
                sha256=note.sha256,
                scopes=note.scopes,
                tags=note.tags,
                aliases=entry.aliases,
                frontmatter=dict(note.frontmatter),
                outgoing_links=resolved_links_map[nid],
                outgoing_note_ids=out_ids,
                backlinks=bl_ids,
                hub_centrality=centrality_map.get(nid, 0.0),
                is_orphan=is_orphan,
                as_of=note.as_of,
                body_excerpt=body_excerpt,
                body_char_count=len(note.body),
            )
            raw_bodies[nid] = note.body
            for tag in note.tags:
                tag_acc.setdefault(tag, []).append(nid)
            rev_hasher.update(f"{note.rel_path}\0{note.sha256}\n".encode())

        self._nodes = nodes
        self._raw_bodies = raw_bodies
        self._tag_index = {tag: tuple(sorted(nids)) for tag, nids in tag_acc.items()}
        self._revision = rev_hasher.hexdigest()
        self._indexed = True

        return {
            "revision": self._revision,
            "node_count": len(self._nodes),
            "edge_count": edge_count,
            "parsed_count": parsed_count,
            "cached_count": cached_count,
            "removed_count": removed_count,
            "orphan_count": orphan_count,
        }

    def _bfs_hops(self, seed_ids: Sequence[str], max_hops: int) -> dict[str, int]:
        hops: dict[str, int] = {}
        queue: deque[tuple[str, int]] = deque()
        for sid in seed_ids:
            if sid in self._nodes and sid not in hops:
                hops[sid] = 0
                queue.append((sid, 0))
        while queue:
            cur, dist = queue.popleft()
            if dist >= max_hops:
                continue
            node = self._nodes[cur]
            for nxt in node.outgoing_note_ids:
                if nxt not in hops:
                    hops[nxt] = dist + 1
                    queue.append((nxt, dist + 1))
            for nxt in node.backlinks:
                if nxt not in hops:
                    hops[nxt] = dist + 1
                    queue.append((nxt, dist + 1))
        return hops

    def personalized_pagerank(
        self,
        seed_notes: Sequence[str],
        *,
        damping: float = 0.85,
        max_hops: int = 3,
        iterations: int = 25,
        tolerance: float = 1e-6,
    ) -> dict[str, float]:
        """Run Personalized PageRank over the reachable subgraph from *seed_notes*."""
        if not self._nodes:
            return {}

        resolved_seeds: list[str] = []
        seen_seeds: set[str] = set()
        for raw in seed_notes:
            rid = self.resolve_target(raw)
            if rid is not None and rid in self._nodes and rid not in seen_seeds:
                seen_seeds.add(rid)
                resolved_seeds.append(rid)

        if resolved_seeds:
            hop_map = self._bfs_hops(resolved_seeds, max(0, max_hops))
            sub_nodes = sorted(hop_map.keys())
            seed_set = set(resolved_seeds)
            teleport: dict[str, float] = {
                nid: (1.0 / len(seed_set) if nid in seed_set else 0.0)
                for nid in sub_nodes
            }
        else:
            sub_nodes = sorted(self._nodes.keys())
            hop_map = {nid: 0 for nid in sub_nodes}
            teleport = {nid: 1.0 / len(sub_nodes) for nid in sub_nodes}

        if not sub_nodes:
            return {}

        sub_set = set(sub_nodes)
        weighted_adj: dict[str, list[tuple[str, float]]] = {}
        weight_sums: dict[str, float] = {}
        for nid in sub_nodes:
            node = self._nodes[nid]
            neighbors: dict[str, float] = {}
            for dst in node.outgoing_note_ids:
                if dst in sub_set:
                    neighbors[dst] = neighbors.get(dst, 0.0) + 1.0
            for src in node.backlinks:
                if src in sub_set:
                    neighbors[src] = neighbors.get(src, 0.0) + 0.7
            items = list(neighbors.items())
            weighted_adj[nid] = items
            weight_sums[nid] = sum(w for _, w in items)

        scores: dict[str, float] = dict(teleport)
        for _ in range(max(1, iterations)):
            new_scores: dict[str, float] = {
                nid: (1.0 - damping) * teleport[nid] for nid in sub_nodes
            }
            dangling_mass = 0.0
            for nid in sub_nodes:
                w_sum = weight_sums[nid]
                if w_sum <= 0.0:
                    dangling_mass += scores[nid]
                    continue
                share = damping * scores[nid] / w_sum
                for dst, w in weighted_adj[nid]:
                    new_scores[dst] += share * w
            if dangling_mass > 0.0:
                for nid in sub_nodes:
                    new_scores[nid] += damping * dangling_mass * teleport[nid]

            diff = sum(abs(new_scores[nid] - scores[nid]) for nid in sub_nodes)
            scores = new_scores
            if diff < tolerance:
                break

        # Apply hop decay and normalize to sum to 1.0
        decayed: dict[str, float] = {
            nid: scores[nid] * (damping ** hop_map.get(nid, 0))
            for nid in sub_nodes
        }
        total = sum(decayed.values())
        if total <= 0.0:
            uniform = 1.0 / len(sub_nodes)
            return {nid: uniform for nid in sub_nodes}
        return {nid: val / total for nid, val in decayed.items()}

    def _lexical_score(
        self,
        query_lower: str,
        query_tokens: set[str],
        node: GraphNode,
        body: str,
    ) -> tuple[float, tuple[str, ...]]:
        if not query_lower:
            return 0.0, ()

        title_lower = node.title.lower()
        id_lower = node.note_id.lower()
        aliases_lower = " ".join(node.aliases).lower()
        tags_lower = " ".join(node.tags).lower()
        body_lower = body.lower()

        matched_tags = tuple(
            tag
            for tag in node.tags
            if tag in query_lower or (query_tokens and bool(set(_WORD_RE.findall(tag)) & query_tokens))
        )

        score = 0.0
        if query_lower in title_lower or query_lower in id_lower:
            score += 1.5
        if aliases_lower and query_lower in aliases_lower:
            score += 1.2
        if tags_lower and query_lower in tags_lower:
            score += 1.0
        if query_lower in body_lower:
            score += 0.5

        if query_tokens:
            denom = float(len(query_tokens))
            title_tokens = set(_WORD_RE.findall(f"{title_lower} {id_lower} {aliases_lower}"))
            tag_tokens = set(_WORD_RE.findall(tags_lower))
            body_tokens = set(_WORD_RE.findall(body_lower))
            score += 1.2 * (len(query_tokens & title_tokens) / denom)
            score += 0.9 * (len(query_tokens & tag_tokens) / denom)
            score += 0.4 * (len(query_tokens & body_tokens) / denom)

        return round(score, 6), matched_tags

    def cone_retrieve(
        self,
        query: str,
        seed_notes: Sequence[str] | None = None,
        *,
        max_hops: int = 3,
        budget_chars: int = 8000,
        damping: float = 0.85,
        top_k: int | None = None,
        s1_salience_fn: Callable[[str, GraphNode, str], float | dict[str, Any]] | None = None,
    ) -> KnowledgeConeReceiptV1:
        """Retrieve a bounded, airlock-checked, SHA-256 signed knowledge cone."""
        if not self._indexed:
            self.index(incremental=True)

        budget = max(0, int(budget_chars))
        query_lower = (query or "").strip().lower()
        query_tokens = set(_WORD_RE.findall(query_lower)) if query_lower else set()

        # Precompute lexical scores for seed derivation and ranking
        lex_scores: dict[str, float] = {}
        matched_tags_map: dict[str, tuple[str, ...]] = {}
        for nid, node in self._nodes.items():
            body = self._raw_bodies.get(nid, "")
            lscore, mtags = self._lexical_score(query_lower, query_tokens, node, body)
            lex_scores[nid] = lscore
            matched_tags_map[nid] = mtags

        # Resolve or derive seeds
        resolved_seeds: list[str] = []
        seen_seeds: set[str] = set()
        if seed_notes:
            for raw in seed_notes:
                rid = self.resolve_target(raw)
                if rid is not None and rid in self._nodes and rid not in seen_seeds:
                    seen_seeds.add(rid)
                    resolved_seeds.append(rid)

        if not resolved_seeds and query_lower:
            lex_ranked = sorted(
                ((nid, sc) for nid, sc in lex_scores.items() if sc > 0.0),
                key=lambda item: (-item[1], item[0]),
            )
            resolved_seeds = [nid for nid, _ in lex_ranked[:3]]

        hop_map = self._bfs_hops(resolved_seeds, max(0, max_hops)) if resolved_seeds else {
            nid: 0 for nid in self._nodes
        }
        ppr_map = self.personalized_pagerank(
            resolved_seeds,
            damping=damping,
            max_hops=max_hops,
        )

        # Candidate pool: reachable nodes plus any lexical hits
        candidate_ids = sorted(
            set(ppr_map.keys()) | {nid for nid, sc in lex_scores.items() if sc > 0.0}
        )
        if not candidate_ids and self._nodes:
            candidate_ids = sorted(self._nodes.keys())

        max_lex = max((lex_scores.get(nid, 0.0) for nid in candidate_ids), default=0.0)
        max_ppr = max((ppr_map.get(nid, 0.0) for nid in candidate_ids), default=0.0)

        scored_candidates: list[tuple[str, float, float, float, float | None, int]] = []
        s1_valid_count = 0

        for nid in candidate_ids:
            node = self._nodes[nid]
            ppr_val = ppr_map.get(nid, 0.0)
            lex_val = lex_scores.get(nid, 0.0)
            norm_ppr = (ppr_val / max_ppr) if max_ppr > 0.0 else 0.0
            norm_lex = (lex_val / max_lex) if max_lex > 0.0 else 0.0
            base_score = 0.55 * norm_ppr + 0.45 * norm_lex
            hop_dist = hop_map.get(nid, max_hops + 1)

            s1_val: float | None = None
            if s1_salience_fn is not None:
                try:
                    raw_s1 = s1_salience_fn(query, node, self._raw_bodies.get(nid, ""))
                    s1_val = _extract_s1_score(raw_s1)
                except Exception:  # noqa: BLE001
                    s1_val = None

            if s1_val is not None:
                s1_valid_count += 1
                final_score = 0.5 * base_score + 0.5 * s1_val
            else:
                final_score = base_score

            scored_candidates.append(
                (nid, round(final_score, 6), round(ppr_val, 6), round(lex_val, 6), s1_val, hop_dist)
            )

        scored_candidates.sort(key=lambda item: (-item[1], item[5], item[0]))
        if top_k is not None and top_k >= 0:
            scored_candidates = scored_candidates[:top_k]

        entries: list[ConeEntry] = []
        used_chars = 0
        airlock_scrubbed_count = 0

        for nid, final_score, ppr_val, lex_val, s1_val, hop_dist in scored_candidates:
            remaining = budget - used_chars
            if remaining <= 0:
                break

            node = self._nodes[nid]
            raw_body = self._raw_bodies.get(nid, "")

            if self.airlock_mode == "reject":
                check_airlock(raw_body)
                safe_text = raw_body
                was_redacted = False
            else:
                safe_text, was_redacted = scrub_airlock_text(raw_body)
                if was_redacted:
                    airlock_scrubbed_count += 1

            excerpt = safe_text[:remaining] if len(safe_text) > remaining else safe_text
            char_count = len(excerpt)
            used_chars += char_count

            entries.append(
                ConeEntry(
                    note_id=node.note_id,
                    rel_path=node.rel_path,
                    title=node.title,
                    score=final_score,
                    ppr_score=ppr_val,
                    lexical_score=lex_val,
                    s1_salience=s1_val,
                    hop_distance=hop_dist,
                    matched_tags=matched_tags_map.get(nid, ()),
                    citation=f"{node.rel_path}@{node.sha256[:12]}",
                    excerpt=excerpt,
                    char_count=char_count,
                    airlock_redacted=was_redacted,
                )
            )

        s1_reranked = s1_valid_count > 0
        provenance = "s1_gate" if s1_reranked else "s0_deterministic"

        return KnowledgeConeReceiptV1(
            schema_version=SCHEMA_VERSION,
            query=query,
            seed_notes=tuple(resolved_seeds),
            max_hops=max_hops,
            budget_chars=budget,
            used_chars=used_chars,
            graph_revision=self._revision,
            entries=tuple(entries),
            s1_reranked=s1_reranked,
            airlock_scrubbed_count=airlock_scrubbed_count,
            provenance=provenance,
        )


__all__ = [
    "SCHEMA_VERSION",
    "ConeEntry",
    "GraphNode",
    "KnowledgeConeReceiptV1",
    "ScopeGrant",
    "VaultKnowledgeGraph",
    "WikilinkRef",
    "parse_wikilink_refs",
    "scrub_airlock_text",
]
