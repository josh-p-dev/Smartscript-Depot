"""Idea distillation SmartScript producing Obsidian-ready concept graphs."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    Fence,
    Invoke,
    MaturityMeta,
    Store,
)


@dataclass(frozen=True)
class _VaultNote:
    """Minimal self-contained Markdown note representation for local vault scanning."""

    note_id: str
    title: str
    rel_path: str
    tags: tuple[str, ...]
    body: str
    scopes: tuple[str, ...]

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()

_TAG_RE = re.compile(r"#([A-Za-z][A-Za-z0-9_-]*)")
_WIKILINK_RE = re.compile(r"\[\[([^\]]+)\]\]")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_ENTITY_RE = re.compile(r"\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\b")
_WORD_RE = re.compile(r"[a-z0-9]+")
_STOP_ENTITIES = frozenset({"The", "This", "That", "And", "But", "For", "With", "When", "What"})
_STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "but",
        "by",
        "for",
        "from",
        "have",
        "i",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "our",
        "should",
        "so",
        "that",
        "the",
        "their",
        "this",
        "to",
        "we",
        "what",
        "when",
        "with",
        "would",
    }
)

DEFAULT_CONTEXT_APP_ID = "obsidian_ideas"
DEFAULT_CONTEXT_SLOT = "prior_ideas"
DEFAULT_CONTEXT_SCOPES: tuple[str, ...] = ("10-Ideas", "20-Architecture")
DEFAULT_CONTEXT_PROCESSING = "local_only"
DEFAULT_CONTEXT_URI = "local://obsidian-vault"
DEFAULT_DUPLICATE_THRESHOLD = 0.45
_CONTEXT_FIELDS: tuple[str, ...] = (
    "title",
    "summary",
    "tags",
    "topic",
    "idea",
    "concept",
    "wikilinks",
)
_CONTEXT_INFLUENCES: tuple[str, ...] = (
    "wikilink_injection",
    "duplicate_detection",
)


@dataclass(frozen=True)
class ConceptNode:
    """Atomic concept extracted from raw stream-of-consciousness text."""

    node_id: str
    title: str
    summary: str
    tags: tuple[str, ...]
    entities: tuple[str, ...]
    wikilinks: tuple[str, ...]


@dataclass(frozen=True)
class DistilledIdeaGraph:
    """Lossless verbatim archive paired with extracted concept nodes and links."""

    verbatim_archive: str
    nodes: tuple[ConceptNode, ...]
    tags: tuple[str, ...]
    entities: tuple[str, ...]
    wikilinks: tuple[str, ...]
    duplicate_candidates: tuple[dict[str, Any], ...] = ()
    possible_duplicate: bool = False
    context_receipt: dict[str, Any] | None = None

    def to_markdown(self) -> str:
        """Render the distilled idea graph as Obsidian-ready Markdown."""
        lines: list[str] = []

        if self.possible_duplicate and self.duplicate_candidates:
            lines.append("> [!warning] Possible Duplicate")
            lines.append("> Overlapping notes discovered in local vault scopes:")
            for cand in self.duplicate_candidates:
                title = str(cand.get("title") or cand.get("stem") or cand.get("note_id") or "")
                sim = float(cand.get("similarity", 0.0))
                rel_path = str(cand.get("rel_path") or "")
                suffix = f", `{rel_path}`" if rel_path else ""
                lines.append(f"> - [[{title}]] (similarity: {sim:.2f}{suffix})")
            lines.append("")

        lines.append("## Concepts")
        for node in self.nodes:
            lines.append(f"### {node.title}")
            lines.append(node.summary)
            meta_parts: list[str] = []
            if node.tags:
                meta_parts.append("Tags: " + " ".join(f"#{t}" for t in node.tags))
            if node.wikilinks:
                meta_parts.append("Links: " + " ".join(f"[[{w}]]" for w in node.wikilinks))
            if meta_parts:
                lines.append(" | ".join(meta_parts))
            lines.append("")

        if self.wikilinks:
            lines.append("## Links")
            lines.append(" ".join(f"[[{link}]]" for link in self.wikilinks))
            lines.append("")

        if self.tags:
            lines.append("## Tags")
            lines.append(" ".join(f"#{tag}" for tag in self.tags))
            lines.append("")

        lines.append("## Verbatim Archive")
        for raw_line in self.verbatim_archive.splitlines() or [""]:
            lines.append(f"> {raw_line}" if raw_line else ">")

        return "\n".join(lines).rstrip()


def _content_tokens(text: str) -> set[str]:
    return {
        tok
        for tok in _WORD_RE.findall(text.lower())
        if len(tok) >= 2 and tok not in _STOP_WORDS
    }


def _note_similarity(query_text: str, note: _VaultNote) -> float:
    query_tokens = _content_tokens(query_text)
    if not query_tokens:
        return 0.0
    note_text = " ".join(
        [
            note.title,
            Path(note.rel_path).stem.replace("-", " ").replace("_", " "),
            " ".join(note.tags),
            note.body,
        ]
    )
    note_tokens = _content_tokens(note_text)
    if not note_tokens:
        return 0.0
    shared = query_tokens & note_tokens
    if not shared:
        return 0.0
    jaccard = len(shared) / float(len(query_tokens | note_tokens))
    overlap = len(shared) / float(min(len(query_tokens), len(note_tokens)))
    title_tokens = _content_tokens(f"{note.title} {Path(note.rel_path).stem}")
    title_hit = (len(query_tokens & title_tokens) / float(len(title_tokens))) if title_tokens else 0.0
    score = (0.45 * overlap) + (0.35 * jaccard) + (0.20 * title_hit)
    return min(1.0, round(score, 4))


def _resolve_vault_root(
    vault_root: Path | str | None,
    obsidian_vault_root: Path | str | None,
    context_vault_root: Path | str | None,
) -> Path | None:
    candidate = (
        vault_root
        if vault_root is not None
        else (obsidian_vault_root if obsidian_vault_root is not None else context_vault_root)
    )
    if candidate is None:
        return None
    if isinstance(candidate, Path):
        return candidate
    text = str(candidate).strip()
    return Path(text) if text else None


def _normalize_scopes(scopes: Sequence[str] | None) -> tuple[str, ...]:
    if not scopes:
        return DEFAULT_CONTEXT_SCOPES
    seen: dict[str, None] = {}
    for scope in scopes:
        cleaned = str(scope).strip()
        if cleaned:
            seen[cleaned] = None
    return tuple(seen.keys()) or DEFAULT_CONTEXT_SCOPES


def _truncate_decision(raw_text: str, max_len: int = 400) -> str:
    collapsed = " ".join(raw_text.strip().split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _normalize_comb_input(inp: Any) -> dict[str, Any]:
    if isinstance(inp, Mapping):
        raw_text = str(inp.get("raw_text", ""))
        existing = tuple(inp.get("existing_concepts", ()))
        return {
            "raw_text": raw_text,
            "existing_concepts": existing,
            "s2_extractor": inp.get("s2_extractor"),
            "vault_root": _resolve_vault_root(
                inp.get("vault_root"),
                inp.get("obsidian_vault_root"),
                inp.get("context_vault_root"),
            ),
            "scopes": inp.get("scopes"),
            "app_id": str(inp.get("app_id") or DEFAULT_CONTEXT_APP_ID),
            "slot": str(inp.get("slot") or DEFAULT_CONTEXT_SLOT),
            "duplicate_threshold": float(
                inp.get("duplicate_threshold", DEFAULT_DUPLICATE_THRESHOLD)
            ),
        }
    return {
        "raw_text": str(inp),
        "existing_concepts": (),
        "s2_extractor": None,
        "vault_root": None,
        "scopes": None,
        "app_id": DEFAULT_CONTEXT_APP_ID,
        "slot": DEFAULT_CONTEXT_SLOT,
        "duplicate_threshold": DEFAULT_DUPLICATE_THRESHOLD,
    }


def _scan_vault_notes(vault_root: Path, allowed_scopes: frozenset[str]) -> list[_VaultNote]:
    """Scan local Markdown notes strictly inside granted top-level scope directories."""
    if not vault_root.is_dir():
        return []
    notes: list[_VaultNote] = []
    for scope in sorted(allowed_scopes):
        scope_dir = vault_root / scope
        if not scope_dir.is_dir():
            continue
        for md_path in sorted(scope_dir.rglob("*.md")):
            try:
                body = md_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel_path = md_path.relative_to(vault_root).as_posix()
            title = md_path.stem
            for line in body.splitlines():
                stripped = line.strip()
                if stripped.startswith("# "):
                    title = stripped[2:].strip() or title
                    break
            tags = tuple(dict.fromkeys(m.lower() for m in _TAG_RE.findall(body)))
            notes.append(
                _VaultNote(
                    note_id=rel_path,
                    title=title,
                    rel_path=rel_path,
                    tags=tags,
                    body=body,
                    scopes=(scope,),
                )
            )
    return notes


def _dedupe_tuple(*groups: Sequence[str]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for group in groups:
        for item in group:
            if item and item not in seen:
                seen[item] = None
    return tuple(seen.keys())


class IdeaDistillerSmartScript(SmartScript):
    """Distills raw ideas into atomic nodes, #tags, entities, and [[wikilinks]]."""

    pack_uri: str = "depot://library/idea-distiller"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")
    effect_row: tuple[str, ...] = ("read_only",)

    @property
    def maturity(self) -> MaturityMeta:
        """Return maturity metadata describing graduation stage, provenance, and fallback pin."""
        return MaturityMeta(
            stage=0,
            provenance="s0_deterministic",
            fallback_ref="depot://library/idea-distiller#s0",
            usage_count=0,
            expiry=None,
            reason=(
                "S0 deterministic distillation with optional local-only "
                "vault linking (effects: read_only)."
            ),
        )

    def _fence_excluding_vault_root(self, fence: Comb[Any, Any]) -> Comb[Any, Any]:
        """Run the airlock fence on payload fields while preserving local S0 vault_root."""

        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            if isinstance(inp, Mapping) and "vault_root" in inp:
                vault_root = inp["vault_root"]
                fenced_inp = {k: v for k, v in inp.items() if k != "vault_root"}
                res = fence(fenced_inp, ctx)
                if not res.ok:
                    return res
                restored = dict(res.value) if isinstance(res.value, Mapping) else fenced_inp
                restored["vault_root"] = vault_root
                return AlgebraicResult(
                    value=restored,
                    ok=True,
                    provenance=res.provenance,
                    verdict=res.verdict,
                    evidence_refs=res.evidence_refs,
                    latency_ms=res.latency_ms,
                    meta=res.meta,
                )
            return fence(inp, ctx)

        return Comb(_run, op=fence.op, meta=fence.meta, expr_dict=fence.to_expr())

    def to_comb(self) -> Comb[Any, DistilledIdeaGraph]:
        """Return a runnable algebraic Comb built from Pipe, FanOut, Fence, and Store."""
        meta = self.maturity
        normalize = Invoke("local", fn=_normalize_comb_input, meta=meta)
        fence = self._fence_excluding_vault_root(
            Fence("airlock", label="idea_local_only", meta=meta)
        )
        extract_branch = Invoke("local", fn=self._extract_local_branch, meta=meta)
        context_branch = Invoke("local", fn=self._descend_context_branch, meta=meta)
        merge = Invoke("local", fn=self._merge_branches, meta=meta)
        store = Store("put", key="idea_distiller:last_graph", meta=meta)
        return normalize >> fence >> (extract_branch | context_branch) >> merge >> store

    def _extract_tags(self, text: str) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for match in _TAG_RE.findall(text):
            seen[match.lower()] = None
        return tuple(seen.keys())

    def _extract_entities(self, text: str) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for match in _ENTITY_RE.findall(text):
            if match not in _STOP_ENTITIES:
                seen[match] = None
        return tuple(seen.keys())

    def _extract_wikilinks(
        self,
        text: str,
        existing_concepts: tuple[str, ...],
    ) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for match in _WIKILINK_RE.findall(text):
            cleaned = match.strip()
            if cleaned:
                seen[cleaned] = None
        lower_text = text.lower()
        for concept in existing_concepts:
            if concept and concept.lower() in lower_text:
                seen[concept] = None
        return tuple(seen.keys())

    def _extract_local_branch(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        raw_text = str(payload.get("raw_text", ""))
        existing_concepts = tuple(payload.get("existing_concepts", ()))
        chunks = [
            chunk.strip()
            for chunk in _SENTENCE_SPLIT_RE.split(raw_text.strip())
            if chunk.strip()
        ]
        if not chunks and raw_text.strip():
            chunks = [raw_text.strip()]

        nodes: list[ConceptNode] = []
        all_tags: dict[str, None] = {}
        all_entities: dict[str, None] = {}
        all_wikilinks: dict[str, None] = {}

        for idx, chunk in enumerate(chunks, start=1):
            tags = self._extract_tags(chunk)
            entities = self._extract_entities(chunk)
            wikilinks = self._extract_wikilinks(chunk, existing_concepts)
            for tag in tags:
                all_tags[tag] = None
            for entity in entities:
                all_entities[entity] = None
            for link in wikilinks:
                all_wikilinks[link] = None

            title_words = chunk.split()[:6]
            title = " ".join(title_words).rstrip(".,;:!?")
            nodes.append(
                ConceptNode(
                    node_id=f"concept-{idx}",
                    title=title or f"Concept {idx}",
                    summary=chunk,
                    tags=tags,
                    entities=entities,
                    wikilinks=wikilinks,
                )
            )

        return {
            "raw_text": raw_text,
            "existing_concepts": existing_concepts,
            "s2_extractor": payload.get("s2_extractor"),
            "nodes": tuple(nodes),
            "tags": tuple(all_tags.keys()),
            "entities": tuple(all_entities.keys()),
            "wikilinks": tuple(all_wikilinks.keys()),
        }

    def _descend_context_branch(self, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        vault_root = payload.get("vault_root")
        if vault_root is None:
            return None

        raw_text = str(payload.get("raw_text", ""))
        decision = _truncate_decision(raw_text)
        if not decision:
            return None

        t0 = time.perf_counter()
        active_scopes = _normalize_scopes(payload.get("scopes"))
        allowed_scopes = frozenset(active_scopes)
        app_id = str(payload.get("app_id") or DEFAULT_CONTEXT_APP_ID)
        slot = str(payload.get("slot") or DEFAULT_CONTEXT_SLOT)
        duplicate_threshold = float(
            payload.get("duplicate_threshold", DEFAULT_DUPLICATE_THRESHOLD)
        )

        notes = _scan_vault_notes(Path(vault_root), allowed_scopes)
        status = "ok" if Path(vault_root).is_dir() else "unavailable"
        stop_reason = "completed" if notes else ("vault_missing" if status == "unavailable" else "no_matches")

        ranked_matches: list[tuple[float, _VaultNote]] = []
        for note in notes:
            sim = _note_similarity(raw_text, note)
            if sim > 0.0:
                ranked_matches.append((sim, note))
        ranked_matches.sort(key=lambda pair: (-pair[0], pair[1].note_id))

        wikilinks: list[str] = []
        duplicate_candidates: list[dict[str, Any]] = []
        matched_entries: list[dict[str, Any]] = []
        for sim, note in ranked_matches:
            link_target = note.title or Path(note.rel_path).stem
            if link_target not in wikilinks:
                wikilinks.append(link_target)
            entry = {
                "note_id": note.note_id,
                "title": note.title,
                "stem": Path(note.rel_path).stem,
                "rel_path": note.rel_path,
                "similarity": sim,
                "scopes": list(note.scopes),
                "wikilink": f"[[{link_target}]]",
                "tokens": _content_tokens(
                    f"{note.title} {Path(note.rel_path).stem} {' '.join(note.tags)} {note.body}"
                ),
            }
            matched_entries.append(entry)
            if sim >= duplicate_threshold:
                duplicate_candidates.append(
                    {k: v for k, v in entry.items() if k != "tokens"}
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        context_receipt = {
            "uri": DEFAULT_CONTEXT_URI,
            "app_id": app_id,
            "slot": slot,
            "scopes": list(active_scopes),
            "processing": DEFAULT_CONTEXT_PROCESSING,
            "status": status,
            "stop_reason": stop_reason,
            "revision": 0,
            "store_reads": len(notes),
            "cache_hit": False,
            "model_calls": 0,
            "nodes_visited": len(notes),
            "direct_leaf_hits": len(ranked_matches),
            "elapsed_ms": elapsed_ms,
            "matched_notes": len(ranked_matches),
            "duplicate_threshold": duplicate_threshold,
            "judge_destination": "local_only",
            "judge_is_remote": False,
        }

        return {
            "wikilinks": tuple(wikilinks),
            "matched_entries": tuple(matched_entries),
            "duplicate_candidates": tuple(duplicate_candidates),
            "possible_duplicate": bool(duplicate_candidates),
            "context_receipt": context_receipt,
        }

    def _merge_branches(
        self,
        pair: tuple[dict[str, Any], dict[str, Any] | None],
    ) -> DistilledIdeaGraph:
        local_data, context_data = pair
        raw_text: str = local_data["raw_text"]
        existing_concepts: tuple[str, ...] = local_data["existing_concepts"]
        s2_extractor: Callable[..., Any] | None = local_data["s2_extractor"]
        nodes: tuple[ConceptNode, ...] = local_data["nodes"]
        all_tags: tuple[str, ...] = local_data["tags"]
        all_entities: tuple[str, ...] = local_data["entities"]
        all_wikilinks: tuple[str, ...] = local_data["wikilinks"]

        duplicate_candidates: tuple[dict[str, Any], ...] = ()
        possible_duplicate = False
        context_receipt: dict[str, Any] | None = None

        if context_data is not None:
            ctx_wikilinks: tuple[str, ...] = context_data["wikilinks"]
            matched_entries: tuple[dict[str, Any], ...] = context_data["matched_entries"]
            duplicate_candidates = context_data["duplicate_candidates"]
            possible_duplicate = bool(context_data["possible_duplicate"])
            context_receipt = context_data["context_receipt"]

            updated_nodes: list[ConceptNode] = []
            for node in nodes:
                node_tokens = _content_tokens(f"{node.title} {node.summary} {' '.join(node.tags)}")
                extra_links: list[str] = []
                for entry in matched_entries:
                    title = str(entry["title"])
                    if (
                        title.lower() in node.summary.lower()
                        or (node_tokens and (node_tokens & entry["tokens"]))
                    ):
                        extra_links.append(title)
                merged_links = _dedupe_tuple(node.wikilinks, extra_links)
                updated_nodes.append(
                    ConceptNode(
                        node_id=node.node_id,
                        title=node.title,
                        summary=node.summary,
                        tags=node.tags,
                        entities=node.entities,
                        wikilinks=merged_links,
                    )
                )
            nodes = tuple(updated_nodes)
            all_wikilinks = _dedupe_tuple(all_wikilinks, ctx_wikilinks)

        if s2_extractor is not None:
            enriched = s2_extractor(raw_text, nodes, existing_concepts)
            if isinstance(enriched, DistilledIdeaGraph):
                return DistilledIdeaGraph(
                    verbatim_archive=raw_text,
                    nodes=enriched.nodes,
                    tags=enriched.tags,
                    entities=enriched.entities,
                    wikilinks=_dedupe_tuple(
                        enriched.wikilinks,
                        context_data["wikilinks"] if context_data is not None else (),
                    ),
                    duplicate_candidates=duplicate_candidates,
                    possible_duplicate=possible_duplicate,
                    context_receipt=context_receipt,
                )

        return DistilledIdeaGraph(
            verbatim_archive=raw_text,
            nodes=nodes,
            tags=all_tags,
            entities=all_entities,
            wikilinks=all_wikilinks,
            duplicate_candidates=duplicate_candidates,
            possible_duplicate=possible_duplicate,
            context_receipt=context_receipt,
        )

    def distill(
        self,
        raw_text: str,
        existing_concepts: tuple[str, ...] = (),
        s2_extractor: Callable[..., Any] | None = None,
        *,
        vault_root: Path | str | None = None,
        obsidian_vault_root: Path | str | None = None,
        context_vault_root: Path | str | None = None,
        scopes: Sequence[str] | None = None,
        app_id: str = DEFAULT_CONTEXT_APP_ID,
        slot: str = DEFAULT_CONTEXT_SLOT,
        duplicate_threshold: float = DEFAULT_DUPLICATE_THRESHOLD,
    ) -> DistilledIdeaGraph:
        """Preserve verbatim text while extracting atomic concept nodes and graph links.

        When ``vault_root`` (or ``obsidian_vault_root`` / ``context_vault_root``) is
        provided, runs local-only vault linking under a ``local_only`` fence to
        discover overlapping notes inside granted scopes, inject ``[[wikilinks]]``,
        and flag potential duplicates without mutating vault files.
        """
        payload = {
            "raw_text": raw_text,
            "existing_concepts": existing_concepts,
            "s2_extractor": s2_extractor,
            "vault_root": _resolve_vault_root(
                vault_root,
                obsidian_vault_root,
                context_vault_root,
            ),
            "scopes": scopes,
            "app_id": app_id,
            "slot": slot,
            "duplicate_threshold": duplicate_threshold,
        }
        result = self.to_comb()(payload)
        if isinstance(result.value, DistilledIdeaGraph):
            return result.value
        # Fallback if airlock fence rejected input: still return a verbatim local graph.
        local_data = self._extract_local_branch(payload)
        return self._merge_branches((local_data, None))
