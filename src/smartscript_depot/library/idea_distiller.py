"""Idea distillation SmartScript producing Obsidian-ready concept graphs."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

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
_STOP_ENTITIES = frozenset({"The", "This", "That", "And", "But", "For", "With", "When", "What"})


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


class IdeaDistillerSmartScript(SmartScript):
    """Distills raw ideas into atomic nodes, #tags, entities, and [[wikilinks]]."""

    pack_uri: str = "depot://library/idea-distiller"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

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

    def distill(
        self,
        raw_text: str,
        existing_concepts: tuple[str, ...] = (),
        s2_extractor: Callable[..., Any] | None = None,
    ) -> DistilledIdeaGraph:
        """Preserve verbatim text while extracting atomic concept nodes and graph links."""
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

        if s2_extractor is not None:
            enriched = s2_extractor(raw_text, tuple(nodes), existing_concepts)
            if isinstance(enriched, DistilledIdeaGraph):
                return DistilledIdeaGraph(
                    verbatim_archive=raw_text,
                    nodes=enriched.nodes,
                    tags=enriched.tags,
                    entities=enriched.entities,
                    wikilinks=enriched.wikilinks,
                )

        return DistilledIdeaGraph(
            verbatim_archive=raw_text,
            nodes=tuple(nodes),
            tags=tuple(all_tags.keys()),
            entities=tuple(all_entities.keys()),
            wikilinks=tuple(all_wikilinks.keys()),
        )
