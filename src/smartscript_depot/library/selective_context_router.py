"""3-Gear Selective Context Router SmartScript (`depot://library/selective-context-router`).

Deterministically routes mixed living-issue memory items and specialist role
cards scoped to `(role_id, task_family, touched_globs)` under a strict
character budget (default `600` chars):

- S0 (`s0_local`, deterministic offline): scores items by role, task family,
  and glob overlap, deduplicates deterministically, and compacts strictly on
  section/word boundaries (or valid JSON boundaries) without ever cutting
  mid-word or emitting broken JSON.
- S1 (`s1_gate`, optional injected callable): reranks matched candidates when
  a live S1 client/callable is configured; reports `s1_status="skipped_no_key"`
  offline.
- S2 (`s2_fast`, optional injected callable): optionally drafts a compact
  summary strictly within the remaining budget; reports
  `s2_status="skipped_no_key"` offline.

Pure Python 3.11+ stdlib; zero outbound network calls.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.core.base import SmartScript
from smartscript_depot.core.canonical import sha256_canonical

__all__ = [
    "DEFAULT_CHAR_BUDGET",
    "VALID_ITEM_KINDS",
    "VALID_OUTPUT_FORMATS",
    "ContextItem",
    "RoutedItem",
    "SelectiveContextRequest",
    "SelectiveContextResult",
    "SelectiveContextRouterSmartScript",
    "route_selective_context",
]

DEFAULT_CHAR_BUDGET = 600
VALID_ITEM_KINDS: tuple[str, ...] = ("issue_memory", "role_card")
VALID_OUTPUT_FORMATS: tuple[str, ...] = ("sections", "json")

ItemKind = Literal["issue_memory", "role_card"]
OutputFormat = Literal["sections", "json"]

_WHITESPACE_RE = re.compile(r"\s+")
_ROLE_MATCH_SCORE = 4.0
_ROLE_WILDCARD_SCORE = 1.0
_TASK_MATCH_SCORE = 3.0
_TASK_WILDCARD_SCORE = 0.5
_GLOB_MATCH_SCORE = 2.0
_GLOB_MAX_BONUS = 4.0
_KIND_PRIORITY_BONUS = 0.25
_ELLIPSIS = "..."
_MIN_ELLIPSIS_BUDGET = 4
_WORD_BOUNDARY_CHARS = " ,;:-/"


@dataclass(frozen=True)
class ContextItem:
    """Candidate living-issue memory item or specialist role card."""

    item_id: str
    kind: ItemKind
    title: str
    content: str
    role_ids: tuple[str, ...] = ()
    task_families: tuple[str, ...] = ()
    owned_globs: tuple[str, ...] = ()
    priority: int = 0

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ContextItem:
        """Construct a typed `ContextItem` from a JSON-compatible mapping."""
        raw_kind = str(data.get("kind", "issue_memory")).strip().lower()
        kind: ItemKind = "role_card" if raw_kind == "role_card" else "issue_memory"
        return cls(
            item_id=str(data.get("item_id", "")).strip(),
            kind=kind,
            title=str(data.get("title", "")).strip(),
            content=str(data.get("content", "")).strip(),
            role_ids=_tuple_of_strings(data.get("role_ids")),
            task_families=_tuple_of_strings(data.get("task_families")),
            owned_globs=_tuple_of_strings(data.get("owned_globs")),
            priority=int(data.get("priority", 0)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "kind": self.kind,
            "title": self.title,
            "content": self.content,
            "role_ids": list(self.role_ids),
            "task_families": list(self.task_families),
            "owned_globs": list(self.owned_globs),
            "priority": self.priority,
        }


@dataclass(frozen=True)
class RoutedItem:
    """Matched item with deterministic score and matched scope reasons."""

    item: ContextItem
    score: float
    matched_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item.item_id,
            "kind": self.item.kind,
            "title": self.item.title,
            "score": self.score,
            "matched_reasons": list(self.matched_reasons),
        }


@dataclass(frozen=True)
class SelectiveContextRequest:
    """Input payload for `depot://library/selective-context-router`."""

    role_id: str
    task_family: str
    items: tuple[ContextItem, ...]
    touched_globs: tuple[str, ...] = ()
    char_budget: int = DEFAULT_CHAR_BUDGET
    output_format: OutputFormat = "sections"

    def __post_init__(self) -> None:
        if self.char_budget <= 0:
            msg = f"char_budget must be positive, got {self.char_budget}"
            raise ValueError(msg)
        if self.output_format not in VALID_OUTPUT_FORMATS:
            msg = f"Unsupported output_format: {self.output_format!r}"
            raise ValueError(msg)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> SelectiveContextRequest:
        """Build a typed request from a JSON-compatible mapping."""
        raw_items = data.get("items") or ()
        items = tuple(
            item if isinstance(item, ContextItem) else ContextItem.from_mapping(item)
            for item in raw_items
        )
        raw_budget = data.get("char_budget")
        char_budget = DEFAULT_CHAR_BUDGET if raw_budget is None else int(raw_budget)
        raw_format = str(data.get("output_format", "sections")).strip().lower()
        output_format: OutputFormat = "json" if raw_format == "json" else "sections"
        return cls(
            role_id=str(data.get("role_id", "")).strip(),
            task_family=str(data.get("task_family", "")).strip(),
            items=items,
            touched_globs=_tuple_of_strings(data.get("touched_globs")),
            char_budget=char_budget,
            output_format=output_format,
        )


@dataclass(frozen=True)
class SelectiveContextResult:
    """Routed and compacted context payload with honest gear provenance."""

    routed_text: str
    char_count: int
    char_budget: int
    output_format: OutputFormat
    role_id: str
    task_family: str
    touched_globs: tuple[str, ...]
    included_item_ids: tuple[str, ...]
    dropped_item_ids: tuple[str, ...]
    matched_count: int
    truncated: bool
    digest_sha256: str
    gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
    provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
    s1_status: Literal["skipped_no_key", "evaluated", "error"] = "skipped_no_key"
    s2_status: Literal["skipped_no_key", "completed", "error"] = "skipped_no_key"
    scored_items: tuple[RoutedItem, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "routed_text": self.routed_text,
            "char_count": self.char_count,
            "char_budget": self.char_budget,
            "output_format": self.output_format,
            "role_id": self.role_id,
            "task_family": self.task_family,
            "touched_globs": list(self.touched_globs),
            "included_item_ids": list(self.included_item_ids),
            "dropped_item_ids": list(self.dropped_item_ids),
            "matched_count": self.matched_count,
            "truncated": self.truncated,
            "digest_sha256": self.digest_sha256,
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "scored_items": [s.to_dict() for s in self.scored_items],
            "metadata": dict(self.metadata),
        }


def _tuple_of_strings(value: Any) -> tuple[str, ...]:
    if not value or isinstance(value, str | bytes):
        return ()
    return tuple(str(entry).strip() for entry in value if str(entry).strip())


def _norm_token(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", value).strip().lower()


def _norm_glob(value: str) -> str:
    return value.replace("\\", "/").lstrip("./").strip().lower()


def _globs_overlap(glob_a: str, glob_b: str) -> bool:
    norm_a = _norm_glob(glob_a)
    norm_b = _norm_glob(glob_b)
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b:
        return True
    if fnmatch.fnmatch(norm_a, norm_b) or fnmatch.fnmatch(norm_b, norm_a):
        return True
    prefix_a = norm_a.rstrip("*").rstrip("/")
    prefix_b = norm_b.rstrip("*").rstrip("/")
    return bool(
        prefix_a
        and prefix_b
        and (norm_a.startswith(prefix_b + "/") or norm_b.startswith(prefix_a + "/"))
    )


def _compact_on_word_boundary(text: str, max_chars: int) -> tuple[str, bool]:
    """Shorten `text` strictly on word boundaries; never splits a word."""
    normalized = _WHITESPACE_RE.sub(" ", text).strip()
    if max_chars <= 0:
        return "", bool(normalized)
    if len(normalized) <= max_chars:
        return normalized, False
    if max_chars < _MIN_ELLIPSIS_BUDGET:
        return "", True

    prefix = normalized[: max_chars - len(_ELLIPSIS)]
    # If the very next character is a word boundary, the prefix ends on a whole word.
    next_idx = max_chars - len(_ELLIPSIS)
    if next_idx < len(normalized) and normalized[next_idx] not in " \t\n":
        if " " not in prefix:
            return "", True
        prefix = prefix.rsplit(" ", 1)[0]

    trimmed = prefix.rstrip(_WORD_BOUNDARY_CHARS)
    if not trimmed:
        return "", True
    compacted = f"{trimmed}{_ELLIPSIS}"
    if len(compacted) > max_chars:
        return "", True
    return compacted, True


def _score_item(
    item: ContextItem,
    *,
    target_role: str,
    target_task: str,
    touched_globs: Sequence[str],
) -> RoutedItem | None:
    """Compute deterministic match score; return None when item is irrelevant."""
    score = 0.0
    reasons: list[str] = []

    item_roles = {_norm_token(r) for r in item.role_ids}
    if target_role in item_roles:
        score += _ROLE_MATCH_SCORE
        reasons.append(f"role:{target_role}")
    elif "*" in item_roles:
        score += _ROLE_WILDCARD_SCORE
        reasons.append("role:*")

    item_tasks = {_norm_token(t) for t in item.task_families}
    if target_task in item_tasks:
        score += _TASK_MATCH_SCORE
        reasons.append(f"task:{target_task}")
    elif "*" in item_tasks:
        score += _TASK_WILDCARD_SCORE
        reasons.append("task:*")

    glob_hits = 0
    if touched_globs and item.owned_globs:
        for t_glob in touched_globs:
            if any(_globs_overlap(t_glob, o_glob) for o_glob in item.owned_globs):
                glob_hits += 1
    if glob_hits:
        score += min(_GLOB_MAX_BONUS, glob_hits * _GLOB_MATCH_SCORE)
        reasons.append(f"glob_hits:{glob_hits}")

    if not reasons:
        return None

    # Require direct scope relevance (exact role, exact task, or glob overlap)
    # rather than letting wildcard-only entries crowd out scoped context.
    has_direct = (
        f"role:{target_role}" in reasons
        or f"task:{target_task}" in reasons
        or glob_hits > 0
    )
    if not has_direct:
        return None

    if item.kind == "role_card":
        score += _KIND_PRIORITY_BONUS

    return RoutedItem(
        item=item,
        score=round(score, 4),
        matched_reasons=tuple(reasons),
    )


def _format_section_line(item: ContextItem) -> str:
    tag = "role" if item.kind == "role_card" else "issue"
    title = _WHITESPACE_RE.sub(" ", item.title).strip()
    body = _WHITESPACE_RE.sub(" ", item.content).strip()
    header = f"[{tag}:{item.item_id}] {title}" if title else f"[{tag}:{item.item_id}]"
    return f"{header}: {body}" if body else header


def _compact_sections(
    matched: Sequence[RoutedItem],
    *,
    char_budget: int,
) -> tuple[str, list[str], list[str], bool]:
    """Pack matched items on section/word boundaries within `char_budget`."""
    blocks: list[str] = []
    included: list[str] = []
    dropped: list[str] = []
    truncated = False
    used = 0

    for entry in matched:
        item = entry.item
        full_block = _format_section_line(item)
        sep = "\n" if blocks else ""
        if used + len(sep) + len(full_block) <= char_budget:
            blocks.append(full_block)
            included.append(item.item_id)
            used += len(sep) + len(full_block)
            continue

        remaining = char_budget - used - len(sep)
        tag = "role" if item.kind == "role_card" else "issue"
        title = _WHITESPACE_RE.sub(" ", item.title).strip()
        prefix = f"[{tag}:{item.item_id}] {title}: " if title else f"[{tag}:{item.item_id}]: "
        body_budget = remaining - len(prefix)
        compacted_body, was_cut = _compact_on_word_boundary(item.content, body_budget)
        if compacted_body:
            block = f"{prefix}{compacted_body}"
            blocks.append(block)
            included.append(item.item_id)
            used += len(sep) + len(block)
            truncated = truncated or was_cut
        else:
            dropped.append(item.item_id)
            truncated = True

    return "\n".join(blocks), included, dropped, truncated


def _compact_json(
    matched: Sequence[RoutedItem],
    *,
    role_id: str,
    task_family: str,
    char_budget: int,
) -> tuple[str, list[str], list[str], bool]:
    """Serialize matched items as guaranteed-valid JSON within `char_budget`."""
    entries: list[dict[str, Any]] = []
    included: list[str] = []
    dropped: list[str] = []
    truncated = False

    def _dump(items_payload: list[dict[str, Any]]) -> str:
        payload = {
            "role_id": role_id,
            "task_family": task_family,
            "items": items_payload,
        }
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))

    empty_json = _dump([])
    if len(empty_json) > char_budget:
        minimal = json.dumps({"items": []}, ensure_ascii=True, separators=(",", ":"))
        text = minimal if len(minimal) <= char_budget else "{}"
        return text, [], [entry.item.item_id for entry in matched], bool(matched)

    for entry in matched:
        item = entry.item
        full_obj = {
            "id": item.item_id,
            "kind": item.kind,
            "title": _WHITESPACE_RE.sub(" ", item.title).strip(),
            "content": _WHITESPACE_RE.sub(" ", item.content).strip(),
        }
        candidate = _dump([*entries, full_obj])
        if len(candidate) <= char_budget:
            entries.append(full_obj)
            included.append(item.item_id)
            continue

        # Attempt word-boundary compaction of content while keeping valid JSON.
        skeleton = {
            "id": item.item_id,
            "kind": item.kind,
            "title": _WHITESPACE_RE.sub(" ", item.title).strip(),
            "content": "",
        }
        overhead = len(_dump([*entries, skeleton]))
        content_budget = char_budget - overhead
        compacted_content, was_cut = _compact_on_word_boundary(item.content, content_budget)
        if compacted_content:
            skeleton["content"] = compacted_content
            candidate_compact = _dump([*entries, skeleton])
            if len(candidate_compact) <= char_budget:
                entries.append(skeleton)
                included.append(item.item_id)
                truncated = truncated or was_cut
                continue

        dropped.append(item.item_id)
        truncated = True

    return _dump(entries), included, dropped, truncated


def _apply_s1_rerank(
    s1_ranker: Callable[[dict[str, Any]], Sequence[str]] | None,
    *,
    request: SelectiveContextRequest,
    matched: list[RoutedItem],
) -> tuple[list[RoutedItem], Literal["skipped_no_key", "evaluated", "error"]]:
    if s1_ranker is None:
        return matched, "skipped_no_key"
    try:
        payload = {
            "role_id": request.role_id,
            "task_family": request.task_family,
            "touched_globs": list(request.touched_globs),
            "candidates": [entry.to_dict() for entry in matched],
        }
        ordered_ids = s1_ranker(payload)
        if isinstance(ordered_ids, Sequence) and not isinstance(ordered_ids, str | bytes):
            by_id = {entry.item.item_id: entry for entry in matched}
            reordered = [by_id[str(iid)] for iid in ordered_ids if str(iid) in by_id]
            seen = {entry.item.item_id for entry in reordered}
            reordered.extend(entry for entry in matched if entry.item.item_id not in seen)
            return reordered, "evaluated"
    except Exception:  # noqa: BLE001 - honest offline degradation
        return matched, "error"
    return matched, "evaluated"


def _apply_s2_compact(
    s2_compactor: Callable[[dict[str, Any]], str] | None,
    *,
    request: SelectiveContextRequest,
    routed_text: str,
) -> tuple[str, Literal["skipped_no_key", "completed", "error"]]:
    if s2_compactor is None:
        return routed_text, "skipped_no_key"
    try:
        payload = {
            "role_id": request.role_id,
            "task_family": request.task_family,
            "char_budget": request.char_budget,
            "output_format": request.output_format,
            "routed_text": routed_text,
        }
        draft = s2_compactor(payload)
        if isinstance(draft, str) and draft.strip() and len(draft) <= request.char_budget:
            if request.output_format == "json":
                json.loads(draft)
            return draft, "completed"
    except Exception:  # noqa: BLE001 - honest offline degradation
        return routed_text, "error"
    return routed_text, "error"


class SelectiveContextRouterSmartScript(SmartScript):
    """3-Gear deterministic selective context router for roles and living issues."""

    name: str = "selective-context-router"
    version: str = "1.0.0"
    pack_uri: str = "depot://library/selective-context-router"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def run(
        self,
        request: SelectiveContextRequest,
        *,
        s1_ranker: Callable[[dict[str, Any]], Sequence[str]] | None = None,
        s2_compactor: Callable[[dict[str, Any]], str] | None = None,
    ) -> SelectiveContextResult:
        """Route and compact mixed role/issue items under `request.char_budget`."""
        target_role = _norm_token(request.role_id)
        target_task = _norm_token(request.task_family)

        matched: list[RoutedItem] = []
        filtered_out_ids: list[str] = []
        seen_ids: set[str] = set()

        for item in request.items:
            if item.item_id in seen_ids:
                continue
            seen_ids.add(item.item_id)
            scored = _score_item(
                item,
                target_role=target_role,
                target_task=target_task,
                touched_globs=request.touched_globs,
            )
            if scored is None:
                filtered_out_ids.append(item.item_id)
            else:
                matched.append(scored)

        matched.sort(key=lambda e: (-e.score, -e.item.priority, e.item.item_id))

        gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
        provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"

        matched, s1_status = _apply_s1_rerank(s1_ranker, request=request, matched=matched)
        if s1_status == "evaluated":
            gear_used = "s1_gate"
            provenance = "s1_gate"

        if request.output_format == "json":
            routed_text, included, budget_dropped, truncated = _compact_json(
                matched,
                role_id=request.role_id,
                task_family=request.task_family,
                char_budget=request.char_budget,
            )
        else:
            routed_text, included, budget_dropped, truncated = _compact_sections(
                matched,
                char_budget=request.char_budget,
            )

        s2_status: Literal["skipped_no_key", "completed", "error"] = "skipped_no_key"
        if s2_compactor is not None:
            routed_text, s2_status = _apply_s2_compact(
                s2_compactor,
                request=request,
                routed_text=routed_text,
            )
            if s2_status == "completed":
                gear_used = "s2_fast"
                provenance = "s2_fast"

        all_dropped = (*budget_dropped, *filtered_out_ids)
        digest = sha256_canonical(
            {
                "role_id": request.role_id,
                "task_family": request.task_family,
                "touched_globs": list(request.touched_globs),
                "char_budget": request.char_budget,
                "output_format": request.output_format,
                "routed_text": routed_text,
                "included": included,
            }
        )

        return SelectiveContextResult(
            routed_text=routed_text,
            char_count=len(routed_text),
            char_budget=request.char_budget,
            output_format=request.output_format,
            role_id=request.role_id,
            task_family=request.task_family,
            touched_globs=request.touched_globs,
            included_item_ids=tuple(included),
            dropped_item_ids=all_dropped,
            matched_count=len(matched),
            truncated=truncated,
            digest_sha256=digest,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            scored_items=tuple(matched),
            metadata={"filtered_out_count": len(filtered_out_ids)},
        )


def route_selective_context(
    *,
    role_id: str,
    task_family: str,
    items: Sequence[ContextItem | Mapping[str, Any]],
    touched_globs: Sequence[str] = (),
    char_budget: int = DEFAULT_CHAR_BUDGET,
    output_format: OutputFormat = "sections",
    s1_ranker: Callable[[dict[str, Any]], Sequence[str]] | None = None,
    s2_compactor: Callable[[dict[str, Any]], str] | None = None,
) -> SelectiveContextResult:
    """Convenience entrypoint for `SelectiveContextRouterSmartScript`."""
    coerced = tuple(
        item if isinstance(item, ContextItem) else ContextItem.from_mapping(item)
        for item in items
    )
    request = SelectiveContextRequest(
        role_id=role_id,
        task_family=task_family,
        items=coerced,
        touched_globs=tuple(touched_globs),
        char_budget=char_budget,
        output_format=output_format,
    )
    return SelectiveContextRouterSmartScript().run(
        request,
        s1_ranker=s1_ranker,
        s2_compactor=s2_compactor,
    )
