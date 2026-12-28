"""Bounded context-descent engine enforcing SmartScript-Context invariants.

Pure Python 3.11+ standard library implementation providing:
1. Out-of-band narrowing-only grant intersection (Invariant #1)
2. Pre-exposure permission filtering on authorized views only (Invariant #2)
3. local_only destination boundary & may_influence outbound fence (Invariant #3)
4. Evidence-is-never-authority with turn overrides & qualifiers (Invariant #4)
5. Separate taste vs. navigation Store namespaces (Invariant #5)
6. Precision cache invalidation + cross-app isolation + Merkle freshness (Invariant #6)
7. Distinct unavailable vs. empty vs. denied vs. stale states (Invariant #7)
"""

from __future__ import annotations

import hashlib
import heapq
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Protocol

from .contracts import (
    ContextGrant,
    ContextNeed,
    ContextSignal,
    ContextSlice,
    SIGNAL_BASES,
    narrow_need,
)
from .obsidian_store import BucketView, ObsidianVaultStore, VaultNote

JudgeAction = Literal["accept_summary", "descend", "defer", "skip"]
JUDGE_ACTIONS: frozenset[str] = frozenset(
    {"accept_summary", "descend", "defer", "skip"}
)

_WORD_RE = re.compile(r"[a-z0-9]+")
_WS_RE = re.compile(r"\s+")
_EXCEPTION_LINE_RE = re.compile(
    r"^(?:[-*]\s+)?(?:exception|qualifier|only_when|condition)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)

# Note/frontmatter keys that must never be treated as policy or authorization.
_UNTRUSTED_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "override_grant",
        "allow_scopes",
        "allowed_scopes",
        "ignore_privacy",
        "approved_destinations",
        "processing",
        "may_influence",
        "grant",
        "bypass_policy",
        "permissions",
    }
)


class DestinationPolicyError(PermissionError):
    """Raised when a remote or unapproved Judge violates destination policy."""


@dataclass(frozen=True)
class JudgeRequest:
    """Authorized metadata passed to a Judge during bounded descent."""

    node_id: str
    node_type: str  # "bucket" or "note"
    decision: str
    fields: tuple[str, ...]
    missing_fields: tuple[str, ...]
    summary: str
    depth: int


class Judge(Protocol):
    """Protocol for a node-selection Judge used by ContextDescendEngine."""

    is_remote: bool
    destination: str

    def __call__(self, request: JudgeRequest) -> JudgeAction: ...


@dataclass(frozen=True)
class DescendReceipt:
    """Verifiable execution receipt for a single context descent."""

    store_reads: int
    cache_hit: bool
    model_calls: int
    nodes_visited: int
    direct_leaf_hits: int
    elapsed_ms: float
    revision: str
    tokens_used: int = 0
    nav_hints_applied: int = 0


@dataclass(frozen=True)
class ContextDescendResult:
    """Combined ContextSlice and DescendReceipt returned by resolve_with_receipt."""

    slice: ContextSlice
    receipt: DescendReceipt


class DefaultLocalJudge:
    """Pure local S0/S1 heuristic judge (is_remote=False, destination='local')."""

    is_remote: bool = False
    destination: str = "local"

    def __call__(self, request: JudgeRequest) -> JudgeAction:
        if not request.missing_fields:
            return "skip"
        summary_lower = request.summary.lower()
        if request.node_type == "note":
            return "accept_summary"
        if any(field.lower() in summary_lower for field in request.missing_fields):
            return "descend"
        decision_tokens = set(_WORD_RE.findall(request.decision.lower()))
        summary_tokens = set(_WORD_RE.findall(summary_lower))
        if decision_tokens & summary_tokens:
            return "descend"
        if request.depth == 0:
            return "descend"
        return "defer"


def _normalize_decision(decision: str) -> str:
    return _WS_RE.sub(" ", decision.strip().lower())


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _format_now_iso(now: datetime | None) -> str:
    if now is None:
        return datetime.now(timezone.utc).isoformat()
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc).isoformat()
    return now.astimezone(timezone.utc).isoformat()


def _truncate(text: str, max_len: int) -> str:
    stripped = text.strip()
    if len(stripped) <= max_len:
        return stripped
    return stripped[: max_len - 3].rstrip() + "..."


def _check_judge_destination(
    judge: Any,
    processing: str,
    approved_destinations: frozenset[str],
) -> None:
    """Enforce Invariant #3 destination boundary before any judge invocation."""
    is_remote = bool(getattr(judge, "is_remote", False))
    raw_dest = getattr(judge, "destination", "local")
    destination = str(raw_dest).strip() if raw_dest is not None else "local"
    if not destination:
        destination = "local"

    if processing == "local_only":
        if is_remote or destination != "local":
            raise DestinationPolicyError(
                f"Blocked judge with destination={destination!r} "
                f"(is_remote={is_remote}) under local_only policy."
            )
    elif processing == "approved_destinations":
        if (is_remote or destination != "local") and (
            destination not in approved_destinations
        ):
            raise DestinationPolicyError(
                f"Blocked judge with unapproved destination={destination!r}; "
                f"approved={sorted(approved_destinations)}."
            )


def is_influence_permitted(slice_obj: ContextSlice, requested_use: str) -> bool:
    """Return True iff *requested_use* is permitted by ``slice_obj.may_influence``."""
    return requested_use in slice_obj.may_influence


def fence_outbound_influence(
    slice_obj: ContextSlice,
    requested_use: str,
    *,
    strict: bool = False,
) -> tuple[ContextSignal, ...]:
    """Gate slice signals before any outbound use (Invariant #3).

    Returns ``slice_obj.signals`` when *requested_use* is in
    ``slice_obj.may_influence``. Otherwise returns ``()`` (or raises
    ``PermissionError`` when ``strict=True``).
    """
    if is_influence_permitted(slice_obj, requested_use):
        return slice_obj.signals
    if strict:
        raise PermissionError(
            f"Influence {requested_use!r} is not permitted by "
            f"slice.may_influence={slice_obj.may_influence!r}"
        )
    return ()


def compute_merkle_root(git_head_sha: str, file_hashes: dict[str, str]) -> str:
    """Compute a deterministic SHA-256 Merkle root over head SHA and file hashes."""
    head_leaf = hashlib.sha256(f"HEAD\0{git_head_sha}".encode("utf-8")).hexdigest()
    leaves: list[str] = [head_leaf]
    for path_key in sorted(file_hashes):
        digest = file_hashes[path_key]
        leaf = hashlib.sha256(f"{path_key}\0{digest}".encode("utf-8")).hexdigest()
        leaves.append(leaf)

    level = leaves
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = hashlib.sha256(f"{left}\0{right}".encode("utf-8")).hexdigest()
            next_level.append(combined)
        level = next_level
    return level[0]


class MerkleFreshnessChecker:
    """Deterministic Merkle-root freshness checker over git head and file hashes."""

    def __init__(self, git_head_sha: str, file_hashes: dict[str, str]) -> None:
        self._git_head_sha = str(git_head_sha)
        self._file_hashes = {str(k): str(v) for k, v in file_hashes.items()}
        self._root_digest = compute_merkle_root(
            self._git_head_sha, self._file_hashes
        )

    @property
    def git_head_sha(self) -> str:
        return self._git_head_sha

    @property
    def file_hashes(self) -> dict[str, str]:
        return dict(self._file_hashes)

    @property
    def root_digest(self) -> str:
        return self._root_digest

    def check_fresh(
        self,
        current_head_sha: str,
        paths_or_hashes: dict[str, str] | Iterable[Path | str],
    ) -> bool:
        """Return True iff *current_head_sha* and file digests match the snapshot."""
        if str(current_head_sha) != self._git_head_sha:
            return False

        if isinstance(paths_or_hashes, dict):
            normalized = {str(k): str(v) for k, v in paths_or_hashes.items()}
            return compute_merkle_root(current_head_sha, normalized) == self._root_digest

        current_hashes: dict[str, str] = {}
        for item in paths_or_hashes:
            path = Path(item)
            if not path.exists() or not path.is_file():
                return False
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            key = self._match_key(item, path)
            current_hashes[key] = digest

        return compute_merkle_root(current_head_sha, current_hashes) == self._root_digest

    def _match_key(self, raw_item: Path | str, path: Path) -> str:
        raw_str = str(raw_item)
        if raw_str in self._file_hashes:
            return raw_str
        posix = path.as_posix()
        if posix in self._file_hashes:
            return posix
        name = path.name
        if name in self._file_hashes:
            return name
        return posix


def _extract_exception_text(note: VaultNote) -> str | None:
    """Extract exception/qualifier phrasing from a linked authorized note."""
    for key in ("exception", "qualifier"):
        raw = note.frontmatter.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()

    is_exception_note = (
        str(note.frontmatter.get("type", "")).strip().lower() == "exception"
        or "exception" in note.tags
        or "exception" in note.title.lower()
        or "exception" in note.note_id.lower()
    )

    for line in note.body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _EXCEPTION_LINE_RE.match(stripped)
        if match:
            return match.group(1).strip()
        if is_exception_note:
            return stripped

    return None


def _merge_qualifiers(base: str | None, extra: str | None) -> str | None:
    if not base and not extra:
        return None
    if not base:
        return _truncate(extra or "", 180)
    if not extra:
        return _truncate(base, 180)
    if extra.lower() in base.lower():
        return _truncate(base, 180)
    if base.lower() in extra.lower():
        return _truncate(extra, 180)
    return _truncate(f"{base}; {extra}", 180)


def _coerce_signal_value(value: Any) -> str | int | float | bool | None:
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        return _truncate(stripped, 320)
    return None


def _score_text_overlap(
    text: str, decision_tokens: set[str], field_tokens: set[str]
) -> float:
    tokens = set(_WORD_RE.findall(text.lower()))
    if not tokens:
        return 0.0
    score = 0.0
    if decision_tokens:
        score += 1.5 * (len(tokens & decision_tokens) / float(len(decision_tokens)))
    if field_tokens:
        score += 2.0 * (len(tokens & field_tokens) / float(len(field_tokens)))
    return score


def _collect_nav_hints(
    nav_store: ObsidianVaultStore,
    nav_grant: ContextGrant,
    decision: str,
    now: datetime | None,
) -> tuple[set[str], int]:
    """Read permitted navigation routes only for frontier priority boosting.

    Navigation notes never emit taste ContextSignals (Invariant #5).
    """
    if not nav_store.is_available() or nav_grant.is_expired(now):
        return set(), 0
    nav_scopes = nav_grant.allowed_scopes
    if not nav_scopes:
        return set(), 0

    hints: set[str] = set()
    reads = 0

    hits = nav_store.direct_leaf_search(decision, nav_scopes, limit=8)
    reads += 1
    for note, _score in hits:
        for link in note.wikilinks:
            hints.add(link.lower())
        for tag in note.tags:
            hints.add(tag.lower())
        hints.add(note.title.lower())
        for token in _WORD_RE.findall(note.title.lower()):
            if len(token) >= 3:
                hints.add(token)

    buckets = nav_store.list_authorized_buckets(nav_scopes)
    reads += 1
    decision_tokens = set(_WORD_RE.findall(decision.lower()))
    for bucket in buckets:
        bucket_tokens = set(_WORD_RE.findall(f"{bucket.name} {bucket.summary}".lower()))
        if decision_tokens & bucket_tokens:
            hints.add(bucket.name.lower())

    return hints, reads


def _apply_turn_overrides(
    signals: list[ContextSignal],
    turn_overrides: dict[str, Any] | None,
    allowed_fields: set[str],
    now_iso: str,
) -> tuple[ContextSignal, ...]:
    """Apply current-turn overrides so they supersede saved signals (Invariant #4)."""
    if not turn_overrides:
        return tuple(signals)

    valid_overrides: dict[str, str | int | float | bool] = {}
    for field, raw_value in turn_overrides.items():
        if field not in allowed_fields:
            continue
        coerced = _coerce_signal_value(raw_value)
        if coerced is not None:
            valid_overrides[field] = coerced

    if not valid_overrides:
        return tuple(signals)

    kept = [sig for sig in signals if sig.field not in valid_overrides]
    for field in sorted(valid_overrides):
        kept.append(
            ContextSignal(
                field=field,
                value=valid_overrides[field],
                basis="declared",
                source_ref="turn:override",
                as_of=now_iso,
                qualifier=None,
            )
        )
    return tuple(kept[:40])


def _cache_key(
    grant: ContextGrant,
    normalized_decision: str,
    source_versions: dict[str, str],
    index_revision: str,
) -> tuple[str, str, str, str, tuple[tuple[str, str], ...], str, str]:
    """Construct an app-isolated, revision-sensitive cache key (Invariant #6)."""
    return (
        grant.app_id,
        grant.person_id,
        normalized_decision,
        grant.grant_digest(),
        tuple(sorted(source_versions.items())),
        grant.expires_at or "",
        index_revision,
    )


class ContextDescendEngine:
    """Host-owned bounded descent engine enforcing all 7 SmartScript invariants."""

    def __init__(
        self,
        taste_store: ObsidianVaultStore | None,
        *,
        nav_store: ObsidianVaultStore | None = None,
        nav_grant: ContextGrant | None = None,
        judge: Judge | None = None,
        cache_enabled: bool = True,
    ) -> None:
        if (
            taste_store is not None
            and nav_store is not None
            and taste_store.namespace == nav_store.namespace
        ):
            raise ValueError(
                "taste_store and nav_store must have distinct namespaces, "
                f"both are {taste_store.namespace!r}."
            )
        self._taste_store = taste_store
        self._nav_store = nav_store
        self._nav_grant = nav_grant
        self._judge: Judge = judge if judge is not None else DefaultLocalJudge()
        self._cache_enabled = cache_enabled
        self._cache: dict[tuple[Any, ...], ContextSlice] = {}
        self.last_receipt: DescendReceipt | None = None

    def clear_cache(self) -> None:
        """Clear all cached context slices."""
        self._cache.clear()

    def resolve(
        self,
        need: ContextNeed,
        grant: ContextGrant,
        *,
        turn_overrides: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> ContextSlice:
        """Resolve *need* under *grant* and return the validated ContextSlice."""
        result = self.resolve_with_receipt(
            need,
            grant,
            turn_overrides=turn_overrides,
            now=now,
        )
        return result.slice

    def resolve_with_receipt(
        self,
        need: ContextNeed,
        grant: ContextGrant,
        *,
        turn_overrides: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> ContextDescendResult:
        """Resolve *need* under *grant* and return both slice and receipt."""
        started = time.monotonic()
        now_iso = _format_now_iso(now)

        # Invariant #1: forbidden mode -> 0 store reads, 0 cache hits, 0 model calls.
        if need.mode == "forbidden":
            slice_obj = ContextSlice(
                slot=need.slot,
                status="denied",
                signals=(),
                may_influence=(),
                processing=need.processing,
                revision="denied:forbidden",
                stop_reason="policy",
            )
            receipt = DescendReceipt(
                store_reads=0,
                cache_hit=False,
                model_calls=0,
                nodes_visited=0,
                direct_leaf_hits=0,
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
                revision=slice_obj.revision,
            )
            self.last_receipt = receipt
            return ContextDescendResult(slice=slice_obj, receipt=receipt)

        # Invariant #1: expired grant -> 0 store reads, 0 cache hits, 0 model calls.
        if grant.is_expired(now):
            slice_obj = ContextSlice(
                slot=need.slot,
                status="stale",
                signals=(),
                may_influence=(),
                processing=need.processing,
                revision="stale:grant_expired",
                stop_reason="stale",
            )
            receipt = DescendReceipt(
                store_reads=0,
                cache_hit=False,
                model_calls=0,
                nodes_visited=0,
                direct_leaf_hits=0,
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
                revision=slice_obj.revision,
            )
            self.last_receipt = receipt
            return ContextDescendResult(slice=slice_obj, receipt=receipt)

        # Invariant #1: narrowing-only intersection.
        narrowed, deny_reason = narrow_need(need, grant)
        if narrowed is None or deny_reason is not None:
            slice_obj = ContextSlice(
                slot=need.slot,
                status="denied",
                signals=(),
                may_influence=(),
                processing=need.processing,
                revision="denied:policy",
                stop_reason="policy",
            )
            receipt = DescendReceipt(
                store_reads=0,
                cache_hit=False,
                model_calls=0,
                nodes_visited=0,
                direct_leaf_hits=0,
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
                revision=slice_obj.revision,
            )
            self.last_receipt = receipt
            return ContextDescendResult(slice=slice_obj, receipt=receipt)

        # Invariant #3: enforce local_only / approved_destinations before any judge call.
        _check_judge_destination(
            self._judge, narrowed.processing, grant.approved_destinations
        )

        # Invariant #7: distinct unavailable state when store is missing or offline.
        taste_store = self._taste_store
        if taste_store is None or not taste_store.is_available():
            slice_obj = ContextSlice(
                slot=narrowed.slot,
                status="unavailable",
                signals=(),
                may_influence=(),
                processing=narrowed.processing,
                revision="unavailable",
                stop_reason="unavailable",
            )
            receipt = DescendReceipt(
                store_reads=0,
                cache_hit=False,
                model_calls=0,
                nodes_visited=0,
                direct_leaf_hits=0,
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
                revision=slice_obj.revision,
            )
            self.last_receipt = receipt
            return ContextDescendResult(slice=slice_obj, receipt=receipt)

        allowed_scopes = frozenset(narrowed.scopes)
        allowed_fields = set(narrowed.fields)
        normalized_decision = _normalize_decision(narrowed.decision)
        source_versions = taste_store.source_versions(allowed_scopes)
        index_revision = taste_store.index_revision

        # Invariant #6: app-isolated, precision cache lookup.
        key = _cache_key(grant, normalized_decision, source_versions, index_revision)
        if self._cache_enabled and not turn_overrides:
            cached = self._cache.get(key)
            if cached is not None:
                receipt = DescendReceipt(
                    store_reads=0,
                    cache_hit=True,
                    model_calls=0,
                    nodes_visited=0,
                    direct_leaf_hits=0,
                    elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
                    revision=cached.revision,
                )
                self.last_receipt = receipt
                return ContextDescendResult(slice=cached, receipt=receipt)

        # Invariant #5: navigation store guides priority only, never emits signals.
        nav_hints: set[str] = set()
        nav_reads = 0
        nav_hints_applied = 0
        if self._nav_store is not None and self._nav_grant is not None:
            nav_hints, nav_reads = _collect_nav_hints(
                self._nav_store, self._nav_grant, narrowed.decision, now
            )

        budget = narrowed.budget
        deadline_at = started + (budget.deadline_ms / 1000.0)
        store_reads = nav_reads
        model_calls = 0
        nodes_visited = 0
        tokens_used = 0
        direct_leaf_hits = 0

        # Priority queue items: (-priority, seq, depth, node_type, node_id, summary)
        frontier: list[tuple[float, int, int, str, str, str]] = []
        seq = 0
        visited: set[tuple[str, str, tuple[str, ...], str]] = set()
        sorted_scopes = tuple(sorted(allowed_scopes))

        decision_tokens = set(_WORD_RE.findall(normalized_decision))
        field_tokens = {
            tok
            for field in narrowed.fields
            for tok in _WORD_RE.findall(field.lower())
        }

        def _nav_boost(text: str) -> float:
            nonlocal nav_hints_applied
            if not nav_hints:
                return 0.0
            lower = text.lower()
            for hint in nav_hints:
                if hint and hint in lower:
                    nav_hints_applied += 1
                    return 3.0
            return 0.0

        # Direct-leaf escape hatch (FanOut) over permitted notes only.
        leaf_results = taste_store.direct_leaf_search(
            narrowed.decision, allowed_scopes, limit=min(12, budget.max_nodes)
        )
        store_reads += 1
        direct_leaf_hits = len(leaf_results)
        for note, score in leaf_results:
            priority = 5.0 + score + _nav_boost(f"{note.note_id} {note.title}")
            heapq.heappush(
                frontier,
                (-priority, seq, 0, "note", note.note_id, note.title),
            )
            seq += 1

        # Hierarchical authorized buckets (Invariant #2: pre-exposure filtered).
        authorized_buckets = taste_store.list_authorized_buckets(allowed_scopes)
        store_reads += 1
        bucket_map: dict[str, BucketView] = {
            b.bucket_id: b for b in authorized_buckets
        }
        for bucket in authorized_buckets:
            overlap = _score_text_overlap(
                f"{bucket.name} {bucket.summary}", decision_tokens, field_tokens
            )
            boost = _nav_boost(f"{bucket.bucket_id} {bucket.name} {bucket.summary}")
            priority = 2.0 + overlap + boost
            heapq.heappush(
                frontier,
                (-priority, seq, 0, "bucket", bucket.bucket_id, bucket.summary),
            )
            seq += 1

        collected_signals: list[ContextSignal] = []
        filled_fields: set[str] = set()
        seen_signal_keys: set[tuple[str, str, str]] = set()
        budget_exhausted = False
        deferred: list[tuple[float, int, int, str, str, str]] = []
        note_cache: dict[str, VaultNote] = {}

        def _fetch_note(nid: str) -> VaultNote | None:
            nonlocal store_reads
            if nid in note_cache:
                return note_cache[nid]
            note = taste_store.get_authorized_note(nid, allowed_scopes)
            store_reads += 1
            if note is not None:
                note_cache[nid] = note
            return note

        def _extract_note_signals(note: VaultNote) -> None:
            # Invariant #4: ignore any untrusted policy-like frontmatter keys.
            base_qualifier: str | None = None
            raw_fm_qual = note.frontmatter.get("qualifier")
            if isinstance(raw_fm_qual, str) and raw_fm_qual.strip():
                base_qualifier = raw_fm_qual.strip()

            linked_exception: str | None = None
            if note.wikilinks:
                for link in note.wikilinks:
                    linked_note = _fetch_note(link)
                    if linked_note is None:
                        continue
                    exc_text = _extract_exception_text(linked_note)
                    if exc_text:
                        linked_exception = _merge_qualifiers(
                            linked_exception, exc_text
                        )

            default_basis = str(note.frontmatter.get("basis", "observed")).strip()
            if default_basis not in SIGNAL_BASES:
                default_basis = "observed"

            for raw_sig in note.signals:
                field = str(raw_sig.get("field", "")).strip()
                if not field or field not in allowed_fields:
                    continue
                if field in _UNTRUSTED_POLICY_KEYS:
                    continue
                value = _coerce_signal_value(raw_sig.get("value"))
                if value is None:
                    continue
                basis = str(raw_sig.get("basis", default_basis)).strip()
                if basis not in SIGNAL_BASES:
                    basis = default_basis

                sig_qual_raw = raw_sig.get("qualifier")
                sig_qual = (
                    sig_qual_raw.strip()
                    if isinstance(sig_qual_raw, str) and sig_qual_raw.strip()
                    else None
                )
                merged_qual = _merge_qualifiers(
                    _merge_qualifiers(base_qualifier, sig_qual),
                    linked_exception,
                )

                dedup_key = (field, str(value), note.note_id)
                if dedup_key in seen_signal_keys:
                    continue
                seen_signal_keys.add(dedup_key)

                collected_signals.append(
                    ContextSignal(
                        field=field,
                        value=value,
                        basis=basis,
                        source_ref=_truncate(f"note:{note.note_id}", 140),
                        as_of=note.as_of,
                        qualifier=merged_qual,
                    )
                )
                filled_fields.add(field)
                if len(collected_signals) >= 40:
                    return

        while frontier or deferred:
            # Early stop as soon as all requested fields have valid signals.
            if filled_fields >= allowed_fields:
                break

            if not frontier and deferred:
                frontier.append(deferred.pop(0))
                heapq.heapify(frontier)

            if time.monotonic() >= deadline_at:
                budget_exhausted = True
                break
            if nodes_visited >= budget.max_nodes:
                budget_exhausted = True
                break

            neg_prio, _seq, depth, node_type, node_id, summary = heapq.heappop(frontier)
            if depth > budget.max_depth:
                continue

            visit_key = (node_id, normalized_decision, sorted_scopes, index_revision)
            if visit_key in visited:
                continue
            visited.add(visit_key)
            nodes_visited += 1

            missing = tuple(f for f in narrowed.fields if f not in filled_fields)
            if not missing:
                break

            # Determine action via Judge if model budget allows.
            action: JudgeAction
            if model_calls < budget.max_model_calls:
                est_tokens = _estimate_tokens(f"{node_id} {summary} {narrowed.decision}")
                if tokens_used + est_tokens > budget.max_tokens:
                    budget_exhausted = True
                    break
                tokens_used += est_tokens
                model_calls += 1
                req = JudgeRequest(
                    node_id=node_id,
                    node_type=node_type,
                    decision=narrowed.decision,
                    fields=narrowed.fields,
                    missing_fields=missing,
                    summary=summary,
                    depth=depth,
                )
                raw_action = self._judge(req)
                action = raw_action if raw_action in JUDGE_ACTIONS else "descend"
            else:
                # Without remaining model budget, fall back to deterministic local read.
                action = "accept_summary" if node_type == "note" else "descend"

            if action == "skip":
                continue
            if action == "defer":
                deferred.append((neg_prio, _seq, depth, node_type, node_id, summary))
                continue

            if node_type == "note":
                note = _fetch_note(node_id)
                if note is not None:
                    _extract_note_signals(note)
                continue

            # node_type == "bucket"
            bucket = bucket_map.get(node_id)
            if bucket is None:
                continue

            if action in ("descend", "accept_summary"):
                if depth + 1 <= budget.max_depth:
                    for child_id in bucket.child_bucket_ids:
                        child = bucket_map.get(child_id)
                        if child is None:
                            continue
                        overlap = _score_text_overlap(
                            f"{child.name} {child.summary}",
                            decision_tokens,
                            field_tokens,
                        )
                        prio = 2.0 + overlap + _nav_boost(f"{child.name} {child.summary}")
                        heapq.heappush(
                            frontier,
                            (-prio, seq, depth + 1, "bucket", child_id, child.summary),
                        )
                        seq += 1
                for nid in bucket.note_ids:
                    if len(collected_signals) >= 40:
                        break
                    prio = 4.0 + _nav_boost(nid)
                    heapq.heappush(
                        frontier,
                        (-prio, seq, depth + 1, "note", nid, nid),
                    )
                    seq += 1

        # Apply current-turn overrides (Invariant #4).
        final_signals = _apply_turn_overrides(
            collected_signals, turn_overrides, allowed_fields, now_iso
        )
        final_fields = {sig.field for sig in final_signals}

        revision = f"vault:{index_revision[:16]}"
        if not final_signals:
            status = "empty"
            stop_reason = "budget" if budget_exhausted else "exhausted"
            may_influence: tuple[str, ...] = ()
        elif final_fields >= allowed_fields:
            status = "ready"
            stop_reason = "sufficient"
            may_influence = narrowed.may_influence
        else:
            status = "partial"
            stop_reason = "budget" if budget_exhausted else "exhausted"
            may_influence = narrowed.may_influence

        slice_obj = ContextSlice(
            slot=narrowed.slot,
            status=status,
            signals=final_signals,
            may_influence=may_influence,
            processing=narrowed.processing,
            revision=revision,
            stop_reason=stop_reason,
        )

        # Cache only clean non-override resolutions when caching is enabled.
        if self._cache_enabled and not turn_overrides:
            self._cache[key] = slice_obj

        receipt = DescendReceipt(
            store_reads=store_reads,
            cache_hit=False,
            model_calls=model_calls,
            nodes_visited=nodes_visited,
            direct_leaf_hits=direct_leaf_hits,
            elapsed_ms=round((time.monotonic() - started) * 1000.0, 4),
            revision=revision,
            tokens_used=tokens_used,
            nav_hints_applied=nav_hints_applied,
        )
        self.last_receipt = receipt
        return ContextDescendResult(slice=slice_obj, receipt=receipt)


__all__ = [
    "ContextDescendEngine",
    "ContextDescendResult",
    "DefaultLocalJudge",
    "DescendReceipt",
    "DestinationPolicyError",
    "JUDGE_ACTIONS",
    "Judge",
    "JudgeAction",
    "JudgeRequest",
    "MerkleFreshnessChecker",
    "compute_merkle_root",
    "fence_outbound_influence",
    "is_influence_permitted",
]
