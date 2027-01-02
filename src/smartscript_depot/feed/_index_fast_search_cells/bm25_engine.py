"""Warm inverted-token BM25 search engine and linear-scan fallback.

Pure Python 3.11+ stdlib internal cell extracted from ``_index_fast_search``.
"""

from __future__ import annotations

import hashlib
import heapq
import math
import time
from collections.abc import Mapping, Sequence
from typing import Any

from smartscript_depot.feed._index_fast_search_cells.models import (
    _ALL_TOKENS_BONUS,
    _BM25_B,
    _BM25_K1,
    _EXACT_ID_BONUS,
    _PREFIX_ID_BONUS,
    _SCORE_PRECISION,
    FastSearchHit,
    FastSearchReceipt,
    _build_indexed_doc,
    _exact_prefix_bonus,
    _IndexedDoc,
    _iter_manifest_entries,
    _matches_filters,
    _normalize_filter,
    _sort_and_build_hits,
    _tokenize_text,
    _validate_limit,
    compute_manifest_fingerprint,
)

__all__ = [
    "InvertedPackSearchIndex",
    "_linear_scan_search",
]


class InvertedPackSearchIndex:
    """Warm inverted-token index supporting deterministic local & federated pack search."""

    def __init__(
        self,
        *,
        index_digest: str = "",
        source_mtime_ns: int | None = None,
        scope: str = "local",
        sources_searched: tuple[str, ...] = (),
    ) -> None:
        self.index_digest = index_digest
        self.source_mtime_ns = source_mtime_ns
        self.scope = scope
        self.sources_searched = sources_searched

        self._key_to_id: dict[str, int] = {}
        self._id_to_doc: list[_IndexedDoc | None] = []
        self._free_ids: list[int] = []
        self._postings: dict[str, dict[int, float]] = {}
        self._exact_id: dict[str, set[int]] = {}
        self._by_namespace: dict[str, set[int]] = {}
        self._by_tag: dict[str, set[int]] = {}
        self._by_capability: dict[str, set[int]] = {}
        self._by_trust_tier: dict[str, set[int]] = {}
        self._total_doc_len = 0.0

        self._compiled_dirty = True
        self._compiled_postings: dict[str, tuple[tuple[int, ...], tuple[float, ...]]] = {}
        self._doc_rank: list[int] = []
        self._rank_to_id: tuple[int, ...] = ()

    @property
    def doc_count(self) -> int:
        """Number of indexed pack documents."""
        return len(self._key_to_id)

    @property
    def token_count(self) -> int:
        """Number of unique tokens in the inverted index."""
        return len(self._postings)

    def _add_doc(self, doc: _IndexedDoc) -> None:
        if doc.doc_key in self._key_to_id:
            self._remove_doc_key(doc.doc_key)

        if self._free_ids:
            doc_id = self._free_ids.pop()
            self._id_to_doc[doc_id] = doc
        else:
            doc_id = len(self._id_to_doc)
            self._id_to_doc.append(doc)

        self._key_to_id[doc.doc_key] = doc_id
        self._total_doc_len += doc.doc_len
        self._compiled_dirty = True

        for token, weight in doc.token_weights.items():
            self._postings.setdefault(token, {})[doc_id] = weight

        for exact_key in {doc.pack_id_lower, doc.uri_lower, doc.bare_id_lower}:
            if exact_key:
                self._exact_id.setdefault(exact_key, set()).add(doc_id)

        self._by_namespace.setdefault(doc.namespace_lower, set()).add(doc_id)
        self._by_trust_tier.setdefault(doc.trust_tier_lower, set()).add(doc_id)
        for tag in doc.tags_lower:
            self._by_tag.setdefault(tag, set()).add(doc_id)
        for cap in doc.capabilities_lower:
            self._by_capability.setdefault(cap, set()).add(doc_id)

    def _remove_doc_key(self, doc_key: str) -> None:
        doc_id = self._key_to_id.pop(doc_key, None)
        if doc_id is None:
            return
        old = self._id_to_doc[doc_id]
        self._id_to_doc[doc_id] = None
        self._free_ids.append(doc_id)
        if old is None:
            return

        self._total_doc_len = max(0.0, self._total_doc_len - old.doc_len)
        self._compiled_dirty = True

        for token in old.token_weights:
            bucket = self._postings.get(token)
            if bucket is not None:
                bucket.pop(doc_id, None)
                if not bucket:
                    del self._postings[token]

        for exact_key in {old.pack_id_lower, old.uri_lower, old.bare_id_lower}:
            bucket_set = self._exact_id.get(exact_key)
            if bucket_set is not None:
                bucket_set.discard(doc_id)
                if not bucket_set:
                    del self._exact_id[exact_key]

        ns_set = self._by_namespace.get(old.namespace_lower)
        if ns_set is not None:
            ns_set.discard(doc_id)
            if not ns_set:
                del self._by_namespace[old.namespace_lower]

        tier_set = self._by_trust_tier.get(old.trust_tier_lower)
        if tier_set is not None:
            tier_set.discard(doc_id)
            if not tier_set:
                del self._by_trust_tier[old.trust_tier_lower]

        for tag in old.tags_lower:
            tag_set = self._by_tag.get(tag)
            if tag_set is not None:
                tag_set.discard(doc_id)
                if not tag_set:
                    del self._by_tag[tag]

        for cap in old.capabilities_lower:
            cap_set = self._by_capability.get(cap)
            if cap_set is not None:
                cap_set.discard(doc_id)
                if not cap_set:
                    del self._by_capability[cap]

    def _ensure_compiled(self) -> None:
        if not self._compiled_dirty:
            return

        n_slots = len(self._id_to_doc)
        n_docs = len(self._key_to_id)
        avg_dl = (self._total_doc_len / n_docs) if n_docs > 0 else 1.0
        k1_plus_1 = _BM25_K1 + 1.0
        base_dl = _BM25_K1 * (1.0 - _BM25_B)
        b_over_avg_dl = (_BM25_K1 * _BM25_B) / avg_dl

        dl_norms = [0.0] * n_slots
        live_ids: list[int] = []
        id_to_doc = self._id_to_doc
        for doc_id in range(n_slots):
            doc = id_to_doc[doc_id]
            if doc is not None:
                dl_norms[doc_id] = base_dl + b_over_avg_dl * doc.doc_len
                live_ids.append(doc_id)

        live_ids.sort(
            key=lambda did: (
                id_to_doc[did].pack_id,  # type: ignore[union-attr]
                id_to_doc[did].version,  # type: ignore[union-attr]
                id_to_doc[did].source_org_id,  # type: ignore[union-attr]
                id_to_doc[did].source_mirror_id,  # type: ignore[union-attr]
            )
        )
        doc_rank = [0] * n_slots
        for rank_idx, doc_id in enumerate(live_ids):
            doc_rank[doc_id] = rank_idx

        compiled_postings: dict[str, tuple[tuple[int, ...], tuple[float, ...]]] = {}
        for token, bucket in self._postings.items():
            df = len(bucket)
            idf_k1 = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0) * k1_plus_1
            doc_ids = tuple(bucket.keys())
            term_scores = tuple(
                idf_k1 * (tf / (tf + dl_norms[doc_id]))
                for doc_id, tf in bucket.items()
            )
            compiled_postings[token] = (doc_ids, term_scores)

        self._compiled_postings = compiled_postings
        self._doc_rank = doc_rank
        self._rank_to_id = tuple(live_ids)
        self._compiled_dirty = False

    @classmethod
    def from_root_manifest(
        cls,
        root_manifest: Mapping[str, Any],
        *,
        source_org_id: str = "",
        source_mirror_id: str = "",
        source_mtime_ns: int | None = None,
        scope: str = "local",
    ) -> InvertedPackSearchIndex:
        """Build a warm inverted-token index from a ``depot_index.v2`` root manifest."""
        digest = compute_manifest_fingerprint(root_manifest)
        source_label = f"{source_org_id}/{source_mirror_id}" if source_org_id else "local"
        index = cls(
            index_digest=digest,
            source_mtime_ns=source_mtime_ns,
            scope=scope,
            sources_searched=(source_label,),
        )
        for ns, entry in _iter_manifest_entries(root_manifest):
            index._add_doc(
                _build_indexed_doc(
                    ns,
                    entry,
                    source_org_id=source_org_id,
                    source_mirror_id=source_mirror_id,
                )
            )
        index._ensure_compiled()
        return index

    @classmethod
    def from_federated_manifests(
        cls,
        sources: Sequence[tuple[str, str, Mapping[str, Any]]],
    ) -> InvertedPackSearchIndex:
        """Build a unified warm inverted-token index across multiple org/mirror manifests."""
        digest_hasher = hashlib.sha256()
        source_labels: list[str] = []
        ordered_sources = sorted(sources, key=lambda item: (item[0], item[1]))
        for org_id, mirror_id, manifest in ordered_sources:
            label = f"{org_id}/{mirror_id}"
            source_labels.append(label)
            digest_hasher.update(label.encode("utf-8"))
            digest_hasher.update(b":")
            digest_hasher.update(compute_manifest_fingerprint(manifest).encode("utf-8"))
            digest_hasher.update(b"|")

        index = cls(
            index_digest=digest_hasher.hexdigest(),
            scope="federated",
            sources_searched=tuple(source_labels),
        )
        for org_id, mirror_id, manifest in ordered_sources:
            for ns, entry in _iter_manifest_entries(manifest):
                index._add_doc(
                    _build_indexed_doc(
                        ns,
                        entry,
                        source_org_id=org_id,
                        source_mirror_id=mirror_id,
                    )
                )
        index._ensure_compiled()
        return index

    def is_fresh(
        self,
        *,
        expected_digest: str | None = None,
        expected_mtime_ns: int | None = None,
    ) -> bool:
        """Return ``True`` only if both digest and optional mtime match the warm index."""
        if expected_digest is not None and self.index_digest != expected_digest:
            return False
        return expected_mtime_ns is None or self.source_mtime_ns == expected_mtime_ns

    def _candidate_ids_for_filters(
        self,
        *,
        namespace_l: str | None,
        tag_l: str | None,
        capability_l: str | None,
        trust_tier_l: str | None,
    ) -> set[int] | None:
        sets: list[set[int]] = []
        if namespace_l is not None:
            sets.append(set(self._by_namespace.get(namespace_l, ())))
        if tag_l is not None:
            tag_union = set(self._by_tag.get(tag_l, ()))
            tag_union.update(self._by_capability.get(tag_l, ()))
            sets.append(tag_union)
        if capability_l is not None:
            sets.append(set(self._by_capability.get(capability_l, ())))
        if trust_tier_l is not None:
            sets.append(set(self._by_trust_tier.get(trust_tier_l, ())))
        if not sets:
            return None
        sets.sort(key=len)
        matched = sets[0]
        for other in sets[1:]:
            if not matched:
                return set()
            matched &= other
        return matched

    def search(
        self,
        query: str = "",
        *,
        namespace: str | None = None,
        tag: str | None = None,
        capability: str | None = None,
        trust_tier: str | None = None,
        limit: int | None = None,
        cache_hit: bool = True,
        fallback_reason: str | None = None,
    ) -> FastSearchReceipt:
        """Execute a deterministic BM25-like inverted-token search and emit a timing receipt."""
        t0 = time.perf_counter()
        _validate_limit(limit)
        self._ensure_compiled()

        raw_norm = query.strip().lower()
        tokens = tuple(dict.fromkeys(_tokenize_text(raw_norm)))
        ns_l = _normalize_filter(namespace)
        tag_l = _normalize_filter(tag)
        cap_l = _normalize_filter(capability)
        tier_l = _normalize_filter(trust_tier)

        filter_ids = self._candidate_ids_for_filters(
            namespace_l=ns_l,
            tag_l=tag_l,
            capability_l=cap_l,
            trust_tier_l=tier_l,
        )

        id_to_doc = self._id_to_doc
        if not tokens:
            if filter_ids is None:
                ordered_ids = self._rank_to_id
            else:
                ordered_ids = tuple(doc_id for doc_id in self._rank_to_id if doc_id in filter_ids)
            total_matches = len(ordered_ids)
            top_ids = ordered_ids if limit is None else ordered_ids[:limit]
            hits = tuple(
                FastSearchHit(
                    rank=rank,
                    pack_id=doc.pack_id,
                    uri=doc.uri,
                    namespace=doc.namespace,
                    version=doc.version,
                    trust_tier=doc.trust_tier,
                    capabilities=doc.capabilities,
                    tags=doc.tags,
                    sha256=doc.sha256,
                    etag=doc.etag,
                    path=doc.path,
                    score=0.0,
                    matched_tokens=(),
                    source_org_id=doc.source_org_id,
                    source_mirror_id=doc.source_mirror_id,
                )
                for rank, doc_id in enumerate(top_ids, start=1)
                if (doc := id_to_doc[doc_id]) is not None
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return FastSearchReceipt(
                query=query,
                hits=hits,
                total_matches=total_matches,
                latency_ms=latency_ms,
                cache_hit=cache_hit,
                fast_path_used=True,
                fallback_reason=fallback_reason,
                index_digest=self.index_digest,
                scope=self.scope,
                sources_searched=self.sources_searched,
            )

        n_slots = len(id_to_doc)
        scores = [0.0] * n_slots
        masks = [0] * n_slots
        compiled_postings = self._compiled_postings
        total_tokens = len(tokens)
        all_tokens_mask = (1 << total_tokens) - 1

        if filter_ids is None:
            for token_idx, token in enumerate(tokens):
                posting = compiled_postings.get(token)
                if posting is None:
                    continue
                doc_ids, term_scores = posting
                bit = 1 << token_idx
                for doc_id, term_score in zip(doc_ids, term_scores, strict=False):
                    scores[doc_id] += term_score
                    masks[doc_id] |= bit
        else:
            for token_idx, token in enumerate(tokens):
                posting = compiled_postings.get(token)
                if posting is None:
                    continue
                doc_ids, term_scores = posting
                bit = 1 << token_idx
                for doc_id, term_score in zip(doc_ids, term_scores, strict=False):
                    if doc_id in filter_ids:
                        scores[doc_id] += term_score
                        masks[doc_id] |= bit

        exact_ids = self._exact_id.get(raw_norm, ())
        exact_only_ids: list[int] = []
        for doc_id in exact_ids:
            if (filter_ids is None or doc_id in filter_ids) and masks[doc_id] == 0:
                exact_only_ids.append(doc_id)

        doc_rank = self._doc_rank
        candidates: list[tuple[float, int, int]] = []
        append_candidate = candidates.append
        exact_bonus = _EXACT_ID_BONUS
        prefix_bonus = _PREFIX_ID_BONUS
        all_bonus = _ALL_TOKENS_BONUS
        precision = _SCORE_PRECISION

        for doc_id in range(n_slots):
            mask = masks[doc_id]
            if not mask:
                continue
            doc = id_to_doc[doc_id]
            if doc is None:
                continue
            bonus = all_bonus if mask == all_tokens_mask else 0.0
            pid_l = doc.pack_id_lower
            bid_l = doc.bare_id_lower
            name_l = doc.name_lower
            if raw_norm in (pid_l, bid_l, name_l, doc.uri_lower):
                bonus += exact_bonus
            elif (
                pid_l.startswith(raw_norm)
                or bid_l.startswith(raw_norm)
                or name_l.startswith(raw_norm)
            ):
                bonus += prefix_bonus
            append_candidate((-round(scores[doc_id] + bonus, precision), doc_rank[doc_id], doc_id))

        for doc_id in exact_only_ids:
            doc = id_to_doc[doc_id]
            if doc is None:
                continue
            bonus = _exact_prefix_bonus(doc, raw_norm)
            append_candidate((-round(bonus, precision), doc_rank[doc_id], doc_id))

        total_matches = len(candidates)
        if limit is not None and limit < total_matches:
            selected = heapq.nsmallest(limit, candidates)
        else:
            candidates.sort()
            selected = candidates

        token_bits = tuple((1 << idx, tok) for idx, tok in enumerate(tokens))
        hits_list: list[FastSearchHit] = []
        for rank, (neg_score, _rank_key, doc_id) in enumerate(selected, start=1):
            doc = id_to_doc[doc_id]
            if doc is None:
                continue
            mask = masks[doc_id]
            matched = tuple(tok for bit, tok in token_bits if mask & bit)
            score_val = 0.0 if neg_score == 0.0 else -neg_score
            hits_list.append(
                FastSearchHit(
                    rank=rank,
                    pack_id=doc.pack_id,
                    uri=doc.uri,
                    namespace=doc.namespace,
                    version=doc.version,
                    trust_tier=doc.trust_tier,
                    capabilities=doc.capabilities,
                    tags=doc.tags,
                    sha256=doc.sha256,
                    etag=doc.etag,
                    path=doc.path,
                    score=score_val,
                    matched_tokens=matched,
                    source_org_id=doc.source_org_id,
                    source_mirror_id=doc.source_mirror_id,
                )
            )

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return FastSearchReceipt(
            query=query,
            hits=tuple(hits_list),
            total_matches=total_matches,
            latency_ms=latency_ms,
            cache_hit=cache_hit,
            fast_path_used=True,
            fallback_reason=fallback_reason,
            index_digest=self.index_digest,
            scope=self.scope,
            sources_searched=self.sources_searched,
        )


def _linear_scan_search(
    docs: Sequence[_IndexedDoc],
    query: str,
    *,
    namespace: str | None = None,
    tag: str | None = None,
    capability: str | None = None,
    trust_tier: str | None = None,
    limit: int | None = None,
    index_digest: str,
    scope: str,
    sources_searched: tuple[str, ...],
    fallback_reason: str,
    t0: float,
) -> FastSearchReceipt:
    _validate_limit(limit)
    raw_norm = query.strip().lower()
    tokens = tuple(dict.fromkeys(_tokenize_text(raw_norm)))
    ns_l = _normalize_filter(namespace)
    tag_l = _normalize_filter(tag)
    cap_l = _normalize_filter(capability)
    tier_l = _normalize_filter(trust_tier)

    filtered = [
        doc
        for doc in docs
        if _matches_filters(
            doc,
            namespace_l=ns_l,
            tag_l=tag_l,
            capability_l=cap_l,
            trust_tier_l=tier_l,
        )
    ]

    scored: list[tuple[float, _IndexedDoc, tuple[str, ...]]] = []
    if not tokens:
        scored = [(0.0, doc, ()) for doc in filtered]
    else:
        n_docs = len(docs)
        avg_dl = (sum(d.doc_len for d in docs) / n_docs) if n_docs > 0 else 1.0
        df_map: dict[str, int] = {}
        for token in tokens:
            df_map[token] = sum(1 for doc in docs if token in doc.token_weights)

        total_tokens = len(tokens)
        for doc in filtered:
            score = 0.0
            matched: list[str] = []
            for token in tokens:
                tf = doc.token_weights.get(token)
                if tf is None:
                    continue
                df = df_map[token]
                idf = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)
                denom = tf + _BM25_K1 * (1.0 - _BM25_B + _BM25_B * (doc.doc_len / avg_dl))
                score += idf * ((tf * (_BM25_K1 + 1.0)) / denom)
                matched.append(token)
            bonus = _exact_prefix_bonus(doc, raw_norm)
            if not matched and bonus == 0.0:
                continue
            if len(matched) == total_tokens:
                bonus += _ALL_TOKENS_BONUS
            scored.append((score + bonus, doc, tuple(matched)))

    hits, total_matches = _sort_and_build_hits(scored, limit)
    latency_ms = (time.perf_counter() - t0) * 1000.0
    return FastSearchReceipt(
        query=query,
        hits=hits,
        total_matches=total_matches,
        latency_ms=latency_ms,
        cache_hit=False,
        fast_path_used=False,
        fallback_reason=fallback_reason,
        index_digest=index_digest,
        scope=scope,
        sources_searched=sources_searched,
    )
