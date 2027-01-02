"""Data models, constants, tokenization, and fingerprint helpers for fast pack search.

Pure Python 3.11+ stdlib internal cell extracted from ``_index_fast_search``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "FAST_SEARCH_SCHEMA_VERSION",
    "FastSearchHit",
    "FastSearchReceipt",
    "compute_catalog_dir_mtime_ns",
    "compute_manifest_fingerprint",
]

FAST_SEARCH_SCHEMA_VERSION = "depot.fast_pack_search.v1"

_DEPOT_SCHEME = "depot://"
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_BM25_K1 = 1.2
_BM25_B = 0.75
_SCORE_PRECISION = 9

_EXACT_ID_BONUS = 100.0
_PREFIX_ID_BONUS = 25.0
_ALL_TOKENS_BONUS = 5.0

_WEIGHT_PACK_ID = 4.0
_WEIGHT_NAME = 3.5
_WEIGHT_TAG = 2.5
_WEIGHT_CAPABILITY = 2.5
_WEIGHT_INTENT = 3.0
_WEIGHT_NAMESPACE = 2.0
_WEIGHT_EFFECT = 2.0
_WEIGHT_DESCRIPTION = 1.0


@dataclass(frozen=True)
class FastSearchHit:
    """Deterministic ranked hit emitted by the fast pack search engine."""

    rank: int
    pack_id: str
    uri: str
    namespace: str
    version: str
    trust_tier: str
    capabilities: tuple[str, ...]
    tags: tuple[str, ...]
    sha256: str
    etag: str
    path: str
    score: float
    matched_tokens: tuple[str, ...]
    source_org_id: str = ""
    source_mirror_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this hit to a JSON-compatible dictionary."""
        return {
            "rank": self.rank,
            "pack_id": self.pack_id,
            "uri": self.uri,
            "namespace": self.namespace,
            "version": self.version,
            "trust_tier": self.trust_tier,
            "capabilities": list(self.capabilities),
            "tags": list(self.tags),
            "sha256": self.sha256,
            "etag": self.etag,
            "path": self.path,
            "score": self.score,
            "matched_tokens": list(self.matched_tokens),
            "source_org_id": self.source_org_id,
            "source_mirror_id": self.source_mirror_id,
        }


@dataclass(frozen=True)
class FastSearchReceipt:
    """Measured receipt for a local or federated pack search operation."""

    query: str
    hits: tuple[FastSearchHit, ...]
    total_matches: int
    latency_ms: float
    cache_hit: bool
    fast_path_used: bool
    fallback_reason: str | None
    index_digest: str
    scope: str = "local"
    sources_searched: tuple[str, ...] = ()
    schema_version: str = FAST_SEARCH_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize this search receipt to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "query": self.query,
            "hits": [hit.to_dict() for hit in self.hits],
            "total_matches": self.total_matches,
            "latency_ms": self.latency_ms,
            "cache_hit": self.cache_hit,
            "fast_path_used": self.fast_path_used,
            "fallback_reason": self.fallback_reason,
            "index_digest": self.index_digest,
            "scope": self.scope,
            "sources_searched": list(self.sources_searched),
        }


@dataclass(frozen=True)
class _IndexedDoc:
    doc_key: str
    pack_id: str
    pack_id_lower: str
    bare_id_lower: str
    uri: str
    uri_lower: str
    name_lower: str
    namespace: str
    namespace_lower: str
    version: str
    trust_tier: str
    trust_tier_lower: str
    capabilities: tuple[str, ...]
    capabilities_lower: frozenset[str]
    tags: tuple[str, ...]
    tags_lower: frozenset[str]
    sha256: str
    etag: str
    path: str
    doc_len: float
    token_weights: dict[str, float]
    source_org_id: str
    source_mirror_id: str


def _tokenize_text(text: str) -> list[str]:
    if not text:
        return []
    return _TOKEN_RE.findall(text.lower())


def _str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        stripped = raw.strip()
        return (stripped,) if stripped else ()
    if isinstance(raw, list | tuple | set):
        items = {str(item).strip() for item in raw if isinstance(item, str) and item.strip()}
        return tuple(sorted(items))
    return ()


def _doc_key_for(pack_id: str, namespace: str, source_org_id: str, source_mirror_id: str) -> str:
    return f"{source_org_id}|{source_mirror_id}|{namespace}|{pack_id}"


def _accumulate_tokens(weights: dict[str, float], text: str, field_weight: float) -> float:
    added = 0.0
    for token in _tokenize_text(text):
        weights[token] = weights.get(token, 0.0) + field_weight
        added += field_weight
    return added


def _accumulate_sequence(
    weights: dict[str, float],
    items: Sequence[str],
    field_weight: float,
) -> float:
    added = 0.0
    for item in items:
        added += _accumulate_tokens(weights, item, field_weight)
    return added


def _build_indexed_doc(
    namespace: str,
    entry: Mapping[str, Any],
    *,
    source_org_id: str = "",
    source_mirror_id: str = "",
) -> _IndexedDoc:
    pack_id = str(entry.get("pack_id") or entry.get("id") or "").strip()
    ns = namespace or (pack_id.split("/", 1)[0] if "/" in pack_id else "root")
    uri = str(entry.get("uri") or f"{_DEPOT_SCHEME}{ns}/{pack_id}")
    version = str(entry.get("version") or "0.0.0")
    trust_tier = str(entry.get("trust_tier") or "community")
    sha256 = str(entry.get("sha256") or "")
    etag = str(entry.get("etag") or "")
    path = str(entry.get("path") or "")
    name = str(entry.get("name") or pack_id.rsplit("/", 1)[-1])
    description = str(entry.get("description") or "")

    caps = _str_tuple(entry.get("capabilities"))
    abilities = _str_tuple(entry.get("abilities"))
    all_caps = tuple(sorted(set(caps) | set(abilities)))
    tags = _str_tuple(entry.get("tags"))
    intents = _str_tuple(entry.get("intents") or entry.get("intent"))
    effects = _str_tuple(entry.get("effects") or entry.get("effect_row"))

    token_weights: dict[str, float] = {}
    doc_len = 0.0
    doc_len += _accumulate_tokens(token_weights, pack_id, _WEIGHT_PACK_ID)
    doc_len += _accumulate_tokens(token_weights, name, _WEIGHT_NAME)
    doc_len += _accumulate_tokens(token_weights, ns, _WEIGHT_NAMESPACE)
    doc_len += _accumulate_sequence(token_weights, tags, _WEIGHT_TAG)
    doc_len += _accumulate_sequence(token_weights, all_caps, _WEIGHT_CAPABILITY)
    doc_len += _accumulate_sequence(token_weights, intents, _WEIGHT_INTENT)
    doc_len += _accumulate_sequence(token_weights, effects, _WEIGHT_EFFECT)
    doc_len += _accumulate_tokens(token_weights, description, _WEIGHT_DESCRIPTION)

    pack_id_lower = pack_id.lower()
    bare_id_lower = pack_id_lower.rsplit("/", 1)[-1]
    return _IndexedDoc(
        doc_key=_doc_key_for(pack_id, ns, source_org_id, source_mirror_id),
        pack_id=pack_id,
        pack_id_lower=pack_id_lower,
        bare_id_lower=bare_id_lower,
        uri=uri,
        uri_lower=uri.lower(),
        name_lower=name.lower(),
        namespace=ns,
        namespace_lower=ns.lower(),
        version=version,
        trust_tier=trust_tier,
        trust_tier_lower=trust_tier.lower(),
        capabilities=all_caps,
        capabilities_lower=frozenset(c.lower() for c in all_caps),
        tags=tags,
        tags_lower=frozenset(t.lower() for t in tags),
        sha256=sha256,
        etag=etag,
        path=path,
        doc_len=max(doc_len, 1.0),
        token_weights=token_weights,
        source_org_id=source_org_id,
        source_mirror_id=source_mirror_id,
    )


def compute_manifest_fingerprint(root_manifest: Mapping[str, Any]) -> str:
    """Compute a fast O(shards) freshness fingerprint for a ``depot_index.v2`` manifest."""
    hasher = hashlib.sha256()
    hasher.update(str(root_manifest.get("schema_version", "")).encode("utf-8"))
    hasher.update(b"|")
    hasher.update(str(root_manifest.get("etag", "")).encode("utf-8"))
    hasher.update(b"|")
    hasher.update(str(root_manifest.get("sha384_canonical", "")).encode("utf-8"))
    hasher.update(b"|")
    hasher.update(str(root_manifest.get("pack_count", "")).encode("utf-8"))

    shards = root_manifest.get("shards")
    if isinstance(shards, Mapping):
        for ns in sorted(shards):
            desc = shards[ns]
            if isinstance(desc, Mapping):
                hasher.update(b"|")
                hasher.update(str(ns).encode("utf-8"))
                hasher.update(b":")
                hasher.update(str(desc.get("etag", "")).encode("utf-8"))
                hasher.update(b":")
                hasher.update(str(desc.get("pack_count", "")).encode("utf-8"))
    return hasher.hexdigest()


def compute_catalog_dir_mtime_ns(catalog_dir: Path | str) -> int:
    """Compute a fast O(shards) freshness signature from file ``st_mtime_ns`` and sizes."""
    root_dir = Path(catalog_dir)
    hasher = hashlib.blake2b(digest_size=8)
    root_file = root_dir / "index.v2.json"
    if root_file.is_file():
        st = root_file.stat()
        hasher.update(f"root:{st.st_mtime_ns}:{st.st_size}|".encode())
    shards_dir = root_dir / "shards"
    if shards_dir.is_dir():
        for shard_file in sorted(shards_dir.glob("*.json")):
            if shard_file.is_file():
                st = shard_file.stat()
                hasher.update(f"{shard_file.name}:{st.st_mtime_ns}:{st.st_size}|".encode())
    return int.from_bytes(hasher.digest(), "big")


def _iter_manifest_entries(
    root_manifest: Mapping[str, Any],
) -> Iterable[tuple[str, Mapping[str, Any]]]:
    shard_manifests = root_manifest.get("shard_manifests")
    if isinstance(shard_manifests, Mapping):
        for ns, shard_obj in shard_manifests.items():
            if not isinstance(shard_obj, Mapping):
                continue
            packs = shard_obj.get("packs")
            if not isinstance(packs, list):
                continue
            for entry in packs:
                if isinstance(entry, Mapping) and entry.get("pack_id"):
                    yield str(ns), entry
        return

    packs = root_manifest.get("packs")
    if isinstance(packs, list):
        for entry in packs:
            if isinstance(entry, Mapping) and (entry.get("pack_id") or entry.get("id")):
                pack_id = str(entry.get("pack_id") or entry.get("id") or "")
                rel_path = str(entry.get("path") or "")
                ns = (
                    rel_path.split("/", 1)[0]
                    if "/" in rel_path
                    else (pack_id.split("/", 1)[0] if "/" in pack_id else "root")
                )
                yield ns, entry


def _matches_filters(
    doc: _IndexedDoc,
    *,
    namespace_l: str | None,
    tag_l: str | None,
    capability_l: str | None,
    trust_tier_l: str | None,
) -> bool:
    if namespace_l is not None and doc.namespace_lower != namespace_l:
        return False
    if tag_l is not None and tag_l not in doc.tags_lower and tag_l not in doc.capabilities_lower:
        return False
    if capability_l is not None and capability_l not in doc.capabilities_lower:
        return False
    return trust_tier_l is None or doc.trust_tier_lower == trust_tier_l


def _exact_prefix_bonus(doc: _IndexedDoc, raw_norm: str) -> float:
    if not raw_norm:
        return 0.0
    if raw_norm in {doc.pack_id_lower, doc.uri_lower, doc.bare_id_lower, doc.name_lower}:
        return _EXACT_ID_BONUS
    if (
        doc.pack_id_lower.startswith(raw_norm)
        or doc.bare_id_lower.startswith(raw_norm)
        or doc.name_lower.startswith(raw_norm)
    ):
        return _PREFIX_ID_BONUS
    return 0.0


def _sort_and_build_hits(
    scored: list[tuple[float, _IndexedDoc, tuple[str, ...]]],
    limit: int | None,
) -> tuple[tuple[FastSearchHit, ...], int]:
    scored.sort(
        key=lambda item: (
            -round(item[0], _SCORE_PRECISION),
            item[1].pack_id,
            item[1].version,
            item[1].source_org_id,
            item[1].source_mirror_id,
        )
    )
    total_matches = len(scored)
    sliced = scored if limit is None else scored[:limit]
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
            score=round(score, _SCORE_PRECISION),
            matched_tokens=matched_tokens,
            source_org_id=doc.source_org_id,
            source_mirror_id=doc.source_mirror_id,
        )
        for rank, (score, doc, matched_tokens) in enumerate(sliced, start=1)
    )
    return hits, total_matches


def _validate_limit(limit: int | None) -> None:
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
        msg = "limit must be a positive integer"
        raise ValueError(msg)


def _normalize_filter(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip().lower()
    return stripped or None
