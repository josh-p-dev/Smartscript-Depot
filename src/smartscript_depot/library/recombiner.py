"""Pure-stdlib Local+Depot Modular Recombiner for SmartScript-Depot.

Composes local SmartScripts (``local://...``, ``DagManifest``, or ``Comb``)
with vetted public ``depot://...`` packs into a validated composite
:class:`DagManifest` and/or executable :class:`Comb` pipeline.

Supports ``pipe`` (sequential), ``fanout`` (parallel), and ``fallback``
composition modes with fail-closed validation, cross-namespace cycle
detection, schema version enforcement, and SHA-256 source provenance.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    Fallback,
    FanOut,
    Invoke,
    MaturityMeta,
    Pipe,
)
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.dag import (
    DagManifest,
    DagNode,
    DagValidationError,
    NestedUseCycleError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

__all__ = [
    "COMPATIBLE_SCHEMA_VERSIONS",
    "DEFAULT_SCHEMA_VERSION",
    "CompositionMode",
    "RecombinationCycleError",
    "RecombinationError",
    "RecombinationProvenance",
    "RecombinedPipeline",
    "SchemaMismatchError",
    "SourceKind",
    "SourceProvenance",
    "UnresolvablePackError",
    "recombine",
    "recombine_to_comb",
    "recombine_to_manifest",
]

DEFAULT_SCHEMA_VERSION = "smartscript.v2.1"
COMPATIBLE_SCHEMA_VERSIONS: frozenset[str] = frozenset({"smartscript.v2.1", "smartscript.v2"})
_VALID_MODES: frozenset[str] = frozenset({"pipe", "fanout", "fallback"})

CompositionMode = Literal["pipe", "fanout", "fallback"]
SourceKind = Literal["local", "depot", "manifest", "comb"]
SourceSpec = str | DagManifest | Comb[Any, Any]


class RecombinationError(DagValidationError):
    """Base error for modular recombination failures."""


class RecombinationCycleError(NestedUseCycleError):
    """Raised when local and/or ``depot://`` references form a cycle."""


class SchemaMismatchError(RecombinationError):
    """Raised when a source manifest declares an incompatible schema version."""


class UnresolvablePackError(RecombinationError):
    """Raised when a ``local://`` or ``depot://`` reference cannot be resolved."""


@dataclass(frozen=True)
class SourceProvenance:
    """Provenance record for a single resolved local or depot source."""

    source_id: str
    kind: SourceKind
    sha256: str
    schema_version: str = DEFAULT_SCHEMA_VERSION
    version: str = "0.1.0"
    ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "sha256": self.sha256,
            "schema_version": self.schema_version,
            "version": self.version,
            "ref": self.ref,
        }


@dataclass(frozen=True)
class RecombinationProvenance:
    """Aggregate provenance metadata attached to a recombined output."""

    mode: CompositionMode
    composite_sha256: str
    sources: tuple[SourceProvenance, ...]
    schema_version: str = DEFAULT_SCHEMA_VERSION

    @property
    def local_sources(self) -> tuple[SourceProvenance, ...]:
        return tuple(s for s in self.sources if s.kind in ("local", "manifest", "comb"))

    @property
    def depot_sources(self) -> tuple[SourceProvenance, ...]:
        return tuple(s for s in self.sources if s.kind == "depot")

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "schema_version": self.schema_version,
            "composite_sha256": self.composite_sha256,
            "source_ids": [s.source_id for s in self.sources],
            "local_source_ids": [s.source_id for s in self.local_sources],
            "depot_source_ids": [s.source_id for s in self.depot_sources],
            "sources": [s.to_dict() for s in self.sources],
        }


@dataclass(frozen=True)
class _ResolvedItem:
    source_id: str
    kind: SourceKind
    ref: str
    manifest: DagManifest
    comb: Comb[Any, Any]
    provenance: SourceProvenance


@dataclass(frozen=True)
class RecombinedPipeline:
    """Result of recombining local and ``depot://`` SmartScript sources."""

    id: str
    mode: CompositionMode
    manifest: DagManifest
    comb: Comb[Any, Any]
    provenance: RecombinationProvenance
    metadata: dict[str, Any] = field(default_factory=dict)

    def __call__(self, inp: Any, ctx: ExecContext | None = None) -> AlgebraicResult[Any]:
        return self.comb(inp, ctx)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "mode": self.mode,
            "manifest": self.manifest.to_dict(),
            "provenance": self.provenance.to_dict(),
            "metadata": copy.deepcopy(self.metadata),
        }


def _validate_mode(mode: str) -> CompositionMode:
    normalized = str(mode).strip().lower()
    if normalized not in _VALID_MODES:
        msg = (
            f"Unsupported composition mode {mode!r}; "
            f"expected one of {sorted(_VALID_MODES)}"
        )
        raise RecombinationError(msg)
    return normalized  # type: ignore[return-value]


def _validate_schema_version(
    manifest: DagManifest,
    source_label: str,
    compatible_versions: frozenset[str],
) -> None:
    version = str(manifest.schema_version or "").strip()
    if version not in compatible_versions:
        msg = (
            f"Incompatible schema_version {version!r} in {source_label!r}; "
            f"expected one of {sorted(compatible_versions)}"
        )
        raise SchemaMismatchError(msg)


def _canonical_ref_key(ref: str) -> str:
    raw = str(ref).strip()
    if raw.startswith("depot://"):
        return f"depot:{raw.split('#', 1)[0][len('depot://'):].strip('/')}"
    if raw.startswith("local://"):
        return f"local:{raw.split('#', 1)[0][len('local://'):].strip('/')}"
    return raw


def _comb_to_manifest(comb: Comb[Any, Any], fallback_id: str) -> DagManifest:
    expr = comb.to_expr()
    return DagManifest(
        schema_version=DEFAULT_SCHEMA_VERSION,
        id=fallback_id,
        name=fallback_id,
        version="0.1.0",
        ability=comb.op,
        steps=[DagNode(id="step_0", kind="det", ref=comb.op, params={"expr": expr})],
        metadata={"origin": "comb"},
        maturity=comb.meta.to_dict(),
        expr=expr,
    )


def _manifest_to_comb(
    manifest: DagManifest,
    callables: Mapping[str, Callable[..., Any]] | None = None,
) -> Comb[Any, Any]:
    ordered = topological_sort_steps(manifest.steps) if manifest.steps else []
    if not ordered:
        def _noop(inp: Any, _ctx: ExecContext) -> AlgebraicResult[Any]:
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"recombine:noop:{manifest.id}",),
            )

        return Comb(_noop, op=f"manifest:{manifest.id or 'empty'}", meta=MaturityMeta())

    step_combs: list[Comb[Any, Any]] = []
    for node in ordered:
        bound_fn = None
        if callables is not None:
            bound_fn = callables.get(node.id) or callables.get(node.ref)
        step_combs.append(
            Invoke(
                kind="local",
                fn=bound_fn,
                route=node.ref or node.id,
                meta=MaturityMeta(reason=f"step:{node.id}"),
            )
        )

    pipeline = step_combs[0]
    for nxt in step_combs[1:]:
        pipeline = Pipe(pipeline, nxt)
    return pipeline


def _lookup_mapping_entry(
    mapping: Mapping[str, Any] | None,
    ref: str,
) -> Any | None:
    if not mapping:
        return None
    if ref in mapping:
        return mapping[ref]
    for prefix in ("depot://", "local://"):
        if ref.startswith(prefix):
            stripped = ref[len(prefix) :].strip("/")
            if stripped in mapping:
                return mapping[stripped]
    return None


def _resolve_string_ref(
    ref: str,
    *,
    registry: PackRegistry | None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
) -> tuple[SourceKind, DagManifest, Comb[Any, Any] | None]:
    raw = ref.strip()
    if not raw:
        msg = "Empty source reference in recombination input"
        raise UnresolvablePackError(msg)

    if raw.startswith("local://"):
        entry = _lookup_mapping_entry(local_packs, raw)
        if entry is None:
            msg = f"Local pack not found: {raw!r}"
            raise UnresolvablePackError(msg)
        return _coerce_entry("local", raw, entry)

    if raw.startswith("depot://"):
        entry = _lookup_mapping_entry(depot_packs, raw)
        if entry is not None:
            return _coerce_entry("depot", raw, entry)
        if registry is not None:
            try:
                manifest = registry.load_manifest(raw)
            except PackNotFoundError as exc:
                msg = f"Depot pack not found: {raw!r}"
                raise UnresolvablePackError(msg) from exc
            return "depot", manifest, None
        msg = f"Depot pack not found (no registry configured): {raw!r}"
        raise UnresolvablePackError(msg)

    # Bare reference: check local_packs first, then depot_packs, then registry.
    local_entry = _lookup_mapping_entry(local_packs, raw)
    if local_entry is not None:
        return _coerce_entry("local", raw, local_entry)
    depot_entry = _lookup_mapping_entry(depot_packs, raw)
    if depot_entry is not None:
        return _coerce_entry("depot", raw, depot_entry)
    if registry is not None:
        try:
            manifest = registry.load_manifest(raw)
        except PackNotFoundError as exc:
            msg = f"Pack reference not found: {raw!r}"
            raise UnresolvablePackError(msg) from exc
        return "depot", manifest, None
    msg = f"Pack reference not found: {raw!r}"
    raise UnresolvablePackError(msg)


def _coerce_entry(
    kind: SourceKind,
    ref: str,
    entry: DagManifest | Comb[Any, Any] | dict[str, Any],
) -> tuple[SourceKind, DagManifest, Comb[Any, Any] | None]:
    if isinstance(entry, DagManifest):
        return kind, entry, None
    if isinstance(entry, Comb):
        return kind, _comb_to_manifest(entry, ref), entry
    if isinstance(entry, dict):
        return kind, DagManifest.from_dict(entry), None
    msg = f"Unsupported pack entry type {type(entry).__name__} for {ref!r}"
    raise RecombinationError(msg)


def _check_reference_cycles(
    manifest: DagManifest,
    *,
    stack: tuple[str, ...],
    registry: PackRegistry | None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
    compatible_versions: frozenset[str],
    visited: set[str],
) -> None:
    refs: list[str] = list(manifest.uses)
    for step in manifest.steps:
        if step.kind == "call" and step.ref and step.ref not in refs:
            refs.append(step.ref)

    for ref in refs:
        canon = _canonical_ref_key(ref)
        if canon in stack:
            cycle = " -> ".join((*stack, canon))
            msg = f"Recombination cycle detected: {cycle}"
            raise RecombinationCycleError(msg)
        if canon in visited:
            continue

        _kind, child, _comb = _resolve_string_ref(
            ref,
            registry=registry,
            depot_packs=depot_packs,
            local_packs=local_packs,
        )
        _validate_schema_version(child, ref, compatible_versions)
        next_stack = (*stack, canon)
        _check_reference_cycles(
            child,
            stack=next_stack,
            registry=registry,
            depot_packs=depot_packs,
            local_packs=local_packs,
            compatible_versions=compatible_versions,
            visited=visited,
        )
        visited.add(canon)


def _resolve_sources(
    sources: Sequence[SourceSpec],
    *,
    registry: PackRegistry | None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None,
    callables: Mapping[str, Callable[..., Any]] | None,
    compatible_versions: frozenset[str],
) -> list[_ResolvedItem]:
    if not sources:
        msg = "Recombination requires at least one source"
        raise RecombinationError(msg)

    resolved: list[_ResolvedItem] = []
    visited_refs: set[str] = set()

    for idx, source in enumerate(sources):
        if isinstance(source, str):
            kind, manifest, explicit_comb = _resolve_string_ref(
                source,
                registry=registry,
                depot_packs=depot_packs,
                local_packs=local_packs,
            )
            source_ref = source.strip()
            source_id = manifest.id or source_ref
        elif isinstance(source, DagManifest):
            kind = "manifest"
            manifest = source
            explicit_comb = None
            source_id = manifest.id or manifest.name or f"manifest_{idx}"
            source_ref = f"manifest://{source_id}"
        elif isinstance(source, Comb):
            kind = "comb"
            source_id = f"{source.op}_{idx}"
            source_ref = f"comb://{source_id}"
            manifest = _comb_to_manifest(source, source_id)
            explicit_comb = source
        else:
            msg = f"Unsupported recombination source type: {type(source).__name__}"
            raise RecombinationError(msg)

        _validate_schema_version(manifest, source_ref, compatible_versions)

        root_key = _canonical_ref_key(source_id)
        _check_reference_cycles(
            manifest,
            stack=(root_key,),
            registry=registry,
            depot_packs=depot_packs,
            local_packs=local_packs,
            compatible_versions=compatible_versions,
            visited=visited_refs,
        )

        digest = sha256_canonical(manifest.to_dict())
        prov = SourceProvenance(
            source_id=source_id,
            kind=kind,
            sha256=digest,
            schema_version=manifest.schema_version,
            version=manifest.version,
            ref=source_ref,
        )
        comb = explicit_comb if explicit_comb is not None else _manifest_to_comb(manifest, callables)
        resolved.append(
            _ResolvedItem(
                source_id=source_id,
                kind=kind,
                ref=source_ref,
                manifest=manifest,
                comb=comb,
                provenance=prov,
            )
        )

    return resolved


def _build_composite_manifest(
    items: list[_ResolvedItem],
    *,
    mode: CompositionMode,
    composite_id: str,
    version: str,
    metadata: Mapping[str, Any] | None,
) -> tuple[DagManifest, RecombinationProvenance]:
    steps: list[DagNode] = []
    uses: list[str] = []
    prev_tail_ids: list[str] = []

    for idx, item in enumerate(items):
        if item.ref not in uses:
            uses.append(item.ref)
        prefix = f"s{idx}_{item.source_id}"
        local_steps = item.manifest.steps or [
            DagNode(id="entry", kind="call", ref=item.ref)
        ]

        id_map: dict[str, str] = {}
        for node in local_steps:
            id_map[node.id] = f"{prefix}__{node.id}"

        current_tail_ids: list[str] = []
        for node in local_steps:
            mapped_deps = [id_map[d] for d in node.depends_on if d in id_map]
            if mode == "pipe" and not mapped_deps and prev_tail_ids:
                mapped_deps = list(prev_tail_ids)
            on_error = "continue" if mode == "fallback" and idx < len(items) - 1 else node.on_error
            new_node = DagNode(
                id=id_map[node.id],
                kind=node.kind,
                ref=node.ref,
                params=copy.deepcopy(node.params),
                depends_on=mapped_deps,
                on_error=on_error,
                _depends_on_explicit=bool(mapped_deps),
            )
            steps.append(new_node)
            current_tail_ids.append(new_node.id)

        if mode == "pipe":
            prev_tail_ids = current_tail_ids

    topological_sort_steps(steps)

    base_meta: dict[str, Any] = copy.deepcopy(dict(metadata)) if metadata else {}
    prov_sources = tuple(item.provenance for item in items)
    base_manifest_payload = {
        "schema_version": DEFAULT_SCHEMA_VERSION,
        "id": composite_id,
        "version": version,
        "mode": mode,
        "sources": [s.to_dict() for s in prov_sources],
        "steps": [step.to_dict() for step in steps],
    }
    composite_sha = sha256_canonical(base_manifest_payload)
    provenance = RecombinationProvenance(
        mode=mode,
        composite_sha256=composite_sha,
        sources=prov_sources,
        schema_version=DEFAULT_SCHEMA_VERSION,
    )
    base_meta["recombination_mode"] = mode
    base_meta["provenance"] = provenance.to_dict()

    manifest = DagManifest(
        schema_version=DEFAULT_SCHEMA_VERSION,
        id=composite_id,
        name=composite_id,
        version=version,
        ability=f"recombined:{mode}",
        uses=uses,
        steps=steps,
        metadata=base_meta,
    )
    return manifest, provenance


def _build_composite_comb(
    items: list[_ResolvedItem],
    mode: CompositionMode,
) -> Comb[Any, Any]:
    combs = [item.comb for item in items]
    if len(combs) == 1:
        return combs[0]

    acc = combs[0]
    if mode == "pipe":
        for nxt in combs[1:]:
            acc = Pipe(acc, nxt)
        return acc
    if mode == "fanout":
        for nxt in combs[1:]:
            acc = FanOut(acc, nxt)
        return acc
    # mode == "fallback"
    for nxt in combs[1:]:
        acc = Fallback(acc, nxt)
    return acc


def recombine(
    sources: Sequence[SourceSpec],
    *,
    mode: CompositionMode = "pipe",
    composite_id: str = "recombined.pipeline",
    version: str = "0.1.0",
    registry: PackRegistry | None = None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    callables: Mapping[str, Callable[..., Any]] | None = None,
    metadata: Mapping[str, Any] | None = None,
    compatible_versions: frozenset[str] = COMPATIBLE_SCHEMA_VERSIONS,
) -> RecombinedPipeline:
    """Recombine local and ``depot://`` sources into a validated pipeline."""
    validated_mode = _validate_mode(mode)
    items = _resolve_sources(
        sources,
        registry=registry,
        depot_packs=depot_packs,
        local_packs=local_packs,
        callables=callables,
        compatible_versions=compatible_versions,
    )
    manifest, provenance = _build_composite_manifest(
        items,
        mode=validated_mode,
        composite_id=composite_id,
        version=version,
        metadata=metadata,
    )
    comb = _build_composite_comb(items, validated_mode)
    return RecombinedPipeline(
        id=composite_id,
        mode=validated_mode,
        manifest=manifest,
        comb=comb,
        provenance=provenance,
        metadata=copy.deepcopy(manifest.metadata),
    )


def recombine_to_manifest(
    sources: Sequence[SourceSpec],
    *,
    mode: CompositionMode = "pipe",
    composite_id: str = "recombined.pipeline",
    version: str = "0.1.0",
    registry: PackRegistry | None = None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    metadata: Mapping[str, Any] | None = None,
    compatible_versions: frozenset[str] = COMPATIBLE_SCHEMA_VERSIONS,
) -> DagManifest:
    """Recombine local and ``depot://`` sources and return only the composite manifest."""
    return recombine(
        sources,
        mode=mode,
        composite_id=composite_id,
        version=version,
        registry=registry,
        depot_packs=depot_packs,
        local_packs=local_packs,
        metadata=metadata,
        compatible_versions=compatible_versions,
    ).manifest


def recombine_to_comb(
    sources: Sequence[SourceSpec],
    *,
    mode: CompositionMode = "pipe",
    composite_id: str = "recombined.pipeline",
    version: str = "0.1.0",
    registry: PackRegistry | None = None,
    depot_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    local_packs: Mapping[str, DagManifest | Comb[Any, Any] | dict[str, Any]] | None = None,
    callables: Mapping[str, Callable[..., Any]] | None = None,
    metadata: Mapping[str, Any] | None = None,
    compatible_versions: frozenset[str] = COMPATIBLE_SCHEMA_VERSIONS,
) -> Comb[Any, Any]:
    """Recombine local and ``depot://`` sources and return only the executable ``Comb``."""
    return recombine(
        sources,
        mode=mode,
        composite_id=composite_id,
        version=version,
        registry=registry,
        depot_packs=depot_packs,
        local_packs=local_packs,
        callables=callables,
        metadata=metadata,
        compatible_versions=compatible_versions,
    ).comb
