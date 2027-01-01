from __future__ import annotations

import copy
import graphlib
import hashlib
import heapq
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class DagValidationError(ValueError):
    """Raised when a SmartScript DAG manifest is invalid."""


class InheritanceCycleError(DagValidationError):
    """Raised when manifest `extends` inheritance contains a cycle."""


class NestedUseCycleError(DagValidationError):
    """Raised when manifest `uses` references contain a cycle."""


@dataclass
class DagNode:
    """Single step node inside a SmartScript DAG manifest."""

    id: str
    kind: str = "det"
    ref: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    on_error: str = "fail"
    _depends_on_explicit: bool = field(default=False, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "ref": self.ref,
            "params": copy.deepcopy(self.params),
            "depends_on": list(self.depends_on),
            "on_error": self.on_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DagNode:
        node_id = str(data.get("id", "")).strip()
        if not node_id:
            msg = "DAG step node is missing required non-empty 'id'"
            raise DagValidationError(msg)
        depends_on_explicit = "depends_on" in data and data["depends_on"] is not None
        deps = data.get("depends_on") or []
        if isinstance(deps, str):
            deps = [deps]
        return cls(
            id=node_id,
            kind=str(data.get("kind", "det")),
            ref=str(data.get("ref", "")),
            params=copy.deepcopy(dict(data.get("params") or {})),
            depends_on=[str(d) for d in deps],
            on_error=str(data.get("on_error", "fail")),
            _depends_on_explicit=depends_on_explicit,
        )


@dataclass
class DagManifest:
    """Composable SmartScript DAG manifest (schema_version: smartscript.v2)."""

    schema_version: str = "smartscript.v2"
    id: str = ""
    name: str = ""
    version: str = "0.1.0"
    ability: str = ""
    extends: str | list[str] | None = None
    uses: list[str] = field(default_factory=list)
    mixins: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)
    steps: list[DagNode] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    maturity: dict[str, Any] | None = None
    expr: dict[str, Any] | None = None
    _source_path: str = field(default="", repr=False, compare=False)

    @property
    def maturity_meta(self) -> dict[str, Any] | None:
        return self.maturity

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": self.schema_version,
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "ability": self.ability,
            "extends": copy.deepcopy(self.extends),
            "uses": list(self.uses),
            "mixins": list(self.mixins),
            "params": copy.deepcopy(self.params),
            "steps": [step.to_dict() for step in self.steps],
            "metadata": copy.deepcopy(self.metadata),
        }
        if self.maturity is not None:
            result["maturity"] = copy.deepcopy(self.maturity)
        if self.expr is not None:
            result["expr"] = copy.deepcopy(self.expr)
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DagManifest:
        if not isinstance(data, dict):
            msg = "Manifest root must be a JSON object"
            raise DagValidationError(msg)
        raw_extends = data.get("extends")
        if isinstance(raw_extends, list):
            extends: str | list[str] | None = [str(item) for item in raw_extends]
        elif isinstance(raw_extends, str) and raw_extends.strip():
            extends = raw_extends.strip()
        else:
            extends = None

        raw_steps = data.get("steps") or []
        if not isinstance(raw_steps, list):
            msg = "Manifest 'steps' must be a list"
            raise DagValidationError(msg)
        steps = [
            step if isinstance(step, DagNode) else DagNode.from_dict(step)
            for step in raw_steps
        ]

        raw_uses = data.get("uses") or []
        if isinstance(raw_uses, str):
            raw_uses = [raw_uses]
        raw_mixins = data.get("mixins") or []
        if isinstance(raw_mixins, str):
            raw_mixins = [raw_mixins]

        raw_maturity = (
            data.get("maturity")
            if "maturity" in data and data.get("maturity") is not None
            else data.get("maturity_meta")
        )
        if isinstance(raw_maturity, str):
            maturity: dict[str, Any] | None = (
                {"stage": raw_maturity.strip()} if raw_maturity.strip() else None
            )
        elif isinstance(raw_maturity, dict):
            maturity = copy.deepcopy(raw_maturity)
        elif raw_maturity is None:
            maturity = None
        else:
            msg = "Manifest 'maturity' must be an object, string, or null"
            raise DagValidationError(msg)
        raw_expr = data.get("expr")
        if raw_expr is not None and not isinstance(raw_expr, dict):
            msg = "Manifest 'expr' must be an object or null"
            raise DagValidationError(msg)

        manifest_id = str(data.get("id", ""))
        manifest_name = str(data.get("name", manifest_id))
        return cls(
            schema_version=str(data.get("schema_version", "smartscript.v2")),
            id=manifest_id,
            name=manifest_name,
            version=str(data.get("version", "0.1.0")),
            ability=str(data.get("ability", "")),
            extends=extends,
            uses=[str(u) for u in raw_uses],
            mixins=[str(m) for m in raw_mixins],
            params=copy.deepcopy(dict(data.get("params") or {})),
            steps=steps,
            metadata=copy.deepcopy(dict(data.get("metadata") or {})),
            maturity=maturity,
            expr=copy.deepcopy(raw_expr) if raw_expr is not None else None,
        )


def _deep_merge_dicts(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in overlay.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge_dicts(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _merge_unique_strings(base: list[str], overlay: list[str]) -> list[str]:
    result = list(base)
    for item in overlay:
        if item not in result:
            result.append(item)
    return result


def _merge_steps(base_steps: list[DagNode], overlay_steps: list[DagNode]) -> list[DagNode]:
    by_id: dict[str, DagNode] = {step.id: copy.deepcopy(step) for step in base_steps}
    order: list[str] = [step.id for step in base_steps]
    for step in overlay_steps:
        if step.id in by_id:
            prev = by_id[step.id]
            if step._depends_on_explicit or step.depends_on:
                merged_depends_on = list(step.depends_on)
                merged_explicit = True
            else:
                merged_depends_on = list(prev.depends_on)
                merged_explicit = prev._depends_on_explicit
            by_id[step.id] = DagNode(
                id=step.id,
                kind=step.kind or prev.kind,
                ref=step.ref or prev.ref,
                params=_deep_merge_dicts(prev.params, step.params),
                depends_on=merged_depends_on,
                on_error=step.on_error or prev.on_error,
                _depends_on_explicit=merged_explicit,
            )
        else:
            by_id[step.id] = copy.deepcopy(step)
            order.append(step.id)
    return [by_id[sid] for sid in order]


def deep_merge_manifests(base: DagManifest, overlay: DagManifest) -> DagManifest:
    """Deep-merge *overlay* onto *base*, preserving step order and overriding matching IDs."""
    if isinstance(base.maturity, dict) and isinstance(overlay.maturity, dict):
        merged_maturity: dict[str, Any] | None = _deep_merge_dicts(base.maturity, overlay.maturity)
    else:
        merged_maturity = copy.deepcopy(
            overlay.maturity if overlay.maturity is not None else base.maturity
        )
    merged_expr = copy.deepcopy(overlay.expr if overlay.expr is not None else base.expr)
    return DagManifest(
        schema_version=overlay.schema_version or base.schema_version,
        id=overlay.id or base.id,
        name=overlay.name or base.name,
        version=overlay.version or base.version,
        ability=overlay.ability or base.ability,
        extends=overlay.extends,
        uses=_merge_unique_strings(base.uses, overlay.uses),
        mixins=_merge_unique_strings(base.mixins, overlay.mixins),
        params=_deep_merge_dicts(base.params, overlay.params),
        steps=_merge_steps(base.steps, overlay.steps),
        metadata=_deep_merge_dicts(base.metadata, overlay.metadata),
        maturity=merged_maturity,
        expr=merged_expr,
    )


def _canonicalize_ref(ref: str) -> str:
    raw = str(ref).strip()
    if not raw:
        return ""
    if raw.startswith("depot://"):
        base = raw.split("#", 1)[0][len("depot://") :].strip("/")
        if base.endswith(".smartscript.json"):
            base = base[: -len(".smartscript.json")]
        elif base.endswith(".json"):
            base = base[: -len(".json")]
        return base.replace("\\", "/")
    candidate = Path(raw)
    for probe in (
        candidate,
        Path(f"{raw}.smartscript.json"),
        Path(f"{raw}.json"),
    ):
        try:
            if probe.is_file():
                return f"path:{os.path.normcase(str(probe.resolve()))}"
        except OSError:
            pass
    base = raw.split("#", 1)[0].strip("/")
    if base.endswith(".smartscript.json"):
        base = base[: -len(".smartscript.json")]
    elif base.endswith(".json"):
        base = base[: -len(".json")]
    return base.replace("\\", "/")


def _manifest_canonical_keys(manifest: DagManifest) -> tuple[str, ...]:
    keys: list[str] = []
    primary = manifest.id or manifest.name
    if primary:
        canon_primary = _canonicalize_ref(primary)
        if canon_primary and canon_primary not in keys:
            keys.append(canon_primary)
    if manifest._source_path:
        canon_path = _canonicalize_ref(manifest._source_path)
        if canon_path and canon_path not in keys:
            keys.append(canon_path)
    return tuple(keys)


def resolve_manifest_inheritance(
    manifest: DagManifest,
    loader: Callable[[str], DagManifest],
    _stack: tuple[str, ...] | None = None,
) -> DagManifest:
    """Resolve `extends` inheritance chain recursively, raising on cycles."""
    stack = _stack if _stack is not None else ()
    current_keys = _manifest_canonical_keys(manifest)
    for key in current_keys:
        if key in stack:
            cycle = " -> ".join((*stack, key))
            msg = f"Inheritance cycle detected: {cycle}"
            raise InheritanceCycleError(msg)

    if not manifest.extends:
        return DagManifest.from_dict(manifest.to_dict())

    next_stack = (*stack, *current_keys)
    parents = [manifest.extends] if isinstance(manifest.extends, str) else list(manifest.extends)

    merged: DagManifest | None = None
    for parent_ref in parents:
        canon_ref = _canonicalize_ref(parent_ref)
        if canon_ref and canon_ref in next_stack:
            cycle = " -> ".join((*next_stack, canon_ref))
            msg = f"Inheritance cycle detected: {cycle}"
            raise InheritanceCycleError(msg)
        parent_manifest = loader(parent_ref)
        if not parent_manifest.id:
            parent_manifest.id = parent_ref
        resolved_parent = resolve_manifest_inheritance(parent_manifest, loader, _stack=next_stack)
        merged = resolved_parent if merged is None else deep_merge_manifests(merged, resolved_parent)

    if merged is None:
        return DagManifest.from_dict(manifest.to_dict())
    result = deep_merge_manifests(merged, manifest)
    result.extends = manifest.extends
    return result


def resolve_nested_uses(
    manifest: DagManifest,
    loader: Callable[[str], DagManifest],
    _stack: tuple[str, ...] | None = None,
) -> dict[str, DagManifest]:
    """Recursively resolve all manifest `uses` and step `call` references, raising on cycles."""
    stack = _stack if _stack is not None else ()
    current_keys = _manifest_canonical_keys(manifest)
    for key in current_keys:
        if key in stack:
            cycle = " -> ".join((*stack, key))
            msg = f"Nested use cycle detected: {cycle}"
            raise NestedUseCycleError(msg)

    next_stack = (*stack, *current_keys)
    refs: list[str] = list(manifest.uses)
    for step in manifest.steps:
        if step.kind == "call" and step.ref and step.ref not in refs:
            refs.append(step.ref)

    resolved: dict[str, DagManifest] = {}
    for ref in refs:
        canon_ref = _canonicalize_ref(ref)
        if canon_ref and canon_ref in next_stack:
            cycle = " -> ".join((*next_stack, canon_ref))
            msg = f"Nested use cycle detected: {cycle}"
            raise NestedUseCycleError(msg)
        child = loader(ref)
        if not child.id:
            child.id = ref
        resolved[ref] = child
        nested = resolve_nested_uses(child, loader, _stack=next_stack)
        for nested_ref, nested_manifest in nested.items():
            resolved.setdefault(nested_ref, nested_manifest)
    return resolved


def topological_sort_steps(steps: list[DagNode]) -> list[DagNode]:
    """Sort *steps* in topological execution order using graphlib.TopologicalSorter."""
    by_id: dict[str, DagNode] = {}
    for step in steps:
        if step.id in by_id:
            msg = f"Duplicate DAG step id: {step.id!r}"
            raise DagValidationError(msg)
        by_id[step.id] = step

    sorter: graphlib.TopologicalSorter[str] = graphlib.TopologicalSorter()
    for step in steps:
        for dep in step.depends_on:
            if dep not in by_id:
                msg = f"Step {step.id!r} depends on unknown step {dep!r}"
                raise DagValidationError(msg)
        sorter.add(step.id, *step.depends_on)

    try:
        ordered_ids = list(sorter.static_order())
    except graphlib.CycleError as exc:
        msg = f"Cycle detected in DAG steps: {exc}"
        raise DagValidationError(msg) from exc

    return [by_id[step_id] for step_id in ordered_ids]


def canonical_topological_sort_steps(steps: list[DagNode]) -> list[DagNode]:
    """Sort *steps* deterministically using lexicographical Kahn's algorithm."""
    by_id: dict[str, DagNode] = {}
    for step in steps:
        if step.id in by_id:
            msg = f"Duplicate DAG step id: {step.id!r}"
            raise DagValidationError(msg)
        by_id[step.id] = step

    in_degree: dict[str, int] = dict.fromkeys(by_id, 0)
    dependents: dict[str, list[str]] = {sid: [] for sid in by_id}
    for sid, step in by_id.items():
        unique_deps = set(step.depends_on)
        for dep in unique_deps:
            if dep not in by_id:
                msg = f"Step {sid!r} depends on unknown step {dep!r}"
                raise DagValidationError(msg)
            dependents[dep].append(sid)
        in_degree[sid] = len(unique_deps)

    ready = [sid for sid, deg in in_degree.items() if deg == 0]
    heapq.heapify(ready)
    ordered_ids: list[str] = []

    while ready:
        current = heapq.heappop(ready)
        ordered_ids.append(current)
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(ready, nxt)

    if len(ordered_ids) != len(by_id):
        remaining = sorted(set(by_id) - set(ordered_ids))
        msg = f"Cycle detected in DAG steps: {remaining}"
        raise DagValidationError(msg)

    return [by_id[sid] for sid in ordered_ids]


def canonical_dag_digest(steps: list[DagNode]) -> str:
    """Return the deterministic SHA-384 hex digest of a canonicalized DAG."""
    ordered = canonical_topological_sort_steps(steps)
    payload = [
        {
            "id": step.id,
            "kind": step.kind,
            "ref": step.ref,
            "params": copy.deepcopy(step.params),
            "depends_on": sorted(set(step.depends_on)),
            "on_error": step.on_error,
        }
        for step in ordered
    ]
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha384(raw).hexdigest()


def _normalize_step_copy(step: DagNode) -> DagNode:
    deps = sorted(set(step.depends_on))
    return DagNode(
        id=step.id,
        kind=step.kind,
        ref=step.ref,
        params=copy.deepcopy(step.params),
        depends_on=deps,
        on_error=step.on_error,
        _depends_on_explicit=bool(step._depends_on_explicit or step.depends_on),
    )


def _index_unique_steps(steps: list[DagNode]) -> dict[str, DagNode]:
    indexed: dict[str, DagNode] = {}
    for step in steps:
        if step.id in indexed:
            msg = f"Duplicate DAG step id: {step.id!r}"
            raise DagValidationError(msg)
        indexed[step.id] = step
    return indexed


def compose_dags(left: list[DagNode], right: list[DagNode]) -> list[DagNode]:
    """Deterministically and associatively compose two DAG step lists."""
    left_map = _index_unique_steps(left)
    right_map = _index_unique_steps(right)
    merged: list[DagNode] = []

    for sid in (*left_map, *(k for k in right_map if k not in left_map)):
        if sid in left_map and sid in right_map:
            a = left_map[sid]
            b = right_map[sid]
            if (
                a.kind != b.kind
                or a.ref != b.ref
                or a.on_error != b.on_error
                or a.params != b.params
            ):
                msg = f"Conflicting DAG step definition for id {sid!r}"
                raise DagValidationError(msg)
            merged.append(
                DagNode(
                    id=sid,
                    kind=a.kind,
                    ref=a.ref,
                    params=copy.deepcopy(a.params),
                    depends_on=sorted(set(a.depends_on) | set(b.depends_on)),
                    on_error=a.on_error,
                    _depends_on_explicit=bool(
                        a._depends_on_explicit
                        or b._depends_on_explicit
                        or a.depends_on
                        or b.depends_on
                    ),
                )
            )
        else:
            step = left_map[sid] if sid in left_map else right_map[sid]
            merged.append(_normalize_step_copy(step))

    return canonical_topological_sort_steps(merged)


def load_manifest_from_file(path: Path | str) -> DagManifest:
    """Load a DagManifest from a JSON file path."""
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8-sig"))
    manifest = DagManifest.from_dict(data)
    manifest._source_path = str(file_path.resolve())
    if not manifest.id:
        stem = file_path.name
        if stem.endswith(".smartscript.json"):
            stem = stem[: -len(".smartscript.json")]
        elif stem.endswith(".json"):
            stem = stem[: -len(".json")]
        manifest.id = stem
    if not manifest.name:
        manifest.name = manifest.id
    return manifest
