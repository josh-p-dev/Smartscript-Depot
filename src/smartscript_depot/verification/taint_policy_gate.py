"""Pure-stdlib cross-step taint-flow and redaction policy gate.

Evaluates directed step-flow graphs for unredacted taint reaching privileged
or external sinks, enforcing explicit sanitization/redaction boundaries,
iterative cycle detection, and fail-closed validation with deterministic
SHA-384 verdict digests.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

TAINT_POLICY_GATE_SCHEMA_VERSION = "depot.taint_policy_gate.v1"

KNOWN_SINK_KINDS: frozenset[str] = frozenset(
    {
        "external",
        "network",
        "privileged",
        "shell",
        "exec",
        "fs_write",
        "http",
        "egress",
        "invoke:http",
        "invoke:process",
        "store:put",
        "store:cas",
        "privileged_sink",
    }
)


@dataclass(frozen=True)
class TaintFlowEdge:
    """Directed taint-flow edge between two workflow steps."""

    source_step: str
    target_step: str
    taint_labels: tuple[str, ...] = ()
    sanitizes_labels: tuple[str, ...] = ()
    is_sanitizer: bool = False
    sink_kind: str | None = None
    source_taints: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_step": self.source_step,
            "target_step": self.target_step,
            "taint_labels": list(self.taint_labels),
            "sanitizes_labels": list(self.sanitizes_labels),
            "is_sanitizer": self.is_sanitizer,
            "sink_kind": self.sink_kind,
            "source_taints": list(self.source_taints),
        }


@dataclass(frozen=True)
class TaintPolicyViolation:
    """Single policy violation emitted by the taint policy gate."""

    code: str
    taint_label: str
    sink_step: str
    sink_kind: str
    path: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "taint_label": self.taint_label,
            "sink_step": self.sink_step,
            "sink_kind": self.sink_kind,
            "path": list(self.path),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class TaintGateVerdict:
    """Fail-closed verdict produced by :func:`evaluate_taint_policy_gate`."""

    allowed: bool
    violations: tuple[TaintPolicyViolation, ...]
    violating_paths: tuple[tuple[str, ...], ...]
    checked_sinks: tuple[str, ...]
    checked_edges: int
    digest_sha384: str
    evaluated_at_utc: str
    schema_version: str = TAINT_POLICY_GATE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "violations": [v.to_dict() for v in self.violations],
            "violating_paths": [list(p) for p in self.violating_paths],
            "checked_sinks": list(self.checked_sinks),
            "checked_edges": self.checked_edges,
            "digest_sha384": self.digest_sha384,
            "evaluated_at_utc": self.evaluated_at_utc,
            "schema_version": self.schema_version,
        }


def _compute_digest(
    *,
    allowed: bool,
    violations: tuple[TaintPolicyViolation, ...],
    violating_paths: tuple[tuple[str, ...], ...],
    checked_sinks: tuple[str, ...],
    checked_edges: int,
    schema_version: str,
) -> str:
    payload = {
        "allowed": allowed,
        "checked_edges": checked_edges,
        "checked_sinks": list(checked_sinks),
        "schema_version": schema_version,
        "violating_paths": [list(p) for p in violating_paths],
        "violations": [v.to_dict() for v in violations],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _build_verdict(
    *,
    violations: list[TaintPolicyViolation],
    checked_sinks: tuple[str, ...],
    checked_edges: int,
) -> TaintGateVerdict:
    deduped_map: dict[tuple[str, str, str, tuple[str, ...]], TaintPolicyViolation] = {}
    for violation in violations:
        key = (violation.code, violation.taint_label, violation.sink_step, violation.path)
        if key not in deduped_map:
            deduped_map[key] = violation

    sorted_violations = tuple(
        deduped_map[k]
        for k in sorted(deduped_map)
    )
    violating_paths = tuple(sorted({v.path for v in sorted_violations if v.path}))
    allowed = len(sorted_violations) == 0
    digest = _compute_digest(
        allowed=allowed,
        violations=sorted_violations,
        violating_paths=violating_paths,
        checked_sinks=checked_sinks,
        checked_edges=checked_edges,
        schema_version=TAINT_POLICY_GATE_SCHEMA_VERSION,
    )
    return TaintGateVerdict(
        allowed=allowed,
        violations=sorted_violations,
        violating_paths=violating_paths,
        checked_sinks=checked_sinks,
        checked_edges=checked_edges,
        digest_sha384=digest,
        evaluated_at_utc=datetime.now(UTC).isoformat(),
        schema_version=TAINT_POLICY_GATE_SCHEMA_VERSION,
    )


def _validate_step_id(step: Any) -> str | None:
    if not isinstance(step, str):
        return None
    cleaned = step.strip()
    return cleaned if cleaned else None


def _validate_labels(
    raw_labels: Any,
    *,
    context_step: str,
    violations: list[TaintPolicyViolation],
) -> tuple[str, ...]:
    if raw_labels is None:
        return ()
    if isinstance(raw_labels, (str, bytes)) or not isinstance(raw_labels, Iterable):
        violations.append(
            TaintPolicyViolation(
                code="INVALID_TAINT_LABEL",
                taint_label=repr(raw_labels),
                sink_step=context_step,
                sink_kind="validation",
                path=(context_step,) if context_step else (),
                reason=f"Expected iterable of taint label strings at '{context_step}', got {type(raw_labels).__name__}.",
            )
        )
        return ()

    valid: list[str] = []
    for item in raw_labels:
        if not isinstance(item, str) or not item.strip():
            violations.append(
                TaintPolicyViolation(
                    code="INVALID_TAINT_LABEL",
                    taint_label="" if item is None else repr(item),
                    sink_step=context_step,
                    sink_kind="validation",
                    path=(context_step,) if context_step else (),
                    reason=f"Empty or non-string taint label {item!r} at step '{context_step}'.",
                )
            )
            continue
        valid.append(item.strip())
    return tuple(valid)


def _edge_sanitizes(edge: TaintFlowEdge, label: str, edge_sanitized_labels: tuple[str, ...]) -> bool:
    if edge_sanitized_labels:
        return label in edge_sanitized_labels
    return edge.is_sanitizer


def _node_sanitizes(
    step: str,
    label: str,
    blanket_sanitizers: set[str],
    label_sanitizers: Mapping[str, set[str]],
) -> bool:
    if step in blanket_sanitizers:
        return True
    return label in label_sanitizers.get(step, ())


def _detect_cycle_nodes(nodes: set[str], adj: Mapping[str, list[tuple[TaintFlowEdge, str, tuple[str, ...]]]]) -> tuple[str, ...]:
    in_degree: dict[str, int] = {n: 0 for n in nodes}
    for src in nodes:
        for _, dst, _ in adj.get(src, ()):
            in_degree[dst] = in_degree.get(dst, 0) + 1

    queue: deque[str] = deque(sorted(n for n, deg in in_degree.items() if deg == 0))
    visited: set[str] = set()
    while queue:
        cur = queue.popleft()
        visited.add(cur)
        for _, dst, _ in adj.get(cur, ()):
            in_degree[dst] -= 1
            if in_degree[dst] == 0:
                queue.append(dst)

    if len(visited) == len(nodes):
        return ()
    return tuple(sorted(n for n in nodes if n not in visited))


def _record_sink_paths_from_node(
    *,
    start_node: str,
    start_path: tuple[str, ...],
    initial_visited: set[str],
    label: str,
    adj: Mapping[str, list[tuple[TaintFlowEdge, str, tuple[str, ...]]]],
    sink_map: Mapping[str, str],
    blanket_sanitizers: set[str],
    label_sanitizers: Mapping[str, set[str]],
    has_sanitizer: bool,
    violations: list[TaintPolicyViolation],
) -> None:
    queue: deque[tuple[str, tuple[str, ...]]] = deque([(start_node, start_path)])
    visited: set[str] = set(initial_visited)
    code = "BYPASSED_SANITIZER" if has_sanitizer else "UNREDACTED_TAINT_TO_SINK"

    while queue:
        cur, path = queue.popleft()
        for edge, nxt, san_labels in adj.get(cur, ()):
            if _edge_sanitizes(edge, label, san_labels):
                continue
            if _node_sanitizes(nxt, label, blanket_sanitizers, label_sanitizers):
                continue
            next_path = (*path, nxt)
            if nxt in sink_map:
                sink_kind = sink_map[nxt]
                reason = (
                    f"Taint label '{label}' bypassed sanitizer and reached sink '{nxt}' "
                    f"({sink_kind}) via {' -> '.join(next_path)}."
                    if has_sanitizer
                    else f"Unredacted taint label '{label}' reached sink '{nxt}' "
                    f"({sink_kind}) via {' -> '.join(next_path)}."
                )
                violations.append(
                    TaintPolicyViolation(
                        code=code,
                        taint_label=label,
                        sink_step=nxt,
                        sink_kind=sink_kind,
                        path=next_path,
                        reason=reason,
                    )
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, next_path))


def evaluate_taint_policy_gate(
    edges: Iterable[TaintFlowEdge],
    *,
    initial_taints: Mapping[str, Iterable[str]] | None = None,
    sanitizers: Mapping[str, bool | Iterable[str]] | Iterable[str] | None = None,
    sinks: Mapping[str, str] | None = None,
    fail_on_cycle: bool = True,
) -> TaintGateVerdict:
    """Evaluate a directed cross-step taint graph against redaction policy.

    Fails closed (``allowed=False``) on unredacted taint reaching any sink,
    bypassed sanitizers, cycles (when ``fail_on_cycle=True``), and malformed
    inputs without raising unhandled exceptions.
    """
    violations: list[TaintPolicyViolation] = []
    if isinstance(edges, (str, bytes, Mapping)) or not isinstance(edges, Iterable):
        violations.append(
            TaintPolicyViolation(
                code="INVALID_EDGE",
                taint_label="*",
                sink_step="",
                sink_kind="validation",
                path=(),
                reason=f"Expected iterable of TaintFlowEdge, got {type(edges).__name__}.",
            )
        )
        return _build_verdict(violations=violations, checked_sinks=(), checked_edges=0)

    all_nodes: set[str] = set()
    adj: dict[str, list[tuple[TaintFlowEdge, str, tuple[str, ...]]]] = {}
    sink_map: dict[str, str] = {}
    node_taint_seeds: dict[str, set[str]] = {}
    edge_taint_seeds: list[tuple[TaintFlowEdge, str, str, str, tuple[str, ...]]] = []
    blanket_sanitizers: set[str] = set()
    label_sanitizers: dict[str, set[str]] = {}
    all_labels: set[str] = set()
    has_blanket_edge_sanitizer = False
    edge_sanitized_label_set: set[str] = set()
    checked_edges = 0

    if initial_taints is not None:
        if isinstance(initial_taints, Mapping):
            for raw_step, raw_lbls in initial_taints.items():
                step = _validate_step_id(raw_step)
                if step is None:
                    violations.append(
                        TaintPolicyViolation(
                            code="EMPTY_STEP_ID",
                            taint_label="*",
                            sink_step="",
                            sink_kind="validation",
                            path=(),
                            reason=f"Empty or non-string step ID {raw_step!r} in initial_taints.",
                        )
                    )
                    continue
                valid_lbls = _validate_labels(raw_lbls, context_step=step, violations=violations)
                if valid_lbls:
                    all_nodes.add(step)
                    node_taint_seeds.setdefault(step, set()).update(valid_lbls)
                    all_labels.update(valid_lbls)
        else:
            violations.append(
                TaintPolicyViolation(
                    code="INVALID_TAINT_LABEL",
                    taint_label="*",
                    sink_step="",
                    sink_kind="validation",
                    path=(),
                    reason=f"Expected mapping for initial_taints, got {type(initial_taints).__name__}.",
                )
            )

    if sanitizers is not None:
        if isinstance(sanitizers, Mapping):
            for raw_step, spec in sanitizers.items():
                step = _validate_step_id(raw_step)
                if step is None:
                    violations.append(
                        TaintPolicyViolation(
                            code="EMPTY_STEP_ID",
                            taint_label="*",
                            sink_step="",
                            sink_kind="validation",
                            path=(),
                            reason=f"Empty or non-string step ID {raw_step!r} in sanitizers.",
                        )
                    )
                    continue
                if spec is True:
                    blanket_sanitizers.add(step)
                    all_nodes.add(step)
                elif spec is False:
                    continue
                else:
                    valid_lbls = _validate_labels(spec, context_step=step, violations=violations)
                    if valid_lbls:
                        label_sanitizers.setdefault(step, set()).update(valid_lbls)
                        all_nodes.add(step)
        elif isinstance(sanitizers, (str, bytes)) or not isinstance(sanitizers, Iterable):
            violations.append(
                TaintPolicyViolation(
                    code="INVALID_EDGE",
                    taint_label="*",
                    sink_step="",
                    sink_kind="validation",
                    path=(),
                    reason=f"Expected mapping or iterable for sanitizers, got {type(sanitizers).__name__}.",
                )
            )
        else:
            for raw_step in sanitizers:
                step = _validate_step_id(raw_step)
                if step is None:
                    violations.append(
                        TaintPolicyViolation(
                            code="EMPTY_STEP_ID",
                            taint_label="*",
                            sink_step="",
                            sink_kind="validation",
                            path=(),
                            reason=f"Empty or non-string step ID {raw_step!r} in sanitizers.",
                        )
                    )
                    continue
                blanket_sanitizers.add(step)
                all_nodes.add(step)

    if sinks is not None:
        if isinstance(sinks, Mapping):
            for raw_step, raw_kind in sinks.items():
                step = _validate_step_id(raw_step)
                if step is None:
                    violations.append(
                        TaintPolicyViolation(
                            code="EMPTY_STEP_ID",
                            taint_label="*",
                            sink_step="",
                            sink_kind="validation",
                            path=(),
                            reason=f"Empty or non-string step ID {raw_step!r} in sinks.",
                        )
                    )
                    continue
                kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
                if not kind or kind not in KNOWN_SINK_KINDS:
                    violations.append(
                        TaintPolicyViolation(
                            code="UNKNOWN_SINK_KIND",
                            taint_label="*",
                            sink_step=step,
                            sink_kind=kind or repr(raw_kind),
                            path=(step,),
                            reason=f"Unknown sink kind {raw_kind!r} declared for step '{step}'.",
                        )
                    )
                    continue
                sink_map[step] = kind
                all_nodes.add(step)
        else:
            violations.append(
                TaintPolicyViolation(
                    code="UNKNOWN_SINK_KIND",
                    taint_label="*",
                    sink_step="",
                    sink_kind=repr(sinks),
                    path=(),
                    reason=f"Expected mapping for sinks, got {type(sinks).__name__}.",
                )
            )

    for edge in edges:
        checked_edges += 1
        if not isinstance(edge, TaintFlowEdge):
            violations.append(
                TaintPolicyViolation(
                    code="INVALID_EDGE",
                    taint_label="*",
                    sink_step="",
                    sink_kind="validation",
                    path=(),
                    reason=f"Expected TaintFlowEdge instance, got {type(edge).__name__}.",
                )
            )
            continue

        src = _validate_step_id(edge.source_step)
        dst = _validate_step_id(edge.target_step)
        if src is None or dst is None:
            violations.append(
                TaintPolicyViolation(
                    code="EMPTY_STEP_ID",
                    taint_label="*",
                    sink_step=dst or "",
                    sink_kind="validation",
                    path=(src or "", dst or ""),
                    reason=(
                        f"Edge has empty or non-string step ID: "
                        f"source_step={edge.source_step!r}, target_step={edge.target_step!r}."
                    ),
                )
            )
            continue

        taint_labels = _validate_labels(edge.taint_labels, context_step=src, violations=violations)
        source_taints = _validate_labels(edge.source_taints, context_step=src, violations=violations)
        san_labels = _validate_labels(edge.sanitizes_labels, context_step=src, violations=violations)

        if edge.sink_kind is not None:
            norm_kind = edge.sink_kind.strip().lower() if isinstance(edge.sink_kind, str) else ""
            if not norm_kind or norm_kind not in KNOWN_SINK_KINDS:
                violations.append(
                    TaintPolicyViolation(
                        code="UNKNOWN_SINK_KIND",
                        taint_label="*",
                        sink_step=dst,
                        sink_kind=norm_kind or repr(edge.sink_kind),
                        path=(src, dst),
                        reason=f"Unknown sink kind {edge.sink_kind!r} on edge '{src}' -> '{dst}'.",
                    )
                )
            else:
                sink_map[dst] = norm_kind

        all_nodes.add(src)
        all_nodes.add(dst)
        adj.setdefault(src, []).append((edge, dst, san_labels))

        if san_labels:
            edge_sanitized_label_set.update(san_labels)
        elif edge.is_sanitizer:
            has_blanket_edge_sanitizer = True

        if source_taints:
            node_taint_seeds.setdefault(src, set()).update(source_taints)
            all_labels.update(source_taints)

        if taint_labels:
            all_labels.update(taint_labels)
            for lbl in taint_labels:
                edge_taint_seeds.append((edge, src, dst, lbl, san_labels))

    if all_nodes:
        cycle_nodes = _detect_cycle_nodes(all_nodes, adj)
        if cycle_nodes and fail_on_cycle:
            violations.append(
                TaintPolicyViolation(
                    code="CYCLE_DETECTED",
                    taint_label="*",
                    sink_step=cycle_nodes[0],
                    sink_kind="cycle",
                    path=cycle_nodes,
                    reason=f"Cycle detected in taint-flow graph involving steps: {', '.join(cycle_nodes)}.",
                )
            )

    checked_sinks = tuple(sorted(sink_map))
    if sink_map and all_labels:
        for label in sorted(all_labels):
            has_sanitizer = (
                has_blanket_edge_sanitizer
                or bool(blanket_sanitizers)
                or label in edge_sanitized_label_set
                or any(label in lbls for lbls in label_sanitizers.values())
            )
            code = "BYPASSED_SANITIZER" if has_sanitizer else "UNREDACTED_TAINT_TO_SINK"

            for src in sorted(n for n, lbls in node_taint_seeds.items() if label in lbls):
                _record_sink_paths_from_node(
                    start_node=src,
                    start_path=(src,),
                    initial_visited={src},
                    label=label,
                    adj=adj,
                    sink_map=sink_map,
                    blanket_sanitizers=blanket_sanitizers,
                    label_sanitizers=label_sanitizers,
                    has_sanitizer=has_sanitizer,
                    violations=violations,
                )

            for edge, src, dst, edge_lbl, san_labels in edge_taint_seeds:
                if edge_lbl != label:
                    continue
                if _edge_sanitizes(edge, label, san_labels):
                    continue
                if _node_sanitizes(dst, label, blanket_sanitizers, label_sanitizers):
                    continue
                edge_path = (src, dst)
                if dst in sink_map:
                    sink_kind = sink_map[dst]
                    reason = (
                        f"Taint label '{label}' bypassed sanitizer and reached sink '{dst}' "
                        f"({sink_kind}) via {' -> '.join(edge_path)}."
                        if has_sanitizer
                        else f"Unredacted taint label '{label}' reached sink '{dst}' "
                        f"({sink_kind}) via {' -> '.join(edge_path)}."
                    )
                    violations.append(
                        TaintPolicyViolation(
                            code=code,
                            taint_label=label,
                            sink_step=dst,
                            sink_kind=sink_kind,
                            path=edge_path,
                            reason=reason,
                        )
                    )
                _record_sink_paths_from_node(
                    start_node=dst,
                    start_path=edge_path,
                    initial_visited={src, dst},
                    label=label,
                    adj=adj,
                    sink_map=sink_map,
                    blanket_sanitizers=blanket_sanitizers,
                    label_sanitizers=label_sanitizers,
                    has_sanitizer=has_sanitizer,
                    violations=violations,
                )

    return _build_verdict(
        violations=violations,
        checked_sinks=checked_sinks,
        checked_edges=checked_edges,
    )
