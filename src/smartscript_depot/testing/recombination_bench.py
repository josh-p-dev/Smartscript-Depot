"""Pure-stdlib differential benchmark and quality scorer for recombined SmartScripts."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, Invoke, MaturityMeta, Pipe
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.dag import DagManifest, topological_sort_steps
from smartscript_depot.core.effects import (
    CANONICAL_EFFECTS,
    is_effect_subtype,
    normalize_effect_row,
    order_effects,
)
from smartscript_depot.library.recombiner import (
    COMPATIBLE_SCHEMA_VERSIONS,
    RecombinedPipeline,
    recombine,
)
from smartscript_depot.testing.differential import (
    DifferentialReceiptV1,
    run_differential_equivalence,
)

__all__ = [
    "DEFAULT_MAX_LATENCY_RATIO",
    "REPORT_SCHEMA_VERSION",
    "SCORE_WEIGHTS",
    "RecombinationBenchmarkReportV1",
    "RecombinationEffectSummaryV1",
    "RecombinationParitySummaryV1",
    "RecombinationSchemaSummaryV1",
    "RecombinationStepSummaryV1",
    "RecombinationTimingV1",
    "benchmark_recombination",
    "format_benchmark_report_json",
]

REPORT_SCHEMA_VERSION = "1.0"
DEFAULT_MAX_LATENCY_RATIO = 2.0
SCORE_WEIGHTS: dict[str, float] = {
    "output_parity": 40.0,
    "schema_validity": 20.0,
    "effect_safety": 20.0,
    "step_efficiency": 10.0,
    "latency_efficiency": 10.0,
}


@dataclass(frozen=True)
class RecombinationTimingV1:
    """Latency telemetry comparing base and candidate executions."""

    base_p50_ms: float
    candidate_p50_ms: float
    base_p95_ms: float
    candidate_p95_ms: float
    p50_speedup_ratio: float
    p95_speedup_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_p50_ms": self.base_p50_ms,
            "candidate_p50_ms": self.candidate_p50_ms,
            "base_p95_ms": self.base_p95_ms,
            "candidate_p95_ms": self.candidate_p95_ms,
            "p50_speedup_ratio": self.p50_speedup_ratio,
            "p95_speedup_ratio": self.p95_speedup_ratio,
        }


@dataclass(frozen=True)
class RecombinationParitySummaryV1:
    """Deterministic output parity summary over the benchmark corpus."""

    total_cases: int
    equivalent_cases: int
    equivalence_rate: float
    passed: bool
    mismatch_count: int
    mismatches: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "equivalent_cases": self.equivalent_cases,
            "equivalence_rate": self.equivalence_rate,
            "passed": self.passed,
            "mismatch_count": self.mismatch_count,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class RecombinationSchemaSummaryV1:
    """Schema compatibility verdict for base and candidate manifests."""

    schema_valid: bool
    base_schema_version: str
    candidate_schema_version: str
    schema_issues: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_valid": self.schema_valid,
            "base_schema_version": self.base_schema_version,
            "candidate_schema_version": self.candidate_schema_version,
            "schema_issues": list(self.schema_issues),
        }


@dataclass(frozen=True)
class RecombinationEffectSummaryV1:
    """Effect-row subtype and safety verdict."""

    base_effects: tuple[str, ...]
    candidate_effects: tuple[str, ...]
    effect_safe: bool
    escalated_effects: tuple[str, ...]
    unknown_effects: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_effects": list(self.base_effects),
            "candidate_effects": list(self.candidate_effects),
            "effect_safe": self.effect_safe,
            "escalated_effects": list(self.escalated_effects),
            "unknown_effects": list(self.unknown_effects),
        }


@dataclass(frozen=True)
class RecombinationStepSummaryV1:
    """Step-count comparison between base and candidate DAGs."""

    base_step_count: int
    candidate_step_count: int
    step_count_delta: int
    step_count_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_step_count": self.base_step_count,
            "candidate_step_count": self.candidate_step_count,
            "step_count_delta": self.step_count_delta,
            "step_count_ratio": self.step_count_ratio,
        }


@dataclass(frozen=True)
class RecombinationBenchmarkReportV1:
    """Composite benchmark report and quality score for a recombination run."""

    schema_version: str
    base_id: str
    candidate_id: str
    passed: bool
    quality_score: float
    score_breakdown: dict[str, float]
    regression_flags: tuple[str, ...]
    parity: RecombinationParitySummaryV1
    schema: RecombinationSchemaSummaryV1
    effects: RecombinationEffectSummaryV1
    steps: RecombinationStepSummaryV1
    timing_ms: RecombinationTimingV1
    max_latency_ratio: float | None
    canonical_digest: str
    differential_receipt: DifferentialReceiptV1 | None = None

    def to_dict(self, *, include_timing: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "base_id": self.base_id,
            "candidate_id": self.candidate_id,
            "passed": self.passed,
            "quality_score": self.quality_score,
            "score_breakdown": dict(self.score_breakdown),
            "regression_flags": list(self.regression_flags),
            "parity": self.parity.to_dict(),
            "schema": self.schema.to_dict(),
            "effects": self.effects.to_dict(),
            "steps": self.steps.to_dict(),
            "max_latency_ratio": self.max_latency_ratio,
            "canonical_digest": self.canonical_digest,
        }
        if include_timing:
            payload["timing_ms"] = self.timing_ms.to_dict()
        return payload


def _build_manifest_runner(
    manifest: DagManifest,
    callables: Mapping[str, Callable[..., Any]] | None,
    compatible_versions: frozenset[str],
) -> Comb[Any, Any]:
    """Build an executable Comb for a DagManifest without crashing on invalid schema."""
    if manifest.schema_version in compatible_versions:
        return recombine(
            [manifest],
            callables=callables,
            compatible_versions=compatible_versions,
        ).comb

    ordered = topological_sort_steps(manifest.steps) if manifest.steps else []
    if not ordered:

        def _noop(inp: Any, _ctx: ExecContext) -> AlgebraicResult[Any]:
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"bench:noop:{manifest.id}",),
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


def _resolve_target(
    target: RecombinedPipeline | DagManifest | Callable[..., Any],
    *,
    explicit_manifest: DagManifest | None,
    callables: Mapping[str, Callable[..., Any]] | None,
    compatible_versions: frozenset[str],
    fallback_id: str,
) -> tuple[str, Callable[..., Any], DagManifest | None]:
    if isinstance(target, RecombinedPipeline):
        return target.id, target.comb, explicit_manifest or target.manifest
    if isinstance(target, DagManifest):
        target_id = target.id or target.name or fallback_id
        runner = _build_manifest_runner(target, callables, compatible_versions)
        return target_id, runner, explicit_manifest or target
    target_id = getattr(target, "__name__", fallback_id) or fallback_id
    return target_id, target, explicit_manifest


def _extract_effects(
    explicit_effects: str | Iterable[str] | None,
    manifest: DagManifest | None,
) -> str | Iterable[str] | None:
    if explicit_effects is not None:
        return explicit_effects
    if manifest is not None:
        meta_effects = manifest.metadata.get("effects")
        if meta_effects is not None:
            return meta_effects
    return None


def _evaluate_schema(
    base_manifest: DagManifest | None,
    candidate_manifest: DagManifest | None,
    compatible_versions: frozenset[str],
) -> RecombinationSchemaSummaryV1:
    issues: list[str] = []
    base_version = (base_manifest.schema_version or "").strip() if base_manifest is not None else ""
    cand_version = (
        (candidate_manifest.schema_version or "").strip() if candidate_manifest is not None else ""
    )

    if base_manifest is not None and base_version not in compatible_versions:
        issues.append(f"base:incompatible_schema_version:{base_version or 'missing'}")

    schema_valid = True
    if candidate_manifest is not None and (
        not cand_version or cand_version not in compatible_versions
    ):
        schema_valid = False
        issues.append(f"candidate:incompatible_schema_version:{cand_version or 'missing'}")

    return RecombinationSchemaSummaryV1(
        schema_valid=schema_valid,
        base_schema_version=base_version,
        candidate_schema_version=cand_version,
        schema_issues=tuple(issues),
    )


def _evaluate_effects(
    base_effects_raw: str | Iterable[str] | None,
    candidate_effects_raw: str | Iterable[str] | None,
) -> RecombinationEffectSummaryV1:
    base_norm = normalize_effect_row(base_effects_raw)
    cand_norm = normalize_effect_row(candidate_effects_raw)

    unknown = tuple(sorted(tag for tag in cand_norm if tag not in CANONICAL_EFFECTS))
    escalated = tuple(
        sorted(tag for tag in (cand_norm - {"read_only"}) if tag not in (base_norm - {"read_only"}))
    )
    effect_safe = is_effect_subtype(cand_norm, base_norm) and not unknown

    return RecombinationEffectSummaryV1(
        base_effects=order_effects(base_norm),
        candidate_effects=order_effects(cand_norm),
        effect_safe=effect_safe,
        escalated_effects=escalated,
        unknown_effects=unknown,
    )


def _evaluate_steps(
    base_step_count: int,
    candidate_step_count: int,
) -> RecombinationStepSummaryV1:
    delta = candidate_step_count - base_step_count
    if base_step_count == 0:
        ratio = 0.0 if candidate_step_count == 0 else float(candidate_step_count)
    else:
        ratio = round(candidate_step_count / base_step_count, 4)
    return RecombinationStepSummaryV1(
        base_step_count=base_step_count,
        candidate_step_count=candidate_step_count,
        step_count_delta=delta,
        step_count_ratio=ratio,
    )


def _compute_score(
    *,
    equivalence_rate: float,
    schema_valid: bool,
    effect_safe: bool,
    base_step_count: int,
    candidate_step_count: int,
    latency_regressed: bool,
) -> tuple[dict[str, float], float]:
    if candidate_step_count <= base_step_count:
        step_score = SCORE_WEIGHTS["step_efficiency"]
    elif base_step_count == 0:
        step_score = 0.0
    else:
        step_score = round(
            SCORE_WEIGHTS["step_efficiency"] * (base_step_count / candidate_step_count),
            4,
        )

    breakdown: dict[str, float] = {
        "output_parity": round(SCORE_WEIGHTS["output_parity"] * equivalence_rate, 4),
        "schema_validity": SCORE_WEIGHTS["schema_validity"] if schema_valid else 0.0,
        "effect_safety": SCORE_WEIGHTS["effect_safety"] if effect_safe else 0.0,
        "step_efficiency": step_score,
        "latency_efficiency": 0.0 if latency_regressed else SCORE_WEIGHTS["latency_efficiency"],
    }
    total = round(sum(breakdown.values()), 4)
    return breakdown, min(100.0, max(0.0, total))


def benchmark_recombination(
    base: RecombinedPipeline | DagManifest | Callable[..., Any],
    candidate: RecombinedPipeline | DagManifest | Callable[..., Any],
    corpus: Iterable[Any],
    *,
    base_manifest: DagManifest | None = None,
    candidate_manifest: DagManifest | None = None,
    base_step_count: int | None = None,
    candidate_step_count: int | None = None,
    base_effects: str | Iterable[str] | None = None,
    candidate_effects: str | Iterable[str] | None = None,
    base_callables: Mapping[str, Callable[..., Any]] | None = None,
    candidate_callables: Mapping[str, Callable[..., Any]] | None = None,
    comparator: Callable[[Any, Any], bool] | None = None,
    max_latency_ratio: float | None = DEFAULT_MAX_LATENCY_RATIO,
    require_exact: bool = True,
    case_id_fn: Callable[..., Any] | None = None,
    compatible_versions: frozenset[str] = COMPATIBLE_SCHEMA_VERSIONS,
) -> RecombinationBenchmarkReportV1:
    """Run a differential benchmark and deterministic quality score on base vs candidate."""
    base_id, base_fn, resolved_base_manifest = _resolve_target(
        base,
        explicit_manifest=base_manifest,
        callables=base_callables,
        compatible_versions=compatible_versions,
        fallback_id="base",
    )
    cand_id, cand_fn, resolved_cand_manifest = _resolve_target(
        candidate,
        explicit_manifest=candidate_manifest,
        callables=candidate_callables,
        compatible_versions=compatible_versions,
        fallback_id="candidate",
    )

    receipt = run_differential_equivalence(
        base_fn,
        cand_fn,
        corpus,
        comparator=comparator,
        max_latency_ratio=max_latency_ratio,
        require_exact=require_exact,
        case_id_fn=case_id_fn,
    )

    mismatches = [
        {
            "case_id": m.case_id,
            "reason": m.reason,
            "legacy_summary": m.legacy_summary,
            "candidate_summary": m.candidate_summary,
            "diff": m.diff,
        }
        for m in receipt.mismatches
    ]
    parity = RecombinationParitySummaryV1(
        total_cases=receipt.total_cases,
        equivalent_cases=receipt.equivalent_cases,
        equivalence_rate=receipt.equivalence_rate,
        passed=len(receipt.mismatches) == 0,
        mismatch_count=len(receipt.mismatches),
        mismatches=mismatches,
    )

    schema = _evaluate_schema(resolved_base_manifest, resolved_cand_manifest, compatible_versions)
    effects = _evaluate_effects(
        _extract_effects(base_effects, resolved_base_manifest),
        _extract_effects(candidate_effects, resolved_cand_manifest),
    )

    resolved_base_steps = (
        base_step_count
        if base_step_count is not None
        else (len(resolved_base_manifest.steps) if resolved_base_manifest is not None else 1)
    )
    resolved_cand_steps = (
        candidate_step_count
        if candidate_step_count is not None
        else (len(resolved_cand_manifest.steps) if resolved_cand_manifest is not None else 1)
    )
    steps = _evaluate_steps(resolved_base_steps, resolved_cand_steps)

    timing = RecombinationTimingV1(
        base_p50_ms=receipt.legacy_p50_ms,
        candidate_p50_ms=receipt.candidate_p50_ms,
        base_p95_ms=receipt.legacy_p95_ms,
        candidate_p95_ms=receipt.candidate_p95_ms,
        p50_speedup_ratio=receipt.p50_speedup_ratio,
        p95_speedup_ratio=receipt.p95_speedup_ratio,
    )

    flags: list[str] = []
    if receipt.equivalence_rate < 1.0 or receipt.mismatches:
        flags.append("output_mismatch")
    if not schema.schema_valid:
        flags.append("schema_invalid")
    if not effects.effect_safe:
        flags.append("effect_escalation")
    if max_latency_ratio is not None and not receipt.latency_gate_passed:
        flags.append("latency_regression")
    if steps.candidate_step_count > steps.base_step_count:
        flags.append("step_count_increase")
    regression_flags = tuple(sorted(flags))

    score_breakdown, quality_score = _compute_score(
        equivalence_rate=receipt.equivalence_rate,
        schema_valid=schema.schema_valid,
        effect_safe=effects.effect_safe,
        base_step_count=steps.base_step_count,
        candidate_step_count=steps.candidate_step_count,
        latency_regressed="latency_regression" in regression_flags,
    )

    passed = len(regression_flags) == 0
    deterministic_payload: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "base_id": base_id,
        "candidate_id": cand_id,
        "passed": passed,
        "quality_score": quality_score,
        "score_breakdown": score_breakdown,
        "regression_flags": list(regression_flags),
        "parity": parity.to_dict(),
        "schema": schema.to_dict(),
        "effects": effects.to_dict(),
        "steps": steps.to_dict(),
        "max_latency_ratio": max_latency_ratio,
    }
    digest = sha256_canonical(deterministic_payload)

    return RecombinationBenchmarkReportV1(
        schema_version=REPORT_SCHEMA_VERSION,
        base_id=base_id,
        candidate_id=cand_id,
        passed=passed,
        quality_score=quality_score,
        score_breakdown=score_breakdown,
        regression_flags=regression_flags,
        parity=parity,
        schema=schema,
        effects=effects,
        steps=steps,
        timing_ms=timing,
        max_latency_ratio=max_latency_ratio,
        canonical_digest=digest,
        differential_receipt=receipt,
    )


def format_benchmark_report_json(
    report: RecombinationBenchmarkReportV1,
    *,
    include_timing: bool = True,
    indent: int | None = 2,
) -> str:
    """Serialize a RecombinationBenchmarkReportV1 to deterministic sorted JSON."""
    return json.dumps(
        report.to_dict(include_timing=include_timing),
        sort_keys=True,
        indent=indent,
        ensure_ascii=True,
    )
