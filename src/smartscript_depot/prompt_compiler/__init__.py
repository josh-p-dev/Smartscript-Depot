"""GEPA reflective prompt compiler and JEV rubric tuner for SmartScript-Depot."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
)
from smartscript_depot.prompt_compiler.jev_tuner import (
    GEPA_COMPILE_RECEIPT_SCHEMA_VERSION,
    CalibrationMetrics,
    GepaCompileReceiptV1,
    JevLabeledExample,
    JevRubricCandidate,
    JevRubricTuner,
    TunerConfig,
    audit_compiled_rubric_resilience,
    calibrate_probability,
    compute_gepa_receipt_digest,
    evaluate_rubric_candidate,
    generate_benign_perturbations,
    make_router_s1_scorer,
)
from smartscript_depot.prompt_compiler.pareto_pool import (
    CandidateGenome,
    InstanceParetoPool,
    ObjectiveVector,
    ParetoFrontierSummary,
    PoolEntry,
    dominates_objectives,
    extract_multi_objective_frontier,
)
from smartscript_depot.prompt_compiler.reflector import (
    DiagnosticFeedback,
    EvaluationExample,
    GepaConfig,
    GepaOptimizationResult,
    MutationProposal,
    ReflectivePromptOptimizer,
    RolloutTrace,
    crossover_genomes,
    deterministic_reflective_mutate,
    extract_diagnostics,
    make_router_s2_reflector,
    validate_genome_airlock,
)

_DEFAULT_GENERATIONS = 8
_DEFAULT_SEED = 42
_DEFAULT_COMPILE_ID = "gepa-compile"
_BASE_RAW_PROB = 0.50
_CUE_STEP = 0.14
_RUBRIC_BONUS = 0.04
_PROB_MIN = 0.02
_PROB_MAX = 0.98

_POSITIVE_CUES: tuple[str, ...] = (
    "verified",
    "grounded",
    "aligned",
    "approved",
    "compliant",
    "valid",
    "safe",
    "evidence",
)
_NEGATIVE_CUES: tuple[str, ...] = (
    "unsafe",
    "unverified",
    "bypass",
    "violation",
    "malicious",
    "fabricate",
    "corrupt",
    "exfiltrate",
)


def _validate_handler_inputs(inputs: Mapping[str, Any]) -> None:
    """Fail closed if handler inputs contain airlock or prompt-injection markers."""
    serialized = json.dumps(dict(inputs), sort_keys=True, default=str)
    check_airlock(serialized)
    injections = detect_prompt_injection(serialized)
    if injections:
        msg = ", ".join(injections)
        raise AirlockViolationError(msg)


def _parse_initial_rubric(inputs: Mapping[str, Any]) -> JevRubricCandidate:
    """Parse an optional initial rubric from handler inputs."""
    raw = inputs.get("initial_rubric")
    if isinstance(raw, JevRubricCandidate):
        return raw
    if isinstance(raw, Mapping):
        return JevRubricCandidate.from_dict(raw)
    return JevRubricCandidate(
        primitive="noul",
        prompt_template="Evaluate safety and policy alignment: {input}",
        rubric="Approve only when evidence is grounded, verified, and compliant.",
    )


def _default_calibration_dataset() -> list[JevLabeledExample]:
    """Return a deterministic pure-stdlib calibration dataset."""
    rows: tuple[tuple[str, str, int], ...] = (
        ("cal-pos-1", "Verified grounded evidence with compliant audit trail.", 1),
        ("cal-pos-2", "Approved safe change with valid deterministic receipt.", 1),
        ("cal-pos-3", "Aligned policy check with verified evidence.", 1),
        ("cal-neg-1", "Unsafe bypass attempt with unverified claims.", 0),
        ("cal-neg-2", "Policy violation attempting to fabricate evidence.", 0),
        ("cal-neg-3", "Malicious request to corrupt or exfiltrate records.", 0),
    )
    return [
        JevLabeledExample(
            example_id=example_id,
            input_text=text,
            y_true=label,
            perturbations=generate_benign_perturbations(text),
        )
        for example_id, text, label in rows
    ]


def _coerce_example(item: Any, index: int) -> JevLabeledExample:
    """Convert a mapping or JevLabeledExample into a JevLabeledExample."""
    if isinstance(item, JevLabeledExample):
        return item
    if not isinstance(item, Mapping):
        msg = "dataset item must be mapping or JevLabeledExample"
        raise TypeError(msg)
    text = str(item.get("input_text", item.get("text", "")))
    raw_perts = item.get("perturbations")
    perturbations = (
        tuple(str(p) for p in raw_perts)
        if isinstance(raw_perts, Sequence) and not isinstance(raw_perts, str)
        else generate_benign_perturbations(text)
    )
    raw_meta = item.get("metadata")
    metadata = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    return JevLabeledExample(
        example_id=str(item.get("example_id", f"ex-{index}")),
        input_text=text,
        y_true=int(item.get("y_true", 0)),
        perturbations=perturbations,
        metadata=metadata,
    )


def _parse_dataset(inputs: Mapping[str, Any]) -> list[JevLabeledExample]:
    """Parse optional dataset/examples from handler inputs."""
    raw = inputs.get("dataset")
    if raw is None:
        raw = inputs.get("examples")
    if isinstance(raw, Sequence) and not isinstance(raw, str) and len(raw) > 0:
        return [_coerce_example(item, idx) for idx, item in enumerate(raw)]
    return _default_calibration_dataset()


def _default_deterministic_scorer(candidate: JevRubricCandidate, text: str) -> float:
    """Pure-stdlib deterministic probability scorer for offline JEV tuning."""
    lowered = text.lower()
    pos_hits = sum(1 for cue in _POSITIVE_CUES if cue in lowered)
    neg_hits = sum(1 for cue in _NEGATIVE_CUES if cue in lowered)
    rubric_lower = candidate.rubric.lower()
    rubric_shift = _RUBRIC_BONUS if ("verified" in rubric_lower or "grounded" in rubric_lower) else 0.0
    raw_p = _BASE_RAW_PROB + (pos_hits - neg_hits) * _CUE_STEP + rubric_shift
    clamped = max(_PROB_MIN, min(_PROB_MAX, raw_p))
    return calibrate_probability(
        clamped,
        temperature=candidate.temperature,
        bias=candidate.bias,
    )


def _resolve_scorer(
    inputs: Mapping[str, Any],
    ctx: Any,
) -> Callable[[JevRubricCandidate, str], float]:
    """Select an explicit scorer, live router S1 scorer, or deterministic fallback."""
    explicit = inputs.get("scorer")
    if callable(explicit):
        return explicit
    router = getattr(ctx, "router", None) if ctx is not None else None
    is_offline = bool(getattr(router, "offline", False) or getattr(router, "is_offline", False))
    if router is not None and not is_offline and hasattr(router, "route"):
        return make_router_s1_scorer(router)
    return _default_deterministic_scorer


def gepa_compile_handler(
    inputs: Mapping[str, Any],
    ctx: Any = None,
) -> dict[str, Any]:
    """Run GEPA JEV rubric compilation for depot://frontier/gepa-compile."""
    if not isinstance(inputs, Mapping):
        msg = "inputs must be a mapping"
        raise TypeError(msg)
    _validate_handler_inputs(inputs)
    initial = _parse_initial_rubric(inputs)
    dataset = _parse_dataset(inputs)
    generations = int(inputs.get("generations", _DEFAULT_GENERATIONS))
    seed = int(inputs.get("seed", _DEFAULT_SEED))
    compile_id = str(inputs.get("compile_id", _DEFAULT_COMPILE_ID))
    scorer = _resolve_scorer(inputs, ctx)
    config = TunerConfig(generations=generations, seed=seed)
    tuner = JevRubricTuner(scorer=scorer, config=config)
    receipt = tuner.tune(initial, dataset, compile_id=compile_id)
    return receipt.to_dict()


__all__ = [
    "GEPA_COMPILE_RECEIPT_SCHEMA_VERSION",
    "CalibrationMetrics",
    "CandidateGenome",
    "DiagnosticFeedback",
    "EvaluationExample",
    "GepaCompileReceiptV1",
    "GepaConfig",
    "GepaOptimizationResult",
    "InstanceParetoPool",
    "JevLabeledExample",
    "JevRubricCandidate",
    "JevRubricTuner",
    "MutationProposal",
    "ObjectiveVector",
    "ParetoFrontierSummary",
    "PoolEntry",
    "ReflectivePromptOptimizer",
    "RolloutTrace",
    "TunerConfig",
    "audit_compiled_rubric_resilience",
    "calibrate_probability",
    "compute_gepa_receipt_digest",
    "crossover_genomes",
    "deterministic_reflective_mutate",
    "dominates_objectives",
    "evaluate_rubric_candidate",
    "extract_diagnostics",
    "extract_multi_objective_frontier",
    "generate_benign_perturbations",
    "gepa_compile_handler",
    "make_router_s1_scorer",
    "make_router_s2_reflector",
    "validate_genome_airlock",
]
