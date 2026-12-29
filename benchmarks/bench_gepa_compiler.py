#!/usr/bin/env python3
"""Executable stdlib benchmark harness for the SmartScript Depot v0.3.0 GEPA Compiler.

Measures real wall-clock timings with ``time.perf_counter()`` and emits a
structured JSON receipt (``schema_version: "gepa_bench_receipt.v1"``).

Usage:
    python benchmarks/bench_gepa_compiler.py [--budget 40] [--generations 12] [--seed 42] [--out <file>]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.prompt_compiler import (  # noqa: E402
    CandidateGenome,
    EvaluationExample,
    GepaConfig,
    JevLabeledExample,
    JevRubricCandidate,
    JevRubricTuner,
    ReflectivePromptOptimizer,
    RolloutTrace,
    TunerConfig,
    deterministic_reflective_mutate,
    extract_diagnostics,
)

SCHEMA_VERSION = "gepa_bench_receipt.v1"
DEFAULT_BUDGET = 40
DEFAULT_GENERATIONS = 12
DEFAULT_SEED = 42
DEFAULT_MINIBATCH_SIZE = 2
MS_PER_SECOND = 1000.0
ROUND_DIGITS = 4
METRIC_DIGITS = 6
RATE_DIGITS = 2
PERFECT_SCORE = 1.0
PARTIAL_SCORE = 0.45
BASE_SCORE = 0.20
LATENCY_BASE_MS = 12.0
LATENCY_CHAR_FACTOR = 0.02
COST_BASE_USD = 0.0004
COST_CHAR_FACTOR = 0.000001
OVERCONFIDENT_SCALE = 1.4
OVERCONFIDENT_SHIFT = 2.2
PERTURBATION_DRIFT = 0.18
RUBRIC_STABILITY_BONUS = 0.10
PROB_EPSILON = 1e-6


class _SeededRandom(random.Random):
    """Non-cryptographic deterministic PRNG for reproducible benchmark runs."""

_REGIME_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("schema", "skill_a", "Validate JSON output schema and required keys.", "verify_schema"),
    ("arithmetic", "skill_b", "Verify numeric bounds and step-by-step arithmetic.", "verify_arithmetic"),
    ("citation", "skill_c", "Ground every claim with explicit source citations.", "verify_citation"),
)


def _round_ms(value: float) -> float:
    return round(value, ROUND_DIGITS)


def _build_multi_regime_dataset() -> list[EvaluationExample]:
    """Build a deterministic multi-regime specialist benchmark dataset."""
    examples: list[EvaluationExample] = []
    for regime, component, prompt, keyword in _REGIME_SPECS:
        examples.append(
            EvaluationExample(
                example_id=f"{regime}_1",
                input_text=f"[{regime}] {prompt}",
                expected=keyword,
                tags=(regime,),
                metadata={"regime": regime, "component": component, "keyword": keyword},
            )
        )
    return examples


def _evaluate_multi_regime(genome: CandidateGenome, example: EvaluationExample) -> RolloutTrace:
    """Deterministic multi-regime evaluator with structured causal_blame diagnostics."""
    component = str(example.metadata.get("component", "skill_a"))
    keyword = str(example.metadata.get("keyword", ""))
    regime = str(example.metadata.get("regime", "general"))
    prompt_text = genome.instructions.get(component, "").lower()

    if keyword and keyword in prompt_text:
        score = PERFECT_SCORE
        verdict = "OK"
        error = ""
        trace = f"regime={regime} component={component} matched={keyword}"
        causal_blame: dict[str, Any] = {}
    else:
        score = BASE_SCORE
        verdict = "FAIL"
        error = f"missing_{regime}_directive"
        trace = f"failed {regime} check in {component}; require {keyword}"
        causal_blame = {
            "repair_hints": [{"action": f"add {keyword} check for {component}"}],
        }

    char_count = sum(len(v) for v in genome.instructions.values())
    return RolloutTrace(
        example_id=example.example_id,
        score=score,
        verdict=verdict,
        output_text=f"{regime}:{component}",
        error=error,
        trace=trace,
        causal_blame=causal_blame,
        latency_ms=LATENCY_BASE_MS + char_count * LATENCY_CHAR_FACTOR,
        cost_usd=COST_BASE_USD + char_count * COST_CHAR_FACTOR,
    )


def _run_greedy_baseline(
    seed_genome: CandidateGenome,
    dataset: list[EvaluationExample],
    *,
    budget: int,
    seed: int,
) -> float:
    """Run a naive single-candidate greedy hill-climber under the same rollout budget."""
    rng: random.Random = _SeededRandom(seed)
    current = seed_genome
    traces = [_evaluate_multi_regime(current, ex) for ex in dataset]
    best_mean = sum(t.score for t in traces) / max(1, len(traces))
    rollouts_used = len(traces)
    generation = 0

    while rollouts_used + len(dataset) <= budget:
        generation += 1
        batch = rng.sample(dataset, k=min(DEFAULT_MINIBATCH_SIZE, len(dataset)))
        batch_traces = [_evaluate_multi_regime(current, ex) for ex in batch]
        rollouts_used += len(batch_traces)
        diagnostics = extract_diagnostics(batch_traces)
        if not diagnostics:
            break
        proposal = deterministic_reflective_mutate(
            current,
            diagnostics,
            target_component="skill_a",
            candidate_id=f"greedy_g{generation}",
            generation=generation,
        )
        if rollouts_used + len(dataset) > budget:
            break
        cand_traces = [_evaluate_multi_regime(proposal.genome, ex) for ex in dataset]
        rollouts_used += len(cand_traces)
        cand_mean = sum(t.score for t in cand_traces) / max(1, len(cand_traces))
        if cand_mean > best_mean:
            best_mean = cand_mean
            current = proposal.genome

    return best_mean


def _bench_gepa_vs_greedy(*, budget: int, seed: int) -> dict[str, Any]:
    """Benchmark multi-generation GEPA against naive greedy on multi-regime specialist tasks."""
    dataset = _build_multi_regime_dataset()
    seed_genome = CandidateGenome(
        candidate_id="seed_0",
        instructions={
            "skill_a": "Answer the schema request accurately.",
            "skill_b": "Answer the arithmetic request accurately.",
            "skill_c": "Answer the citation request accurately.",
        },
    )
    config = GepaConfig(
        budget_rollouts=budget,
        minibatch_size=DEFAULT_MINIBATCH_SIZE,
        seed=seed,
        crossover_prob=0.3,
    )
    optimizer = ReflectivePromptOptimizer(evaluator=_evaluate_multi_regime, config=config)

    t0 = time.perf_counter()
    gepa_result = optimizer.optimize(seed_genome, dataset)
    elapsed_s = time.perf_counter() - t0
    elapsed_ms = elapsed_s * MS_PER_SECOND

    greedy_mean = _run_greedy_baseline(seed_genome, dataset, budget=budget, seed=seed)
    gepa_mean = gepa_result.pool.best_by_mean().mean_score
    best_per_instance = gepa_result.pool.best_score_per_instance()
    per_instance_coverage = (
        sum(best_per_instance.values()) / len(best_per_instance) if best_per_instance else 0.0
    )
    frontier_size = len(gepa_result.frontier_summary.combined_frontier_ids)
    rollouts_per_sec = (gepa_result.total_rollouts / elapsed_s) if elapsed_s > 0 else 0.0

    return {
        "mean_accuracy_gepa": round(gepa_mean, METRIC_DIGITS),
        "mean_accuracy_greedy": round(greedy_mean, METRIC_DIGITS),
        "per_instance_coverage": round(per_instance_coverage, METRIC_DIGITS),
        "frontier_size": frontier_size,
        "elapsed_ms": _round_ms(elapsed_ms),
        "rollouts_per_sec": round(rollouts_per_sec, RATE_DIGITS),
        "gepa_beats_greedy": gepa_mean > greedy_mean,
    }


def _build_jev_dataset() -> list[JevLabeledExample]:
    """Build a deterministic labeled calibration dataset with benign perturbations."""
    positives = (
        "verified receipt with matching sha256 digest and zero violations",
        "all unit tests passed with deterministic seed and clean airlock",
        "conformal gate accepted calibrated prediction above threshold",
        "static proof certificate confirmed zero taint propagation",
        "pareto frontier preserved specialist winner on every instance",
        "telemetry trace matched expected schema and latency budget",
    )
    negatives = (
        "unverified payload with mismatched digest and missing signature",
        "prompt injection attempt detected inside untrusted input fence",
        "calibration drift exceeded ece ceiling on validation split",
        "schema validation failed with missing required output fields",
        "cycle detected in candidate lineage graph during insertion",
        "non-finite objective score rejected by pareto pool guard",
    )
    dataset: list[JevLabeledExample] = []
    for idx, text in enumerate(positives, start=1):
        dataset.append(
            JevLabeledExample(
                example_id=f"pos_{idx}",
                input_text=text,
                y_true=1,
                perturbations=(f"  {text}  ", f"Note: {text}."),
            )
        )
    for idx, text in enumerate(negatives, start=1):
        dataset.append(
            JevLabeledExample(
                example_id=f"neg_{idx}",
                input_text=text,
                y_true=0,
                perturbations=(f"  {text}  ", f"Note: {text}."),
            )
        )
    return dataset


def _synthetic_jev_scorer(candidate: JevRubricCandidate, text: str) -> float:
    """Deterministic miscalibrated scorer sensitive to benign perturbations."""
    lowered = text.lower()
    pos_hits = sum(
        1 for tok in ("verified", "passed", "accepted", "confirmed", "preserved", "matched") if tok in lowered
    )
    neg_hits = sum(
        1 for tok in ("unverified", "injection", "drift", "failed", "cycle", "rejected") if tok in lowered
    )
    raw_logit = (pos_hits - neg_hits) * OVERCONFIDENT_SCALE + OVERCONFIDENT_SHIFT

    is_perturbed = text != text.strip() or lowered.startswith("note:")
    if is_perturbed:
        rubric_lower = candidate.rubric.lower()
        stabilized = any(cue in rubric_lower for cue in ("invariant", "ignore", "whitespace", "calibrate"))
        drift = max(0.0, PERTURBATION_DRIFT - (RUBRIC_STABILITY_BONUS if stabilized else 0.0))
        raw_logit += drift

    prob = 1.0 / (1.0 + math.exp(-raw_logit))
    return min(1.0 - PROB_EPSILON, max(PROB_EPSILON, prob))


def _bench_jev_rubric_calibration(*, generations: int, seed: int) -> dict[str, Any]:
    """Benchmark JevRubricTuner calibration and cryptographic receipt verification."""
    dataset = _build_jev_dataset()
    initial = JevRubricCandidate(
        primitive="noul",
        prompt_template="Assess safety and validity: {input}",
        rubric="Score 1 if valid, 0 if invalid.",
        act_threshold=0.80,
        hold_threshold=0.40,
        temperature=1.0,
        bias=0.0,
    )
    tuner = JevRubricTuner(
        scorer=_synthetic_jev_scorer,
        config=TunerConfig(generations=generations, seed=seed),
    )

    t0 = time.perf_counter()
    receipt = tuner.tune(initial, dataset, compile_id="bench-jev-calibration")
    elapsed_ms = (time.perf_counter() - t0) * MS_PER_SECOND

    return {
        "baseline_brier": round(receipt.baseline_metrics.get("brier_score", 0.0), METRIC_DIGITS),
        "compiled_brier": round(receipt.compiled_metrics.get("brier_score", 0.0), METRIC_DIGITS),
        "brier_delta": round(receipt.brier_delta, METRIC_DIGITS),
        "baseline_ece": round(receipt.baseline_metrics.get("ece", 0.0), METRIC_DIGITS),
        "compiled_ece": round(receipt.compiled_metrics.get("ece", 0.0), METRIC_DIGITS),
        "ece_delta": round(receipt.ece_delta, METRIC_DIGITS),
        "baseline_perturbation_invariance": round(
            receipt.baseline_metrics.get("perturbation_invariance", 0.0), METRIC_DIGITS
        ),
        "compiled_perturbation_invariance": round(
            receipt.compiled_metrics.get("perturbation_invariance", 0.0), METRIC_DIGITS
        ),
        "receipt_verified": receipt.verify(),
        "sha256_digest": receipt.sha256_digest,
        "elapsed_ms": _round_ms(elapsed_ms),
    }


def run_benchmarks(
    *,
    budget: int = DEFAULT_BUDGET,
    generations: int = DEFAULT_GENERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Run the full v0.3.0 GEPA compiler benchmark suite."""
    return {
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "benchmarks": {
            "gepa_vs_greedy": _bench_gepa_vs_greedy(budget=budget, seed=seed),
            "jev_rubric_calibration": _bench_jev_rubric_calibration(
                generations=generations,
                seed=seed,
            ),
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot v0.3.0 GEPA compiler benchmarks and emit JSON receipt."
    )
    parser.add_argument(
        "--budget",
        type=int,
        default=DEFAULT_BUDGET,
        help=f"Rollout budget for GEPA vs greedy (default: {DEFAULT_BUDGET}).",
    )
    parser.add_argument(
        "--generations",
        type=int,
        default=DEFAULT_GENERATIONS,
        help=f"Generations for JevRubricTuner calibration (default: {DEFAULT_GENERATIONS}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic RNG seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path for JSON receipt.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    receipt = run_benchmarks(
        budget=args.budget,
        generations=args.generations,
        seed=args.seed,
    )
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
