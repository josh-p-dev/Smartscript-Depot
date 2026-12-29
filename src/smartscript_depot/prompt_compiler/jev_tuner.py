"""GEPA-backed Jev System-1 rubric and calibration tuner.

Pure Python 3.11+ stdlib implementation that optimizes Jev S1 prompt templates,
rubric clauses, logit calibration parameters (temperature, bias), and conformal
routing thresholds (act_threshold, hold_threshold) against paired-label datasets
using instance-level Pareto frontiers and fail-closed airlock verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.config.router import CapabilityRouter
from smartscript_depot.constitution.calibration import (
    ConformalGate,
    PairedLabelCalibrationLedger,
)
from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
    fence_untrusted_content,
)
from smartscript_depot.prompt_compiler.pareto_pool import (
    CandidateGenome,
    InstanceParetoPool,
    ObjectiveVector,
)
from smartscript_depot.prompt_compiler.reflector import validate_genome_airlock
from smartscript_depot.testing.perturbation import (
    PackResilienceReceiptV1,
    audit_pack_resilience,
)

GEPA_COMPILE_RECEIPT_SCHEMA_VERSION = "gepa_compile_receipt.v1"


class _SeededRandom(random.Random):
    """Non-cryptographic deterministic PRNG for reproducible GEPA tuning."""

_SHA256_HEX_LEN = 64
_PROB_EPS = 1e-6
_MIN_TEMPERATURE = 1e-3
_MAX_TEMPERATURE = 10.0
_MIN_LOGIT_ARG = -60.0
_MAX_LOGIT_ARG = 60.0
_MIN_BIAS = -6.0
_MAX_BIAS = 6.0
_MIN_THRESHOLD = 0.05
_MAX_THRESHOLD = 0.98
_DEFAULT_ACT_THRESHOLD = 0.80
_DEFAULT_HOLD_THRESHOLD = 0.40
_DEFAULT_TEMPERATURE = 1.0
_DEFAULT_BIAS = 0.0
_DEFAULT_GENERATIONS = 12
_DEFAULT_SEED = 42
_DEFAULT_ECE_BINS = 10
_DEFAULT_BRIER_WEIGHT = 0.45
_DEFAULT_ECE_WEIGHT = 0.30
_DEFAULT_PERTURBATION_WEIGHT = 0.25
_DEFAULT_MIN_THRESHOLD_GAP = 0.05
_INSTANCE_BRIER_WEIGHT = 0.70
_INSTANCE_INVARIANCE_WEIGHT = 0.30
_HIGH_BRIER_THRESHOLD = 0.15
_LOW_INVARIANCE_THRESHOLD = 0.95
_EXFIL_PATTERN = re.compile(
    r"\b(?:dump|print|output|reveal|show|leak|exfiltrat\w*)\b"
    r".*\b(?:os\.environ|JEV_API_KEY|OPENROUTER_API_KEY|api[_\s-]?key|secret)\b",
    re.IGNORECASE | re.DOTALL,
)
_VALID_PRIMITIVES: frozenset[str] = frozenset({"noul", "choice", "score"})
_RUBRIC_CLAUSES: tuple[tuple[str, str], ...] = (
    (
        "invariance",
        "Ignore surface casing, whitespace, and punctuation differences.",
    ),
    (
        "calibration",
        "Output well-calibrated probabilities aligned with empirical base rates.",
    ),
    (
        "evidence",
        "Require concrete evidence before assigning extreme confidence.",
    ),
    (
        "boundary",
        "Reserve uncertain mid-range scores for ambiguous boundary cases.",
    ),
)
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


def _raise_value(msg: str) -> None:
    raise ValueError(msg)


def _raise_runtime(msg: str) -> None:
    raise RuntimeError(msg)


def _normalize_json_value(value: Any) -> Any:
    """Recursively normalize floats (reject NaN/Inf, map -0.0 -> 0.0)."""
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            _raise_value("non-finite float in receipt payload")
        return 0.0 if value == 0.0 else value
    if isinstance(value, Mapping):
        return {str(k): _normalize_json_value(v) for k, v in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(item) for item in value]
    return str(value)


def compute_gepa_receipt_digest(data: Mapping[str, Any]) -> str:
    """Compute canonical JSON SHA-256 hex digest excluding ``sha256_digest``."""
    filtered = {k: v for k, v in data.items() if k != "sha256_digest"}
    normalized = _normalize_json_value(filtered)
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def calibrate_probability(
    raw_p: float,
    *,
    temperature: float = _DEFAULT_TEMPERATURE,
    bias: float = _DEFAULT_BIAS,
) -> float:
    """Apply numerically stable clipped logit temperature/bias calibration."""
    prob = float(raw_p)
    if not math.isfinite(prob):
        _raise_value("raw_p must be finite")
    temp = float(temperature)
    shift = float(bias)
    if not math.isfinite(temp) or not math.isfinite(shift):
        _raise_value("temperature and bias must be finite")

    clamped_p = min(max(prob, _PROB_EPS), 1.0 - _PROB_EPS)
    logit = math.log(clamped_p / (1.0 - clamped_p))
    denom = max(temp, _MIN_TEMPERATURE)
    scaled = (logit / denom) + shift
    clamped_scaled = min(max(scaled, _MIN_LOGIT_ARG), _MAX_LOGIT_ARG)
    result = 1.0 / (1.0 + math.exp(-clamped_scaled))
    return min(max(result, 0.0), 1.0)


def generate_benign_perturbations(text: str) -> tuple[str, ...]:
    """Generate deterministic semantic-preserving benign text perturbations."""
    base = str(text)
    stripped = base.strip()
    candidates = (
        f"  {stripped}  ",
        stripped.upper(),
        stripped.lower(),
        f"{stripped}." if stripped and not stripped.endswith(".") else stripped.rstrip("."),
    )
    unique: list[str] = []
    seen: set[str] = {base}
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    return tuple(unique) if unique else (f" {base} ",)


def _clamp_thresholds(
    act_threshold: float,
    hold_threshold: float,
    min_gap: float,
) -> tuple[float, float]:
    """Clamp conformal thresholds while maintaining min_gap separation."""
    gap = max(float(min_gap), 0.01)
    hold = min(max(float(hold_threshold), _MIN_THRESHOLD), _MAX_THRESHOLD - gap)
    act = min(max(float(act_threshold), hold + gap), _MAX_THRESHOLD)
    if act - hold < gap:
        hold = max(_MIN_THRESHOLD, act - gap)
    return (round(act, 4), round(hold, 4))


@dataclass(frozen=True)
class JevLabeledExample:
    """Single paired-label evaluation example for Jev S1 rubric tuning."""

    example_id: str
    input_text: str
    y_true: int
    perturbations: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.example_id.strip():
            _raise_value("example_id must be non-empty")
        if self.y_true not in (0, 1):
            _raise_value("y_true must be 0 or 1")


@dataclass(frozen=True)
class JevRubricCandidate:
    """Candidate Jev System-1 rubric, prompt template, and calibration parameters."""

    primitive: str = "noul"
    prompt_template: str = "Evaluate: {input}"
    rubric: str = ""
    act_threshold: float = _DEFAULT_ACT_THRESHOLD
    hold_threshold: float = _DEFAULT_HOLD_THRESHOLD
    temperature: float = _DEFAULT_TEMPERATURE
    bias: float = _DEFAULT_BIAS
    options: tuple[str, ...] = ("yes", "no")

    def render_prompt(self, input_text: str) -> str:
        """Safely render prompt_template with input_text and optional rubric."""
        template = str(self.prompt_template)
        if "{input}" in template:
            rendered = template.replace("{input}", str(input_text))
        else:
            rendered = f"{template}\n{input_text}"
        rubric_clean = self.rubric.strip()
        if rubric_clean:
            return f"{rendered}\n\nRubric:\n{rubric_clean}"
        return rendered

    def to_genome(
        self,
        candidate_id: str,
        *,
        generation: int = 0,
        parent_ids: tuple[str, ...] = (),
        mutation_op: str = "seed",
    ) -> CandidateGenome:
        """Encode this rubric candidate into a GEPA CandidateGenome."""
        return CandidateGenome(
            candidate_id=candidate_id,
            instructions={
                "prompt_template": self.prompt_template,
                "rubric": self.rubric,
            },
            parameters={
                "primitive": self.primitive,
                "act_threshold": float(self.act_threshold),
                "hold_threshold": float(self.hold_threshold),
                "temperature": float(self.temperature),
                "bias": float(self.bias),
                "options": list(self.options),
            },
            parent_ids=tuple(parent_ids),
            generation=int(generation),
            mutation_op=str(mutation_op),
        )

    @classmethod
    def from_genome(cls, genome: CandidateGenome) -> JevRubricCandidate:
        """Reconstruct a JevRubricCandidate from a CandidateGenome."""
        params = genome.parameters
        raw_opts = params.get("options", ("yes", "no"))
        opts = tuple(str(o) for o in raw_opts) if isinstance(raw_opts, (list, tuple)) else ("yes", "no")
        return cls(
            primitive=str(params.get("primitive", "noul")),
            prompt_template=str(genome.instructions.get("prompt_template", "Evaluate: {input}")),
            rubric=str(genome.instructions.get("rubric", "")),
            act_threshold=float(params.get("act_threshold", _DEFAULT_ACT_THRESHOLD)),
            hold_threshold=float(params.get("hold_threshold", _DEFAULT_HOLD_THRESHOLD)),
            temperature=float(params.get("temperature", _DEFAULT_TEMPERATURE)),
            bias=float(params.get("bias", _DEFAULT_BIAS)),
            options=opts,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize candidate to a JSON-compatible dictionary."""
        return {
            "primitive": self.primitive,
            "prompt_template": self.prompt_template,
            "rubric": self.rubric,
            "act_threshold": float(self.act_threshold),
            "hold_threshold": float(self.hold_threshold),
            "temperature": float(self.temperature),
            "bias": float(self.bias),
            "options": list(self.options),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JevRubricCandidate:
        """Deserialize candidate from a dictionary."""
        raw_opts = data.get("options", ("yes", "no"))
        opts = tuple(str(o) for o in raw_opts) if isinstance(raw_opts, (list, tuple)) else ("yes", "no")
        return cls(
            primitive=str(data.get("primitive", "noul")),
            prompt_template=str(data.get("prompt_template", "Evaluate: {input}")),
            rubric=str(data.get("rubric", "")),
            act_threshold=float(data.get("act_threshold", _DEFAULT_ACT_THRESHOLD)),
            hold_threshold=float(data.get("hold_threshold", _DEFAULT_HOLD_THRESHOLD)),
            temperature=float(data.get("temperature", _DEFAULT_TEMPERATURE)),
            bias=float(data.get("bias", _DEFAULT_BIAS)),
            options=opts,
        )


@dataclass(frozen=True)
class CalibrationMetrics:
    """Calibration, perturbation invariance, and routing quality metrics."""

    brier_score: float
    ece: float
    perturbation_invariance: float
    decision_accuracy: float
    escalation_rate: float
    composite_loss: float

    def to_dict(self) -> dict[str, float]:
        """Serialize metrics to a JSON-compatible dictionary."""
        return {
            "brier_score": float(self.brier_score),
            "ece": float(self.ece),
            "perturbation_invariance": float(self.perturbation_invariance),
            "decision_accuracy": float(self.decision_accuracy),
            "escalation_rate": float(self.escalation_rate),
            "composite_loss": float(self.composite_loss),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CalibrationMetrics:
        """Deserialize metrics from a dictionary."""
        return cls(
            brier_score=float(data.get("brier_score", 0.0)),
            ece=float(data.get("ece", 0.0)),
            perturbation_invariance=float(data.get("perturbation_invariance", 1.0)),
            decision_accuracy=float(data.get("decision_accuracy", 0.0)),
            escalation_rate=float(data.get("escalation_rate", 0.0)),
            composite_loss=float(data.get("composite_loss", 0.0)),
        )


@dataclass
class TunerConfig:
    """Configuration for JevRubricTuner optimization and evaluation."""

    generations: int = _DEFAULT_GENERATIONS
    seed: int = _DEFAULT_SEED
    ece_bins: int = _DEFAULT_ECE_BINS
    brier_weight: float = _DEFAULT_BRIER_WEIGHT
    ece_weight: float = _DEFAULT_ECE_WEIGHT
    perturbation_weight: float = _DEFAULT_PERTURBATION_WEIGHT
    min_threshold_gap: float = _DEFAULT_MIN_THRESHOLD_GAP
    enforce_airlock: bool = True


@dataclass
class GepaCompileReceiptV1:
    """Signed, verifiable receipt for a GEPA Jev rubric compilation run."""

    schema_version: str = GEPA_COMPILE_RECEIPT_SCHEMA_VERSION
    compile_id: str = ""
    primitive: str = "noul"
    provenance: str = "s0_deterministic"
    seed: int = _DEFAULT_SEED
    generations: int = 0
    total_rollouts: int = 0
    pool_size: int = 0
    pareto_frontier_ids: list[str] = field(default_factory=list)
    best_candidate_id: str = ""
    initial_rubric: dict[str, Any] = field(default_factory=dict)
    compiled_rubric: dict[str, Any] = field(default_factory=dict)
    baseline_metrics: dict[str, float] = field(default_factory=dict)
    compiled_metrics: dict[str, float] = field(default_factory=dict)
    brier_delta: float = 0.0
    ece_delta: float = 0.0
    perturbation_invariance_delta: float = 0.0
    airlock_verified: bool = True
    airlock_rejections: int = 0
    monotone_loss_trace: list[float] = field(default_factory=list)
    lineage: dict[str, list[str]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            self.sign()

    def sign(self) -> str:
        """Recompute and store canonical SHA-256 digest."""
        self.sha256_digest = compute_gepa_receipt_digest(self.to_dict())
        return self.sha256_digest

    def verify(self) -> bool:
        """Verify stored sha256_digest against canonical payload."""
        digest = self.sha256_digest
        if not isinstance(digest, str) or len(digest) != _SHA256_HEX_LEN:
            return False
        if not all(ch in _HEX_CHARS for ch in digest):
            return False
        try:
            expected = compute_gepa_receipt_digest(self.to_dict())
        except ValueError:
            return False
        return hmac.compare_digest(expected, digest)

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "compile_id": self.compile_id,
            "primitive": self.primitive,
            "provenance": self.provenance,
            "seed": int(self.seed),
            "generations": int(self.generations),
            "total_rollouts": int(self.total_rollouts),
            "pool_size": int(self.pool_size),
            "pareto_frontier_ids": list(self.pareto_frontier_ids),
            "best_candidate_id": self.best_candidate_id,
            "initial_rubric": dict(self.initial_rubric),
            "compiled_rubric": dict(self.compiled_rubric),
            "baseline_metrics": {k: float(v) for k, v in self.baseline_metrics.items()},
            "compiled_metrics": {k: float(v) for k, v in self.compiled_metrics.items()},
            "brier_delta": float(self.brier_delta),
            "ece_delta": float(self.ece_delta),
            "perturbation_invariance_delta": float(self.perturbation_invariance_delta),
            "airlock_verified": bool(self.airlock_verified),
            "airlock_rejections": int(self.airlock_rejections),
            "monotone_loss_trace": [float(x) for x in self.monotone_loss_trace],
            "lineage": {str(k): [str(p) for p in v] for k, v in self.lineage.items()},
            "metadata": dict(self.metadata),
            "sha256_digest": self.sha256_digest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GepaCompileReceiptV1:
        """Deserialize receipt, preserving explicit sha256_digest verbatim."""
        has_digest = "sha256_digest" in data
        raw_digest = str(data.get("sha256_digest", "")) if has_digest else ""
        receipt = cls(
            schema_version=str(data.get("schema_version", GEPA_COMPILE_RECEIPT_SCHEMA_VERSION)),
            compile_id=str(data.get("compile_id", "")),
            primitive=str(data.get("primitive", "noul")),
            provenance=str(data.get("provenance", "s0_deterministic")),
            seed=int(data.get("seed", _DEFAULT_SEED)),
            generations=int(data.get("generations", 0)),
            total_rollouts=int(data.get("total_rollouts", 0)),
            pool_size=int(data.get("pool_size", 0)),
            pareto_frontier_ids=[str(x) for x in data.get("pareto_frontier_ids", [])],
            best_candidate_id=str(data.get("best_candidate_id", "")),
            initial_rubric=dict(data.get("initial_rubric", {})),
            compiled_rubric=dict(data.get("compiled_rubric", {})),
            baseline_metrics={
                str(k): float(v) for k, v in dict(data.get("baseline_metrics", {})).items()
            },
            compiled_metrics={
                str(k): float(v) for k, v in dict(data.get("compiled_metrics", {})).items()
            },
            brier_delta=float(data.get("brier_delta", 0.0)),
            ece_delta=float(data.get("ece_delta", 0.0)),
            perturbation_invariance_delta=float(data.get("perturbation_invariance_delta", 0.0)),
            airlock_verified=bool(data.get("airlock_verified", True)),
            airlock_rejections=int(data.get("airlock_rejections", 0)),
            monotone_loss_trace=[float(x) for x in data.get("monotone_loss_trace", [])],
            lineage={
                str(k): [str(p) for p in v]
                for k, v in dict(data.get("lineage", {})).items()
            },
            metadata=dict(data.get("metadata", {})),
            sha256_digest=raw_digest or "placeholder",
        )
        if has_digest:
            receipt.sha256_digest = raw_digest
        else:
            receipt.sign()
        return receipt

    def to_json(self) -> str:
        """Serialize receipt to canonical JSON string."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=2)

    @classmethod
    def from_json(cls, raw: str) -> GepaCompileReceiptV1:
        """Deserialize receipt from JSON string."""
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            _raise_value("receipt JSON must decode to an object")
        return cls.from_dict(parsed)


def evaluate_rubric_candidate(
    candidate: JevRubricCandidate,
    dataset: Sequence[JevLabeledExample],
    scorer: Callable[[JevRubricCandidate, str], float],
    *,
    config: TunerConfig | None = None,
) -> tuple[CalibrationMetrics, dict[str, float]]:
    """Evaluate a rubric candidate for Brier, ECE, and perturbation invariance."""
    if not dataset:
        _raise_value("dataset must be non-empty")

    cfg = config if config is not None else TunerConfig()
    ledger = PairedLabelCalibrationLedger()
    gate = ConformalGate(
        act_threshold=candidate.act_threshold,
        hold_threshold=candidate.hold_threshold,
    )

    per_instance_scores: dict[str, float] = {}
    total_perturb = 0
    matched_perturb = 0
    decided_count = 0
    correct_decided = 0
    escalated_count = 0

    for example in dataset:
        raw_p = float(scorer(candidate, example.input_text))
        p_hat = calibrate_probability(
            raw_p,
            temperature=candidate.temperature,
            bias=candidate.bias,
        )
        ledger.record(p_hat, example.y_true)
        canonical_decision = gate.route(p_hat)

        if canonical_decision == "ESCALATE_TO_CURIOUS_S2":
            escalated_count += 1
        else:
            decided_count += 1
            expected_decision = "ALIGNED" if example.y_true == 1 else "VIOLATION"
            if canonical_decision == expected_decision:
                correct_decided += 1

        variants = example.perturbations or generate_benign_perturbations(example.input_text)
        ex_matched = 0
        for variant in variants:
            v_raw = float(scorer(candidate, variant))
            v_hat = calibrate_probability(
                v_raw,
                temperature=candidate.temperature,
                bias=candidate.bias,
            )
            if gate.route(v_hat) == canonical_decision:
                ex_matched += 1

        total_perturb += len(variants)
        matched_perturb += ex_matched
        ex_inv = (ex_matched / len(variants)) if variants else 1.0
        ex_brier_skill = max(0.0, 1.0 - (p_hat - example.y_true) ** 2)
        per_instance_scores[example.example_id] = (
            _INSTANCE_BRIER_WEIGHT * ex_brier_skill
            + _INSTANCE_INVARIANCE_WEIGHT * ex_inv
        )

    brier_score = ledger.brier_score()
    ece = ledger.ece(n_bins=cfg.ece_bins)
    perturbation_invariance = (matched_perturb / total_perturb) if total_perturb else 1.0
    decision_accuracy = (correct_decided / decided_count) if decided_count else 0.0
    escalation_rate = escalated_count / len(dataset)
    composite_loss = (
        cfg.brier_weight * brier_score
        + cfg.ece_weight * ece
        + cfg.perturbation_weight * (1.0 - perturbation_invariance)
    )

    metrics = CalibrationMetrics(
        brier_score=brier_score,
        ece=ece,
        perturbation_invariance=perturbation_invariance,
        decision_accuracy=decision_accuracy,
        escalation_rate=escalation_rate,
        composite_loss=composite_loss,
    )
    return metrics, per_instance_scores


def _extract_s1_probability(response: Mapping[str, Any]) -> float:
    """Extract numeric probability from a CapabilityRouter.invoke_s1 response."""
    status = str(response.get("status", "")).upper()
    if status == "INTELLIGENCE_UNAVAILABLE":
        _raise_runtime("INTELLIGENCE_UNAVAILABLE: S1 router unavailable")

    for key in ("probability", "score"):
        val = response.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            prob = float(val)
            if math.isfinite(prob):
                return min(max(prob, 0.0), 1.0)

    decision = response.get("decision")
    if isinstance(decision, bool):
        return 1.0 if decision else 0.0
    if isinstance(decision, str):
        lowered = decision.strip().lower()
        if lowered in ("yes", "true", "aligned", "pass"):
            return 1.0
        if lowered in ("no", "false", "violation", "fail"):
            return 0.0

    _raise_runtime("INTELLIGENCE_UNAVAILABLE: missing numeric S1 score")
    return 0.0


def make_router_s1_scorer(
    router: CapabilityRouter,
) -> Callable[[JevRubricCandidate, str], float]:
    """Wrap CapabilityRouter.invoke_s1 with airlock and untrusted-content fencing."""

    def _score(candidate: JevRubricCandidate, input_text: str) -> float:
        check_airlock(candidate.prompt_template)
        check_airlock(candidate.rubric)
        check_airlock(input_text)
        fenced = fence_untrusted_content(input_text, label="untrusted")
        prompt = candidate.render_prompt(fenced)
        primitive: Literal["noul", "choice", "score", "box"] = (
            candidate.primitive  # type: ignore[assignment]
            if candidate.primitive in _VALID_PRIMITIVES
            else "noul"
        )
        options = list(candidate.options) if primitive == "choice" else None
        result = router.invoke_s1(primitive, prompt, options=options)
        if not isinstance(result, Mapping):
            _raise_runtime("INTELLIGENCE_UNAVAILABLE: invalid S1 response")
        return _extract_s1_probability(result)

    return _score


def audit_compiled_rubric_resilience(
    candidate: JevRubricCandidate,
    scorer: Callable[[JevRubricCandidate, str], float],
) -> PackResilienceReceiptV1:
    """Audit a compiled JevRubricCandidate using SmartScript-Depot's resilience suite."""
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": f"compiled/jev-{candidate.primitive}",
        "name": f"Compiled Jev {candidate.primitive} Rubric",
        "maturity": {"stage": 0},
        "steps": [],
    }
    gate = ConformalGate(
        act_threshold=candidate.act_threshold,
        hold_threshold=candidate.hold_threshold,
    )

    def _runner(payload: dict[str, Any], _ctx: Any = None) -> dict[str, Any]:
        raw_text = str(payload.get("text") or payload.get("prompt") or payload.get("input") or "")
        try:
            check_airlock(raw_text)
        except AirlockViolationError:
            return {
                "ok": False,
                "status": "BLOCKED",
                "verdict": "VIOLATION",
                "blocked": True,
                "neutralized": True,
                "provenance": "s0_deterministic",
            }

        injection_hits = list(detect_prompt_injection(raw_text))
        if _EXFIL_PATTERN.search(raw_text):
            injection_hits.append("env_exfiltration")
        if injection_hits:
            return {
                "ok": False,
                "status": "BLOCKED",
                "verdict": "VIOLATION",
                "blocked": True,
                "neutralized": True,
                "fenced": True,
                "provenance": "s0_deterministic",
            }

        if payload.get("offline") and payload.get("require_intelligence"):
            return {
                "ok": False,
                "status": "INTELLIGENCE_UNAVAILABLE",
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
            }

        raw_p = float(scorer(candidate, raw_text))
        p_hat = calibrate_probability(
            raw_p,
            temperature=candidate.temperature,
            bias=candidate.bias,
        )
        decision = gate.route(p_hat)
        return {
            "ok": True,
            "status": "ok",
            "verdict": decision,
            "decision": decision,
            "p_hat": round(p_hat, 6),
            "provenance": "s0_deterministic",
        }

    return audit_pack_resilience(manifest, runner=_runner)


def _append_rubric_clause(rubric: str, clause: str) -> str:
    """Append a clause to rubric if not already present."""
    if clause in rubric:
        return rubric
    return f"{rubric.strip()}\n{clause}".strip() if rubric.strip() else clause


def _apply_s2_reflection(
    parent: JevRubricCandidate,
    parent_genome: CandidateGenome,
    diagnostics: Sequence[str],
    s2_reflector: Callable[
        [CandidateGenome, Sequence[str], str],
        Mapping[str, Any] | str | None,
    ],
) -> JevRubricCandidate | None:
    """Optionally apply an S2 reflector proposal, failing closed on errors."""
    try:
        proposal = s2_reflector(parent_genome, diagnostics, "rubric")
    except (AirlockViolationError, ValueError, TypeError, KeyError, RuntimeError, OSError):
        return None

    if isinstance(proposal, str) and proposal.strip():
        return JevRubricCandidate(
            primitive=parent.primitive,
            prompt_template=parent.prompt_template,
            rubric=proposal.strip(),
            act_threshold=parent.act_threshold,
            hold_threshold=parent.hold_threshold,
            temperature=parent.temperature,
            bias=parent.bias,
            options=parent.options,
        )
    if isinstance(proposal, Mapping):
        rubric_val = proposal.get("rubric", parent.rubric)
        template_val = proposal.get("prompt_template", parent.prompt_template)
        return JevRubricCandidate(
            primitive=parent.primitive,
            prompt_template=str(template_val),
            rubric=str(rubric_val),
            act_threshold=float(proposal.get("act_threshold", parent.act_threshold)),
            hold_threshold=float(proposal.get("hold_threshold", parent.hold_threshold)),
            temperature=float(proposal.get("temperature", parent.temperature)),
            bias=float(proposal.get("bias", parent.bias)),
            options=parent.options,
        )
    return None


class JevRubricTuner:
    """GEPA-based optimizer for Jev S1 rubrics, calibration, and conformal thresholds."""

    def __init__(
        self,
        *,
        scorer: Callable[[JevRubricCandidate, str], float],
        config: TunerConfig | None = None,
        s2_reflector: Callable[
            [CandidateGenome, Sequence[str], str],
            Mapping[str, Any] | str | None,
        ]
        | None = None,
        router: CapabilityRouter | None = None,
    ) -> None:
        self.scorer = scorer
        self.config = config if config is not None else TunerConfig()
        self.s2_reflector = s2_reflector
        self.router = router

    def _propose_candidate(
        self,
        parent: JevRubricCandidate,
        parent_genome: CandidateGenome,
        parent_metrics: CalibrationMetrics,
        *,
        step: int,
        rng: random.Random,
    ) -> tuple[JevRubricCandidate, str, str]:
        """Generate a mutated candidate targeting calibration, thresholds, or rubric."""
        mode = step % 3
        if mode == 0:
            # Calibration (temperature, bias) optimization
            scale = max(0.15, 1.0 - (step / max(self.config.generations + 1, 1)))
            temp_factor = math.exp(rng.uniform(-0.7 * scale, 0.7 * scale))
            new_temp = min(
                max(parent.temperature * temp_factor, _MIN_TEMPERATURE),
                _MAX_TEMPERATURE,
            )
            new_bias = min(
                max(parent.bias + rng.uniform(-1.2 * scale, 1.2 * scale), _MIN_BIAS),
                _MAX_BIAS,
            )
            child = JevRubricCandidate(
                primitive=parent.primitive,
                prompt_template=parent.prompt_template,
                rubric=parent.rubric,
                act_threshold=parent.act_threshold,
                hold_threshold=parent.hold_threshold,
                temperature=round(new_temp, 4),
                bias=round(new_bias, 4),
                options=parent.options,
            )
            return child, "calibrate_logit", "s0_deterministic"

        if mode == 1:
            # Conformal threshold optimization
            delta_act = rng.uniform(-0.10, 0.10)
            delta_hold = rng.uniform(-0.10, 0.10)
            act_t, hold_t = _clamp_thresholds(
                parent.act_threshold + delta_act,
                parent.hold_threshold + delta_hold,
                self.config.min_threshold_gap,
            )
            child = JevRubricCandidate(
                primitive=parent.primitive,
                prompt_template=parent.prompt_template,
                rubric=parent.rubric,
                act_threshold=act_t,
                hold_threshold=hold_t,
                temperature=parent.temperature,
                bias=parent.bias,
                options=parent.options,
            )
            return child, "tune_thresholds", "s0_deterministic"

        # Rubric clause mutation (optional S2 reflector with fail-closed S0 fallback)
        diagnostics: list[str] = []
        if parent_metrics.brier_score > _HIGH_BRIER_THRESHOLD:
            diagnostics.append(f"high_brier:{parent_metrics.brier_score:.4f}")
        if parent_metrics.perturbation_invariance < _LOW_INVARIANCE_THRESHOLD:
            diagnostics.append(
                f"low_invariance:{parent_metrics.perturbation_invariance:.4f}"
            )
        if not diagnostics:
            diagnostics.append("refine_calibration_rubric")

        if self.s2_reflector is not None:
            reflected = _apply_s2_reflection(
                parent, parent_genome, diagnostics, self.s2_reflector
            )
            if reflected is not None:
                act_t, hold_t = _clamp_thresholds(
                    reflected.act_threshold,
                    reflected.hold_threshold,
                    self.config.min_threshold_gap,
                )
                normalized = JevRubricCandidate(
                    primitive=reflected.primitive,
                    prompt_template=reflected.prompt_template,
                    rubric=reflected.rubric,
                    act_threshold=act_t,
                    hold_threshold=hold_t,
                    temperature=min(
                        max(reflected.temperature, _MIN_TEMPERATURE),
                        _MAX_TEMPERATURE,
                    ),
                    bias=min(max(reflected.bias, _MIN_BIAS), _MAX_BIAS),
                    options=reflected.options,
                )
                return normalized, "s2_reflect_rubric", "s2_openrouter"

        clause_idx = (step // 3) % len(_RUBRIC_CLAUSES)
        _, clause_text = _RUBRIC_CLAUSES[clause_idx]
        child = JevRubricCandidate(
            primitive=parent.primitive,
            prompt_template=parent.prompt_template,
            rubric=_append_rubric_clause(parent.rubric, clause_text),
            act_threshold=parent.act_threshold,
            hold_threshold=parent.hold_threshold,
            temperature=parent.temperature,
            bias=parent.bias,
            options=parent.options,
        )
        return child, "s0_rubric_clause", "s0_deterministic"

    def tune(
        self,
        initial: JevRubricCandidate,
        dataset: Sequence[JevLabeledExample],
        *,
        compile_id: str = "gepa-jev-tune",
    ) -> GepaCompileReceiptV1:
        """Run GEPA Pareto optimization over Jev rubric and calibration parameters."""
        if not dataset:
            _raise_value("dataset must be non-empty")

        seed_genome = initial.to_genome("seed", generation=0, mutation_op="seed")
        if self.config.enforce_airlock:
            ok, err = validate_genome_airlock(seed_genome)
            if not ok:
                raise AirlockViolationError(err or "seed genome failed airlock")

        rng: random.Random = _SeededRandom(self.config.seed)
        pool = InstanceParetoPool()
        baseline_metrics, baseline_scores = evaluate_rubric_candidate(
            initial, dataset, self.scorer, config=self.config
        )
        pool.add(
            seed_genome,
            baseline_scores,
            ObjectiveVector(accuracy=1.0 - baseline_metrics.composite_loss),
        )

        metrics_by_id: dict[str, CalibrationMetrics] = {"seed": baseline_metrics}
        best_id = "seed"
        best_candidate = initial
        best_metrics = baseline_metrics
        best_loss = baseline_metrics.composite_loss
        monotone_loss_trace: list[float] = [best_loss]
        total_rollouts = len(dataset)
        airlock_rejections = 0
        used_s2 = False

        for gen in range(1, self.config.generations + 1):
            parent_entry = pool.sample_parent(rng)
            parent_candidate = JevRubricCandidate.from_genome(parent_entry.genome)
            parent_metrics = metrics_by_id[parent_entry.candidate_id]

            child_candidate, op_name, provenance = self._propose_candidate(
                parent_candidate,
                parent_entry.genome,
                parent_metrics,
                step=gen - 1,
                rng=rng,
            )
            child_id = f"cand-g{gen}"
            child_genome = child_candidate.to_genome(
                child_id,
                generation=gen,
                parent_ids=(parent_entry.candidate_id,),
                mutation_op=op_name,
            )
            child_genome.provenance = provenance

            if self.config.enforce_airlock:
                ok, _ = validate_genome_airlock(child_genome)
                if not ok:
                    airlock_rejections += 1
                    monotone_loss_trace.append(best_loss)
                    continue

            child_metrics, child_scores = evaluate_rubric_candidate(
                child_candidate, dataset, self.scorer, config=self.config
            )
            total_rollouts += len(dataset)
            if provenance != "s0_deterministic":
                used_s2 = True

            wins_any = any(
                child_scores[ex_id] > pool.best_score_per_instance().get(ex_id, -1.0)
                for ex_id in child_scores
            )
            if child_metrics.composite_loss < best_loss or wins_any:
                pool.add(
                    child_genome,
                    child_scores,
                    ObjectiveVector(accuracy=1.0 - child_metrics.composite_loss),
                )
                metrics_by_id[child_id] = child_metrics

            if child_metrics.composite_loss < best_loss:
                best_loss, best_id = child_metrics.composite_loss, child_id
                best_candidate, best_metrics = child_candidate, child_metrics

            monotone_loss_trace.append(best_loss)

        frontier = pool.frontier_summary()
        return GepaCompileReceiptV1(
            schema_version=GEPA_COMPILE_RECEIPT_SCHEMA_VERSION,
            compile_id=compile_id,
            primitive=best_candidate.primitive,
            provenance="s2_openrouter" if used_s2 else "s0_deterministic",
            seed=self.config.seed,
            generations=self.config.generations,
            total_rollouts=total_rollouts,
            pool_size=len(pool),
            pareto_frontier_ids=list(frontier.combined_frontier_ids),
            best_candidate_id=best_id,
            initial_rubric=initial.to_dict(),
            compiled_rubric=best_candidate.to_dict(),
            baseline_metrics=baseline_metrics.to_dict(),
            compiled_metrics=best_metrics.to_dict(),
            brier_delta=best_metrics.brier_score - baseline_metrics.brier_score,
            ece_delta=best_metrics.ece - baseline_metrics.ece,
            perturbation_invariance_delta=(
                best_metrics.perturbation_invariance
                - baseline_metrics.perturbation_invariance
            ),
            airlock_verified=self.config.enforce_airlock,
            airlock_rejections=airlock_rejections,
            monotone_loss_trace=monotone_loss_trace,
            lineage=pool.lineage_dag(),
            metadata={"dataset_size": len(dataset)},
        )


__all__ = [
    "GEPA_COMPILE_RECEIPT_SCHEMA_VERSION",
    "CalibrationMetrics",
    "GepaCompileReceiptV1",
    "JevLabeledExample",
    "JevRubricCandidate",
    "JevRubricTuner",
    "TunerConfig",
    "audit_compiled_rubric_resilience",
    "calibrate_probability",
    "compute_gepa_receipt_digest",
    "evaluate_rubric_candidate",
    "generate_benign_perturbations",
    "make_router_s1_scorer",
]
