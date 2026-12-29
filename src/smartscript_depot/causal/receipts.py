"""Canonical SHA-256 signed causal blame receipts (v1)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass, field
from typing import Any

CAUSAL_BLAME_SCHEMA_VERSION = "causal_blame_receipt.v1"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _normalize_for_json(value: Any) -> Any:
    """Recursively normalize values for canonical JSON serialization.

    Normalizes ``-0.0`` to ``0.0`` and rejects NaN/Inf floats.
    """
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"Non-finite float not allowed in canonical JSON: {value!r}")
        if value == 0.0:
            return 0.0
        return value
    if isinstance(value, dict):
        return {k: _normalize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    return value


def canonical_json_dumps(value: Any) -> str:
    """Serialize *value* to canonical deterministic JSON.

    Keys are sorted, minimal separators ``(",", ":")`` are used, non-ASCII
    characters are preserved, ``-0.0`` is normalized to ``0.0``, and NaN/Inf
    values are rejected.
    """
    normalized = _normalize_for_json(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_causal_receipt_digest(data: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON excluding ``sha256_digest``."""
    payload = {k: v for k, v in data.items() if k != "sha256_digest"}
    canonical = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _is_valid_sha256_hex(digest: Any) -> bool:
    """Return True if *digest* is a 64-character hexadecimal string."""
    return isinstance(digest, str) and len(digest) == 64 and all(ch in _HEX_CHARS for ch in digest)


@dataclass
class BlameAttributionV1:
    """Per-node causal blame attribution metrics."""

    node_id: str
    failure_shapley: float
    cost_shapley_usd: float = 0.0
    latency_shapley_ms: float = 0.0
    counterfactual_delta: float = 0.0
    is_but_for_cause: bool = False
    is_contingent_cause: bool = False
    in_minimal_failing_set: bool = False
    blame_score: float = 0.0
    rank: int = 1
    failure_shapley_se: float = 0.0
    failure_shapley_ci_low: float = 0.0
    failure_shapley_ci_high: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert attribution to a JSON-serializable dictionary."""
        return {
            "node_id": self.node_id,
            "failure_shapley": self.failure_shapley,
            "cost_shapley_usd": self.cost_shapley_usd,
            "latency_shapley_ms": self.latency_shapley_ms,
            "counterfactual_delta": self.counterfactual_delta,
            "is_but_for_cause": self.is_but_for_cause,
            "is_contingent_cause": self.is_contingent_cause,
            "in_minimal_failing_set": self.in_minimal_failing_set,
            "blame_score": self.blame_score,
            "rank": self.rank,
            "failure_shapley_se": self.failure_shapley_se,
            "failure_shapley_ci_low": self.failure_shapley_ci_low,
            "failure_shapley_ci_high": self.failure_shapley_ci_high,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlameAttributionV1:
        """Reconstruct a ``BlameAttributionV1`` from a dictionary."""
        return cls(
            node_id=str(data["node_id"]),
            failure_shapley=float(data["failure_shapley"]),
            cost_shapley_usd=float(data.get("cost_shapley_usd", 0.0)),
            latency_shapley_ms=float(data.get("latency_shapley_ms", 0.0)),
            counterfactual_delta=float(data.get("counterfactual_delta", 0.0)),
            is_but_for_cause=bool(data.get("is_but_for_cause", False)),
            is_contingent_cause=bool(data.get("is_contingent_cause", False)),
            in_minimal_failing_set=bool(data.get("in_minimal_failing_set", False)),
            blame_score=float(data.get("blame_score", 0.0)),
            rank=int(data.get("rank", 1)),
            failure_shapley_se=float(data.get("failure_shapley_se", 0.0)),
            failure_shapley_ci_low=float(data.get("failure_shapley_ci_low", 0.0)),
            failure_shapley_ci_high=float(data.get("failure_shapley_ci_high", 0.0)),
        )


@dataclass
class ActualCauseWitnessV1:
    """Counterfactual witness for an actual cause determination."""

    node_id: str
    cause_type: str
    contingency_set: list[str] = field(default_factory=list)
    baseline_failed: bool = True
    intervened_failed: bool = False
    counterfactual_delta: float = 0.0
    cost_delta_usd: float = 0.0
    latency_delta_ms: float = 0.0
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert witness to a JSON-serializable dictionary."""
        return {
            "node_id": self.node_id,
            "cause_type": self.cause_type,
            "contingency_set": list(self.contingency_set),
            "baseline_failed": self.baseline_failed,
            "intervened_failed": self.intervened_failed,
            "counterfactual_delta": self.counterfactual_delta,
            "cost_delta_usd": self.cost_delta_usd,
            "latency_delta_ms": self.latency_delta_ms,
            "explanation": self.explanation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActualCauseWitnessV1:
        """Reconstruct an ``ActualCauseWitnessV1`` from a dictionary."""
        return cls(
            node_id=str(data["node_id"]),
            cause_type=str(data["cause_type"]),
            contingency_set=[str(item) for item in data.get("contingency_set", [])],
            baseline_failed=bool(data.get("baseline_failed", True)),
            intervened_failed=bool(data.get("intervened_failed", False)),
            counterfactual_delta=float(data.get("counterfactual_delta", 0.0)),
            cost_delta_usd=float(data.get("cost_delta_usd", 0.0)),
            latency_delta_ms=float(data.get("latency_delta_ms", 0.0)),
            explanation=str(data.get("explanation", "")),
        )


@dataclass
class RepairHintV1:
    """Actionable repair suggestion derived from causal analysis."""

    node_id: str
    priority: int
    category: str
    action: str
    rationale: str
    estimated_impact: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert repair hint to a JSON-serializable dictionary."""
        return {
            "node_id": self.node_id,
            "priority": self.priority,
            "category": self.category,
            "action": self.action,
            "rationale": self.rationale,
            "estimated_impact": dict(self.estimated_impact),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RepairHintV1:
        """Reconstruct a ``RepairHintV1`` from a dictionary."""
        return cls(
            node_id=str(data["node_id"]),
            priority=int(data["priority"]),
            category=str(data["category"]),
            action=str(data["action"]),
            rationale=str(data["rationale"]),
            estimated_impact={str(k): float(v) for k, v in data.get("estimated_impact", {}).items()},
        )


@dataclass
class CausalBlameReceiptV1:
    """Canonical SHA-256 signed causal blame receipt (v1)."""

    schema_version: str = CAUSAL_BLAME_SCHEMA_VERSION
    dag_id: str = ""
    run_id: str = ""
    metric_summary: dict[str, float] = field(default_factory=dict)
    shapley_method: str = "exact"
    ranked_attributions: list[BlameAttributionV1] = field(default_factory=list)
    actual_cause_witnesses: list[ActualCauseWitnessV1] = field(default_factory=list)
    minimal_failing_subset: list[str] = field(default_factory=list)
    minimal_closure_subset: list[str] = field(default_factory=list)
    original_node_count: int = 0
    reduction_ratio: float = 0.0
    counterfactual_deltas: dict[str, dict[str, float]] = field(default_factory=dict)
    repair_hints: list[RepairHintV1] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            self.sha256_digest = compute_causal_receipt_digest(self.to_dict())

    def sign(self) -> str:
        """Recompute and store the SHA-256 digest, returning it."""
        self.sha256_digest = compute_causal_receipt_digest(self.to_dict())
        return self.sha256_digest

    def verify(self) -> bool:
        """Verify the stored ``sha256_digest`` against the receipt contents."""
        if not _is_valid_sha256_hex(self.sha256_digest):
            return False
        expected = compute_causal_receipt_digest(self.to_dict())
        return hmac.compare_digest(expected, self.sha256_digest)

    def to_dict(self) -> dict[str, Any]:
        """Convert receipt to a JSON-serializable dictionary."""
        return {
            "schema_version": self.schema_version,
            "dag_id": self.dag_id,
            "run_id": self.run_id,
            "metric_summary": dict(self.metric_summary),
            "shapley_method": self.shapley_method,
            "ranked_attributions": [item.to_dict() for item in self.ranked_attributions],
            "actual_cause_witnesses": [item.to_dict() for item in self.actual_cause_witnesses],
            "minimal_failing_subset": list(self.minimal_failing_subset),
            "minimal_closure_subset": list(self.minimal_closure_subset),
            "original_node_count": self.original_node_count,
            "reduction_ratio": self.reduction_ratio,
            "counterfactual_deltas": {k: dict(v) for k, v in self.counterfactual_deltas.items()},
            "repair_hints": [item.to_dict() for item in self.repair_hints],
            "metadata": dict(self.metadata),
            "sha256_digest": self.sha256_digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CausalBlameReceiptV1:
        """Reconstruct a ``CausalBlameReceiptV1`` from a dictionary.

        Preserves ``sha256_digest`` verbatim whenever the key is present in
        *data* (even if empty or tampered) so that ``verify()`` catches
        corrupted or stripped digests.
        """
        has_digest = "sha256_digest" in data
        raw_digest = data.get("sha256_digest", "")
        preserve_empty = has_digest and not raw_digest

        receipt = cls(
            schema_version=str(data.get("schema_version", CAUSAL_BLAME_SCHEMA_VERSION)),
            dag_id=str(data.get("dag_id", "")),
            run_id=str(data.get("run_id", "")),
            metric_summary={str(k): float(v) for k, v in data.get("metric_summary", {}).items()},
            shapley_method=str(data.get("shapley_method", "exact")),
            ranked_attributions=[
                item if isinstance(item, BlameAttributionV1) else BlameAttributionV1.from_dict(item)
                for item in data.get("ranked_attributions", [])
            ],
            actual_cause_witnesses=[
                item if isinstance(item, ActualCauseWitnessV1) else ActualCauseWitnessV1.from_dict(item)
                for item in data.get("actual_cause_witnesses", [])
            ],
            minimal_failing_subset=[str(item) for item in data.get("minimal_failing_subset", [])],
            minimal_closure_subset=[str(item) for item in data.get("minimal_closure_subset", [])],
            original_node_count=int(data.get("original_node_count", 0)),
            reduction_ratio=float(data.get("reduction_ratio", 0.0)),
            counterfactual_deltas={
                str(node_id): {str(mk): float(mv) for mk, mv in metrics.items()}
                for node_id, metrics in data.get("counterfactual_deltas", {}).items()
            },
            repair_hints=[
                item if isinstance(item, RepairHintV1) else RepairHintV1.from_dict(item)
                for item in data.get("repair_hints", [])
            ],
            metadata=dict(data.get("metadata", {})),
            sha256_digest="__preserve_empty__" if preserve_empty else (str(raw_digest) if has_digest else ""),
        )
        if preserve_empty:
            receipt.sha256_digest = "" if raw_digest is None else str(raw_digest)
        return receipt

    def to_json(self) -> str:
        """Serialize this receipt to canonical JSON."""
        return canonical_json_dumps(self.to_dict())

    @classmethod
    def from_json(cls, raw: str) -> CausalBlameReceiptV1:
        """Deserialize a ``CausalBlameReceiptV1`` from a JSON string."""
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise TypeError("CausalBlameReceiptV1 JSON payload must be an object")
        return cls.from_dict(data)
