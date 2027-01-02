"""Live pack-quality & compounding telemetry summaries for RoleEvolverSmartScript."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from smartscript_depot.library._role_evolver_models import RoleEvolverResult

TrajectoryStatus = Literal["empty", "improving", "regressing", "stable"]

_GAIN_EPSILON = 1e-6


@dataclass(frozen=True)
class PackQualityTelemetry:
    """JSON-serializable live pack-quality & compounding telemetry summary."""

    total_runs: int
    total_candidates: int
    valid_candidates: int
    invalid_candidates: int
    kernel_rejected_count: int
    promotion_count: int
    regression_count: int
    keep_count: int
    prune_count: int
    mean_quality_score: float
    baseline_quality_score: float
    latest_quality_score: float
    compounding_gain: float
    trajectory: TrajectoryStatus
    airlock_redactions: int
    gear_distribution: tuple[tuple[str, int], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_runs": self.total_runs,
            "total_candidates": self.total_candidates,
            "valid_candidates": self.valid_candidates,
            "invalid_candidates": self.invalid_candidates,
            "kernel_rejected_count": self.kernel_rejected_count,
            "promotion_count": self.promotion_count,
            "regression_count": self.regression_count,
            "keep_count": self.keep_count,
            "prune_count": self.prune_count,
            "mean_quality_score": self.mean_quality_score,
            "baseline_quality_score": self.baseline_quality_score,
            "latest_quality_score": self.latest_quality_score,
            "compounding_gain": self.compounding_gain,
            "trajectory": self.trajectory,
            "airlock_redactions": self.airlock_redactions,
            "gear_distribution": dict(self.gear_distribution),
        }


def _extract_run_quality(result: RoleEvolverResult) -> float | None:
    """Derive a deterministic `[0.0, 1.0]` quality score for a single run."""
    if result.s1_score is not None:
        return round(float(result.s1_score), 4)
    if result.autophagy_decisions:
        avg_roi = sum(d.roi_score for d in result.autophagy_decisions) / len(
            result.autophagy_decisions
        )
        return round(avg_roi, 4)
    if result.shadow_verify is not None:
        return 1.0 if result.shadow_verify.verified else 0.0
    if result.candidates:
        valid_ratio = sum(1 for c in result.candidates if c.valid and not c.kernel_rejected) / len(
            result.candidates
        )
        return round(valid_ratio, 4)
    return None


def _coerce_result_metrics(item: RoleEvolverResult | Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a `RoleEvolverResult` or its `to_dict()` mapping for aggregation."""
    if isinstance(item, RoleEvolverResult):
        return {
            "mode": item.mode,
            "candidates": [
                {"valid": c.valid, "kernel_rejected": c.kernel_rejected} for c in item.candidates
            ],
            "shadow_verified": item.shadow_verify.verified if item.shadow_verify else None,
            "autophagy_actions": [d.action for d in item.autophagy_decisions],
            "quality_score": _extract_run_quality(item),
            "gear_used": item.gear_used,
            "airlock_findings": item.airlock.total_findings,
        }
    candidates_raw = item.get("candidates") or ()
    shadow_raw = item.get("shadow_verify")
    decisions_raw = item.get("autophagy_decisions") or ()
    airlock_raw = item.get("airlock") or {}
    quality_score: float | None = None
    if isinstance(item.get("s1_score"), int | float):
        quality_score = round(float(item["s1_score"]), 4)
    elif decisions_raw:
        rois = [float(d.get("roi_score", 0.0)) for d in decisions_raw if isinstance(d, Mapping)]
        quality_score = round(sum(rois) / len(rois), 4) if rois else None
    elif isinstance(shadow_raw, Mapping):
        quality_score = 1.0 if shadow_raw.get("verified") else 0.0
    elif candidates_raw:
        valid_count = sum(
            1
            for c in candidates_raw
            if isinstance(c, Mapping) and c.get("valid") and not c.get("kernel_rejected")
        )
        quality_score = round(valid_count / len(candidates_raw), 4)
    return {
        "mode": str(item.get("mode", "")),
        "candidates": [
            {
                "valid": bool(c.get("valid", False)),
                "kernel_rejected": bool(c.get("kernel_rejected", False)),
            }
            for c in candidates_raw
            if isinstance(c, Mapping)
        ],
        "shadow_verified": (
            bool(shadow_raw.get("verified", False)) if isinstance(shadow_raw, Mapping) else None
        ),
        "autophagy_actions": [
            str(d.get("action", "")) for d in decisions_raw if isinstance(d, Mapping)
        ],
        "quality_score": quality_score,
        "gear_used": str(item.get("gear_used", "s0_deterministic")),
        "airlock_findings": (
            int(airlock_raw.get("total_findings", 0)) if isinstance(airlock_raw, Mapping) else 0
        ),
    }


def summarize_pack_quality_telemetry(
    results: Sequence[RoleEvolverResult | Mapping[str, Any]],
) -> PackQualityTelemetry:
    """Compute a deterministic live pack-quality & compounding telemetry summary."""
    if not results:
        return PackQualityTelemetry(
            total_runs=0,
            total_candidates=0,
            valid_candidates=0,
            invalid_candidates=0,
            kernel_rejected_count=0,
            promotion_count=0,
            regression_count=0,
            keep_count=0,
            prune_count=0,
            mean_quality_score=0.0,
            baseline_quality_score=0.0,
            latest_quality_score=0.0,
            compounding_gain=0.0,
            trajectory="empty",
            airlock_redactions=0,
            gear_distribution=(),
        )

    total_candidates = 0
    valid_candidates = 0
    invalid_candidates = 0
    kernel_rejected_count = 0
    promotion_count = 0
    regression_count = 0
    keep_count = 0
    prune_count = 0
    airlock_redactions = 0
    gears: Counter[str] = Counter()
    quality_series: list[float] = []

    for item in results:
        norm = _coerce_result_metrics(item)
        gears[norm["gear_used"]] += 1
        airlock_redactions += norm["airlock_findings"]

        for cand in norm["candidates"]:
            total_candidates += 1
            if cand["kernel_rejected"]:
                kernel_rejected_count += 1
            if cand["valid"] and not cand["kernel_rejected"]:
                valid_candidates += 1
                if norm["mode"] == "mint":
                    promotion_count += 1
            else:
                invalid_candidates += 1
                if norm["mode"] == "mint":
                    regression_count += 1

        shadow_verified = norm["shadow_verified"]
        if shadow_verified is True:
            promotion_count += 1
        elif shadow_verified is False:
            regression_count += 1

        for action in norm["autophagy_actions"]:
            if action == "keep":
                keep_count += 1
            elif action == "prune":
                prune_count += 1
                regression_count += 1

        if norm["quality_score"] is not None:
            quality_series.append(norm["quality_score"])

    if quality_series:
        baseline = round(quality_series[0], 4)
        latest = round(quality_series[-1], 4)
        mean_score = round(sum(quality_series) / len(quality_series), 4)
        gain = round(latest - baseline, 4)
    else:
        baseline = 0.0
        latest = 0.0
        mean_score = 0.0
        gain = 0.0

    if not quality_series:
        trajectory: TrajectoryStatus = "stable"
    elif gain > _GAIN_EPSILON:
        trajectory = "improving"
    elif gain < -_GAIN_EPSILON:
        trajectory = "regressing"
    else:
        trajectory = "stable"

    return PackQualityTelemetry(
        total_runs=len(results),
        total_candidates=total_candidates,
        valid_candidates=valid_candidates,
        invalid_candidates=invalid_candidates,
        kernel_rejected_count=kernel_rejected_count,
        promotion_count=promotion_count,
        regression_count=regression_count,
        keep_count=keep_count,
        prune_count=prune_count,
        mean_quality_score=mean_score,
        baseline_quality_score=baseline,
        latest_quality_score=latest,
        compounding_gain=gain,
        trajectory=trajectory,
        airlock_redactions=airlock_redactions,
        gear_distribution=tuple(sorted(gears.items())),
    )


__all__ = [
    "PackQualityTelemetry",
    "TrajectoryStatus",
    "summarize_pack_quality_telemetry",
]
