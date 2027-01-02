"""Data models and constants for RoleEvolverSmartScript."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from smartscript_depot.library._role_evolver_airlock import AirlockReceipt

RoleEvolverMode = Literal["mint", "evolve", "autophagy"]

ROLE_CHAR_CEILING = 1200
S2_MANDATE_CHAR_CEILING = 1000
DEFAULT_ROI_THRESHOLD = 0.65
DEFAULT_EXPIRY_DAYS = 30

_VALID_MODES: frozenset[str] = frozenset({"mint", "evolve", "autophagy"})
_MIN_SCARS_FOR_FRICTION = 2


@dataclass(frozen=True)
class RoleOutcome:
    """Observed usage and metadata for an existing specialist role."""

    name: str
    domain: str
    invoked: int = 0
    effective: int = 0
    expiry_utc: str = ""
    reason: str = ""
    version: int = 1
    mandate: str = ""
    owned_globs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "invoked": self.invoked,
            "effective": self.effective,
            "expiry_utc": self.expiry_utc,
            "reason": self.reason,
            "version": self.version,
            "mandate": self.mandate,
            "owned_globs": list(self.owned_globs),
        }


@dataclass(frozen=True)
class CandidateRoleSpec:
    """Minted or evolved specialist role specification with validation receipts."""

    name: str
    domain: str
    version: int
    reason: str
    expiry_utc: str
    mandate: str
    owned_globs: tuple[str, ...]
    rendered_markdown: str
    char_count: int
    valid: bool
    validation_errors: tuple[str, ...] = ()
    kernel_rejected: bool = False
    kernel_violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "version": self.version,
            "reason": self.reason,
            "expiry_utc": self.expiry_utc,
            "mandate": self.mandate,
            "owned_globs": list(self.owned_globs),
            "rendered_markdown": self.rendered_markdown,
            "char_count": self.char_count,
            "valid": self.valid,
            "validation_errors": list(self.validation_errors),
            "kernel_rejected": self.kernel_rejected,
            "kernel_violations": list(self.kernel_violations),
        }


@dataclass(frozen=True)
class ShadowVerifyReceipt:
    """Deterministic shadow-verification receipt for `evolve` mode."""

    verified: bool
    base_version: int
    next_version: int
    char_count: int
    kernel_guard_passed: bool
    violations: tuple[str, ...]
    diff_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "base_version": self.base_version,
            "next_version": self.next_version,
            "char_count": self.char_count,
            "kernel_guard_passed": self.kernel_guard_passed,
            "violations": list(self.violations),
            "diff_summary": self.diff_summary,
        }


@dataclass(frozen=True)
class AutophagyDecision:
    """Keep or prune decision emitted in `autophagy` mode."""

    role_name: str
    action: Literal["prune", "keep"]
    reasons: tuple[str, ...]
    roi_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_name": self.role_name,
            "action": self.action,
            "reasons": list(self.reasons),
            "roi_score": self.roi_score,
        }


@dataclass(frozen=True)
class S1ScoreResult:
    """Structured evaluation emitted by an injected S1 ROI gate."""

    status: Literal["skipped_no_key", "evaluated", "error"]
    score: float | None
    abstain: bool


@dataclass(frozen=True)
class RoleEvolverRequest:
    """Structured input payload for `depot://library/role-evolver`."""

    mode: RoleEvolverMode
    repo_files: tuple[str, ...] = ()
    scar_records: tuple[Mapping[str, Any] | str, ...] = ()
    role_outcomes: tuple[RoleOutcome | Mapping[str, Any], ...] = ()
    candidate_role: Mapping[str, Any] | None = None
    existing_role: RoleOutcome | Mapping[str, Any] | None = None
    now_utc: str | None = None
    roi_threshold: float = DEFAULT_ROI_THRESHOLD

    def __post_init__(self) -> None:
        if self.mode not in _VALID_MODES:
            msg = f"Unsupported role-evolver mode: {self.mode!r}"
            raise ValueError(msg)


@dataclass(frozen=True)
class RoleEvolverResult:
    """Structured output returned by `RoleEvolverSmartScript`."""

    mode: RoleEvolverMode
    candidates: tuple[CandidateRoleSpec, ...]
    shadow_verify: ShadowVerifyReceipt | None
    autophagy_decisions: tuple[AutophagyDecision, ...]
    high_friction_domains: tuple[str, ...]
    gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    s1_status: Literal["skipped_no_key", "evaluated", "error"]
    s2_status: Literal["skipped_no_key", "completed", "not_needed", "abstained", "error"]
    s1_score: float | None
    s1_abstained: bool
    airlock: AirlockReceipt
    input_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "candidates": [c.to_dict() for c in self.candidates],
            "shadow_verify": self.shadow_verify.to_dict() if self.shadow_verify else None,
            "autophagy_decisions": [d.to_dict() for d in self.autophagy_decisions],
            "high_friction_domains": list(self.high_friction_domains),
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "s1_score": self.s1_score,
            "s1_abstained": self.s1_abstained,
            "airlock": self.airlock.to_dict(),
            "input_sha256": self.input_sha256,
        }


__all__ = [
    "DEFAULT_EXPIRY_DAYS",
    "DEFAULT_ROI_THRESHOLD",
    "ROLE_CHAR_CEILING",
    "S2_MANDATE_CHAR_CEILING",
    "_MIN_SCARS_FOR_FRICTION",
    "_VALID_MODES",
    "AutophagyDecision",
    "CandidateRoleSpec",
    "RoleEvolverMode",
    "RoleEvolverRequest",
    "RoleEvolverResult",
    "RoleOutcome",
    "S1ScoreResult",
    "ShadowVerifyReceipt",
]
