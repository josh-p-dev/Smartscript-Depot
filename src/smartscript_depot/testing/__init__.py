"""Testing utilities for SmartScript-Depot."""

from __future__ import annotations

import importlib
from typing import Any

from .perturbation import (
    PROMPT_INJECTION_CORPUS,
    PackResilienceReceiptV1,
    PerturbationCheckResult,
    audit_pack_resilience,
)

_CASSETTE_EXPORTS: frozenset[str] = frozenset(
    {
        "CassetteMode",
        "CassetteMissPolicy",
        "CassetteError",
        "CassetteMissError",
        "CassetteAirlockError",
        "CassetteEntryV1",
        "canonical_request_key",
        "scrub_for_cassette",
        "CassetteStore",
        "CassetteRecorder",
        "CassetteReplayer",
        "CassetteHarness",
    }
)

_DIFFERENTIAL_EXPORTS: frozenset[str] = frozenset(
    {
        "DifferentialEquivalenceError",
        "DifferentialCaseResult",
        "DifferentialMismatch",
        "DifferentialReceiptV1",
        "run_differential_equivalence",
        "assert_differential_equivalence",
    }
)

__all__ = [
    # perturbation
    "PROMPT_INJECTION_CORPUS",
    "PerturbationCheckResult",
    "PackResilienceReceiptV1",
    "audit_pack_resilience",
    # cassette (lazy)
    "CassetteMode",
    "CassetteMissPolicy",
    "CassetteError",
    "CassetteMissError",
    "CassetteAirlockError",
    "CassetteEntryV1",
    "canonical_request_key",
    "scrub_for_cassette",
    "CassetteStore",
    "CassetteRecorder",
    "CassetteReplayer",
    "CassetteHarness",
    # differential (lazy)
    "DifferentialEquivalenceError",
    "DifferentialCaseResult",
    "DifferentialMismatch",
    "DifferentialReceiptV1",
    "run_differential_equivalence",
    "assert_differential_equivalence",
]


def __getattr__(name: str) -> Any:
    if name in _CASSETTE_EXPORTS:
        module = importlib.import_module(f"{__name__}.cassette")
        return getattr(module, name)
    if name in _DIFFERENTIAL_EXPORTS:
        module = importlib.import_module(f"{__name__}.differential")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
