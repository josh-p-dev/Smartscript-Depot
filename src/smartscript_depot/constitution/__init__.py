"""Smartscript-Depot Constitutional Engine."""

from __future__ import annotations

from .calibration import (
    CalibrationOutcome,
    ConformalGate,
    PairedLabelCalibrationLedger,
)
from .substrate import (
    COOLDOWN_DAYS,
    COST_HYSTERESIS_FACTOR,
    LATENCY_HYSTERESIS_FACTOR,
    MIN_HYSTERESIS_CALLS,
    MIN_HYSTERESIS_HOURS,
    SubstrateDiffResult,
    SubstrateManifestV1,
    capture_substrate_manifest,
    dedup_fingerprint,
    diff_substrate_manifests,
)
from .temporal import (
    MAX_BINDING_TTL_DAYS,
    ConstitutionalAxiomV2,
    MechanismBindingV2,
    TemporalConstitutionError,
    TemporalConstitutionV2,
)

__all__ = [
    # temporal
    "MAX_BINDING_TTL_DAYS",
    "TemporalConstitutionError",
    "ConstitutionalAxiomV2",
    "MechanismBindingV2",
    "TemporalConstitutionV2",
    # substrate
    "COOLDOWN_DAYS",
    "LATENCY_HYSTERESIS_FACTOR",
    "COST_HYSTERESIS_FACTOR",
    "MIN_HYSTERESIS_CALLS",
    "MIN_HYSTERESIS_HOURS",
    "SubstrateManifestV1",
    "SubstrateDiffResult",
    "capture_substrate_manifest",
    "dedup_fingerprint",
    "diff_substrate_manifests",
    # calibration
    "CalibrationOutcome",
    "PairedLabelCalibrationLedger",
    "ConformalGate",
]

try:
    from . import kernel as _kernel
except ModuleNotFoundError:
    _kernel = None

if _kernel is not None:
    _kernel_exports = list(getattr(_kernel, "__all__", ()))
    if not _kernel_exports:
        _kernel_exports = [name for name in dir(_kernel) if not name.startswith("_")]
    for _name in _kernel_exports:
        globals()[_name] = getattr(_kernel, _name)
        if _name not in __all__:
            __all__.append(_name)
