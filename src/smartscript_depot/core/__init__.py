from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # Algebra
    "VALID_EFFECT_ROWS": ("smartscript_depot.core.algebra", "VALID_EFFECT_ROWS"),
    "Adapt": ("smartscript_depot.core.algebra", "Adapt"),
    "AlgebraCompileError": ("smartscript_depot.core.algebra", "AlgebraCompileError"),
    "AlgebraicResult": ("smartscript_depot.core.algebra", "AlgebraicResult"),
    "Branch": ("smartscript_depot.core.algebra", "Branch"),
    "Comb": ("smartscript_depot.core.algebra", "Comb"),
    "Compose": ("smartscript_depot.core.algebra", "Compose"),
    "Decode": ("smartscript_depot.core.algebra", "Decode"),
    "EffectRow": ("smartscript_depot.core.algebra", "EffectRow"),
    "Encode": ("smartscript_depot.core.algebra", "Encode"),
    "ExecContext": ("smartscript_depot.core.algebra", "ExecContext"),
    "Fallback": ("smartscript_depot.core.algebra", "Fallback"),
    "FanOut": ("smartscript_depot.core.algebra", "FanOut"),
    "Fence": ("smartscript_depot.core.algebra", "Fence"),
    "Filter": ("smartscript_depot.core.algebra", "Filter"),
    "Invoke": ("smartscript_depot.core.algebra", "Invoke"),
    "Judge": ("smartscript_depot.core.algebra", "Judge"),
    "Map": ("smartscript_depot.core.algebra", "Map"),
    "MaturityMeta": ("smartscript_depot.core.algebra", "MaturityMeta"),
    "Partial": ("smartscript_depot.core.algebra", "Partial"),
    "Pipe": ("smartscript_depot.core.algebra", "Pipe"),
    "Primitive": ("smartscript_depot.core.algebra", "Primitive"),
    "Provenance": ("smartscript_depot.core.algebra", "Provenance"),
    "Recurse": ("smartscript_depot.core.algebra", "Recurse"),
    "Resolve": ("smartscript_depot.core.algebra", "Resolve"),
    "Stage": ("smartscript_depot.core.algebra", "Stage"),
    "Store": ("smartscript_depot.core.algebra", "Store"),
    "Structurize": ("smartscript_depot.core.algebra", "Structurize"),
    "compile_expr": ("smartscript_depot.core.algebra", "compile_expr"),
    "ctx_var": ("smartscript_depot.core.algebra", "ctx_var"),
    "from_output": ("smartscript_depot.core.algebra", "from_output"),
    # Base
    "SmartScript": ("smartscript_depot.core.base", "SmartScript"),
    # DAG
    "DagManifest": ("smartscript_depot.core.dag", "DagManifest"),
    "DagNode": ("smartscript_depot.core.dag", "DagNode"),
    "DagValidationError": ("smartscript_depot.core.dag", "DagValidationError"),
    "InheritanceCycleError": ("smartscript_depot.core.dag", "InheritanceCycleError"),
    "NestedUseCycleError": ("smartscript_depot.core.dag", "NestedUseCycleError"),
    "deep_merge_manifests": ("smartscript_depot.core.dag", "deep_merge_manifests"),
    "load_manifest_from_file": ("smartscript_depot.core.dag", "load_manifest_from_file"),
    "resolve_manifest_inheritance": ("smartscript_depot.core.dag", "resolve_manifest_inheritance"),
    "resolve_nested_uses": ("smartscript_depot.core.dag", "resolve_nested_uses"),
    "topological_sort_steps": ("smartscript_depot.core.dag", "topological_sort_steps"),
    # Executor
    "DagExecutor": ("smartscript_depot.core.executor", "DagExecutor"),
    # Factory
    "SmartScriptFactory": ("smartscript_depot.core.factory", "SmartScriptFactory"),
    # Mixins
    "AirgapSafeMixin": ("smartscript_depot.core.mixins", "AirgapSafeMixin"),
    "BudgetMixin": ("smartscript_depot.core.mixins", "BudgetMixin"),
    "ConstitutionalMixin": ("smartscript_depot.core.mixins", "ConstitutionalMixin"),
    "CuriousS2Mixin": ("smartscript_depot.core.mixins", "CuriousS2Mixin"),
    "DoctrineGroundedMixin": ("smartscript_depot.core.mixins", "DoctrineGroundedMixin"),
    "PrivacyMixin": ("smartscript_depot.core.mixins", "PrivacyMixin"),
    "ReceiptingMixin": ("smartscript_depot.core.mixins", "ReceiptingMixin"),
    "RetryMixin": ("smartscript_depot.core.mixins", "RetryMixin"),
    "StageRatchetMixin": ("smartscript_depot.core.mixins", "StageRatchetMixin"),
    # Protocols
    "RouterProtocol": ("smartscript_depot.core.protocols", "RouterProtocol"),
    # Registry
    "PackNotFoundError": ("smartscript_depot.core.registry", "PackNotFoundError"),
    "PackRegistry": ("smartscript_depot.core.registry", "PackRegistry"),
    # Verdicts
    "ALIGNMENT_VERDICTS": ("smartscript_depot.core.verdicts", "ALIGNMENT_VERDICTS"),
    "AlignmentVerdict": ("smartscript_depot.core.verdicts", "AlignmentVerdict"),
    "ConstitutionalVerdictV1": ("smartscript_depot.core.verdicts", "ConstitutionalVerdictV1"),
    "SmartScriptRunReceipt": ("smartscript_depot.core.verdicts", "SmartScriptRunReceipt"),
    "canonical_json_dumps": ("smartscript_depot.core.verdicts", "canonical_json_dumps"),
    "compute_hmac_signature": ("smartscript_depot.core.verdicts", "compute_hmac_signature"),
    "verify_hmac_signature": ("smartscript_depot.core.verdicts", "verify_hmac_signature"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


__all__ = [
    "ALIGNMENT_VERDICTS",
    "VALID_EFFECT_ROWS",
    "Adapt",
    "AirgapSafeMixin",
    "AlgebraCompileError",
    "AlgebraicResult",
    "AlignmentVerdict",
    "Branch",
    "BudgetMixin",
    "Comb",
    "Compose",
    "ConstitutionalMixin",
    "ConstitutionalVerdictV1",
    "CuriousS2Mixin",
    "DagExecutor",
    "DagManifest",
    "DagNode",
    "DagValidationError",
    "Decode",
    "DoctrineGroundedMixin",
    "EffectRow",
    "Encode",
    "ExecContext",
    "Fallback",
    "FanOut",
    "Fence",
    "Filter",
    "InheritanceCycleError",
    "Invoke",
    "Judge",
    "Map",
    "MaturityMeta",
    "NestedUseCycleError",
    "PackNotFoundError",
    "PackRegistry",
    "Partial",
    "Pipe",
    "Primitive",
    "PrivacyMixin",
    "Provenance",
    "ReceiptingMixin",
    "Recurse",
    "Resolve",
    "RetryMixin",
    "RouterProtocol",
    "SmartScript",
    "SmartScriptFactory",
    "SmartScriptRunReceipt",
    "Stage",
    "StageRatchetMixin",
    "Store",
    "Structurize",
    "canonical_json_dumps",
    "compile_expr",
    "compute_hmac_signature",
    "ctx_var",
    "deep_merge_manifests",
    "from_output",
    "load_manifest_from_file",
    "resolve_manifest_inheritance",
    "resolve_nested_uses",
    "topological_sort_steps",
    "verify_hmac_signature",
]
