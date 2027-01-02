from __future__ import annotations

import importlib

TYPE_CHECKING = False

if TYPE_CHECKING:
    from typing import Any

__version__ = "0.38.4"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # Verdicts (lazy so bare import avoids core.canonical -> _hashlib)
    "ALIGNMENT_VERDICTS": ("smartscript_depot.core.verdicts", "ALIGNMENT_VERDICTS"),
    "AlignmentVerdict": ("smartscript_depot.core.verdicts", "AlignmentVerdict"),
    "ConstitutionalVerdictV1": ("smartscript_depot.core.verdicts", "ConstitutionalVerdictV1"),
    "SmartScriptRunReceipt": ("smartscript_depot.core.verdicts", "SmartScriptRunReceipt"),
    # Core
    "Depot": ("smartscript_depot.depot", "Depot"),
    "SmartScript": ("smartscript_depot.core.base", "SmartScript"),
    "DagManifest": ("smartscript_depot.core.dag", "DagManifest"),
    "DagExecutor": ("smartscript_depot.core.executor", "DagExecutor"),
    "PackRegistry": ("smartscript_depot.core.registry", "PackRegistry"),
    # Algebraic primitives
    "Comb": ("smartscript_depot.core.algebra", "Comb"),
    "ExecContext": ("smartscript_depot.core.algebra", "ExecContext"),
    "AlgebraicResult": ("smartscript_depot.core.algebra", "AlgebraicResult"),
    "MaturityMeta": ("smartscript_depot.core.algebra", "MaturityMeta"),
    "Pipe": ("smartscript_depot.core.algebra", "Pipe"),
    "FanOut": ("smartscript_depot.core.algebra", "FanOut"),
    "Fallback": ("smartscript_depot.core.algebra", "Fallback"),
    "Map": ("smartscript_depot.core.algebra", "Map"),
    "Filter": ("smartscript_depot.core.algebra", "Filter"),
    "Branch": ("smartscript_depot.core.algebra", "Branch"),
    "Recurse": ("smartscript_depot.core.algebra", "Recurse"),
    "Invoke": ("smartscript_depot.core.algebra", "Invoke"),
    "Resolve": ("smartscript_depot.core.algebra", "Resolve"),
    "Encode": ("smartscript_depot.core.algebra", "Encode"),
    "Decode": ("smartscript_depot.core.algebra", "Decode"),
    "Judge": ("smartscript_depot.core.algebra", "Judge"),
    "Structurize": ("smartscript_depot.core.algebra", "Structurize"),
    "Store": ("smartscript_depot.core.algebra", "Store"),
    "Fence": ("smartscript_depot.core.algebra", "Fence"),
    "Compose": ("smartscript_depot.core.algebra", "Compose"),
    "compile_expr": ("smartscript_depot.core.algebra", "compile_expr"),
    # Explain
    "explain_pack": ("smartscript_depot.explain", "explain_pack"),
    # Verification
    "verify_manifest_static": ("smartscript_depot.verification", "verify_manifest_static"),
    "VerificationPolicy": ("smartscript_depot.verification", "VerificationPolicy"),
    "StaticVerificationReport": ("smartscript_depot.verification", "StaticVerificationReport"),
    "StaticProofCertificateV1": ("smartscript_depot.verification", "StaticProofCertificateV1"),
    # Async Runtime
    "AsyncComb": ("smartscript_depot.runtime_async", "AsyncComb"),
    "AsyncExecContext": ("smartscript_depot.runtime_async", "AsyncExecContext"),
    "StreamEventV1": ("smartscript_depot.runtime_async", "StreamEventV1"),
    "lift_sync_comb": ("smartscript_depot.runtime_async", "lift_sync_comb"),
}


def do(
    intent: str,
    *,
    context: dict[str, Any] | None = None,
    read_only_leaf: bool = False,
) -> dict[str, Any]:
    """Route an intent through the meta `/do` router."""
    from smartscript_depot.meta.do_router import DoRouter

    router = DoRouter()
    return router.dispatch(intent, context=context, read_only_leaf=read_only_leaf)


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
    "AlgebraicResult",
    "AlignmentVerdict",
    "AsyncComb",
    "AsyncExecContext",
    "Branch",
    "Comb",
    "Compose",
    "ConstitutionalVerdictV1",
    "DagExecutor",
    "DagManifest",
    "Decode",
    "Depot",
    "Encode",
    "ExecContext",
    "Fallback",
    "FanOut",
    "Fence",
    "Filter",
    "Invoke",
    "Judge",
    "Map",
    "MaturityMeta",
    "PackRegistry",
    "Pipe",
    "Recurse",
    "Resolve",
    "SmartScript",
    "SmartScriptRunReceipt",
    "StaticProofCertificateV1",
    "StaticVerificationReport",
    "Store",
    "StreamEventV1",
    "Structurize",
    "VerificationPolicy",
    "__version__",
    "compile_expr",
    "do",
    "explain_pack",
    "lift_sync_comb",
    "verify_manifest_static",
]
