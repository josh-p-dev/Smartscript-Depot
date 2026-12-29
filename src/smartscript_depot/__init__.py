from __future__ import annotations

import importlib
from typing import Any

from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS as ALIGNMENT_VERDICTS,
)
from smartscript_depot.core.verdicts import (
    AlignmentVerdict as AlignmentVerdict,
)
from smartscript_depot.core.verdicts import (
    ConstitutionalVerdictV1 as ConstitutionalVerdictV1,
)
from smartscript_depot.core.verdicts import (
    SmartScriptRunReceipt as SmartScriptRunReceipt,
)

__version__ = "0.3.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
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
    # Frontier
    "Race": ("smartscript_depot.frontier", "Race"),
    "Speculate": ("smartscript_depot.frontier", "Speculate"),
    "DistilledMotif": ("smartscript_depot.frontier", "DistilledMotif"),
    "TournamentReceiptV1": ("smartscript_depot.frontier", "TournamentReceiptV1"),
    "TraceEventV1": ("smartscript_depot.frontier", "TraceEventV1"),
    "compile_motif_to_manifest": ("smartscript_depot.frontier", "compile_motif_to_manifest"),
    "mine_repeated_motifs": ("smartscript_depot.frontier", "mine_repeated_motifs"),
    "render_ascii_tree": ("smartscript_depot.frontier", "render_ascii_tree"),
    "render_mermaid": ("smartscript_depot.frontier", "render_mermaid"),
    "render_html_report": ("smartscript_depot.frontier", "render_html_report"),
    # Live Crucible
    "LiveCrucibleRunner": ("smartscript_depot.frontier.live_crucible", "LiveCrucibleRunner"),
    "LiveCrucibleReportV1": ("smartscript_depot.frontier.live_crucible", "LiveCrucibleReportV1"),
    # Explain
    "explain_pack": ("smartscript_depot.explain", "explain_pack"),
    # Verification
    "verify_manifest_static": ("smartscript_depot.verification", "verify_manifest_static"),
    "VerificationPolicy": ("smartscript_depot.verification", "VerificationPolicy"),
    "StaticVerificationReport": ("smartscript_depot.verification", "StaticVerificationReport"),
    "StaticProofCertificateV1": ("smartscript_depot.verification", "StaticProofCertificateV1"),
    # Optimizer
    "optimize_expr": ("smartscript_depot.optimizer", "optimize_expr"),
    "EGraph": ("smartscript_depot.optimizer", "EGraph"),
    "OptimizationReceiptV1": ("smartscript_depot.optimizer", "OptimizationReceiptV1"),
    # Calibration
    "ConformalGateComb": ("smartscript_depot.calibration", "ConformalGateComb"),
    "DtACICalibrator": ("smartscript_depot.calibration", "DtACICalibrator"),
    "EValueDriftMonitor": ("smartscript_depot.calibration", "EValueDriftMonitor"),
    "ConformalGateReceiptV1": ("smartscript_depot.calibration", "ConformalGateReceiptV1"),
    # Async Runtime
    "AsyncComb": ("smartscript_depot.runtime_async", "AsyncComb"),
    "AsyncExecContext": ("smartscript_depot.runtime_async", "AsyncExecContext"),
    "StreamEventV1": ("smartscript_depot.runtime_async", "StreamEventV1"),
    "lift_sync_comb": ("smartscript_depot.runtime_async", "lift_sync_comb"),
    # Ledger
    "MerkleLedgerStore": ("smartscript_depot.ledger", "MerkleLedgerStore"),
    "TimeTravelReplayEngine": ("smartscript_depot.ledger", "TimeTravelReplayEngine"),
    "TimeTravelDiffReceiptV1": ("smartscript_depot.ledger", "TimeTravelDiffReceiptV1"),
    "ExecutionMerkleDAG": ("smartscript_depot.ledger", "ExecutionMerkleDAG"),
    # Evolution
    "SmartScriptEvolver": ("smartscript_depot.evolution", "SmartScriptEvolver"),
    "EvolutionReceiptV1": ("smartscript_depot.evolution", "EvolutionReceiptV1"),
    "DagGenome": ("smartscript_depot.evolution", "DagGenome"),
    # Context
    "VaultKnowledgeGraph": ("smartscript_depot.context.knowledge_graph", "VaultKnowledgeGraph"),
    "KnowledgeConeReceiptV1": ("smartscript_depot.context.knowledge_graph", "KnowledgeConeReceiptV1"),
    "AutoWikilinkEngine": ("smartscript_depot.context.wikilink_engine", "AutoWikilinkEngine"),
    # Causal
    "diagnose_dag_failure": ("smartscript_depot.causal", "diagnose_dag_failure"),
    "CausalDag": ("smartscript_depot.causal", "CausalDag"),
    "CausalBlameReceiptV1": ("smartscript_depot.causal", "CausalBlameReceiptV1"),
    # Studio
    "StudioServer": ("smartscript_depot.studio", "StudioServer"),
    "StudioAPI": ("smartscript_depot.studio", "StudioAPI"),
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
    "AutoWikilinkEngine",
    "Branch",
    "CausalBlameReceiptV1",
    "CausalDag",
    "Comb",
    "Compose",
    "ConformalGateComb",
    "ConformalGateReceiptV1",
    "ConstitutionalVerdictV1",
    "DagExecutor",
    "DagGenome",
    "DagManifest",
    "Decode",
    "Depot",
    "DistilledMotif",
    "DtACICalibrator",
    "EGraph",
    "EValueDriftMonitor",
    "Encode",
    "EvolutionReceiptV1",
    "ExecContext",
    "ExecutionMerkleDAG",
    "Fallback",
    "FanOut",
    "Fence",
    "Filter",
    "Invoke",
    "Judge",
    "KnowledgeConeReceiptV1",
    "LiveCrucibleReportV1",
    "LiveCrucibleRunner",
    "Map",
    "MaturityMeta",
    "MerkleLedgerStore",
    "OptimizationReceiptV1",
    "PackRegistry",
    "Pipe",
    "Race",
    "Recurse",
    "Resolve",
    "SmartScript",
    "SmartScriptEvolver",
    "SmartScriptRunReceipt",
    "Speculate",
    "StaticProofCertificateV1",
    "StaticVerificationReport",
    "Store",
    "StreamEventV1",
    "Structurize",
    "StudioAPI",
    "StudioServer",
    "TimeTravelDiffReceiptV1",
    "TimeTravelReplayEngine",
    "TournamentReceiptV1",
    "TraceEventV1",
    "VaultKnowledgeGraph",
    "VerificationPolicy",
    "__version__",
    "compile_expr",
    "compile_motif_to_manifest",
    "diagnose_dag_failure",
    "do",
    "explain_pack",
    "lift_sync_comb",
    "mine_repeated_motifs",
    "optimize_expr",
    "render_ascii_tree",
    "render_html_report",
    "render_mermaid",
    "verify_manifest_static",
]
