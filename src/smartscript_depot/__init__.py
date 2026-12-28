from __future__ import annotations

from typing import Any

from smartscript_depot.core.base import SmartScript
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)
from smartscript_depot.explain import explain_pack
from smartscript_depot.frontier import (
    DistilledMotif,
    Race,
    Speculate,
    TournamentReceiptV1,
    TraceEventV1,
    compile_motif_to_manifest,
    mine_repeated_motifs,
    render_ascii_tree,
    render_html_report,
    render_mermaid,
)

__version__ = "0.2.3"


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


__all__ = [
    "ALIGNMENT_VERDICTS",
    "AlignmentVerdict",
    "ConstitutionalVerdictV1",
    "DagExecutor",
    "DistilledMotif",
    "PackRegistry",
    "Race",
    "SmartScript",
    "SmartScriptRunReceipt",
    "Speculate",
    "TournamentReceiptV1",
    "TraceEventV1",
    "__version__",
    "compile_motif_to_manifest",
    "do",
    "explain_pack",
    "mine_repeated_motifs",
    "render_ascii_tree",
    "render_html_report",
    "render_mermaid",
]
