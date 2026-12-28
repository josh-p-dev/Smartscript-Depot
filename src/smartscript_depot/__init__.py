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

__version__ = "0.2.1"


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
    "PackRegistry",
    "SmartScript",
    "SmartScriptRunReceipt",
    "__version__",
    "do",
    "explain_pack",
]
