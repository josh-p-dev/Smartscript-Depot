"""Safety primitives, read-only curiosity toolsets, and agentic loop."""

from __future__ import annotations

from smartscript_depot.agentic.engine import AgenticEngineReceipt, SmartScriptAgenticEngine
from smartscript_depot.agentic.safety import (
    is_forbidden_path,
    resolve_safe_path,
    scan_prompt_injection,
    wrap_untrusted_nonce,
)
from smartscript_depot.agentic.toolsets import ReadOnlyCuriosityToolset, Toolset, ToolSpec

__all__ = [
    "AgenticEngineReceipt",
    "ReadOnlyCuriosityToolset",
    "SmartScriptAgenticEngine",
    "ToolSpec",
    "Toolset",
    "is_forbidden_path",
    "resolve_safe_path",
    "scan_prompt_injection",
    "wrap_untrusted_nonce",
]
