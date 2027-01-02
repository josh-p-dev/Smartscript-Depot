"""Safety primitives, read-only curiosity toolsets, and agentic loop."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AgenticEngineReceipt": ("smartscript_depot.agentic.engine", "AgenticEngineReceipt"),
    "ReadOnlyCuriosityToolset": ("smartscript_depot.agentic.toolsets", "ReadOnlyCuriosityToolset"),
    "SmartScriptAgenticEngine": ("smartscript_depot.agentic.engine", "SmartScriptAgenticEngine"),
    "ToolSpec": ("smartscript_depot.agentic.toolsets", "ToolSpec"),
    "Toolset": ("smartscript_depot.agentic.toolsets", "Toolset"),
    "is_forbidden_path": ("smartscript_depot.agentic.safety", "is_forbidden_path"),
    "resolve_safe_path": ("smartscript_depot.agentic.safety", "resolve_safe_path"),
    "scan_prompt_injection": ("smartscript_depot.agentic.safety", "scan_prompt_injection"),
    "wrap_untrusted_nonce": ("smartscript_depot.agentic.safety", "wrap_untrusted_nonce"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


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
