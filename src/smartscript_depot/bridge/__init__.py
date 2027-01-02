"""JSON-RPC 2.0 stdio bridge and CLI entrypoint for SmartScript Depot."""

from __future__ import annotations

import importlib

TYPE_CHECKING = False

if TYPE_CHECKING:
    from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "JsonRpcServer": ("smartscript_depot.bridge.jsonrpc", "JsonRpcServer"),
    "handle_rpc_request": ("smartscript_depot.bridge.jsonrpc", "handle_rpc_request"),
    "main": ("smartscript_depot.bridge.cli", "main"),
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
    "JsonRpcServer",
    "handle_rpc_request",
    "main",
]
