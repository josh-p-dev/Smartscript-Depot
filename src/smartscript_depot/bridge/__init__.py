"""JSON-RPC 2.0 stdio bridge and CLI entrypoint for SmartScript Depot."""

from __future__ import annotations

from smartscript_depot.bridge.cli import main
from smartscript_depot.bridge.jsonrpc import JsonRpcServer, handle_rpc_request

__all__ = [
    "JsonRpcServer",
    "handle_rpc_request",
    "main",
]
