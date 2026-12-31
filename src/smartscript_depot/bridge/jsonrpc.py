"""Newline-delimited JSON-RPC 2.0 server for SmartScript Depot."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from smartscript_depot import __version__
from smartscript_depot.agentic.engine import SmartScriptAgenticEngine
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.native.blood_bridge import BloodS0Accelerator

JSONRPC_VERSION = "2.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _error_response(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": err}


def _result_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _serialize_manifest(manifest: Any) -> dict[str, Any]:
    if hasattr(manifest, "to_dict") and callable(manifest.to_dict):
        return manifest.to_dict()
    return {
        "schema_version": getattr(manifest, "schema_version", ""),
        "id": getattr(manifest, "id", ""),
        "name": getattr(manifest, "name", ""),
        "version": getattr(manifest, "version", ""),
        "ability": getattr(manifest, "ability", ""),
        "extends": getattr(manifest, "extends", None),
        "uses": list(getattr(manifest, "uses", []) or []),
        "mixins": list(getattr(manifest, "mixins", []) or []),
        "params": dict(getattr(manifest, "params", {}) or {}),
        "steps": [
            step.to_dict() if hasattr(step, "to_dict") else vars(step)
            for step in (getattr(manifest, "steps", []) or [])
        ],
        "metadata": dict(getattr(manifest, "metadata", {}) or {}),
    }


def _local_doctor(registry: PackRegistry) -> dict[str, Any]:
    blood = BloodS0Accelerator()
    packs = registry.list_packs()
    return {
        "ok": True,
        "python_version": sys.version.split()[0],
        "pack_count": len(packs),
        "blood_available": blood.is_available(),
        "config_module_installed": False,
        "mode": "local_self_check",
    }


class JsonRpcServer:
    """Newline-delimited JSON-RPC 2.0 dispatcher over SmartScript Depot."""

    def __init__(
        self,
        registry: PackRegistry | None = None,
        executor: DagExecutor | None = None,
    ) -> None:
        self.registry = registry if registry is not None else PackRegistry()
        self.executor = executor if executor is not None else DagExecutor(registry=self.registry)

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a single decoded JSON-RPC 2.0 request dict.

        Returns ``None`` for notifications (requests omitting ``id``).
        """
        if not isinstance(request, dict) or request.get("jsonrpc") != JSONRPC_VERSION:
            return _error_response(
                request.get("id") if isinstance(request, dict) else None,
                INVALID_REQUEST,
                "Invalid JSON-RPC 2.0 request",
            )

        is_notification = "id" not in request
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if not isinstance(method, str) or not method:
            return None if is_notification else _error_response(req_id, INVALID_REQUEST, "Missing method")
        if not isinstance(params, dict):
            return (
                None
                if is_notification
                else _error_response(req_id, INVALID_PARAMS, "params must be a JSON object")
            )

        try:
            result = self._dispatch(method, params)
        except KeyError as exc:
            return None if is_notification else _error_response(req_id, METHOD_NOT_FOUND, str(exc))
        except ValueError as exc:
            return None if is_notification else _error_response(req_id, INVALID_PARAMS, str(exc))
        except FileNotFoundError as exc:
            return None if is_notification else _error_response(req_id, INVALID_PARAMS, str(exc))
        except Exception as exc:  # noqa: BLE001
            return None if is_notification else _error_response(req_id, INTERNAL_ERROR, str(exc))

        if is_notification:
            return None
        return _result_response(req_id, result)

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "smartscript-depot", "version": __version__},
                "capabilities": {
                    "packs": True,
                    "engine": True,
                    "doctor": True,
                },
            }

        if method == "ping":
            return {"ok": True, "pong": True}

        if method == "packs.list":
            return {"packs": self.registry.list_packs()}

        if method == "packs.inspect":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                raise ValueError("packs.inspect requires non-empty string param 'uri'")
            manifest = self.registry.load_manifest(uri)
            return _serialize_manifest(manifest)

        if method == "packs.run":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                raise ValueError("packs.run requires non-empty string param 'uri'")
            context = params.get("context") or {}
            if not isinstance(context, dict):
                raise ValueError("packs.run param 'context' must be an object")
            receipt = self.executor.execute(uri, context=context)
            return receipt.to_dict() if hasattr(receipt, "to_dict") else receipt

        if method == "engine.run":
            task = params.get("task")
            if not isinstance(task, str) or not task:
                raise ValueError("engine.run requires non-empty string param 'task'")
            root = Path(str(params.get("root") or "."))
            context = params.get("context") or {}
            untrusted = params.get("untrusted_inputs")
            engine = SmartScriptAgenticEngine(root=root)
            receipt = engine.run(task, context=context, untrusted_inputs=untrusted)
            return receipt.to_dict()

        if method == "doctor":
            try:
                from smartscript_depot.config.loader import run_doctor  # type: ignore[import-not-found]

                return run_doctor()
            except ImportError:
                return _local_doctor(self.registry)

        raise KeyError(f"Method not found: {method}")

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        """Read line-delimited JSON-RPC requests from ``stdin`` and write responses to ``stdout``."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                err = _error_response(None, PARSE_ERROR, f"Parse error: {exc}")
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(payload)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()

        return 0


def handle_rpc_request(
    request: dict[str, Any],
    *,
    server: JsonRpcServer | None = None,
) -> dict[str, Any] | None:
    """Convenience helper to dispatch one JSON-RPC 2.0 request."""
    srv = server if server is not None else JsonRpcServer()
    return srv.handle_request(request)
