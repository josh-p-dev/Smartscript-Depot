"""Pure-stdlib MCP (Model Context Protocol) stdio server for SmartScript Depot.

Supports dual stdio transport framing (newline-delimited JSON-RPC 2.0 and
LSP/MCP ``Content-Length`` headers), fail-closed secret/path airlock scrubbing,
universal SmartScript tools, and ``depot://`` pack resources.

Zero third-party MCP SDK or external runtime dependencies.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from smartscript_depot import __version__
from smartscript_depot.bridge._mcp_server_airlock import (
    _AIRLOCK_SCRUBBER,
    AIRLOCK_BLOCK_MESSAGE,
    _guard_output,
    _has_non_path_airlock_violation,
    _json_safe,
    _safe_error_text,
    _sanitize_paths,
    _sanitize_value,
)
from smartscript_depot.bridge._mcp_server_schema import (
    DEFAULT_PROTOCOL_VERSION,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    JSONRPC_VERSION,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOL_DEFINITIONS,
    _error_response,
    _normalize_still_questions,
    _require_first_str_arg,
    _require_str_arg,
    _require_str_list,
    _result_response,
    _tool_result,
)
from smartscript_depot.bridge._mcp_server_tools import (
    resolve_manifest_arg,
    tool_depot_do,
    tool_depot_doctor,
    tool_depot_explain,
    tool_depot_still_gate,
    tool_depot_verify,
    tool_depot_verify_attestation,
    tool_depot_video_judge,
)
from smartscript_depot.bridge._mcp_server_transport import (
    _is_binary_stream,
    _parse_cli_args,
    _read_content_length_binary,
    _read_content_length_text,
    _read_exact_bytes,
    _read_exact_utf8_chars,
    _read_message_binary,
    _read_message_text,
    _resolve_stdio_streams,
    _write_message,
)
from smartscript_depot.config.secrets import ConfigSecretLeakError
from smartscript_depot.constitution.kernel import AirlockViolationError
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

_PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"


def build_default_registry(
    *,
    pqc_strict: bool = False,
    trusted_keys: dict[str, bytes] | None = None,
    trust_store_dir: Path | str | None = None,
) -> PackRegistry:
    """Build a PackRegistry covering every subdirectory under ``packs/``."""
    registry = PackRegistry(
        include_defaults=True,
        pqc_strict=pqc_strict,
        trusted_keys=trusted_keys,
        trust_store_dir=trust_store_dir,
    )
    if _PACKS_DIR.is_dir():
        for entry in sorted(_PACKS_DIR.iterdir()):
            if entry.is_dir() and not entry.name.startswith(("_", ".")):
                registry.register_root(entry.name, entry)
    return registry


class McpServer:
    """Pure-stdlib MCP JSON-RPC 2.0 dispatcher over SmartScript Depot."""

    def __init__(
        self,
        pack_registry: PackRegistry | None = None,
        *,
        pqc_strict: bool = False,
    ) -> None:
        self.registry = (
            pack_registry
            if pack_registry is not None
            else build_default_registry(pqc_strict=pqc_strict)
        )
        self.pqc_strict = bool(pqc_strict) or bool(
            getattr(self.registry, "pqc_strict", False)
        )
        self._tool_handlers = {
            "depot_do": self._tool_depot_do,
            "depot_explain": self._tool_depot_explain,
            "depot_still_gate": self._tool_depot_still_gate,
            "depot_video_judge": self._tool_depot_video_judge,
            "depot_doctor": self._tool_depot_doctor,
            "depot_verify": self._tool_depot_verify,
            "depot_verify_attestation": self._tool_depot_verify_attestation,
        }

    def _dispatch_to_response(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
        *,
        is_notification: bool,
    ) -> dict[str, Any] | None:
        response: dict[str, Any] | None = None
        try:
            result = self._dispatch(method, params)
            if not is_notification:
                response = _result_response(req_id, result)
        except AirlockViolationError:
            if not is_notification:
                response = _error_response(req_id, INTERNAL_ERROR, AIRLOCK_BLOCK_MESSAGE)
        except KeyError as exc:
            if not is_notification:
                response = _error_response(req_id, METHOD_NOT_FOUND, _safe_error_text(exc))
        except (ValueError, TypeError, PackNotFoundError, FileNotFoundError) as exc:
            if not is_notification:
                response = _error_response(req_id, INVALID_PARAMS, _safe_error_text(exc))
        except Exception as exc:  # noqa: BLE001
            if not is_notification:
                response = _error_response(req_id, INTERNAL_ERROR, _safe_error_text(exc))
        return response

    def handle_request(self, request: Any) -> dict[str, Any] | None:
        """Handle a single decoded JSON-RPC 2.0 message.

        Returns ``None`` for notifications (requests omitting ``id`` or
        ``notifications/initialized``).
        """
        if not isinstance(request, dict) or request.get("jsonrpc") != JSONRPC_VERSION:
            req_id = request.get("id") if isinstance(request, dict) else None
            return _error_response(req_id, INVALID_REQUEST, "Invalid JSON-RPC 2.0 request")

        method = request.get("method")
        is_notification = ("id" not in request) or (method == "notifications/initialized")
        req_id = request.get("id")

        if not isinstance(method, str) or not method:
            return None if is_notification else _error_response(req_id, INVALID_REQUEST, "Missing method")

        params = {} if request.get("params") is None else request.get("params")
        if not isinstance(params, dict):
            return None if is_notification else _error_response(req_id, INVALID_PARAMS, "params must be a JSON object")

        if method == "notifications/initialized":
            return None

        return self._dispatch_to_response(
            req_id,
            method,
            params,
            is_notification=is_notification,
        )

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {},
                    "resources": {},
                },
                "serverInfo": {
                    "name": "smartscript-depot",
                    "version": __version__,
                },
            }

        if method == "ping":
            return {}

        if method == "tools/list":
            return {"tools": list(TOOL_DEFINITIONS)}

        if method == "tools/call":
            return self._handle_tools_call(params)

        if method == "resources/list":
            return self._handle_resources_list()

        if method == "resources/read":
            return self._handle_resources_read(params)

        msg = f"Method not found: {method}"
        raise KeyError(msg)

    def _handle_tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            msg = "tools/call requires non-empty string param 'name'"
            raise ValueError(msg)
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            msg = "tools/call param 'arguments' must be a JSON object"
            raise TypeError(msg)

        handler = self._tool_handlers.get(name)
        if handler is None:
            return _tool_result(f"Unknown tool: {name}", is_error=True)

        try:
            payload = handler(arguments)
            guarded_text = _guard_output(payload)
            return _tool_result(guarded_text, is_error=False)
        except (AirlockViolationError, ConfigSecretLeakError):
            return _tool_result(AIRLOCK_BLOCK_MESSAGE, is_error=True)
        except Exception as exc:  # noqa: BLE001
            return _tool_result(_safe_error_text(exc), is_error=True)

    def _handle_resources_list(self) -> dict[str, Any]:
        resources: list[dict[str, Any]] = []
        for entry in self.registry.list_packs():
            description = f"SmartScript pack ({entry['namespace']})"
            if entry.get("ability"):
                description = f"{description} — ability: {entry['ability']}"
            resources.append(
                {
                    "uri": entry["uri"],
                    "name": entry["id"],
                    "description": description,
                    "mimeType": "application/json",
                }
            )
        return {"resources": resources}

    def _handle_resources_read(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            msg = "resources/read requires non-empty string param 'uri'"
            raise ValueError(msg)
        path = (
            self.registry.verify_pack_path(uri)
            if self.pqc_strict
            else self.registry.resolve_uri(uri)
        )
        raw_text = path.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            msg = f"Invalid JSON in pack resource '{uri}': {exc}"
            raise ValueError(msg) from exc

        guarded_text = _guard_output(parsed)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": guarded_text,
                }
            ]
        }

    # --- Tool Handlers ---

    def _tool_depot_do(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_do(args)

    def _resolve_manifest_arg(
        self,
        args: dict[str, Any],
        *,
        tool_name: str,
    ) -> dict[str, Any]:
        return resolve_manifest_arg(self.registry, self.pqc_strict, args, tool_name=tool_name)

    def _tool_depot_explain(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_explain(self.registry, self.pqc_strict, args)

    def _tool_depot_still_gate(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_still_gate(args)

    def _tool_depot_video_judge(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_video_judge(args)

    def _tool_depot_doctor(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_doctor(args)

    def _tool_depot_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_verify(self.registry, self.pqc_strict, args)

    def _tool_depot_verify_attestation(self, args: dict[str, Any]) -> dict[str, Any]:
        return tool_depot_verify_attestation(self.pqc_strict, args)


def run_stdio_server(
    stdin: Any = None,
    stdout: Any = None,
    *,
    pack_registry: PackRegistry | None = None,
    pqc_strict: bool = False,
) -> int:
    """Run the SmartScript Depot MCP stdio server until clean EOF.

    Auto-detects both newline-delimited JSON-RPC and LSP/MCP ``Content-Length``
    framing per incoming request and replies using the matching framing.
    """
    server = McpServer(pack_registry=pack_registry, pqc_strict=pqc_strict)
    in_stream, out_stream, is_binary = _resolve_stdio_streams(stdin, stdout)
    reader = _read_message_binary if is_binary else _read_message_text

    while True:
        framing, payload_text, read_err = reader(in_stream)
        if framing == "eof":
            return 0

        if read_err is not None or payload_text is None:
            _write_message(
                out_stream,
                _error_response(None, PARSE_ERROR, f"Parse error: {read_err}"),
                framing,
            )
            continue

        try:
            payload = json.loads(payload_text)
        except json.JSONDecodeError as exc:
            _write_message(
                out_stream,
                _error_response(None, PARSE_ERROR, f"Parse error: {exc}"),
                framing,
            )
            continue

        response = server.handle_request(payload)
        if response is not None:
            _write_message(out_stream, response, framing)


def main(argv: list[str] | None = None) -> int:
    args = _parse_cli_args(argv)
    registry = build_default_registry(
        pqc_strict=args.pqc_strict,
        trust_store_dir=args.trust_store_dir,
    )
    return run_stdio_server(pack_registry=registry, pqc_strict=args.pqc_strict)


__all__ = [
    "AIRLOCK_BLOCK_MESSAGE",
    "DEFAULT_PROTOCOL_VERSION",
    "INTERNAL_ERROR",
    "INVALID_PARAMS",
    "INVALID_REQUEST",
    "JSONRPC_VERSION",
    "METHOD_NOT_FOUND",
    "PARSE_ERROR",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
    "_AIRLOCK_SCRUBBER",
    "McpServer",
    "_error_response",
    "_guard_output",
    "_has_non_path_airlock_violation",
    "_is_binary_stream",
    "_json_safe",
    "_normalize_still_questions",
    "_parse_cli_args",
    "_read_content_length_binary",
    "_read_content_length_text",
    "_read_exact_bytes",
    "_read_exact_utf8_chars",
    "_read_message_binary",
    "_read_message_text",
    "_require_first_str_arg",
    "_require_str_arg",
    "_require_str_list",
    "_resolve_stdio_streams",
    "_result_response",
    "_safe_error_text",
    "_sanitize_paths",
    "_sanitize_value",
    "_tool_result",
    "_write_message",
    "build_default_registry",
    "main",
    "run_stdio_server",
]


if __name__ == "__main__":
    raise SystemExit(main())
