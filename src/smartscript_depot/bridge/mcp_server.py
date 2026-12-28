"""Pure-stdlib MCP (Model Context Protocol) stdio server for SmartScript Depot.

Supports dual stdio transport framing (newline-delimited JSON-RPC 2.0 and
LSP/MCP ``Content-Length`` headers), fail-closed secret/path airlock scrubbing,
8 universal SmartScript tools, and ``depot://`` pack resources.

Zero third-party MCP SDK or external runtime dependencies.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import re
import sys
import tempfile
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from smartscript_depot import __version__, do as depot_do_fn
from smartscript_depot.config.loader import run_doctor
from smartscript_depot.config.secrets import (
    ConfigSecretLeakError,
    validate_no_secret_leaks,
)
from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
)
from smartscript_depot.context.contracts import (
    ContextBudget,
    ContextGrant,
    ContextNeed,
)
from smartscript_depot.context.descend import ContextDescendEngine
from smartscript_depot.context.obsidian_store import ObsidianVaultStore
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry
from smartscript_depot.explain import explain_pack
from smartscript_depot.frontier.distill import (
    compile_motif_to_manifest,
    mine_repeated_motifs,
)
from smartscript_depot.frontier.visualize import (
    render_ascii_tree,
    render_html_report,
    render_mermaid,
)
from smartscript_depot.multimodal.still_gate import (
    StillImageValidationError,
    StillQuestion,
    evaluate_still_gate,
)
from smartscript_depot.multimodal.video_judge import (
    ModalityMismatchError,
    VideoBackendConfigError,
    VideoBackendDescriptor,
    evaluate_video_judge,
)

JSONRPC_VERSION = "2.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26")

AIRLOCK_BLOCK_MESSAGE = (
    "AIRLOCK_VIOLATION: output blocked by fail-closed secret airlock"
)

_WIN_USER_PREFIX_RE = re.compile(
    r"[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/'\"\s,;)}]+",
    re.IGNORECASE,
)
_POSIX_USER_PREFIX_RE = re.compile(r"/(?:home|Users)/[^/\\'\")\s,;]+")

_PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"


def _error_response(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": err}


def _result_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _json_safe(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_json_safe(item) for item in sorted(value, key=str)]
    if isinstance(value, Path):
        return value.as_posix()
    return value


def _sanitize_paths(text: str) -> str:
    """Replace local home and temp directory prefixes with neutral markers."""
    sanitized = text
    replacements: list[tuple[str, str]] = []

    try:
        home_path = Path.home()
        home_native = str(home_path)
        home_posix = home_path.as_posix()
        replacements.append((home_native.replace("\\", "\\\\"), "~"))
        replacements.append((home_native, "~"))
        replacements.append((home_posix, "~"))
    except Exception:  # noqa: BLE001
        pass

    try:
        tmp_path = Path(tempfile.gettempdir())
        tmp_native = str(tmp_path)
        tmp_posix = tmp_path.as_posix()
        replacements.append((tmp_native.replace("\\", "\\\\"), "<tmp>"))
        replacements.append((tmp_native, "<tmp>"))
        replacements.append((tmp_posix, "<tmp>"))
    except Exception:  # noqa: BLE001
        pass

    for raw_prefix, replacement in replacements:
        if raw_prefix:
            sanitized = sanitized.replace(raw_prefix, replacement)

    sanitized = _WIN_USER_PREFIX_RE.sub("~", sanitized)
    sanitized = _POSIX_USER_PREFIX_RE.sub("~", sanitized)
    return sanitized


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_paths(value)
    if isinstance(value, dict):
        return {k: _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _guard_output(payload: Any) -> str:
    """Validate payload against secret-leak and airlock guards, returning JSON text.

    Sanitizes benign home/temp path prefixes before running ``check_airlock``.
    Raises ``AirlockViolationError`` (with a sanitized message) on any violation.
    """
    safe_payload = _json_safe(payload)

    try:
        validate_no_secret_leaks(safe_payload)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError("output blocked by fail-closed secret airlock") from exc

    sanitized_payload = _sanitize_value(safe_payload)
    serialized = json.dumps(sanitized_payload, ensure_ascii=False, sort_keys=True)

    try:
        validate_no_secret_leaks(serialized)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError("output blocked by fail-closed secret airlock") from exc

    try:
        check_airlock(serialized)
    except AirlockViolationError as exc:
        raise AirlockViolationError("output blocked by fail-closed secret airlock") from exc

    return serialized


def _safe_error_text(exc: Exception) -> str:
    """Return a sanitized error string that never leaks secrets or host paths."""
    if isinstance(exc, (AirlockViolationError, ConfigSecretLeakError)):
        return AIRLOCK_BLOCK_MESSAGE
    raw = f"{type(exc).__name__}: {exc}"
    sanitized = _sanitize_paths(raw)
    try:
        validate_no_secret_leaks(sanitized)
        check_airlock(sanitized)
    except (AirlockViolationError, ConfigSecretLeakError):
        return AIRLOCK_BLOCK_MESSAGE
    return sanitized


def build_default_registry() -> PackRegistry:
    """Build a PackRegistry covering every subdirectory under ``packs/``."""
    registry = PackRegistry(include_defaults=True)
    if _PACKS_DIR.is_dir():
        for entry in sorted(_PACKS_DIR.iterdir()):
            if entry.is_dir() and not entry.name.startswith(("_", ".")):
                registry.register_root(entry.name, entry)
    return registry


TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "depot_do",
        "description": (
            "Route a natural-language intent through the SmartScript /do meta router "
            "and return a structured do.receipt.v1 receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "intent": {
                    "type": "string",
                    "description": "Natural-language task or intent to route.",
                },
                "context": {
                    "type": "object",
                    "description": "Optional key-value context passed to the router.",
                },
                "read_only_leaf": {
                    "type": "boolean",
                    "description": "Restrict routing to read-only leaf operations.",
                    "default": False,
                },
            },
            "required": ["intent"],
        },
    },
    {
        "name": "depot_explain",
        "description": (
            "Render a human-readable execution tree and static effect inference "
            "for a SmartScript pack URI."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {
                    "type": "string",
                    "description": "SmartScript pack URI (e.g. depot://bases/3gear-core).",
                },
            },
            "required": ["uri"],
        },
    },
    {
        "name": "depot_context_descend",
        "description": (
            "Run bounded, permission-filtered context descent over an Obsidian Markdown "
            "vault. Honors mode='forbidden' with zero store reads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vault_dir": {
                    "type": "string",
                    "description": "Path to the Obsidian Markdown vault directory.",
                },
                "root": {
                    "type": "string",
                    "description": "Alias for vault_dir.",
                },
                "decision": {
                    "type": "string",
                    "description": "Decision or question guiding bounded context descent.",
                },
                "fields": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Requested signal field names.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["local_only", "cloud_ok", "forbidden"],
                    "default": "local_only",
                    "description": "Processing mode. 'forbidden' performs 0 store reads.",
                },
                "allowed_scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Host-granted scope allowlist.",
                },
                "scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Requested scopes (defaults to allowed_scopes).",
                },
                "slot": {
                    "type": "string",
                    "default": "mcp_context",
                },
                "purpose": {
                    "type": "string",
                    "default": "mcp context retrieval",
                },
                "may_influence": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["response_style"],
                },
                "app_id": {
                    "type": "string",
                    "default": "mcp",
                },
                "person_id": {
                    "type": "string",
                    "default": "default",
                },
                "max_nodes": {
                    "type": "integer",
                    "default": 16,
                },
                "max_depth": {
                    "type": "integer",
                    "default": 3,
                },
                "max_tokens": {
                    "type": "integer",
                    "default": 2048,
                },
                "deadline_ms": {
                    "type": "integer",
                    "default": 2000,
                },
            },
            "required": ["decision", "fields"],
        },
    },
    {
        "name": "depot_still_gate",
        "description": (
            "Evaluate structured questions against a PNG/JPEG still image using "
            "hosted Jev S1. Returns INTELLIGENCE_UNAVAILABLE honestly when offline "
            "or JEV_API_KEY is absent."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "image_base64": {
                    "type": "string",
                    "description": "Base64-encoded PNG or JPEG image bytes (280..1568 px per side).",
                },
                "questions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "primitive": {
                                "type": "string",
                                "enum": ["noul", "choice", "score", "box"],
                            },
                            "instruction": {"type": "string"},
                            "options": {"type": "array", "items": {"type": "string"}},
                            "rubric": {"type": "object"},
                        },
                        "required": ["id", "primitive", "instruction"],
                    },
                },
                "mime_type": {
                    "type": "string",
                    "enum": ["image/png", "image/jpeg"],
                },
                "context": {"type": "string"},
                "offline": {"type": "boolean", "default": False},
                "model": {"type": "string", "default": "jev-1.16.0"},
                "api_key_env": {"type": "string", "default": "JEV_API_KEY"},
            },
            "required": ["image_base64", "questions"],
        },
    },
    {
        "name": "depot_video_judge",
        "description": (
            "Evaluate a video reference using a video-capable HTTP or local process "
            "backend. Returns INTELLIGENCE_UNAVAILABLE honestly when offline or "
            "credentials/CLI are absent."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "media_ref": {
                    "type": "string",
                    "description": "Video URL or local media reference.",
                },
                "prompt": {
                    "type": "string",
                    "description": "Evaluation prompt for the video judge.",
                },
                "backend_kind": {
                    "type": "string",
                    "enum": ["http", "process"],
                    "default": "http",
                },
                "backend_name": {
                    "type": "string",
                    "default": "openrouter_video",
                },
                "model": {
                    "type": "string",
                    "default": "google/gemini-2.5-flash",
                },
                "endpoint": {
                    "type": "string",
                    "default": "https://openrouter.ai/api/v1/chat/completions",
                },
                "api_key_env": {
                    "type": "string",
                    "default": "OPENROUTER_API_KEY",
                },
                "argv": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Command argv list for backend_kind='process'.",
                },
                "offline": {"type": "boolean", "default": False},
            },
            "required": ["media_ref", "prompt"],
        },
    },
    {
        "name": "depot_distill",
        "description": (
            "Mine repeated successful execution motifs from TraceEventV1 dicts and "
            "compile the top motif into a declarative smartscript.v2.1 manifest with "
            "fail-closed security gates."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "traces": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of TraceEventV1-compatible event dictionaries.",
                },
                "min_occurrences": {
                    "type": "integer",
                    "default": 3,
                },
                "min_sessions": {
                    "type": "integer",
                    "default": 2,
                },
                "min_ngram": {
                    "type": "integer",
                    "default": 2,
                },
                "max_ngram": {
                    "type": "integer",
                    "default": 6,
                },
                "pack_id": {
                    "type": "string",
                    "default": "distilled/motif",
                },
                "name": {
                    "type": "string",
                    "description": "Optional display label for the distilled workflow.",
                },
            },
            "required": ["traces"],
        },
    },
    {
        "name": "depot_visualize",
        "description": (
            "Render a SmartScript pack URI or inline manifest dict as an ASCII tree, "
            "Mermaid flowchart, or self-contained HTML dashboard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {
                    "type": "string",
                    "description": "SmartScript pack URI (depot://...).",
                },
                "manifest": {
                    "type": "object",
                    "description": "Inline SmartScript manifest dictionary.",
                },
                "format": {
                    "type": "string",
                    "enum": ["ascii", "mermaid", "html"],
                    "default": "ascii",
                },
                "receipts": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional execution receipts for html report telemetry.",
                },
            },
        },
    },
    {
        "name": "depot_doctor",
        "description": (
            "Inspect SmartScript Depot provider, ability, and pack-directory health "
            "without ever exposing secret values."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "live": {
                    "type": "boolean",
                    "default": False,
                    "description": "Probe configured HTTP endpoints for reachability.",
                },
            },
        },
    },
)


def _require_str_arg(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Tool argument '{key}' must be a non-empty string")
    return value


def _require_str_list(value: Any, name: str, *, default: list[str] | None = None) -> list[str]:
    if value is None:
        if default is not None:
            return list(default)
        raise ValueError(f"Tool argument '{name}' must be a list of strings")
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Tool argument '{name}' must be a list of strings")
    return [item for item in value if item.strip()]


class McpServer:
    """Pure-stdlib MCP JSON-RPC 2.0 dispatcher over SmartScript Depot."""

    def __init__(self, pack_registry: PackRegistry | None = None) -> None:
        self.registry = (
            pack_registry if pack_registry is not None else build_default_registry()
        )
        self._tool_handlers = {
            "depot_do": self._tool_depot_do,
            "depot_explain": self._tool_depot_explain,
            "depot_context_descend": self._tool_depot_context_descend,
            "depot_still_gate": self._tool_depot_still_gate,
            "depot_video_judge": self._tool_depot_video_judge,
            "depot_distill": self._tool_depot_distill,
            "depot_visualize": self._tool_depot_visualize,
            "depot_doctor": self._tool_depot_doctor,
        }

    def handle_request(self, request: Any) -> dict[str, Any] | None:
        """Handle a single decoded JSON-RPC 2.0 message.

        Returns ``None`` for notifications (requests omitting ``id`` or
        ``notifications/initialized``).
        """
        if not isinstance(request, dict) or request.get("jsonrpc") != JSONRPC_VERSION:
            req_id = request.get("id") if isinstance(request, dict) else None
            return _error_response(req_id, INVALID_REQUEST, "Invalid JSON-RPC 2.0 request")

        method = request.get("method")
        if not isinstance(method, str) or not method:
            if "id" not in request:
                return None
            return _error_response(request.get("id"), INVALID_REQUEST, "Missing method")

        is_notification = ("id" not in request) or (method == "notifications/initialized")
        req_id = request.get("id")

        params = request.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return (
                None
                if is_notification
                else _error_response(req_id, INVALID_PARAMS, "params must be a JSON object")
            )

        if method == "notifications/initialized":
            return None

        try:
            result = self._dispatch(method, params)
        except AirlockViolationError:
            return (
                None
                if is_notification
                else _error_response(req_id, INTERNAL_ERROR, AIRLOCK_BLOCK_MESSAGE)
            )
        except KeyError as exc:
            return (
                None
                if is_notification
                else _error_response(req_id, METHOD_NOT_FOUND, _safe_error_text(exc))
            )
        except (ValueError, PackNotFoundError, FileNotFoundError) as exc:
            return (
                None
                if is_notification
                else _error_response(req_id, INVALID_PARAMS, _safe_error_text(exc))
            )
        except Exception as exc:  # noqa: BLE001
            return (
                None
                if is_notification
                else _error_response(req_id, INTERNAL_ERROR, _safe_error_text(exc))
            )

        if is_notification:
            return None
        return _result_response(req_id, result)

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

        raise KeyError(f"Method not found: {method}")

    def _handle_tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("tools/call requires non-empty string param 'name'")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ValueError("tools/call param 'arguments' must be a JSON object")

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
            raise ValueError("resources/read requires non-empty string param 'uri'")
        path = self.registry.resolve_uri(uri)
        raw_text = path.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in pack resource '{uri}': {exc}") from exc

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
        intent = _require_str_arg(args, "intent")
        context = args.get("context")
        if context is not None and not isinstance(context, dict):
            raise ValueError("Tool argument 'context' must be an object")
        read_only_leaf = bool(args.get("read_only_leaf", False))
        return depot_do_fn(intent, context=context, read_only_leaf=read_only_leaf)

    def _tool_depot_explain(self, args: dict[str, Any]) -> dict[str, Any]:
        uri = _require_str_arg(args, "uri")
        tree = explain_pack(uri, registry=self.registry)
        return {"uri": uri, "explanation": tree}

    def _tool_depot_context_descend(self, args: dict[str, Any]) -> dict[str, Any]:
        decision = _require_str_arg(args, "decision")
        fields = _require_str_list(args.get("fields"), "fields")
        if not fields:
            raise ValueError("Tool argument 'fields' must contain at least one field")

        mode = str(args.get("mode", "local_only")).strip()
        if mode not in ("local_only", "cloud_ok", "forbidden"):
            raise ValueError("mode must be one of 'local_only', 'cloud_ok', 'forbidden'")

        allowed_scopes_list = _require_str_list(
            args.get("allowed_scopes"),
            "allowed_scopes",
            default=["general"],
        )
        scopes_list = _require_str_list(
            args.get("scopes"),
            "scopes",
            default=allowed_scopes_list,
        )
        may_influence_list = _require_str_list(
            args.get("may_influence"),
            "may_influence",
            default=["response_style"],
        )

        slot = str(args.get("slot") or "mcp_context")
        purpose = str(args.get("purpose") or "mcp context retrieval")
        app_id = str(args.get("app_id") or "mcp")
        person_id = str(args.get("person_id") or "default")

        budget = ContextBudget(
            max_nodes=int(args.get("max_nodes", 16)),
            max_depth=int(args.get("max_depth", 3)),
            max_model_calls=0 if mode != "cloud_ok" else 4,
            max_tokens=int(args.get("max_tokens", 2048)),
            deadline_ms=int(args.get("deadline_ms", 2000)),
        )

        if mode == "forbidden":
            need_mode = "forbidden"
            processing = "local_only"
            allowed_processing = frozenset({"local_only"})
            taste_store: ObsidianVaultStore | None = None
        else:
            need_mode = "optional"
            if mode == "cloud_ok":
                processing = "approved_destinations"
                allowed_processing = frozenset({"local_only", "approved_destinations"})
            else:
                processing = "local_only"
                allowed_processing = frozenset({"local_only"})

            vault_dir = args.get("vault_dir") or args.get("root")
            if isinstance(vault_dir, str) and vault_dir.strip():
                taste_store = ObsidianVaultStore(Path(vault_dir), namespace="taste")
                if taste_store.is_available():
                    taste_store.refresh()
            else:
                taste_store = None

        need = ContextNeed(
            slot=slot,
            mode=need_mode,
            purpose=purpose,
            decision=decision,
            scopes=tuple(scopes_list),
            fields=tuple(fields),
            may_influence=tuple(may_influence_list),
            processing=processing,
            budget=budget,
        )
        grant = ContextGrant(
            app_id=app_id,
            person_id=person_id,
            allowed_scopes=frozenset(allowed_scopes_list),
            allowed_fields=frozenset(fields),
            allowed_influences=frozenset(may_influence_list),
            allowed_processing=allowed_processing,
            max_budget=budget,
        )

        engine = ContextDescendEngine(taste_store=taste_store)
        result = engine.resolve_with_receipt(need, grant)
        return {
            "slice": result.slice.to_dict(),
            "receipt": asdict(result.receipt),
        }

    def _tool_depot_still_gate(self, args: dict[str, Any]) -> dict[str, Any]:
        image_b64 = _require_str_arg(args, "image_base64")
        try:
            image_bytes = base64.b64decode(image_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 image payload: {exc}") from exc

        raw_questions = args.get("questions")
        if not isinstance(raw_questions, list) or not raw_questions:
            raise ValueError("Tool argument 'questions' must be a non-empty list")

        questions: list[StillQuestion] = []
        for q in raw_questions:
            if not isinstance(q, dict):
                raise ValueError("Each question must be an object")
            questions.append(
                StillQuestion(
                    id=str(q["id"]),
                    primitive=str(q["primitive"]),  # type: ignore[arg-type]
                    instruction=str(q["instruction"]),
                    options=q.get("options"),
                    rubric=q.get("rubric"),
                )
            )

        try:
            result = evaluate_still_gate(
                image_bytes,
                questions,
                mime_type=args.get("mime_type"),
                context=args.get("context"),
                offline=bool(args.get("offline", False)),
                model=str(args.get("model", "jev-1.16.0")),
                api_key_env=str(args.get("api_key_env", "JEV_API_KEY")),
            )
        except StillImageValidationError as exc:
            raise ValueError(str(exc)) from exc

        return _json_safe(result)

    def _tool_depot_video_judge(self, args: dict[str, Any]) -> dict[str, Any]:
        media_ref = _require_str_arg(args, "media_ref")
        prompt = _require_str_arg(args, "prompt")
        backend_kind = str(args.get("backend_kind", "http"))
        backend_name = str(args.get("backend_name", "openrouter_video"))
        model = str(args.get("model", "google/gemini-2.5-flash"))
        endpoint = args.get("endpoint")
        if backend_kind == "http" and not endpoint:
            endpoint = "https://openrouter.ai/api/v1/chat/completions"
        api_key_env = args.get("api_key_env", "OPENROUTER_API_KEY") if backend_kind == "http" else None
        argv = args.get("argv") if backend_kind == "process" else None

        try:
            backend = VideoBackendDescriptor(
                kind=backend_kind,  # type: ignore[arg-type]
                name=backend_name,
                model=model,
                endpoint=endpoint,
                api_key_env=api_key_env,
                argv=argv,
            )
            result = evaluate_video_judge(
                backend,
                media_ref,
                prompt,
                offline=bool(args.get("offline", False)),
            )
        except (ModalityMismatchError, VideoBackendConfigError) as exc:
            raise ValueError(str(exc)) from exc

        return _json_safe(result)

    def _tool_depot_distill(self, args: dict[str, Any]) -> dict[str, Any]:
        traces = args.get("traces")
        if not isinstance(traces, list):
            raise ValueError("Tool argument 'traces' must be a list of trace event dicts")

        min_occurrences = int(args.get("min_occurrences", 3))
        min_sessions = int(args.get("min_sessions", 2))
        min_ngram = int(args.get("min_ngram", 2))
        max_ngram = int(args.get("max_ngram", 6))
        pack_id = str(args.get("pack_id", "distilled/motif"))
        name = args.get("name")

        motifs = mine_repeated_motifs(
            traces,
            min_occurrences=min_occurrences,
            min_sessions=min_sessions,
            min_ngram=min_ngram,
            max_ngram=max_ngram,
        )
        compiled = None
        manifest = None
        if motifs:
            compiled_obj = compile_motif_to_manifest(motifs[0], pack_id=pack_id)
            compiled = compiled_obj.to_dict()
            manifest = compiled_obj.manifest

        response: dict[str, Any] = {
            "pack_id": pack_id,
            "motif_count": len(motifs),
            "motifs": [m.to_dict() for m in motifs],
            "compiled": compiled,
            "manifest": manifest,
        }
        if isinstance(name, str) and name.strip():
            response["name"] = name.strip()
        return response

    def _tool_depot_visualize(self, args: dict[str, Any]) -> dict[str, Any]:
        uri = args.get("uri")
        manifest = args.get("manifest")
        fmt = str(args.get("format", "ascii")).strip().lower()
        if fmt not in ("ascii", "mermaid", "html"):
            raise ValueError("format must be one of 'ascii', 'mermaid', 'html'")

        if isinstance(uri, str) and uri.strip():
            path = self.registry.resolve_uri(uri.strip())
            source: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        elif isinstance(manifest, dict):
            source = manifest
        else:
            raise ValueError("depot_visualize requires either 'uri' or 'manifest'")

        if fmt == "ascii":
            rendered = render_ascii_tree(source)
        elif fmt == "mermaid":
            rendered = render_mermaid(source)
        else:
            rendered = render_html_report(source, receipts=args.get("receipts"))

        return {"format": fmt, "output": rendered}

    def _tool_depot_doctor(self, args: dict[str, Any]) -> dict[str, Any]:
        live = bool(args.get("live", False))
        return run_doctor(live=live)


# --- Dual-Framing Stdio Transport Helpers ---


def _is_binary_stream(stream: Any) -> bool:
    return isinstance(stream, (io.RawIOBase, io.BufferedIOBase))


def _resolve_stdio_streams(stdin: Any, stdout: Any) -> tuple[Any, Any, bool]:
    if stdin is None:
        in_stream = getattr(sys.stdin, "buffer", sys.stdin)
    else:
        in_stream = stdin

    if stdout is None:
        out_stream = getattr(sys.stdout, "buffer", sys.stdout)
    else:
        out_stream = stdout

    is_binary = _is_binary_stream(in_stream)
    return in_stream, out_stream, is_binary


def _read_exact_bytes(stream: Any, length: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_exact_utf8_chars(stream: Any, byte_length: int) -> str | None:
    collected: list[str] = []
    byte_count = 0
    while byte_count < byte_length:
        chunk = stream.read(1)
        if not chunk:
            return None
        collected.append(chunk)
        byte_count += len(chunk.encode("utf-8"))
    return "".join(collected)


def _read_message_binary(in_stream: Any) -> tuple[str, str | None, str | None]:
    """Read one framed message from a binary stream.

    Returns ``(framing, payload_text, error_message)``.
    ``framing == "eof"`` signals clean EOF.
    """
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return "eof", None, None
        stripped = raw_line.strip()
        if not stripped:
            continue

        lowered = stripped.lower()
        if lowered.startswith(b"content-length:") or lowered.startswith(b"content-type:"):
            content_length: int | None = None
            current_line = stripped
            while True:
                curr_lower = current_line.lower()
                if curr_lower.startswith(b"content-length:"):
                    val_bytes = current_line.split(b":", 1)[1].strip()
                    try:
                        content_length = int(val_bytes)
                    except ValueError:
                        return "content-length", None, "Invalid Content-Length header"
                next_line = in_stream.readline()
                if not next_line:
                    return "eof", None, None
                next_stripped = next_line.strip()
                if not next_stripped:
                    break
                current_line = next_stripped

            if content_length is None or content_length < 0:
                return "content-length", None, "Missing or negative Content-Length header"
            body_bytes = _read_exact_bytes(in_stream, content_length)
            if body_bytes is None:
                return "eof", None, None
            try:
                return "content-length", body_bytes.decode("utf-8"), None
            except UnicodeDecodeError:
                return "content-length", None, "Invalid UTF-8 in framed payload"

        try:
            return "newline", stripped.decode("utf-8"), None
        except UnicodeDecodeError:
            return "newline", None, "Invalid UTF-8 in JSON-RPC line"


def _read_message_text(in_stream: Any) -> tuple[str, str | None, str | None]:
    """Read one framed message from a text stream."""
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return "eof", None, None
        stripped = raw_line.strip()
        if not stripped:
            continue

        lowered = stripped.lower()
        if lowered.startswith("content-length:") or lowered.startswith("content-type:"):
            content_length: int | None = None
            current_line = stripped
            while True:
                curr_lower = current_line.lower()
                if curr_lower.startswith("content-length:"):
                    val_str = current_line.split(":", 1)[1].strip()
                    try:
                        content_length = int(val_str)
                    except ValueError:
                        return "content-length", None, "Invalid Content-Length header"
                next_line = in_stream.readline()
                if not next_line:
                    return "eof", None, None
                next_stripped = next_line.strip()
                if not next_stripped:
                    break
                current_line = next_stripped

            if content_length is None or content_length < 0:
                return "content-length", None, "Missing or negative Content-Length header"
            body_text = _read_exact_utf8_chars(in_stream, content_length)
            if body_text is None:
                return "eof", None, None
            return "content-length", body_text, None

        return "newline", stripped, None


def _write_message(out_stream: Any, response: dict[str, Any], framing: str) -> None:
    serialized = json.dumps(response, ensure_ascii=False)
    is_out_binary = _is_binary_stream(out_stream)

    if framing == "content-length":
        body_bytes = serialized.encode("utf-8")
        if is_out_binary:
            header = f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
            out_stream.write(header + body_bytes)
        else:
            out_stream.write(f"Content-Length: {len(body_bytes)}\r\n\r\n{serialized}")
    else:
        if is_out_binary:
            out_stream.write((serialized + "\n").encode("utf-8"))
        else:
            out_stream.write(serialized + "\n")

    out_stream.flush()


def run_stdio_server(
    stdin: Any = None,
    stdout: Any = None,
    *,
    pack_registry: PackRegistry | None = None,
) -> int:
    """Run the SmartScript Depot MCP stdio server until clean EOF.

    Auto-detects both newline-delimited JSON-RPC and LSP/MCP ``Content-Length``
    framing per incoming request and replies using the matching framing.
    """
    server = McpServer(pack_registry=pack_registry)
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


__all__ = [
    "AIRLOCK_BLOCK_MESSAGE",
    "DEFAULT_PROTOCOL_VERSION",
    "McpServer",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
    "build_default_registry",
    "run_stdio_server",
]


if __name__ == "__main__":
    raise SystemExit(run_stdio_server())
