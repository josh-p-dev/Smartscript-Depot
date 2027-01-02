"""Pure-stdlib MCP (Model Context Protocol) stdio server for SmartScript Depot.

Supports dual stdio transport framing (newline-delimited JSON-RPC 2.0 and
LSP/MCP ``Content-Length`` headers), fail-closed secret/path airlock scrubbing,
6 universal SmartScript tools, and ``depot://`` pack resources.

Zero third-party MCP SDK or external runtime dependencies.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import io
import json
import sys
import tempfile
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from smartscript_depot import __version__
from smartscript_depot import do as depot_do_fn
from smartscript_depot.config.loader import run_doctor
from smartscript_depot.config.secrets import (
    ConfigSecretLeakError,
    validate_no_secret_leaks,
)
from smartscript_depot.constitution.kernel import (
    AirlockScrubber,
    AirlockViolationError,
)
from smartscript_depot.core.registry import (
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
)
from smartscript_depot.explain import explain_pack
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
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-11-25",
    "2026-07-28",
)

AIRLOCK_BLOCK_MESSAGE = (
    "AIRLOCK_VIOLATION: output blocked by fail-closed secret airlock"
)

_AIRLOCK_SCRUBBER = AirlockScrubber()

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


def _has_non_path_airlock_violation(value: Any) -> bool:
    return any(
        not marker.startswith("path:")
        for marker in _AIRLOCK_SCRUBBER.find_violations(value)
    )


def _sanitize_paths(text: str) -> str:
    """Replace local home and temp directory prefixes with neutral markers."""
    sanitized = text
    replacements: list[tuple[str, str]] = []

    with contextlib.suppress(Exception):
        home_path = Path.home()
        home_native = str(home_path)
        home_posix = home_path.as_posix()
        replacements.append((home_native.replace("\\", "\\\\"), "~"))
        replacements.append((home_native, "~"))
        replacements.append((home_posix, "~"))

    with contextlib.suppress(Exception):
        tmp_path = Path(tempfile.gettempdir())
        tmp_native = str(tmp_path)
        tmp_posix = tmp_path.as_posix()
        replacements.append((tmp_native.replace("\\", "\\\\"), "<tmp>"))
        replacements.append((tmp_native, "<tmp>"))
        replacements.append((tmp_posix, "<tmp>"))

    for raw_prefix, replacement in replacements:
        if raw_prefix:
            sanitized = sanitized.replace(raw_prefix, replacement)

    return _AIRLOCK_SCRUBBER.scrub_text(sanitized)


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

    Blocks secrets fail-closed before neutralizing benign home/temp paths via
    ``AirlockScrubber`` and asserting cleanliness with ``AirlockScrubber.assert_clean``.
    """
    safe_payload = _json_safe(payload)
    block_msg = "output blocked by fail-closed secret airlock"

    try:
        validate_no_secret_leaks(safe_payload)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError(block_msg) from exc

    if _has_non_path_airlock_violation(safe_payload):
        raise AirlockViolationError(block_msg)

    sanitized_payload = _sanitize_value(safe_payload)
    serialized = json.dumps(sanitized_payload, ensure_ascii=False, sort_keys=True)

    try:
        validate_no_secret_leaks(serialized)
    except ConfigSecretLeakError as exc:
        raise AirlockViolationError(block_msg) from exc

    try:
        _AIRLOCK_SCRUBBER.assert_clean(serialized)
    except AirlockViolationError as exc:
        raise AirlockViolationError(block_msg) from exc

    return serialized


def _safe_error_text(exc: Exception) -> str:
    """Return a sanitized error string that never leaks secrets or host paths."""
    if isinstance(exc, (AirlockViolationError, ConfigSecretLeakError)):
        return AIRLOCK_BLOCK_MESSAGE
    raw = f"{type(exc).__name__}: {exc}"
    try:
        validate_no_secret_leaks(raw)
    except ConfigSecretLeakError:
        return AIRLOCK_BLOCK_MESSAGE
    if _has_non_path_airlock_violation(raw):
        return AIRLOCK_BLOCK_MESSAGE
    sanitized = _sanitize_paths(raw)
    try:
        validate_no_secret_leaks(sanitized)
        _AIRLOCK_SCRUBBER.assert_clean(sanitized)
    except (AirlockViolationError, ConfigSecretLeakError):
        return AIRLOCK_BLOCK_MESSAGE
    return sanitized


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
                "target": {
                    "type": "string",
                    "description": "Alias for uri.",
                },
            },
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
                "image_path": {
                    "type": "string",
                    "description": "Alias for image_base64: path to a local PNG or JPEG image file.",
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
                "question": {
                    "description": "Alias for a single question (string instruction or question object).",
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
                "video_path": {
                    "type": "string",
                    "description": "Alias for media_ref.",
                },
                "prompt": {
                    "type": "string",
                    "description": "Evaluation prompt for the video judge.",
                },
                "question": {
                    "type": "string",
                    "description": "Alias for prompt.",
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
                "verbose": {
                    "type": "boolean",
                    "description": "Alias for live.",
                },
            },
        },
    },
    {
        "name": "depot_verify",
        "description": (
            "Run static effect-row, taint, and bounds verification over a SmartScript "
            "pack URI or inline manifest and return a signed StaticVerificationReport."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {
                    "type": "string",
                    "description": "SmartScript pack URI (depot://...).",
                },
                "target": {
                    "type": "string",
                    "description": "Alias for uri.",
                },
                "manifest": {
                    "type": "object",
                    "description": "Inline SmartScript manifest dictionary.",
                },
                "allowed_effects": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlist of permitted effect tags.",
                },
                "max_cost_usd": {
                    "type": "number",
                    "description": "Optional maximum allowed cost bound in USD.",
                },
                "max_depth": {
                    "type": "integer",
                    "default": 32,
                    "description": "Maximum expression nesting depth.",
                },
            },
        },
    },
    {
        "name": "depot_verify_attestation",
        "description": (
            "Verify an offline bundle attestation (and optional manifest binding "
            "or HMAC signature) without making any network calls."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "attestation": {
                    "type": "object",
                    "description": "Inline bundle attestation JSON object.",
                },
                "attestation_path": {
                    "type": "string",
                    "description": "Path to a bundle attestation JSON file.",
                },
                "manifest": {
                    "type": "object",
                    "description": "Optional inline manifest JSON object to verify against.",
                },
                "manifest_path": {
                    "type": "string",
                    "description": "Optional path to a manifest JSON file to verify against.",
                },
                "hmac_key": {
                    "type": "string",
                    "description": "Optional HMAC signing key (never echoed in output).",
                },
                "require_signature": {
                    "type": "boolean",
                    "default": False,
                    "description": "Fail closed if the attestation lacks a valid signature.",
                },
                "now_utc": {
                    "type": "string",
                    "description": "Optional ISO-8601 UTC timestamp override.",
                },
            },
        },
    },
)


def _require_str_arg(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        msg = f"Tool argument '{key}' must be a non-empty string"
        raise ValueError(msg)
    return value


def _require_first_str_arg(args: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    joined = "' or '".join(keys)
    msg = f"Tool argument '{joined}' must be a non-empty string"
    raise ValueError(msg)


def _require_str_list(value: Any, name: str, *, default: list[str] | None = None) -> list[str]:
    if value is None:
        if default is not None:
            return list(default)
        msg = f"Tool argument '{name}' must be a list of strings"
        raise ValueError(msg)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        msg = f"Tool argument '{name}' must be a list of strings"
        raise ValueError(msg)
    return [item for item in value if item.strip()]


def _normalize_still_questions(args: dict[str, Any]) -> list[StillQuestion]:
    raw_questions = args.get("questions")
    if raw_questions is None and "question" in args:
        single = args["question"]
        if isinstance(single, str) and single.strip():
            raw_questions = [
                {"id": "q1", "primitive": "noul", "instruction": single.strip()}
            ]
        elif isinstance(single, dict):
            raw_questions = [single]
        else:
            msg = "Tool argument 'question' must be a string or object"
            raise TypeError(msg)

    if not isinstance(raw_questions, list) or not raw_questions:
        msg = "Tool argument 'questions' must be a non-empty list"
        raise ValueError(msg)

    questions: list[StillQuestion] = []
    for idx, q in enumerate(raw_questions, start=1):
        if isinstance(q, str) and q.strip():
            questions.append(
                StillQuestion(id=f"q{idx}", primitive="noul", instruction=q.strip())
            )
            continue
        if not isinstance(q, dict):
            msg = "Each question must be an object"
            raise TypeError(msg)
        questions.append(
            StillQuestion(
                id=str(q.get("id", f"q{idx}")),
                primitive=str(q.get("primitive", "noul")),  # type: ignore[arg-type]
                instruction=str(q["instruction"]),
                options=q.get("options"),
                rubric=q.get("rubric"),
            )
        )
    return questions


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
        intent = _require_str_arg(args, "intent")
        context = args.get("context")
        if context is not None and not isinstance(context, dict):
            msg = "Tool argument 'context' must be an object"
            raise ValueError(msg)
        read_only_leaf = bool(args.get("read_only_leaf", False))
        return depot_do_fn(intent, context=context, read_only_leaf=read_only_leaf)

    def _resolve_manifest_arg(
        self,
        args: dict[str, Any],
        *,
        tool_name: str,
    ) -> dict[str, Any]:
        uri = args.get("uri") or args.get("target")
        manifest = args.get("manifest")
        if isinstance(uri, str) and uri.strip():
            uri_str = uri.strip()
            if self.pqc_strict:
                return self.registry.load_manifest(
                    uri_str,
                    resolve_inheritance=True,
                    pqc_strict=True,
                ).to_dict()
            if uri_str.startswith("depot://"):
                return self.registry.load_manifest(uri_str, resolve_inheritance=True).to_dict()
            path = self.registry.resolve_uri(uri_str)
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(parsed, dict):
                msg = f"Pack '{uri_str}' did not resolve to a JSON object"
                raise TypeError(msg)
            return parsed
        if isinstance(manifest, dict):
            if self.pqc_strict:
                msg = "PQC_UNSIGNED_PACK: inline manifest rejected under pqc_strict=True"
                raise PackTrustError(msg)
            return manifest
        msg = f"{tool_name} requires 'uri', 'target', or 'manifest'"
        raise ValueError(msg)

    def _tool_depot_explain(self, args: dict[str, Any]) -> dict[str, Any]:
        uri = _require_first_str_arg(args, ("uri", "target"))
        if self.pqc_strict:
            self.registry.load_manifest(uri, resolve_inheritance=True, pqc_strict=True)
        tree = explain_pack(uri, registry=self.registry)
        return {"uri": uri, "explanation": tree}

    def _tool_depot_still_gate(self, args: dict[str, Any]) -> dict[str, Any]:
        image_b64 = args.get("image_base64")
        image_path = args.get("image_path")
        if isinstance(image_b64, str) and image_b64.strip():
            try:
                image_bytes = base64.b64decode(image_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                msg = f"Invalid base64 image payload: {exc}"
                raise ValueError(msg) from exc
        elif isinstance(image_path, str) and image_path.strip():
            image_bytes = Path(image_path.strip()).read_bytes()
        else:
            msg = "Tool argument 'image_base64' or 'image_path' must be a non-empty string"
            raise ValueError(msg)

        questions = _normalize_still_questions(args)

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
        media_ref = _require_first_str_arg(args, ("media_ref", "video_path"))
        prompt = _require_first_str_arg(args, ("prompt", "question"))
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

    def _tool_depot_doctor(self, args: dict[str, Any]) -> dict[str, Any]:
        live = bool(args.get("live", args.get("verbose", False)))
        return run_doctor(live=live)

    def _tool_depot_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.verification import (
            VerificationPolicy,
            verify_manifest_static,
        )

        def _loader(uri: str) -> Any:
            return self.registry.load_manifest(
                uri,
                resolve_inheritance=True,
                pqc_strict=self.pqc_strict,
            )

        try:
            source = self._resolve_manifest_arg(args, tool_name="depot_verify")
            raw_effects = args.get("allowed_effects")
            allowed_effects = (
                tuple(_require_str_list(raw_effects, "allowed_effects"))
                if raw_effects is not None
                else None
            )
            raw_cost = args.get("max_cost_usd")
            max_cost_usd = float(raw_cost) if raw_cost is not None else None
            max_depth = int(args.get("max_depth", 32))

            policy = VerificationPolicy(
                allowed_effects=allowed_effects,
                max_cost_usd=max_cost_usd,
                max_depth=max_depth,
                allow_insecure_default_key=True,
            )
            report = verify_manifest_static(
                source,
                policy=policy,
                manifest_loader=_loader,
            )
        except (AirlockViolationError, ConfigSecretLeakError, PackTrustError):
            raise
        except (ValueError, TypeError, OSError) as exc:
            return {"ok": False, "error": _safe_error_text(exc)}
        return report.to_dict()

    def _tool_depot_verify_attestation(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.feed.attestation import verify_bundle_attestation

        raw_attestation = args.get("attestation")
        attestation_path = args.get("attestation_path")
        if isinstance(raw_attestation, dict):
            attestation: dict[str, Any] = raw_attestation
        elif isinstance(attestation_path, str) and attestation_path.strip():
            loaded_att = json.loads(Path(attestation_path.strip()).read_text(encoding="utf-8-sig"))
            if not isinstance(loaded_att, dict):
                msg = "Attestation file must contain a JSON object"
                raise TypeError(msg)
            attestation = loaded_att
        else:
            msg = "Tool argument 'attestation' (object) or 'attestation_path' (non-empty string) is required"
            raise ValueError(msg)

        manifest: dict[str, Any] | None = None
        raw_manifest = args.get("manifest")
        manifest_path = args.get("manifest_path")
        if isinstance(raw_manifest, dict):
            manifest = raw_manifest
        elif isinstance(manifest_path, str) and manifest_path.strip():
            loaded_manifest = json.loads(Path(manifest_path.strip()).read_text(encoding="utf-8-sig"))
            if not isinstance(loaded_manifest, dict):
                msg = "Manifest file must contain a JSON object"
                raise TypeError(msg)
            manifest = loaded_manifest

        hmac_key = args.get("hmac_key")
        require_signature = bool(args.get("require_signature", False)) or self.pqc_strict
        now_utc = args.get("now_utc")

        report = verify_bundle_attestation(
            attestation,
            manifest=manifest,
            hmac_key=hmac_key,
            require_signature=require_signature,
            now_utc=now_utc,
        )
        return report.to_dict()


# --- Dual-Framing Stdio Transport Helpers ---


def _is_binary_stream(stream: Any) -> bool:
    return isinstance(stream, (io.RawIOBase, io.BufferedIOBase))


def _resolve_stdio_streams(stdin: Any, stdout: Any) -> tuple[Any, Any, bool]:
    in_stream = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out_stream = getattr(sys.stdout, "buffer", sys.stdout) if stdout is None else stdout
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


def _read_content_length_binary(
    in_stream: Any,
    first_line: bytes,
) -> tuple[str, str | None, str | None]:
    content_length: int | None = None
    current_line = first_line
    while True:
        if current_line.lower().startswith(b"content-length:"):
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
        if stripped.lower().startswith((b"content-length:", b"content-type:")):
            return _read_content_length_binary(in_stream, stripped)
        try:
            return "newline", stripped.decode("utf-8"), None
        except UnicodeDecodeError:
            return "newline", None, "Invalid UTF-8 in JSON-RPC line"


def _read_content_length_text(
    in_stream: Any,
    first_line: str,
) -> tuple[str, str | None, str | None]:
    content_length: int | None = None
    current_line = first_line
    while True:
        if current_line.lower().startswith("content-length:"):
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


def _read_message_text(in_stream: Any) -> tuple[str, str | None, str | None]:
    """Read one framed message from a text stream."""
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return "eof", None, None
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(("content-length:", "content-type:")):
            return _read_content_length_text(in_stream, stripped)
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
    elif is_out_binary:
        out_stream.write((serialized + "\n").encode("utf-8"))
    else:
        out_stream.write(serialized + "\n")

    out_stream.flush()


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="smartscript_depot.bridge.mcp_server",
        description="SmartScript Depot pure-stdlib MCP stdio server.",
    )
    parser.add_argument(
        "--pqc-strict",
        action="store_true",
        default=False,
        help="Fail closed unless packs pass FIPS 205 SLH-DSA verification and entry-point airlock.",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing trusted *.pk.json FIPS 205 SLH-DSA public keys.",
    )
    return parser.parse_args(argv)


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
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
    "McpServer",
    "build_default_registry",
    "main",
    "run_stdio_server",
]


if __name__ == "__main__":
    raise SystemExit(main())
