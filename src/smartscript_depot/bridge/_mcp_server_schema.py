"""MCP JSON-RPC 2.0 protocol constants, tool definitions, and arg validators."""

from __future__ import annotations

from typing import Any

from smartscript_depot.multimodal.still_gate import StillQuestion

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


def _require_str_list(
    value: Any,
    name: str,
    *,
    default: list[str] | None = None,
) -> list[str]:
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
