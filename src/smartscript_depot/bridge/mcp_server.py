"""Pure-stdlib MCP (Model Context Protocol) stdio server for SmartScript Depot.

Supports dual stdio transport framing (newline-delimited JSON-RPC 2.0 and
LSP/MCP ``Content-Length`` headers), fail-closed secret/path airlock scrubbing,
13 universal SmartScript tools, and ``depot://`` pack resources.

Zero third-party MCP SDK or external runtime dependencies.
"""

from __future__ import annotations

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
_DEFAULT_CONTEXT_FIELDS: tuple[str, ...] = ("title", "summary", "tags")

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
                "target": {
                    "type": "string",
                    "description": "Alias for uri.",
                },
            },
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
                "query": {
                    "type": "string",
                    "description": "Alias for decision.",
                },
                "fields": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Requested signal field names (defaults to ['title', 'summary', 'tags']).",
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
                "min_support": {
                    "type": "integer",
                    "description": "Alias for min_occurrences.",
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
                "expiry_days": {
                    "type": "integer",
                    "description": "Optional expiry horizon in days recorded on the response.",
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
            "Mermaid flowchart, HTML dashboard, or formatted JSON."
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
                "format": {
                    "type": "string",
                    "enum": ["ascii", "mermaid", "html", "json"],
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
        "name": "depot_optimize",
        "description": (
            "Optimize a SmartScript expression or manifest via E-Graph equality "
            "saturation with semantic equivalence verification and fail-closed rollback."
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
                "expr": {
                    "type": "object",
                    "description": "Inline SmartScript expression dictionary.",
                },
                "profile": {
                    "type": "string",
                    "default": "balanced",
                    "description": "Cost optimization profile (e.g. balanced, latency, cost).",
                },
                "test_inputs": {
                    "type": "array",
                    "description": "Optional test inputs for differential equivalence checking.",
                },
            },
        },
    },
    {
        "name": "depot_replay",
        "description": (
            "Fork and counterfactually replay a recorded Merkle ledger run from a "
            "chosen step index, reusing verified prefix nodes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": "string",
                    "description": "Recorded run identifier in the Merkle ledger.",
                },
                "ledger_path": {
                    "type": "string",
                    "description": "Path to the SQLite Merkle ledger file.",
                },
                "ledger": {
                    "type": "string",
                    "description": "Alias for ledger_path.",
                },
                "fork_step_index": {
                    "type": "integer",
                    "default": 0,
                    "description": "Zero-based step index at which to fork the run.",
                },
                "fork_step": {
                    "type": "integer",
                    "description": "Alias for fork_step_index.",
                },
                "override_input": {
                    "description": "Optional counterfactual input injected at fork_step_index.",
                },
                "override": {
                    "description": "Alias for override_input.",
                },
            },
            "required": ["run_id"],
        },
    },
    {
        "name": "depot_graph_cone",
        "description": (
            "Retrieve a bounded, scope-filtered Personalized PageRank knowledge cone "
            "from an Obsidian Markdown vault."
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
                "query": {
                    "type": "string",
                    "default": "",
                    "description": "Query string guiding lexical scoring and seed selection.",
                },
                "seed_notes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional explicit seed note identifiers.",
                },
                "allowed_scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional scope allowlist for pre-exposure filtering.",
                },
                "max_hops": {
                    "type": "integer",
                    "default": 3,
                    "description": "Maximum graph traversal hops from seed notes.",
                },
                "budget_chars": {
                    "type": "integer",
                    "default": 8000,
                    "description": "Maximum total excerpt character budget.",
                },
            },
        },
    },
    {
        "name": "depot_blame",
        "description": (
            "Diagnose a recorded Merkle ledger run with causal interventions, "
            "Shapley blame attribution, and delta debugging."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": "string",
                    "description": "Recorded run identifier in the Merkle ledger.",
                },
                "ledger_path": {
                    "type": "string",
                    "description": "Path to the SQLite Merkle ledger file.",
                },
                "ledger": {
                    "type": "string",
                    "description": "Alias for ledger_path.",
                },
                "method": {
                    "type": "string",
                    "enum": ["auto", "exact", "mc"],
                    "default": "auto",
                    "description": "Shapley attribution method.",
                },
                "minimize": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to include delta-debugging minimization.",
                },
                "exact_threshold": {
                    "type": "integer",
                    "default": 10,
                    "description": "Node-count threshold for exact Shapley enumeration.",
                },
                "n_samples": {
                    "type": "integer",
                    "default": 512,
                    "description": "Monte Carlo sample count when exact enumeration is exceeded.",
                },
            },
            "required": ["run_id"],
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


def _make_replay_step_fn(recorded_input: Any, recorded_output: Any) -> Any:
    def _step_fn(step_input: Any) -> Any:
        if step_input == recorded_input:
            return recorded_output
        return step_input

    return _step_fn


def _is_recorded_node_failed(node: Any, recorded_output: Any) -> bool:
    failure_verdicts = {"VIOLATION", "ERROR", "TIMEOUT", "REJECTED", "FAILED"}
    if isinstance(recorded_output, dict):
        if recorded_output.get("ok") is False or recorded_output.get("failed") is True:
            return True
        if str(recorded_output.get("verdict", "")).upper() in failure_verdicts:
            return True
        if recorded_output.get("error"):
            return True
    meta = getattr(node, "metadata", None)
    if isinstance(meta, dict):
        if meta.get("ok") is False or meta.get("failed") is True:
            return True
        if str(meta.get("verdict", "")).upper() in failure_verdicts:
            return True
    return False


def _make_causal_step_fn(
    node_id: str,
    *,
    recorded_failed: bool,
    recorded_output: Any,
    cost_usd: float,
    latency_ms: float,
) -> Any:
    from smartscript_depot.causal import StepOutcome

    def _fn(parent_outputs: dict[str, Any], _context: dict[str, Any]) -> Any:
        parent_failed = any(not out.ok for out in parent_outputs.values())
        failed = recorded_failed or parent_failed
        return StepOutcome(
            node_id=node_id,
            ok=not failed,
            value=recorded_output,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            verdict="ERROR" if failed else "ALIGNED",
            error="recorded failure" if recorded_failed else ("upstream failure" if parent_failed else None),
        )

    return _fn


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
            "depot_verify": self._tool_depot_verify,
            "depot_optimize": self._tool_depot_optimize,
            "depot_replay": self._tool_depot_replay,
            "depot_graph_cone": self._tool_depot_graph_cone,
            "depot_blame": self._tool_depot_blame,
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
        path = self.registry.resolve_uri(uri)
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
            path = self.registry.resolve_uri(uri.strip())
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                msg = f"Pack '{uri.strip()}' did not resolve to a JSON object"
                raise TypeError(msg)
            return parsed
        if isinstance(manifest, dict):
            return manifest
        msg = f"{tool_name} requires 'uri', 'target', or 'manifest'"
        raise ValueError(msg)

    def _tool_depot_explain(self, args: dict[str, Any]) -> dict[str, Any]:
        uri = _require_first_str_arg(args, ("uri", "target"))
        tree = explain_pack(uri, registry=self.registry)
        return {"uri": uri, "explanation": tree}

    def _tool_depot_context_descend(self, args: dict[str, Any]) -> dict[str, Any]:
        decision = _require_first_str_arg(args, ("decision", "query"))
        fields = _require_str_list(
            args.get("fields"),
            "fields",
            default=list(_DEFAULT_CONTEXT_FIELDS),
        )
        if not fields:
            msg = "Tool argument 'fields' must contain at least one field"
            raise ValueError(msg)

        mode = str(args.get("mode", "local_only")).strip()
        if mode not in ("local_only", "cloud_ok", "forbidden"):
            msg = "mode must be one of 'local_only', 'cloud_ok', 'forbidden'"
            raise ValueError(msg)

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

    def _tool_depot_distill(self, args: dict[str, Any]) -> dict[str, Any]:
        traces = args.get("traces")
        if not isinstance(traces, list):
            msg = "Tool argument 'traces' must be a list of trace event dicts"
            raise TypeError(msg)

        raw_min_occ = args.get("min_occurrences")
        if raw_min_occ is None:
            raw_min_occ = args.get("min_support", 3)
        min_occurrences = int(raw_min_occ)
        min_sessions = int(args.get("min_sessions", 2))
        min_ngram = int(args.get("min_ngram", 2))
        max_ngram = int(args.get("max_ngram", 6))
        pack_id = str(args.get("pack_id", "distilled/motif"))
        name = args.get("name")
        expiry_days = args.get("expiry_days")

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
        if expiry_days is not None:
            response["expiry_days"] = int(expiry_days)
        return response

    def _tool_depot_visualize(self, args: dict[str, Any]) -> dict[str, Any]:
        fmt = str(args.get("format", "ascii")).strip().lower()
        if fmt not in ("ascii", "mermaid", "html", "json"):
            msg = "format must be one of 'ascii', 'mermaid', 'html', 'json'"
            raise ValueError(msg)

        source = self._resolve_manifest_arg(args, tool_name="depot_visualize")

        if fmt == "ascii":
            rendered = render_ascii_tree(source)
        elif fmt == "mermaid":
            rendered = render_mermaid(source)
        elif fmt == "json":
            rendered = json.dumps(source, ensure_ascii=False, indent=2, sort_keys=True)
        else:
            rendered = render_html_report(source, receipts=args.get("receipts"))

        return {"format": fmt, "output": rendered}

    def _tool_depot_doctor(self, args: dict[str, Any]) -> dict[str, Any]:
        live = bool(args.get("live", args.get("verbose", False)))
        return run_doctor(live=live)

    def _tool_depot_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.verification import (
            VerificationPolicy,
            verify_manifest_static,
        )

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
        )
        report = verify_manifest_static(source, policy=policy)
        return report.to_dict()

    def _tool_depot_optimize(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.optimizer import optimize_expr

        raw_expr = args.get("expr")
        if isinstance(raw_expr, dict):
            expr = raw_expr
        else:
            source = self._resolve_manifest_arg(args, tool_name="depot_optimize")
            candidate = source.get("expr", source)
            if not isinstance(candidate, dict):
                msg = "Resolved manifest 'expr' must be a JSON object"
                raise TypeError(msg)
            expr = candidate

        profile = str(args.get("profile", "balanced")).strip() or "balanced"
        raw_inputs = args.get("test_inputs")
        if raw_inputs is not None and not isinstance(raw_inputs, list):
            msg = "Tool argument 'test_inputs' must be a list"
            raise TypeError(msg)

        receipt = optimize_expr(
            expr,
            profile=profile,  # type: ignore[arg-type]
            test_inputs=raw_inputs or (),
        )
        return receipt.to_dict()

    def _tool_depot_replay(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.ledger import (
            MerkleLedgerStore,
            ReplayStepSpec,
            TimeTravelReplayEngine,
        )

        run_id = _require_str_arg(args, "run_id")
        ledger_path = _require_first_str_arg(args, ("ledger_path", "ledger"))
        raw_fork = args.get("fork_step_index")
        if raw_fork is None:
            raw_fork = args.get("fork_step", 0)
        fork_step_index = int(raw_fork)

        has_override = "override_input" in args or "override" in args
        override_val = args["override_input"] if "override_input" in args else args.get("override")

        store = MerkleLedgerStore(Path(ledger_path))
        try:
            loaded = store.get_run(run_id, verify=True)
            if loaded is None:
                msg = f"Run not found: {run_id}"
                raise ValueError(msg)
            _record, original_dag, orig_inputs, orig_outputs = loaded
            hash_to_step = {node.node_hash: node.step_id for node in original_dag.nodes}

            steps: list[ReplayStepSpec] = []
            for node in original_dag.nodes:
                deps = tuple(
                    hash_to_step[ph]
                    for ph in node.parent_hashes
                    if ph in hash_to_step
                )
                steps.append(
                    ReplayStepSpec(
                        step_id=node.step_id,
                        fn=_make_replay_step_fn(
                            orig_inputs.get(node.step_index),
                            orig_outputs.get(node.step_index),
                        ),
                        op_id=node.step_id,
                        effect_row=node.effect_row,
                        idempotent=node.idempotent,
                        depends_on=deps,
                        cost_usd=float(node.cost_usd),
                        provenance=node.provenance,
                    )
                )

            engine = TimeTravelReplayEngine(store)
            if has_override:
                _cf_run, diff_receipt = engine.fork_and_replay(
                    run_id,
                    fork_step_index,
                    steps,
                    counterfactual_input=override_val,
                )
            else:
                _cf_run, diff_receipt = engine.fork_and_replay(
                    run_id,
                    fork_step_index,
                    steps,
                )
            return diff_receipt.to_dict()
        finally:
            store.close()

    def _tool_depot_graph_cone(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.context.knowledge_graph import (
            ScopeGrant,
            VaultKnowledgeGraph,
        )

        vault_dir = _require_first_str_arg(args, ("vault_dir", "root"))
        query = str(args.get("query") or "")
        raw_seeds = args.get("seed_notes")
        seed_notes = (
            _require_str_list(raw_seeds, "seed_notes")
            if raw_seeds is not None
            else None
        )
        raw_scopes = args.get("allowed_scopes")
        scope_grant = (
            ScopeGrant(allowed_scopes=frozenset(_require_str_list(raw_scopes, "allowed_scopes")))
            if raw_scopes is not None
            else None
        )
        max_hops = int(args.get("max_hops", 3))
        budget_chars = int(args.get("budget_chars", 8000))

        graph = VaultKnowledgeGraph(Path(vault_dir), scope_grant=scope_grant)
        receipt = graph.cone_retrieve(
            query,
            seed_notes=seed_notes,
            max_hops=max_hops,
            budget_chars=budget_chars,
        )
        return receipt.to_dict()

    def _tool_depot_blame(self, args: dict[str, Any]) -> dict[str, Any]:
        from smartscript_depot.causal import (
            CausalDag,
            CausalStepNode,
            StepOutcome,
            diagnose_dag_failure,
        )
        from smartscript_depot.ledger import MerkleLedgerStore

        run_id = _require_str_arg(args, "run_id")
        ledger_path = _require_first_str_arg(args, ("ledger_path", "ledger"))
        method = str(args.get("method", "auto")).strip().lower()
        if method not in ("auto", "exact", "mc"):
            msg = "method must be one of 'auto', 'exact', 'mc'"
            raise ValueError(msg)
        minimize = bool(args.get("minimize", True))
        exact_threshold = int(args.get("exact_threshold", 10))
        n_samples = int(args.get("n_samples", 512))

        store = MerkleLedgerStore(Path(ledger_path))
        try:
            loaded = store.get_run(run_id, verify=True)
            if loaded is None:
                msg = f"Run not found: {run_id}"
                raise ValueError(msg)
            _record, original_dag, _orig_inputs, orig_outputs = loaded
        finally:
            store.close()

        hash_to_step = {node.node_hash: node.step_id for node in original_dag.nodes}
        causal_nodes: list[CausalStepNode] = []
        for node in original_dag.nodes:
            deps = tuple(
                hash_to_step[ph]
                for ph in node.parent_hashes
                if ph in hash_to_step
            )
            recorded_out = orig_outputs.get(node.step_index)
            recorded_failed = _is_recorded_node_failed(node, recorded_out)
            cost_usd = float(node.cost_usd)
            latency_ms = float(node.latency_ms)
            causal_nodes.append(
                CausalStepNode(
                    id=node.step_id,
                    fn=_make_causal_step_fn(
                        node.step_id,
                        recorded_failed=recorded_failed,
                        recorded_output=recorded_out,
                        cost_usd=cost_usd,
                        latency_ms=latency_ms,
                    ),
                    depends_on=deps,
                    healthy_baseline=StepOutcome(
                        node_id=node.step_id,
                        ok=True,
                        value=recorded_out,
                        cost_usd=cost_usd,
                        latency_ms=latency_ms,
                        verdict="ALIGNED",
                    ),
                )
            )

        dag = CausalDag(dag_id=run_id, steps=causal_nodes)
        if method == "exact":
            effective_threshold = max(len(causal_nodes), exact_threshold)
        elif method == "mc":
            effective_threshold = 0
        else:
            effective_threshold = exact_threshold

        receipt = diagnose_dag_failure(
            dag,
            exact_threshold=effective_threshold,
            n_samples=n_samples,
            run_id=run_id,
        )
        result = receipt.to_dict()
        if not minimize:
            result["minimal_failing_subset"] = []
            result["minimal_closure_subset"] = []
            result["reduction_ratio"] = 0.0
        return result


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
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TOOL_DEFINITIONS",
    "McpServer",
    "build_default_registry",
    "run_stdio_server",
]


if __name__ == "__main__":
    raise SystemExit(run_stdio_server())
