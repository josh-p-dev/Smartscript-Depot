"""End-to-end subprocess tests for smartscript_depot.bridge.mcp_server.

All protocol interactions execute against a real child subprocess
(``python -m smartscript_depot.bridge.mcp_server``) over stdin/stdout pipes
with pure Python stdlib + pytest only.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

EXPECTED_TOOLS = {
    "depot_do",
    "depot_explain",
    "depot_context_descend",
    "depot_still_gate",
    "depot_video_judge",
    "depot_distill",
    "depot_visualize",
    "depot_doctor",
}

SYNTHETIC_OPENAI_TOKEN = "sk" + "-testsecret1234567890"
SYNTHETIC_GITHUB_TOKEN = "ghp" + "_testsecret1234567890"


def _make_env(*, strip_keys: tuple[str, ...] = ()) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    for key in strip_keys:
        env.pop(key, None)
    return env


def _make_png(width: int = 320, height: int = 320) -> bytes:
    """Build a minimal valid PNG payload with the given dimensions."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr_chunk = (
        struct.pack(">I", len(ihdr_data))
        + b"IHDR"
        + ihdr_data
        + struct.pack(">I", ihdr_crc)
    )
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return signature + ihdr_chunk + iend_chunk


def _frame_content_length(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_content_length_stream(raw: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    pos = 0
    total = len(raw)
    while pos < total:
        sep_idx = raw.find(b"\r\n\r\n", pos)
        assert sep_idx != -1, f"Expected Content-Length header terminator in {raw[pos:]!r}"
        header_block = raw[pos:sep_idx].decode("ascii")
        content_length: int | None = None
        for line in header_block.split("\r\n"):
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
        assert content_length is not None, f"Missing Content-Length header in {header_block!r}"
        body_start = sep_idx + 4
        body_end = body_start + content_length
        assert body_end <= total, "Truncated Content-Length body"
        messages.append(json.loads(raw[body_start:body_end].decode("utf-8")))
        pos = body_end
    return messages


def _run_newline_session(
    requests: list[dict[str, Any] | str],
    *,
    strip_keys: tuple[str, ...] = (),
) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, Any]]]:
    lines: list[bytes] = []
    for req in requests:
        if isinstance(req, str):
            lines.append((req + "\n").encode("utf-8"))
        else:
            lines.append((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
    stdin_bytes = b"".join(lines)

    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.mcp_server"],
        input=stdin_bytes,
        capture_output=True,
        env=_make_env(strip_keys=strip_keys),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    stdout_text = proc.stdout.decode("utf-8")
    responses = [json.loads(line) for line in stdout_text.splitlines() if line.strip()]
    return proc, responses


def _run_content_length_session(
    requests: list[dict[str, Any]],
    *,
    strip_keys: tuple[str, ...] = (),
) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, Any]]]:
    stdin_bytes = b"".join(_frame_content_length(req) for req in requests)

    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.mcp_server"],
        input=stdin_bytes,
        capture_output=True,
        env=_make_env(strip_keys=strip_keys),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    responses = _parse_content_length_stream(proc.stdout)
    return proc, responses


def _init_msg(req_id: int = 1, protocol_version: str = "2024-11-05") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "pytest-mcp-client", "version": "0.1.0"},
        },
    }


def _extract_tool_json(response: dict[str, Any]) -> dict[str, Any]:
    assert "result" in response, f"Expected tool result, got {response}"
    result = response["result"]
    assert result.get("isError") is False, f"Unexpected tool error: {result}"
    content = result.get("content")
    assert isinstance(content, list) and content and content[0].get("type") == "text"
    return json.loads(content[0]["text"])


# ---------------------------------------------------------------------------
# 1. Dual Framing Handshakes & Clean EOF
# ---------------------------------------------------------------------------


def test_newline_framed_handshake_and_silent_notification() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1, "2024-11-05"),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ]
    )
    assert proc.returncode == 0
    assert len(responses) == 2

    init_resp, ping_resp = responses
    assert init_resp["id"] == 1
    assert init_resp["result"]["protocolVersion"] == "2024-11-05"
    assert init_resp["result"]["serverInfo"]["name"] == "smartscript-depot"
    assert "tools" in init_resp["result"]["capabilities"]
    assert "resources" in init_resp["result"]["capabilities"]

    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_content_length_framed_handshake_2025_03_26() -> None:
    proc, responses = _run_content_length_session(
        [
            _init_msg(10, "2025-03-26"),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"},
        ]
    )
    assert proc.returncode == 0
    assert len(responses) == 2

    init_resp, ping_resp = responses
    assert init_resp["id"] == 10
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"
    assert init_resp["result"]["serverInfo"]["name"] == "smartscript-depot"
    assert ping_resp == {"jsonrpc": "2.0", "id": 11, "result": {}}


# ---------------------------------------------------------------------------
# 2. tools/list
# ---------------------------------------------------------------------------


def test_tools_list_exposes_all_eight_depot_tools_with_valid_schemas() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
    )
    assert proc.returncode == 0
    tools = responses[1]["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert EXPECTED_TOOLS.issubset(names)

    for tool in tools:
        schema = tool.get("inputSchema")
        assert isinstance(schema, dict), f"{tool['name']} missing inputSchema"
        assert schema.get("type") == "object"
        assert isinstance(schema.get("properties"), dict)
        assert isinstance(tool.get("description"), str) and tool["description"].strip()


# ---------------------------------------------------------------------------
# 3. MCP Resources (resources/list & resources/read)
# ---------------------------------------------------------------------------


def test_resources_list_and_read_valid_depot_uri() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "depot://bases/3gear-core"},
            },
        ]
    )
    assert proc.returncode == 0
    resources = responses[1]["result"]["resources"]
    assert len(resources) >= 1
    uris = [r["uri"] for r in resources]
    assert all(uri.startswith("depot://") for uri in uris)
    assert "depot://bases/3gear-core" in uris

    contents = responses[2]["result"]["contents"]
    assert len(contents) == 1
    assert contents[0]["uri"] == "depot://bases/3gear-core"
    assert contents[0]["mimeType"] == "application/json"
    manifest = json.loads(contents[0]["text"])
    assert isinstance(manifest, dict)
    assert manifest


# ---------------------------------------------------------------------------
# 4. tools/call over real pipes for ALL 8 tools
# ---------------------------------------------------------------------------


def test_tools_call_doctor_explain_and_do() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "depot_doctor", "arguments": {"live": False}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "depot_explain",
                    "arguments": {"uri": "depot://bases/3gear-core"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "depot_do",
                    "arguments": {"intent": "explain the 3gear-core pack"},
                },
            },
        ]
    )
    assert proc.returncode == 0
    resources = responses[1]["result"]["resources"]
    assert resources

    doctor_payload = _extract_tool_json(responses[2])
    assert "providers" in doctor_payload
    assert "abilities" in doctor_payload

    explain_payload = _extract_tool_json(responses[3])
    assert explain_payload["uri"] == "depot://bases/3gear-core"
    assert isinstance(explain_payload["explanation"], str)
    assert explain_payload["explanation"].strip()

    do_payload = _extract_tool_json(responses[4])
    assert do_payload["schema_version"] == "do.receipt.v1"
    assert "route" in do_payload
    assert "status" in do_payload


def test_tools_call_distill_and_visualize_all_formats() -> None:
    traces = [
        # Session A, occurrence 1
        {
            "session_id": "sess-1",
            "step_op": "fetch_issue",
            "args_template": {"repo": "core", "issue_id": 101},
            "effect_row": ["net.read"],
            "latency_ms": 80.0,
            "cost_usd": 0.01,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:01:00+00:00",
        },
        {
            "session_id": "sess-1",
            "step_op": "classify_issue",
            "args_template": {"model": "fast", "issue_id": 101},
            "effect_row": ["compute"],
            "latency_ms": 120.0,
            "cost_usd": 0.02,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:02:00+00:00",
        },
        # Session A, occurrence 2
        {
            "session_id": "sess-1",
            "step_op": "fetch_issue",
            "args_template": {"repo": "core", "issue_id": 102},
            "effect_row": ["net.read"],
            "latency_ms": 90.0,
            "cost_usd": 0.01,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:05:00+00:00",
        },
        {
            "session_id": "sess-1",
            "step_op": "classify_issue",
            "args_template": {"model": "fast", "issue_id": 102},
            "effect_row": ["compute"],
            "latency_ms": 110.0,
            "cost_usd": 0.02,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:06:00+00:00",
        },
        # Session B, occurrence 3
        {
            "session_id": "sess-2",
            "step_op": "fetch_issue",
            "args_template": {"repo": "core", "issue_id": 203},
            "effect_row": ["net.read"],
            "latency_ms": 85.0,
            "cost_usd": 0.01,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:10:00+00:00",
        },
        {
            "session_id": "sess-2",
            "step_op": "classify_issue",
            "args_template": {"model": "fast", "issue_id": 203},
            "effect_row": ["compute"],
            "latency_ms": 115.0,
            "cost_usd": 0.02,
            "ok": True,
            "timestamp_utc": "2026-12-01T12:11:00+00:00",
        },
    ]

    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "depot_distill",
                    "arguments": {
                        "traces": traces,
                        "min_occurrences": 3,
                        "min_sessions": 2,
                        "pack_id": "distilled/issue-triage",
                        "name": "Issue Triage",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "depot_visualize",
                    "arguments": {"uri": "depot://bases/3gear-core", "format": "ascii"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "depot_visualize",
                    "arguments": {"uri": "depot://bases/3gear-core", "format": "mermaid"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "depot_visualize",
                    "arguments": {"uri": "depot://bases/3gear-core", "format": "html"},
                },
            },
        ]
    )
    assert proc.returncode == 0

    distill_payload = _extract_tool_json(responses[1])
    assert distill_payload["motif_count"] >= 1
    manifest = distill_payload["manifest"]
    assert isinstance(manifest, dict)
    assert manifest["schema_version"] == "smartscript.v2.1"

    ascii_payload = _extract_tool_json(responses[2])
    assert ascii_payload["format"] == "ascii"
    assert ascii_payload["output"].strip()

    mermaid_payload = _extract_tool_json(responses[3])
    assert mermaid_payload["format"] == "mermaid"
    assert "flowchart" in mermaid_payload["output"] or "graph" in mermaid_payload["output"]

    html_payload = _extract_tool_json(responses[4])
    assert html_payload["format"] == "html"
    assert "<html" in html_payload["output"].lower()


def test_tools_call_context_descend_forbidden_and_local_vault(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    note_dir = vault_dir / "tone"
    note_dir.mkdir(parents=True)
    (note_dir / "delivery.md").write_text(
        "---\n"
        "scopes:\n"
        "  - tone\n"
        "fields:\n"
        "  delivery: concise and direct\n"
        "basis: declared\n"
        "as_of: 2026-12-01T12:00:00Z\n"
        "---\n\n"
        "Prefer concise and direct explanations.\n",
        encoding="utf-8",
    )

    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "depot_context_descend",
                    "arguments": {
                        "vault_dir": str(vault_dir),
                        "decision": "Pick delivery tone for reply",
                        "fields": ["delivery"],
                        "allowed_scopes": ["tone"],
                        "mode": "forbidden",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "depot_context_descend",
                    "arguments": {
                        "vault_dir": str(vault_dir),
                        "decision": "Pick delivery tone for reply",
                        "fields": ["delivery"],
                        "allowed_scopes": ["tone"],
                        "mode": "local_only",
                    },
                },
            },
        ]
    )
    assert proc.returncode == 0

    forbidden_payload = _extract_tool_json(responses[1])
    assert forbidden_payload["receipt"]["store_reads"] == 0
    assert forbidden_payload["slice"]["signals"] == []

    local_payload = _extract_tool_json(responses[2])
    assert local_payload["receipt"]["store_reads"] >= 1
    assert local_payload["slice"]["status"] in {"ready", "partial", "empty"}
    assert local_payload["slice"]["processing"] == "local_only"


def test_tools_call_multimodal_honest_unavailable_without_keys() -> None:
    png_b64 = base64.b64encode(_make_png(320, 320)).decode("ascii")

    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "depot_still_gate",
                    "arguments": {
                        "image_base64": png_b64,
                        "questions": [
                            {
                                "id": "q1",
                                "primitive": "noul",
                                "instruction": "Is a dialog visible?",
                            }
                        ],
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "depot_video_judge",
                    "arguments": {
                        "media_ref": "https://example.invalid/clip.mp4",
                        "prompt": "Describe motion.",
                        "backend_kind": "http",
                    },
                },
            },
        ],
        strip_keys=("JEV_API_KEY", "OPENROUTER_API_KEY"),
    )
    assert proc.returncode == 0

    still_payload = _extract_tool_json(responses[1])
    still_text = json.dumps(still_payload).upper()
    assert "INTELLIGENCE_UNAVAILABLE" in still_text or still_payload.get("available") is False
    assert still_payload.get("verdict") != "PASS"

    video_payload = _extract_tool_json(responses[2])
    video_text = json.dumps(video_payload).upper()
    assert "INTELLIGENCE_UNAVAILABLE" in video_text or video_payload.get("available") is False
    assert video_payload.get("verdict") != "PASS"


# ---------------------------------------------------------------------------
# 5. Fail-Closed Airlock Secret Scrubbing
# ---------------------------------------------------------------------------


def test_airlock_blocks_synthetic_secrets_without_echoing_them() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "depot_distill",
                    "arguments": {
                        "traces": [],
                        "name": f"leaked {SYNTHETIC_OPENAI_TOKEN}",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "depot_distill",
                    "arguments": {
                        "traces": [],
                        "name": f"leaked {SYNTHETIC_GITHUB_TOKEN}",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "depot_visualize",
                    "arguments": {
                        "manifest": {
                            "schema_version": "smartscript.v2.1",
                            "id": f"leak-{SYNTHETIC_OPENAI_TOKEN}",
                            "expr": {"op": "leaf", "name": "noop"},
                        },
                        "format": "ascii",
                    },
                },
            },
        ]
    )
    assert proc.returncode == 0
    stdout_text = proc.stdout.decode("utf-8")
    assert SYNTHETIC_OPENAI_TOKEN not in stdout_text
    assert SYNTHETIC_GITHUB_TOKEN not in stdout_text

    for resp in (responses[1], responses[2], responses[3]):
        result = resp["result"]
        assert result["isError"] is True
        assert "AIRLOCK_VIOLATION" in result["content"][0]["text"]


# ---------------------------------------------------------------------------
# 6. JSON-RPC Error Codes & Unknown Tool
# ---------------------------------------------------------------------------


def test_jsonrpc_error_codes_and_clean_eof() -> None:
    proc, responses = _run_newline_session(
        [
            "{not valid json",
            {"id": 2, "method": "ping"},  # missing jsonrpc
            {"jsonrpc": "2.0", "id": 3},  # missing method
            {"jsonrpc": "2.0", "id": 4, "method": "nonexistent/method"},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}},
            {"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "depot_does_not_exist", "arguments": {}},
            },
        ]
    )
    assert proc.returncode == 0
    assert len(responses) == 7

    assert responses[0]["error"]["code"] == -32700  # Parse error
    assert responses[1]["error"]["code"] == -32600  # Invalid Request (no jsonrpc)
    assert responses[2]["error"]["code"] == -32600  # Invalid Request (no method)
    assert responses[3]["error"]["code"] == -32601  # Method not found
    assert responses[4]["error"]["code"] == -32602  # Invalid params (tools/call)
    assert responses[5]["error"]["code"] == -32602  # Invalid params (resources/read)
    assert responses[6]["result"]["isError"] is True  # Unknown tool fails closed
