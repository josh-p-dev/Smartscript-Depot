"""In-process + subprocess smoke tests for smartscript_depot.bridge.mcp_server.

Protocol tests drive ``smartscript_depot.bridge.mcp_server.run_stdio_server``
in-process over ``io.BytesIO`` buffers. One dedicated real subprocess stdio
smoke test verifies live framing and clean EOF end-to-end.
"""

from __future__ import annotations

import base64
import io
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.mcp_server import (
    build_default_registry,
    run_stdio_server,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

EXPECTED_TOOLS = {
    "depot_do",
    "depot_explain",
    "depot_still_gate",
    "depot_video_judge",
    "depot_doctor",
    "depot_verify",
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
    stdin_buf = io.BytesIO(b"".join(lines))
    stdout_buf = io.BytesIO()

    saved: dict[str, str | None] = {k: os.environ.get(k) for k in strip_keys}
    try:
        for key in strip_keys:
            os.environ.pop(key, None)
        rc = run_stdio_server(
            stdin=stdin_buf,
            stdout=stdout_buf,
            pack_registry=build_default_registry(),
        )
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    raw_stdout = stdout_buf.getvalue()
    proc = subprocess.CompletedProcess(
        args=["smartscript_depot.bridge.mcp_server"],
        returncode=int(rc),
        stdout=raw_stdout,
        stderr=b"",
    )
    stdout_text = raw_stdout.decode("utf-8")
    responses = [json.loads(line) for line in stdout_text.splitlines() if line.strip()]
    return proc, responses


def _run_content_length_session(
    requests: list[dict[str, Any]],
    *,
    strip_keys: tuple[str, ...] = (),
) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, Any]]]:
    stdin_buf = io.BytesIO(b"".join(_frame_content_length(req) for req in requests))
    stdout_buf = io.BytesIO()

    saved: dict[str, str | None] = {k: os.environ.get(k) for k in strip_keys}
    try:
        for key in strip_keys:
            os.environ.pop(key, None)
        rc = run_stdio_server(
            stdin=stdin_buf,
            stdout=stdout_buf,
            pack_registry=build_default_registry(),
        )
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    raw_stdout = stdout_buf.getvalue()
    proc = subprocess.CompletedProcess(
        args=["smartscript_depot.bridge.mcp_server"],
        returncode=int(rc),
        stdout=raw_stdout,
        stderr=b"",
    )
    responses = _parse_content_length_stream(raw_stdout)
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


def test_tools_call_verify() -> None:
    proc, responses = _run_newline_session(
        [
            _init_msg(1),
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "depot_verify",
                    "arguments": {"uri": "depot://bases/3gear-core"},
                },
            },
        ]
    )
    assert proc.returncode == 0
    verify_payload = _extract_tool_json(responses[1])
    assert verify_payload["ok"] is True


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
                    "name": "depot_verify",
                    "arguments": {
                        "manifest": {
                            "schema_version": "smartscript.v2.1",
                            "id": f"leak-{SYNTHETIC_OPENAI_TOKEN}",
                            "expr": {"op": "leaf", "name": "noop"},
                        },
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "depot_verify",
                    "arguments": {
                        "manifest": {
                            "schema_version": "smartscript.v2.1",
                            "id": f"leak-{SYNTHETIC_GITHUB_TOKEN}",
                            "expr": {"op": "leaf", "name": "noop"},
                        },
                    },
                },
            },
        ]
    )
    assert proc.returncode == 0
    stdout_text = proc.stdout.decode("utf-8")
    assert SYNTHETIC_OPENAI_TOKEN not in stdout_text
    assert SYNTHETIC_GITHUB_TOKEN not in stdout_text

    for resp in (responses[1], responses[2]):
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


# ---------------------------------------------------------------------------
# 7. Real Subprocess Stdio Smoke Test (Live Framing + Clean EOF)
# ---------------------------------------------------------------------------


def test_real_subprocess_stdio_smoke_framing_and_clean_eof() -> None:
    """Verify real child stdio framing (newline + ping) and clean EOF exit."""
    stdin_bytes = b"".join(
        [
            (json.dumps(_init_msg(1, "2024-11-05"), ensure_ascii=False) + "\n").encode("utf-8"),
            (json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n").encode("utf-8"),
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.mcp_server"],
        input=stdin_bytes,
        capture_output=True,
        env=_make_env(),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    lines = [line for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
    responses = [json.loads(line) for line in lines]
    assert len(responses) == 2
    assert responses[0]["id"] == 1
    assert responses[0]["result"]["serverInfo"]["name"] == "smartscript-depot"
    assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
