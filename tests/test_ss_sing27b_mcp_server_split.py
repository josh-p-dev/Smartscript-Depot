"""Behavioral and re-export parity tests for the SS-SING-27B mcp_server split."""

from __future__ import annotations

import io
import json
from pathlib import Path

from smartscript_depot.bridge import (
    _mcp_server_airlock,
    _mcp_server_schema,
    _mcp_server_tools,
    _mcp_server_transport,
    mcp_server,
)

MCP_SERVER_PATH = Path(mcp_server.__file__).resolve()
MAX_MCP_SERVER_LOC = 550


def test_mcp_server_loc_under_ceiling() -> None:
    line_count = len(MCP_SERVER_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= MAX_MCP_SERVER_LOC, f"mcp_server.py has {line_count} lines (limit {MAX_MCP_SERVER_LOC})"


def test_reexport_identity_across_sibling_cells() -> None:
    assert mcp_server.AIRLOCK_BLOCK_MESSAGE is _mcp_server_airlock.AIRLOCK_BLOCK_MESSAGE
    assert mcp_server._guard_output is _mcp_server_airlock._guard_output
    assert mcp_server._safe_error_text is _mcp_server_airlock._safe_error_text

    assert mcp_server.TOOL_DEFINITIONS is _mcp_server_schema.TOOL_DEFINITIONS
    assert mcp_server.SUPPORTED_PROTOCOL_VERSIONS is _mcp_server_schema.SUPPORTED_PROTOCOL_VERSIONS
    assert mcp_server.DEFAULT_PROTOCOL_VERSION is _mcp_server_schema.DEFAULT_PROTOCOL_VERSION
    assert mcp_server._error_response is _mcp_server_schema._error_response
    assert mcp_server._normalize_still_questions is _mcp_server_schema._normalize_still_questions

    assert mcp_server._read_message_binary is _mcp_server_transport._read_message_binary
    assert mcp_server._read_message_text is _mcp_server_transport._read_message_text
    assert mcp_server._write_message is _mcp_server_transport._write_message
    assert mcp_server._parse_cli_args is _mcp_server_transport._parse_cli_args

    assert callable(_mcp_server_tools.tool_depot_do)
    assert callable(_mcp_server_tools.tool_depot_verify_attestation)


def test_airlock_blocks_secret_leak_fail_closed() -> None:
    fake_secret = "sk" + "-live-supersecret1234567890"
    text = mcp_server._safe_error_text(ValueError(f"leaked {fake_secret}"))
    assert text == mcp_server.AIRLOCK_BLOCK_MESSAGE
    assert fake_secret not in text


def test_pqc_strict_rejects_inline_manifest_in_verify() -> None:
    server = mcp_server.McpServer(pqc_strict=True)
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "depot_verify",
                "arguments": {"manifest": {"id": "unsigned-inline", "steps": []}},
            },
        }
    )
    assert resp is not None
    result = resp["result"]
    assert result["isError"] is True
    assert "PQC_UNSIGNED_PACK" in result["content"][0]["text"]


def test_dual_framing_text_stream_roundtrip() -> None:
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    framed = f"Content-Length: {len(req.encode('utf-8'))}\r\n\r\n{req}"
    stdin = io.StringIO(framed)
    stdout = io.StringIO()

    rc = mcp_server.run_stdio_server(stdin=stdin, stdout=stdout)
    assert rc == 0
    raw_out = stdout.getvalue()
    assert raw_out.startswith("Content-Length: ")
    _, body = raw_out.split("\r\n\r\n", 1)
    assert json.loads(body) == {"jsonrpc": "2.0", "id": 1, "result": {}}
