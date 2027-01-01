"""Unified v0.4.0 integration test suite for SmartScript Depot.

Covers:
1. GitHub Issue #24 regression proof (dynamic pack namespace discovery + entry-point plugins).
2. Lean closed-loop Cognitive Algebra end-to-end workflow via ``Depot``.
3. CLI round-trip tests for kept v0.4.0 commands.
4. MCP 2026-07-28 stdio JSON-RPC round-trip tests (subprocess + in-process).
5. Cold-start PEP 562 lazy import proof in a fresh Python subprocess.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.metadata
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot import Depot
from smartscript_depot.bridge import cli as depot_cli
from smartscript_depot.bridge.mcp_server import McpServer
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.runtime_async import (
    AdaptiveBackpressureGovernor,
    StreamEventV1,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

SYNTHETIC_OPENAI_SECRET = "sk" + "-synthetic0000"
SYNTHETIC_GITHUB_SECRET = "ghp" + "_synthetic0000"
EXPECTED_MCP_TOOL_COUNT = 7

EXPECTED_BUNDLED_NAMESPACES = (
    "bases",
    "constitution",
    "library",
    "meta",
    "multimodal",
    "org",
    "verify",
)

NON_LEGACY_NAMESPACES = (
    "meta",
    "verify",
    "org",
    "multimodal",
)

KEPT_MCP_TOOLS = (
    "depot_do",
    "depot_explain",
    "depot_still_gate",
    "depot_video_judge",
    "depot_doctor",
    "depot_verify",
)


def _make_subprocess_env(*, strip_keys: tuple[str, ...] = ()) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    for key in strip_keys:
        env.pop(key, None)
    return env


def _make_png(width: int = 320, height: int = 320) -> bytes:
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


def _run_mcp_subprocess(
    requests: list[dict[str, Any]],
    *,
    strip_keys: tuple[str, ...] = (),
) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, Any]]]:
    stdin_bytes = b"".join(
        (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
        for req in requests
    )
    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.mcp_server"],
        input=stdin_bytes,
        capture_output=True,
        env=_make_subprocess_env(strip_keys=strip_keys),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    stdout_text = proc.stdout.decode("utf-8")
    responses = [json.loads(line) for line in stdout_text.splitlines() if line.strip()]
    return proc, responses


# ---------------------------------------------------------------------------
# 1. GitHub Issue #24 Regression Proof
# ---------------------------------------------------------------------------


def test_issue24_dynamic_namespace_discovery() -> None:
    """PackRegistry dynamically discovers all bundled pack namespaces."""
    registry = PackRegistry(discover_plugins=False)
    packs = registry.list_packs()
    discovered_namespaces = {entry["namespace"] for entry in packs}

    for ns in EXPECTED_BUNDLED_NAMESPACES:
        assert ns in discovered_namespaces, f"Missing bundled namespace: {ns}"

    for ns in NON_LEGACY_NAMESPACES:
        ns_packs = [p for p in packs if p["namespace"] == ns]
        assert ns_packs, f"Expected at least one pack in namespace {ns}"
        sample_uri = ns_packs[0]["uri"]
        resolved_path = registry.resolve_uri(sample_uri)
        assert resolved_path.is_file()
        manifest = registry.load_manifest(sample_uri)
        assert manifest.id


def test_issue24_entry_point_plugin_discovery_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Entry-point plugins auto-discover, run via CLI, and broken plugins fail open."""
    acme_dir = tmp_path / "acme_packs"
    acme_dir.mkdir(parents=True, exist_ok=True)
    custom_manifest = {
        "schema_version": "smartscript.v2.1",
        "id": "acme/custom-pack",
        "name": "Acme Custom Pack",
        "version": "1.0.0",
        "ability": "deterministic_echo",
        "steps": [
            {
                "id": "step_echo",
                "kind": "det",
                "ref": "echo",
                "params": {"message": "acme-ok"},
            }
        ],
    }
    (acme_dir / "custom-pack.smartscript.json").write_text(
        json.dumps(custom_manifest, indent=2),
        encoding="utf-8",
    )

    class _GoodEntryPoint:
        name = "acme"

        def load(self) -> Any:
            return lambda: acme_dir

    class _BrokenEntryPoint:
        name = "broken_plugin"

        def load(self) -> Any:
            msg = "simulated plugin import failure"
            raise RuntimeError(msg)

    def _fake_entry_points(*, group: str = "") -> list[Any]:
        if group == "smartscript_depot.packs":
            return [_GoodEntryPoint(), _BrokenEntryPoint()]
        return []

    monkeypatch.setattr(importlib.metadata, "entry_points", _fake_entry_points)

    registry = PackRegistry()
    uris = {entry["uri"] for entry in registry.list_packs()}
    assert "depot://acme/custom-pack" in uris

    assert depot_cli.main(["list", "--json"]) == 0
    list_payload = json.loads(capsys.readouterr().out)
    assert any(
        p["uri"] == "depot://acme/custom-pack" for p in list_payload["packs"]
    )

    assert depot_cli.main(["inspect", "depot://acme/custom-pack", "--json"]) == 0
    inspect_payload = json.loads(capsys.readouterr().out)
    assert inspect_payload["id"] == "acme/custom-pack"

    assert depot_cli.main(["run", "depot://acme/custom-pack", "--json"]) == 0
    run_payload = json.loads(capsys.readouterr().out)
    assert run_payload["status"] == "ok"
    assert run_payload["script_id"] == "acme/custom-pack"


# ---------------------------------------------------------------------------
# 2. Lean Closed-Loop Cognitive Algebra End-to-End Test
# ---------------------------------------------------------------------------


def test_full_closed_loop_cognitive_algebra_e2e() -> None:
    """Exercise the lean v0.4.0 Depot loop: verify -> run -> async stream."""
    manifest_dict = {
        "schema_version": "smartscript.v2.1",
        "id": "depot://tests/e2e-loop",
        "name": "e2e-loop",
        "expr": {"op": "encode", "codec": "query_norm"},
    }
    with Depot() as depot:
        proof = depot.verify(manifest_dict)
        assert proof.ok is True
        assert proof.certificate.verified is True

        run_receipt = depot.run(DagManifest.from_dict(manifest_dict), context={"text": "hello"})
        assert run_receipt.status == "ok"

        async def _collect_stream() -> list[StreamEventV1]:
            return [
                ev
                async for ev in depot.stream(
                    manifest_dict,
                    "  Hello World  ",
                    governor=AdaptiveBackpressureGovernor(),
                )
            ]

        events = asyncio.run(_collect_stream())
        assert events
        assert all(isinstance(ev, StreamEventV1) for ev in events)

        exec_receipt = DagExecutor(registry=depot.registry).execute(
            DagManifest.from_dict(manifest_dict),
            context={"text": "hello"},
        )
        assert exec_receipt.status == "ok"


# ---------------------------------------------------------------------------
# 3. CLI Round-Trip Tests
# ---------------------------------------------------------------------------


def test_cli_kept_commands_round_trip(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All kept v0.4.0 CLI commands exit 0 and emit valid JSON."""
    assert depot_cli.main(["verify", "depot://bases/3gear-core", "--json"]) == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["ok"] is True

    assert depot_cli.main(["list", "--json"]) == 0
    list_out = json.loads(capsys.readouterr().out)
    assert list_out["packs"]

    assert depot_cli.main(["inspect", "depot://bases/3gear-core", "--json"]) == 0
    inspect_out = json.loads(capsys.readouterr().out)
    assert inspect_out["id"] == "bases/3gear-core"

    assert depot_cli.main(["explain", "depot://bases/3gear-core", "--json"]) == 0
    explain_out = json.loads(capsys.readouterr().out)
    assert explain_out["explanation"].strip()

    assert depot_cli.main(["doctor", "--json"]) == 0
    doctor_out = json.loads(capsys.readouterr().out)
    assert "providers" in doctor_out or "status" in doctor_out or "ok" in doctor_out

    assert depot_cli.main(["do", "explain 3gear-core", "--read-only-leaf", "--json"]) == 0
    do_out = json.loads(capsys.readouterr().out)
    assert do_out["schema_version"] == "do.receipt.v1"


# ---------------------------------------------------------------------------
# 4. MCP 2026-07-28 Stdio JSON-RPC Round-Trip Tests
# ---------------------------------------------------------------------------


def test_mcp_protocol_negotiation_and_stateless_subprocess() -> None:
    """Negotiate 2026-07-28 & 2025-11-25 and verify stateless tools/list + tools/call."""
    for version in ("2026-07-28", "2025-11-25"):
        proc, responses = _run_mcp_subprocess(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": version,
                        "capabilities": {},
                        "clientInfo": {"name": "e2e-suite", "version": "0.6.0"},
                    },
                }
            ]
        )
        assert proc.returncode == 0
        assert responses[0]["result"]["protocolVersion"] == version

    # Stateless calls WITHOUT prior initialize handshake
    proc, responses = _run_mcp_subprocess(
        [
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "depot_verify",
                    "arguments": {"target": "depot://bases/3gear-core"},
                },
            },
        ]
    )
    assert proc.returncode == 0
    tools = responses[0]["result"]["tools"]
    assert len(tools) == EXPECTED_MCP_TOOL_COUNT
    tool_map = {t["name"]: t for t in tools}
    for name in KEPT_MCP_TOOLS:
        assert name in tool_map
        assert tool_map[name]["inputSchema"]["type"] == "object"

    verify_res = responses[1]["result"]
    assert verify_res["isError"] is False
    verify_payload = json.loads(verify_res["content"][0]["text"])
    assert verify_payload["ok"] is True


def test_mcp_kept_tools_aliases_and_airlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Execute all 6 kept MCP tools, verify parameter aliases, and prove airlock."""
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    server = McpServer()

    def _call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        assert resp is not None
        return resp["result"]

    r_verify = _call("depot_verify", {"target": "depot://bases/3gear-core"})
    assert r_verify["isError"] is False
    assert json.loads(r_verify["content"][0]["text"])["ok"] is True

    r_explain = _call("depot_explain", {"target": "depot://bases/3gear-core"})
    assert r_explain["isError"] is False

    r_doctor = _call("depot_doctor", {"verbose": False})
    assert r_doctor["isError"] is False

    r_do = _call("depot_do", {"intent": "explain 3gear-core", "read_only_leaf": True})
    assert r_do["isError"] is False

    png_b64 = base64.b64encode(_make_png()).decode("ascii")
    r_still = _call(
        "depot_still_gate",
        {
            "image_base64": png_b64,
            "mime_type": "image/png",
            "question": "Is there a diagram?",
        },
    )
    assert r_still["isError"] is False
    assert "INTELLIGENCE_UNAVAILABLE" in r_still["content"][0]["text"]

    r_video = _call(
        "depot_video_judge",
        {
            "video_path": "https://example.invalid/sample.mp4",
            "question": "Describe the motion.",
        },
    )
    assert r_video["isError"] is False
    assert "INTELLIGENCE_UNAVAILABLE" in r_video["content"][0]["text"]

    # Fail-closed airlock blocks synthetic secrets
    for secret in (SYNTHETIC_OPENAI_SECRET, SYNTHETIC_GITHUB_SECRET):
        r_blocked = _call(
            "depot_verify",
            {
                "manifest": {
                    "id": f"leak-{secret}",
                    "name": f"leak-{secret}",
                    "steps": [],
                },
            },
        )
        assert r_blocked["isError"] is True
        text = r_blocked["content"][0]["text"]
        assert "AIRLOCK_VIOLATION" in text
        assert secret not in text


# ---------------------------------------------------------------------------
# 5. Cold-Start PEP 562 Lazy Import Proof (Fresh Subprocess)
# ---------------------------------------------------------------------------


def test_cold_start_pep562_lazy_import_subprocess() -> None:
    """Fresh Python subprocess verifies PEP 562 lazy loading and attribute resolution."""
    probe_code = """
import sys
import smartscript_depot

assert smartscript_depot.__version__ == "0.17.0", smartscript_depot.__version__

heavy_submodules = (
    "smartscript_depot.verification",
    "smartscript_depot.runtime_async",
    "smartscript_depot.explain",
)
loaded_eagerly = [m for m in heavy_submodules if m in sys.modules]
assert not loaded_eagerly, f"Eagerly loaded heavy submodules: {loaded_eagerly}"

resolved = [
    smartscript_depot.Depot,
    smartscript_depot.Comb,
    smartscript_depot.Pipe,
    smartscript_depot.verify_manifest_static,
    smartscript_depot.AsyncComb,
    smartscript_depot.StreamEventV1,
    smartscript_depot.explain_pack,
]
assert all(obj is not None for obj in resolved)
print("PEP562_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        capture_output=True,
        text=True,
        env=_make_subprocess_env(),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"
    assert "PEP562_OK" in proc.stdout
