"""Unified v0.3.0 integration test suite for SmartScript Depot.

Covers:
1. GitHub Issue #24 regression proof (dynamic pack namespace discovery + entry-point plugins).
2. Full closed-loop Cognitive Algebra end-to-end workflow via ``Depot``.
3. CLI round-trip tests for all v0.3.0 frontier commands.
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
import urllib.request
import zlib
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot import Depot
from smartscript_depot.bridge import cli as depot_cli
from smartscript_depot.bridge.mcp_server import McpServer
from smartscript_depot.calibration import ConformalGateComb
from smartscript_depot.core.algebra import ExecContext
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.frontier.distill import TraceEventV1
from smartscript_depot.ledger import (
    MerkleLedgerStore,
    ReplayStepSpec,
    TimeTravelReplayEngine,
)
from smartscript_depot.runtime_async import (
    AdaptiveBackpressureGovernor,
    StreamEventV1,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

SYNTHETIC_OPENAI_SECRET = "sk" + "-synthetic0000"
SYNTHETIC_GITHUB_SECRET = "ghp" + "_synthetic0000"
HTTP_OK = 200
EXPECTED_MCP_TOOL_COUNT = 13

EXPECTED_BUNDLED_NAMESPACES = (
    "bases",
    "constitution",
    "context",
    "frontier",
    "library",
    "meta",
    "multimodal",
    "org",
    "verify",
)

NON_LEGACY_NAMESPACES = (
    "frontier",
    "meta",
    "context",
    "verify",
    "org",
    "multimodal",
)

NEW_FRONTIER_MCP_TOOLS = (
    "depot_verify",
    "depot_optimize",
    "depot_replay",
    "depot_graph_cone",
    "depot_blame",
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


def _build_synthetic_traces() -> list[TraceEventV1]:
    traces: list[TraceEventV1] = []
    sessions = ("sess-alpha", "sess-beta", "sess-gamma")
    for idx, session_id in enumerate(sessions):
        traces.append(
            TraceEventV1(
                session_id=session_id,
                step_op="fetch_note",
                args_template={"topic": f"topic-{idx}"},
                effect_row=("read_only",),
                latency_ms=4.5,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=f"2026-01-01T00:0{idx}:00Z",
            )
        )
        traces.append(
            TraceEventV1(
                session_id=session_id,
                step_op="summarize_note",
                args_template={"style": "concise", "topic": f"topic-{idx}"},
                effect_row=("read_only",),
                latency_ms=6.0,
                cost_usd=0.0,
                ok=True,
                timestamp_utc=f"2026-01-01T00:0{idx}:01Z",
            )
        )
    return traces


def _create_sample_vault(vault_dir: Path) -> dict[Path, bytes]:
    vault_dir.mkdir(parents=True, exist_ok=True)
    files: dict[Path, bytes] = {}
    notes = {
        "architecture.md": (
            "---\n"
            "title: Architecture Overview\n"
            "tags: [architecture, design]\n"
            "scope: engineering\n"
            "---\n\n"
            "# Architecture Overview\n\n"
            "The system uses a composable algebra and references [[ledger]] for auditing.\n"
            "See also verification notes for static proofs.\n"
        ),
        "ledger.md": (
            "---\n"
            "title: Merkle Ledger\n"
            "tags: [ledger, architecture]\n"
            "scope: engineering\n"
            "---\n\n"
            "# Merkle Ledger\n\n"
            "Stores tamper-evident execution DAGs for time-travel replay.\n"
        ),
        "verification.md": (
            "---\n"
            "title: Verification\n"
            "tags: [verify, proofs]\n"
            "scope: engineering\n"
            "---\n\n"
            "# Verification\n\n"
            "Static effect, taint, and bounds verification before execution.\n"
        ),
    }
    for name, body in notes.items():
        note_path = vault_dir / name
        raw = body.encode("utf-8")
        note_path.write_bytes(raw)
        files[note_path] = raw
    return files


def _record_failing_ledger_run(store: MerkleLedgerStore, run_id: str) -> str:
    engine = TimeTravelReplayEngine(store)
    steps = [
        ReplayStepSpec(
            step_id="ingest",
            fn=lambda inp: {"x": int(inp.get("x", 1)) + 1, "ok": True},
            op_id="ingest",
            effect_row=("read_only",),
            idempotent=True,
        ),
        ReplayStepSpec(
            step_id="validate",
            fn=lambda inp: {"ok": False, "verdict": "ERROR", "received": inp},
            op_id="validate",
            effect_row=("read_only",),
            idempotent=True,
            depends_on=("ingest",),
        ),
        ReplayStepSpec(
            step_id="emit",
            fn=lambda inp: {"ok": bool(inp.get("ok", True)), "summary": inp},
            op_id="emit",
            effect_row=("read_only",),
            idempotent=True,
            depends_on=("validate",),
        ),
    ]
    recorded = engine.record_run(
        run_id=run_id,
        script_id="depot://tests/e2e-failing-run",
        steps=steps,
        initial_input={"x": 10},
    )
    return recorded.run_id


# ---------------------------------------------------------------------------
# 1. GitHub Issue #24 Regression Proof
# ---------------------------------------------------------------------------


def test_issue24_dynamic_namespace_discovery() -> None:
    """PackRegistry dynamically discovers all bundled pack namespaces."""
    registry = PackRegistry(discover_plugins=False)
    packs = registry.list_packs()
    discovered_namespaces = {entry["namespace"] for entry in packs}

    for ns in EXPECTED_BUNDLED_NAMESPACES:
        assert ns in discovered_namespaces, f"Missing bundled namespace: {ns}"  # noqa: S101

    for ns in NON_LEGACY_NAMESPACES:
        ns_packs = [p for p in packs if p["namespace"] == ns]
        assert ns_packs, f"Expected at least one pack in namespace {ns}"  # noqa: S101
        sample_uri = ns_packs[0]["uri"]
        resolved_path = registry.resolve_uri(sample_uri)
        assert resolved_path.is_file()  # noqa: S101
        manifest = registry.load_manifest(sample_uri)
        assert manifest.id  # noqa: S101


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
    assert "depot://acme/custom-pack" in uris  # noqa: S101

    assert depot_cli.main(["list", "--json"]) == 0  # noqa: S101
    list_payload = json.loads(capsys.readouterr().out)
    assert any(  # noqa: S101
        p["uri"] == "depot://acme/custom-pack" for p in list_payload["packs"]
    )

    assert depot_cli.main(["inspect", "depot://acme/custom-pack", "--json"]) == 0  # noqa: S101
    inspect_payload = json.loads(capsys.readouterr().out)
    assert inspect_payload["id"] == "acme/custom-pack"  # noqa: S101

    assert depot_cli.main(["run", "depot://acme/custom-pack", "--json"]) == 0  # noqa: S101
    run_payload = json.loads(capsys.readouterr().out)
    assert run_payload["status"] == "ok"  # noqa: S101
    assert run_payload["script_id"] == "acme/custom-pack"  # noqa: S101


# ---------------------------------------------------------------------------
# 2. Full Closed-Loop Cognitive Algebra End-to-End Test
# ---------------------------------------------------------------------------


def _verify_conformal_gate_step() -> None:
    gate = ConformalGateComb(
        judge=lambda _inp: {"probability": 0.92},
        min_calibration=3,
    )
    for _ in range(4):
        gate.observe_outcome(0.90, 1)
    gate_res = gate({"text": "hello"}, ExecContext())
    assert gate_res.ok is True  # noqa: S101
    assert isinstance(gate_res.value, dict)  # noqa: S101
    assert gate_res.value["decision"] in {"ACCEPT", "REJECT", "ESCALATE", "HOLD"}  # noqa: S101
    assert gate_res.value["receipt"]["decision"] == gate_res.value["decision"]  # noqa: S101


def _verify_studio_health(depot: Depot) -> None:
    server = depot.studio(port=0, start=True)
    try:
        with urllib.request.urlopen(f"{server.url}/api/health", timeout=5) as resp:  # noqa: S310
            assert resp.status == HTTP_OK  # noqa: S101
            health_body = json.loads(resp.read().decode("utf-8"))
            assert "ok" in health_body or "status" in health_body  # noqa: S101
    finally:
        server.stop()


def test_full_closed_loop_cognitive_algebra_e2e(tmp_path: Path) -> None:
    """Exercise the entire Cognitive Algebra loop in one connected Depot flow."""
    ledger_path = tmp_path / "ledger.db"
    vault_dir = tmp_path / "vault"
    _create_sample_vault(vault_dir)

    with Depot(ledger=ledger_path) as depot:
        # 1. Distill traces -> smartscript.v2.1 manifest
        traces = _build_synthetic_traces()
        compiled = depot.distill(
            traces,
            pack_id="depot://distilled/e2e-loop",
            min_occurrences=3,
        )
        assert compiled is not None  # noqa: S101
        assert compiled.manifest is not None  # noqa: S101
        assert compiled.manifest["schema_version"] == "smartscript.v2.1"  # noqa: S101

        run_receipt = DagExecutor(registry=depot.registry).execute(
            DagManifest.from_dict(compiled.manifest),
            context={"text": "hello"},
        )
        assert run_receipt.status == "ok"  # noqa: S101

        # 2. Static verification
        proof = depot.verify(compiled.manifest)
        assert proof.ok is True  # noqa: S101
        assert proof.certificate.verified is True  # noqa: S101

        # 3. E-Graph optimization
        opt = depot.optimize(compiled.manifest, profile="balanced")
        assert opt.verify_digest() is True  # noqa: S101
        assert opt.accepted is True  # noqa: S101

        # 4. Conformal calibrated gating
        _verify_conformal_gate_step()

        # 5. Async streaming
        async def _collect_stream() -> list[StreamEventV1]:
            return [
                ev
                async for ev in depot.stream(
                    compiled.manifest,
                    {"text": "hello"},
                    governor=AdaptiveBackpressureGovernor(),
                )
            ]

        events = asyncio.run(_collect_stream())
        assert events  # noqa: S101
        assert all(isinstance(ev, StreamEventV1) for ev in events)  # noqa: S101

        # 6. Merkle ledger record + Time-travel replay
        assert depot.ledger is not None  # noqa: S101
        failing_run_id = _record_failing_ledger_run(depot.ledger, "run-e2e-loop-1")
        diff = depot.replay(failing_run_id, fork_step=1, override={"x": 99, "ok": True})
        assert diff.verify_signature() is True  # noqa: S101
        assert diff.prefix_inclusion_proofs  # noqa: S101

        # 7. Causal blame attribution
        blame = depot.blame(failing_run_id)
        assert blame.verify() is True  # noqa: S101
        assert blame.ranked_attributions  # noqa: S101

        # 8. MAP-Elites evolution
        evo = depot.evolve(compiled.manifest, generations=2, offspring_per_gen=2)
        assert evo.verify_digest() is True  # noqa: S101
        assert evo.archive_size >= 1  # noqa: S101

        # 9. Studio HTTP /api/health
        _verify_studio_health(depot)

        # 10. Knowledge graph cone retrieval
        vkg = depot.graph(vault_dir)
        cone = vkg.cone_retrieve(query="architecture")
        assert cone.verify_digest() is True  # noqa: S101
        assert cone.entries  # noqa: S101

        # 11. Live Crucible s0_only
        crucible_report = depot.crucible(mode="s0_only")
        assert crucible_report.all_combinators_exercised is True  # noqa: S101
        assert crucible_report.verify_digest() is True  # noqa: S101


# ---------------------------------------------------------------------------
# 3. CLI Round-Trip Tests
# ---------------------------------------------------------------------------


def test_cli_frontier_commands_round_trip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All v0.3.0 frontier CLI commands exit 0 and emit valid JSON."""
    vault_dir = tmp_path / "cli_vault"
    original_files = _create_sample_vault(vault_dir)

    ledger_path = tmp_path / "cli_ledger.db"
    with MerkleLedgerStore(ledger_path) as store:
        run_id = _record_failing_ledger_run(store, "run-cli-rt-1")

    # verify
    assert depot_cli.main(["verify", "depot://bases/3gear-core", "--json"]) == 0  # noqa: S101
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["ok"] is True  # noqa: S101

    # optimize
    assert (  # noqa: S101
        depot_cli.main(
            ["optimize", "depot://bases/3gear-core", "--profile", "min_cost", "--json"]
        )
        == 0
    )
    opt_out = json.loads(capsys.readouterr().out)
    assert opt_out["profile"] == "min_cost"  # noqa: S101
    assert opt_out["accepted"] is True  # noqa: S101

    # graph --cone
    assert (  # noqa: S101
        depot_cli.main(["graph", str(vault_dir), "--cone", "architecture", "--json"]) == 0
    )
    cone_out = json.loads(capsys.readouterr().out)
    assert cone_out["entries"]  # noqa: S101

    # graph --wikilink --dry-run (must leave vault files byte-for-byte untouched)
    assert (  # noqa: S101
        depot_cli.main(["graph", str(vault_dir), "--wikilink", "--dry-run", "--json"]) == 0
    )
    wiki_out = json.loads(capsys.readouterr().out)
    assert wiki_out["dry_run"] is True  # noqa: S101
    for path, expected_bytes in original_files.items():
        assert path.read_bytes() == expected_bytes  # noqa: S101

    # crucible
    assert depot_cli.main(["crucible", "--mode", "s0_only", "--json"]) == 0  # noqa: S101
    crucible_out = json.loads(capsys.readouterr().out)
    assert crucible_out["all_combinators_exercised"] is True  # noqa: S101

    # replay
    assert (  # noqa: S101
        depot_cli.main(
            [
                "replay",
                run_id,
                "--ledger",
                str(ledger_path),
                "--fork-step",
                "1",
                "--override",
                '{"x": 99}',
                "--json",
            ]
        )
        == 0
    )
    replay_out = json.loads(capsys.readouterr().out)
    assert replay_out["original_run_id"] == run_id  # noqa: S101
    assert replay_out["fork_step_index"] == 1  # noqa: S101

    # blame
    assert (  # noqa: S101
        depot_cli.main(["blame", run_id, "--ledger", str(ledger_path), "--json"]) == 0
    )
    blame_out = json.loads(capsys.readouterr().out)
    assert blame_out["run_id"] == run_id  # noqa: S101
    assert blame_out["ranked_attributions"]  # noqa: S101

    # evolve
    assert (  # noqa: S101
        depot_cli.main(
            ["evolve", "default", "--generations", "2", "--offspring", "2", "--json"]
        )
        == 0
    )
    evolve_out = json.loads(capsys.readouterr().out)
    assert evolve_out["archive_size"] >= 1  # noqa: S101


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
                        "clientInfo": {"name": "e2e-suite", "version": "0.3.0"},
                    },
                }
            ]
        )
        assert proc.returncode == 0  # noqa: S101
        assert responses[0]["result"]["protocolVersion"] == version  # noqa: S101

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
    assert proc.returncode == 0  # noqa: S101
    tools = responses[0]["result"]["tools"]
    assert len(tools) == EXPECTED_MCP_TOOL_COUNT  # noqa: S101
    tool_map = {t["name"]: t for t in tools}
    for name in NEW_FRONTIER_MCP_TOOLS:
        assert name in tool_map  # noqa: S101
        assert tool_map[name]["inputSchema"]["type"] == "object"  # noqa: S101

    verify_res = responses[1]["result"]
    assert verify_res["isError"] is False  # noqa: S101
    verify_payload = json.loads(verify_res["content"][0]["text"])
    assert verify_payload["ok"] is True  # noqa: S101


def test_mcp_frontier_tools_aliases_and_airlock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Execute all 5 new frontier tools, verify parameter aliases, and prove airlock."""
    vault_dir = tmp_path / "mcp_vault"
    _create_sample_vault(vault_dir)

    ledger_path = tmp_path / "mcp_ledger.db"
    with MerkleLedgerStore(ledger_path) as store:
        run_id = _record_failing_ledger_run(store, "run-mcp-e2e-1")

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
        assert resp is not None  # noqa: S101
        return resp["result"]

    # 5 new frontier tools end-to-end
    r_verify = _call("depot_verify", {"target": "depot://bases/3gear-core"})
    assert r_verify["isError"] is False  # noqa: S101
    assert json.loads(r_verify["content"][0]["text"])["ok"] is True  # noqa: S101

    r_opt = _call(
        "depot_optimize",
        {
            "expr": {
                "op": "pipe",
                "steps": [
                    {"op": "invoke", "kind": "local", "name": "step_a"},
                    {"op": "invoke", "kind": "local", "name": "step_b"},
                ],
            },
            "profile": "balanced",
        },
    )
    assert r_opt["isError"] is False  # noqa: S101
    assert json.loads(r_opt["content"][0]["text"])["accepted"] is True  # noqa: S101

    r_replay = _call(
        "depot_replay",
        {
            "run_id": run_id,
            "ledger": str(ledger_path),
            "fork_step": 1,
            "override": {"x": 99},
        },
    )
    assert r_replay["isError"] is False  # noqa: S101
    assert json.loads(r_replay["content"][0]["text"])["original_run_id"] == run_id  # noqa: S101

    r_cone = _call(
        "depot_graph_cone",
        {"root": str(vault_dir), "query": "architecture"},
    )
    assert r_cone["isError"] is False  # noqa: S101
    assert json.loads(r_cone["content"][0]["text"])["entries"]  # noqa: S101

    r_blame = _call(
        "depot_blame",
        {"run_id": run_id, "ledger": str(ledger_path)},
    )
    assert r_blame["isError"] is False  # noqa: S101
    assert json.loads(r_blame["content"][0]["text"])["ranked_attributions"]  # noqa: S101

    # Parameter aliases on existing tools
    r_explain = _call("depot_explain", {"target": "depot://bases/3gear-core"})
    assert r_explain["isError"] is False  # noqa: S101

    r_viz = _call(
        "depot_visualize",
        {"target": "depot://bases/3gear-core", "format": "mermaid"},
    )
    assert r_viz["isError"] is False  # noqa: S101

    r_descend = _call(
        "depot_context_descend",
        {"root": str(vault_dir), "query": "architecture"},
    )
    assert r_descend["isError"] is False  # noqa: S101

    r_distill = _call(
        "depot_distill",
        {
            "traces": [t.to_dict() for t in _build_synthetic_traces()],
            "min_support": 3,
        },
    )
    assert r_distill["isError"] is False  # noqa: S101

    r_doctor = _call("depot_doctor", {"verbose": False})
    assert r_doctor["isError"] is False  # noqa: S101

    png_b64 = base64.b64encode(_make_png()).decode("ascii")
    r_still = _call(
        "depot_still_gate",
        {
            "image_base64": png_b64,
            "mime_type": "image/png",
            "question": "Is there a diagram?",
        },
    )
    assert r_still["isError"] is False  # noqa: S101
    assert "INTELLIGENCE_UNAVAILABLE" in r_still["content"][0]["text"]  # noqa: S101

    r_video = _call(
        "depot_video_judge",
        {
            "video_path": "https://example.invalid/sample.mp4",
            "question": "Describe the motion.",
        },
    )
    assert r_video["isError"] is False  # noqa: S101
    assert "INTELLIGENCE_UNAVAILABLE" in r_video["content"][0]["text"]  # noqa: S101

    # Fail-closed airlock blocks synthetic secrets
    for secret in (SYNTHETIC_OPENAI_SECRET, SYNTHETIC_GITHUB_SECRET):
        r_blocked = _call(
            "depot_visualize",
            {
                "manifest": {
                    "id": "airlock-test",
                    "name": f"leak-{secret}",
                    "steps": [],
                },
                "format": "json",
            },
        )
        assert r_blocked["isError"] is True  # noqa: S101
        text = r_blocked["content"][0]["text"]
        assert "AIRLOCK_VIOLATION" in text  # noqa: S101
        assert secret not in text  # noqa: S101


# ---------------------------------------------------------------------------
# 5. Cold-Start PEP 562 Lazy Import Proof (Fresh Subprocess)
# ---------------------------------------------------------------------------


def test_cold_start_pep562_lazy_import_subprocess() -> None:
    """Fresh Python subprocess verifies PEP 562 lazy loading and attribute resolution."""
    probe_code = """
import sys
import smartscript_depot

assert smartscript_depot.__version__ == "0.3.0", smartscript_depot.__version__

heavy_submodules = (
    "smartscript_depot.optimizer",
    "smartscript_depot.verification",
    "smartscript_depot.calibration",
    "smartscript_depot.runtime_async",
    "smartscript_depot.ledger",
    "smartscript_depot.causal",
    "smartscript_depot.evolution",
    "smartscript_depot.studio",
    "smartscript_depot.frontier",
)
loaded_eagerly = [m for m in heavy_submodules if m in sys.modules]
assert not loaded_eagerly, f"Eagerly loaded heavy submodules: {loaded_eagerly}"

resolved = [
    smartscript_depot.Depot,
    smartscript_depot.Comb,
    smartscript_depot.Pipe,
    smartscript_depot.optimize_expr,
    smartscript_depot.verify_manifest_static,
    smartscript_depot.StudioServer,
    smartscript_depot.diagnose_dag_failure,
]
assert all(obj is not None for obj in resolved)
print("PEP562_OK")
"""
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe_code],
        capture_output=True,
        text=True,
        env=_make_subprocess_env(),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"  # noqa: S101
    assert "PEP562_OK" in proc.stdout  # noqa: S101
