from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any

import pytest

from smartscript_depot.core.verdicts import SmartScriptRunReceipt
from smartscript_depot.studio.frontend import render_studio_html
from smartscript_depot.studio.server import StudioSecurityError, StudioServer

_EXTERNAL_CDN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']https?://""", re.IGNORECASE),
    re.compile(r"""<link\b[^>]*\bhref\s*=\s*["']https?://""", re.IGNORECASE),
    re.compile(r"""\b(?:src|href)\s*=\s*["']https?://""", re.IGNORECASE),
    re.compile(r"""@import\s+(?:url\()?["']?https?://""", re.IGNORECASE),
    re.compile(r"""url\(\s*["']?https?://""", re.IGNORECASE),
)

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""[A-Za-z]:\\Users\\""", re.IGNORECASE),
    re.compile("/" + "Users" + "/"),
    re.compile(r"""/home/"""),
)

_REQUIRED_CAPABILITIES: tuple[str, ...] = (
    "visualize",
    "optimizer",
    "verification",
    "calibration",
    "ledger",
    "runtime_async",
    "causal",
)


@pytest.fixture()
def studio_server() -> StudioServer:
    with StudioServer(host="127.0.0.1", port=0, heartbeat_interval_s=1.0) as server:
        yield server


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        req_headers: dict[str, str] = {}
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(payload))
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _read_sse_frame(
    resp: http.client.HTTPResponse,
    *,
    deadline: float,
) -> tuple[str | None, dict[str, Any] | None, bytes]:
    """Read a single SSE frame terminated by a blank line."""
    raw_chunks: list[bytes] = []
    event_name: str | None = None
    data_lines: list[str] = []

    while time.monotonic() < deadline:
        line_bytes = resp.readline()
        if not line_bytes:
            break
        raw_chunks.append(line_bytes)
        line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if event_name is not None or data_lines:
                payload_text = "\n".join(data_lines)
                parsed_data: dict[str, Any] | None = None
                if payload_text:
                    try:
                        loaded = json.loads(payload_text)
                        if isinstance(loaded, dict):
                            parsed_data = loaded
                    except json.JSONDecodeError:
                        parsed_data = {"raw": payload_text}
                return event_name, parsed_data, b"".join(raw_chunks)
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[len("event:") :].strip()
        elif line.startswith("data:"):
            data_lines.append(line[len("data:") :].strip())

    return event_name, None, b"".join(raw_chunks)


def test_get_root_html_zero_cdn_and_xss_escaping(studio_server: StudioServer) -> None:
    req = urllib.request.Request(f"{studio_server.url}/", method="GET")
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        status = resp.status
        content_type = resp.headers.get("Content-Type", "")
        html = resp.read().decode("utf-8")

    assert status == 200
    assert "text/html" in content_type.lower()
    lower_html = html.lower()
    assert "<html" in lower_html
    assert "smartscript" in lower_html
    assert "studio" in lower_html

    for pattern in _EXTERNAL_CDN_PATTERNS:
        match = pattern.search(html)
        assert match is None, f"External CDN/URL reference forbidden in Studio HTML: {match.group(0)!r}"

    xss_title = "<script>alert(1)</script>"
    rendered = render_studio_html(title=xss_title)
    assert xss_title not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered


def test_get_api_health(studio_server: StudioServer) -> None:
    status, headers, raw = _http_request(studio_server.port, "GET", "/api/health")
    assert status == 200
    assert "application/json" in headers.get("content-type", "")
    data = json.loads(raw.decode("utf-8"))
    assert data["status"] == "ok"
    assert isinstance(data["pack_count"], int) and data["pack_count"] >= 1
    capabilities = data["capabilities"]
    assert isinstance(capabilities, dict)
    for cap in _REQUIRED_CAPABILITIES:
        assert cap in capabilities, f"Missing capability {cap!r} in /api/health"


def test_get_api_packs_and_no_leaked_host_paths(studio_server: StudioServer) -> None:
    status, _, raw = _http_request(studio_server.port, "GET", "/api/packs")
    assert status == 200
    raw_text = raw.decode("utf-8")
    for pattern in _HOST_PATH_PATTERNS:
        assert pattern.search(raw_text) is None, f"Leaked host path matched {pattern.pattern!r}"

    data = json.loads(raw_text)
    packs = data["packs"]
    assert isinstance(packs, list) and len(packs) >= 1
    for pack in packs:
        assert "uri" in pack and isinstance(pack["uri"], str) and pack["uri"]
        assert "gears" in pack
        assert "effect_row" in pack


def test_get_api_pack_detail_plain_encoded_and_404(studio_server: StudioServer) -> None:
    for path in ("/api/packs/bases/3gear-core", "/api/packs/bases%2F3gear-core"):
        status, _, raw = _http_request(studio_server.port, "GET", path)
        assert status == 200, f"Expected 200 for {path}, got {status}: {raw!r}"
        detail = json.loads(raw.decode("utf-8"))
        assert isinstance(detail.get("manifest"), dict)
        assert isinstance(detail.get("ascii_tree"), str) and detail["ascii_tree"]
        assert isinstance(detail.get("mermaid"), str) and detail["mermaid"]
        graph = detail.get("graph")
        assert isinstance(graph, dict)
        assert isinstance(graph.get("nodes"), list)
        assert isinstance(graph.get("edges"), list)
        assert isinstance(graph.get("bounds"), dict)
        assert isinstance(detail.get("verification"), dict)

    status_404, _, _ = _http_request(studio_server.port, "GET", "/api/packs/does-not-exist/unknown-pack")
    assert status_404 == 404


def test_post_api_execute_pack_uri_and_adhoc_manifest(studio_server: StudioServer) -> None:
    # 1. Execute by pack URI in dry_run mode
    status, _, raw = _http_request(
        studio_server.port,
        "POST",
        "/api/execute",
        body={"pack_uri": "depot://bases/3gear-core", "mode": "dry_run"},
    )
    assert status == 200, f"Execute pack_uri failed: {raw!r}"
    data = json.loads(raw.decode("utf-8"))
    assert isinstance(data.get("receipt"), dict)
    receipt = SmartScriptRunReceipt.from_dict(data["receipt"])
    assert receipt.verify_signature() is True

    # 2. Execute ad-hoc smartscript.v2.1 manifest JSON in s0 mode
    detail_status, _, detail_raw = _http_request(studio_server.port, "GET", "/api/packs/bases/3gear-core")
    assert detail_status == 200
    adhoc_manifest = dict(json.loads(detail_raw.decode("utf-8"))["manifest"])
    adhoc_manifest["schema_version"] = "smartscript.v2.1"
    adhoc_manifest["id"] = "adhoc-studio-e2e"

    status2, _, raw2 = _http_request(
        studio_server.port,
        "POST",
        "/api/execute",
        body={"manifest": adhoc_manifest, "mode": "s0"},
    )
    assert status2 == 200, f"Execute ad-hoc manifest failed: {raw2!r}"
    data2 = json.loads(raw2.decode("utf-8"))
    assert isinstance(data2.get("receipt"), dict)
    receipt2 = SmartScriptRunReceipt.from_dict(data2["receipt"])
    assert receipt2.verify_signature() is True


def test_post_api_optimize_and_verify(studio_server: StudioServer) -> None:
    opt_status, _, opt_raw = _http_request(
        studio_server.port,
        "POST",
        "/api/optimize",
        body={"pack_uri": "depot://bases/3gear-core"},
    )
    assert opt_status == 200, f"/api/optimize failed: {opt_raw!r}"
    opt_data = json.loads(opt_raw.decode("utf-8"))
    assert isinstance(opt_data, dict)
    if opt_data.get("status") == "capability_unavailable" or opt_data.get("error") == "capability_unavailable":
        assert any(k in opt_data for k in ("baseline", "baseline_stats", "stats"))
    else:
        assert len(opt_data) > 0

    ver_status, _, ver_raw = _http_request(
        studio_server.port,
        "POST",
        "/api/verify",
        body={"pack_uri": "depot://bases/3gear-core"},
    )
    assert ver_status == 200, f"/api/verify failed: {ver_raw!r}"
    ver_data = json.loads(ver_raw.decode("utf-8"))
    assert isinstance(ver_data, dict) and len(ver_data) > 0


def test_live_sse_events_and_subscriber_cleanup(studio_server: StudioServer) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", studio_server.port, timeout=10.0)
    resp: http.client.HTTPResponse | None = None
    try:
        conn.request("GET", "/api/events", headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        assert resp.status == 200
        assert "text/event-stream" in (resp.getheader("Content-Type") or "").lower()

        # Initial heartbeat frame
        first_event, first_data, _ = _read_sse_frame(resp, deadline=time.monotonic() + 5.0)
        assert first_event == "heartbeat"
        assert isinstance(first_data, dict)
        assert studio_server.broker.subscriber_count >= 1

        # Trigger POST /api/execute concurrently
        exec_result: dict[str, Any] = {}

        def _trigger_execute() -> None:
            st, _, raw = _http_request(
                studio_server.port,
                "POST",
                "/api/execute",
                body={"pack_uri": "depot://bases/3gear-core", "mode": "dry_run"},
            )
            exec_result["status"] = st
            exec_result["raw"] = raw

        worker = threading.Thread(target=_trigger_execute, daemon=True)
        worker.start()

        required_events = {"step_start", "step_done", "verdict", "receipt_signed"}
        seen_events: set[str] = set()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not required_events.issubset(seen_events):
            ev_name, _, _ = _read_sse_frame(resp, deadline=deadline)
            if ev_name:
                seen_events.add(ev_name)

        worker.join(timeout=5.0)
        assert exec_result.get("status") == 200
        assert required_events.issubset(seen_events), (
            f"Missing SSE events: {required_events - seen_events}, seen={seen_events}"
        )
    finally:
        if resp is not None:
            resp.close()
        conn.close()

    # Wait for server handler to notice closed socket and clean up subscriber
    cleanup_deadline = time.monotonic() + 4.0
    while time.monotonic() < cleanup_deadline and studio_server.broker.subscriber_count > 0:
        time.sleep(0.05)
    assert studio_server.broker.subscriber_count == 0


def test_security_loopback_origin_and_host_enforcement(studio_server: StudioServer) -> None:
    with pytest.raises(StudioSecurityError):
        StudioServer(host="0.0.0.0", port=0)

    # Evil Origin -> 403 on GET /api/health
    st_get, _, _ = _http_request(
        studio_server.port,
        "GET",
        "/api/health",
        headers={"Origin": "https://evil.example"},
    )
    assert st_get == 403

    # Evil Origin -> 403 on POST /api/execute
    st_post, _, _ = _http_request(
        studio_server.port,
        "POST",
        "/api/execute",
        body={"pack_uri": "depot://bases/3gear-core", "mode": "dry_run"},
        headers={"Origin": "https://evil.example"},
    )
    assert st_post == 403

    # Evil Host -> 403
    st_host, _, _ = _http_request(
        studio_server.port,
        "GET",
        "/api/health",
        headers={"Host": "evil.example:1234"},
    )
    assert st_host == 403

    # Valid loopback Origin -> 200 with Access-Control-Allow-Origin echoed
    valid_origin = f"http://127.0.0.1:{studio_server.port}"
    st_ok, resp_headers, _ = _http_request(
        studio_server.port,
        "GET",
        "/api/health",
        headers={"Origin": valid_origin},
    )
    assert st_ok == 200
    assert resp_headers.get("access-control-allow-origin") == valid_origin


def test_airlock_secret_and_path_scrubbing_http_and_sse(studio_server: StudioServer) -> None:
    secret_sk = "sk-" + "syntheticsecret987654321"
    secret_ghp = "ghp_" + "syntheticToken12345678"
    secret_jev = "jev_" + "syntheticKey12345678"
    host_path = "C:" + "\\Users\\" + "alice\\private.txt"
    forbidden_literals = (secret_sk, secret_ghp, secret_jev, host_path)

    conn = http.client.HTTPConnection("127.0.0.1", studio_server.port, timeout=10.0)
    resp: http.client.HTTPResponse | None = None
    sse_raw_bytes = bytearray()
    try:
        conn.request("GET", "/api/events", headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        assert resp.status == 200
        # Consume initial heartbeat
        _, _, hb_bytes = _read_sse_frame(resp, deadline=time.monotonic() + 5.0)
        sse_raw_bytes.extend(hb_bytes)

        exec_holder: dict[str, Any] = {}

        def _run_execute() -> None:
            st, _, raw = _http_request(
                studio_server.port,
                "POST",
                "/api/execute",
                body={
                    "pack_uri": "depot://bases/3gear-core",
                    "mode": "dry_run",
                    "context": {
                        "api_key": secret_sk,
                        "gh_token": secret_ghp,
                        "jev_key": secret_jev,
                        "local_file": host_path,
                    },
                },
            )
            exec_holder["status"] = st
            exec_holder["raw"] = raw

        worker = threading.Thread(target=_run_execute, daemon=True)
        worker.start()

        deadline = time.monotonic() + 8.0
        saw_receipt = False
        while time.monotonic() < deadline and not saw_receipt:
            ev_name, _, frame_bytes = _read_sse_frame(resp, deadline=deadline)
            sse_raw_bytes.extend(frame_bytes)
            if ev_name == "receipt_signed":
                saw_receipt = True

        worker.join(timeout=5.0)
    finally:
        if resp is not None:
            resp.close()
        conn.close()

    assert exec_holder.get("status") == 200
    http_raw: bytes = exec_holder["raw"]
    http_text = http_raw.decode("utf-8", errors="replace")
    sse_text = bytes(sse_raw_bytes).decode("utf-8", errors="replace")

    for literal in forbidden_literals:
        assert literal.encode("utf-8") not in http_raw, f"Raw secret/path leaked in HTTP response: {literal!r}"
        assert literal not in http_text, f"Raw secret/path leaked in HTTP response text: {literal!r}"
        assert literal.encode("utf-8") not in sse_raw_bytes, f"Raw secret/path leaked in SSE stream: {literal!r}"
        assert literal not in sse_text, f"Raw secret/path leaked in SSE stream text: {literal!r}"

    combined = http_text + "\n" + sse_text
    if "[REDACTED_SECRET]" not in combined and "[REDACTED_PATH]" not in combined:
        # Also verify broker scrubbing directly if execute context is not echoed in receipt
        studio_server.broker.publish(
            "step_done",
            {"secret": secret_sk, "path": host_path},
        )
        recent = json.dumps(studio_server.broker.recent_events(limit=1))
        assert secret_sk not in recent
        assert host_path not in recent
        assert "[REDACTED_SECRET]" in recent
        assert "[REDACTED_PATH]" in recent

    data = json.loads(http_text)
    receipt = SmartScriptRunReceipt.from_dict(data["receipt"])
    assert receipt.verify_signature() is True
