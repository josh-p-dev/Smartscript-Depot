"""Tests for live loopback HTTP CDN shard failover crucible (SS-W24-1 / Issue #291)."""

from __future__ import annotations

import hashlib
import http.server
import importlib
import json
import re
import threading
from pathlib import Path
from typing import Any

from smartscript_depot.benchmarks.loopback_cdn_shard_crucible import (
    VERIFICATION_TIER,
    run_loopback_cdn_shard_crucible,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _cdn_verifier() -> Any:
    importlib.import_module("smartscript_depot.verification")
    return importlib.import_module("smartscript_depot.mirror.cdn_shard_verifier")


def _start_ephemeral_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}"


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


def _make_static_handler(
    *,
    status: int,
    body: bytes,
    header_sha384: str | None = None,
) -> type[http.server.BaseHTTPRequestHandler]:
    class _StaticHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if header_sha384 is not None:
                self.send_header("X-Depot-Shard-SHA384", header_sha384)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _StaticHandler


def _build_valid_shard_fixture() -> tuple[str, int, int, bytes, str]:
    verifier = _cdn_verifier()
    entries = [{"pack_id": f"pack-{idx:02d}", "version": "1.0.0"} for idx in range(8)]
    root = verifier.compute_shard_merkle_root(entries)
    proof = verifier.generate_cdn_shard_range_proof(entries, 0, 4)
    payload = json.dumps(
        {"entries": entries[:4], "range_proof": proof.to_dict()},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return root, len(entries), 0, payload, hashlib.sha384(payload).hexdigest()


def test_loopback_cdn_shard_crucible_passes_live_failover() -> None:
    receipt = run_loopback_cdn_shard_crucible(client_count=8, shard_count=4, entries_per_shard=4)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_loopback_http"
    assert receipt.edge_1_port > 0
    assert receipt.edge_2_port > 0
    assert receipt.edge_1_port != receipt.edge_2_port
    assert receipt.concurrent_clients == 8
    assert receipt.shards_verified == 8
    assert receipt.failover_count >= 8
    assert receipt.corrupt_edge_rejected is True
    assert receipt.all_corrupt_failed_closed is True
    assert 0 < receipt.do_router_loc <= 250
    assert receipt.failure_reason is None
    assert json.loads(receipt.to_json())["passed"] is True


def test_fetch_cdn_shard_http_1byte_corruption_fails_over_to_edge_2() -> None:
    root, total_entries, start_index, valid_body, valid_sha384 = _build_valid_shard_fixture()
    corrupt_body = bytearray(valid_body)
    corrupt_body[len(corrupt_body) // 2] ^= 0x01

    s1, t1, url1 = _start_ephemeral_server(
        _make_static_handler(status=200, body=bytes(corrupt_body))
    )
    s2, t2, url2 = _start_ephemeral_server(
        _make_static_handler(status=200, body=valid_body, header_sha384=valid_sha384)
    )
    try:
        receipt = _cdn_verifier().fetch_and_verify_cdn_shard_http(
            [url1, url2],
            expected_root_sha384=root,
            total_entries=total_entries,
            start_index=start_index,
            shard_path="/shards/0.json",
            allow_loopback_only=True,
        )
    finally:
        _stop_server(s1, t1)
        _stop_server(s2, t2)

    assert receipt.valid is True
    assert receipt.selected_edge_url == url2
    assert receipt.failover_used is True
    assert len(receipt.failed_edges) == 1
    assert receipt.failed_edges[0][0] == url1
    assert receipt.response_sha384 == valid_sha384


def test_fetch_cdn_shard_http_503_fails_over_to_edge_2() -> None:
    root, total_entries, start_index, valid_body, valid_sha384 = _build_valid_shard_fixture()

    s1, t1, url1 = _start_ephemeral_server(
        _make_static_handler(status=503, body=b"edge unavailable")
    )
    s2, t2, url2 = _start_ephemeral_server(
        _make_static_handler(status=200, body=valid_body, header_sha384=valid_sha384)
    )
    try:
        receipt = _cdn_verifier().fetch_and_verify_cdn_shard_http(
            [url1, url2],
            expected_root_sha384=root,
            total_entries=total_entries,
            start_index=start_index,
            shard_path="/shards/0.json",
            allow_loopback_only=True,
        )
    finally:
        _stop_server(s1, t1)
        _stop_server(s2, t2)

    assert receipt.valid is True
    assert receipt.selected_edge_url == url2
    assert receipt.failover_used is True
    assert receipt.failed_edges == ((url1, "HTTP_ERROR:503"),)


def test_fetch_cdn_shard_http_all_corrupt_fails_closed() -> None:
    root, total_entries, start_index, valid_body, _ = _build_valid_shard_fixture()
    corrupt_body = bytearray(valid_body)
    corrupt_body[len(corrupt_body) // 2] ^= 0x01

    s1, t1, url1 = _start_ephemeral_server(
        _make_static_handler(status=200, body=bytes(corrupt_body))
    )
    s2, t2, url2 = _start_ephemeral_server(
        _make_static_handler(status=200, body=bytes(corrupt_body))
    )
    try:
        receipt = _cdn_verifier().fetch_and_verify_cdn_shard_http(
            [url1, url2],
            expected_root_sha384=root,
            total_entries=total_entries,
            start_index=start_index,
            shard_path="/shards/0.json",
            allow_loopback_only=True,
        )
    finally:
        _stop_server(s1, t1)
        _stop_server(s2, t2)

    assert receipt.valid is False
    assert receipt.selected_edge_url is None
    assert len(receipt.failed_edges) == 2


def test_fetch_cdn_shard_http_rejects_non_loopback_host() -> None:
    root, total_entries, start_index, _, _ = _build_valid_shard_fixture()
    receipt = _cdn_verifier().fetch_and_verify_cdn_shard_http(
        ["https://cdn.example.invalid:443"],
        expected_root_sha384=root,
        total_entries=total_entries,
        start_index=start_index,
        shard_path="/shards/0.json",
        allow_loopback_only=True,
    )
    assert receipt.valid is False
    assert receipt.selected_edge_url is None
    assert receipt.failed_edges == (
        ("https://cdn.example.invalid:443", "NON_LOOPBACK_EDGE_HOST:cdn.example.invalid"),
    )


def test_static_invariants_do_router_and_no_forbidden_patterns() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert len(do_router.read_text(encoding="utf-8").splitlines()) <= 250

    target_files = [
        REPO_ROOT / "src" / "smartscript_depot" / "mirror" / "cdn_shard_verifier.py",
        REPO_ROOT / "src" / "smartscript_depot" / "benchmarks" / "loopback_cdn_shard_crucible.py",
    ]
    invented_cap_re = re.compile(r"\b(HARD_CAP_|MAX_WORKERS|MAX_TABS|clamp_\w*_concurrency)\b")
    eta_re = re.compile(r"\bETA\b")

    for path in target_files:
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text
        assert not invented_cap_re.search(text), f"Invented cap pattern in {path.name}"
        assert not eta_re.search(text), f"ETA string in {path.name}"
