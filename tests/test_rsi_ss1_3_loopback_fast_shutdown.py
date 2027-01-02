"""Fast-shutdown verification suite for loopback HTTP servers (RSI-SS1-3 / Issue #430)."""

from __future__ import annotations

import ast
import http.client
import http.server
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
_MAX_POLL_INTERVAL_S = 0.05
_MAX_CONCURRENT_TEARDOWN_S = 1.0
_DO_ROUTER_MAX_LOC = 250

_LOOPBACK_TEST_FILES = (
    "tests/test_bh_ss1_3_cli_and_fast_loopback_harness.py",
    "tests/test_ss_w22_1_loopback_http_federation_crucible.py",
    "tests/test_ss_w23_2_loopback_delta_sync_crucible.py",
    "tests/test_ss_w24_1_loopback_cdn_shard_crucible.py",
    "tests/test_ss_w24_2_disk_mirror_heal_crucible.py",
    "tests/test_ss_w25_1_loopback_airgap_bundle_crucible.py",
    "tests/test_ss_w25_2_loopback_transparency_log_crucible.py",
    "tests/test_ss_w26_1_loopback_quorum_ceremony_crucible.py",
    "tests/test_ss_w26_2_loopback_federated_trust_crucible.py",
)

_BENCHMARK_CRUCIBLE_FILES = (
    "src/smartscript_depot/benchmarks/disk_mirror_heal_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_airgap_bundle_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_cdn_shard_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_delta_sync_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_federated_trust_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_namespace_resolver_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_org_admission_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_quorum_ceremony_crucible.py",
    "src/smartscript_depot/benchmarks/loopback_transparency_log_crucible.py",
)


def _extract_poll_interval_from_thread_call(call: ast.Call) -> float | None:
    """Return numeric poll_interval from Thread(..., kwargs={'poll_interval': ...})."""
    for kw in call.keywords:
        if kw.arg == "kwargs" and isinstance(kw.value, ast.Dict):
            for key_node, val_node in zip(kw.value.keys, kw.value.values, strict=False):
                if (
                    isinstance(key_node, ast.Constant)
                    and key_node.value == "poll_interval"
                    and isinstance(val_node, ast.Constant)
                    and isinstance(val_node.value, (int, float))
                ):
                    return float(val_node.value)
    return None


def _is_serve_forever_target(call: ast.Call) -> bool:
    for kw in call.keywords:
        if (
            kw.arg == "target"
            and isinstance(kw.value, ast.Attribute)
            and kw.value.attr == "serve_forever"
        ):
            return True
    return False


def _audit_loopback_module(rel_path: str) -> list[str]:
    """AST-audit a file that spawns ThreadingHTTPServer / serve_forever threads."""
    path = REPO_ROOT / rel_path
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=rel_path)

    serve_forever_calls: list[ast.Call] = []
    has_daemon_threads = False
    has_server_close = False
    has_bounded_join = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if _is_serve_forever_target(node):
                serve_forever_calls.append(node)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "server_close":
                has_server_close = True
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "join"
                and any(kw.arg == "timeout" for kw in node.keywords)
            ):
                has_bounded_join = True
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "daemon_threads"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is True
                ):
                    has_daemon_threads = True

    if not serve_forever_calls:
        return []

    errors: list[str] = []
    for call in serve_forever_calls:
        poll = _extract_poll_interval_from_thread_call(call)
        if poll is None:
            errors.append(f"{rel_path}:{call.lineno}: missing explicit poll_interval in serve_forever Thread")
        elif poll > _MAX_POLL_INTERVAL_S:
            errors.append(
                f"{rel_path}:{call.lineno}: poll_interval={poll} exceeds {_MAX_POLL_INTERVAL_S}s"
            )
    if not has_daemon_threads:
        errors.append(f"{rel_path}: missing server.daemon_threads = True")
    if not has_server_close:
        errors.append(f"{rel_path}: missing server.server_close()")
    if not has_bounded_join:
        errors.append(f"{rel_path}: missing bounded thread.join(timeout=...)")
    return errors


def test_ast_guard_all_loopback_servers_use_fast_bounded_shutdown() -> None:
    all_targets = (*_LOOPBACK_TEST_FILES, *_BENCHMARK_CRUCIBLE_FILES)
    violations: list[str] = []
    for rel_path in all_targets:
        violations.extend(_audit_loopback_module(rel_path))
    assert violations == [], "Loopback shutdown hygiene violations:\n" + "\n".join(violations)


def test_live_concurrent_loopback_servers_teardown_subsecond_and_close_sockets() -> None:
    class _PingHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"pong"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server_count = 6
    servers: list[http.server.ThreadingHTTPServer] = []
    threads: list[threading.Thread] = []
    ports: list[int] = []

    try:
        for _ in range(server_count):
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PingHandler)
            srv.timeout = 5.0
            srv.daemon_threads = True
            thr = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            )
            thr.start()
            servers.append(srv)
            threads.append(thr)
            ports.append(int(srv.server_address[1]))

        # Exercise every live loopback server before teardown
        for port in ports:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("GET", "/ping")
                resp = conn.getresponse()
                assert resp.status == 200
                assert resp.read() == b"pong"
            finally:
                conn.close()

        t0 = time.monotonic()
        for srv, thr in zip(servers, threads, strict=True):
            try:
                srv.shutdown()
            finally:
                try:
                    srv.server_close()
                finally:
                    thr.join(timeout=5.0)
        elapsed_s = time.monotonic() - t0
    finally:
        for srv, thr in zip(servers, threads, strict=False):
            try:
                srv.server_close()
            finally:
                if thr.is_alive():
                    thr.join(timeout=1.0)

    assert elapsed_s < _MAX_CONCURRENT_TEARDOWN_S, (
        f"Concurrent teardown of {server_count} servers took {elapsed_s:.3f}s "
        f"(budget {_MAX_CONCURRENT_TEARDOWN_S}s)"
    )
    assert all(not thr.is_alive() for thr in threads), "Dangling server thread detected after shutdown"

    for port in ports:
        with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.5):
            pass


def test_do_router_untouched_and_within_loc_ceiling() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _DO_ROUTER_MAX_LOC
