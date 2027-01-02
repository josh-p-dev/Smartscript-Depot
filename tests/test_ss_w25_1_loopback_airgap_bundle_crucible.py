"""Tests for SS-W25-1 (#300): live loopback HTTP air-gap mirror bundle crucible."""

from __future__ import annotations

import ast
import http.server
import threading
from pathlib import Path
from typing import Any

from smartscript_depot.benchmarks.loopback_airgap_bundle_crucible import (
    VERIFICATION_TIER,
    run_loopback_airgap_bundle_crucible,
)
from smartscript_depot.feed.airgap_mirror_bundle import (
    export_airgap_mirror_bundle,
    fetch_and_extract_http_airgap_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DO_ROUTER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
SHA384_HEX_LEN = 96
MAX_DO_ROUTER_LOC = 250


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


def _serve_single_endpoint(
    payload: bytes,
    *,
    status: int = 200,
    content_type: str = "application/gzip",
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}/bundle.tar.gz"


def _has_fractalpus_import(py_path: Path) -> bool:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                    return True
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module is not None
            and (node.module == "fractalpus" or node.module.startswith("fractalpus."))
        ):
            return True
    return False


def test_loopback_airgap_bundle_crucible_passes() -> None:
    receipt = run_loopback_airgap_bundle_crucible()

    assert receipt.passed is True, f"crucible failed: {receipt.failure_reason}"
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_and_http"
    assert receipt.server_port > 0
    assert len(receipt.bundle_sha384) == SHA384_HEX_LEN
    assert len(receipt.manifest_sha384) == SHA384_HEX_LEN
    assert 0 < receipt.do_router_loc <= MAX_DO_ROUTER_LOC
    assert receipt.timestamp_utc.endswith("+00:00")
    assert receipt.valid_bundle_extracted is True
    assert receipt.valid_files_matched is True
    assert receipt.corrupt_1byte_rejected is True
    assert receipt.corrupt_dest_empty is True
    assert receipt.http_503_rejected is True
    assert receipt.http_503_dest_empty is True
    assert receipt.stray_temp_files_found == 0
    assert receipt.failure_reason is None

    as_dict = receipt.to_dict()
    assert as_dict["passed"] is True
    assert as_dict["verification_tier"] == "live_verified_disk_and_http"
    assert as_dict["bundle_sha384"] == receipt.bundle_sha384
    assert as_dict["manifest_sha384"] == receipt.manifest_sha384


def test_adversarial_1byte_http_corruption_leaves_dest_empty(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    (packs_dir / "sample.smartscript.json").write_text('{"id":"sample"}', encoding="utf-8")
    bundle_path = tmp_path / "valid.tar.gz"
    export_receipt = export_airgap_mirror_bundle(bundle_path, packs_dir=packs_dir)

    raw = bytearray(bundle_path.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    corrupt_bytes = bytes(raw)

    dest_with_digest = tmp_path / "dest_with_digest"
    dest_without_digest = tmp_path / "dest_without_digest"
    dest_with_digest.mkdir()
    dest_without_digest.mkdir()

    server, thread, url = _serve_single_endpoint(corrupt_bytes)
    try:
        report_digest = fetch_and_extract_http_airgap_bundle(
            url,
            dest_with_digest,
            expected_bundle_sha384=export_receipt.bundle_sha384,
            allow_loopback_only=True,
        )
        report_no_digest = fetch_and_extract_http_airgap_bundle(
            url,
            dest_without_digest,
            allow_loopback_only=True,
        )
    finally:
        _stop_server(server, thread)

    assert report_digest.valid is False
    assert list(dest_with_digest.iterdir()) == []
    assert report_no_digest.valid is False
    assert list(dest_without_digest.iterdir()) == []


def test_http_503_failure_leaves_dest_empty(tmp_path: Path) -> None:
    dest_dir = tmp_path / "dest_503"
    dest_dir.mkdir()

    server, thread, url = _serve_single_endpoint(
        b"service unavailable",
        status=503,
        content_type="text/plain",
    )
    try:
        report = fetch_and_extract_http_airgap_bundle(
            url,
            dest_dir,
            allow_loopback_only=True,
        )
    finally:
        _stop_server(server, thread)

    assert report.valid is False
    assert any("503" in err for err in report.errors)
    assert list(dest_dir.iterdir()) == []


def test_rejects_disallowed_url_scheme_and_non_loopback(tmp_path: Path) -> None:
    dest_dir = tmp_path / "dest_rejected"
    dest_dir.mkdir()

    file_report = fetch_and_extract_http_airgap_bundle("file:///etc/passwd", dest_dir)
    assert file_report.valid is False
    assert list(dest_dir.iterdir()) == []

    remote_report = fetch_and_extract_http_airgap_bundle(
        "https://example.invalid/bundle.tar.gz",
        dest_dir,
        allow_loopback_only=True,
    )
    assert remote_report.valid is False
    assert list(dest_dir.iterdir()) == []


def test_repo_invariants_router_loc_and_zero_fractalpus_imports() -> None:
    loc = len(DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= MAX_DO_ROUTER_LOC

    touched_files = [
        REPO_ROOT / "src" / "smartscript_depot" / "benchmarks" / "loopback_airgap_bundle_crucible.py",
        REPO_ROOT / "src" / "smartscript_depot" / "feed" / "airgap_mirror_bundle.py",
        Path(__file__).resolve(),
    ]
    for path in touched_files:
        assert not _has_fractalpus_import(path), f"unexpected fractalpus import in {path.name}"
