"""Real on-disk bit-rot and loopback HTTP mirror auto-heal crucible tests (Issue #292)."""

from __future__ import annotations

import ast
import hashlib
import hmac
import http.server
import json
import re
import threading
import urllib.parse
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.disk_mirror_heal_crucible import (
    VERIFICATION_TIER,
    DiskMirrorHealCrucibleReceipt,
    main,
    run_disk_mirror_heal_crucible,
)
from smartscript_depot.mirror.mirror_integrity_healer import (
    heal_offline_mirror_from_http_replicas,
)

_MAX_ROUTER_LOC = 250


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _flip_byte(data: bytes) -> bytes:
    mutated = bytearray(data)
    mutated[0] ^= 0x01
    return bytes(mutated)


def _count_tmp_files(root: Path) -> int:
    return sum(1 for p in root.rglob("*") if p.is_file() and p.name.endswith(".tmp"))


def _write_blob_tree(root: Path) -> tuple[dict[str, bytes], dict[str, str]]:
    root.mkdir(parents=True, exist_ok=True)
    blobs: dict[str, bytes] = {
        "core/alpha.smartscript.json": b'{"id":"alpha","v":1}\n',
        "ext/beta.smartscript.json": b'{"id":"beta","v":1}\n',
        "ext/gamma.smartscript.json": b'{"id":"gamma","v":1}\n',
    }
    expected: dict[str, str] = {}
    for rel_posix, raw in blobs.items():
        target = root.joinpath(*rel_posix.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        expected[rel_posix] = _sha384_hex(raw)
    return blobs, expected


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


@contextmanager
def _http_replica(
    blobs: Mapping[str, bytes] | None,
    *,
    status_code: int = 200,
) -> Iterator[str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if status_code != 200 or blobs is None:
                body = b"unavailable"
                self.send_response(status_code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            rel = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path.lstrip("/"))
            payload = blobs.get(rel)
            if payload is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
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
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        _stop_server(server, thread)


def test_run_disk_mirror_heal_crucible_passes() -> None:
    receipt = run_disk_mirror_heal_crucible()
    assert isinstance(receipt, DiskMirrorHealCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.failure_reason is None
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_and_http"
    assert receipt.scanned_count == 5
    assert receipt.corrupt_detected_count == 1
    assert receipt.healed_count == 1
    assert receipt.quarantined_count == 1
    assert receipt.stray_temp_files == 0
    assert receipt.root_restored is True
    assert receipt.corrupted_root_sha384 != receipt.initial_root_sha384
    assert hmac.compare_digest(receipt.healed_root_sha384, receipt.initial_root_sha384)
    assert receipt.corrupt_replica_failed_closed is True
    assert receipt.quarantine_intact_on_failure is True
    assert 0 < receipt.do_router_loc <= _MAX_ROUTER_LOC
    assert receipt.clean_replica_port > 0
    assert receipt.corrupt_replica_port > 0

    parsed = json.loads(receipt.to_json())
    assert parsed["passed"] is True
    assert parsed["verification_tier"] == "live_verified_disk_and_http"


def test_cli_main_emits_passing_json_receipt(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["--blob-count", "4", "--indent", "2"])
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["passed"] is True
    assert payload["scanned_count"] == 4
    assert payload["healed_count"] == 1
    assert payload["stray_temp_files"] == 0


def test_http_heals_corrupt_and_missing_blobs(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    quarantine = tmp_path / "quarantine"
    blobs, expected = _write_blob_tree(mirror)

    corrupt_rel = "core/alpha.smartscript.json"
    missing_rel = "ext/beta.smartscript.json"
    corrupt_bytes = _flip_byte(blobs[corrupt_rel])
    (mirror / corrupt_rel).write_bytes(corrupt_bytes)
    (mirror / missing_rel).unlink()

    with _http_replica(blobs) as replica_url:
        receipt = heal_offline_mirror_from_http_replicas(
            mirror,
            expected,
            replica_urls=[replica_url],
            quarantine_dir=quarantine,
        )

    assert receipt.healthy is True
    assert receipt.scanned_count == 3
    assert receipt.healthy_count == 1
    assert receipt.corrupt_detected_count == 1
    assert receipt.missing_detected_count == 1
    assert receipt.healed_count == 2
    assert receipt.unhealed_count == 0
    assert (mirror / corrupt_rel).read_bytes() == blobs[corrupt_rel]
    assert (mirror / missing_rel).read_bytes() == blobs[missing_rel]
    assert len(receipt.quarantined_paths) == 1
    assert Path(receipt.quarantined_paths[0]).read_bytes() == corrupt_bytes
    assert _count_tmp_files(mirror) == 0


def test_http_failover_from_corrupt_and_503_to_clean_replica(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    quarantine = tmp_path / "quarantine"
    blobs, expected = _write_blob_tree(mirror)

    victim_rel = "ext/gamma.smartscript.json"
    corrupt_bytes = _flip_byte(blobs[victim_rel])
    (mirror / victim_rel).write_bytes(corrupt_bytes)

    corrupt_blobs = dict(blobs)
    corrupt_blobs[victim_rel] = corrupt_bytes

    with (
        _http_replica(corrupt_blobs) as bad_url,
        _http_replica(None, status_code=503) as down_url,
        _http_replica(blobs) as good_url,
    ):
        receipt = heal_offline_mirror_from_http_replicas(
            mirror,
            expected,
            replica_urls=[bad_url, down_url, good_url],
            quarantine_dir=quarantine,
        )

    assert receipt.healthy is True
    assert receipt.healed_count == 1
    assert (mirror / victim_rel).read_bytes() == blobs[victim_rel]
    healed = [entry for entry in receipt.entries if entry.path == victim_rel]
    assert len(healed) == 1
    assert healed[0].repaired_from is not None
    assert healed[0].repaired_from.startswith(good_url)
    assert _count_tmp_files(mirror) == 0


@pytest.mark.parametrize("mode", ["corrupt", "http_503"])
def test_http_only_bad_replica_fails_closed_with_quarantine_intact(
    tmp_path: Path,
    mode: str,
) -> None:
    mirror = tmp_path / "mirror"
    quarantine = tmp_path / "quarantine"
    blobs, expected = _write_blob_tree(mirror)

    victim_rel = "core/alpha.smartscript.json"
    corrupt_bytes = _flip_byte(blobs[victim_rel])
    (mirror / victim_rel).write_bytes(corrupt_bytes)

    corrupt_blobs = dict(blobs)
    corrupt_blobs[victim_rel] = corrupt_bytes

    ctx = (
        _http_replica(corrupt_blobs)
        if mode == "corrupt"
        else _http_replica(None, status_code=503)
    )
    with ctx as replica_url:
        receipt = heal_offline_mirror_from_http_replicas(
            mirror,
            expected,
            replica_urls=[replica_url],
            quarantine_dir=quarantine,
        )

    assert receipt.healthy is False
    assert receipt.healed_count == 0
    assert receipt.unhealed_count == 1
    assert victim_rel in receipt.unhealed_paths
    assert len(receipt.quarantined_paths) == 1
    assert Path(receipt.quarantined_paths[0]).read_bytes() == corrupt_bytes
    assert _count_tmp_files(mirror) == 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com:8080",
        "https://localhost:8443",
        "ftp://127.0.0.1:2121",
        "http://127.0.0.1:8080/with space",
        "http://127.0.0.1:8080?foo=bar",
    ],
)
def test_rejects_non_loopback_or_invalid_replica_urls(
    tmp_path: Path,
    bad_url: str,
) -> None:
    mirror = tmp_path / "mirror"
    _, expected = _write_blob_tree(mirror)
    receipt = heal_offline_mirror_from_http_replicas(
        mirror,
        expected,
        replica_urls=[bad_url],
        allow_loopback_only=True,
    )
    assert receipt.healthy is False
    assert any(err.startswith("INVALID_REPLICA_URL:") for err in receipt.errors)


def test_static_invariants_for_modified_and_new_modules() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    router_path = repo_root / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert len(router_path.read_text(encoding="utf-8").splitlines()) <= _MAX_ROUTER_LOC

    targets = [
        repo_root / "src" / "smartscript_depot" / "mirror" / "mirror_integrity_healer.py",
        repo_root / "src" / "smartscript_depot" / "benchmarks" / "disk_mirror_heal_crucible.py",
    ]
    invented_cap_re = re.compile(
        r"\b(?:HARD_CAP_\w+|MAX_WORKERS|MAX_TABS|clamp_\w*_concurrency)\b"
    )
    eta_re = re.compile(r"\bETA\b")

    for target in targets:
        source = target.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(target))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "fractalpus"
                    assert not alias.name.startswith("fractalpus.")
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module != "fractalpus"
                assert not node.module.startswith("fractalpus.")
        assert invented_cap_re.search(source) is None
        assert eta_re.search(source) is None
