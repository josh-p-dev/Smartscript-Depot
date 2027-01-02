"""Tests for on-disk transparency log checkpoint and loopback-HTTP split-view crucible (#301)."""

from __future__ import annotations

import http.server
import json
import re
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.loopback_transparency_log_crucible import (
    VERIFICATION_TIER,
    LoopbackTransparencyLogCrucibleReceipt,
    run_loopback_transparency_log_crucible,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    RevocationTransparencyLog,
    SplitViewDetectedError,
    WitnessVerificationResult,
    load_checkpoint_from_disk,
    save_checkpoint_to_disk,
    verify_witness_against_checkpoint,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DO_ROUTER_MAX_LOC = 250


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


def _serve_witness(
    log: RevocationTransparencyLog,
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, int]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/checkpoint":
                self.send_response(404)
                self.end_headers()
                return
            query = urllib.parse.parse_qs(parsed.query)
            old_size = int(query.get("old_size", ["0"])[0])
            payload = {
                "checkpoint": log.checkpoint(timestamp_utc="2027-01-01T00:00:00+00:00").to_dict(),
                "consistency_proof": log.consistency_proof(old_size).to_dict(),
            }
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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
    return server, thread, port


def test_loopback_transparency_log_crucible_passes_and_shuts_down_cleanly() -> None:
    receipt = run_loopback_transparency_log_crucible()

    assert isinstance(receipt, LoopbackTransparencyLogCrucibleReceipt)
    assert receipt.passed is True, f"crucible failed: {receipt.failure_reason}"
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_and_http"
    assert receipt.honest_verified is True
    assert receipt.split_view_detected is True
    assert receipt.corrupt_checkpoint_rejected is True
    assert 0 < receipt.do_router_loc <= _DO_ROUTER_MAX_LOC
    assert receipt.failure_reason is None
    assert "Split-view detected" in receipt.split_view_diagnostic
    assert "consistency_proof_invalid" in receipt.split_view_diagnostic
    assert "integrity mismatch" in receipt.corrupt_checkpoint_diagnostic.lower()

    serialized = json.dumps(receipt.to_dict(), sort_keys=True)
    assert "live_verified_disk_and_http" in serialized

    for port in (receipt.honest_witness_port, receipt.split_view_witness_port):
        with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=1.0):
            pass


def test_split_view_witness_rejection_diagnostics_directly(tmp_path: Path) -> None:
    base_entries = [{"id": f"r{i}"} for i in range(4)]
    equivocated_entries = [{"id": f"r{i}"} for i in range(4)]
    equivocated_entries[0] = {"id": "tampered"}

    local_log = RevocationTransparencyLog(registry_id="direct-test", leaves=base_entries)
    equivocated_log = RevocationTransparencyLog(
        registry_id="direct-test",
        leaves=equivocated_entries,
    )

    cp_path = tmp_path / "cp.json"
    save_checkpoint_to_disk(local_log.checkpoint(timestamp_utc="2027-01-01T00:00:00+00:00"), cp_path)
    loaded_cp = load_checkpoint_from_disk(cp_path)

    server, thread, port = _serve_witness(equivocated_log)
    try:
        url = f"http://127.0.0.1:{port}/checkpoint"
        with pytest.raises(SplitViewDetectedError, match="equivocating_root_same_size"):
            verify_witness_against_checkpoint(
                loaded_cp,
                url,
                allow_loopback_only=True,
                raise_on_split_view=True,
            )

        result = verify_witness_against_checkpoint(
            loaded_cp,
            url,
            allow_loopback_only=True,
            raise_on_split_view=False,
        )
        assert isinstance(result, WitnessVerificationResult)
        assert result.consistent is False
        assert result.split_view_detected is True
        assert result.reason == "equivocating_root_same_size"
        assert result.to_dict()["split_view_detected"] is True
    finally:
        _stop_server(server, thread)


def test_corrupted_on_disk_checkpoint_fails_closed(tmp_path: Path) -> None:
    log = RevocationTransparencyLog(registry_id="corrupt-test", leaves=[{"id": "a"}])
    cp_path = tmp_path / "checkpoint.json"
    save_checkpoint_to_disk(log.checkpoint(timestamp_utc="2027-01-01T00:00:00+00:00"), cp_path)

    # 1. Tampered digest
    tampered_digest_path = tmp_path / "tampered_digest.json"
    data = json.loads(cp_path.read_text(encoding="utf-8"))
    data["integrity_sha384"] = "0" * 96
    tampered_digest_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(tampered_digest_path)

    # 2. Tampered checkpoint payload
    tampered_payload_path = tmp_path / "tampered_payload.json"
    data2 = json.loads(cp_path.read_text(encoding="utf-8"))
    data2["checkpoint"]["registry_id"] = "evil-registry"
    tampered_payload_path.write_text(json.dumps(data2), encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(tampered_payload_path)

    # 3. Malformed JSON
    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(CheckpointIntegrityError):
        load_checkpoint_from_disk(malformed_path)


def test_structural_invariants_do_router_no_fractalpus_no_invented_cap() -> None:
    do_router = _REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _DO_ROUTER_MAX_LOC

    owned_files = [
        _REPO_ROOT
        / "src"
        / "smartscript_depot"
        / "benchmarks"
        / "loopback_transparency_log_crucible.py",
        _REPO_ROOT
        / "src"
        / "smartscript_depot"
        / "security"
        / "revocation_transparency_log.py",
    ]
    invented_cap_re = re.compile(r"\b(HARD_CAP_\w+|MAX_WORKERS|MAX_TABS|clamp_\w+_concurrency)\b")
    for path in owned_files:
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), f"forbidden coupling in {path.name}"
        assert invented_cap_re.search(text) is None, f"invented cap token in {path.name}"
