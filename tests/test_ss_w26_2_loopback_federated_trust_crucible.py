"""Tests for loopback HTTP multi-org federated trust-bridge crucible (#305)."""

from __future__ import annotations

import ast
import hashlib
import http.server
import json
import re
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.loopback_federated_trust_crucible import (
    VERIFICATION_TIER,
    LoopbackFederatedTrustCrucibleReceipt,
    run_loopback_federated_trust_crucible,
)
from smartscript_depot.security.federated_trust_bridge import (
    CrossSignatureReceipt,
    TrustBridgePolicy,
    fetch_and_verify_federated_trust_bridge,
    sign_cross_signature_receipt,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DO_ROUTER_MAX_LOC = 250


def _serve_json_routes(
    routes: dict[str, dict[str, Any]],
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, int]:
    encoded = {
        path: json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        for path, payload in routes.items()
    }

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = encoded.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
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
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    return server, thread, port


def test_loopback_federated_trust_crucible_passes_and_shuts_down_cleanly() -> None:
    receipt = run_loopback_federated_trust_crucible()

    assert isinstance(receipt, LoopbackFederatedTrustCrucibleReceipt)
    assert receipt.passed is True, f"crucible failed: {receipt.failure_reason}"
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_loopback_http"
    assert receipt.valid_bundle_trusted is True
    assert receipt.impersonation_rejected is True
    assert receipt.expired_bridge_rejected is True
    assert "BRIDGE_NAMESPACE_OUT_OF_SCOPE" in receipt.impersonation_denial_codes
    assert "BRIDGE_EXPIRED" in receipt.expired_denial_codes
    assert 0 < receipt.do_router_loc <= _DO_ROUTER_MAX_LOC
    assert receipt.failure_reason is None

    serialized = json.dumps(receipt.to_dict(), sort_keys=True)
    assert "live_verified_loopback_http" in serialized

    with (
        pytest.raises(OSError),
        socket.create_connection(("127.0.0.1", receipt.partner_port), timeout=1.0),
    ):
        pass


def test_fetch_and_verify_rejects_self_authored_policy_swap_and_bad_urls() -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
    local_policy = TrustBridgePolicy(
        bridge_id="bridge-1",
        local_org_id="org-local",
        partner_org_id="org-partner",
        allowed_namespace_prefixes=("partner/safe",),
        max_hop_depth=1,
        expires_at_utc="2027-01-02T12:00:00Z",
    )
    evil_policy = TrustBridgePolicy(
        bridge_id="bridge-1",
        local_org_id="org-local",
        partner_org_id="org-partner",
        allowed_namespace_prefixes=("local/internal",),
        max_hop_depth=1,
        expires_at_utc="2027-01-02T12:00:00Z",
    )
    unsigned = CrossSignatureReceipt(
        bridge_id="bridge-1",
        issuer_org_id="org-partner",
        target_org_id="org-local",
        pack_id="evil-pack",
        org_namespace="local/internal/admin",
        pqc_algorithm="ML-DSA-87",
        digest_algorithm="SHA-384",
        payload_digest_sha384=hashlib.sha384(b"evil").hexdigest(),
        hop_depth=1,
        issued_at_utc="2027-01-01T11:00:00Z",
        verified=True,
    )
    signed_with_evil = sign_cross_signature_receipt(unsigned, evil_policy)

    server, thread, port = _serve_json_routes(
        {
            "/swap.json": {
                "policy": evil_policy.to_dict(),
                "receipt": signed_with_evil.to_dict(),
            }
        }
    )
    try:
        swapped = fetch_and_verify_federated_trust_bridge(
            f"http://127.0.0.1:{port}/swap.json",
            local_policy=local_policy,
            allow_loopback_only=True,
            now_utc=now,
        )
        assert swapped.trusted is False
        assert swapped.decision == "DENY"
        assert "BRIDGE_NAMESPACE_OUT_OF_SCOPE" in swapped.denial_codes
        assert "BRIDGE_SIGNATURE_TAMPERED" in swapped.denial_codes

        missing = fetch_and_verify_federated_trust_bridge(
            f"http://127.0.0.1:{port}/missing.json",
            local_policy=local_policy,
            allow_loopback_only=True,
            now_utc=now,
        )
        assert missing.trusted is False
        assert missing.decision == "DENY"
        assert "BRIDGE_TRANSPORT_ERROR" in missing.denial_codes
    finally:
        try:
            server.shutdown()
        finally:
            try:
                server.server_close()
            finally:
                thread.join(timeout=5.0)

    rejected_url = fetch_and_verify_federated_trust_bridge(
        "https://example.invalid/bridge.json",
        local_policy=local_policy,
        allow_loopback_only=True,
        now_utc=now,
    )
    assert rejected_url.trusted is False
    assert rejected_url.denial_codes == ("BRIDGE_URL_REJECTED",)


def test_structural_invariants_do_router_no_fractalpus_no_invented_cap() -> None:
    do_router = _REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _DO_ROUTER_MAX_LOC

    src_root = _REPO_ROOT / "src" / "smartscript_depot"
    invented_cap_re = re.compile(r"\b(HARD_CAP_\w+|MAX_WORKERS|MAX_TABS|clamp_\w+_concurrency)\b")
    for path in src_root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), (
                        f"forbidden import in {path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("fractalpus"), (
                    f"forbidden import in {path}"
                )

    for rel in (
        "benchmarks/loopback_federated_trust_crucible.py",
        "security/federated_trust_bridge.py",
    ):
        text = (src_root / rel).read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), f"forbidden coupling in {rel}"
        assert invented_cap_re.search(text) is None, f"invented cap token in {rel}"
