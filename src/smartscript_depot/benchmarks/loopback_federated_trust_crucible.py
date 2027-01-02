"""Real loopback ThreadingHTTPServer multi-org federated trust-bridge crucible.

Spins up ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` partner
org endpoints serving signed SHA-384 trust-bridge bundles and verifies:
1. Valid scoped partner bundle fetched over real loopback HTTP passes
   verification (``trusted=True``, ``decision="ALLOW"``).
2. Out-of-scope / impersonated internal namespace fails closed
   (``BRIDGE_NAMESPACE_OUT_OF_SCOPE``).
3. Expired trust bridge fails closed (``BRIDGE_EXPIRED``).

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.security.federated_trust_bridge import (
    CrossSignatureReceipt,
    TrustBridgePolicy,
    fetch_and_verify_federated_trust_bridge,
    sign_cross_signature_receipt,
)

VERIFICATION_TIER = "live_verified_loopback_http"
_FIXED_NOW_UTC = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
_FIXED_ISSUED_UTC = "2027-01-01T11:00:00Z"
_VALID_EXPIRES_UTC = "2027-01-02T12:00:00Z"
_EXPIRED_EXPIRES_UTC = "2027-01-01T11:30:00Z"


@dataclass(frozen=True)
class LoopbackFederatedTrustCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP multi-org trust-bridge crucible run."""

    passed: bool
    verification_tier: str
    partner_port: int
    valid_bundle_trusted: bool
    impersonation_rejected: bool
    expired_bridge_rejected: bool
    do_router_loc: int
    timestamp_utc: str
    valid_policy_digest_sha384: str = ""
    impersonation_denial_codes: tuple[str, ...] = ()
    expired_denial_codes: tuple[str, ...] = ()
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "partner_port": self.partner_port,
            "valid_bundle_trusted": self.valid_bundle_trusted,
            "impersonation_rejected": self.impersonation_rejected,
            "expired_bridge_rejected": self.expired_bridge_rejected,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "valid_policy_digest_sha384": self.valid_policy_digest_sha384,
            "impersonation_denial_codes": list(self.impersonation_denial_codes),
            "expired_denial_codes": list(self.expired_denial_codes),
            "failure_reason": self.failure_reason,
        }


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _make_signed_bundle(
    *,
    policy: TrustBridgePolicy,
    org_namespace: str,
    pack_id: str,
    pqc_algorithm: str = "ML-DSA-87",
) -> bytes:
    payload_digest = hashlib.sha384(f"{pack_id}:{org_namespace}".encode()).hexdigest()
    unsigned = CrossSignatureReceipt(
        bridge_id=policy.bridge_id,
        issuer_org_id=policy.partner_org_id,
        target_org_id=policy.local_org_id,
        pack_id=pack_id,
        org_namespace=org_namespace,
        pqc_algorithm=pqc_algorithm,
        digest_algorithm="SHA-384",
        payload_digest_sha384=payload_digest,
        hop_depth=1,
        issued_at_utc=_FIXED_ISSUED_UTC,
        verified=True,
    )
    signed = sign_cross_signature_receipt(unsigned, policy)
    return _canonical_json_bytes({"policy": policy.to_dict(), "receipt": signed.to_dict()})


def _make_partner_handler(
    routes: dict[str, bytes],
) -> type[http.server.BaseHTTPRequestHandler]:
    class _PartnerHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = routes.get(self.path)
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

    return _PartnerHandler


def run_loopback_federated_trust_crucible(
    *,
    timeout_s: float = 10.0,
) -> LoopbackFederatedTrustCrucibleReceipt:
    """Execute the live loopback HTTP multi-org federated trust-bridge crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()

    valid_policy = TrustBridgePolicy(
        bridge_id="bridge-acme-partner",
        local_org_id="org-acme",
        partner_org_id="org-partner",
        allowed_namespace_prefixes=("partner/tools",),
        max_hop_depth=1,
        expires_at_utc=_VALID_EXPIRES_UTC,
    )
    expired_policy = TrustBridgePolicy(
        bridge_id="bridge-acme-partner-expired",
        local_org_id="org-acme",
        partner_org_id="org-partner",
        allowed_namespace_prefixes=("partner/tools",),
        max_hop_depth=1,
        expires_at_utc=_EXPIRED_EXPIRES_UTC,
    )

    routes = {
        "/bridge/valid.json": _make_signed_bundle(
            policy=valid_policy,
            org_namespace="partner/tools/audit",
            pack_id="partner-audit-pack",
        ),
        "/bridge/impersonated.json": _make_signed_bundle(
            policy=valid_policy,
            org_namespace="acme/internal/secrets",
            pack_id="spoofed-internal-pack",
        ),
        "/bridge/expired.json": _make_signed_bundle(
            policy=expired_policy,
            org_namespace="partner/tools/audit",
            pack_id="expired-partner-pack",
        ),
    }

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_partner_handler(routes))
    server.timeout = 5.0
    server.daemon_threads = True
    partner_port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()

    base_url = f"http://127.0.0.1:{partner_port}"
    valid_bundle_trusted = False
    impersonation_rejected = False
    expired_bridge_rejected = False
    impersonation_denial_codes: tuple[str, ...] = ()
    expired_denial_codes: tuple[str, ...] = ()
    failure_reasons: list[str] = []

    try:
        valid_result = fetch_and_verify_federated_trust_bridge(
            f"{base_url}/bridge/valid.json",
            local_policy=valid_policy,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            now_utc=_FIXED_NOW_UTC,
        )
        valid_bundle_trusted = valid_result.trusted and valid_result.decision == "ALLOW"
        if not valid_bundle_trusted:
            failure_reasons.append(f"valid_bundle_denied:{','.join(valid_result.denial_codes)}")

        impersonation_result = fetch_and_verify_federated_trust_bridge(
            f"{base_url}/bridge/impersonated.json",
            local_policy=valid_policy,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            now_utc=_FIXED_NOW_UTC,
        )
        impersonation_denial_codes = impersonation_result.denial_codes
        impersonation_rejected = (
            not impersonation_result.trusted
            and impersonation_result.decision == "DENY"
            and "BRIDGE_NAMESPACE_OUT_OF_SCOPE" in impersonation_result.denial_codes
        )
        if not impersonation_rejected:
            failure_reasons.append("impersonation_not_rejected")

        expired_result = fetch_and_verify_federated_trust_bridge(
            f"{base_url}/bridge/expired.json",
            local_policy=expired_policy,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            now_utc=_FIXED_NOW_UTC,
        )
        expired_denial_codes = expired_result.denial_codes
        expired_bridge_rejected = (
            not expired_result.trusted
            and expired_result.decision == "DENY"
            and "BRIDGE_EXPIRED" in expired_result.denial_codes
        )
        if not expired_bridge_rejected:
            failure_reasons.append("expired_bridge_not_rejected")
    finally:
        try:
            server.shutdown()
        finally:
            try:
                server.server_close()
            finally:
                thread.join(timeout=5.0)

    if not (0 < do_router_loc <= 250):
        failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

    passed = (
        valid_bundle_trusted
        and impersonation_rejected
        and expired_bridge_rejected
        and 0 < do_router_loc <= 250
    )

    return LoopbackFederatedTrustCrucibleReceipt(
        passed=passed,
        verification_tier=VERIFICATION_TIER,
        partner_port=partner_port,
        valid_bundle_trusted=valid_bundle_trusted,
        impersonation_rejected=impersonation_rejected,
        expired_bridge_rejected=expired_bridge_rejected,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        valid_policy_digest_sha384=valid_policy.policy_digest_sha384,
        impersonation_denial_codes=impersonation_denial_codes,
        expired_denial_codes=expired_denial_codes,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackFederatedTrustCrucibleReceipt",
    "run_loopback_federated_trust_crucible",
]
