"""Real loopback ThreadingHTTPServer org-admission & policy enforcement crucible.

Spins up an ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` that
exercises ``smartscript_depot.security.org_admission_controller`` end to end
over real loopback HTTP sockets using Python 3.11+ standard library modules.

Verifies:
1. Allow path: valid org namespace, PQC signature quorum, SHA-384 SBOM digest,
   and capability risk within ceiling -> HTTP 200 with deterministic SHA-384
   attestation receipt.
2. Fail-closed deny paths (HTTP 403 with machine-readable ``failed_rules``):
   - Disallowed org namespace (default-deny).
   - Revoked signer rejection.
   - Tampered / mismatched SHA-384 SBOM or request attestation digest.
   - Capability risk ceiling exceeded.
3. Concurrent loopback HTTP stress via ``concurrent.futures.ThreadPoolExecutor``
   with caller-configurable worker count defaulting to ``os.cpu_count() or 4``.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import http.client
import http.server
import json
import os
import threading
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from smartscript_depot.security.org_admission_controller import (
    OrgAdmissionController,
    OrgAdmissionPolicy,
    PackAdmissionRequest,
    PqcSignatureRecord,
    SbomMetadata,
)

VERIFICATION_TIER = "live_verified_loopback_http"
ADMISSION_ENDPOINT = "/v1/admissions/evaluate"
ATTESTATION_HEADER = "X-Depot-Attestation-SHA384"
_DEFAULT_REVOKED_SIGNERS: frozenset[str] = frozenset({"signer-revoked-01"})


@dataclass(frozen=True)
class LoopbackOrgAdmissionCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP org-admission crucible."""

    passed: bool
    verification_tier: str
    server_port: int
    concurrent_workers: int
    admitted_count: int
    denied_count: int
    disallowed_org_rejected: bool
    revoked_signer_rejected: bool
    tampered_sha384_rejected: bool
    capability_ceiling_rejected: bool
    policy_digest_sha384: str
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "server_port": self.server_port,
            "concurrent_workers": self.concurrent_workers,
            "admitted_count": self.admitted_count,
            "denied_count": self.denied_count,
            "disallowed_org_rejected": self.disallowed_org_rejected,
            "revoked_signer_rejected": self.revoked_signer_rejected,
            "tampered_sha384_rejected": self.tampered_sha384_rejected,
            "capability_ceiling_rejected": self.capability_ceiling_rejected,
            "policy_digest_sha384": self.policy_digest_sha384,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def compute_sbom_digest_sha384(sbom: SbomMetadata) -> str:
    """Compute the deterministic SHA-384 digest over canonical SBOM fields."""
    canonical = json.dumps(
        {
            "bom_format": sbom.bom_format,
            "spec_version": sbom.spec_version,
            "components": list(sbom.components),
            "serial_number": sbom.serial_number,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def compute_attestation_receipt_sha384(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-384 attestation receipt for an admission response."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def build_default_policy() -> OrgAdmissionPolicy:
    """Build the default strict org-admission policy for the crucible."""
    return OrgAdmissionPolicy(
        policy_id="org-admission-loopback-v1",
        allowed_org_namespaces=("org.acme.*", "org.trusted.core"),
        min_pqc_quorum=2,
        allowed_pqc_algorithms=("ML-DSA-87", "ML-DSA-65", "SLH-DSA"),
        max_capability_risk="fs_write",
        forbidden_capabilities=("secret_access",),
        require_sbom=True,
        required_sbom_format="CycloneDX",
        min_sbom_components=2,
        require_sbom_digest=True,
    )


def build_valid_admission_request(
    *,
    pack_id: str = "org.acme.packs/audit-runner",
    org_namespace: str = "org.acme.platform",
) -> PackAdmissionRequest:
    """Build a valid PackAdmissionRequest satisfying the default policy."""
    base_sbom = SbomMetadata(
        bom_format="CycloneDX",
        spec_version="1.6",
        components=("pkg:pypi/smartscript-depot@0.3.0", "pkg:generic/stdlib-runtime@3.11"),
        serial_number=f"urn:uuid:sbom-{pack_id}",
    )
    sbom_digest = compute_sbom_digest_sha384(base_sbom)
    sbom = SbomMetadata(
        bom_format=base_sbom.bom_format,
        spec_version=base_sbom.spec_version,
        components=base_sbom.components,
        digest_sha384=sbom_digest,
        serial_number=base_sbom.serial_number,
    )
    return PackAdmissionRequest(
        pack_id=pack_id,
        org_namespace=org_namespace,
        pqc_signatures=(
            PqcSignatureRecord(
                signer_id="signer-alpha-01",
                algorithm="ML-DSA-87",
                verified=True,
                signature_digest=hashlib.sha384(f"sig-alpha-{pack_id}".encode()).hexdigest(),
            ),
            PqcSignatureRecord(
                signer_id="signer-beta-02",
                algorithm="ML-DSA-65",
                verified=True,
                signature_digest=hashlib.sha384(f"sig-beta-{pack_id}".encode()).hexdigest(),
            ),
        ),
        capabilities=("read_only", "fs_write"),
        sbom=sbom,
        risk_level="low",
    )


def _merge_failed_rules(*rule_groups: list[str] | tuple[str, ...]) -> list[str]:
    merged: list[str] = []
    for group in rule_groups:
        for code in group:
            if code not in merged:
                merged.append(code)
    return merged


def _make_admission_handler(
    *,
    controller: OrgAdmissionController,
    revoked_signers: frozenset[str],
) -> type[http.server.BaseHTTPRequestHandler]:
    normalized_revoked = frozenset(s.strip().lower() for s in revoked_signers if s.strip())

    class _OrgAdmissionHandler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self) -> None:
            if self.path != ADMISSION_ENDPOINT:
                self._send_json(404, {"error": "not_found"})
                return

            content_length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(content_length)
            expected_body_sha384 = hashlib.sha384(raw_body).hexdigest()
            header_sha384 = (self.headers.get(ATTESTATION_HEADER) or "").strip().lower()

            extra_failed: list[str] = []
            if not header_sha384 or not hmac.compare_digest(header_sha384, expected_body_sha384):
                extra_failed.append("ATTESTATION_DIGEST_MISMATCH")

            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = {
                    "decision": "REJECT",
                    "admitted": False,
                    "failed_rules": _merge_failed_rules(["MALFORMED_REQUEST_JSON"], extra_failed),
                    "evaluated_at_utc": datetime.now(UTC).isoformat(),
                    "policy_digest_sha384": controller.policy.policy_digest_sha384,
                    "pack_id": "",
                    "org_namespace": "",
                }
                payload["attestation_receipt_sha384"] = compute_attestation_receipt_sha384(payload)
                self._send_json(403, payload)
                return

            if not isinstance(parsed, dict):
                payload = {
                    "decision": "REJECT",
                    "admitted": False,
                    "failed_rules": _merge_failed_rules(["MALFORMED_REQUEST_JSON"], extra_failed),
                    "evaluated_at_utc": datetime.now(UTC).isoformat(),
                    "policy_digest_sha384": controller.policy.policy_digest_sha384,
                    "pack_id": "",
                    "org_namespace": "",
                }
                payload["attestation_receipt_sha384"] = compute_attestation_receipt_sha384(payload)
                self._send_json(403, payload)
                return

            request = PackAdmissionRequest.from_dict(parsed)

            sanitized_sigs: list[PqcSignatureRecord] = []
            for sig in request.pqc_signatures:
                if sig.signer_id.strip().lower() in normalized_revoked:
                    if "PQC_SIGNER_REVOKED" not in extra_failed:
                        extra_failed.append("PQC_SIGNER_REVOKED")
                    sanitized_sigs.append(
                        PqcSignatureRecord(
                            signer_id=sig.signer_id,
                            algorithm=sig.algorithm,
                            verified=False,
                            signature_digest=sig.signature_digest,
                        )
                    )
                else:
                    sanitized_sigs.append(sig)

            if request.sbom is not None and controller.policy.require_sbom_digest:
                expected_sbom_sha384 = compute_sbom_digest_sha384(request.sbom)
                provided_sbom_sha384 = request.sbom.digest_sha384.strip().lower()
                if provided_sbom_sha384 and not hmac.compare_digest(
                    provided_sbom_sha384,
                    expected_sbom_sha384,
                ):
                    extra_failed.append("SBOM_DIGEST_MISMATCH")

            effective_request = PackAdmissionRequest(
                pack_id=request.pack_id,
                org_namespace=request.org_namespace,
                pqc_signatures=tuple(sanitized_sigs),
                capabilities=request.capabilities,
                sbom=request.sbom,
                risk_level=request.risk_level,
                cross_signature_receipt=request.cross_signature_receipt,
            )
            decision = controller.evaluate(effective_request)
            failed_rules = _merge_failed_rules(decision.failed_rules, extra_failed)
            admitted = len(failed_rules) == 0

            response_body: dict[str, Any] = {
                "decision": "ADMIT" if admitted else "REJECT",
                "admitted": admitted,
                "failed_rules": failed_rules,
                "evaluated_at_utc": decision.evaluated_at_utc,
                "policy_digest_sha384": decision.policy_digest_sha384,
                "pack_id": decision.pack_id,
                "org_namespace": decision.org_namespace,
            }
            response_body["attestation_receipt_sha384"] = compute_attestation_receipt_sha384(
                response_body
            )
            self._send_json(200 if admitted else 403, response_body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _OrgAdmissionHandler


class LoopbackOrgAdmissionServer:
    """Ephemeral loopback ``127.0.0.1:0`` HTTP server for org admission."""

    def __init__(
        self,
        policy: OrgAdmissionPolicy,
        *,
        revoked_signers: frozenset[str] = _DEFAULT_REVOKED_SIGNERS,
    ) -> None:
        self._controller = OrgAdmissionController(policy)
        self._server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            _make_admission_handler(
                controller=self._controller,
                revoked_signers=revoked_signers,
            ),
        )
        self._server.timeout = 5.0
        self._server.daemon_threads = True
        self._port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._started = False

    @property
    def port(self) -> int:
        return self._port

    @property
    def evaluate_url(self) -> str:
        return f"http://127.0.0.1:{self._port}{ADMISSION_ENDPOINT}"

    def start(self) -> None:
        if not self._started:
            self._thread.start()
            self._started = True

    def close(self) -> None:
        was_started = self._started
        self._started = False
        try:
            if was_started:
                self._server.shutdown()
        finally:
            try:
                self._server.server_close()
            finally:
                if was_started:
                    self._thread.join(timeout=5.0)

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def send_admission_request(
    url: str,
    request: PackAdmissionRequest,
    *,
    attestation_sha384_override: str | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    """Send a real loopback HTTP POST admission request and return ``(status, json)``."""
    raw_body = json.dumps(request.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    body_sha384 = (
        attestation_sha384_override
        if attestation_sha384_override is not None
        else hashlib.sha384(raw_body).hexdigest()
    )
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path or ADMISSION_ENDPOINT
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        conn.request(
            "POST",
            path,
            body=raw_body,
            headers={
                "Content-Type": "application/json",
                ATTESTATION_HEADER: body_sha384,
            },
        )
        resp = conn.getresponse()
        body_bytes = resp.read()
        return int(resp.status), json.loads(body_bytes.decode("utf-8"))
    finally:
        conn.close()


def _build_crucible_scenarios(
    allow_count: int,
) -> list[tuple[str, PackAdmissionRequest, str | None]]:
    scenarios: list[tuple[str, PackAdmissionRequest, str | None]] = []

    for idx in range(allow_count):
        scenarios.append(
            (
                "allow",
                build_valid_admission_request(
                    pack_id=f"org.acme.packs/worker-{idx:03d}",
                    org_namespace="org.acme.platform",
                ),
                None,
            )
        )

    valid_base = build_valid_admission_request(pack_id="org.untrusted.packs/rogue-01")
    scenarios.append(
        (
            "disallowed_org",
            PackAdmissionRequest(
                pack_id=valid_base.pack_id,
                org_namespace="org.untrusted.external",
                pqc_signatures=valid_base.pqc_signatures,
                capabilities=valid_base.capabilities,
                sbom=valid_base.sbom,
                risk_level=valid_base.risk_level,
            ),
            None,
        )
    )

    revoked_base = build_valid_admission_request(pack_id="org.acme.packs/revoked-signer-01")
    scenarios.append(
        (
            "revoked_signer",
            PackAdmissionRequest(
                pack_id=revoked_base.pack_id,
                org_namespace=revoked_base.org_namespace,
                pqc_signatures=(
                    PqcSignatureRecord(
                        signer_id="signer-revoked-01",
                        algorithm="ML-DSA-87",
                        verified=True,
                        signature_digest=hashlib.sha384(b"revoked-sig").hexdigest(),
                    ),
                    revoked_base.pqc_signatures[1],
                ),
                capabilities=revoked_base.capabilities,
                sbom=revoked_base.sbom,
                risk_level=revoked_base.risk_level,
            ),
            None,
        )
    )

    tamper_sbom_base = build_valid_admission_request(pack_id="org.acme.packs/tampered-sbom-01")
    assert tamper_sbom_base.sbom is not None
    tampered_sbom = SbomMetadata(
        bom_format=tamper_sbom_base.sbom.bom_format,
        spec_version=tamper_sbom_base.sbom.spec_version,
        components=tamper_sbom_base.sbom.components,
        digest_sha384="0" * 96,
        serial_number=tamper_sbom_base.sbom.serial_number,
    )
    scenarios.append(
        (
            "tampered_sbom_sha384",
            PackAdmissionRequest(
                pack_id=tamper_sbom_base.pack_id,
                org_namespace=tamper_sbom_base.org_namespace,
                pqc_signatures=tamper_sbom_base.pqc_signatures,
                capabilities=tamper_sbom_base.capabilities,
                sbom=tampered_sbom,
                risk_level=tamper_sbom_base.risk_level,
            ),
            None,
        )
    )

    tamper_att_base = build_valid_admission_request(pack_id="org.acme.packs/tampered-att-01")
    scenarios.append(("tampered_attestation_sha384", tamper_att_base, "f" * 96))

    cap_base = build_valid_admission_request(pack_id="org.acme.packs/cap-exceeded-01")
    scenarios.append(
        (
            "capability_ceiling",
            PackAdmissionRequest(
                pack_id=cap_base.pack_id,
                org_namespace=cap_base.org_namespace,
                pqc_signatures=cap_base.pqc_signatures,
                capabilities=("read_only", "secret_access"),
                sbom=cap_base.sbom,
                risk_level=cap_base.risk_level,
            ),
            None,
        )
    )

    return scenarios


def run_loopback_org_admission_crucible(
    *,
    allow_count: int = 8,
    worker_count: int | None = None,
    timeout_s: float = 10.0,
) -> LoopbackOrgAdmissionCrucibleReceipt:
    """Execute the live loopback HTTP org-admission & policy enforcement crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()
    effective_workers = (
        worker_count if worker_count is not None and worker_count > 0 else (os.cpu_count() or 4)
    )

    policy = build_default_policy()
    scenarios = _build_crucible_scenarios(allow_count)

    results: list[tuple[str, int, dict[str, Any]]] = []
    with LoopbackOrgAdmissionServer(policy) as server:
        server_port = server.port

        def _dispatch(
            item: tuple[str, PackAdmissionRequest, str | None],
        ) -> tuple[str, int, dict[str, Any]]:
            label, req, override_sha = item
            status, body = send_admission_request(
                server.evaluate_url,
                req,
                attestation_sha384_override=override_sha,
                timeout_s=timeout_s,
            )
            return label, status, body

        with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
            futures = [executor.submit(_dispatch, item) for item in scenarios]
            results = [future.result() for future in futures]

    admitted_count = sum(
        1 for _, status, body in results if status == 200 and body.get("admitted") is True
    )
    denied_count = sum(
        1 for _, status, body in results if status == 403 and body.get("admitted") is False
    )

    by_label: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for label, status, body in results:
        by_label.setdefault(label, []).append((status, body))

    disallowed_org_rejected = all(
        status == 403 and "ORG_NAMESPACE_DENIED" in body.get("failed_rules", [])
        for status, body in by_label.get("disallowed_org", [])
    ) and bool(by_label.get("disallowed_org"))

    revoked_signer_rejected = all(
        status == 403 and "PQC_SIGNER_REVOKED" in body.get("failed_rules", [])
        for status, body in by_label.get("revoked_signer", [])
    ) and bool(by_label.get("revoked_signer"))

    tampered_sbom_ok = all(
        status == 403 and "SBOM_DIGEST_MISMATCH" in body.get("failed_rules", [])
        for status, body in by_label.get("tampered_sbom_sha384", [])
    ) and bool(by_label.get("tampered_sbom_sha384"))
    tampered_att_ok = all(
        status == 403 and "ATTESTATION_DIGEST_MISMATCH" in body.get("failed_rules", [])
        for status, body in by_label.get("tampered_attestation_sha384", [])
    ) and bool(by_label.get("tampered_attestation_sha384"))
    tampered_sha384_rejected = tampered_sbom_ok and tampered_att_ok

    capability_ceiling_rejected = all(
        status == 403 and "CAPABILITY_RISK_EXCEEDED" in body.get("failed_rules", [])
        for status, body in by_label.get("capability_ceiling", [])
    ) and bool(by_label.get("capability_ceiling"))

    expected_denied = len(scenarios) - allow_count
    failure_reasons: list[str] = []
    if admitted_count != allow_count:
        failure_reasons.append(f"admitted_count_mismatch:{admitted_count}/{allow_count}")
    if denied_count != expected_denied:
        failure_reasons.append(f"denied_count_mismatch:{denied_count}/{expected_denied}")
    if not disallowed_org_rejected:
        failure_reasons.append("disallowed_org_not_rejected")
    if not revoked_signer_rejected:
        failure_reasons.append("revoked_signer_not_rejected")
    if not tampered_sha384_rejected:
        failure_reasons.append("tampered_sha384_not_rejected")
    if not capability_ceiling_rejected:
        failure_reasons.append("capability_ceiling_not_rejected")
    if not (0 < do_router_loc <= 250):
        failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

    return LoopbackOrgAdmissionCrucibleReceipt(
        passed=not failure_reasons,
        verification_tier=VERIFICATION_TIER,
        server_port=server_port,
        concurrent_workers=effective_workers,
        admitted_count=admitted_count,
        denied_count=denied_count,
        disallowed_org_rejected=disallowed_org_rejected,
        revoked_signer_rejected=revoked_signer_rejected,
        tampered_sha384_rejected=tampered_sha384_rejected,
        capability_ceiling_rejected=capability_ceiling_rejected,
        policy_digest_sha384=policy.policy_digest_sha384,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )


def main() -> int:
    """CLI entrypoint for the loopback HTTP org-admission crucible."""
    receipt = run_loopback_org_admission_crucible()
    print(receipt.to_json())
    return 0 if receipt.passed else 1


__all__ = [
    "ADMISSION_ENDPOINT",
    "ATTESTATION_HEADER",
    "VERIFICATION_TIER",
    "LoopbackOrgAdmissionCrucibleReceipt",
    "LoopbackOrgAdmissionServer",
    "build_default_policy",
    "build_valid_admission_request",
    "compute_attestation_receipt_sha384",
    "compute_sbom_digest_sha384",
    "main",
    "run_loopback_org_admission_crucible",
    "send_admission_request",
]

if __name__ == "__main__":
    raise SystemExit(main())
