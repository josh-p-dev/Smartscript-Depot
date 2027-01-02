"""Tests for the real loopback HTTP org-admission & policy enforcement crucible."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
from pathlib import Path

from smartscript_depot.benchmarks.loopback_org_admission_crucible import (
    VERIFICATION_TIER,
    LoopbackOrgAdmissionServer,
    build_default_policy,
    build_valid_admission_request,
    compute_attestation_receipt_sha384,
    run_loopback_org_admission_crucible,
    send_admission_request,
)
from smartscript_depot.security.org_admission_controller import (
    PackAdmissionRequest,
    PqcSignatureRecord,
    SbomMetadata,
)


def test_loopback_org_admission_crucible_end_to_end_passes() -> None:
    receipt = run_loopback_org_admission_crucible(allow_count=6, worker_count=4)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER
    assert receipt.server_port > 0
    assert receipt.concurrent_workers == 4
    assert receipt.admitted_count == 6
    assert receipt.denied_count == 5
    assert receipt.disallowed_org_rejected is True
    assert receipt.revoked_signer_rejected is True
    assert receipt.tampered_sha384_rejected is True
    assert receipt.capability_ceiling_rejected is True
    assert len(receipt.policy_digest_sha384) == 96
    assert 0 < receipt.do_router_loc <= 250
    assert receipt.failure_reason is None

    serialized = json.loads(receipt.to_json())
    assert serialized == receipt.to_dict()


def test_allow_path_returns_http_200_and_deterministic_sha384_receipt() -> None:
    policy = build_default_policy()
    request = build_valid_admission_request(pack_id="org.acme.packs/valid-01")

    with LoopbackOrgAdmissionServer(policy) as server:
        status, body = send_admission_request(server.evaluate_url, request)

    assert status == 200
    assert body["decision"] == "ADMIT"
    assert body["admitted"] is True
    assert body["failed_rules"] == []
    assert body["policy_digest_sha384"] == policy.policy_digest_sha384
    receipt_sha384 = body.pop("attestation_receipt_sha384")
    assert len(receipt_sha384) == 96
    assert receipt_sha384 == compute_attestation_receipt_sha384(body)


def test_disallowed_org_namespace_returns_http_403() -> None:
    policy = build_default_policy()
    base = build_valid_admission_request()
    request = PackAdmissionRequest(
        pack_id=base.pack_id,
        org_namespace="org.untrusted.shadow",
        pqc_signatures=base.pqc_signatures,
        capabilities=base.capabilities,
        sbom=base.sbom,
        risk_level=base.risk_level,
    )

    with LoopbackOrgAdmissionServer(policy) as server:
        status, body = send_admission_request(server.evaluate_url, request)

    assert status == 403
    assert body["admitted"] is False
    assert "ORG_NAMESPACE_DENIED" in body["failed_rules"]


def test_revoked_signer_returns_http_403() -> None:
    policy = build_default_policy()
    base = build_valid_admission_request()
    request = PackAdmissionRequest(
        pack_id=base.pack_id,
        org_namespace=base.org_namespace,
        pqc_signatures=(
            PqcSignatureRecord(
                signer_id="signer-revoked-01",
                algorithm="ML-DSA-87",
                verified=True,
                signature_digest=hashlib.sha384(b"revoked").hexdigest(),
            ),
            base.pqc_signatures[1],
        ),
        capabilities=base.capabilities,
        sbom=base.sbom,
        risk_level=base.risk_level,
    )

    with LoopbackOrgAdmissionServer(policy) as server:
        status, body = send_admission_request(server.evaluate_url, request)

    assert status == 403
    assert body["admitted"] is False
    assert "PQC_SIGNER_REVOKED" in body["failed_rules"]
    assert "PQC_QUORUM_INSUFFICIENT" in body["failed_rules"]


def test_tampered_sha384_sbom_and_attestation_return_http_403() -> None:
    policy = build_default_policy()
    base = build_valid_admission_request()
    assert base.sbom is not None
    tampered_sbom = SbomMetadata(
        bom_format=base.sbom.bom_format,
        spec_version=base.sbom.spec_version,
        components=base.sbom.components,
        digest_sha384="a" * 96,
        serial_number=base.sbom.serial_number,
    )
    sbom_req = PackAdmissionRequest(
        pack_id=base.pack_id,
        org_namespace=base.org_namespace,
        pqc_signatures=base.pqc_signatures,
        capabilities=base.capabilities,
        sbom=tampered_sbom,
        risk_level=base.risk_level,
    )

    with LoopbackOrgAdmissionServer(policy) as server:
        sbom_status, sbom_body = send_admission_request(server.evaluate_url, sbom_req)
        att_status, att_body = send_admission_request(
            server.evaluate_url,
            base,
            attestation_sha384_override="b" * 96,
        )

    assert sbom_status == 403
    assert sbom_body["admitted"] is False
    assert "SBOM_DIGEST_MISMATCH" in sbom_body["failed_rules"]

    assert att_status == 403
    assert att_body["admitted"] is False
    assert "ATTESTATION_DIGEST_MISMATCH" in att_body["failed_rules"]


def test_capability_risk_ceiling_exceeded_returns_http_403() -> None:
    policy = build_default_policy()
    base = build_valid_admission_request()
    request = PackAdmissionRequest(
        pack_id=base.pack_id,
        org_namespace=base.org_namespace,
        pqc_signatures=base.pqc_signatures,
        capabilities=("read_only", "secret_access"),
        sbom=base.sbom,
        risk_level=base.risk_level,
    )

    with LoopbackOrgAdmissionServer(policy) as server:
        status, body = send_admission_request(server.evaluate_url, request)

    assert status == 403
    assert body["admitted"] is False
    assert "CAPABILITY_RISK_EXCEEDED" in body["failed_rules"]


def test_concurrent_loopback_requests_are_deterministic() -> None:
    policy = build_default_policy()
    valid_requests = [
        build_valid_admission_request(pack_id=f"org.acme.packs/concurrent-{idx:02d}")
        for idx in range(12)
    ]

    with (
        LoopbackOrgAdmissionServer(policy) as server,
        concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor,
    ):
        futures = [
            executor.submit(send_admission_request, server.evaluate_url, req)
            for req in valid_requests
        ]
        outcomes = [future.result() for future in futures]

    assert len(outcomes) == 12
    assert all(status == 200 and body["admitted"] is True for status, body in outcomes)


def test_do_router_loc_invariant() -> None:
    router_path = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= 250
