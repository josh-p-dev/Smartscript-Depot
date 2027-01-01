"""Behavioral and adversarial tests for the federated trust bridge (SS-W12-1)."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from smartscript_depot.security.federated_trust_bridge import (
    CrossSignatureReceipt,
    TrustBridgePolicy,
    compute_cross_signature_digest,
    sign_cross_signature_receipt,
    verify_federated_trust_bridge,
)
from smartscript_depot.security.org_admission_controller import (
    OrgAdmissionController,
    OrgAdmissionPolicy,
    PackAdmissionRequest,
    PqcSignatureRecord,
    SbomMetadata,
)

NOW_UTC = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)  # noqa: UP017
FUTURE_EXPIRY = (NOW_UTC + timedelta(days=30)).isoformat()
PAST_EXPIRY = (NOW_UTC - timedelta(minutes=1)).isoformat()
ISSUED_AT = (NOW_UTC - timedelta(minutes=5)).isoformat()
SAMPLE_PAYLOAD_DIGEST = "a" * 96
SAMPLE_SBOM_DIGEST = "b" * 96


def _make_bridge_policy(
    *,
    bridge_id: str = "bridge-acme-partner",
    local_org_id: str = "org-local",
    partner_org_id: str = "org-partner",
    allowed_namespace_prefixes: tuple[str, ...] = ("partner.example/packs",),
    max_hop_depth: int = 1,
    expires_at_utc: str = FUTURE_EXPIRY,
) -> TrustBridgePolicy:
    return TrustBridgePolicy(
        bridge_id=bridge_id,
        local_org_id=local_org_id,
        partner_org_id=partner_org_id,
        allowed_namespace_prefixes=allowed_namespace_prefixes,
        max_hop_depth=max_hop_depth,
        expires_at_utc=expires_at_utc,
    )


def _make_signed_receipt(
    policy: TrustBridgePolicy,
    *,
    pack_id: str = "partner-pack-1",
    org_namespace: str = "partner.example/packs/alpha",
    pqc_algorithm: str = "ML-DSA-87",
    digest_algorithm: str = "SHA-384",
    payload_digest_sha384: str = SAMPLE_PAYLOAD_DIGEST,
    hop_depth: int = 1,
    issued_at_utc: str = ISSUED_AT,
    verified: bool = True,
) -> CrossSignatureReceipt:
    unsigned = CrossSignatureReceipt(
        bridge_id=policy.bridge_id,
        issuer_org_id=policy.partner_org_id,
        target_org_id=policy.local_org_id,
        pack_id=pack_id,
        org_namespace=org_namespace,
        pqc_algorithm=pqc_algorithm,
        digest_algorithm=digest_algorithm,
        payload_digest_sha384=payload_digest_sha384,
        hop_depth=hop_depth,
        issued_at_utc=issued_at_utc,
        verified=verified,
    )
    return sign_cross_signature_receipt(unsigned, policy)


def _make_admission_policy(
    *,
    trust_bridge_policies: tuple[TrustBridgePolicy, ...] = (),
) -> OrgAdmissionPolicy:
    return OrgAdmissionPolicy(
        policy_id="org-admission-w12",
        allowed_org_namespaces=("local.example/*",),
        min_pqc_quorum=1,
        max_capability_risk="read_only",
        require_sbom=True,
        required_sbom_format="CycloneDX",
        min_sbom_components=1,
        require_sbom_digest=True,
        trust_bridge_policies=trust_bridge_policies,
    )


def _make_admission_request(
    *,
    pack_id: str = "partner-pack-1",
    org_namespace: str = "partner.example/packs/alpha",
    cross_signature_receipt: CrossSignatureReceipt | None = None,
) -> PackAdmissionRequest:
    return PackAdmissionRequest(
        pack_id=pack_id,
        org_namespace=org_namespace,
        pqc_signatures=(
            PqcSignatureRecord(
                signer_id="signer-1",
                algorithm="ML-DSA-87",
                verified=True,
                signature_digest="c" * 96,
            ),
        ),
        capabilities=("read_only",),
        sbom=SbomMetadata(
            bom_format="CycloneDX",
            spec_version="1.5",
            components=("pkg:pypi/smartscript-depot@0.3.0",),
            digest_sha384=SAMPLE_SBOM_DIGEST,
        ),
        cross_signature_receipt=cross_signature_receipt,
    )


def test_policy_and_receipt_round_trip_and_digest_determinism() -> None:
    policy = _make_bridge_policy()
    policy_reloaded = TrustBridgePolicy.from_dict(policy.to_dict())
    assert policy_reloaded == policy
    assert policy_reloaded.policy_digest_sha384 == policy.policy_digest_sha384
    assert len(policy.policy_digest_sha384) == 96

    receipt = _make_signed_receipt(policy)
    receipt_reloaded = CrossSignatureReceipt.from_dict(receipt.to_dict())
    assert receipt_reloaded == receipt
    assert compute_cross_signature_digest(receipt_reloaded, policy_reloaded) == (
        receipt.cross_signature_digest_sha384
    )


def test_valid_partner_cross_signature_allows() -> None:
    policy = _make_bridge_policy()
    receipt = _make_signed_receipt(policy)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is True
    assert result.decision == "ALLOW"
    assert result.denial_codes == ()
    assert result.bridge_id == policy.bridge_id
    assert result.policy_digest_sha384 == policy.policy_digest_sha384


def test_out_of_scope_namespace_denied() -> None:
    policy = _make_bridge_policy(allowed_namespace_prefixes=("partner.example/packs",))
    receipt = _make_signed_receipt(policy, org_namespace="other.example/packs/beta")

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_NAMESPACE_OUT_OF_SCOPE" in result.denial_codes


def test_expired_bridge_denied() -> None:
    policy = _make_bridge_policy(expires_at_utc=PAST_EXPIRY)
    receipt = _make_signed_receipt(policy)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_EXPIRED" in result.denial_codes


@pytest.mark.parametrize(
    ("expires_at_utc", "issued_at_utc"),
    [
        ("", ISSUED_AT),
        ("not-a-timestamp", ISSUED_AT),
        ("2027-02-01T12:00:00", ISSUED_AT),
        (FUTURE_EXPIRY, ""),
        (FUTURE_EXPIRY, "2027-01-01T11:55:00"),
    ],
)
def test_invalid_naive_or_missing_timestamps_denied(
    expires_at_utc: str,
    issued_at_utc: str,
) -> None:
    policy = _make_bridge_policy(expires_at_utc=expires_at_utc)
    receipt = _make_signed_receipt(policy, issued_at_utc=issued_at_utc)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_TIMESTAMP_INVALID" in result.denial_codes


@pytest.mark.parametrize("hop_depth", [0, 2])
def test_unauthorized_transitive_hop_denied(hop_depth: int) -> None:
    policy = _make_bridge_policy(max_hop_depth=1)
    receipt = _make_signed_receipt(policy, hop_depth=hop_depth)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_TRANSITIVE_HOP_DENIED" in result.denial_codes


@pytest.mark.parametrize("algorithm", ["RSA-2048", "Ed25519"])
def test_unapproved_pqc_algorithm_denied(algorithm: str) -> None:
    policy = _make_bridge_policy()
    receipt = _make_signed_receipt(policy, pqc_algorithm=algorithm)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_PQC_ALGORITHM_UNAPPROVED" in result.denial_codes


def test_unapproved_digest_algorithm_denied() -> None:
    policy = _make_bridge_policy()
    receipt = _make_signed_receipt(policy, digest_algorithm="SHA-256")

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_DIGEST_ALGORITHM_UNAPPROVED" in result.denial_codes


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("pack_id", "tampered-pack"),
        ("org_namespace", "partner.example/packs/tampered"),
        ("payload_digest_sha384", "f" * 96),
        ("cross_signature_digest_sha384", "0" * 96),
    ],
)
def test_tampered_cross_signature_denied(field: str, value: str) -> None:
    policy = _make_bridge_policy()
    receipt = _make_signed_receipt(policy)
    tampered = replace(receipt, **{field: value})

    result = verify_federated_trust_bridge(tampered, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_SIGNATURE_TAMPERED" in result.denial_codes


def test_unverified_receipt_denied() -> None:
    policy = _make_bridge_policy()
    receipt = _make_signed_receipt(policy, verified=False)

    result = verify_federated_trust_bridge(receipt, policy, now_utc=NOW_UTC)
    assert result.trusted is False
    assert result.decision == "DENY"
    assert "BRIDGE_SIGNATURE_UNVERIFIED" in result.denial_codes


def test_org_admission_controller_admits_valid_federated_partner_pack() -> None:
    bridge_policy = _make_bridge_policy(
        expires_at_utc=(datetime.now(timezone.utc) + timedelta(days=30)).isoformat()  # noqa: UP017
    )
    receipt = _make_signed_receipt(bridge_policy)
    controller = OrgAdmissionController(
        _make_admission_policy(trust_bridge_policies=(bridge_policy,))
    )
    request = _make_admission_request(cross_signature_receipt=receipt)

    decision = controller.evaluate(request)
    assert decision.admitted is True
    assert decision.decision == "ADMIT"
    assert decision.failed_rules == ()


@pytest.mark.parametrize(
    "case",
    ["expired", "out_of_scope", "transitive", "tampered", "mismatched_pack_id"],
)
def test_org_admission_controller_rejects_invalid_federated_pack(case: str) -> None:
    now = datetime.now(timezone.utc)  # noqa: UP017
    future = (now + timedelta(days=30)).isoformat()
    past = (now - timedelta(minutes=1)).isoformat()

    bridge_policy = _make_bridge_policy(
        expires_at_utc=past if case == "expired" else future,
        max_hop_depth=1,
    )
    org_namespace = (
        "other.example/packs/beta"
        if case == "out_of_scope"
        else "partner.example/packs/alpha"
    )
    receipt = _make_signed_receipt(
        bridge_policy,
        pack_id="different-pack-id" if case == "mismatched_pack_id" else "partner-pack-1",
        org_namespace=org_namespace,
        hop_depth=2 if case == "transitive" else 1,
    )
    if case == "tampered":
        receipt = replace(receipt, payload_digest_sha384="f" * 96)

    controller = OrgAdmissionController(
        _make_admission_policy(trust_bridge_policies=(bridge_policy,))
    )
    request = _make_admission_request(
        pack_id="partner-pack-1",
        org_namespace=org_namespace,
        cross_signature_receipt=receipt,
    )

    decision = controller.evaluate(request)
    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert "ORG_NAMESPACE_DENIED" in decision.failed_rules
    assert "FEDERATED_TRUST_BRIDGE_DENIED" in decision.failed_rules


def test_org_admission_controller_preserves_local_org_admission() -> None:
    controller = OrgAdmissionController(_make_admission_policy())
    request = _make_admission_request(
        pack_id="local-pack-1",
        org_namespace="local.example/core",
        cross_signature_receipt=None,
    )

    decision = controller.evaluate(request)
    assert decision.admitted is True
    assert decision.decision == "ADMIT"
    assert decision.failed_rules == ()
