"""Behavioral and adversarial tests for SS-W8-2 OrgAdmissionController."""

from __future__ import annotations

import string
from datetime import datetime

import pytest

from smartscript_depot.security import (
    CAPABILITY_RISK_RANK,
    DEFAULT_ALLOWED_PQC_ALGORITHMS,
    CapabilityPolicy,
    CapabilityPolicyRule,
    OrgAdmissionController,
    OrgAdmissionDecision,
    OrgAdmissionPolicy,
    PackAdmissionRequest,
    PolicyAction,
    PqcSignatureRecord,
    SbomMetadata,
    evaluate_org_admission,
)
from smartscript_depot.security.org_admission_controller import (
    OrgAdmissionController as DirectOrgAdmissionController,
)
from smartscript_depot.verification.effect_checker import check_manifest_effects

_HEX_DIGITS = frozenset(string.hexdigits)
_VALID_SHA384 = "a" * 96
_VALID_SIG_DIGEST = "b" * 96


def _has_rule_prefix(decision: OrgAdmissionDecision, prefix: str) -> bool:
    return any(rule.startswith(prefix) for rule in decision.failed_rules)


def _make_valid_sbom() -> SbomMetadata:
    return SbomMetadata(
        bom_format="CycloneDX",
        spec_version="1.5",
        components=("pkg:pypi/smartscript-core@0.13.0",),
        digest_sha384=_VALID_SHA384,
        serial_number="urn:uuid:11111111-2222-3333-4444-555555555555",
    )


def _make_valid_signature(
    signer_id: str = "org-release-signer-1",
    algorithm: str = "ML-DSA-65",
    *,
    verified: bool = True,
) -> PqcSignatureRecord:
    return PqcSignatureRecord(
        signer_id=signer_id,
        algorithm=algorithm,
        verified=verified,
        signature_digest=_VALID_SIG_DIGEST,
    )


def _make_default_policy(**overrides: object) -> OrgAdmissionPolicy:
    kwargs: dict[str, object] = {
        "policy_id": "acme-org-admission-v1",
        "allowed_org_namespaces": ("org.acme.prod", "org.acme.staging"),
        "min_pqc_quorum": 1,
        "allowed_pqc_algorithms": DEFAULT_ALLOWED_PQC_ALGORITHMS,
        "max_capability_risk": "read_only",
        "forbidden_capabilities": (),
        "capability_policy": None,
        "require_sbom": True,
        "required_sbom_format": "CycloneDX",
        "min_sbom_components": 1,
        "require_sbom_digest": True,
    }
    kwargs.update(overrides)
    return OrgAdmissionPolicy(**kwargs)  # type: ignore[arg-type]


def _make_valid_request(**overrides: object) -> PackAdmissionRequest:
    kwargs: dict[str, object] = {
        "pack_id": "org.acme.prod/doc-summarizer@1.0.0",
        "org_namespace": "org.acme.prod",
        "pqc_signatures": (_make_valid_signature(),),
        "capabilities": ("read_only",),
        "sbom": _make_valid_sbom(),
        "risk_level": "low",
    }
    kwargs.update(overrides)
    return PackAdmissionRequest(**kwargs)  # type: ignore[arg-type]


def test_exports_and_constants() -> None:
    assert OrgAdmissionController is DirectOrgAdmissionController
    assert len(DEFAULT_ALLOWED_PQC_ALGORITHMS) >= 1
    assert "ML-DSA-65" in DEFAULT_ALLOWED_PQC_ALGORITHMS
    assert isinstance(CAPABILITY_RISK_RANK, dict)
    assert CAPABILITY_RISK_RANK["read_only"] < CAPABILITY_RISK_RANK["process"]


def test_compliant_pqc_signed_org_pack_admitted() -> None:
    policy = _make_default_policy()
    request = _make_valid_request()

    decision = OrgAdmissionController(policy).evaluate(request)
    via_helper = evaluate_org_admission(request, policy)

    for res in (decision, via_helper):
        assert res.admitted is True
        assert res.decision == "ADMIT"
        assert res.failed_rules == ()
        assert len(res.policy_digest_sha384) == 96
        assert all(ch in _HEX_DIGITS for ch in res.policy_digest_sha384)
        parsed_ts = datetime.fromisoformat(res.evaluated_at_utc)
        assert parsed_ts.tzinfo is not None
        assert res.pack_id == request.pack_id
        assert res.org_namespace == request.org_namespace


def test_unapproved_org_namespace_rejected() -> None:
    policy = _make_default_policy(allowed_org_namespaces=("org.acme.prod",))
    request = _make_valid_request(org_namespace="org.untrusted.external")

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert _has_rule_prefix(decision, "ORG_NAMESPACE_DENIED")


def test_blank_org_namespace_rejected() -> None:
    policy = _make_default_policy(allowed_org_namespaces=("org.acme.prod",))
    request = _make_valid_request(org_namespace="   ")

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert _has_rule_prefix(decision, "ORG_NAMESPACE_DENIED")


@pytest.mark.parametrize(
    ("sbom", "expected_prefix"),
    [
        (None, "SBOM_MISSING"),
        (
            SbomMetadata(
                bom_format="SPDX",
                spec_version="2.3",
                components=("pkg:pypi/demo@1.0.0",),
                digest_sha384=_VALID_SHA384,
            ),
            "SBOM_FORMAT_INVALID",
        ),
        (
            SbomMetadata(
                bom_format="CycloneDX",
                spec_version="",
                components=("pkg:pypi/demo@1.0.0",),
                digest_sha384=_VALID_SHA384,
            ),
            "SBOM_SPEC_VERSION_MISSING",
        ),
        (
            SbomMetadata(
                bom_format="CycloneDX",
                spec_version="1.5",
                components=(),
                digest_sha384=_VALID_SHA384,
            ),
            "SBOM_COMPONENTS_INCOMPLETE",
        ),
        (
            SbomMetadata(
                bom_format="CycloneDX",
                spec_version="1.5",
                components=("pkg:pypi/demo@1.0.0",),
                digest_sha384="",
            ),
            "SBOM_DIGEST_MISSING",
        ),
    ],
)
def test_missing_or_incomplete_sbom_rejected(
    sbom: SbomMetadata | None,
    expected_prefix: str,
) -> None:
    policy = _make_default_policy()
    request = _make_valid_request(sbom=sbom)

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert _has_rule_prefix(decision, expected_prefix)


def test_sbom_optional_when_policy_disables_requirement() -> None:
    policy = _make_default_policy(require_sbom=False)
    request = _make_valid_request(sbom=None)

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is True
    assert decision.decision == "ADMIT"
    assert decision.failed_rules == ()


def test_pqc_quorum_insufficient_signatures_rejected() -> None:
    policy = _make_default_policy(min_pqc_quorum=2)
    request = _make_valid_request(
        pqc_signatures=(_make_valid_signature(signer_id="signer-a"),),
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_pqc_quorum_duplicate_signer_spoofing_rejected() -> None:
    policy = _make_default_policy(min_pqc_quorum=2)
    request = _make_valid_request(
        pqc_signatures=(
            _make_valid_signature(signer_id="signer-dup"),
            _make_valid_signature(signer_id="signer-dup"),
        ),
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_pqc_quorum_unapproved_algorithm_rejected() -> None:
    policy = _make_default_policy(min_pqc_quorum=1)
    request = _make_valid_request(
        pqc_signatures=(_make_valid_signature(signer_id="signer-rsa", algorithm="RSA-2048"),),
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_pqc_quorum_unverified_signature_rejected() -> None:
    policy = _make_default_policy(min_pqc_quorum=1)
    request = _make_valid_request(
        pqc_signatures=(_make_valid_signature(signer_id="signer-unverified", verified=False),),
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_pqc_quorum_two_distinct_verified_signers_admitted() -> None:
    policy = _make_default_policy(min_pqc_quorum=2)
    request = _make_valid_request(
        pqc_signatures=(
            _make_valid_signature(signer_id="signer-1"),
            _make_valid_signature(signer_id="signer-2"),
        ),
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is True
    assert decision.decision == "ADMIT"
    assert decision.failed_rules == ()


def test_forbidden_capability_rejected() -> None:
    policy = _make_default_policy(
        max_capability_risk="process",
        forbidden_capabilities=("net",),
    )
    request = _make_valid_request(capabilities=("read_only", "net"))

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_max_capability_risk_exceeded_rejected() -> None:
    policy = _make_default_policy(max_capability_risk="net")
    request = _make_valid_request(capabilities=("read_only", "process"))

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


def test_capability_policy_deny_rule_rejected() -> None:
    cap_policy = CapabilityPolicy(
        policy_id="deny-net-prod",
        default_action=PolicyAction.ALLOW,
        rules=(
            CapabilityPolicyRule(
                rule_id="deny-net",
                action=PolicyAction.DENY,
                capabilities=("net",),
                reason="Outbound network disabled for this org tier",
            ),
        ),
    )
    policy = _make_default_policy(
        max_capability_risk="net",
        capability_policy=cap_policy,
    )
    request = _make_valid_request(capabilities=("net",))

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert len(decision.failed_rules) >= 1


@pytest.mark.parametrize(
    "policy_overrides",
    [
        {"allowed_org_namespaces": ()},
        {"min_pqc_quorum": 0},
        {"max_capability_risk": "unknown_risk_tier"},
    ],
)
def test_malformed_or_empty_policy_fails_closed(policy_overrides: dict[str, object]) -> None:
    policy = _make_default_policy(**policy_overrides)
    request = _make_valid_request()

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert _has_rule_prefix(decision, "POLICY_INVALID")


def test_multi_violation_accumulation() -> None:
    policy = _make_default_policy(
        allowed_org_namespaces=("org.acme.prod",),
        min_pqc_quorum=2,
        max_capability_risk="read_only",
        forbidden_capabilities=("process",),
        require_sbom=True,
    )
    request = _make_valid_request(
        org_namespace="org.rogue.unapproved",
        pqc_signatures=(_make_valid_signature(algorithm="RSA-2048", verified=False),),
        capabilities=("process",),
        sbom=None,
    )

    decision = evaluate_org_admission(request, policy)

    assert decision.admitted is False
    assert decision.decision == "REJECT"
    assert _has_rule_prefix(decision, "ORG_NAMESPACE_DENIED")
    assert _has_rule_prefix(decision, "SBOM_MISSING")
    assert len(decision.failed_rules) >= 4


def test_policy_digest_determinism_and_round_trip() -> None:
    cap_policy = CapabilityPolicy(
        policy_id="cap-roundtrip",
        default_action=PolicyAction.DENY,
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-read",
                action=PolicyAction.ALLOW,
                capabilities=("read_only",),
            ),
        ),
    )
    policy_a = _make_default_policy(capability_policy=cap_policy)
    policy_b = _make_default_policy(capability_policy=cap_policy)
    policy_modified = _make_default_policy(min_pqc_quorum=2, capability_policy=cap_policy)

    assert len(policy_a.policy_digest_sha384) == 96
    assert all(ch in _HEX_DIGITS for ch in policy_a.policy_digest_sha384)
    assert policy_a.policy_digest_sha384 == policy_b.policy_digest_sha384
    assert policy_a.policy_digest_sha384 != policy_modified.policy_digest_sha384

    serialized = policy_a.to_dict()
    rehydrated = OrgAdmissionPolicy.from_dict(serialized)
    assert rehydrated == policy_a
    assert rehydrated.policy_digest_sha384 == policy_a.policy_digest_sha384


def test_check_manifest_effects_org_admission_admitted() -> None:
    manifest = {
        "id": "org.acme.prod/doc-summarizer@1.0.0",
        "effects": ["read_only"],
        "steps": [
            {"id": "read_doc", "effects": ["read_only"]},
        ],
    }
    policy = _make_default_policy(max_capability_risk="read_only")
    request = _make_valid_request(capabilities=("read_only",))

    result = check_manifest_effects(
        manifest,
        org_admission_policy=policy,
        org_admission_request=request,
    )

    assert result.ok is True
    assert result.org_admission_decision is not None
    assert result.org_admission_decision.admitted is True
    assert result.org_admission_decision.decision == "ADMIT"
    assert not any(v.code == "ORG_ADMISSION_REJECTED" for v in result.violations)


def test_check_manifest_effects_org_admission_rejected_namespace() -> None:
    manifest = {
        "id": "org.rogue/doc-summarizer@1.0.0",
        "effects": ["read_only"],
        "steps": [
            {"id": "read_doc", "effects": ["read_only"]},
        ],
    }
    policy = _make_default_policy(allowed_org_namespaces=("org.acme.prod",))
    request = _make_valid_request(org_namespace="org.rogue")

    result = check_manifest_effects(
        manifest,
        org_admission_policy=policy,
        org_admission_request=request,
    )

    assert result.ok is False
    assert result.org_admission_decision is not None
    assert result.org_admission_decision.admitted is False
    assert result.org_admission_decision.decision == "REJECT"
    assert any(v.code == "ORG_ADMISSION_REJECTED" for v in result.violations)


def test_check_manifest_effects_inferred_effect_triggers_capability_risk_rejection() -> None:
    manifest = {
        "id": "org.acme.prod/shell-runner@1.0.0",
        "effects": ["process"],
        "steps": [
            {"id": "run_cmd", "effects": ["process"]},
        ],
    }
    policy = _make_default_policy(max_capability_risk="read_only")
    request = _make_valid_request(
        pack_id="org.acme.prod/shell-runner@1.0.0",
        capabilities=(),
    )

    result = check_manifest_effects(
        manifest,
        org_admission_policy=policy,
        org_admission_request=request,
    )

    assert result.ok is False
    assert result.org_admission_decision is not None
    assert result.org_admission_decision.admitted is False
    assert result.org_admission_decision.decision == "REJECT"
    assert any(v.code == "ORG_ADMISSION_REJECTED" for v in result.violations)
