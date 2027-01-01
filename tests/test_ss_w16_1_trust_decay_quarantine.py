"""Tests for SS-W16-1 #235: Multi-Org Pack Trust-Score Decay & Quarantine Policy Engine."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

from smartscript_depot.security.capability_policy_engine import (
    CapabilityPolicy,
    CapabilityPolicyEngine,
    CapabilityPolicyRule,
    PolicyAction,
    evaluate_capability_policy,
)
from smartscript_depot.security.trust_decay_quarantine import (
    QuarantineVerdict,
    TrustSignalRecord,
    evaluate_trust_decay_quarantine,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _allow_all_policy() -> CapabilityPolicy:
    return CapabilityPolicy(
        policy_id="pol-allow",
        default_action=PolicyAction.DENY,
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-fs-read",
                action=PolicyAction.ALLOW,
                capabilities=("fs.read",),
            ),
        ),
    )


def test_freshly_audited_incident_free_pack_remains_active() -> None:
    record = TrustSignalRecord(
        pack_id="pack-alpha",
        org_id="org-one",
        base_trust_score=0.95,
        last_audited_at=NOW,
    )
    verdict = evaluate_trust_decay_quarantine(record, now=NOW, half_life_days=30.0)
    assert verdict.quarantined is False
    assert verdict.status == "active"
    assert math.isclose(verdict.decayed_score, 0.95, rel_tol=1e-9)
    assert verdict.audit_age_days == 0.0
    assert verdict.attestation_age_days is None
    assert verdict.to_dict()["status"] == "active"


def test_stale_pack_past_half_life_quarantines() -> None:
    record = TrustSignalRecord(
        pack_id="pack-stale",
        org_id="org-one",
        base_trust_score=0.8,
        last_audited_at=(NOW - timedelta(days=30)).isoformat(),
    )
    verdict = evaluate_trust_decay_quarantine(
        record,
        now=NOW,
        half_life_days=30.0,
        quarantine_threshold=0.5,
    )
    assert verdict.quarantined is True
    assert verdict.status == "quarantined"
    assert math.isclose(verdict.decayed_score, 0.4, rel_tol=1e-9)
    assert "below quarantine threshold" in verdict.reason


def test_attestation_age_decay_applies_independently() -> None:
    record = TrustSignalRecord(
        pack_id="pack-att",
        org_id="org-two",
        base_trust_score=1.0,
        last_audited_at=NOW - timedelta(days=10),
        attestation_issued_at=NOW - timedelta(days=20),
    )
    verdict = evaluate_trust_decay_quarantine(
        record,
        now=NOW,
        half_life_days=10.0,
        attestation_half_life_days=20.0,
        quarantine_threshold=0.2,
    )
    expected = 1.0 * 0.5 * 0.5
    assert verdict.quarantined is False
    assert math.isclose(verdict.decayed_score, expected, rel_tol=1e-9)
    assert math.isclose(verdict.audit_age_days or 0.0, 10.0, rel_tol=1e-9)
    assert math.isclose(verdict.attestation_age_days or 0.0, 20.0, rel_tol=1e-9)


def test_incident_penalty_and_severe_incident_quarantine() -> None:
    penalized = TrustSignalRecord(
        pack_id="pack-inc",
        org_id="org-one",
        base_trust_score=0.8,
        last_audited_at=NOW,
        incident_penalty=0.35,
    )
    verdict = evaluate_trust_decay_quarantine(penalized, now=NOW, quarantine_threshold=0.5)
    assert verdict.quarantined is True
    assert math.isclose(verdict.decayed_score, 0.45, rel_tol=1e-9)

    severe = TrustSignalRecord(
        pack_id="pack-sev",
        org_id="org-one",
        base_trust_score=1.0,
        last_audited_at=NOW,
        severe_incident=True,
    )
    sev_verdict = evaluate_trust_decay_quarantine(severe, now=NOW)
    assert sev_verdict.quarantined is True
    assert "Severe security incident" in sev_verdict.reason


def test_boundary_threshold_exact_vs_below() -> None:
    exact = TrustSignalRecord(
        pack_id="pack-exact",
        org_id="org-one",
        base_trust_score=1.0,
        last_audited_at=NOW - timedelta(days=30),
    )
    v_exact = evaluate_trust_decay_quarantine(exact, now=NOW, half_life_days=30.0, quarantine_threshold=0.5)
    assert v_exact.quarantined is False
    assert math.isclose(v_exact.decayed_score, 0.5, rel_tol=1e-9)

    below = evaluate_trust_decay_quarantine(exact, now=NOW, half_life_days=30.0, quarantine_threshold=0.5001)
    assert below.quarantined is True


def test_capability_policy_engine_blocks_quarantined_and_admits_active() -> None:
    policy = _allow_all_policy()
    engine = CapabilityPolicyEngine(policy)

    healthy = TrustSignalRecord(
        pack_id="pack-ok",
        org_id="org-a",
        base_trust_score=0.9,
        last_audited_at=NOW,
    )
    admitted = engine.evaluate(
        "fs.read",
        pack_id="pack-ok",
        org_scope="org-a",
        trust_signal=healthy,
        trust_now=NOW,
    )
    assert admitted.allowed is True
    assert admitted.verdict == PolicyAction.ALLOW
    assert admitted.quarantine_verdict is not None
    assert admitted.to_dict()["quarantine_verdict"]["status"] == "active"

    stale = TrustSignalRecord(
        pack_id="pack-bad",
        org_id="org-a",
        base_trust_score=0.6,
        last_audited_at=NOW - timedelta(days=60),
    )
    denied = evaluate_capability_policy(
        "fs.read",
        policy,
        pack_id="pack-bad",
        org_scope="org-a",
        trust_signal=stale,
        trust_now=NOW,
    )
    assert denied.allowed is False
    assert denied.verdict == PolicyAction.DENY
    assert any("below quarantine threshold" in r for r in denied.denied_reasons)
    assert denied.to_dict()["quarantine_verdict"]["quarantined"] is True


def test_capability_policy_backwards_compat_without_quarantine_verdict() -> None:
    verdict = evaluate_capability_policy("fs.read", _allow_all_policy(), pack_id="pack-x")
    assert verdict.allowed is True
    assert "quarantine_verdict" not in verdict.to_dict()


def test_multi_org_and_pack_mismatch_fail_closed() -> None:
    policy = _allow_all_policy()
    active_other = QuarantineVerdict(
        pack_id="pack-other",
        org_id="org-other",
        quarantined=False,
        status="active",
        decayed_score=0.95,
        threshold=0.5,
        reason="ok",
    )

    pack_mismatch = evaluate_capability_policy(
        "fs.read",
        policy,
        pack_id="pack-target",
        org_scope="org-other",
        trust_quarantine_verdict=active_other,
    )
    assert pack_mismatch.allowed is False
    assert pack_mismatch.verdict == PolicyAction.DENY
    assert any("pack mismatch" in r for r in pack_mismatch.denied_reasons)

    org_mismatch = evaluate_capability_policy(
        "fs.read",
        policy,
        pack_id="pack-other",
        org_scope="org-target",
        trust_quarantine_verdict=active_other,
    )
    assert org_mismatch.allowed is False
    assert org_mismatch.verdict == PolicyAction.DENY
    assert any("org mismatch" in r for r in org_mismatch.denied_reasons)


@pytest.mark.parametrize(
    ("kwargs", "expected_substr"),
    [
        ({"pack_id": ""}, "pack_id"),
        ({"org_id": "   "}, "org_id"),
        ({"base_trust_score": float("nan")}, "base_trust_score"),
        ({"base_trust_score": float("inf")}, "base_trust_score"),
        ({"base_trust_score": -0.1}, "base_trust_score"),
        ({"base_trust_score": 1.1}, "base_trust_score"),
        ({"incident_penalty": -0.01}, "incident_penalty"),
        ({"incident_penalty": float("nan")}, "incident_penalty"),
        ({"last_audited_at": "not-a-timestamp"}, "Malformed"),
        ({"last_audited_at": datetime(2026, 6, 1, 12, 0, 0)}, "Timezone-naive"),
        ({"last_audited_at": NOW + timedelta(days=1)}, "Future"),
        ({"attestation_issued_at": "bad-att"}, "Malformed"),
        ({"attestation_issued_at": NOW + timedelta(hours=1)}, "Future"),
    ],
)
def test_adversarial_record_inputs_fail_closed(kwargs: dict[str, object], expected_substr: str) -> None:
    base: dict[str, object] = {
        "pack_id": "pack-1",
        "org_id": "org-1",
        "base_trust_score": 0.9,
        "last_audited_at": NOW,
    }
    base.update(kwargs)
    record = TrustSignalRecord(**base)  # type: ignore[arg-type]
    verdict = evaluate_trust_decay_quarantine(record, now=NOW)
    assert verdict.quarantined is True
    assert verdict.status == "quarantined"
    assert expected_substr in verdict.reason


@pytest.mark.parametrize(
    ("param_kwargs", "expected_substr"),
    [
        ({"half_life_days": 0.0}, "half_life_days"),
        ({"half_life_days": -5.0}, "half_life_days"),
        ({"half_life_days": float("nan")}, "half_life_days"),
        ({"half_life_days": float("inf")}, "half_life_days"),
        ({"attestation_half_life_days": 0.0}, "attestation_half_life_days"),
        ({"quarantine_threshold": -0.1}, "quarantine_threshold"),
        ({"quarantine_threshold": 1.5}, "quarantine_threshold"),
        ({"quarantine_threshold": float("nan")}, "quarantine_threshold"),
    ],
)
def test_adversarial_parameters_fail_closed(
    param_kwargs: dict[str, float],
    expected_substr: str,
) -> None:
    record = TrustSignalRecord(
        pack_id="pack-1",
        org_id="org-1",
        base_trust_score=0.9,
        last_audited_at=NOW,
    )
    verdict = evaluate_trust_decay_quarantine(record, now=NOW, **param_kwargs)
    assert verdict.quarantined is True
    assert expected_substr in verdict.reason
