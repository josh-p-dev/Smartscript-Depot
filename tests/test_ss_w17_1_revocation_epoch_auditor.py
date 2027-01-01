"""Tests for multi-org pack signature-chain and revocation-epoch auditor."""

from __future__ import annotations

from pathlib import Path

from smartscript_depot.verification.key_rotation_audit_trail import (
    KeyRotationAuditTrail,
    audit_revocation_epochs,
)
from smartscript_depot.verification.revocation_epoch_auditor import (
    REVOCATION_EPOCH_SCHEMA_VERSION,
    EpochAuditReceipt,
    RevocationEpochRecord,
    is_pqc_algorithm,
)


def _valid_record(
    *,
    org_id: str = "org-alpha",
    epoch: int = 1,
    krl_epoch: int = 10,
    key_id: str = "k-pqc-1",
    algorithm: str = "ML-DSA-65",
    key_revoked: bool = False,
    revoked_key_ids: tuple[str, ...] = (),
) -> RevocationEpochRecord:
    return RevocationEpochRecord(
        org_id=org_id,
        epoch=epoch,
        krl_epoch=krl_epoch,
        key_id=key_id,
        algorithm=algorithm,
        pack_sha384="a" * 96,
        signature_sha384="b" * 96,
        revoked_key_ids=revoked_key_ids,
        key_revoked=key_revoked,
        timestamp_utc="2027-01-01T00:00:00Z",
    )


def test_valid_multi_org_monotonic_pqc_chain_passes() -> None:
    records = [
        _valid_record(org_id="org-alpha", epoch=1, krl_epoch=10, algorithm="ML-DSA-65"),
        _valid_record(org_id="org-beta", epoch=2, krl_epoch=10, algorithm="SLH-DSA-SHA2-128s"),
        _valid_record(org_id="org-alpha", epoch=2, krl_epoch=11, algorithm="FALCON-512"),
    ]
    receipt = audit_revocation_epochs(
        records,
        required_krl_epoch=10,
        audited_at_utc="2027-01-01T01:00:00Z",
    )
    assert isinstance(receipt, EpochAuditReceipt)
    assert receipt.compliant is True
    assert receipt.audited_count == 3
    assert receipt.violations == ()
    assert receipt.org_latest_epochs == {"org-alpha": 2, "org-beta": 2}
    assert len(receipt.receipt_sha384) == 96
    assert receipt.to_dict()["schema_version"] == REVOCATION_EPOCH_SCHEMA_VERSION


def test_epoch_rollback_fails_closed() -> None:
    records = [
        _valid_record(org_id="org-alpha", epoch=5, krl_epoch=10),
        _valid_record(org_id="org-alpha", epoch=3, krl_epoch=10),
    ]
    receipt = audit_revocation_epochs(records, required_krl_epoch=10)
    assert receipt.compliant is False
    assert any("org-alpha" in v and "3" in v and "5" in v for v in receipt.violations)


def test_stale_krl_epoch_fails_closed() -> None:
    records = [
        _valid_record(org_id="org-gamma", epoch=4, krl_epoch=7),
    ]
    receipt = audit_revocation_epochs(records, required_krl_epoch=10)
    assert receipt.compliant is False
    assert any(
        "org-gamma" in v and "7" in v and "10" in v and "stale" in v
        for v in receipt.violations
    )


def test_revoked_key_direct_and_via_audit_trail_fails_closed() -> None:
    # Direct revoked_keys set
    direct_receipt = audit_revocation_epochs(
        [_valid_record(org_id="org-alpha", epoch=2, key_id="k-old")],
        revoked_keys={"k-old"},
    )
    assert direct_receipt.compliant is False
    assert any(
        "org-alpha" in v and "k-old" in v and "2" in v
        for v in direct_receipt.violations
    )

    # Via KeyRotationAuditTrail wiring
    trail = KeyRotationAuditTrail()
    trail.append(1, "k-trail-revoked", "create", timestamp_utc="2027-01-01T00:00:00Z")
    trail.append(2, "k-trail-revoked", "revoke", timestamp_utc="2027-01-01T00:01:00Z")
    assert trail.revoked_key_ids() == frozenset({"k-trail-revoked"})

    trail_receipt = trail.audit_revocation_epochs(
        [_valid_record(org_id="org-delta", epoch=9, key_id="k-trail-revoked")]
    )
    assert trail_receipt.compliant is False
    assert any(
        "org-delta" in v and "k-trail-revoked" in v and "9" in v
        for v in trail_receipt.violations
    )


def test_non_pqc_algorithm_fails_closed() -> None:
    assert is_pqc_algorithm("ML-DSA-87") is True
    assert is_pqc_algorithm("RSA-2048") is False
    assert is_pqc_algorithm("Ed25519") is False

    receipt = audit_revocation_epochs(
        [_valid_record(org_id="org-eps", epoch=1, algorithm="ECDSA-P256")]
    )
    assert receipt.compliant is False
    assert any(
        "org-eps" in v and "ECDSA-P256" in v and "1" in v
        for v in receipt.violations
    )


def test_malformed_record_and_secret_marker_fail_closed() -> None:
    pem_marker = "-----BEGIN " + "PRIVATE KEY-----"
    receipt = audit_revocation_epochs(
        [
            {"org_id": "org-alpha", "epoch": True, "krl_epoch": 1, "key_id": "k1", "algorithm": "ML-DSA-65"},
            {
                "org_id": "org-alpha",
                "epoch": 2,
                "krl_epoch": 1,
                "key_id": "k2",
                "algorithm": "ML-DSA-65",
                "metadata": {"note": pem_marker},
            },
        ]
    )
    assert receipt.compliant is False
    assert len(receipt.violations) == 2


def test_zero_fractalpus_imports_in_src() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot"
    needle = "fractal" + "pus"
    offenders = [
        str(p.relative_to(src_root))
        for p in src_root.rglob("*.py")
        if needle in p.read_text(encoding="utf-8")
    ]
    assert offenders == []
