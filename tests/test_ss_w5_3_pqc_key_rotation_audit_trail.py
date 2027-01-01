"""Tests for tamper-evident PQC key-escrow & rotation audit trail (Issue #158)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification.certificate import (
    GENESIS_PREV_SHA384,
    KeyAuditVerificationResult,
    KeyLifecycleEvent,
    KeyRotationAuditTrail,
    SecretMaterialError,
    seal_proof_certificate,
    verify_key_audit_chain,
    verify_proof_certificate,
)
from smartscript_depot.verification.key_rotation_audit_trail import (
    KEY_AUDIT_SCHEMA_VERSION,
    VALID_KEY_ACTIONS,
)


def _build_full_lifecycle_trail(ledger_path: Path | None = None) -> KeyRotationAuditTrail:
    trail = KeyRotationAuditTrail(ledger_path=ledger_path)
    trail.append(
        0,
        "pqc-key-001",
        "create",
        metadata={"alg": "ML-DSA-65", "owner": "release-authority"},
        attestation_sha384="a" * 96,
        timestamp_utc="2027-01-01T00:00:00Z",
    )
    trail.append(
        1,
        "pqc-key-001",
        "escrow",
        metadata={"custodians": 3, "threshold": 2},
        attestation_sha384="b" * 96,
        timestamp_utc="2027-01-01T01:00:00Z",
    )
    trail.append(
        2,
        "pqc-key-002",
        "rotate",
        metadata={"replaces": "pqc-key-001"},
        attestation_sha384="c" * 96,
        timestamp_utc="2027-01-01T02:00:00Z",
    )
    trail.append(
        3,
        "pqc-key-001",
        "revoke",
        metadata={"reason": "scheduled-rotation"},
        attestation_sha384="d" * 96,
        timestamp_utc="2027-01-01T03:00:00Z",
    )
    return trail


def _seal_demo_certificate() -> tuple[Any, dict[str, Any]]:
    manifest = {"id": "demo/pqc-audit-pack", "version": "1.0.0", "steps": []}
    effect_res = {"ok": True, "inferred_effects": ["pure"], "declared_effects": ["pure"]}
    taint_res = {"ok": True}
    bounds_res = {
        "ok": True,
        "max_depth_bound": 2,
        "max_cost_usd_bound": 0.05,
        "max_s2_calls_bound": 1,
    }
    cert = seal_proof_certificate(
        manifest=manifest,
        manifest_id="demo/pqc-audit-pack",
        effect_result=effect_res,
        taint_result=taint_res,
        bounds_result=bounds_res,
        key="unit-test-hmac-key-for-audit-trail",
    )
    return cert, manifest


def test_full_lifecycle_and_jsonl_roundtrip(tmp_path: Path) -> None:
    ledger = tmp_path / "key_audit.jsonl"
    trail = _build_full_lifecycle_trail(ledger_path=ledger)

    assert len(trail.events) == 4
    assert tuple(ev.action for ev in trail.events) == VALID_KEY_ACTIONS
    assert trail.events[0].prev_sha384 == GENESIS_PREV_SHA384
    assert trail.events[0].schema_version == KEY_AUDIT_SCHEMA_VERSION

    res = trail.verify()
    assert isinstance(res, KeyAuditVerificationResult)
    assert res.chain_valid is True
    assert res.entry_count == 4
    assert res.latest_epoch == 3
    assert res.latest_sha384 == trail.events[-1].entry_sha384
    assert res.offending_index is None
    assert res.reason == ""

    # Reload from JSONL file and verify both via KeyRotationAuditTrail and directly via Path.
    reloaded = KeyRotationAuditTrail.load_jsonl(ledger)
    assert reloaded.events == trail.events
    assert reloaded.verify().chain_valid is True
    assert verify_key_audit_chain(ledger).chain_valid is True

    # save_jsonl round-trip
    copy_path = tmp_path / "copy.jsonl"
    reloaded.save_jsonl(copy_path)
    assert verify_key_audit_chain(copy_path).chain_valid is True


def test_tampering_one_character_in_earlier_epoch_fails_closed() -> None:
    trail = _build_full_lifecycle_trail()
    entries = [ev.to_dict() for ev in trail.events]
    # Flip 1 character in epoch 1 metadata.
    entries[1]["metadata"] = {"custodians": 4, "threshold": 2}

    res = verify_key_audit_chain(entries)
    assert res.chain_valid is False
    assert res.offending_index == 1
    assert "SHA-384 mismatch" in res.reason


def test_reordering_entries_fails_closed() -> None:
    trail = _build_full_lifecycle_trail()
    entries = [ev.to_dict() for ev in trail.events]
    entries[1], entries[2] = entries[2], entries[1]

    res = verify_key_audit_chain(entries)
    assert res.chain_valid is False
    assert res.offending_index == 1
    assert "prev_sha384" in res.reason or "epoch" in res.reason


def test_deleting_entry_fails_closed() -> None:
    trail = _build_full_lifecycle_trail()
    entries = [ev.to_dict() for ev in trail.events]
    del entries[1]

    res = verify_key_audit_chain(entries)
    assert res.chain_valid is False
    assert res.offending_index == 1
    assert "prev_sha384" in res.reason


def test_forged_genesis_or_prev_sha384_fails_closed() -> None:
    trail = _build_full_lifecycle_trail()
    entries = [ev.to_dict() for ev in trail.events]
    entries[0]["prev_sha384"] = "f" * 96

    res = verify_key_audit_chain(entries)
    assert res.chain_valid is False
    assert res.offending_index == 0
    assert "genesis" in res.reason


def test_secret_material_rejected_before_any_memory_or_disk_write(tmp_path: Path) -> None:
    ledger = tmp_path / "secret_guard.jsonl"
    trail = KeyRotationAuditTrail(ledger_path=ledger)
    trail.append(0, "pqc-key-001", "create", timestamp_utc="2027-01-01T00:00:00Z")
    baseline_bytes = ledger.read_bytes()

    # Construct synthetic private-key marker via concatenation for public hygiene.
    synthetic_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n"
    with pytest.raises(SecretMaterialError):
        trail.append(
            1,
            "pqc-key-001",
            "escrow",
            metadata={"note": synthetic_pem},
            timestamp_utc="2027-01-01T01:00:00Z",
        )

    # Secret-key field name also rejected.
    with pytest.raises(SecretMaterialError):
        trail.append(
            1,
            "pqc-key-001",
            "escrow",
            metadata={"nested": {"sk_seed": "deadbeef"}},
            timestamp_utc="2027-01-01T01:00:00Z",
        )

    # Zero secret bytes written to memory ledger or disk file.
    assert len(trail.events) == 1
    assert ledger.read_bytes() == baseline_bytes
    assert synthetic_pem.encode("utf-8") not in ledger.read_bytes()
    assert b"deadbeef" not in ledger.read_bytes()
    assert trail.verify().chain_valid is True


def test_malformed_jsonl_line_fails_closed(tmp_path: Path) -> None:
    ledger = tmp_path / "malformed.jsonl"
    trail = _build_full_lifecycle_trail(ledger_path=ledger)
    assert trail.verify().chain_valid is True

    with ledger.open("a", encoding="utf-8") as fh:
        fh.write("{not-valid-json\n")

    res = verify_key_audit_chain(ledger)
    assert res.chain_valid is False
    assert res.offending_index == 4
    assert "Malformed JSONL" in res.reason


def test_certificate_wiring_accepts_valid_and_rejects_tampered_chain() -> None:
    cert, manifest = _seal_demo_certificate()
    trail = _build_full_lifecycle_trail()
    hmac_key = "unit-test-hmac-key-for-audit-trail"

    # Backward-compatible default (key_audit_chain=None) still passes.
    assert verify_proof_certificate(cert, manifest=manifest, key=hmac_key) is True

    # Valid chain passes both StaticProofCertificateV1.verify_integrity and verify_proof_certificate.
    assert (
        cert.verify_integrity(manifest=manifest, key=hmac_key, key_audit_chain=trail)
        is True
    )
    assert (
        verify_proof_certificate(cert, manifest=manifest, key=hmac_key, key_audit_chain=trail)
        is True
    )

    # Tampered chain fails closed.
    tampered = [ev.to_dict() for ev in trail.events]
    tampered[2]["key_id"] = "pqc-key-999"
    assert (
        cert.verify_integrity(manifest=manifest, key=hmac_key, key_audit_chain=tampered)
        is False
    )
    assert (
        verify_proof_certificate(
            cert, manifest=manifest, key=hmac_key, key_audit_chain=tampered
        )
        is False
    )


def test_event_roundtrip_and_non_monotonic_epoch_rejected() -> None:
    trail = _build_full_lifecycle_trail()
    ev = trail.events[0]
    rebuilt = KeyLifecycleEvent.from_dict(json.loads(json.dumps(ev.to_dict())))
    assert rebuilt == ev

    with pytest.raises(ValueError, match="Non-monotonic epoch"):
        trail.append(2, "pqc-key-003", "create")
