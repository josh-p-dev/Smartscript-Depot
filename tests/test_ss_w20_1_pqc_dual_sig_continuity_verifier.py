"""Behavioral and adversarial tests for offline PQC dual-signature continuity verification."""

from __future__ import annotations

import base64
from dataclasses import replace

from smartscript_depot.verification.pqc_dual_sig_continuity_verifier import (
    APPROVED_PQC_FAMILIES,
    CLASSICAL_ONLY_ALGS,
    CONTINUITY_SCHEMA_VERSION,
    GENESIS_TRANSITION_DIGEST_SHA384,
    DualSigTransitionRecord,
    build_dual_sig_transition_record,
    verify_pqc_dual_sig_continuity,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    POLICY_DUAL_OPTIONAL,
    POLICY_DUAL_REQUIRED,
    POLICY_PQC_ONLY,
    ed25519_generate_keypair,
    sign_dual_sig_bundle,
    verify_migration_continuity,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair as slh_dsa_generate_keypair


def _b64(label: bytes) -> str:
    return base64.b64encode(label).decode("ascii")


def _sample_chain(payload: dict[str, str]) -> list[DualSigTransitionRecord]:
    t0 = build_dual_sig_transition_record(
        epoch=1,
        transition_id="tx-epoch-1",
        payload=payload,
        previous_transition_digest=GENESIS_TRANSITION_DIGEST_SHA384,
        policy_mode=POLICY_DUAL_OPTIONAL,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"ml-dsa-87-sig-epoch-1"),
        secondary_signature_b64=_b64(b"slh-dsa-sig-epoch-1"),
        primary_key_id="mldsa-k1",
        secondary_key_id="slh-k1",
        recorded_utc="2026-01-01T00:00:00Z",
    )
    t1 = build_dual_sig_transition_record(
        epoch=2,
        transition_id="tx-epoch-2",
        payload=payload,
        previous_transition_digest=t0.transition_digest_sha384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"ml-dsa-87-sig-epoch-2"),
        secondary_signature_b64=_b64(b"slh-dsa-sig-epoch-2"),
        primary_key_id="mldsa-k2",
        secondary_key_id="slh-k2",
        recorded_utc="2026-01-02T00:00:00Z",
    )
    t2 = build_dual_sig_transition_record(
        epoch=3,
        transition_id="tx-epoch-3",
        payload=payload,
        previous_transition_digest=t1.transition_digest_sha384,
        policy_mode=POLICY_PQC_ONLY,
        primary_pqc_alg="ML-DSA-87",
        secondary_pqc_alg="slh-dsa-sha2-256f",
        primary_signature_b64=_b64(b"ml-dsa-87-sig-epoch-3"),
        secondary_signature_b64=_b64(b"slh-dsa-sig-epoch-3"),
        primary_key_id="mldsa-k3",
        secondary_key_id="slh-k3",
        recorded_utc="2026-01-03T00:00:00Z",
    )
    return [t0, t1, t2]


def test_valid_multi_epoch_dual_pqc_chain_passes() -> None:
    payload = {"pack": "demo-pack", "version": "1.0.0"}
    chain = _sample_chain(payload)

    receipt = verify_pqc_dual_sig_continuity(chain, expected_payload=payload)

    assert receipt.continuous is True
    assert receipt.downgrade_detected is False
    assert receipt.checked_transitions == 3
    assert receipt.failed_transition_index is None
    assert receipt.reason == "OK"
    assert receipt.reasons == ()
    assert receipt.head_transition_digest_sha384 == chain[-1].transition_digest_sha384
    assert receipt.to_dict()["schema_version"] == CONTINUITY_SCHEMA_VERSION
    assert "ml-dsa-87" in APPROVED_PQC_FAMILIES
    assert "ed25519" in CLASSICAL_ONLY_ALGS


def test_end_to_end_real_dual_sig_bundle_cryptographic_continuity() -> None:
    payload = {"artifact": "smartscript-bundle", "release": "v0.26.0"}
    ed_pub, ed_sec = ed25519_generate_keypair(seed=b"\x11" * 32)
    slh_pub, slh_sec = slh_dsa_generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=b"\x22" * 32,
        sk_prf=b"\x33" * 32,
        pk_seed=b"\x44" * 32,
    )

    bundle_e1 = sign_dual_sig_bundle(
        payload,
        ed25519_secret_key=ed_sec,
        slh_dsa_secret_key=slh_sec,
        slh_dsa_alg="slh-dsa-shake-256f",
        digest_alg="sha384",
        ed25519_key_id="ed-k1",
        slh_dsa_key_id="slh-k1",
        deterministic=True,
    )
    bundle_e2 = sign_dual_sig_bundle(
        payload,
        slh_dsa_secret_key=slh_sec,
        slh_dsa_alg="slh-dsa-shake-256f",
        digest_alg="sha384",
        slh_dsa_key_id="slh-k1",
        deterministic=True,
    )

    rec1 = build_dual_sig_transition_record(
        epoch=1,
        transition_id="mig-e1",
        payload=payload,
        previous_transition_digest=GENESIS_TRANSITION_DIGEST_SHA384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        primary_signature_b64=_b64(b"mldsa-e1-sig"),
        primary_key_id="ed-k1",
        dual_sig_bundle=bundle_e1,
    )
    rec2 = build_dual_sig_transition_record(
        epoch=2,
        transition_id="mig-e2",
        payload=payload,
        previous_transition_digest=rec1.transition_digest_sha384,
        policy_mode=POLICY_PQC_ONLY,
        primary_pqc_alg="ml-dsa-87",
        primary_signature_b64=_b64(b"mldsa-e2-sig"),
        primary_key_id="mldsa-k2",
        dual_sig_bundle=bundle_e2,
    )

    receipt = verify_migration_continuity(
        [rec1, rec2],
        expected_payload=payload,
        dual_sig_bundles=[bundle_e1, bundle_e2],
        ed25519_public_keys={"ed-k1": ed_pub},
        slh_dsa_public_keys={"slh-k1": slh_pub},
    )
    assert receipt.continuous is True
    assert receipt.downgrade_detected is False
    assert receipt.checked_transitions == 2
    assert receipt.failed_transition_index is None

    # Wrong SLH-DSA public key must fail closed on epoch index 0
    bad_slh_pub = bytes([slh_pub[0] ^ 0xFF]) + slh_pub[1:]
    failed = verify_migration_continuity(
        [rec1, rec2],
        expected_payload=payload,
        dual_sig_bundles=[bundle_e1, bundle_e2],
        ed25519_public_keys={"ed-k1": ed_pub},
        slh_dsa_public_keys={"slh-k1": bad_slh_pub},
    )
    assert failed.continuous is False
    assert failed.failed_transition_index == 0
    assert failed.reason.startswith("BUNDLE_VERIFICATION_FAILED:")


def test_classical_only_downgrade_blocked_fail_closed() -> None:
    payload = {"pack": "downgrade-check"}
    chain = _sample_chain(payload)

    # Case A: classical signature present with PQC signatures stripped at index 1
    stripped = build_dual_sig_transition_record(
        epoch=2,
        transition_id="tx-stripped",
        payload=payload,
        previous_transition_digest=chain[0].transition_digest_sha384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64="",
        secondary_signature_b64="",
        classical_alg="ed25519",
        classical_signature_b64=_b64(b"classical-only-sig"),
    )
    res_stripped = verify_pqc_dual_sig_continuity([chain[0], stripped], expected_payload=payload)
    assert res_stripped.continuous is False
    assert res_stripped.downgrade_detected is True
    assert res_stripped.failed_transition_index == 1
    assert res_stripped.reason == "CLASSICAL_DOWNGRADE_BLOCKED"

    # Case B: ed25519 substituted into a PQC slot at index 1
    substituted = build_dual_sig_transition_record(
        epoch=2,
        transition_id="tx-substituted",
        payload=payload,
        previous_transition_digest=chain[0].transition_digest_sha384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ed25519",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"fake-ed25519"),
        secondary_signature_b64=_b64(b"slh-sig"),
    )
    res_sub = verify_pqc_dual_sig_continuity([chain[0], substituted], expected_payload=payload)
    assert res_sub.continuous is False
    assert res_sub.downgrade_detected is True
    assert res_sub.failed_transition_index == 1
    assert res_sub.reason == "CLASSICAL_DOWNGRADE_BLOCKED"


def test_policy_mode_regression_blocked_fail_closed() -> None:
    payload = {"pack": "policy-regression"}
    t0 = build_dual_sig_transition_record(
        epoch=1,
        transition_id="tx-pqc-only",
        payload=payload,
        previous_transition_digest=GENESIS_TRANSITION_DIGEST_SHA384,
        policy_mode=POLICY_PQC_ONLY,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"mldsa-1"),
        secondary_signature_b64=_b64(b"slh-1"),
    )
    t1_regressed = build_dual_sig_transition_record(
        epoch=2,
        transition_id="tx-regressed",
        payload=payload,
        previous_transition_digest=t0.transition_digest_sha384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"mldsa-2"),
        secondary_signature_b64=_b64(b"slh-2"),
    )

    receipt = verify_pqc_dual_sig_continuity([t0, t1_regressed], expected_payload=payload)
    assert receipt.continuous is False
    assert receipt.downgrade_detected is True
    assert receipt.failed_transition_index == 1
    assert receipt.reason == "POLICY_DOWNGRADE_BLOCKED"


def test_broken_link_replayed_epoch_and_tampered_digests_fail_closed() -> None:
    payload = {"pack": "tamper-suite"}
    chain = _sample_chain(payload)

    # 1. Broken previous_transition_digest link at index 1
    broken_link = build_dual_sig_transition_record(
        epoch=2,
        transition_id="tx-broken-link",
        payload=payload,
        previous_transition_digest="a" * 96,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"mldsa-2"),
        secondary_signature_b64=_b64(b"slh-2"),
    )
    r_link = verify_pqc_dual_sig_continuity([chain[0], broken_link], expected_payload=payload)
    assert r_link.continuous is False
    assert r_link.failed_transition_index == 1
    assert r_link.reason == "BROKEN_EPOCH_LINK"

    # 2. Replayed epoch number at index 1
    replayed = build_dual_sig_transition_record(
        epoch=1,
        transition_id="tx-replayed-epoch",
        payload=payload,
        previous_transition_digest=chain[0].transition_digest_sha384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"mldsa-2"),
        secondary_signature_b64=_b64(b"slh-2"),
    )
    r_replay = verify_pqc_dual_sig_continuity([chain[0], replayed], expected_payload=payload)
    assert r_replay.continuous is False
    assert r_replay.failed_transition_index == 1
    assert r_replay.reason == "REPLAYED_EPOCH"

    # 3. 1-byte tampered transition_digest_sha384 at index 2
    orig = chain[2].transition_digest_sha384
    flipped = ("1" if orig[0] == "0" else "0") + orig[1:]
    tampered_td = replace(chain[2], transition_digest_sha384=flipped)
    r_td = verify_pqc_dual_sig_continuity(
        [chain[0], chain[1], tampered_td], expected_payload=payload
    )
    assert r_td.continuous is False
    assert r_td.failed_transition_index == 2
    assert r_td.reason == "TRANSITION_DIGEST_TAMPERED"

    # 4. 1-byte tampered payload_digest_sha384 at index 1
    orig_pd = chain[1].payload_digest_sha384
    flipped_pd = ("1" if orig_pd[0] == "0" else "0") + orig_pd[1:]
    tampered_pd = replace(chain[1], payload_digest_sha384=flipped_pd)
    r_pd = verify_pqc_dual_sig_continuity([chain[0], tampered_pd], expected_payload=payload)
    assert r_pd.continuous is False
    assert r_pd.failed_transition_index == 1
    assert r_pd.reason == "PAYLOAD_DIGEST_MISMATCH"


def test_empty_malformed_bad_b64_and_unapproved_pqc_fail_closed() -> None:
    payload = {"pack": "malformed-suite"}

    # Empty chain
    r_empty = verify_pqc_dual_sig_continuity([], expected_payload=payload)
    assert r_empty.continuous is False
    assert r_empty.reason == "EMPTY_TRANSITION_CHAIN"

    # Malformed record
    r_malformed = verify_pqc_dual_sig_continuity(
        [{"epoch": "not-an-int"}], expected_payload=payload
    )
    assert r_malformed.continuous is False
    assert r_malformed.failed_transition_index == 0
    assert r_malformed.reason == "MALFORMED_TRANSITION_RECORD"

    # Malformed base64 signature
    bad_b64 = build_dual_sig_transition_record(
        epoch=1,
        transition_id="tx-bad-b64",
        payload=payload,
        previous_transition_digest=GENESIS_TRANSITION_DIGEST_SHA384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="ml-dsa-87",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64="!!!not-valid-base64!!!",
        secondary_signature_b64=_b64(b"slh-ok"),
    )
    r_b64 = verify_pqc_dual_sig_continuity([bad_b64], expected_payload=payload)
    assert r_b64.continuous is False
    assert r_b64.failed_transition_index == 0
    assert r_b64.reason == "MALFORMED_PRIMARY_PQC_SIGNATURE"

    # Unapproved PQC algorithm
    unapproved = build_dual_sig_transition_record(
        epoch=1,
        transition_id="tx-unapproved",
        payload=payload,
        previous_transition_digest=GENESIS_TRANSITION_DIGEST_SHA384,
        policy_mode=POLICY_DUAL_REQUIRED,
        primary_pqc_alg="toy-pqc-999",
        secondary_pqc_alg="slh-dsa-shake-256f",
        primary_signature_b64=_b64(b"sig-1"),
        secondary_signature_b64=_b64(b"sig-2"),
    )
    r_unapp = verify_pqc_dual_sig_continuity([unapproved], expected_payload=payload)
    assert r_unapp.continuous is False
    assert r_unapp.failed_transition_index == 0
    assert r_unapp.reason == "UNAPPROVED_PRIMARY_PQC_ALG"


def test_serialization_roundtrip_preserves_sha384_digest_and_verification() -> None:
    payload = {"pack": "roundtrip-check", "epoch_count": 3}
    chain = _sample_chain(payload)
    serialized = [rec.to_dict() for rec in chain]
    restored = [DualSigTransitionRecord.from_dict(item) for item in serialized]

    for original, rebuilt in zip(chain, restored, strict=True):
        assert rebuilt.transition_digest_sha384 == original.transition_digest_sha384
        assert rebuilt.compute_digest_sha384() == original.transition_digest_sha384

    receipt = verify_pqc_dual_sig_continuity(restored, expected_payload=payload)
    assert receipt.continuous is True
    assert receipt.downgrade_detected is False
    assert receipt.checked_transitions == 3
    assert receipt.failed_transition_index is None
