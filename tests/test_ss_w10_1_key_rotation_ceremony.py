"""Behavioral and adversarial tests for SS-W10-1 M-of-N PQC key-rotation ceremony verifier."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest

from smartscript_depot.security import (
    ERROR_CONTINUITY_BROKEN,
    ERROR_DUPLICATE_SIGNER_REJECTED,
    ERROR_EPOCH_ROLLBACK,
    ERROR_INVALID_EPOCH,
    ERROR_INVALID_ROOT_DIGEST,
    ERROR_INVALID_THRESHOLD,
    ERROR_QUORUM_NOT_MET,
    ERROR_UNSUPPORTED_PQC_ALGORITHM,
    CeremonyVerificationReceipt,
    KeyRotationCeremony,
    create_key_rotation_ceremony,
    verify_key_rotation_ceremony,
)
from smartscript_depot.verification import pqc_quorum_verifier

OLD_ROOT = hashlib.sha384(b"root-epoch-1-seed").hexdigest()
NEW_ROOT = hashlib.sha384(b"root-epoch-2-seed").hexdigest()
WRONG_ROOT = hashlib.sha384(b"root-wrong-seed").hexdigest()
SIGNER_IDS = ("alice", "bob", "carol")


@pytest.mark.parametrize("alg", ["ML-DSA-87", "SLH-DSA", "slh-dsa-shake-256f", "slh-dsa-sha2-256f"])
def test_valid_3_of_5_pqc_rotation_ceremony_succeeds(alg: str) -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm=alg,
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=OLD_ROOT)
    assert isinstance(receipt, CeremonyVerificationReceipt)
    assert receipt.valid is True
    assert receipt.error_code is None
    assert receipt.old_epoch == 1
    assert receipt.new_epoch == 2
    assert receipt.threshold_m == 3
    assert receipt.total_signers_n == 5
    assert receipt.valid_signers == SIGNER_IDS
    assert receipt.rejected_signers == ()
    assert receipt.pqc_algorithm == alg.lower()
    # Round-trip serialization
    restored = KeyRotationCeremony.from_dict(ceremony.to_dict())
    assert verify_key_rotation_ceremony(restored, expected_old_root_sha384=OLD_ROOT).valid is True
    assert receipt.to_dict()["valid"] is True


def test_insufficient_quorum_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=("alice", "bob"),
    )
    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=OLD_ROOT)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_QUORUM_NOT_MET
    assert len(receipt.valid_signers) == 2


def test_duplicate_signer_replay_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=("alice", "bob", "alice"),
    )
    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=OLD_ROOT)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_DUPLICATE_SIGNER_REJECTED
    assert any(item["error_code"] == ERROR_DUPLICATE_SIGNER_REJECTED for item in receipt.rejected_signers)


def test_broken_old_root_continuity_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=WRONG_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=OLD_ROOT)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_CONTINUITY_BROKEN


def test_tampered_continuity_proof_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="slh-dsa-shake-256f",
        signer_ids=SIGNER_IDS,
    )
    tampered = replace(ceremony, continuity_proof="0" * 96)
    receipt = verify_key_rotation_ceremony(tampered, expected_old_root_sha384=OLD_ROOT)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_CONTINUITY_BROKEN


def test_identical_old_and_new_root_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=OLD_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_CONTINUITY_BROKEN


@pytest.mark.parametrize("bad_alg", ["ed25519", "rsa-2048", "unknown-pqc", ""])
def test_unsupported_pqc_algorithm_fails_closed(bad_alg: str) -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm=bad_alg,
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_UNSUPPORTED_PQC_ALGORITHM


def test_tampered_signer_signature_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    tampered_approvals = list(ceremony.signer_approvals)
    tampered_approvals[2] = {
        **tampered_approvals[2],
        "signature": "f" * 96,
    }
    tampered = replace(ceremony, signer_approvals=tuple(tampered_approvals))
    receipt = verify_key_rotation_ceremony(tampered)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_QUORUM_NOT_MET
    assert len(receipt.valid_signers) == 2
    assert len(receipt.rejected_signers) == 1


@pytest.mark.parametrize(("old_ep", "new_ep"), [(2, 1), (2, 2)])
def test_epoch_rollback_and_equal_epoch_fail_closed(old_ep: int, new_ep: int) -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=old_ep,
        new_epoch=new_ep,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_EPOCH_ROLLBACK


def test_bool_epoch_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    bad = replace(ceremony, new_epoch=True)
    receipt = verify_key_rotation_ceremony(bad)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_INVALID_EPOCH


@pytest.mark.parametrize(("m", "n"), [(0, 5), (6, 5), (True, 5)])
def test_invalid_threshold_fails_closed(m: int, n: int) -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=m,
        total_signers_n=n,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_INVALID_THRESHOLD


def test_malformed_root_digest_fails_closed() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384="not-a-sha384",
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = verify_key_rotation_ceremony(ceremony)
    assert receipt.valid is False
    assert receipt.error_code == ERROR_INVALID_ROOT_DIGEST


def test_pqc_quorum_verifier_integration() -> None:
    ceremony = create_key_rotation_ceremony(
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=OLD_ROOT,
        new_root_sha384=NEW_ROOT,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ML-DSA-87",
        signer_ids=SIGNER_IDS,
    )
    receipt = pqc_quorum_verifier.verify_key_rotation_ceremony(
        ceremony,
        expected_old_root_sha384=OLD_ROOT,
    )
    assert receipt.valid is True
    assert receipt.valid_signers == SIGNER_IDS
