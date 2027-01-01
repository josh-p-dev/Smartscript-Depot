"""Adversarial and regression tests for SS-W22-2 PQC key-rotation grace-window gate."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from smartscript_depot.verification.key_rotation_grace_gate import (
    REASON_ALG_MISMATCH,
    REASON_GRACE_EXPIRED,
    REASON_GRACE_NOT_YET_ACTIVE,
    REASON_INVALID_EPOCH_TRANSITION,
    REASON_INVALID_GRACE_WINDOW,
    REASON_INVALID_KEY_ID,
    REASON_INVERTED_GRACE_WINDOW,
    REASON_KEY_REVOKED,
    REASON_KRL_MALFORMED,
    REASON_MALFORMED_TIMESTAMP,
    REASON_NEW_KEY_ACCEPTED,
    REASON_NON_PQC_ALG,
    REASON_OLD_KEY_ACCEPTED_IN_GRACE,
    REASON_PUBLIC_KEY_DIGEST_MISMATCH,
    REASON_REVOKED_OVERRIDES_GRACE,
    REASON_UNKNOWN_KEY_ID,
    GraceGateVerdict,
    RotationGraceWindow,
    build_rotation_grace_window,
    evaluate_key_rotation_grace_gate,
)
from smartscript_depot.verification.pqc_key_rotation import (
    append_krl_revocation,
    rotate_signing_epoch,
)
from smartscript_depot.verification.pqc_key_rotation import (
    build_rotation_grace_window as reexported_build_window,
)
from smartscript_depot.verification.pqc_key_rotation import (
    evaluate_key_rotation_grace_gate as reexported_evaluate_gate,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sample_window(*, alg: str = "slh-dsa-shake-256f") -> RotationGraceWindow:
    return build_rotation_grace_window(
        old_key_id="pqc-e1-oldkey",
        new_key_id="pqc-e2-newkey",
        alg=alg,
        old_epoch=1,
        new_epoch=2,
        not_before_utc="2027-01-01T00:00:00Z",
        grace_expires_utc="2027-01-02T00:00:00Z",
        old_public_key_sha384=hashlib.sha384(b"old-pk").hexdigest(),
        new_public_key_sha384=hashlib.sha384(b"new-pk").hexdigest(),
    )


@pytest.mark.parametrize("alg", ["slh-dsa-shake-256f", "ML-DSA-87", "SLH-DSA-SHA2-256s"])
def test_retiring_pqc_key_within_grace_window_passes(alg: str) -> None:
    window = _sample_window(alg=alg)
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert isinstance(verdict, GraceGateVerdict)
    assert verdict.accepted is True
    assert verdict.key_role == "old_retiring"
    assert verdict.reason_code == REASON_OLD_KEY_ACCEPTED_IN_GRACE
    assert verdict.revoked is False
    assert verdict.in_grace_window is True
    assert len(verdict.receipt_sha384) == 96

    # Deterministic receipt
    verdict_repeat = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert verdict_repeat.receipt_sha384 == verdict.receipt_sha384
    assert verdict.to_dict()["receipt_sha384"] == verdict.receipt_sha384


def test_active_new_pqc_key_passes_during_and_after_grace_window() -> None:
    window = _sample_window(alg="ML-DSA-87")
    during = evaluate_key_rotation_grace_gate(
        "pqc-e2-newkey",
        window,
        now_utc="2027-01-01T06:00:00Z",
        public_key_sha384=hashlib.sha384(b"new-pk").hexdigest(),
    )
    assert during.accepted is True
    assert during.key_role == "new_active"
    assert during.reason_code == REASON_NEW_KEY_ACCEPTED
    assert during.in_grace_window is True

    after = evaluate_key_rotation_grace_gate(
        "pqc-e2-newkey",
        window,
        now_utc="2027-01-05T00:00:00Z",
    )
    assert after.accepted is True
    assert after.key_role == "new_active"
    assert after.reason_code == REASON_NEW_KEY_ACCEPTED
    assert after.in_grace_window is False


def test_retiring_key_past_grace_expiry_fails_closed() -> None:
    window = _sample_window()
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-02T00:00:01Z",
    )
    assert verdict.accepted is False
    assert verdict.key_role == "old_retiring"
    assert verdict.reason_code == REASON_GRACE_EXPIRED
    assert verdict.in_grace_window is False
    assert verdict.revoked is False


def test_before_not_before_fails_closed() -> None:
    window = _sample_window()
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2026-12-31T23:59:59Z",
    )
    assert verdict.accepted is False
    assert verdict.reason_code == REASON_GRACE_NOT_YET_ACTIVE
    assert verdict.in_grace_window is False


def test_revoked_key_inside_active_grace_window_fails_closed_explicit_set() -> None:
    window = _sample_window()
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        revoked_key_ids={"pqc-e1-oldkey"},
    )
    assert verdict.accepted is False
    assert verdict.revoked is True
    assert verdict.in_grace_window is True
    assert verdict.reason_code == REASON_REVOKED_OVERRIDES_GRACE


def test_revoked_new_key_fails_closed() -> None:
    window = _sample_window()
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e2-newkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        revoked_key_ids=["pqc-e2-newkey"],
    )
    assert verdict.accepted is False
    assert verdict.revoked is True
    assert verdict.reason_code == REASON_KEY_REVOKED


def test_malformed_and_missing_krl_fail_closed(tmp_path: Path) -> None:
    window = _sample_window()
    missing = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        krl_path=tmp_path / "does-not-exist.krl.json",
    )
    assert missing.accepted is False
    assert missing.revoked is True
    assert missing.reason_code == REASON_KRL_MALFORMED

    bad_krl = tmp_path / "bad.krl.json"
    bad_krl.write_text("{not-json", encoding="utf-8")
    malformed = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        krl_path=bad_krl,
    )
    assert malformed.accepted is False
    assert malformed.revoked is True
    assert malformed.reason_code == REASON_KRL_MALFORMED


@pytest.mark.parametrize("bad_alg", ["ed25519", "rsa-2048", "ecdsa-p256", ""])
def test_non_pqc_algorithm_fails_closed(bad_alg: str) -> None:
    window = _sample_window(alg=bad_alg)
    verdict = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert verdict.accepted is False
    assert verdict.reason_code == REASON_NON_PQC_ALG


def test_adversarial_inputs_fail_closed() -> None:
    window = _sample_window()

    # Algorithm mismatch
    v_alg = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        alg="ML-DSA-87",
    )
    assert v_alg.accepted is False
    assert v_alg.reason_code == REASON_ALG_MISMATCH

    # Unknown key ID
    v_unknown = evaluate_key_rotation_grace_gate(
        "pqc-e9-rogue",
        window,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert v_unknown.accepted is False
    assert v_unknown.reason_code == REASON_UNKNOWN_KEY_ID

    # Empty key ID
    v_empty = evaluate_key_rotation_grace_gate(
        "   ",
        window,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert v_empty.accepted is False
    assert v_empty.reason_code == REASON_INVALID_KEY_ID

    # Naive / malformed timestamps
    v_naive = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00",
    )
    assert v_naive.accepted is False
    assert v_naive.reason_code == REASON_MALFORMED_TIMESTAMP

    # Inverted grace window
    inverted = RotationGraceWindow(
        old_key_id="pqc-e1-old",
        new_key_id="pqc-e2-new",
        alg="ML-DSA-87",
        old_epoch=1,
        new_epoch=2,
        not_before_utc="2027-01-05T00:00:00Z",
        grace_expires_utc="2027-01-01T00:00:00Z",
    )
    v_inv = evaluate_key_rotation_grace_gate(
        "pqc-e1-old",
        inverted,
        now_utc="2027-01-03T00:00:00Z",
    )
    assert v_inv.accepted is False
    assert v_inv.reason_code == REASON_INVERTED_GRACE_WINDOW

    # Invalid epoch transition
    bad_epoch = RotationGraceWindow(
        old_key_id="pqc-e2-old",
        new_key_id="pqc-e1-new",
        alg="ML-DSA-87",
        old_epoch=2,
        new_epoch=2,
        not_before_utc="2027-01-01T00:00:00Z",
        grace_expires_utc="2027-01-02T00:00:00Z",
    )
    v_ep = evaluate_key_rotation_grace_gate(
        "pqc-e2-old",
        bad_epoch,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert v_ep.accepted is False
    assert v_ep.reason_code == REASON_INVALID_EPOCH_TRANSITION

    # Identical old/new key IDs
    same_keys = RotationGraceWindow(
        old_key_id="pqc-same",
        new_key_id="pqc-same",
        alg="ML-DSA-87",
        old_epoch=1,
        new_epoch=2,
        not_before_utc="2027-01-01T00:00:00Z",
        grace_expires_utc="2027-01-02T00:00:00Z",
    )
    v_same = evaluate_key_rotation_grace_gate(
        "pqc-same",
        same_keys,
        now_utc="2027-01-01T12:00:00Z",
    )
    assert v_same.accepted is False
    assert v_same.reason_code == REASON_INVALID_GRACE_WINDOW

    # Public key digest mismatch
    v_digest = evaluate_key_rotation_grace_gate(
        "pqc-e1-oldkey",
        window,
        now_utc="2027-01-01T12:00:00Z",
        public_key_sha384=hashlib.sha384(b"wrong-pk").hexdigest(),
    )
    assert v_digest.accepted is False
    assert v_digest.reason_code == REASON_PUBLIC_KEY_DIGEST_MISMATCH


def test_end_to_end_rotate_epoch_krl_and_grace_gate(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    krl_path = tmp_path / "depot.krl.json"

    e1 = rotate_signing_epoch(
        key_dir,
        current_epoch=0,
        created_utc="2027-01-01T00:00:00Z",
    )
    e2 = rotate_signing_epoch(
        key_dir,
        current_epoch=1,
        created_utc="2027-01-02T00:00:00Z",
    )

    window = reexported_build_window(
        old_key_id=e1["key_id"],
        new_key_id=e2["key_id"],
        alg=e2["alg"],
        old_epoch=e1["epoch"],
        new_epoch=e2["epoch"],
        not_before_utc="2027-01-02T00:00:00Z",
        grace_seconds=86400,
        old_public_key_sha384=e1["public_key_sha384"],
        new_public_key_sha384=e2["public_key_sha384"],
    )
    roundtrip = RotationGraceWindow.from_dict(window.to_dict())
    assert roundtrip == window

    # Retiring e1 key is accepted inside the 24h grace window before revocation
    ok_old = reexported_evaluate_gate(
        e1["key_id"],
        roundtrip,
        now_utc="2027-01-02T12:00:00Z",
        public_key_sha384=e1["public_key_sha384"],
    )
    assert ok_old.accepted is True
    assert ok_old.reason_code == REASON_OLD_KEY_ACCEPTED_IN_GRACE

    # Revoke e1 via real append_krl_revocation -> immediately rejected inside grace window
    append_krl_revocation(
        krl_path,
        key_id=e1["key_id"],
        reason="key_compromised",
        revoked_utc="2027-01-02T12:05:00Z",
        epoch=e1["epoch"],
    )
    revoked_old = reexported_evaluate_gate(
        e1["key_id"],
        roundtrip,
        now_utc="2027-01-02T12:10:00Z",
        krl_path=krl_path,
    )
    assert revoked_old.accepted is False
    assert revoked_old.revoked is True
    assert revoked_old.in_grace_window is True
    assert revoked_old.reason_code == REASON_REVOKED_OVERRIDES_GRACE

    # Active e2 key remains accepted against the same KRL
    ok_new = reexported_evaluate_gate(
        e2["key_id"],
        roundtrip,
        now_utc="2027-01-02T12:10:00Z",
        krl_path=krl_path,
        public_key_sha384=e2["public_key_sha384"],
    )
    assert ok_new.accepted is True
    assert ok_new.reason_code == REASON_NEW_KEY_ACCEPTED


def test_repo_invariants_do_router_loc_and_zero_fractalpus_imports() -> None:
    do_router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert loc <= 250, f"do_router.py exceeded 250 LOC: {loc}"

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    offenders: list[str] = []
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import fractalpus", "from fractalpus")):
                offenders.append(str(py_file.relative_to(REPO_ROOT)))
                break
    assert offenders == [], f"Forbidden fractalpus imports in src/: {offenders}"
