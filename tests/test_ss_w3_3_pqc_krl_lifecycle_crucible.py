"""Behavioral and adversarial tests for the PQC + KRL + lockfile lifecycle crucible."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification import certificate, lifecycle_crucible
from smartscript_depot.verification.krl_lockfile_verifier import KrlLockfileVerificationResult
from smartscript_depot.verification.lifecycle_crucible import (
    LifecycleCrucibleReceipt,
    LifecycleStageReceipt,
    run_pqc_krl_lifecycle_crucible,
)
from smartscript_depot.verification.pqc_envelope import PackEnvelopeVerificationResult

EXPECTED_STAGES = (
    "sign",
    "build_catalog",
    "pin_lockfile",
    "verify_ok",
    "tamper_1_byte_blocked",
    "revoke_key_blocked",
)
DO_ROUTER_MAX_LOC = 250


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def test_lifecycle_crucible_passes_end_to_end() -> None:
    """Full 6-stage pure-stdlib PQC + KRL + lockfile crucible passes and round-trips JSON."""
    receipt = run_pqc_krl_lifecycle_crucible(
        seed=b"ss-w3-3-crucible-seed-v1",
        repo_root=_repo_root(),
    )
    assert isinstance(receipt, LifecycleCrucibleReceipt)
    assert receipt.all_passed is True
    assert receipt.verify_ok is True
    assert receipt.tamper_blocked is True
    assert receipt.revoked_blocked is True
    assert tuple(stage.stage for stage in receipt.stages) == EXPECTED_STAGES
    assert all(isinstance(stage, LifecycleStageReceipt) and stage.ok for stage in receipt.stages)
    assert 0 < receipt.do_router_loc <= DO_ROUTER_MAX_LOC
    assert len(receipt.payload_sha256) == 64
    assert len(receipt.payload_sha384) == 96

    serialized = json.dumps(receipt.to_dict(), sort_keys=True)
    round_tripped = json.loads(serialized)
    assert round_tripped["all_passed"] is True
    assert round_tripped["verify_ok"] is True
    assert round_tripped["tamper_blocked"] is True
    assert round_tripped["revoked_blocked"] is True
    assert len(round_tripped["stages"]) == len(EXPECTED_STAGES)


def test_certificate_module_wires_lifecycle_crucible() -> None:
    """certificate.py exports and delegates to the lifecycle crucible helper."""
    assert certificate.run_pqc_krl_lifecycle_crucible is run_pqc_krl_lifecycle_crucible
    receipt = certificate.certify_lifecycle_crucible(
        pack_id="demo/cert-wire-check",
        key_id="key-cert-wire-v1",
        seed=b"ss-w3-3-cert-wire-seed",
    )
    assert receipt.all_passed is True
    assert receipt.pack_id == "demo/cert-wire-check"
    assert receipt.key_id == "key-cert-wire-v1"


def test_crucible_fails_closed_when_verify_pack_envelope_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exception in verify_pack_envelope must fail closed with all_passed=False."""

    def _boom(*_args: Any, **_kwargs: Any) -> PackEnvelopeVerificationResult:
        msg = "simulated envelope verifier crash"
        raise RuntimeError(msg)

    monkeypatch.setattr(lifecycle_crucible, "verify_pack_envelope", _boom)
    receipt = run_pqc_krl_lifecycle_crucible(seed=b"ss-w3-3-env-raise-seed")
    assert receipt.all_passed is False
    assert receipt.verify_ok is False
    assert receipt.tamper_blocked is False


def test_crucible_fails_closed_when_tamper_not_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If verify_pack_envelope erroneously accepts tampered bytes, crucible fails closed."""

    def _always_ok(*_args: Any, **_kwargs: Any) -> PackEnvelopeVerificationResult:
        return PackEnvelopeVerificationResult(ok=True, error=None)

    monkeypatch.setattr(lifecycle_crucible, "verify_pack_envelope", _always_ok)
    receipt = run_pqc_krl_lifecycle_crucible(seed=b"ss-w3-3-tamper-bypass-seed")
    assert receipt.all_passed is False
    assert receipt.tamper_blocked is False
    tamper_stage = next(s for s in receipt.stages if s.stage == "tamper_1_byte_blocked")
    assert tamper_stage.ok is False
    assert tamper_stage.error_code == "TAMPER_NOT_BLOCKED_ENVELOPE"


def test_crucible_fails_closed_when_krl_verifier_raises_or_bypasses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KRL/lockfile verifier exception or unexpected pass must fail closed."""

    def _raise_krl(*_args: Any, **_kwargs: Any) -> KrlLockfileVerificationResult:
        msg = "simulated krl verifier crash"
        raise RuntimeError(msg)

    monkeypatch.setattr(lifecycle_crucible, "verify_krl_and_lockfile", _raise_krl)
    receipt_err = run_pqc_krl_lifecycle_crucible(seed=b"ss-w3-3-krl-raise-seed")
    assert receipt_err.all_passed is False
    assert receipt_err.verify_ok is False
    assert receipt_err.revoked_blocked is False

    def _bypass_krl(*_args: Any, **_kwargs: Any) -> KrlLockfileVerificationResult:
        return KrlLockfileVerificationResult(valid=True, error_code=None, reason="bypass")

    monkeypatch.setattr(lifecycle_crucible, "verify_krl_and_lockfile", _bypass_krl)
    receipt_bypass = run_pqc_krl_lifecycle_crucible(seed=b"ss-w3-3-krl-bypass-seed")
    assert receipt_bypass.all_passed is False
    assert receipt_bypass.revoked_blocked is False
    revoke_stage = next(s for s in receipt_bypass.stages if s.stage == "revoke_key_blocked")
    assert revoke_stage.ok is False
    assert revoke_stage.error_code == "REVOCATION_NOT_BLOCKED"


def test_crucible_fails_closed_on_unsupported_alg_and_digest() -> None:
    """Unsupported PQC algorithm or digest_alg must fail closed at the sign stage."""
    bad_alg_receipt = run_pqc_krl_lifecycle_crucible(alg="ed25519")
    assert bad_alg_receipt.all_passed is False
    assert bad_alg_receipt.stages[0].stage == "sign"
    assert bad_alg_receipt.stages[0].ok is False
    assert bad_alg_receipt.stages[0].error_code == "SIGN_FAILED"

    bad_digest_receipt = run_pqc_krl_lifecycle_crucible(digest_alg="md5")
    assert bad_digest_receipt.all_passed is False
    assert bad_digest_receipt.stages[0].stage == "sign"
    assert bad_digest_receipt.stages[0].ok is False
    assert bad_digest_receipt.stages[0].error_code == "SIGN_FAILED"


def test_zero_fractalpus_imports_in_src_and_do_router_ceiling() -> None:
    """Enforce zero fractalpus runtime imports in src/ and do_router.py <= 250 LOC."""
    src_root = _repo_root() / "src" / "smartscript_depot"
    offenders: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                        offenders.append(f"{py_file.relative_to(src_root)}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "fractalpus" or mod.startswith("fractalpus."):
                    offenders.append(f"{py_file.relative_to(src_root)}:{mod}")
    assert offenders == []

    do_router_path = src_root / "meta" / "do_router.py"
    do_router_lines = len(do_router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < do_router_lines <= DO_ROUTER_MAX_LOC
