"""Tests for SS-W26-1 real loopback ThreadingHTTPServer M-of-N PQC quorum ceremony crucible."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.loopback_quorum_ceremony_crucible import (
    VERIFICATION_TIER,
    LoopbackQuorumCeremonyCrucibleReceipt,
    run_loopback_quorum_ceremony_crucible,
)
from smartscript_depot.security.key_rotation_ceremony import (
    ERROR_DUPLICATE_SIGNER_REJECTED,
    ERROR_QUORUM_NOT_MET,
    collect_and_verify_loopback_quorum_ceremony,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"
DO_ROUTER_PATH = SRC_ROOT / "meta" / "do_router.py"


def test_loopback_quorum_ceremony_crucible_3_of_5_ml_dsa_87() -> None:
    receipt = run_loopback_quorum_ceremony_crucible()

    assert isinstance(receipt, LoopbackQuorumCeremonyCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_loopback_http"
    assert receipt.threshold_m == 3
    assert receipt.total_signers_n == 5
    assert receipt.pqc_algorithm == "ml-dsa-87"
    assert len(receipt.custodian_ports) == 5
    assert len(set(receipt.custodian_ports)) == 5
    assert all(port > 0 for port in receipt.custodian_ports)
    assert receipt.valid_ceremony_verified is True
    assert receipt.duplicate_replay_rejected is True
    assert receipt.insufficient_quorum_rejected is True
    assert receipt.valid_signers == ("custodian-0", "custodian-1", "custodian-2")
    assert receipt.duplicate_error_code == ERROR_DUPLICATE_SIGNER_REJECTED
    assert receipt.insufficient_quorum_error_code == ERROR_QUORUM_NOT_MET
    assert len(receipt.continuity_proof_sha384) == 96
    assert receipt.do_router_loc <= 250
    assert receipt.failure_reason is None

    as_dict = receipt.to_dict()
    assert as_dict["passed"] is True
    assert as_dict["verification_tier"] == "live_verified_loopback_http"
    assert as_dict["custodian_ports"] == list(receipt.custodian_ports)


def test_loopback_quorum_ceremony_crucible_slh_dsa() -> None:
    receipt = run_loopback_quorum_ceremony_crucible(pqc_algorithm="slh-dsa-shake-256f")

    assert receipt.passed is True
    assert receipt.verification_tier == "live_verified_loopback_http"
    assert receipt.pqc_algorithm == "slh-dsa-shake-256f"
    assert receipt.duplicate_error_code == ERROR_DUPLICATE_SIGNER_REJECTED
    assert receipt.insufficient_quorum_error_code == ERROR_QUORUM_NOT_MET


def test_collect_loopback_quorum_rejects_non_loopback_url() -> None:
    old_root = hashlib.sha384(b"old-root").hexdigest()
    new_root = hashlib.sha384(b"new-root").hexdigest()
    with pytest.raises(ValueError, match="Non-loopback custodian URL rejected"):
        collect_and_verify_loopback_quorum_ceremony(
            ["https://example.invalid/sign"],
            old_epoch=1,
            new_epoch=2,
            old_root_sha384=old_root,
            new_root_sha384=new_root,
            threshold_m=1,
            total_signers_n=1,
            pqc_algorithm="ml-dsa-87",
            allow_loopback_only=True,
        )


def test_collect_loopback_quorum_unreachable_fails_closed() -> None:
    old_root = hashlib.sha384(b"old-root").hexdigest()
    new_root = hashlib.sha384(b"new-root").hexdigest()
    _, receipt = collect_and_verify_loopback_quorum_ceremony(
        ["http://127.0.0.1:1/unreachable"],
        old_epoch=1,
        new_epoch=2,
        old_root_sha384=old_root,
        new_root_sha384=new_root,
        threshold_m=3,
        total_signers_n=5,
        pqc_algorithm="ml-dsa-87",
        timeout_s=0.5,
        allow_loopback_only=True,
    )
    assert receipt.valid is False
    assert receipt.error_code == ERROR_QUORUM_NOT_MET


def test_do_router_loc_and_zero_fractalpus_imports() -> None:
    router_loc = len(DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines())
    assert router_loc <= 250

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), (
                        f"Forbidden fractalpus import in {py_file}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("fractalpus"), (
                    f"Forbidden fractalpus import in {py_file}: {node.module}"
                )
