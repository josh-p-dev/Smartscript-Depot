"""Tests for Issue #275 real loopback ThreadingHTTPServer federation failover crucible."""

from __future__ import annotations

import socket
from pathlib import Path

from smartscript_depot.benchmarks.federation_failover_crucible import (
    LoopbackHttpCrucibleReceipt,
    LoopbackScenarioReceipt,
    run_federation_failover_crucible,
    run_loopback_http_federation_crucible,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DO_ROUTER_MAX_LOC = 250


def test_loopback_http_crucible_concurrent_fault_injection_and_failover() -> None:
    receipt = run_loopback_http_federation_crucible(
        org_count=3,
        packs_per_org=4,
        client_concurrency=8,
        repo_root=_REPO_ROOT,
    )

    assert isinstance(receipt, LoopbackHttpCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.failover_succeeded is True
    assert receipt.verification_tier == "live_verified_loopback_http"
    assert receipt.failure_reason is None
    assert receipt.client_concurrency == 8
    assert receipt.org_count == 3
    assert receipt.pack_count == 12
    assert len(receipt.mirror_ports) == 3
    assert len(set(receipt.mirror_ports)) == 3
    assert receipt.verified_root_sha384 == receipt.expected_root_sha384
    assert len(receipt.expected_root_sha384) == 96

    for scenario_receipt in (
        receipt.http_503_failover,
        receipt.socket_drop_failover,
        receipt.corrupt_1byte_failover,
    ):
        assert isinstance(scenario_receipt, LoopbackScenarioReceipt)
        assert scenario_receipt.passed is True
        assert scenario_receipt.failover_succeeded is True
        assert scenario_receipt.sha384_parity is True
        assert scenario_receipt.concurrent_requests == 8
        assert scenario_receipt.succeeded_requests == 8
        assert scenario_receipt.failed_requests == 0
        assert scenario_receipt.primary_requests_observed >= 8
        assert scenario_receipt.secondary_requests_observed >= 8
        assert "org-01-primary" not in scenario_receipt.selected_mirror_ids
        assert "org-02-secondary" in scenario_receipt.selected_mirror_ids

    closed = receipt.all_mirrors_failed_closed
    assert closed.passed is True
    assert closed.failover_succeeded is False
    assert closed.succeeded_requests == 0
    assert closed.failed_requests == 8
    assert closed.failure_reason is not None

    payload = receipt.to_dict()
    assert payload["passed"] is True
    assert payload["verification_tier"] == "live_verified_loopback_http"
    assert payload["http_503_failover"]["failover_succeeded"] is True
    assert payload["socket_drop_failover"]["failover_succeeded"] is True
    assert payload["corrupt_1byte_failover"]["failover_succeeded"] is True


def test_loopback_http_crucible_fails_closed_when_all_mirrors_faulty() -> None:
    receipt = run_loopback_http_federation_crucible(
        org_count=2,
        packs_per_org=3,
        client_concurrency=4,
        inject_all_mirrors_faulty=True,
        repo_root=_REPO_ROOT,
    )

    assert receipt.passed is False
    assert receipt.failover_succeeded is False
    assert receipt.verification_tier == "live_verified_loopback_http"
    assert receipt.failure_reason is not None
    assert receipt.verified_root_sha384 == ""
    assert receipt.http_503_failover.succeeded_requests == 0
    assert receipt.socket_drop_failover.succeeded_requests == 0
    assert receipt.corrupt_1byte_failover.succeeded_requests == 0
    assert receipt.all_mirrors_failed_closed.passed is True


def test_loopback_http_crucible_closes_all_listening_sockets() -> None:
    receipt = run_loopback_http_federation_crucible(
        org_count=2,
        packs_per_org=2,
        client_concurrency=4,
        repo_root=_REPO_ROOT,
    )

    assert len(receipt.mirror_ports) == 3
    for port in receipt.mirror_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))


def test_legacy_in_memory_crucible_labelled_unit_verified() -> None:
    receipt = run_federation_failover_crucible(
        org_count=3,
        packs_per_org=4,
        repo_root=_REPO_ROOT,
    )
    assert receipt.passed is True
    assert receipt.verification_tier == "unit_verified"
    assert receipt.to_dict()["verification_tier"] == "unit_verified"


def test_loopback_http_crucible_governance_invariants() -> None:
    do_router = _REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _DO_ROUTER_MAX_LOC

    src_root = _REPO_ROOT / "src" / "smartscript_depot"
    forbidden = "fractal" + "pus"
    offenders: list[str] = []
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        if f"import {forbidden}" in text or f"from {forbidden}" in text:
            offenders.append(py_file.relative_to(_REPO_ROOT).as_posix())
    assert offenders == []
