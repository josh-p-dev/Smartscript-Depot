"""Tests for SS-W27-2 real loopback federated namespace resolver & collision crucible."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.loopback_namespace_resolver_crucible import (
    VERIFICATION_TIER,
    LoopbackNamespaceResolverCrucibleReceipt,
    ManifestDigestMismatchError,
    OriginCatalogSpec,
    fetch_verified_origin_packs,
    run_loopback_namespace_resolver_crucible,
    start_origin_server,
)
from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedNamespaceResolver,
    NamespaceShadowingError,
    OrgNotAllowedError,
    SemVerConflictError,
)

_MAX_DO_ROUTER_LOC = 250
_MIN_ORIGIN_COUNT = 2
_CONCURRENT_CLIENTS = 12


def test_end_to_end_loopback_namespace_resolver_crucible_passes() -> None:
    receipt = run_loopback_namespace_resolver_crucible(client_count=_CONCURRENT_CLIENTS)
    assert isinstance(receipt, LoopbackNamespaceResolverCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER
    assert len(receipt.origin_ports) >= _MIN_ORIGIN_COUNT
    assert all(port > 0 for port in receipt.origin_ports)
    assert receipt.concurrent_clients == _CONCURRENT_CLIENTS
    assert receipt.resolutions_verified == _CONCURRENT_CLIENTS
    assert receipt.precedence_deterministic is True
    assert receipt.collision_squat_rejected is True
    assert receipt.disallowed_org_rejected is True
    assert receipt.semver_conflict_rejected is True
    assert receipt.tampered_digest_rejected is True
    assert 0 < receipt.do_router_loc <= _MAX_DO_ROUTER_LOC
    assert receipt.failure_reason is None

    payload = json.loads(receipt.to_json())
    assert payload["passed"] is True
    assert payload["verification_tier"] == "live_verified_loopback_http"
    assert payload["origin_ports"] == list(receipt.origin_ports)


def test_multi_origin_precedence_and_fail_closed_guards() -> None:
    alpha = start_origin_server(
        OriginCatalogSpec(
            org="org-alpha",
            packs=(
                {"namespace": "core", "pack": "router", "version": "1.5.0", "target": "a-1.5"},
                {"namespace": "core", "pack": "router", "version": "2.0.0", "target": "a-2.0"},
            ),
        )
    )
    beta = start_origin_server(
        OriginCatalogSpec(
            org="org-beta",
            packs=(
                {"namespace": "core", "pack": "router", "version": "2.8.0", "target": "b-2.8"},
            ),
        )
    )
    rogue = start_origin_server(
        OriginCatalogSpec(
            org="org-rogue",
            packs=(
                {"namespace": "core", "pack": "router", "version": "9.0.0", "target": "r-9.0"},
            ),
        )
    )

    try:
        records = [
            *fetch_verified_origin_packs(alpha.port, expected_sha384=alpha.expected_sha384),
            *fetch_verified_origin_packs(beta.port, expected_sha384=beta.expected_sha384),
            *fetch_verified_origin_packs(rogue.port, expected_sha384=rogue.expected_sha384),
        ]
        resolver = FederatedNamespaceResolver(
            allowed_orgs=("org-alpha", "org-beta", "org-rogue"),
            org_precedence=("org-alpha", "org-beta"),
            pinned_orgs=("org-alpha", "org-beta"),
            packs=records,
        )

        resolved = resolver.resolve("depot://core/router@^2.0.0")
        assert resolved.org == "org-alpha"
        assert resolved.version == "2.0.0"

        with pytest.raises(NamespaceShadowingError):
            resolver.resolve("depot://org-rogue/core/router")

        with pytest.raises(OrgNotAllowedError):
            resolver.resolve("depot://org-blocked/core/router")

        with pytest.raises(SemVerConflictError):
            resolver.resolve("depot://org-alpha/core/router@>=50.0.0")

        with pytest.raises(ManifestDigestMismatchError):
            fetch_verified_origin_packs(
                alpha.port,
                expected_sha384=alpha.expected_sha384,
                path="/catalog-tampered.json",
            )
    finally:
        alpha.close()
        beta.close()
        rogue.close()


def test_do_router_loc_invariant() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    router_path = repo_root / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _MAX_DO_ROUTER_LOC
