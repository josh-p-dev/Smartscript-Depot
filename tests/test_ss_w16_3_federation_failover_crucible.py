"""Tests for Issue #237 multi-org registry federation and mirror failover crucible."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.federation_failover_crucible import (
    FailoverCrucibleReceipt,
    FailoverScenarioReceipt,
    build_synthetic_federated_manifest,
    run_federation_failover_crucible,
)
from smartscript_depot.feed.sharded_index_query import (
    OrgMirrorEndpoint,
    ShardedIndexQueryEngine,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DO_ROUTER_MAX_LOC = 250


def _primary_outage() -> dict[str, object]:
    raise ConnectionError("primary org mirror outage")


def test_federation_failover_crucible_primary_outage_and_sha384_parity() -> None:
    receipt = run_federation_failover_crucible(org_count=3, packs_per_org=4, repo_root=_REPO_ROOT)

    assert isinstance(receipt, FailoverCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.failover_succeeded is True
    assert receipt.failure_reason is None
    assert receipt.org_count == 3
    assert receipt.pack_count == 12
    assert receipt.verified_root_sha384 == receipt.expected_root_sha384
    assert len(receipt.expected_root_sha384) == 96

    outage = receipt.primary_outage_failover
    assert isinstance(outage, FailoverScenarioReceipt)
    assert outage.passed is True
    assert outage.failover_succeeded is True
    assert outage.selected_mirror_id == "org-02-secondary"
    assert outage.sha384_parity is True
    assert outage.root_sha384 == receipt.expected_root_sha384
    assert outage.attempts_count == 2

    payload = receipt.to_dict()
    assert payload["passed"] is True
    assert payload["failover_succeeded"] is True
    assert payload["primary_outage_failover"]["sha384_parity"] is True


def test_federation_failover_crucible_primary_corrupt_shard_fails_over_cleanly() -> None:
    receipt = run_federation_failover_crucible(org_count=3, packs_per_org=4, repo_root=_REPO_ROOT)

    corrupt = receipt.primary_corrupt_failover
    assert corrupt.passed is True
    assert corrupt.failover_succeeded is True
    assert corrupt.selected_mirror_id == "org-02-secondary"
    assert corrupt.sha384_parity is True
    assert corrupt.root_sha384 == receipt.expected_root_sha384
    assert corrupt.attempts_count == 2

    closed = receipt.all_mirrors_failed_closed
    assert closed.passed is True
    assert closed.failover_succeeded is False
    assert closed.selected_mirror_id is None
    assert closed.failure_reason is not None


def test_federation_failover_fails_closed_when_all_mirrors_corrupt_or_unavailable() -> None:
    receipt = run_federation_failover_crucible(
        org_count=3,
        packs_per_org=4,
        inject_all_mirrors_corrupt=True,
        repo_root=_REPO_ROOT,
    )

    assert receipt.passed is False
    assert receipt.failover_succeeded is False
    assert receipt.failure_reason is not None
    assert receipt.primary_outage_failover.failover_succeeded is False
    assert receipt.primary_corrupt_failover.failover_succeeded is False

    manifest = build_synthetic_federated_manifest(org_count=2, packs_per_org=2)
    expected_sha384 = str(manifest["sha384_canonical"])
    corrupt_manifest = copy.deepcopy(manifest)
    corrupt_manifest["shard_manifests"]["org-01"]["packs"][0]["version"] = "9.9.9-corrupt"

    mirrors = [
        OrgMirrorEndpoint(
            org_id="org-01",
            mirror_id="org-01-primary",
            priority=0,
            available=False,
        ),
        OrgMirrorEndpoint(
            org_id="org-02",
            mirror_id="org-02-secondary",
            priority=1,
            root_manifest=corrupt_manifest,
        ),
    ]
    with pytest.raises(RuntimeError):
        ShardedIndexQueryEngine.from_federated_mirrors(
            mirrors,
            expected_root_sha384=expected_sha384,
        )


def test_sharded_index_query_engine_from_federated_mirrors_o1_parity() -> None:
    manifest = build_synthetic_federated_manifest(org_count=3, packs_per_org=4)
    expected_sha384 = str(manifest["sha384_canonical"])

    mirrors = [
        OrgMirrorEndpoint(
            org_id="org-01",
            mirror_id="org-01-primary",
            priority=0,
            loader=_primary_outage,
        ),
        OrgMirrorEndpoint(
            org_id="org-02",
            mirror_id="org-02-secondary",
            priority=1,
            root_manifest=manifest,
        ),
    ]
    engine, resolution = ShardedIndexQueryEngine.from_federated_mirrors(
        mirrors,
        expected_root_sha384=expected_sha384,
    )

    assert resolution.resolved is True
    assert resolution.failover_triggered is True
    assert resolution.selected_mirror_id == "org-02-secondary"
    assert resolution.root_sha384 == expected_sha384
    assert engine.pack_count == 12

    pack = engine.get_by_uri("depot://org-01/pack-001")
    assert pack is not None
    assert pack["pack_id"] == "org-01/pack-001"

    org2_packs = engine.query_by_namespace("org-02")
    assert len(org2_packs) == 4
    assert all(entry["pack_id"].startswith("org-02/") for entry in org2_packs)


def test_governance_invariants_do_router_loc_and_zero_fractalpus_imports() -> None:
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
