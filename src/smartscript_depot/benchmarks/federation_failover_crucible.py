"""Multi-org registry federation and mirror failover crucible.

Proves deterministic multi-org ``depot_index.v2`` mirror failover with strict
``SHA-384`` canonical digest verification using pure Python 3.11+ stdlib:

1. ``primary_outage``: primary org mirror raises ``ConnectionError``, secondary
   mirror serves the canonical manifest with exact ``SHA-384`` root parity.
2. ``primary_corrupt_shard``: primary mirror serves a manifest with a tampered
   shard pack entry; ``SHA-384`` verification rejects it and fails over cleanly
   to the verified secondary mirror.
3. ``all_mirrors_failed_closed``: primary mirror is unavailable and secondary
   mirror is corrupt; resolution fails closed with an explicit failure reason.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.feed.sharded_index_query import (
    FederatedMirrorRegistry,
    OrgMirrorEndpoint,
)
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    _attach_digests,
    _build_shard_manifest,
)

_DO_ROUTER_MAX_LOC = 250
_SYNTHETIC_GENERATED_UTC = "2026-01-01T00:00:00Z"
_SYNTHETIC_DEPOT_VERSION = "0.5.0"

__all__ = [
    "FailoverCrucibleReceipt",
    "FailoverScenarioReceipt",
    "build_synthetic_federated_manifest",
    "run_federation_failover_crucible",
]


@dataclass(frozen=True)
class FailoverScenarioReceipt:
    """Immutable receipt for a single federation mirror failover scenario."""

    scenario: str
    passed: bool
    failover_succeeded: bool
    selected_mirror_id: str | None
    root_sha384: str
    expected_root_sha384: str
    sha384_parity: bool
    attempts_count: int
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize scenario receipt to a JSON-compatible dictionary."""
        return {
            "scenario": self.scenario,
            "passed": self.passed,
            "failover_succeeded": self.failover_succeeded,
            "selected_mirror_id": self.selected_mirror_id,
            "root_sha384": self.root_sha384,
            "expected_root_sha384": self.expected_root_sha384,
            "sha384_parity": self.sha384_parity,
            "attempts_count": self.attempts_count,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class FailoverCrucibleReceipt:
    """Immutable end-to-end receipt for the federation failover crucible."""

    passed: bool
    failover_succeeded: bool
    primary_outage_failover: FailoverScenarioReceipt
    primary_corrupt_failover: FailoverScenarioReceipt
    all_mirrors_failed_closed: FailoverScenarioReceipt
    expected_root_sha384: str
    verified_root_sha384: str
    org_count: int
    pack_count: int
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "failover_succeeded": self.failover_succeeded,
            "primary_outage_failover": self.primary_outage_failover.to_dict(),
            "primary_corrupt_failover": self.primary_corrupt_failover.to_dict(),
            "all_mirrors_failed_closed": self.all_mirrors_failed_closed.to_dict(),
            "expected_root_sha384": self.expected_root_sha384,
            "verified_root_sha384": self.verified_root_sha384,
            "org_count": self.org_count,
            "pack_count": self.pack_count,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }


def _count_do_router_loc(repo_root: Path | str | None) -> int:
    """Count lines in ``src/smartscript_depot/meta/do_router.py`` fail-closed."""
    if repo_root is not None:
        router_path = Path(repo_root) / "src" / "smartscript_depot" / "meta" / "do_router.py"
    else:
        router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    try:
        if not router_path.is_file():
            return 0
        return len(router_path.read_text(encoding="utf-8").splitlines())
    except OSError:
        return 0


def build_synthetic_federated_manifest(
    *,
    org_count: int = 3,
    packs_per_org: int = 4,
) -> dict[str, Any]:
    """Build a valid multi-org ``depot_index.v2`` root manifest with SHA-384 digests."""
    if org_count < 1:
        msg = "org_count must be >= 1"
        raise ValueError(msg)
    if packs_per_org < 1:
        msg = "packs_per_org must be >= 1"
        raise ValueError(msg)

    shards: dict[str, dict[str, Any]] = {}
    shard_manifests: dict[str, dict[str, Any]] = {}
    total_packs = 0

    for org_idx in range(1, org_count + 1):
        namespace = f"org-{org_idx:02d}"
        packs: list[dict[str, Any]] = []
        for pack_idx in range(1, packs_per_org + 1):
            pack_id = f"{namespace}/pack-{pack_idx:03d}"
            rel_path = f"{namespace}/pack-{pack_idx:03d}.smartscript.json"
            digest = sha256_canonical(
                {
                    "org": namespace,
                    "pack_id": pack_id,
                    "seq": pack_idx,
                    "version": "1.0.0",
                }
            )
            packs.append(
                {
                    "pack_id": pack_id,
                    "version": "1.0.0",
                    "schema_version": "smartscript.pack.v1",
                    "sha256": digest,
                    "trust_tier": "official",
                    "capabilities": ["read", "verify"],
                    "updated_utc": _SYNTHETIC_GENERATED_UTC,
                    "path": rel_path,
                    "etag": digest[:32],
                }
            )

        shard_manifest = _build_shard_manifest(
            namespace,
            packs,
            depot_version=_SYNTHETIC_DEPOT_VERSION,
            generated_utc=_SYNTHETIC_GENERATED_UTC,
            hmac_key=None,
        )
        shard_manifests[namespace] = shard_manifest
        total_packs += shard_manifest["pack_count"]
        shards[namespace] = {
            "namespace": namespace,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": shard_manifest["pack_count"],
            "etag": shard_manifest["etag"],
            "sha256_canonical": shard_manifest["sha256_canonical"],
            "sha384_canonical": shard_manifest["sha384_canonical"],
            "path": f"shards/{namespace}.index.v2.json",
        }

    root_manifest: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": _SYNTHETIC_DEPOT_VERSION,
        "generated_utc": _SYNTHETIC_GENERATED_UTC,
        "shard_count": len(shards),
        "pack_count": total_packs,
        "etag": sha256_canonical(shards),
        "shards": shards,
        "shard_manifests": shard_manifests,
    }
    return _attach_digests(root_manifest, hmac_key=None)


def _tamper_manifest_shard(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep copy of *manifest* with a tampered shard pack entry."""
    corrupted = copy.deepcopy(dict(manifest))
    shard_manifests = corrupted["shard_manifests"]
    first_ns = min(shard_manifests)
    shard_manifests[first_ns]["packs"][0]["version"] = "9.9.9-tampered"
    return corrupted


def _primary_outage_loader() -> Mapping[str, Any]:
    raise ConnectionError("primary org mirror outage")


def _run_failover_scenario(
    *,
    scenario: str,
    mirrors: list[OrgMirrorEndpoint],
    expected_root_sha384: str,
    expected_secondary_id: str,
) -> FailoverScenarioReceipt:
    engine, resolution = FederatedMirrorRegistry(mirrors).resolve(
        expected_root_sha384=expected_root_sha384
    )
    sha384_parity = bool(
        resolution.resolved and resolution.root_sha384 == expected_root_sha384
    )
    failover_succeeded = bool(
        resolution.resolved
        and engine is not None
        and resolution.failover_triggered
        and resolution.selected_mirror_id == expected_secondary_id
        and sha384_parity
    )
    return FailoverScenarioReceipt(
        scenario=scenario,
        passed=failover_succeeded,
        failover_succeeded=failover_succeeded,
        selected_mirror_id=resolution.selected_mirror_id,
        root_sha384=resolution.root_sha384,
        expected_root_sha384=expected_root_sha384,
        sha384_parity=sha384_parity,
        attempts_count=len(resolution.attempts),
        failure_reason=resolution.failure_reason,
    )


def _run_all_mirrors_failed_closed_scenario(
    *,
    corrupt_manifest: Mapping[str, Any],
    expected_root_sha384: str,
) -> FailoverScenarioReceipt:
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
    engine, resolution = FederatedMirrorRegistry(mirrors).resolve(
        expected_root_sha384=expected_root_sha384
    )
    failed_closed = bool(
        (not resolution.resolved)
        and engine is None
        and bool(resolution.failure_reason)
    )
    return FailoverScenarioReceipt(
        scenario="all_mirrors_failed_closed",
        passed=failed_closed,
        failover_succeeded=False,
        selected_mirror_id=resolution.selected_mirror_id,
        root_sha384=resolution.root_sha384,
        expected_root_sha384=expected_root_sha384,
        sha384_parity=False,
        attempts_count=len(resolution.attempts),
        failure_reason=resolution.failure_reason,
    )


def run_federation_failover_crucible(
    *,
    org_count: int = 3,
    packs_per_org: int = 4,
    inject_all_mirrors_corrupt: bool = False,
    repo_root: Path | str | None = None,
) -> FailoverCrucibleReceipt:
    """Execute the 3-scenario multi-org federation mirror failover crucible."""
    canonical_manifest = build_synthetic_federated_manifest(
        org_count=org_count,
        packs_per_org=packs_per_org,
    )
    expected_root_sha384 = str(canonical_manifest["sha384_canonical"])
    corrupt_manifest = _tamper_manifest_shard(canonical_manifest)
    secondary_manifest: Mapping[str, Any] = (
        corrupt_manifest if inject_all_mirrors_corrupt else canonical_manifest
    )

    primary_outage_receipt = _run_failover_scenario(
        scenario="primary_outage",
        mirrors=[
            OrgMirrorEndpoint(
                org_id="org-01",
                mirror_id="org-01-primary",
                priority=0,
                loader=_primary_outage_loader,
            ),
            OrgMirrorEndpoint(
                org_id="org-02",
                mirror_id="org-02-secondary",
                priority=1,
                root_manifest=secondary_manifest,
            ),
        ],
        expected_root_sha384=expected_root_sha384,
        expected_secondary_id="org-02-secondary",
    )

    primary_corrupt_receipt = _run_failover_scenario(
        scenario="primary_corrupt_shard",
        mirrors=[
            OrgMirrorEndpoint(
                org_id="org-01",
                mirror_id="org-01-primary",
                priority=0,
                root_manifest=corrupt_manifest,
            ),
            OrgMirrorEndpoint(
                org_id="org-02",
                mirror_id="org-02-secondary",
                priority=1,
                root_manifest=secondary_manifest,
            ),
        ],
        expected_root_sha384=expected_root_sha384,
        expected_secondary_id="org-02-secondary",
    )

    all_failed_closed_receipt = _run_all_mirrors_failed_closed_scenario(
        corrupt_manifest=corrupt_manifest,
        expected_root_sha384=expected_root_sha384,
    )

    do_router_loc = _count_do_router_loc(repo_root)
    router_ok = 0 < do_router_loc <= _DO_ROUTER_MAX_LOC

    overall_failover = (
        primary_outage_receipt.failover_succeeded
        and primary_corrupt_receipt.failover_succeeded
    )
    overall_passed = (
        overall_failover
        and all_failed_closed_receipt.passed
        and router_ok
        and not inject_all_mirrors_corrupt
    )

    failure_reason: str | None = None
    if not overall_passed:
        if inject_all_mirrors_corrupt:
            failure_reason = (
                primary_outage_receipt.failure_reason
                or primary_corrupt_receipt.failure_reason
                or "all_mirrors_corrupt"
            )
        elif not primary_outage_receipt.passed:
            failure_reason = primary_outage_receipt.failure_reason or "primary_outage_failover_failed"
        elif not primary_corrupt_receipt.passed:
            failure_reason = (
                primary_corrupt_receipt.failure_reason or "primary_corrupt_failover_failed"
            )
        elif not all_failed_closed_receipt.passed:
            failure_reason = "all_mirrors_failed_closed_invariant_violated"
        elif not router_ok:
            failure_reason = f"do_router_loc_out_of_bounds:{do_router_loc}"

    verified_root_sha384 = (
        primary_outage_receipt.root_sha384 if primary_outage_receipt.sha384_parity else ""
    )

    return FailoverCrucibleReceipt(
        passed=overall_passed,
        failover_succeeded=overall_failover,
        primary_outage_failover=primary_outage_receipt,
        primary_corrupt_failover=primary_corrupt_receipt,
        all_mirrors_failed_closed=all_failed_closed_receipt,
        expected_root_sha384=expected_root_sha384,
        verified_root_sha384=verified_root_sha384,
        org_count=org_count,
        pack_count=int(canonical_manifest["pack_count"]),
        do_router_loc=do_router_loc,
        timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        failure_reason=failure_reason,
    )
