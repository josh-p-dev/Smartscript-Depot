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
import http.client
import json
import socket
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    "LoopbackHttpCrucibleReceipt",
    "LoopbackScenarioReceipt",
    "build_synthetic_federated_manifest",
    "run_federation_failover_crucible",
    "run_loopback_http_federation_crucible",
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
    verification_tier: str = "unit_verified"

    def to_dict(self) -> dict[str, Any]:
        """Serialize crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "failover_succeeded": self.failover_succeeded,
            "verification_tier": self.verification_tier,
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
        verification_tier="unit_verified",
    )


@dataclass(frozen=True)
class LoopbackScenarioReceipt:
    """Immutable receipt for a concurrent loopback HTTP failover scenario."""

    scenario: str
    fault_mode: str
    passed: bool
    failover_succeeded: bool
    concurrent_requests: int
    succeeded_requests: int
    failed_requests: int
    selected_mirror_ids: tuple[str, ...]
    expected_root_sha384: str
    sha384_parity: bool
    primary_requests_observed: int
    secondary_requests_observed: int
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize loopback scenario receipt to a JSON-compatible dictionary."""
        return {
            "scenario": self.scenario,
            "fault_mode": self.fault_mode,
            "passed": self.passed,
            "failover_succeeded": self.failover_succeeded,
            "concurrent_requests": self.concurrent_requests,
            "succeeded_requests": self.succeeded_requests,
            "failed_requests": self.failed_requests,
            "selected_mirror_ids": list(self.selected_mirror_ids),
            "expected_root_sha384": self.expected_root_sha384,
            "sha384_parity": self.sha384_parity,
            "primary_requests_observed": self.primary_requests_observed,
            "secondary_requests_observed": self.secondary_requests_observed,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class LoopbackHttpCrucibleReceipt:
    """Immutable receipt for the real loopback ThreadingHTTPServer crucible."""

    passed: bool
    failover_succeeded: bool
    verification_tier: str
    http_503_failover: LoopbackScenarioReceipt
    socket_drop_failover: LoopbackScenarioReceipt
    corrupt_1byte_failover: LoopbackScenarioReceipt
    all_mirrors_failed_closed: LoopbackScenarioReceipt
    expected_root_sha384: str
    verified_root_sha384: str
    mirror_ports: tuple[int, ...]
    client_concurrency: int
    org_count: int
    pack_count: int
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize loopback HTTP crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "failover_succeeded": self.failover_succeeded,
            "verification_tier": self.verification_tier,
            "http_503_failover": self.http_503_failover.to_dict(),
            "socket_drop_failover": self.socket_drop_failover.to_dict(),
            "corrupt_1byte_failover": self.corrupt_1byte_failover.to_dict(),
            "all_mirrors_failed_closed": self.all_mirrors_failed_closed.to_dict(),
            "expected_root_sha384": self.expected_root_sha384,
            "verified_root_sha384": self.verified_root_sha384,
            "mirror_ports": list(self.mirror_ports),
            "client_concurrency": self.client_concurrency,
            "org_count": self.org_count,
            "pack_count": self.pack_count,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }


class _LoopbackMirrorServer:
    """Ephemeral 127.0.0.1 ThreadingHTTPServer mirror with injectable transport faults."""

    def __init__(
        self,
        *,
        org_id: str,
        mirror_id: str,
        healthy_payload: bytes,
        corrupt_payload: bytes,
        mode: str = "healthy",
    ) -> None:
        self.org_id = org_id
        self.mirror_id = mirror_id
        self._healthy_payload = healthy_payload
        self._corrupt_payload = corrupt_payload
        self._lock = threading.Lock()
        self._mode = mode
        self._request_count = 0

        owner = self

        class _MirrorHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                mode = owner._record_request_and_get_mode()
                if mode == "socket_drop":
                    with suppress(OSError):
                        self.connection.shutdown(socket.SHUT_RDWR)
                    with suppress(OSError):
                        self.connection.close()
                    return
                if mode == "http_503":
                    body = b"Service Unavailable"
                    self.send_response(503)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = (
                    owner._corrupt_payload
                    if mode == "corrupt_1byte"
                    else owner._healthy_payload
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                _ = (format, args)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _MirrorHandler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name=f"loopback-mirror-{mirror_id}",
        )
        self._thread.start()

    def _record_request_and_get_mode(self) -> str:
        with self._lock:
            self._request_count += 1
            return self._mode

    def set_mode(self, mode: str) -> None:
        """Update the active fault-injection mode thread-safely."""
        with self._lock:
            self._mode = mode

    def reset_request_count(self) -> None:
        """Reset the observed HTTP request counter."""
        with self._lock:
            self._request_count = 0

    @property
    def request_count(self) -> int:
        """Return the number of HTTP requests handled by this mirror."""
        with self._lock:
            return self._request_count

    def close(self) -> None:
        """Shut down the server thread and release the listening socket."""
        with suppress(OSError):
            self._server.shutdown()
        self._thread.join(timeout=5.0)
        with suppress(OSError):
            self._server.server_close()


def _corrupt_single_byte(payload: bytes) -> bytes:
    """Mutate exactly 1 byte inside a JSON string value to trigger SHA-384 mismatch."""
    needle = b'"1.0.0"'
    idx = payload.find(needle)
    if idx < 0:
        msg = "unable to locate version token for 1-byte corruption"
        raise ValueError(msg)
    mutated = bytearray(payload)
    mutated[idx + 1] = ord("2")
    return bytes(mutated)


def _make_loopback_http_loader(
    base_url: str,
    *,
    timeout_s: float,
) -> Callable[[], Mapping[str, Any]]:
    """Build a pure-stdlib urllib loader restricted strictly to 127.0.0.1."""
    url = f"{base_url}/index.v2.json"
    if not url.startswith("http://127.0.0.1:"):
        msg = f"loopback loader refuses non-loopback url: {url}"
        raise ValueError(msg)

    opener = urllib.request.build_opener(urllib.request.HTTPHandler())

    def _load() -> Mapping[str, Any]:
        try:
            with opener.open(url, timeout=timeout_s) as resp:
                raw = resp.read()
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            OSError,
            TimeoutError,
        ) as exc:
            raise ConnectionError(f"loopback HTTP transport error: {exc}") from exc
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConnectionError(f"loopback HTTP invalid JSON payload: {exc}") from exc
        if not isinstance(parsed, Mapping):
            msg = "loopback HTTP payload is not a JSON mapping"
            raise ConnectionError(msg)
        return parsed

    return _load


def _run_concurrent_loopback_scenario(
    *,
    scenario: str,
    fault_mode: str,
    servers: tuple[_LoopbackMirrorServer, _LoopbackMirrorServer, _LoopbackMirrorServer],
    expected_root_sha384: str,
    client_concurrency: int,
    request_timeout_s: float,
    expect_fail_closed: bool,
) -> LoopbackScenarioReceipt:
    for srv in servers:
        srv.reset_request_count()

    endpoints = [
        OrgMirrorEndpoint(
            org_id=srv.org_id,
            mirror_id=srv.mirror_id,
            priority=idx,
            loader=_make_loopback_http_loader(srv.base_url, timeout_s=request_timeout_s),
        )
        for idx, srv in enumerate(servers)
    ]

    def _resolve_once(_: int) -> tuple[bool, bool, str | None, str, str | None]:
        engine, resolution = FederatedMirrorRegistry(endpoints).resolve(
            expected_root_sha384=expected_root_sha384
        )
        sha_ok = bool(
            resolution.resolved
            and engine is not None
            and resolution.root_sha384 == expected_root_sha384
        )
        return (
            resolution.resolved and engine is not None,
            resolution.failover_triggered,
            resolution.selected_mirror_id,
            resolution.root_sha384,
            resolution.failure_reason,
        ) if sha_ok or not resolution.resolved else (
            False,
            resolution.failover_triggered,
            resolution.selected_mirror_id,
            resolution.root_sha384,
            "sha384_parity_mismatch",
        )

    with ThreadPoolExecutor(max_workers=client_concurrency) as pool:
        results = list(pool.map(_resolve_once, range(client_concurrency)))

    succeeded = sum(1 for ok, _, _, _, _ in results if ok)
    failed = client_concurrency - succeeded
    selected_ids = tuple(sorted({mid for _, _, mid, _, _ in results if mid is not None}))
    all_failover_triggered = all(triggered for _, triggered, _, _, _ in results)
    all_sha_ok = all(
        ok and digest == expected_root_sha384 for ok, _, _, digest, _ in results
    )
    first_failure = next((reason for _, _, _, _, reason in results if reason), None)

    primary_reqs = servers[0].request_count
    secondary_reqs = servers[1].request_count + servers[2].request_count

    if expect_fail_closed:
        passed = failed == client_concurrency and succeeded == 0 and bool(first_failure)
        failover_succeeded = False
        sha384_parity = False
    else:
        failover_succeeded = (
            succeeded == client_concurrency
            and all_failover_triggered
            and all_sha_ok
            and primary_reqs >= client_concurrency
            and secondary_reqs >= client_concurrency
            and servers[0].mirror_id not in selected_ids
        )
        passed = failover_succeeded
        sha384_parity = all_sha_ok

    return LoopbackScenarioReceipt(
        scenario=scenario,
        fault_mode=fault_mode,
        passed=passed,
        failover_succeeded=failover_succeeded,
        concurrent_requests=client_concurrency,
        succeeded_requests=succeeded,
        failed_requests=failed,
        selected_mirror_ids=selected_ids,
        expected_root_sha384=expected_root_sha384,
        sha384_parity=sha384_parity,
        primary_requests_observed=primary_reqs,
        secondary_requests_observed=secondary_reqs,
        failure_reason=first_failure if (expect_fail_closed or not passed) else None,
    )


def run_loopback_http_federation_crucible(
    *,
    org_count: int = 3,
    packs_per_org: int = 4,
    client_concurrency: int = 8,
    request_timeout_s: float = 5.0,
    inject_all_mirrors_faulty: bool = False,
    repo_root: Path | str | None = None,
) -> LoopbackHttpCrucibleReceipt:
    """Run a real loopback ThreadingHTTPServer multi-mirror failover crucible."""
    if client_concurrency < 1:
        msg = "client_concurrency must be >= 1"
        raise ValueError(msg)
    if request_timeout_s <= 0:
        msg = "request_timeout_s must be > 0"
        raise ValueError(msg)

    canonical_manifest = build_synthetic_federated_manifest(
        org_count=org_count,
        packs_per_org=packs_per_org,
    )
    expected_root_sha384 = str(canonical_manifest["sha384_canonical"])
    canonical_bytes = json.dumps(canonical_manifest, sort_keys=True).encode("utf-8")
    corrupt_1byte_bytes = _corrupt_single_byte(canonical_bytes)

    servers: list[_LoopbackMirrorServer] = []
    try:
        primary = _LoopbackMirrorServer(
            org_id="org-01",
            mirror_id="org-01-primary",
            healthy_payload=canonical_bytes,
            corrupt_payload=corrupt_1byte_bytes,
            mode="http_503",
        )
        servers.append(primary)
        secondary = _LoopbackMirrorServer(
            org_id="org-02",
            mirror_id="org-02-secondary",
            healthy_payload=canonical_bytes,
            corrupt_payload=corrupt_1byte_bytes,
            mode="corrupt_1byte" if inject_all_mirrors_faulty else "healthy",
        )
        servers.append(secondary)
        tertiary = _LoopbackMirrorServer(
            org_id="org-03",
            mirror_id="org-03-tertiary",
            healthy_payload=canonical_bytes,
            corrupt_payload=corrupt_1byte_bytes,
            mode="http_503" if inject_all_mirrors_faulty else "healthy",
        )
        servers.append(tertiary)

        mirror_tuple = (primary, secondary, tertiary)
        mirror_ports = (primary.port, secondary.port, tertiary.port)

        primary.set_mode("http_503")
        http_503_receipt = _run_concurrent_loopback_scenario(
            scenario="http_503_failover",
            fault_mode="http_503",
            servers=mirror_tuple,
            expected_root_sha384=expected_root_sha384,
            client_concurrency=client_concurrency,
            request_timeout_s=request_timeout_s,
            expect_fail_closed=False,
        )

        primary.set_mode("socket_drop")
        socket_drop_receipt = _run_concurrent_loopback_scenario(
            scenario="socket_drop_failover",
            fault_mode="socket_drop",
            servers=mirror_tuple,
            expected_root_sha384=expected_root_sha384,
            client_concurrency=client_concurrency,
            request_timeout_s=request_timeout_s,
            expect_fail_closed=False,
        )

        primary.set_mode("corrupt_1byte")
        corrupt_1byte_receipt = _run_concurrent_loopback_scenario(
            scenario="corrupt_1byte_sha384_failover",
            fault_mode="corrupt_1byte",
            servers=mirror_tuple,
            expected_root_sha384=expected_root_sha384,
            client_concurrency=client_concurrency,
            request_timeout_s=request_timeout_s,
            expect_fail_closed=False,
        )

        primary.set_mode("http_503")
        secondary.set_mode("corrupt_1byte")
        tertiary.set_mode("http_503")
        all_failed_closed_receipt = _run_concurrent_loopback_scenario(
            scenario="all_mirrors_failed_closed",
            fault_mode="all_corrupt_or_503",
            servers=mirror_tuple,
            expected_root_sha384=expected_root_sha384,
            client_concurrency=client_concurrency,
            request_timeout_s=request_timeout_s,
            expect_fail_closed=True,
        )
    finally:
        for srv in servers:
            srv.close()

    do_router_loc = _count_do_router_loc(repo_root)
    router_ok = 0 < do_router_loc <= _DO_ROUTER_MAX_LOC

    overall_failover = (
        http_503_receipt.failover_succeeded
        and socket_drop_receipt.failover_succeeded
        and corrupt_1byte_receipt.failover_succeeded
    )
    overall_passed = (
        overall_failover
        and all_failed_closed_receipt.passed
        and router_ok
        and not inject_all_mirrors_faulty
    )

    failure_reason: str | None = None
    if not overall_passed:
        if inject_all_mirrors_faulty:
            failure_reason = (
                http_503_receipt.failure_reason
                or socket_drop_receipt.failure_reason
                or corrupt_1byte_receipt.failure_reason
                or "all_mirrors_faulty"
            )
        elif not http_503_receipt.passed:
            failure_reason = http_503_receipt.failure_reason or "http_503_failover_failed"
        elif not socket_drop_receipt.passed:
            failure_reason = socket_drop_receipt.failure_reason or "socket_drop_failover_failed"
        elif not corrupt_1byte_receipt.passed:
            failure_reason = (
                corrupt_1byte_receipt.failure_reason or "corrupt_1byte_failover_failed"
            )
        elif not all_failed_closed_receipt.passed:
            failure_reason = "all_mirrors_failed_closed_invariant_violated"
        elif not router_ok:
            failure_reason = f"do_router_loc_out_of_bounds:{do_router_loc}"

    verified_root_sha384 = (
        expected_root_sha384
        if (
            http_503_receipt.sha384_parity
            and socket_drop_receipt.sha384_parity
            and corrupt_1byte_receipt.sha384_parity
        )
        else ""
    )

    return LoopbackHttpCrucibleReceipt(
        passed=overall_passed,
        failover_succeeded=overall_failover,
        verification_tier="live_verified_loopback_http",
        http_503_failover=http_503_receipt,
        socket_drop_failover=socket_drop_receipt,
        corrupt_1byte_failover=corrupt_1byte_receipt,
        all_mirrors_failed_closed=all_failed_closed_receipt,
        expected_root_sha384=expected_root_sha384,
        verified_root_sha384=verified_root_sha384,
        mirror_ports=mirror_ports,
        client_concurrency=client_concurrency,
        org_count=org_count,
        pack_count=int(canonical_manifest["pack_count"]),
        do_router_loc=do_router_loc,
        timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        failure_reason=failure_reason,
    )
