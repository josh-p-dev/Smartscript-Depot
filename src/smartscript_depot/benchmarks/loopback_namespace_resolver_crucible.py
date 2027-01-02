"""Real loopback ThreadingHTTPServer federated namespace resolver & collision crucible.

Spins up ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` origins
serving org pack catalogs with ``SHA-384`` manifest digests and exercises
``smartscript_depot.registry.federated_namespace_resolver`` end to end over
real loopback HTTP sockets:

1. Multi-origin HTTP manifest fetch with fail-closed ``SHA-384`` digest verification.
2. Deterministic org precedence and SemVer 2.0.0 resolution across origins.
3. Fail-closed rejection of unauthorized cross-org namespace squatting
   (``NamespaceShadowingError``), disallowed orgs (``OrgNotAllowedError``),
   and unsatisfiable SemVer constraints (``SemVerConflictError``).
4. Fail-closed rejection of 1-byte tampered origin manifests before ingestion.
5. Concurrent loopback resolution determinism via ``ThreadPoolExecutor``.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedNamespaceResolver,
    NamespaceShadowingError,
    OrgNotAllowedError,
    PackRecord,
    SemVerConflictError,
)

VERIFICATION_TIER = "live_verified_loopback_http"
_HTTP_OK = 200
_MAX_DO_ROUTER_LOC = 250
_DIGEST_HEADER = "X-Depot-Manifest-SHA384"


class ManifestDigestMismatchError(ValueError):
    """Raised when an origin manifest fails SHA-384 integrity verification."""


@dataclass(frozen=True)
class OriginCatalogSpec:
    """Specification for a single loopback HTTP org catalog origin."""

    org: str
    packs: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class RunningOriginServer:
    """Handle for a running ephemeral loopback HTTP origin."""

    org: str
    port: int
    expected_sha384: str
    server: http.server.ThreadingHTTPServer
    thread: threading.Thread

    def close(self) -> None:
        try:
            self.server.shutdown()
        finally:
            try:
                self.server.server_close()
            finally:
                self.thread.join(timeout=5.0)


@dataclass(frozen=True)
class LoopbackNamespaceResolverCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP federated namespace crucible."""

    passed: bool
    verification_tier: str
    origin_ports: tuple[int, ...]
    concurrent_clients: int
    resolutions_verified: int
    precedence_deterministic: bool
    collision_squat_rejected: bool
    disallowed_org_rejected: bool
    semver_conflict_rejected: bool
    tampered_digest_rejected: bool
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "origin_ports": list(self.origin_ports),
            "concurrent_clients": self.concurrent_clients,
            "resolutions_verified": self.resolutions_verified,
            "precedence_deterministic": self.precedence_deterministic,
            "collision_squat_rejected": self.collision_squat_rejected,
            "disallowed_org_rejected": self.disallowed_org_rejected,
            "semver_conflict_rejected": self.semver_conflict_rejected,
            "tampered_digest_rejected": self.tampered_digest_rejected,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _flip_single_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def _make_origin_handler(
    routes: dict[str, tuple[bytes, str]],
) -> type[http.server.BaseHTTPRequestHandler]:
    class _OriginCatalogHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            entry = routes.get(self.path)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            payload, digest = entry
            self.send_response(_HTTP_OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header(_DIGEST_HEADER, digest)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _OriginCatalogHandler


def start_origin_server(spec: OriginCatalogSpec) -> RunningOriginServer:
    """Start an ephemeral ``127.0.0.1:0`` HTTP server for an org catalog."""
    manifest_bytes = json.dumps(
        {"org": spec.org, "packs": list(spec.packs)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest_sha384 = hashlib.sha384(manifest_bytes).hexdigest()
    tampered_bytes = _flip_single_byte(manifest_bytes)
    routes = {
        "/catalog.json": (manifest_bytes, digest_sha384),
        "/catalog-tampered.json": (tampered_bytes, digest_sha384),
    }
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0),
        _make_origin_handler(routes),
    )
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    return RunningOriginServer(
        org=spec.org,
        port=port,
        expected_sha384=digest_sha384,
        server=server,
        thread=thread,
    )


def fetch_verified_origin_packs(
    port: int,
    *,
    expected_sha384: str,
    path: str = "/catalog.json",
    timeout_s: float = 10.0,
) -> list[PackRecord]:
    """Fetch an org catalog over loopback HTTP and verify its SHA-384 digest."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        body = response.read()
        header_digest = response.getheader(_DIGEST_HEADER) or ""
        status = response.status
    finally:
        conn.close()

    if status != _HTTP_OK:
        msg = f"Origin 127.0.0.1:{port}{path} returned HTTP {status}"
        raise ManifestDigestMismatchError(msg)

    actual_sha384 = hashlib.sha384(body).hexdigest()
    if actual_sha384 != expected_sha384 or header_digest != expected_sha384:
        msg = (
            f"SHA-384 mismatch for 127.0.0.1:{port}{path}: "
            f"expected={expected_sha384} actual={actual_sha384} header={header_digest}"
        )
        raise ManifestDigestMismatchError(msg)

    payload = json.loads(body.decode("utf-8"))
    org = str(payload["org"])
    return [
        PackRecord(
            org=org,
            namespace=str(item["namespace"]),
            pack=str(item["pack"]),
            version=str(item["version"]),
            target=item.get("target"),
            metadata={
                "origin_port": port,
                "manifest_sha384": actual_sha384,
            },
        )
        for item in payload["packs"]
    ]


def _default_origin_specs() -> tuple[OriginCatalogSpec, ...]:
    return (
        OriginCatalogSpec(
            org="org-alpha",
            packs=(
                {"namespace": "core", "pack": "router", "version": "1.2.0", "target": "alpha-1.2"},
                {"namespace": "core", "pack": "router", "version": "2.1.0", "target": "alpha-2.1"},
                {"namespace": "core", "pack": "router", "version": "2.3.4", "target": "alpha-2.3"},
                {"namespace": "ops", "pack": "lint", "version": "1.0.0", "target": "alpha-lint"},
            ),
        ),
        OriginCatalogSpec(
            org="org-beta",
            packs=(
                {"namespace": "core", "pack": "router", "version": "2.9.0", "target": "beta-2.9"},
                {"namespace": "ops", "pack": "verify", "version": "1.4.2", "target": "beta-verify"},
            ),
        ),
        OriginCatalogSpec(
            org="org-rogue",
            packs=(
                {"namespace": "core", "pack": "router", "version": "9.9.9", "target": "rogue-9.9"},
            ),
        ),
    )


def _verify_fail_closed_guards(
    resolver: FederatedNamespaceResolver,
    origins: tuple[RunningOriginServer, ...],
    *,
    timeout_s: float,
) -> tuple[bool, bool, bool, bool]:
    collision_squat_rejected = False
    try:
        resolver.resolve("depot://org-rogue/core/router")
    except NamespaceShadowingError:
        collision_squat_rejected = True

    disallowed_org_rejected = False
    try:
        resolver.resolve("depot://org-untrusted/core/router")
    except OrgNotAllowedError:
        disallowed_org_rejected = True

    semver_conflict_rejected = False
    try:
        resolver.resolve("depot://org-alpha/core/router@>=99.0.0")
    except SemVerConflictError:
        semver_conflict_rejected = True

    tampered_digest_rejected = False
    try:
        fetch_verified_origin_packs(
            origins[0].port,
            expected_sha384=origins[0].expected_sha384,
            path="/catalog-tampered.json",
            timeout_s=timeout_s,
        )
    except ManifestDigestMismatchError:
        tampered_digest_rejected = True

    return (
        collision_squat_rejected,
        disallowed_org_rejected,
        semver_conflict_rejected,
        tampered_digest_rejected,
    )


def _run_concurrent_resolutions(
    origins: tuple[RunningOriginServer, ...],
    resolver: FederatedNamespaceResolver,
    *,
    client_count: int,
    timeout_s: float,
) -> tuple[int, bool]:
    queries = (
        ("depot://core/router@^2.0.0", ("org-alpha", "core", "router", "2.3.4")),
        ("depot://core/router@>=1.0.0,<2.0.0", ("org-alpha", "core", "router", "1.2.0")),
        ("depot://ops/verify@^1.0.0", ("org-beta", "ops", "verify", "1.4.2")),
    )

    def _client_worker(client_idx: int) -> bool:
        origin = origins[client_idx % len(origins)]
        fetched = fetch_verified_origin_packs(
            origin.port,
            expected_sha384=origin.expected_sha384,
            timeout_s=timeout_s,
        )
        if not fetched:
            return False
        uri, expected = queries[client_idx % len(queries)]
        resolved = resolver.resolve(uri)
        actual = (resolved.org, resolved.namespace, resolved.pack, resolved.version)
        return actual == expected

    with concurrent.futures.ThreadPoolExecutor(max_workers=client_count) as executor:
        futures = [executor.submit(_client_worker, idx) for idx in range(client_count)]
        outcomes = [future.result() for future in futures]

    verified = sum(1 for ok in outcomes if ok)
    return verified, verified == client_count


def run_loopback_namespace_resolver_crucible(
    *,
    client_count: int | None = None,
    timeout_s: float = 10.0,
) -> LoopbackNamespaceResolverCrucibleReceipt:
    """Execute the live loopback HTTP federated namespace resolver crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()
    effective_clients = client_count if client_count is not None else (os.cpu_count() or 4)

    origins = tuple(start_origin_server(spec) for spec in _default_origin_specs())
    origin_ports = tuple(origin.port for origin in origins)

    try:
        all_records: list[PackRecord] = []
        for origin in origins:
            all_records.extend(
                fetch_verified_origin_packs(
                    origin.port,
                    expected_sha384=origin.expected_sha384,
                    timeout_s=timeout_s,
                )
            )

        resolver = FederatedNamespaceResolver(
            allowed_orgs=("org-alpha", "org-beta", "org-rogue"),
            org_precedence=("org-alpha", "org-beta"),
            pinned_orgs=("org-alpha", "org-beta"),
            packs=all_records,
        )

        resolutions_verified, precedence_deterministic = _run_concurrent_resolutions(
            origins,
            resolver,
            client_count=effective_clients,
            timeout_s=timeout_s,
        )
        (
            collision_squat_rejected,
            disallowed_org_rejected,
            semver_conflict_rejected,
            tampered_digest_rejected,
        ) = _verify_fail_closed_guards(resolver, origins, timeout_s=timeout_s)
    finally:
        for origin in origins:
            origin.close()

    failure_reasons: list[str] = []
    if not precedence_deterministic:
        failure_reasons.append(
            f"resolutions_mismatch:{resolutions_verified}/{effective_clients}"
        )
    if not collision_squat_rejected:
        failure_reasons.append("collision_squat_not_rejected")
    if not disallowed_org_rejected:
        failure_reasons.append("disallowed_org_not_rejected")
    if not semver_conflict_rejected:
        failure_reasons.append("semver_conflict_not_rejected")
    if not tampered_digest_rejected:
        failure_reasons.append("tampered_digest_not_rejected")
    if not (0 < do_router_loc <= _MAX_DO_ROUTER_LOC):
        failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

    return LoopbackNamespaceResolverCrucibleReceipt(
        passed=not failure_reasons,
        verification_tier=VERIFICATION_TIER,
        origin_ports=origin_ports,
        concurrent_clients=effective_clients,
        resolutions_verified=resolutions_verified,
        precedence_deterministic=precedence_deterministic,
        collision_squat_rejected=collision_squat_rejected,
        disallowed_org_rejected=disallowed_org_rejected,
        semver_conflict_rejected=semver_conflict_rejected,
        tampered_digest_rejected=tampered_digest_rejected,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )


def main() -> int:
    """CLI entrypoint for the loopback federated namespace resolver crucible."""
    receipt = run_loopback_namespace_resolver_crucible()
    print(receipt.to_json())
    return 0 if receipt.passed else 1


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackNamespaceResolverCrucibleReceipt",
    "ManifestDigestMismatchError",
    "OriginCatalogSpec",
    "RunningOriginServer",
    "fetch_verified_origin_packs",
    "main",
    "run_loopback_namespace_resolver_crucible",
    "start_origin_server",
]

if __name__ == "__main__":
    raise SystemExit(main())
