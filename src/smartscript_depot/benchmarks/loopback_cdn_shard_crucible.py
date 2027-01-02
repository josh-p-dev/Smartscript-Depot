"""Real loopback ThreadingHTTPServer concurrent CDN shard failover crucible.

Spins up two ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` CDN
edges and verifies:
1. Edge #1 injects 1-byte corruption into served shard payloads.
2. Edge #2 serves clean SHA-384 Merkle range-proofed shard payloads.
3. Concurrent clients detect Edge #1 corruption and fail over cleanly to Edge #2.
4. When both edges serve 1-byte corrupted shards, the client fails closed.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.server
import importlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from smartscript_depot.mirror.cdn_shard_verifier import CdnShardHttpFetchReceipt

VERIFICATION_TIER = "live_verified_loopback_http"
_FIXED_UPDATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class LoopbackCdnShardCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP CDN shard failover crucible."""

    passed: bool
    verification_tier: str
    edge_1_port: int
    edge_2_port: int
    concurrent_clients: int
    shards_verified: int
    failover_count: int
    corrupt_edge_rejected: bool
    all_corrupt_failed_closed: bool
    expected_root_sha384: str
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "edge_1_port": self.edge_1_port,
            "edge_2_port": self.edge_2_port,
            "concurrent_clients": self.concurrent_clients,
            "shards_verified": self.shards_verified,
            "failover_count": self.failover_count,
            "corrupt_edge_rejected": self.corrupt_edge_rejected,
            "all_corrupt_failed_closed": self.all_corrupt_failed_closed,
            "expected_root_sha384": self.expected_root_sha384,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _build_catalog_entries(total_entries: int) -> list[dict[str, Any]]:
    return [
        {
            "pack_id": f"depot/shard-pack-{idx:04d}",
            "version": f"1.{idx % 10}.0",
            "schema_version": "smartscript.v1",
            "updated_utc": _FIXED_UPDATED_UTC,
            "sha384": hashlib.sha384(f"shard-pack-{idx:04d}".encode()).hexdigest(),
        }
        for idx in range(total_entries)
    ]


def _flip_single_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def _make_cdn_edge_handler(
    *,
    routes: dict[str, tuple[bytes, str | None]],
) -> type[http.server.BaseHTTPRequestHandler]:
    class _CdnEdgeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            entry = routes.get(self.path)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            payload, header_sha384 = entry
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            if header_sha384 is not None:
                self.send_header("X-Depot-Shard-SHA384", header_sha384)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _CdnEdgeHandler


def _load_cdn_shard_verifier() -> Any:
    importlib.import_module("smartscript_depot.verification")
    return importlib.import_module("smartscript_depot.mirror.cdn_shard_verifier")


def _build_edge_routes(
    all_entries: list[dict[str, Any]],
    *,
    shard_count: int,
    entries_per_shard: int,
) -> tuple[dict[str, tuple[bytes, str | None]], dict[str, tuple[bytes, str | None]]]:
    verifier = _load_cdn_shard_verifier()
    edge_1_routes: dict[str, tuple[bytes, str | None]] = {}
    edge_2_routes: dict[str, tuple[bytes, str | None]] = {}

    for shard_idx in range(shard_count):
        start_index = shard_idx * entries_per_shard
        end_index = start_index + entries_per_shard
        shard_entries = all_entries[start_index:end_index]
        proof = verifier.generate_cdn_shard_range_proof(all_entries, start_index, end_index)
        clean_bytes = json.dumps(
            {
                "entries": shard_entries,
                "range_proof": proof.to_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        clean_sha384 = hashlib.sha384(clean_bytes).hexdigest()
        corrupt_bytes = _flip_single_byte(clean_bytes)

        shard_path = f"/shards/{shard_idx}.json"
        corrupt_path = f"/shards-corrupt/{shard_idx}.json"
        edge_1_routes[shard_path] = (corrupt_bytes, clean_sha384)
        edge_2_routes[shard_path] = (clean_bytes, clean_sha384)
        edge_1_routes[corrupt_path] = (corrupt_bytes, clean_sha384)
        edge_2_routes[corrupt_path] = (corrupt_bytes, clean_sha384)

    return edge_1_routes, edge_2_routes


def run_loopback_cdn_shard_crucible(
    *,
    client_count: int = 8,
    shard_count: int = 4,
    entries_per_shard: int = 4,
    timeout_s: float = 10.0,
) -> LoopbackCdnShardCrucibleReceipt:
    """Execute the live loopback HTTP concurrent CDN shard failover crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()

    verifier = _load_cdn_shard_verifier()
    total_entries = shard_count * entries_per_shard
    all_entries = _build_catalog_entries(total_entries)
    expected_root_sha384 = verifier.compute_shard_merkle_root(all_entries)
    edge_1_routes, edge_2_routes = _build_edge_routes(
        all_entries,
        shard_count=shard_count,
        entries_per_shard=entries_per_shard,
    )

    edge_1_server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0),
        _make_cdn_edge_handler(routes=edge_1_routes),
    )
    edge_1_server.timeout = 5.0
    edge_1_server.daemon_threads = True
    edge_2_server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0),
        _make_cdn_edge_handler(routes=edge_2_routes),
    )
    edge_2_server.timeout = 5.0
    edge_2_server.daemon_threads = True
    edge_1_port = int(edge_1_server.server_address[1])
    edge_2_port = int(edge_2_server.server_address[1])
    edge_1_thread = threading.Thread(
        target=edge_1_server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    edge_2_thread = threading.Thread(
        target=edge_2_server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    edge_1_thread.start()
    edge_2_thread.start()

    edge_1_url = f"http://127.0.0.1:{edge_1_port}"
    edge_2_url = f"http://127.0.0.1:{edge_2_port}"
    client_receipts: list[CdnShardHttpFetchReceipt] = []
    all_corrupt_receipt: CdnShardHttpFetchReceipt | None = None

    try:
        def _fetch_for_client(client_idx: int) -> CdnShardHttpFetchReceipt:
            shard_idx = client_idx % shard_count
            return verifier.fetch_and_verify_cdn_shard_http(
                [edge_1_url, edge_2_url],
                expected_root_sha384=expected_root_sha384,
                total_entries=total_entries,
                start_index=shard_idx * entries_per_shard,
                shard_path=f"/shards/{shard_idx}.json",
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=client_count) as executor:
            futures = [executor.submit(_fetch_for_client, idx) for idx in range(client_count)]
            client_receipts = [future.result() for future in futures]

        all_corrupt_receipt = verifier.fetch_and_verify_cdn_shard_http(
            [edge_1_url, edge_2_url],
            expected_root_sha384=expected_root_sha384,
            total_entries=total_entries,
            start_index=0,
            shard_path="/shards-corrupt/0.json",
            timeout_s=timeout_s,
            allow_loopback_only=True,
        )
    finally:
        for srv, thr in ((edge_1_server, edge_1_thread), (edge_2_server, edge_2_thread)):
            try:
                srv.shutdown()
            finally:
                try:
                    srv.server_close()
                finally:
                    thr.join(timeout=5.0)

    shards_verified = sum(
        1 for receipt in client_receipts if receipt.valid and receipt.selected_edge_url == edge_2_url
    )
    failover_count = sum(
        1
        for receipt in client_receipts
        if receipt.valid and receipt.failover_used and receipt.selected_edge_url == edge_2_url
    )
    corrupt_edge_rejected = all(
        any(edge == edge_1_url for edge, _ in receipt.failed_edges)
        for receipt in client_receipts
    )
    all_corrupt_failed_closed = (
        all_corrupt_receipt is not None
        and not all_corrupt_receipt.valid
        and all_corrupt_receipt.selected_edge_url is None
        and len(all_corrupt_receipt.failed_edges) == 2
    )

    failure_reasons: list[str] = []
    if shards_verified != client_count:
        failure_reasons.append(f"shards_verified_mismatch:{shards_verified}/{client_count}")
    if failover_count != client_count:
        failure_reasons.append(f"failover_count_mismatch:{failover_count}/{client_count}")
    if not corrupt_edge_rejected:
        failure_reasons.append("corrupt_edge_not_rejected")
    if not all_corrupt_failed_closed:
        failure_reasons.append("all_corrupt_did_not_fail_closed")
    if not (0 < do_router_loc <= 250):
        failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

    passed = not failure_reasons
    return LoopbackCdnShardCrucibleReceipt(
        passed=passed,
        verification_tier=VERIFICATION_TIER,
        edge_1_port=edge_1_port,
        edge_2_port=edge_2_port,
        concurrent_clients=client_count,
        shards_verified=shards_verified,
        failover_count=failover_count,
        corrupt_edge_rejected=corrupt_edge_rejected,
        all_corrupt_failed_closed=all_corrupt_failed_closed,
        expected_root_sha384=expected_root_sha384,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )


def main() -> int:
    """CLI entrypoint for the loopback HTTP CDN shard failover crucible."""
    receipt = run_loopback_cdn_shard_crucible()
    print(receipt.to_json())
    return 0 if receipt.passed else 1


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackCdnShardCrucibleReceipt",
    "main",
    "run_loopback_cdn_shard_crucible",
]

if __name__ == "__main__":
    raise SystemExit(main())
