"""Real on-disk bit-rot injection and loopback HTTP replica mirror auto-heal crucible.

Spins up two ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer``
replica nodes (one clean, one serving a 1-byte flipped target blob) and runs
end-to-end verification against real files on disk:
1. Flip 1 byte in a real blob on disk, verify root SHA-384 diverges, heal
   atomically from the clean loopback HTTP replica, verify quarantine contents,
   zero stray temp files, and exact root SHA-384 restoration.
2. Against a second corrupted mirror copy, attempt repair strictly from the
   corrupt loopback HTTP replica and verify fail-closed rejection with intact
   quarantine and zero stray temp files.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import shutil
import sys
import tempfile
import threading
import urllib.parse
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot import feed as _depot_feed  # noqa: F401 — breaks pre-existing mirror<->feed import cycle
from smartscript_depot.mirror.mirror_integrity_healer import (
    heal_offline_mirror_from_http_replicas,
)
from smartscript_depot.mirror.offline_delta_patcher import compute_mirror_root_sha384

DO_ROUTER_MAX_LOC = 250
VERIFICATION_TIER = "live_verified_disk_and_http"
_FIXED_UPDATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class DiskMirrorHealCrucibleReceipt:
    """Immutable receipt emitted by :func:`run_disk_mirror_heal_crucible`."""

    passed: bool
    verification_tier: str
    clean_replica_port: int
    corrupt_replica_port: int
    scanned_count: int
    corrupt_detected_count: int
    healed_count: int
    quarantined_count: int
    stray_temp_files: int
    initial_root_sha384: str
    corrupted_root_sha384: str
    healed_root_sha384: str
    root_restored: bool
    corrupt_replica_failed_closed: bool
    quarantine_intact_on_failure: bool
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain JSON-compatible dictionary."""
        return asdict(self)

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize receipt as canonical JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)


def _measure_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    if not router_path.is_file():
        return 0
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _flip_single_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def _count_stray_tmp_files(*roots: Path) -> int:
    total = 0
    for root in roots:
        if root.is_dir():
            total += sum(
                1 for entry in root.rglob("*") if entry.is_file() and entry.name.endswith(".tmp")
            )
    return total


def _make_pack_bytes(pack_id: str, seq: int) -> bytes:
    payload: dict[str, Any] = {
        "id": pack_id,
        "version": "1.0.0",
        "schema_version": "smartscript.v1",
        "trust_tier": "official",
        "updated_utc": _FIXED_UPDATED_UTC,
        "seq": seq,
        "digest": hashlib.sha256(f"{pack_id}:{seq}".encode()).hexdigest(),
    }
    return _canonical_json_bytes(payload)


def _populate_mirror_blobs(mirror_dir: Path, blob_count: int) -> tuple[dict[str, bytes], dict[str, str]]:
    mirror_dir.mkdir(parents=True, exist_ok=True)
    blob_bytes: dict[str, bytes] = {}
    expected_map: dict[str, str] = {}
    for idx in range(blob_count):
        subdir = "core" if idx % 2 == 0 else "ext"
        rel_posix = f"{subdir}/pack_{idx:03d}.smartscript.json"
        raw = _make_pack_bytes(f"pack-{idx:03d}", idx)
        target = mirror_dir.joinpath(*rel_posix.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        blob_bytes[rel_posix] = raw
        expected_map[rel_posix] = _sha384_hex(raw)
    return blob_bytes, expected_map


def _make_replica_handler(
    blobs: Mapping[str, bytes],
) -> type[http.server.BaseHTTPRequestHandler]:
    class _ReplicaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            rel_path = urllib.parse.unquote(parsed.path.lstrip("/"))
            payload = blobs.get(rel_path)
            if payload is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _ReplicaHandler


def _start_loopback_server(
    blobs: Mapping[str, bytes],
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, int]:
    handler_cls = _make_replica_handler(blobs)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    return server, thread, port


def _stop_loopback_server(
    server: http.server.ThreadingHTTPServer,
    thread: threading.Thread,
) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


def run_disk_mirror_heal_crucible(
    *,
    blob_count: int = 5,
    timeout_s: float = 10.0,
) -> DiskMirrorHealCrucibleReceipt:
    """Execute the real on-disk bit-rot and loopback HTTP mirror auto-heal crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()

    if blob_count < 1:
        return DiskMirrorHealCrucibleReceipt(
            passed=False,
            verification_tier=VERIFICATION_TIER,
            clean_replica_port=0,
            corrupt_replica_port=0,
            scanned_count=0,
            corrupt_detected_count=0,
            healed_count=0,
            quarantined_count=0,
            stray_temp_files=0,
            initial_root_sha384="",
            corrupted_root_sha384="",
            healed_root_sha384="",
            root_restored=False,
            corrupt_replica_failed_closed=False,
            quarantine_intact_on_failure=False,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason=f"blob_count must be >= 1, got {blob_count}",
        )

    with tempfile.TemporaryDirectory(prefix="ssdepot-disk-mirror-heal-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        mirror_dir = tmp_root / "mirror_clean_heal"
        quarantine_dir = tmp_root / "quarantine_clean_heal"
        mirror_fail_dir = tmp_root / "mirror_fail_closed"
        quarantine_fail_dir = tmp_root / "quarantine_fail_closed"

        clean_blobs, expected_map = _populate_mirror_blobs(mirror_dir, blob_count)
        initial_root_sha384 = compute_mirror_root_sha384(mirror_dir)
        shutil.copytree(mirror_dir, mirror_fail_dir)

        victim_rel = sorted(clean_blobs)[blob_count // 2]
        victim_original = clean_blobs[victim_rel]
        victim_corrupted = _flip_single_byte(victim_original)

        corrupt_blobs = dict(clean_blobs)
        corrupt_blobs[victim_rel] = victim_corrupted

        clean_server, clean_thread, clean_port = _start_loopback_server(clean_blobs)
        corrupt_server, corrupt_thread, corrupt_port = _start_loopback_server(corrupt_blobs)
        try:
            # Phase 1: Real on-disk bit-rot + atomic verified heal from clean loopback HTTP replica
            victim_path = mirror_dir.joinpath(*victim_rel.split("/"))
            victim_path.write_bytes(victim_corrupted)
            corrupted_root_sha384 = compute_mirror_root_sha384(mirror_dir)

            heal_receipt = heal_offline_mirror_from_http_replicas(
                mirror_dir,
                expected_map,
                replica_urls=[f"http://127.0.0.1:{clean_port}"],
                quarantine_dir=quarantine_dir,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            healed_root_sha384 = compute_mirror_root_sha384(mirror_dir)
            root_restored = (
                corrupted_root_sha384 != initial_root_sha384
                and hmac.compare_digest(healed_root_sha384, initial_root_sha384)
            )
            phase1_quarantine_ok = (
                len(heal_receipt.quarantined_paths) == 1
                and Path(heal_receipt.quarantined_paths[0]).is_file()
                and Path(heal_receipt.quarantined_paths[0]).read_bytes() == victim_corrupted
            )

            # Phase 2: Adversarial corrupt replica fails closed with quarantine intact
            fail_victim_path = mirror_fail_dir.joinpath(*victim_rel.split("/"))
            fail_victim_path.write_bytes(victim_corrupted)

            fail_receipt = heal_offline_mirror_from_http_replicas(
                mirror_fail_dir,
                expected_map,
                replica_urls=[f"http://127.0.0.1:{corrupt_port}"],
                quarantine_dir=quarantine_fail_dir,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            corrupt_replica_failed_closed = (
                fail_receipt.healthy is False
                and fail_receipt.healed_count == 0
                and fail_receipt.unhealed_count == 1
            )
            quarantine_intact_on_failure = (
                len(fail_receipt.quarantined_paths) == 1
                and Path(fail_receipt.quarantined_paths[0]).is_file()
                and Path(fail_receipt.quarantined_paths[0]).read_bytes() == victim_corrupted
            )
        finally:
            _stop_loopback_server(corrupt_server, corrupt_thread)
            _stop_loopback_server(clean_server, clean_thread)

        stray_temp_files = _count_stray_tmp_files(mirror_dir, mirror_fail_dir)
        router_ok = 0 < do_router_loc <= DO_ROUTER_MAX_LOC

        failure_reasons: list[str] = []
        if not heal_receipt.healthy:
            failure_reasons.append(f"phase1_not_healthy:{heal_receipt.errors}")
        if heal_receipt.corrupt_detected_count != 1:
            failure_reasons.append(
                f"phase1_corrupt_detected_mismatch:{heal_receipt.corrupt_detected_count}"
            )
        if heal_receipt.healed_count != 1:
            failure_reasons.append(f"phase1_healed_count_mismatch:{heal_receipt.healed_count}")
        if not phase1_quarantine_ok:
            failure_reasons.append("phase1_quarantine_invalid")
        if not root_restored:
            failure_reasons.append("phase1_root_not_restored")
        if not corrupt_replica_failed_closed:
            failure_reasons.append("phase2_corrupt_replica_did_not_fail_closed")
        if not quarantine_intact_on_failure:
            failure_reasons.append("phase2_quarantine_not_intact")
        if stray_temp_files != 0:
            failure_reasons.append(f"stray_temp_files:{stray_temp_files}")
        if not router_ok:
            failure_reasons.append(
                f"do_router_loc_exceeded:{do_router_loc}>{DO_ROUTER_MAX_LOC}"
            )

        return DiskMirrorHealCrucibleReceipt(
            passed=not failure_reasons,
            verification_tier=VERIFICATION_TIER,
            clean_replica_port=clean_port,
            corrupt_replica_port=corrupt_port,
            scanned_count=heal_receipt.scanned_count,
            corrupt_detected_count=heal_receipt.corrupt_detected_count,
            healed_count=heal_receipt.healed_count,
            quarantined_count=len(heal_receipt.quarantined_paths),
            stray_temp_files=stray_temp_files,
            initial_root_sha384=initial_root_sha384,
            corrupted_root_sha384=corrupted_root_sha384,
            healed_root_sha384=healed_root_sha384,
            root_restored=root_restored,
            corrupt_replica_failed_closed=corrupt_replica_failed_closed,
            quarantine_intact_on_failure=quarantine_intact_on_failure,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint emitting the disk mirror heal crucible JSON receipt."""
    parser = argparse.ArgumentParser(
        description="Run the real on-disk bit-rot and loopback HTTP mirror auto-heal crucible.",
    )
    parser.add_argument("--blob-count", type=int, default=5)
    parser.add_argument("--timeout-s", type=float, default=10.0)
    parser.add_argument("--indent", type=int, default=2)
    args = parser.parse_args(argv)

    receipt = run_disk_mirror_heal_crucible(
        blob_count=args.blob_count,
        timeout_s=args.timeout_s,
    )
    sys.stdout.write(receipt.to_json(indent=args.indent) + "\n")
    return 0 if receipt.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "DO_ROUTER_MAX_LOC",
    "VERIFICATION_TIER",
    "DiskMirrorHealCrucibleReceipt",
    "main",
    "run_disk_mirror_heal_crucible",
]
