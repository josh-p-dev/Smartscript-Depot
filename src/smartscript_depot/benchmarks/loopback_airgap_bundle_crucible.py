"""Real loopback ThreadingHTTPServer air-gap mirror bundle transfer crucible.

Spins up an ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` serving
a deterministic SHA-384 air-gapped mirror ``.tar.gz`` bundle and verifies:
1. Valid bundle endpoint transfers over real loopback HTTP, verifies SHA-384
   bundle and manifest digests, and extracts exact files with zero stray temp files.
2. 1-byte tampered bundle endpoint fails closed leaving the destination directory
   completely empty/untouched.
3. HTTP 503 error endpoint fails closed leaving the destination directory
   completely empty/untouched.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.feed.airgap_mirror_bundle import (
    BUNDLE_MANIFEST_NAME,
    export_airgap_mirror_bundle,
    fetch_and_extract_http_airgap_bundle,
)

VERIFICATION_TIER = "live_verified_disk_and_http"
_FIXED_GENERATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class LoopbackAirgapBundleCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP air-gap bundle crucible run."""

    passed: bool
    verification_tier: str
    server_port: int
    bundle_sha384: str
    manifest_sha384: str
    do_router_loc: int
    timestamp_utc: str
    valid_bundle_extracted: bool = False
    valid_files_matched: bool = False
    corrupt_1byte_rejected: bool = False
    corrupt_dest_empty: bool = False
    http_503_rejected: bool = False
    http_503_dest_empty: bool = False
    stray_temp_files_found: int = 0
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "server_port": self.server_port,
            "bundle_sha384": self.bundle_sha384,
            "manifest_sha384": self.manifest_sha384,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "valid_bundle_extracted": self.valid_bundle_extracted,
            "valid_files_matched": self.valid_files_matched,
            "corrupt_1byte_rejected": self.corrupt_1byte_rejected,
            "corrupt_dest_empty": self.corrupt_dest_empty,
            "http_503_rejected": self.http_503_rejected,
            "http_503_dest_empty": self.http_503_dest_empty,
            "stray_temp_files_found": self.stray_temp_files_found,
            "failure_reason": self.failure_reason,
        }


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _flip_single_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def _count_stray_tmp_files(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(1 for p in root.rglob("*") if p.is_file() and p.name.endswith(".tmp"))


def _is_dir_empty_or_absent(path: Path) -> bool:
    if not path.exists():
        return True
    return not any(path.iterdir())


def _build_source_fixture(
    index_dir: Path,
    packs_dir: Path,
) -> dict[str, bytes]:
    index_dir.mkdir(parents=True, exist_ok=True)
    packs_dir.mkdir(parents=True, exist_ok=True)
    expected: dict[str, bytes] = {}

    index_payload = _canonical_json_bytes(
        {
            "schema_version": "depot_index.v2",
            "generated_utc": _FIXED_GENERATED_UTC,
            "shard": "00",
        }
    )
    index_file = index_dir / "shard_00.json"
    index_file.write_bytes(index_payload)
    expected["index/shard_00.json"] = index_payload

    for idx in range(3):
        pack_id = f"pack_{idx:03d}"
        pack_bytes = _canonical_json_bytes(
            {
                "id": pack_id,
                "version": "1.0.0",
                "schema_version": "smartscript.v1",
                "digest": hashlib.sha384(pack_id.encode("utf-8")).hexdigest(),
            }
        )
        rel_name = f"{pack_id}.smartscript.json"
        (packs_dir / rel_name).write_bytes(pack_bytes)
        expected[f"packs/{rel_name}"] = pack_bytes

    return expected


def _make_bundle_handler(
    *,
    valid_bytes: bytes,
    valid_sha384: str,
    corrupt_1byte_bytes: bytes,
) -> type[http.server.BaseHTTPRequestHandler]:
    class _BundleHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/bundle/valid.tar.gz":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(valid_bytes)))
                self.send_header("X-Depot-Bundle-SHA384", valid_sha384)
                self.end_headers()
                self.wfile.write(valid_bytes)
            elif self.path == "/bundle/corrupt-1byte.tar.gz":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(corrupt_1byte_bytes)))
                self.end_headers()
                self.wfile.write(corrupt_1byte_bytes)
            elif self.path == "/bundle/http-503.tar.gz":
                body = b"service unavailable"
                self.send_response(503)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _BundleHandler


def run_loopback_airgap_bundle_crucible(
    *,
    timeout_s: float = 10.0,
) -> LoopbackAirgapBundleCrucibleReceipt:
    """Execute the live loopback HTTP air-gap mirror bundle transfer crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()

    with tempfile.TemporaryDirectory(prefix="loopback_airgap_crucible_") as tmp_str:
        tmp_root = Path(tmp_str)
        index_dir = tmp_root / "src_index"
        packs_dir = tmp_root / "src_packs"
        bundle_path = tmp_root / "airgap_mirror_bundle.tar.gz"

        expected_files = _build_source_fixture(index_dir, packs_dir)
        export_receipt = export_airgap_mirror_bundle(
            bundle_path,
            index_dir=index_dir,
            packs_dir=packs_dir,
            generated_utc=_FIXED_GENERATED_UTC,
        )

        valid_bytes = bundle_path.read_bytes()
        corrupt_1byte_bytes = _flip_single_byte(valid_bytes)

        dest_valid = tmp_root / "dest_valid"
        dest_corrupt = tmp_root / "dest_corrupt"
        dest_503 = tmp_root / "dest_503"
        dest_corrupt.mkdir(parents=True, exist_ok=True)
        dest_503.mkdir(parents=True, exist_ok=True)

        handler_cls = _make_bundle_handler(
            valid_bytes=valid_bytes,
            valid_sha384=export_receipt.bundle_sha384,
            corrupt_1byte_bytes=corrupt_1byte_bytes,
        )
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        server.timeout = 5.0
        server.daemon_threads = True
        server_port = int(server.server_address[1])
        server_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        server_thread.start()

        base_url = f"http://127.0.0.1:{server_port}"
        valid_bundle_extracted = False
        valid_files_matched = False
        corrupt_1byte_rejected = False
        http_503_rejected = False
        failure_reasons: list[str] = []

        try:
            # 1. Happy path: valid air-gap bundle over loopback HTTP
            valid_report = fetch_and_extract_http_airgap_bundle(
                f"{base_url}/bundle/valid.tar.gz",
                dest_valid,
                expected_bundle_sha384=export_receipt.bundle_sha384,
                expected_manifest_sha384=export_receipt.manifest_sha384,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            valid_bundle_extracted = (
                valid_report.valid
                and valid_report.bundle_sha384 == export_receipt.bundle_sha384
                and valid_report.manifest_sha384 == export_receipt.manifest_sha384
                and valid_report.member_count == export_receipt.member_count
            )
            if not valid_bundle_extracted:
                failure_reasons.append("valid_bundle_extraction_failed")

            if dest_valid.is_dir():
                extracted_snapshot = {
                    p.relative_to(dest_valid).as_posix(): p.read_bytes()
                    for p in sorted(dest_valid.rglob("*"))
                    if p.is_file()
                }
                extracted_without_manifest = {
                    k: v for k, v in extracted_snapshot.items() if k != BUNDLE_MANIFEST_NAME
                }
                valid_files_matched = (
                    BUNDLE_MANIFEST_NAME in extracted_snapshot
                    and extracted_without_manifest == expected_files
                )
            if not valid_files_matched:
                failure_reasons.append("valid_bundle_files_mismatch")

            # 2. 1-byte tampered bundle endpoint (fail-closed rejection)
            corrupt_report = fetch_and_extract_http_airgap_bundle(
                f"{base_url}/bundle/corrupt-1byte.tar.gz",
                dest_corrupt,
                expected_bundle_sha384=export_receipt.bundle_sha384,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            corrupt_1byte_rejected = not corrupt_report.valid
            if not corrupt_1byte_rejected:
                failure_reasons.append("corrupt_1byte_not_rejected")

            # 3. HTTP 503 endpoint (fail-closed rejection)
            http_503_report = fetch_and_extract_http_airgap_bundle(
                f"{base_url}/bundle/http-503.tar.gz",
                dest_503,
                expected_bundle_sha384=export_receipt.bundle_sha384,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            http_503_rejected = not http_503_report.valid
            if not http_503_rejected:
                failure_reasons.append("http_503_not_rejected")
        finally:
            try:
                server.shutdown()
            finally:
                try:
                    server.server_close()
                finally:
                    server_thread.join(timeout=5.0)

        corrupt_dest_empty = _is_dir_empty_or_absent(dest_corrupt)
        if not corrupt_dest_empty:
            failure_reasons.append("corrupt_dest_not_empty")

        http_503_dest_empty = _is_dir_empty_or_absent(dest_503)
        if not http_503_dest_empty:
            failure_reasons.append("http_503_dest_not_empty")

        stray_tmp_count = sum(
            _count_stray_tmp_files(d) for d in (dest_valid, dest_corrupt, dest_503)
        )
        if stray_tmp_count > 0:
            failure_reasons.append(f"stray_tmp_files:{stray_tmp_count}")

        if not (0 < do_router_loc <= 250):
            failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

        passed = (
            valid_bundle_extracted
            and valid_files_matched
            and corrupt_1byte_rejected
            and corrupt_dest_empty
            and http_503_rejected
            and http_503_dest_empty
            and stray_tmp_count == 0
            and 0 < do_router_loc <= 250
        )

        return LoopbackAirgapBundleCrucibleReceipt(
            passed=passed,
            verification_tier=VERIFICATION_TIER,
            server_port=server_port,
            bundle_sha384=export_receipt.bundle_sha384,
            manifest_sha384=export_receipt.manifest_sha384,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            valid_bundle_extracted=valid_bundle_extracted,
            valid_files_matched=valid_files_matched,
            corrupt_1byte_rejected=corrupt_1byte_rejected,
            corrupt_dest_empty=corrupt_dest_empty,
            http_503_rejected=http_503_rejected,
            http_503_dest_empty=http_503_dest_empty,
            stray_temp_files_found=stray_tmp_count,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackAirgapBundleCrucibleReceipt",
    "run_loopback_airgap_bundle_crucible",
]
