"""Real loopback ThreadingHTTPServer incremental SHA-384 delta-patch transfer crucible.

Spins up an ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` serving
deterministic SHA-384 ``.tar.gz`` delta archives and verifies:
1. Happy-path loopback HTTP delta sync produces the exact target Merkle root
   and byte-for-byte target mirror contents with zero stray temp files.
2. 1-byte raw wire corruption fails closed leaving the mirror byte-for-byte unchanged.
3. 1-byte inner blob tampering inside a valid gzip/tar stream fails closed with
   ``DeltaIntegrityError`` leaving the mirror byte-for-byte unchanged.
4. HTTP 503 transport failure fails closed leaving the mirror untouched.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import gzip
import hashlib
import http.server
import io
import json
import shutil
import tarfile
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.mirror.offline_delta_patcher import (
    DeltaIntegrityError,
    DeltaPatchError,
    build_offline_delta_patch,
    compute_mirror_root_sha384,
    fetch_and_apply_http_delta_patch,
)

VERIFICATION_TIER = "live_verified_loopback_http"
_FIXED_CREATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class LoopbackDeltaSyncCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP delta-sync crucible run."""

    passed: bool
    verification_tier: str
    server_port: int
    base_root_sha384: str
    target_root_sha384: str
    post_sync_root_sha384: str
    corrupt_mirror_unchanged: bool
    do_router_loc: int
    timestamp_utc: str
    valid_sync_applied: bool = False
    corrupt_1byte_rejected: bool = False
    tampered_blob_rejected: bool = False
    http_503_rejected: bool = False
    stray_temp_files_found: int = 0
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "server_port": self.server_port,
            "base_root_sha384": self.base_root_sha384,
            "target_root_sha384": self.target_root_sha384,
            "post_sync_root_sha384": self.post_sync_root_sha384,
            "corrupt_mirror_unchanged": self.corrupt_mirror_unchanged,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "valid_sync_applied": self.valid_sync_applied,
            "corrupt_1byte_rejected": self.corrupt_1byte_rejected,
            "tampered_blob_rejected": self.tampered_blob_rejected,
            "http_503_rejected": self.http_503_rejected,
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


def _make_pack(pack_id: str, revision: int) -> dict[str, Any]:
    return {
        "id": pack_id,
        "version": f"1.{revision}.0",
        "schema_version": "smartscript.v1",
        "trust_tier": "official",
        "updated_utc": _FIXED_CREATED_UTC,
        "steps": [
            {
                "step": f"s{idx:02d}",
                "op": "emit",
                "digest": hashlib.sha256(f"{pack_id}:{revision}:{idx}".encode()).hexdigest(),
            }
            for idx in range(6)
        ],
    }


def _write_pack(root: Path, rel_posix: str, payload: dict[str, Any]) -> None:
    target = root / rel_posix
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_canonical_json_bytes(payload))


def _build_base_and_target_mirrors(base_dir: Path, target_dir: Path) -> None:
    base_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(6):
        subdir = "core" if idx % 2 == 0 else "ext"
        pack_id = f"pack_{idx:03d}"
        _write_pack(base_dir, f"{subdir}/{pack_id}.smartscript.json", _make_pack(pack_id, 1))

    shutil.copytree(base_dir, target_dir)
    _write_pack(
        target_dir,
        "ext/pack_006_added.smartscript.json",
        _make_pack("pack_006_added", 1),
    )
    _write_pack(
        target_dir,
        "core/pack_002.smartscript.json",
        _make_pack("pack_002", 2),
    )
    (target_dir / "ext/pack_005.smartscript.json").unlink()


def _snapshot_dir(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _count_stray_tmp_files(root: Path) -> int:
    return sum(1 for p in root.rglob("*") if p.is_file() and p.name.endswith(".tmp"))


def _flip_single_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[len(mutated) // 2] ^= 0x01
    return bytes(mutated)


def _build_tampered_blob_archive_bytes(src_patch: Path) -> bytes:
    buf = io.BytesIO()
    tampered = False
    with (
        tarfile.open(src_patch, mode="r:gz") as src_tf,
        gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as dst_tf,
    ):
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read()
            if not tampered and member.name.startswith("blobs/") and data:
                mutated = bytearray(data)
                mutated[0] ^= 0x01
                data = bytes(mutated)
                tampered = True
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            dst_tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_delta_handler(
    *,
    valid_bytes: bytes,
    valid_sha384: str,
    corrupt_1byte_bytes: bytes,
    tampered_blob_bytes: bytes,
) -> type[http.server.BaseHTTPRequestHandler]:
    class _DeltaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/delta/valid.tar.gz":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(valid_bytes)))
                self.send_header("X-Depot-Delta-SHA384", valid_sha384)
                self.end_headers()
                self.wfile.write(valid_bytes)
            elif self.path == "/delta/corrupt-1byte.tar.gz":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(corrupt_1byte_bytes)))
                self.end_headers()
                self.wfile.write(corrupt_1byte_bytes)
            elif self.path == "/delta/tampered-blob.tar.gz":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(tampered_blob_bytes)))
                self.end_headers()
                self.wfile.write(tampered_blob_bytes)
            elif self.path == "/delta/http-503.tar.gz":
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

    return _DeltaHandler


def run_loopback_delta_sync_crucible(
    *,
    timeout_s: float = 10.0,
) -> LoopbackDeltaSyncCrucibleReceipt:
    """Execute the live loopback HTTP incremental SHA-384 delta-sync crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()

    with tempfile.TemporaryDirectory(prefix="loopback_delta_crucible_") as tmp_str:
        tmp_root = Path(tmp_str)
        base_dir = tmp_root / "base"
        target_dir = tmp_root / "target"
        patch_path = tmp_root / "delta.tar.gz"

        _build_base_and_target_mirrors(base_dir, target_dir)
        base_root_sha384 = compute_mirror_root_sha384(base_dir)
        target_root_sha384 = compute_mirror_root_sha384(target_dir)
        build_offline_delta_patch(base_dir, target_dir, patch_path, created_utc=_FIXED_CREATED_UTC)

        valid_bytes = patch_path.read_bytes()
        valid_sha384 = hashlib.sha384(valid_bytes).hexdigest()
        corrupt_1byte_bytes = _flip_single_byte(valid_bytes)
        tampered_blob_bytes = _build_tampered_blob_archive_bytes(patch_path)

        base_snapshot = _snapshot_dir(base_dir)
        target_snapshot = _snapshot_dir(target_dir)

        work_valid = tmp_root / "work_valid"
        work_corrupt = tmp_root / "work_corrupt"
        work_tampered = tmp_root / "work_tampered"
        work_503 = tmp_root / "work_503"
        for dest in (work_valid, work_corrupt, work_tampered, work_503):
            shutil.copytree(base_dir, dest)

        handler_cls = _make_delta_handler(
            valid_bytes=valid_bytes,
            valid_sha384=valid_sha384,
            corrupt_1byte_bytes=corrupt_1byte_bytes,
            tampered_blob_bytes=tampered_blob_bytes,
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
        post_sync_root_sha384 = ""
        valid_sync_applied = False
        corrupt_1byte_rejected = False
        tampered_blob_rejected = False
        http_503_rejected = False
        failure_reasons: list[str] = []

        try:
            # 1. Happy path: valid delta sync over loopback HTTP
            apply_receipt = fetch_and_apply_http_delta_patch(
                work_valid,
                f"{base_url}/delta/valid.tar.gz",
                expected_base_root_sha384=base_root_sha384,
                expected_target_root_sha384=target_root_sha384,
                expected_patch_sha384=valid_sha384,
                timeout_s=timeout_s,
                allow_loopback_only=True,
            )
            post_sync_root_sha384 = compute_mirror_root_sha384(work_valid)
            valid_sync_applied = (
                apply_receipt.applied
                and post_sync_root_sha384 == target_root_sha384
                and _snapshot_dir(work_valid) == target_snapshot
            )
            if not valid_sync_applied:
                failure_reasons.append("valid_delta_sync_mismatch")

            # 2. 1-byte raw wire corruption (no outer expected_patch_sha384)
            try:
                fetch_and_apply_http_delta_patch(
                    work_corrupt,
                    f"{base_url}/delta/corrupt-1byte.tar.gz",
                    timeout_s=timeout_s,
                    allow_loopback_only=True,
                )
            except DeltaPatchError:
                corrupt_1byte_rejected = True
            else:
                failure_reasons.append("corrupt_1byte_not_rejected")

            # 3. 1-byte inner blob tampering inside valid gzip/tar stream
            try:
                fetch_and_apply_http_delta_patch(
                    work_tampered,
                    f"{base_url}/delta/tampered-blob.tar.gz",
                    timeout_s=timeout_s,
                    allow_loopback_only=True,
                )
            except DeltaIntegrityError:
                tampered_blob_rejected = True
            else:
                failure_reasons.append("tampered_blob_not_rejected")

            # 4. HTTP 503 transport failure
            try:
                fetch_and_apply_http_delta_patch(
                    work_503,
                    f"{base_url}/delta/http-503.tar.gz",
                    timeout_s=timeout_s,
                    allow_loopback_only=True,
                )
            except DeltaPatchError:
                http_503_rejected = True
            else:
                failure_reasons.append("http_503_not_rejected")
        finally:
            try:
                server.shutdown()
            finally:
                try:
                    server.server_close()
                finally:
                    server_thread.join(timeout=5.0)

        corrupt_mirror_unchanged = (
            compute_mirror_root_sha384(work_corrupt) == base_root_sha384
            and _snapshot_dir(work_corrupt) == base_snapshot
            and compute_mirror_root_sha384(work_tampered) == base_root_sha384
            and _snapshot_dir(work_tampered) == base_snapshot
            and compute_mirror_root_sha384(work_503) == base_root_sha384
            and _snapshot_dir(work_503) == base_snapshot
        )
        if not corrupt_mirror_unchanged:
            failure_reasons.append("corrupt_mirror_mutated")

        stray_tmp_count = sum(
            _count_stray_tmp_files(d) for d in (work_valid, work_corrupt, work_tampered, work_503)
        )
        if stray_tmp_count > 0:
            failure_reasons.append(f"stray_tmp_files:{stray_tmp_count}")

        if not (0 < do_router_loc <= 250):
            failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

        passed = (
            valid_sync_applied
            and corrupt_1byte_rejected
            and tampered_blob_rejected
            and http_503_rejected
            and corrupt_mirror_unchanged
            and stray_tmp_count == 0
            and 0 < do_router_loc <= 250
        )

        return LoopbackDeltaSyncCrucibleReceipt(
            passed=passed,
            verification_tier=VERIFICATION_TIER,
            server_port=server_port,
            base_root_sha384=base_root_sha384,
            target_root_sha384=target_root_sha384,
            post_sync_root_sha384=post_sync_root_sha384,
            corrupt_mirror_unchanged=corrupt_mirror_unchanged,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            valid_sync_applied=valid_sync_applied,
            corrupt_1byte_rejected=corrupt_1byte_rejected,
            tampered_blob_rejected=tampered_blob_rejected,
            http_503_rejected=http_503_rejected,
            stray_temp_files_found=stray_tmp_count,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackDeltaSyncCrucibleReceipt",
    "run_loopback_delta_sync_crucible",
]
