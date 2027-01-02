"""Adversarial tests for loopback HTTP incremental SHA-384 delta-sync crucible (Issue #287)."""

from __future__ import annotations

import gzip
import hashlib
import http.server
import io
import json
import re
import shutil
import socket
import tarfile
import threading
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.loopback_delta_sync_crucible import (
    VERIFICATION_TIER,
    LoopbackDeltaSyncCrucibleReceipt,
    run_loopback_delta_sync_crucible,
)
from smartscript_depot.mirror.offline_delta_patcher import (
    DELTA_MANIFEST_NAME,
    DeltaIntegrityError,
    DeltaPatchError,
    DeltaPathSecurityError,
    build_offline_delta_patch,
    compute_mirror_root_sha384,
    fetch_and_apply_http_delta_patch,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DO_ROUTER_MAX_LOC = 250


def _stop_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            thread.join(timeout=5.0)


def _snapshot_dir(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _rewrite_tar_member(src_patch: Path, target_member_name: str, new_data: bytes) -> bytes:
    buf = io.BytesIO()
    with (
        tarfile.open(src_patch, mode="r:gz") as src_tf,
        gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as dst_tf,
    ):
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            assert extracted is not None
            data = new_data if member.name == target_member_name else extracted.read()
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


def test_loopback_delta_sync_crucible_passes_and_shuts_down_cleanly() -> None:
    receipt = run_loopback_delta_sync_crucible()

    assert isinstance(receipt, LoopbackDeltaSyncCrucibleReceipt)
    assert receipt.passed is True, f"crucible failed: {receipt.failure_reason}"
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_loopback_http"
    assert receipt.post_sync_root_sha384 == receipt.target_root_sha384
    assert receipt.post_sync_root_sha384 != receipt.base_root_sha384
    assert receipt.corrupt_mirror_unchanged is True
    assert receipt.valid_sync_applied is True
    assert receipt.corrupt_1byte_rejected is True
    assert receipt.tampered_blob_rejected is True
    assert receipt.http_503_rejected is True
    assert receipt.stray_temp_files_found == 0
    assert 0 < receipt.do_router_loc <= _DO_ROUTER_MAX_LOC
    assert receipt.failure_reason is None

    serialized = json.dumps(receipt.to_dict(), sort_keys=True)
    assert "live_verified_loopback_http" in serialized

    # Clean server shutdown proof: connecting to the closed ephemeral port must fail.
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", receipt.server_port), timeout=1.0):
        pass


def test_loopback_http_tampered_inner_blob_manifest_and_raw_1byte_fail_closed(
    tmp_path: Path,
) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    base_dir.mkdir()
    (base_dir / "a.json").write_text('{"id":"a","v":1}', encoding="utf-8")
    shutil.copytree(base_dir, target_dir)
    (target_dir / "a.json").write_text('{"id":"a","v":2}', encoding="utf-8")
    (target_dir / "b.json").write_text('{"id":"b","v":1}', encoding="utf-8")

    patch_path = tmp_path / "delta.tar.gz"
    build_offline_delta_patch(base_dir, target_dir, patch_path)
    valid_bytes = patch_path.read_bytes()

    raw_corrupt = bytearray(valid_bytes)
    raw_corrupt[len(raw_corrupt) // 2] ^= 0x01

    with tarfile.open(patch_path, mode="r:gz") as tf:
        blob_member = next(m for m in tf.getmembers() if m.name.startswith("blobs/"))
        blob_fh = tf.extractfile(blob_member)
        assert blob_fh is not None
        tampered_blob_data = bytearray(blob_fh.read())
        tampered_blob_data[0] ^= 0x01

        manifest_fh = tf.extractfile(DELTA_MANIFEST_NAME)
        assert manifest_fh is not None
        tampered_manifest_data = bytearray(manifest_fh.read())
        tampered_manifest_data[-2] ^= 0x01

    tampered_blob_archive = _rewrite_tar_member(
        patch_path, blob_member.name, bytes(tampered_blob_data)
    )
    tampered_manifest_archive = _rewrite_tar_member(
        patch_path, DELTA_MANIFEST_NAME, bytes(tampered_manifest_data)
    )

    payloads = {
        "/raw-1byte.tar.gz": bytes(raw_corrupt),
        "/tampered-blob.tar.gz": tampered_blob_archive,
        "/tampered-manifest.tar.gz": tampered_manifest_archive,
    }

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            data = payloads.get(self.path)
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()

    try:
        for route, expected_exc in (
            ("/raw-1byte.tar.gz", DeltaPatchError),
            ("/tampered-blob.tar.gz", DeltaIntegrityError),
            ("/tampered-manifest.tar.gz", DeltaIntegrityError),
        ):
            mirror = tmp_path / f"mirror_{route.strip('/').replace('.', '_')}"
            shutil.copytree(base_dir, mirror)
            before_snap = _snapshot_dir(mirror)
            before_root = compute_mirror_root_sha384(mirror)

            with pytest.raises(expected_exc):
                fetch_and_apply_http_delta_patch(
                    mirror,
                    f"http://127.0.0.1:{port}{route}",
                    allow_loopback_only=True,
                )

            assert _snapshot_dir(mirror) == before_snap
            assert compute_mirror_root_sha384(mirror) == before_root
    finally:
        _stop_server(server, thread)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://127.0.0.1/delta.tar.gz",
        "http://example.com/delta.tar.gz",
        "http://localhost/delta.tar.gz",
        "",
    ],
)
def test_fetch_and_apply_rejects_non_loopback_and_non_http_urls(
    tmp_path: Path,
    bad_url: str,
) -> None:
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    (mirror / "a.json").write_text('{"id":"a"}', encoding="utf-8")
    before_snap = _snapshot_dir(mirror)

    with pytest.raises(DeltaPathSecurityError):
        fetch_and_apply_http_delta_patch(mirror, bad_url, allow_loopback_only=True)

    assert _snapshot_dir(mirror) == before_snap


def test_fetch_and_apply_rejects_outer_patch_sha384_mismatch(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    base_dir.mkdir()
    (base_dir / "a.json").write_text('{"id":"a","v":1}', encoding="utf-8")
    shutil.copytree(base_dir, target_dir)
    (target_dir / "a.json").write_text('{"id":"a","v":2}', encoding="utf-8")

    patch_path = tmp_path / "delta.tar.gz"
    build_offline_delta_patch(base_dir, target_dir, patch_path)
    valid_bytes = patch_path.read_bytes()
    actual_sha384 = hashlib.sha384(valid_bytes).hexdigest()
    wrong_sha384 = "0" * 96 if actual_sha384 != "0" * 96 else "1" * 96

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(valid_bytes)))
            self.end_headers()
            self.wfile.write(valid_bytes)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.timeout = 5.0
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()

    try:
        before_snap = _snapshot_dir(base_dir)
        with pytest.raises(DeltaIntegrityError):
            fetch_and_apply_http_delta_patch(
                base_dir,
                f"http://127.0.0.1:{port}/delta.tar.gz",
                expected_patch_sha384=wrong_sha384,
                allow_loopback_only=True,
            )
        assert _snapshot_dir(base_dir) == before_snap
    finally:
        _stop_server(server, thread)


def test_structural_invariants_do_router_no_fractalpus_no_invented_cap() -> None:
    do_router = _REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= _DO_ROUTER_MAX_LOC

    owned_files = [
        _REPO_ROOT / "src" / "smartscript_depot" / "benchmarks" / "loopback_delta_sync_crucible.py",
        _REPO_ROOT / "src" / "smartscript_depot" / "mirror" / "offline_delta_patcher.py",
    ]
    invented_cap_re = re.compile(r"\b(HARD_CAP_\w+|MAX_WORKERS|MAX_TABS|clamp_\w+_concurrency)\b")
    for path in owned_files:
        text = path.read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), f"forbidden coupling in {path.name}"
        assert invented_cap_re.search(text) is None, f"invented cap token in {path.name}"
