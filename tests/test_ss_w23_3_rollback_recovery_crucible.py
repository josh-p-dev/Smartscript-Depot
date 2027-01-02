"""Adversarial and falsification tests for SS-W23-3 rollback recovery crucible."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.benchmarks.rollback_recovery_crucible import (
    DO_ROUTER_MAX_LOC,
    VERIFICATION_TIER,
    run_rollback_recovery_crucible,
)
from smartscript_depot.registry.pack_rollback_manager import (
    LOCKFILE_SCHEMA_VERSION,
    LOCKFILE_SWAP_FAILED,
    SNAPSHOT_DIGEST_MISMATCH,
    capture_rollback_snapshot,
    cleanup_stray_rollback_temp_files,
    persist_rollback_snapshot,
    recover_interrupted_upgrade,
)


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_lockfile(packs: dict[str, bytes]) -> dict[str, Any]:
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            pack_id: {
                "version": "1.0.0",
                "sha384": _sha384_hex(blob),
            }
            for pack_id, blob in sorted(packs.items())
        },
    }


def test_full_on_disk_crucible_truncated_json_passes() -> None:
    """Full on-disk crucible passes under truncated mid-write JSON corruption."""
    receipt = run_rollback_recovery_crucible(corruption_mode="truncated_json")

    assert receipt.passed is True
    assert receipt.recovered is True
    assert receipt.verification_tier == VERIFICATION_TIER
    assert receipt.stray_temp_files == 0
    assert receipt.sha384_exact_match is True
    assert receipt.prior_lockfile_sha384 == receipt.restored_lockfile_sha384
    assert len(receipt.prior_lockfile_sha384) == 96
    assert receipt.verified_pack_count == 3
    assert receipt.tampered_snapshot_rejected is True
    assert receipt.tampered_blob_rejected is True
    assert 0 < receipt.do_router_loc <= DO_ROUTER_MAX_LOC
    assert receipt.failure_reason is None

    serialized = json.loads(receipt.to_json())
    assert serialized["passed"] is True
    assert serialized["verification_tier"] == "live_verified_disk_crucible"


def test_full_on_disk_crucible_wrong_schema_version_passes() -> None:
    """Crucible recovers exact prior SHA-384 after wrong-version lockfile overwrite."""
    receipt = run_rollback_recovery_crucible(corruption_mode="wrong_schema_version")

    assert receipt.passed is True
    assert receipt.recovered is True
    assert receipt.stray_temp_files == 0
    assert receipt.sha384_exact_match is True
    assert receipt.prior_lockfile_sha384 == receipt.restored_lockfile_sha384
    assert receipt.tampered_snapshot_rejected is True
    assert receipt.tampered_blob_rejected is True


def test_injected_swap_failure_cleans_temp_and_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Injected os.replace OSError returns LOCKFILE_SWAP_FAILED with zero stray temps."""
    blobs = {"pack-one": b"pack-one-v1-bytes"}
    lockfile = _make_lockfile(blobs)
    active_lockfile = tmp_path / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"untouched-on-swap-fail"}'
    active_lockfile.write_bytes(sentinel_bytes)

    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    (blob_dir / "pack-one.pack").write_bytes(blobs["pack-one"])

    snapshot = capture_rollback_snapshot(lockfile, snapshot_id="snap-swap-fail")
    snapshot_path = persist_rollback_snapshot(
        snapshot,
        tmp_path / "snapshots" / "pre_upgrade.rollback.json",
    )

    def _fail_replace(_src: Any, _dst: Any) -> None:
        msg = "simulated disk full during atomic swap"
        raise OSError(msg)

    monkeypatch.setattr(os, "replace", _fail_replace)

    receipt = recover_interrupted_upgrade(snapshot_path, active_lockfile, blob_dir)
    assert receipt.rolled_back is False
    assert receipt.error_code == LOCKFILE_SWAP_FAILED
    assert active_lockfile.read_bytes() == sentinel_bytes
    assert list(tmp_path.glob(".rollback-lock-*.tmp")) == []


def test_cleanup_preserves_stray_temps_on_rejected_snapshot(tmp_path: Path) -> None:
    """Tampered snapshot must fail closed without touching lockfile or deleting temps."""
    blobs = {"pack-one": b"pack-one-bytes"}
    lockfile = _make_lockfile(blobs)
    snapshot = capture_rollback_snapshot(lockfile, snapshot_id="snap-tampered")

    active_lockfile = tmp_path / "depot.lock.json"
    sentinel = b'{"sentinel":"untouched"}'
    active_lockfile.write_bytes(sentinel)

    stray = tmp_path / ".upgrade-lock-crash.tmp"
    stray.write_bytes(b"partial")

    tampered = snapshot.to_dict()
    tampered["snapshot_digest"] = "a" * 96

    receipt = recover_interrupted_upgrade(tampered, active_lockfile, blobs)
    assert receipt.rolled_back is False
    assert receipt.error_code == SNAPSHOT_DIGEST_MISMATCH
    assert active_lockfile.read_bytes() == sentinel
    assert stray.is_file() is True

    removed = cleanup_stray_rollback_temp_files(tmp_path)
    assert removed == (".upgrade-lock-crash.tmp",)
    assert stray.exists() is False


def test_structural_invariants_zero_fractalpus_and_no_invented_caps() -> None:
    """Assert do_router <= 250 LOC, zero fractalpus imports, and zero INVENTED_CAPs."""
    repo_root = Path(__file__).resolve().parents[1]
    src_root = repo_root / "src" / "smartscript_depot"
    do_router = src_root / "meta" / "do_router.py"

    router_loc = len(do_router.read_text(encoding="utf-8").splitlines())
    assert 0 < router_loc <= DO_ROUTER_MAX_LOC

    invented_cap_pattern = re.compile(
        r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_WORKERS|MAX_TABS|clamp_[a-z0-9_]*_concurrency)\b"
    )
    fractalpus_import_pattern = re.compile(
        r"^\s*(?:import|from)\s+fractalpus\b",
        re.MULTILINE,
    )

    for py_file in sorted(src_root.rglob("*.py")):
        content = py_file.read_text(encoding="utf-8")
        assert fractalpus_import_pattern.search(content) is None, (
            f"Forbidden fractalpus import in {py_file.name}"
        )
        tree = ast.parse(content, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assert invented_cap_pattern.fullmatch(node.name) is None, (
                    f"Forbidden INVENTED_CAP symbol {node.name!r} in {py_file.name}"
                )
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                assert invented_cap_pattern.fullmatch(node.id) is None, (
                    f"Forbidden INVENTED_CAP assignment {node.id!r} in {py_file.name}"
                )
