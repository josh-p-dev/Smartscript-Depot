"""Tests for SS-W26-3 real on-disk multi-org compatibility matrix crucible."""

from __future__ import annotations

import ast
import hashlib
import json
import tracemalloc
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.disk_compat_matrix_crucible import (
    DO_ROUTER_MAX_LOC,
    VERIFICATION_TIER,
    DiskCompatMatrixCrucibleReceipt,
    run_disk_compat_matrix_crucible,
)
from smartscript_depot.registry.compat_matrix_verifier import (
    verify_compatibility_matrix_from_disk,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"
_SHA384_HEX_LEN = 96


def _write_sealed_manifest(path: Path, payload: dict[str, object]) -> None:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed = dict(payload)
    sealed["sha384"] = hashlib.sha384(canonical).hexdigest()
    path.write_text(json.dumps(sealed, sort_keys=True, separators=(",", ":")), encoding="utf-8")


def test_disk_compat_matrix_crucible_passes_live_disk_verification() -> None:
    was_tracing = tracemalloc.is_tracing()
    receipt = run_disk_compat_matrix_crucible(
        orgs=6,
        packs_per_org=8,
        worker_threads=3,
    )
    assert isinstance(receipt, DiskCompatMatrixCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_crucible"
    assert receipt.orgs_written == 6
    assert receipt.packs_verified == 48
    assert receipt.advisories_written == 6
    assert receipt.runtimes_verified == ("3.11", "3.12", "3.13")
    assert receipt.compatible_runtimes == ("3.11", "3.12", "3.13")
    assert len(receipt.manifest_digest_sha384) == _SHA384_HEX_LEN
    assert 0 < receipt.peak_memory_bytes <= receipt.memory_bound_bytes
    assert receipt.python_floor_conflict_rejected is True
    assert receipt.unsatisfiable_range_rejected is True
    assert receipt.tampered_manifest_rejected is True
    assert 0 < receipt.do_router_loc <= DO_ROUTER_MAX_LOC
    assert receipt.worker_threads == 3
    assert receipt.failure_reason is None
    assert tracemalloc.is_tracing() is was_tracing

    serialized = receipt.to_dict()
    assert serialized["passed"] is True
    assert serialized["verification_tier"] == "live_verified_disk_crucible"
    assert serialized["compatible_runtimes"] == ["3.11", "3.12", "3.13"]


def test_verify_from_disk_rejects_conflicting_python_floor(tmp_path: Path) -> None:
    manifest = tmp_path / "org_floor.compat.json"
    _write_sealed_manifest(
        manifest,
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "org_floor",
            "packs": [
                {
                    "org": "org_floor",
                    "name": "legacy_pack",
                    "version": "1.0.0",
                    "requires_python": ">=3.9",
                    "dependencies": {},
                }
            ],
        },
    )
    report = verify_compatibility_matrix_from_disk(
        manifest,
        target_runtimes=((3, 9), (3, 11), (3, 12), (3, 13)),
        min_python_floor=(3, 11),
    )
    assert report.compatible is False
    assert any(issue.kind == "python_version_floor" for issue in report.issues)


def test_verify_from_disk_rejects_unsatisfiable_range(tmp_path: Path) -> None:
    _write_sealed_manifest(
        tmp_path / "a.compat.json",
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "core",
            "packs": [
                {
                    "org": "core",
                    "name": "base",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {},
                }
            ],
        },
    )
    _write_sealed_manifest(
        tmp_path / "b.compat.json",
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "app",
            "packs": [
                {
                    "org": "app",
                    "name": "left",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {"core/base": ">=2.0.0"},
                },
                {
                    "org": "app",
                    "name": "right",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {"core/base": "<1.5.0"},
                },
            ],
        },
    )
    report = verify_compatibility_matrix_from_disk(tmp_path)
    assert report.compatible is False
    assert any(issue.kind == "cross_org_version_conflict" for issue in report.issues)


def test_verify_from_disk_rejects_tampered_digest(tmp_path: Path) -> None:
    manifest = tmp_path / "tampered.compat.json"
    _write_sealed_manifest(
        manifest,
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "org_ok",
            "packs": [
                {
                    "org": "org_ok",
                    "name": "pack_a",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {},
                }
            ],
        },
    )
    manifest.write_bytes(manifest.read_bytes().replace(b'"1.0.0"', b'"1.0.1"', 1))
    with pytest.raises(ValueError, match="SHA-384"):
        verify_compatibility_matrix_from_disk(manifest, verify_digest=True)


def test_crucible_fails_closed_when_memory_bound_exceeded() -> None:
    receipt = run_disk_compat_matrix_crucible(
        orgs=4,
        packs_per_org=6,
        worker_threads=2,
        memory_bound_bytes=1,
    )
    assert receipt.passed is False
    assert receipt.failure_reason is not None
    assert "peak_memory_bytes" in receipt.failure_reason


def test_do_router_loc_and_zero_fractalpus_imports_in_src() -> None:
    router_path = _SRC_ROOT / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert 0 < loc <= 250

    for py_file in _SRC_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus"), (
                        f"Forbidden fractalpus import in {py_file}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith("fractalpus"), (
                    f"Forbidden fractalpus import in {py_file}: {node.module}"
                )
