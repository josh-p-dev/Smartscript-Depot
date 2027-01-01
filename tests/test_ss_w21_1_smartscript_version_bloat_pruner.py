"""Tests for SS-W21-1 deterministic SmartScripts version-bloat pruning & retention verifier."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from smartscript_depot.feed import airgap_mirror_bundle as _airgap_mirror_bundle  # noqa: F401
from smartscript_depot.mirror.mirror_gc_compactor import (
    VERSION_BLOAT_PRUNE_SCHEMA_VERSION as REEXPORTED_SCHEMA_VERSION,
)
from smartscript_depot.mirror.mirror_gc_compactor import (
    VersionRetentionPolicy as ReexportedPolicy,
)
from smartscript_depot.mirror.mirror_gc_compactor import (
    plan_version_bloat_prune as reexported_plan,
)
from smartscript_depot.mirror.mirror_gc_compactor import (
    prune_and_verify_version_bloat as reexported_prune,
)
from smartscript_depot.mirror.smartscript_version_bloat_pruner import (
    VERSION_BLOAT_PRUNE_SCHEMA_VERSION,
    VersionRetentionPolicy,
    plan_version_bloat_prune,
    prune_and_verify_version_bloat,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"
DO_ROUTER_PATH = SRC_ROOT / "meta" / "do_router.py"


def _write_pack_version(store_root: Path, pack_id: str, version: str, size_bytes: int, mtime: float) -> Path:
    version_dir = store_root / pack_id / version
    version_dir.mkdir(parents=True, exist_ok=True)
    payload_file = version_dir / "bundle.bin"
    payload_file.write_bytes(b"x" * size_bytes)
    os.utime(payload_file, (mtime, mtime))
    os.utime(version_dir, (mtime, mtime))
    return version_dir


def test_reexports_from_mirror_gc_compactor() -> None:
    assert REEXPORTED_SCHEMA_VERSION == VERSION_BLOAT_PRUNE_SCHEMA_VERSION
    assert ReexportedPolicy is VersionRetentionPolicy
    assert reexported_plan is plan_version_bloat_prune
    assert reexported_prune is prune_and_verify_version_bloat


def test_prune_reclaims_unpinned_superseded_versions_and_preserves_pins_and_latest(tmp_path: Path) -> None:
    store = tmp_path / "pack_store"
    # Make pinned 1.0.0 oldest by mtime, and 1.1.0 newest by mtime to verify mtime is never used.
    _write_pack_version(store, "alpha", "1.0.0", 100, mtime=1000.0)
    _write_pack_version(store, "alpha", "1.1.0", 200, mtime=9000.0)
    _write_pack_version(store, "alpha", "1.2.0", 150, mtime=2000.0)
    _write_pack_version(store, "alpha", "1.3.0", 150, mtime=3000.0)

    lockfile = tmp_path / "lock.json"
    lockfile.write_text(
        json.dumps({"pinned_versions": {"alpha": ["1.0.0"]}}),
        encoding="utf-8",
    )

    policy = VersionRetentionPolicy(
        keep_latest_per_pack=2,
        bloat_threshold_bytes=450,
    )
    receipt_path = tmp_path / "receipt.json"
    receipt = prune_and_verify_version_bloat(
        store,
        policy,
        lockfiles=[lockfile],
        dry_run=False,
        receipt_path=receipt_path,
        completed_utc="2027-01-01T00:00:00+00:00",
    )

    assert receipt.ok is True
    assert receipt.aborted is False
    assert receipt.dry_run is False
    assert receipt.pruned_count == 1
    assert receipt.retained_count == 3
    assert receipt.pruned_versions == {"alpha": ("1.1.0",)}
    assert receipt.retained_versions == {"alpha": ("1.0.0", "1.2.0", "1.3.0")}
    assert receipt.reclaimed_bytes == 200
    assert receipt.post_prune_total_bytes == 400
    assert receipt.within_bloat_threshold is True
    assert receipt.missing_pinned_versions == {}
    assert re.fullmatch(r"[0-9a-f]{96}", receipt.sha384_digest)
    assert receipt_path.is_file()

    assert (store / "alpha" / "1.0.0").is_dir()
    assert not (store / "alpha" / "1.1.0").exists()
    assert (store / "alpha" / "1.2.0").is_dir()
    assert (store / "alpha" / "1.3.0").is_dir()


def test_dry_run_leaves_disk_untouched(tmp_path: Path) -> None:
    store = tmp_path / "pack_store"
    _write_pack_version(store, "beta", "0.1.0", 100, mtime=1000.0)
    _write_pack_version(store, "beta", "0.2.0", 100, mtime=2000.0)
    _write_pack_version(store, "beta", "0.3.0", 100, mtime=3000.0)

    policy = VersionRetentionPolicy(keep_latest_per_pack=1, bloat_threshold_bytes=150)
    plan = plan_version_bloat_prune(store, policy, dry_run=True)
    assert plan.valid is True
    assert plan.pruned_candidates == {"beta": ("0.2.0", "0.1.0")}
    assert plan.reclaimable_bytes == 200
    assert plan.post_prune_total_bytes == 100
    assert plan.within_bloat_threshold is True

    receipt = prune_and_verify_version_bloat(store, policy, dry_run=True)
    assert receipt.ok is True
    assert receipt.dry_run is True
    assert receipt.pruned_count == 0
    assert receipt.reclaimed_bytes == 0
    assert (store / "beta" / "0.1.0").is_dir()
    assert (store / "beta" / "0.2.0").is_dir()
    assert (store / "beta" / "0.3.0").is_dir()


def test_missing_pinned_version_fails_closed(tmp_path: Path) -> None:
    store = tmp_path / "pack_store"
    _write_pack_version(store, "gamma", "1.0.0", 100, mtime=1000.0)
    _write_pack_version(store, "gamma", "2.0.0", 100, mtime=2000.0)

    policy = VersionRetentionPolicy(
        keep_latest_per_pack=1,
        pinned_versions={"gamma": ["0.9.0"]},
        bloat_threshold_bytes=500,
    )
    receipt = prune_and_verify_version_bloat(store, policy, dry_run=False)

    assert receipt.ok is False
    assert receipt.aborted is True
    assert receipt.pruned_count == 0
    assert receipt.reclaimed_bytes == 0
    assert receipt.missing_pinned_versions == {"gamma": ("0.9.0",)}
    assert (store / "gamma" / "1.0.0").is_dir()
    assert (store / "gamma" / "2.0.0").is_dir()


def test_post_prune_exceeding_bloat_threshold_fails_closed(tmp_path: Path) -> None:
    store = tmp_path / "pack_store"
    _write_pack_version(store, "delta", "1.0.0", 300, mtime=1000.0)
    _write_pack_version(store, "delta", "2.0.0", 300, mtime=2000.0)
    _write_pack_version(store, "delta", "3.0.0", 300, mtime=3000.0)

    policy = VersionRetentionPolicy(
        keep_latest_per_pack=2,
        bloat_threshold_bytes=500,
    )
    receipt = prune_and_verify_version_bloat(store, policy, dry_run=False)

    assert receipt.ok is False
    assert receipt.aborted is True
    assert receipt.within_bloat_threshold is False
    assert receipt.post_prune_total_bytes == 600
    assert receipt.pruned_count == 1
    assert receipt.reclaimed_bytes == 300
    assert not (store / "delta" / "1.0.0").exists()
    assert (store / "delta" / "2.0.0").is_dir()
    assert (store / "delta" / "3.0.0").is_dir()


def test_hard_repo_invariants() -> None:
    do_router_lines = DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines()
    assert len(do_router_lines) <= 250

    for py_file in SRC_ROOT.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "import fractalpus" not in text, f"Forbidden import in {py_file}"
        assert "from fractalpus" not in text, f"Forbidden import in {py_file}"
