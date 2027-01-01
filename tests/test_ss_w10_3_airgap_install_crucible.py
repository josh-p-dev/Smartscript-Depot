"""Tests for SS-W10-3 (#195): End-to-End Air-Gap Enterprise Mirror-to-Install Crucible."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from smartscript_depot.benchmarks.airgap_install_crucible import (
    AirgapCrucibleReceipt,
    build_signed_airgap_bundle,
    run_airgap_install_crucible,
)
from smartscript_depot.verification.lifecycle_crucible import (
    AirgapCrucibleReceipt as ReexportedReceipt,
)
from smartscript_depot.verification.lifecycle_crucible import (
    run_airgap_install_crucible as reexported_runner,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def test_airgap_crucible_passes_end_to_end(tmp_path: Path) -> None:
    """Valid signed mirror bundle installs deterministically with matching SHA-384."""
    bundle_dir = tmp_path / "bundle"
    target_dir = tmp_path / "installed"
    build_signed_airgap_bundle(bundle_dir, threshold_m=2)

    receipt = run_airgap_install_crucible(bundle_dir, target_dir, repo_root=_repo_root())
    assert isinstance(receipt, AirgapCrucibleReceipt)
    assert ReexportedReceipt is AirgapCrucibleReceipt
    assert reexported_runner is run_airgap_install_crucible
    assert receipt.passed is True
    assert receipt.quorum_met is True
    assert receipt.policy_decision == "ALLOW"
    assert receipt.error_code is None
    assert len(receipt.stages) == 4
    assert all(stage.ok for stage in receipt.stages)
    assert receipt.do_router_loc <= 250
    assert receipt.timestamp_utc

    installed_files = sorted(target_dir.iterdir())
    assert len(installed_files) == 1
    actual_sha384 = hashlib.sha384(installed_files[0].read_bytes()).hexdigest()
    assert receipt.installed_pack_hashes["enterprise/offline-verifier"] == actual_sha384

    serialized = receipt.to_dict()
    assert serialized["passed"] is True
    assert serialized["policy_decision"] == "ALLOW"


def test_airgap_crucible_fails_closed_on_tampered_blob(tmp_path: Path) -> None:
    """1-byte flip in a pack blob fails closed and leaves target_dir empty."""
    bundle_dir = tmp_path / "bundle"
    target_dir = tmp_path / "installed"
    build_signed_airgap_bundle(bundle_dir)

    pack_file = next((bundle_dir / "packs").iterdir())
    raw = bytearray(pack_file.read_bytes())
    raw[-1] ^= 0x01
    pack_file.write_bytes(bytes(raw))

    receipt = run_airgap_install_crucible(bundle_dir, target_dir, repo_root=_repo_root())
    assert receipt.passed is False
    assert receipt.error_code == "DIGEST_MISMATCH"
    assert not target_dir.exists() or list(target_dir.iterdir()) == []


def test_airgap_crucible_fails_closed_on_policy_denial(tmp_path: Path) -> None:
    """Pack requesting denied capability fails closed and leaves target_dir empty."""
    bundle_dir = tmp_path / "bundle"
    target_dir = tmp_path / "installed"
    build_signed_airgap_bundle(
        bundle_dir,
        packs=[
            {
                "schema_version": "smartscript.v2",
                "id": "enterprise/blocked-shell",
                "version": "1.0.0",
                "trust_tier": "community",
                "abilities": ["verify", "shell"],
                "steps": [{"id": "s0", "kind": "noop"}],
            }
        ],
    )

    receipt = run_airgap_install_crucible(bundle_dir, target_dir, repo_root=_repo_root())
    assert receipt.passed is False
    assert receipt.policy_decision == "DENY"
    assert receipt.error_code == "POLICY_DENIED"
    assert not target_dir.exists() or list(target_dir.iterdir()) == []


def test_airgap_crucible_fails_closed_on_revoked_key(tmp_path: Path) -> None:
    """Revoked signer key fails closed and leaves target_dir empty."""
    bundle_dir = tmp_path / "bundle"
    target_dir = tmp_path / "installed"
    build_signed_airgap_bundle(
        bundle_dir,
        signer_ids=("signer-alpha", "signer-beta"),
        threshold_m=1,
        revoked_key_ids=("signer-alpha",),
    )

    receipt = run_airgap_install_crucible(bundle_dir, target_dir, repo_root=_repo_root())
    assert receipt.passed is False
    assert receipt.error_code is not None
    assert not target_dir.exists() or list(target_dir.iterdir()) == []


def test_airgap_crucible_fails_closed_on_quorum_shortfall(tmp_path: Path) -> None:
    """Insufficient valid signers for threshold_m fails closed."""
    bundle_dir = tmp_path / "bundle"
    target_dir = tmp_path / "installed"
    build_signed_airgap_bundle(
        bundle_dir,
        signer_ids=("signer-alpha",),
        threshold_m=1,
    )
    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["threshold_m"] = 2
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    receipt = run_airgap_install_crucible(bundle_dir, target_dir, repo_root=_repo_root())
    assert receipt.passed is False
    assert receipt.quorum_met is False
    assert not target_dir.exists() or list(target_dir.iterdir()) == []


def test_repo_invariants_do_router_and_zero_fractalpus_imports() -> None:
    """Assert do_router.py <= 250 LOC and zero fractalpus imports in src/smartscript_depot."""
    root = _repo_root()
    router_path = root / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert loc <= 250

    src_dir = root / "src" / "smartscript_depot"
    hits = [
        str(p)
        for p in src_dir.rglob("*.py")
        if "import fractalpus" in p.read_text(encoding="utf-8")
        or "from fractalpus" in p.read_text(encoding="utf-8")
    ]
    assert hits == []
