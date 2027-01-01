"""Behavioral and adversarial tests for offline mirror integrity healing (Issue #229)."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.feed.index_manifest import (
    build_airgap_merkle_manifest,
    verify_airgap_mirror_directory,
)
from smartscript_depot.mirror.airgap_merkle_verifier import (
    AirgapVerifyAndHealResult,
    verify_and_heal_airgap_mirror_directory,
)
from smartscript_depot.mirror.mirror_integrity_healer import (
    MirrorBlobHealthEntry,
    MirrorHealReceipt,
    heal_offline_mirror_integrity,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_SLH_DSA_ALG = "slh-dsa-shake-256f"
_MAX_ROUTER_LOC = 250


@pytest.fixture(scope="module")
def slh_keypair() -> tuple[bytes, bytes]:
    """Generate one SLH-DSA keypair per module to keep test execution fast."""
    return generate_keypair()


def _sha384_bytes(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _write_pack(
    root: Path,
    rel_posix: str,
    pack_id: str,
    payload: dict[str, Any] | None = None,
) -> Path:
    target = root / rel_posix
    target.parent.mkdir(parents=True, exist_ok=True)
    body: dict[str, Any] = {
        "id": pack_id,
        "version": "1.0.0",
        "schema_version": "smartscript.v1",
        "abilities": ["alpha", "beta"],
    }
    if payload:
        body.update(payload)
    target.write_text(json.dumps(body, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return target


def _populate_mirror(root: Path, count: int = 3) -> list[str]:
    paths: list[str] = []
    for idx in range(count):
        rel = f"packs/pack_{idx:02d}.smartscript.json"
        _write_pack(root, rel, f"pack-{idx:02d}", {"seq": idx})
        paths.append(rel)
    return paths


def _expected_map_from_dir(root: Path, rel_paths: list[str]) -> dict[str, str]:
    return {rel: _sha384_bytes((root / rel).read_bytes()) for rel in sorted(rel_paths)}


def _flip_first_byte(path: Path) -> bytes:
    raw = bytearray(path.read_bytes())
    raw[0] = raw[0] ^ 0x01
    corrupted = bytes(raw)
    path.write_bytes(corrupted)
    return corrupted


def test_healthy_mirror_receipt_and_to_dict(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    rel_paths = _populate_mirror(mirror, count=3)
    _, private_key = slh_keypair
    manifest = build_airgap_merkle_manifest(mirror, pqc_alg=_SLH_DSA_ALG, secret_key=private_key)

    receipt = heal_offline_mirror_integrity(mirror, manifest)
    assert isinstance(receipt, MirrorHealReceipt)
    assert receipt.healthy is True
    assert receipt.scanned_count == len(rel_paths)
    assert receipt.healthy_count == len(rel_paths)
    assert receipt.corrupt_detected_count == 0
    assert receipt.missing_detected_count == 0
    assert receipt.healed_count == 0
    assert receipt.unhealed_count == 0
    assert receipt.quarantined_paths == ()
    assert receipt.unhealed_paths == ()
    assert receipt.rejected_paths == ()
    assert receipt.errors == ()
    assert all(isinstance(entry, MirrorBlobHealthEntry) for entry in receipt.entries)
    assert all(entry.status == "healthy" for entry in receipt.entries)

    payload = receipt.to_dict()
    round_trip = json.loads(json.dumps(payload))
    assert round_trip["healthy"] is True
    assert round_trip["scanned_count"] == len(rel_paths)
    assert round_trip["healed_count"] == 0
    assert round_trip["quarantined_paths"] == []
    assert round_trip["unhealed_paths"] == []
    assert round_trip["rejected_paths"] == []
    assert round_trip["errors"] == []
    assert len(round_trip["entries"]) == len(rel_paths)


def test_one_byte_corruption_healed_and_quarantined(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    _populate_mirror(mirror, count=3)
    shutil.copytree(mirror, replica)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(mirror, pqc_alg=_SLH_DSA_ALG, secret_key=private_key)
    victim_rel = "packs/pack_01.smartscript.json"
    victim = mirror / victim_rel
    expected_bytes = victim.read_bytes()
    expected_sha = _sha384_bytes(expected_bytes)
    corrupt_bytes = _flip_first_byte(victim)

    receipt = heal_offline_mirror_integrity(mirror, manifest, replica_dirs=[replica])
    assert receipt.corrupt_detected_count == 1
    assert receipt.missing_detected_count == 0
    assert receipt.healed_count == 1
    assert receipt.unhealed_count == 0
    assert receipt.healthy is True
    assert len(receipt.quarantined_paths) == 1

    quarantine_file = Path(receipt.quarantined_paths[0])
    assert quarantine_file.is_file()
    assert quarantine_file.read_bytes() == corrupt_bytes
    assert not quarantine_file.resolve().is_relative_to(mirror.resolve())

    assert victim.read_bytes() == expected_bytes
    assert _sha384_bytes(victim.read_bytes()) == expected_sha

    verify_receipt = verify_airgap_mirror_directory(mirror, manifest, public_key=public_key)
    assert verify_receipt.ok is True
    assert verify_receipt.merkle_valid is True
    assert verify_receipt.pqc_valid is True


def test_missing_blob_healed_from_clean_replica(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    rel_paths = _populate_mirror(mirror, count=3)
    shutil.copytree(mirror, replica)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_02.smartscript.json"
    victim = mirror / victim_rel
    original_bytes = victim.read_bytes()
    victim.unlink()

    receipt = heal_offline_mirror_integrity(mirror, expected, replica_dirs=[replica])
    assert receipt.missing_detected_count == 1
    assert receipt.corrupt_detected_count == 0
    assert receipt.healed_count == 1
    assert receipt.unhealed_count == 0
    assert receipt.healthy is True
    assert victim.is_file()
    assert victim.read_bytes() == original_bytes
    assert _sha384_bytes(victim.read_bytes()) == expected[victim_rel]


def test_corrupt_replica_fails_closed(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    rel_paths = _populate_mirror(mirror, count=2)
    shutil.copytree(mirror, replica)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_00.smartscript.json"
    mirror_corrupt = _flip_first_byte(mirror / victim_rel)
    replica_file = replica / victim_rel
    replica_corrupt = mirror_corrupt + b"\xff"
    replica_file.write_bytes(replica_corrupt)

    receipt = heal_offline_mirror_integrity(mirror, expected, replica_dirs=[replica])
    assert receipt.healthy is False
    assert receipt.corrupt_detected_count == 1
    assert receipt.healed_count == 0
    assert receipt.unhealed_count == 1
    assert victim_rel in receipt.unhealed_paths
    assert (mirror / victim_rel).read_bytes() == mirror_corrupt
    assert (mirror / victim_rel).read_bytes() != replica_corrupt
    assert len(receipt.quarantined_paths) == 1
    assert Path(receipt.quarantined_paths[0]).read_bytes() == mirror_corrupt


def test_missing_replica_fails_closed(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    rel_paths = _populate_mirror(mirror, count=2)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_01.smartscript.json"
    corrupt_bytes = _flip_first_byte(mirror / victim_rel)

    receipt = heal_offline_mirror_integrity(mirror, expected)
    assert receipt.healthy is False
    assert receipt.corrupt_detected_count == 1
    assert receipt.healed_count == 0
    assert receipt.unhealed_count == 1
    assert victim_rel in receipt.unhealed_paths
    assert len(receipt.quarantined_paths) == 1
    assert Path(receipt.quarantined_paths[0]).read_bytes() == corrupt_bytes
    assert len(receipt.errors) >= 1


def test_multi_replica_fallback_uses_second_clean_replica(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    bad_replica = tmp_path / "replica_bad"
    good_replica = tmp_path / "replica_good"
    rel_paths = _populate_mirror(mirror, count=2)
    shutil.copytree(mirror, bad_replica)
    shutil.copytree(mirror, good_replica)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_00.smartscript.json"
    _flip_first_byte(mirror / victim_rel)
    _flip_first_byte(bad_replica / victim_rel)

    receipt = heal_offline_mirror_integrity(
        mirror,
        expected,
        replica_dirs=[bad_replica, good_replica],
    )
    assert receipt.healthy is True
    assert receipt.healed_count == 1
    assert receipt.unhealed_count == 0
    healed_entries = [entry for entry in receipt.entries if entry.path == victim_rel]
    assert len(healed_entries) == 1
    assert healed_entries[0].status == "healed"
    assert healed_entries[0].repaired_from is not None
    repaired_from = Path(healed_entries[0].repaired_from).resolve()
    assert repaired_from == (good_replica / victim_rel).resolve()


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.bin",
        "/" + "etc/passwd",
        chr(67) + ":" + "/evil.bin",
        "sub" + "\\" + "evil.bin",
        "a" + "\x00" + "b",
    ],
)
def test_path_traversal_attacks_fail_closed(tmp_path: Path, bad_path: str) -> None:
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    outside = tmp_path / "escape.bin"
    sentinel = b"do-not-touch"
    outside.write_bytes(sentinel)

    fake_sha = _sha384_bytes(b"payload")
    receipt = heal_offline_mirror_integrity(mirror, {bad_path: fake_sha})
    assert receipt.healthy is False
    assert bad_path in receipt.rejected_paths
    assert len(receipt.errors) >= 1
    assert outside.read_bytes() == sentinel
    assert list(mirror.iterdir()) == []


@pytest.mark.parametrize("bad_digest", ["", "not-hex", "a" * 64, "g" * 96])
def test_invalid_expected_sha384_fails_closed(tmp_path: Path, bad_digest: str) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, count=1)

    receipt = heal_offline_mirror_integrity(
        mirror,
        {"packs/pack_00.smartscript.json": bad_digest},
    )
    assert receipt.healthy is False
    assert len(receipt.errors) >= 1


def test_symlink_escape_in_mirror_and_replica_fails_closed(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    mirror.mkdir()
    replica.mkdir()

    outside = tmp_path / "secret.bin"
    outside_bytes = b"outside-secret-payload"
    outside.write_bytes(outside_bytes)
    expected_sha = _sha384_bytes(outside_bytes)

    mirror_link = mirror / "escape.bin"
    replica_link = replica / "escape.bin"
    try:
        mirror_link.symlink_to(outside)
        replica_link.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this host")

    mirror_receipt = heal_offline_mirror_integrity(mirror, {"escape.bin": expected_sha})
    assert mirror_receipt.healthy is False
    assert len(mirror_receipt.rejected_paths) >= 1

    mirror_link.unlink()
    replica_receipt = heal_offline_mirror_integrity(
        mirror,
        {"escape.bin": expected_sha},
        replica_dirs=[replica],
    )
    assert replica_receipt.healthy is False
    assert replica_receipt.healed_count == 0
    assert replica_receipt.unhealed_count == 1
    assert not (mirror / "escape.bin").exists()


def test_dry_run_detects_corruption_without_mutating_disk(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    quarantine = tmp_path / "quarantine"
    rel_paths = _populate_mirror(mirror, count=2)
    shutil.copytree(mirror, replica)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_00.smartscript.json"
    corrupt_bytes = _flip_first_byte(mirror / victim_rel)

    receipt = heal_offline_mirror_integrity(
        mirror,
        expected,
        replica_dirs=[replica],
        quarantine_dir=quarantine,
        dry_run=True,
    )
    assert receipt.healthy is False
    assert receipt.corrupt_detected_count == 1
    assert receipt.healed_count == 0
    assert receipt.quarantined_paths == ()
    assert (mirror / victim_rel).read_bytes() == corrupt_bytes
    assert not quarantine.exists()


def test_direct_mapping_matches_merkle_manifest_input(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror_a = tmp_path / "mirror_a"
    mirror_b = tmp_path / "mirror_b"
    replica = tmp_path / "replica"
    rel_paths = _populate_mirror(mirror_a, count=2)
    shutil.copytree(mirror_a, mirror_b)
    shutil.copytree(mirror_a, replica)
    _, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror_a,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )
    direct_map = _expected_map_from_dir(mirror_b, rel_paths)

    _flip_first_byte(mirror_a / "packs/pack_00.smartscript.json")
    _flip_first_byte(mirror_b / "packs/pack_00.smartscript.json")

    rec_manifest = heal_offline_mirror_integrity(mirror_a, manifest, replica_dirs=[replica])
    rec_map = heal_offline_mirror_integrity(mirror_b, direct_map, replica_dirs=[replica])

    assert rec_manifest.healthy is True
    assert rec_map.healthy is True
    assert rec_manifest.scanned_count == rec_map.scanned_count
    assert rec_manifest.healthy_count == rec_map.healthy_count
    assert rec_manifest.corrupt_detected_count == rec_map.corrupt_detected_count
    assert rec_manifest.missing_detected_count == rec_map.missing_detected_count
    assert rec_manifest.healed_count == rec_map.healed_count
    assert rec_manifest.unhealed_count == rec_map.unhealed_count
    assert [e.status for e in rec_manifest.entries] == [e.status for e in rec_map.entries]


def test_verify_and_heal_airgap_mirror_directory_slh_dsa(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    backup = tmp_path / "backup"
    _populate_mirror(mirror, count=3)
    shutil.copytree(mirror, backup)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(mirror, pqc_alg=_SLH_DSA_ALG, secret_key=private_key)

    healthy_res = verify_and_heal_airgap_mirror_directory(
        mirror,
        manifest,
        replica_dirs=[backup],
        public_key=public_key,
    )
    assert isinstance(healthy_res, AirgapVerifyAndHealResult)
    assert healthy_res.healed is False
    assert healthy_res.heal_receipt is None
    assert healthy_res.verification.ok is True
    assert healthy_res.verification.merkle_valid is True
    assert healthy_res.verification.pqc_valid is True

    _flip_first_byte(mirror / "packs/pack_01.smartscript.json")

    healed_res = verify_and_heal_airgap_mirror_directory(
        mirror,
        manifest,
        replica_dirs=[backup],
        public_key=public_key,
    )
    assert healed_res.healed is True
    assert healed_res.verification.ok is True
    assert healed_res.verification.merkle_valid is True
    assert healed_res.verification.pqc_valid is True
    assert healed_res.heal_receipt is not None
    assert healed_res.heal_receipt.healed_count == 1

    res_dict = json.loads(json.dumps(healed_res.to_dict()))
    assert res_dict["healed"] is True
    assert res_dict["verification"]["ok"] is True
    assert res_dict["heal_receipt"]["healed_count"] == 1


def test_quarantine_collision_preserves_both_corrupt_samples(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    replica = tmp_path / "replica"
    quarantine = tmp_path / "quarantine"
    rel_paths = _populate_mirror(mirror, count=1)
    shutil.copytree(mirror, replica)
    expected = _expected_map_from_dir(mirror, rel_paths)

    victim_rel = "packs/pack_00.smartscript.json"
    victim = mirror / victim_rel

    first_corrupt = _flip_first_byte(victim)
    first_receipt = heal_offline_mirror_integrity(
        mirror,
        expected,
        replica_dirs=[replica],
        quarantine_dir=quarantine,
    )
    assert first_receipt.healthy is True
    assert len(first_receipt.quarantined_paths) == 1

    second_corrupt = victim.read_bytes()[:-1] + b"Z"
    victim.write_bytes(second_corrupt)
    second_receipt = heal_offline_mirror_integrity(
        mirror,
        expected,
        replica_dirs=[replica],
        quarantine_dir=quarantine,
    )
    assert second_receipt.healthy is True
    assert len(second_receipt.quarantined_paths) == 1

    q1 = Path(first_receipt.quarantined_paths[0])
    q2 = Path(second_receipt.quarantined_paths[0])
    assert q1 != q2
    assert q1.read_bytes() == first_corrupt
    assert q2.read_bytes() == second_corrupt


def test_repo_invariants_router_ceiling_and_zero_fractalpus_imports() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    src_root = repo_root / "src" / "smartscript_depot"
    router_path = src_root / "meta" / "do_router.py"

    assert router_path.is_file()
    router_loc = len(router_path.read_text(encoding="utf-8").splitlines())
    assert router_loc <= _MAX_ROUTER_LOC

    offending: list[str] = []
    for py_file in src_root.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "fractalpus" or alias.name.startswith("fractalpus."):
                        offending.append(f"{py_file.relative_to(repo_root)}:{node.lineno}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == "fractalpus" or node.module.startswith("fractalpus."))
            ):
                offending.append(f"{py_file.relative_to(repo_root)}:{node.lineno}")

    assert offending == []
