"""Adversarial test suite for offline SHA-384 delta patcher (Issue #187)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.feed.index_manifest import (
    apply_manifest_offline_delta_patch,
    build_depot_index_manifest,
    build_manifest_offline_delta_patch,
    verify_depot_index_manifest,
)
from smartscript_depot.mirror.offline_delta_patcher import (
    DELTA_MANIFEST_NAME,
    OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
    DeltaApplyReceipt,
    DeltaBaseMismatchError,
    DeltaBuildReceipt,
    DeltaIntegrityError,
    DeltaPatchError,
    DeltaPathSecurityError,
    DeltaTargetMismatchError,
    apply_offline_delta_patch,
    build_offline_delta_patch,
    compute_mirror_root_sha384,
)

_FIXED_CREATED_UTC = "2027-01-01T00:00:00Z"
_FIXED_APPLIED_UTC = "2027-01-01T01:00:00Z"
_BACKSLASH = chr(92)


def _sha384_bytes(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _sha384_file(path: Path) -> str:
    return _sha384_bytes(path.read_bytes())


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _make_pack_payload(pack_id: str, index: int, *, revision: int = 1) -> dict[str, Any]:
    # Build varied ~2.4KB+ payloads so 50 packs exceed 100KB total.
    steps = [
        {
            "step": f"s{step_idx:02d}",
            "op": "emit",
            "value": f"pack-{index:03d}-rev-{revision}-step-{step_idx:02d}-payload-"
            + hashlib.sha256(f"{pack_id}:{revision}:{step_idx}".encode()).hexdigest(),
        }
        for step_idx in range(18)
    ]
    return {
        "id": pack_id,
        "version": f"1.{revision}.0",
        "schema_version": "smartscript.v1",
        "trust_tier": "official",
        "updated_utc": _FIXED_CREATED_UTC,
        "abilities": [f"ability_{index % 5}", "delta_test"],
        "steps": steps,
    }


def _write_pack(root: Path, rel_posix: str, payload: dict[str, Any]) -> Path:
    target = root / rel_posix
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_canonical_json_bytes(payload))
    return target


def _create_base_mirror(root: Path, count: int = 50) -> int:
    root.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    for idx in range(count):
        subdir = "core" if idx % 2 == 0 else "ext"
        pack_id = f"pack_{idx:03d}"
        file_path = _write_pack(
            root,
            f"{subdir}/{pack_id}.smartscript.json",
            _make_pack_payload(pack_id, idx, revision=1),
        )
        total_bytes += file_path.stat().st_size
    return total_bytes


def _create_target_mirror(base_dir: Path, target_dir: Path) -> tuple[str, str, str]:
    shutil.copytree(base_dir, target_dir)
    added_rel = "ext/pack_050_added.smartscript.json"
    modified_rel = "core/pack_004.smartscript.json"
    removed_rel = "ext/pack_009.smartscript.json"

    _write_pack(target_dir, added_rel, _make_pack_payload("pack_050_added", 50, revision=1))
    _write_pack(target_dir, modified_rel, _make_pack_payload("pack_004", 4, revision=2))
    (target_dir / removed_rel).unlink()
    return added_rel, modified_rel, removed_rel


def _snapshot_dir(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _rewrite_tar_gz(
    src_patch: Path,
    dst_patch: Path,
    transform: dict[str, bytes],
) -> None:
    with (
        tarfile.open(src_patch, mode="r:gz") as src_tf,
        dst_patch.open("wb") as raw_fh,
        gzip.GzipFile(fileobj=raw_fh, mode="wb", mtime=0, filename="") as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as dst_tf,
    ):
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            assert extracted is not None
            data = transform.get(member.name, extracted.read())
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            dst_tf.addfile(info, io.BytesIO(data))


def _build_synthetic_malicious_patch(
    dst_patch: Path,
    malicious_name: str,
    *,
    member_type: bytes = tarfile.REGTYPE,
    linkname: str = "",
) -> None:
    manifest_core = {
        "schema_version": OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
        "created_utc": _FIXED_CREATED_UTC,
        "base_root_sha384": "0" * 96,
        "target_root_sha384": "0" * 96,
        "entries": [],
        "removed": [],
    }
    manifest = dict(manifest_core)
    manifest["manifest_sha384"] = _sha384_bytes(_canonical_json_bytes(manifest_core))
    manifest_bytes = _canonical_json_bytes(manifest)

    with (
        dst_patch.open("wb") as raw_fh,
        gzip.GzipFile(fileobj=raw_fh, mode="wb", mtime=0, filename="") as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as tf,
    ):
        m_info = tarfile.TarInfo(name=DELTA_MANIFEST_NAME)
        m_info.size = len(manifest_bytes)
        m_info.mtime = 0
        m_info.mode = 0o644
        tf.addfile(m_info, io.BytesIO(manifest_bytes))

        bad_info = tarfile.TarInfo(name=malicious_name)
        bad_info.type = member_type
        bad_info.mtime = 0
        bad_info.mode = 0o644
        if member_type in {tarfile.SYMTYPE, tarfile.LNKTYPE}:
            bad_info.linkname = linkname
            bad_info.size = 0
            tf.addfile(bad_info)
        else:
            payload = b"malicious"
            bad_info.size = len(payload)
            tf.addfile(bad_info, io.BytesIO(payload))


def test_compact_delta_roundtrip_50_packs(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    apply_dir = tmp_path / "apply"
    patch_path = tmp_path / "delta.tar.gz"

    total_base_bytes = _create_base_mirror(base_dir, count=50)
    assert total_base_bytes > 100_000
    _create_target_mirror(base_dir, target_dir)
    shutil.copytree(base_dir, apply_dir)

    receipt = build_offline_delta_patch(
        base_dir,
        target_dir,
        patch_path,
        created_utc=_FIXED_CREATED_UTC,
    )
    assert isinstance(receipt, DeltaBuildReceipt)
    assert issubclass(DeltaBaseMismatchError, DeltaPatchError)
    assert receipt.schema_version == OFFLINE_DELTA_PATCH_SCHEMA_VERSION
    assert receipt.added_count == 1
    assert receipt.modified_count == 1
    assert receipt.removed_count == 1
    assert receipt.blob_count == 2
    assert receipt.patch_size_bytes < total_base_bytes // 5

    expected_target_root = compute_mirror_root_sha384(target_dir)
    apply_receipt = apply_offline_delta_patch(
        apply_dir,
        patch_path,
        applied_utc=_FIXED_APPLIED_UTC,
    )
    assert isinstance(apply_receipt, DeltaApplyReceipt)
    assert apply_receipt.applied is True
    assert apply_receipt.target_root_sha384 == expected_target_root
    assert apply_receipt.added_count == 1
    assert apply_receipt.modified_count == 1
    assert apply_receipt.removed_count == 1
    assert apply_receipt.verified_blob_count == 2
    assert _snapshot_dir(apply_dir) == _snapshot_dir(target_dir)


def test_deterministic_patch_build_identical_sha384(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    patch_a = tmp_path / "delta_a.tar.gz"
    patch_b = tmp_path / "delta_b.tar.gz"

    _create_base_mirror(base_dir, count=12)
    _create_target_mirror(base_dir, target_dir)

    receipt_a = build_offline_delta_patch(
        base_dir,
        target_dir,
        patch_a,
        created_utc=_FIXED_CREATED_UTC,
    )
    receipt_b = build_offline_delta_patch(
        base_dir,
        target_dir,
        patch_b,
        created_utc=_FIXED_CREATED_UTC,
    )
    assert receipt_a.patch_size_bytes == receipt_b.patch_size_bytes
    assert _sha384_file(patch_a) == _sha384_file(patch_b)


def test_wrong_base_root_fails_closed_without_mutation(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    mutated_base = tmp_path / "mutated_base"
    pristine_base = tmp_path / "pristine_base"
    patch_path = tmp_path / "delta.tar.gz"

    _create_base_mirror(base_dir, count=12)
    _create_target_mirror(base_dir, target_dir)
    build_offline_delta_patch(base_dir, target_dir, patch_path, created_utc=_FIXED_CREATED_UTC)

    # Case A: 1 pack in base mirror modified after patch build.
    shutil.copytree(base_dir, mutated_base)
    _write_pack(
        mutated_base,
        "core/pack_000.smartscript.json",
        _make_pack_payload("pack_000", 0, revision=9),
    )
    before_mutated_snap = _snapshot_dir(mutated_base)
    before_mutated_root = compute_mirror_root_sha384(mutated_base)

    with pytest.raises(DeltaBaseMismatchError):
        apply_offline_delta_patch(mutated_base, patch_path)

    assert _snapshot_dir(mutated_base) == before_mutated_snap
    assert compute_mirror_root_sha384(mutated_base) == before_mutated_root

    # Case B: Unmodified mirror, wrong expected_base_root_sha384 argument.
    shutil.copytree(base_dir, pristine_base)
    before_pristine_snap = _snapshot_dir(pristine_base)
    before_pristine_root = compute_mirror_root_sha384(pristine_base)
    wrong_root = "f" * 96 if before_pristine_root != "f" * 96 else "e" * 96

    with pytest.raises(DeltaBaseMismatchError):
        apply_offline_delta_patch(
            pristine_base,
            patch_path,
            expected_base_root_sha384=wrong_root,
        )

    assert _snapshot_dir(pristine_base) == before_pristine_snap
    assert compute_mirror_root_sha384(pristine_base) == before_pristine_root


def test_tampered_blob_one_byte_fails_closed_without_mutation(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    apply_dir = tmp_path / "apply"
    patch_path = tmp_path / "delta.tar.gz"
    tampered_patch = tmp_path / "tampered.tar.gz"

    _create_base_mirror(base_dir, count=12)
    _create_target_mirror(base_dir, target_dir)
    shutil.copytree(base_dir, apply_dir)
    build_offline_delta_patch(base_dir, target_dir, patch_path, created_utc=_FIXED_CREATED_UTC)

    with tarfile.open(patch_path, mode="r:gz") as tf:
        blob_member = next(m for m in tf.getmembers() if m.name.startswith("blobs/"))
        blob_fh = tf.extractfile(blob_member)
        assert blob_fh is not None
        original_blob = bytearray(blob_fh.read())

    original_blob[0] ^= 0x01
    _rewrite_tar_gz(patch_path, tampered_patch, {blob_member.name: bytes(original_blob)})

    before_snap = _snapshot_dir(apply_dir)
    before_root = compute_mirror_root_sha384(apply_dir)

    with pytest.raises(DeltaIntegrityError):
        apply_offline_delta_patch(apply_dir, tampered_patch)

    assert _snapshot_dir(apply_dir) == before_snap
    assert compute_mirror_root_sha384(apply_dir) == before_root


def test_target_root_mismatch_triggers_full_rollback(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    apply_dir = tmp_path / "apply"
    patch_path = tmp_path / "delta.tar.gz"
    corrupted_patch = tmp_path / "corrupted_target_root.tar.gz"

    _create_base_mirror(base_dir, count=12)
    added_rel, modified_rel, removed_rel = _create_target_mirror(base_dir, target_dir)
    shutil.copytree(base_dir, apply_dir)
    build_offline_delta_patch(base_dir, target_dir, patch_path, created_utc=_FIXED_CREATED_UTC)

    with tarfile.open(patch_path, mode="r:gz") as tf:
        m_fh = tf.extractfile(DELTA_MANIFEST_NAME)
        assert m_fh is not None
        manifest = json.loads(m_fh.read().decode("utf-8"))

    bad_target_root = "a" * 96 if manifest["target_root_sha384"] != "a" * 96 else "b" * 96
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_sha384"}
    unsigned["target_root_sha384"] = bad_target_root
    manifest_rebuilt = dict(unsigned)
    manifest_rebuilt["manifest_sha384"] = _sha384_bytes(_canonical_json_bytes(unsigned))

    _rewrite_tar_gz(
        patch_path,
        corrupted_patch,
        {DELTA_MANIFEST_NAME: _canonical_json_bytes(manifest_rebuilt)},
    )

    before_snap = _snapshot_dir(apply_dir)
    before_root = compute_mirror_root_sha384(apply_dir)

    with pytest.raises(DeltaTargetMismatchError):
        apply_offline_delta_patch(apply_dir, corrupted_patch)

    assert compute_mirror_root_sha384(apply_dir) == before_root
    assert _snapshot_dir(apply_dir) == before_snap
    assert (apply_dir / modified_rel).read_bytes() == before_snap[modified_rel]
    assert (apply_dir / removed_rel).read_bytes() == before_snap[removed_rel]
    assert not (apply_dir / added_rel).exists()


@pytest.mark.parametrize(
    ("label", "member_name", "member_type", "linkname"),
    [
        ("parent_traversal", "../escape.json", tarfile.REGTYPE, ""),
        ("absolute_posix", "/etc/passwd", tarfile.REGTYPE, ""),
        (
            "backslash_traversal",
            f"blobs{_BACKSLASH}..{_BACKSLASH}escape.json",
            tarfile.REGTYPE,
            "",
        ),
        ("symlink_under_blobs", f"blobs/{'1' * 96}", tarfile.SYMTYPE, "/etc/passwd"),
        ("hardlink_under_blobs", f"blobs/{'2' * 96}", tarfile.LNKTYPE, DELTA_MANIFEST_NAME),
    ],
)
def test_path_traversal_and_link_attacks_fail_closed(
    tmp_path: Path,
    label: str,
    member_name: str,
    member_type: bytes,
    linkname: str,
) -> None:
    mirror_dir = tmp_path / f"mirror_{label}"
    patch_path = tmp_path / f"evil_{label}.tar.gz"

    _create_base_mirror(mirror_dir, count=4)
    _build_synthetic_malicious_patch(
        patch_path,
        member_name,
        member_type=member_type,
        linkname=linkname,
    )

    before_snap = _snapshot_dir(mirror_dir)
    before_root = compute_mirror_root_sha384(mirror_dir)

    with pytest.raises(DeltaPathSecurityError):
        apply_offline_delta_patch(mirror_dir, patch_path)

    assert _snapshot_dir(mirror_dir) == before_snap
    assert compute_mirror_root_sha384(mirror_dir) == before_root


def test_index_manifest_delta_wrapper_integration(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    apply_dir = tmp_path / "apply"
    patch_path = tmp_path / "manifest_delta.tar.gz"

    _create_base_mirror(base_dir, count=15)
    _create_target_mirror(base_dir, target_dir)
    shutil.copytree(base_dir, apply_dir)

    base_manifest = build_depot_index_manifest(
        base_dir,
        generated_utc=_FIXED_CREATED_UTC,
        include_merkle_root=True,
    )
    target_manifest = build_depot_index_manifest(
        target_dir,
        generated_utc=_FIXED_CREATED_UTC,
        include_merkle_root=True,
    )

    build_receipt = build_manifest_offline_delta_patch(
        base_dir,
        target_dir,
        patch_path,
        created_utc=_FIXED_CREATED_UTC,
    )
    assert build_receipt.base_root_sha384 == base_manifest["merkle_root"]
    assert build_receipt.target_root_sha384 == target_manifest["merkle_root"]

    apply_receipt = apply_manifest_offline_delta_patch(
        apply_dir,
        patch_path,
        base_manifest=base_manifest,
        target_manifest=target_manifest,
        applied_utc=_FIXED_APPLIED_UTC,
    )
    assert apply_receipt.applied is True
    assert apply_receipt.target_root_sha384 == target_manifest["merkle_root"]

    report = verify_depot_index_manifest(target_manifest, packs_root=apply_dir)
    assert report.ok is True, f"unexpected verification errors: {report.errors}"
    assert compute_mirror_root_sha384(apply_dir) == target_manifest["merkle_root"]
