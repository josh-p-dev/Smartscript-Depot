"""Tests for SS-W5-2 (#157) offline air-gapped mirror bundle exporter & verifier."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.feed import index_manifest
from smartscript_depot.feed.airgap_mirror_bundle import (
    AIRGAP_BUNDLE_SCHEMA_VERSION,
    BUNDLE_MANIFEST_NAME,
    export_airgap_mirror_bundle,
    extract_airgap_mirror_bundle,
    verify_airgap_mirror_bundle,
)


def _build_fixture_tree(tmp_path: Path) -> dict[str, Any]:
    index_dir = tmp_path / "index_v2"
    (index_dir / "shards").mkdir(parents=True)
    (index_dir / "root.json").write_text(
        json.dumps({"schema_version": "depot_index.v2", "shards": ["a.json"]}),
        encoding="utf-8",
    )
    (index_dir / "shards" / "a.json").write_text(
        json.dumps({"shard": "a", "packs": ["alpha", "beta"]}),
        encoding="utf-8",
    )

    packs_dir = tmp_path / "packs"
    (packs_dir / "alpha").mkdir(parents=True)
    (packs_dir / "beta").mkdir(parents=True)
    (packs_dir / "alpha" / "alpha.smartscript.json").write_text(
        json.dumps({"id": "alpha", "version": "1.0.0"}),
        encoding="utf-8",
    )
    (packs_dir / "beta" / "beta.smartscript.json").write_text(
        json.dumps({"id": "beta", "version": "2.0.0"}),
        encoding="utf-8",
    )

    krl_file = tmp_path / "revocations.krl.json"
    krl_file.write_text(json.dumps({"revoked_keys": ["key-001"]}), encoding="utf-8")

    envelope_file = tmp_path / "alpha.pqc.json"
    envelope_file.write_text(json.dumps({"alg": "ML-DSA-65", "sig": "abcd"}), encoding="utf-8")

    return {
        "index_dir": index_dir,
        "packs_dir": packs_dir,
        "krl_paths": [krl_file],
        "envelope_paths": [envelope_file],
    }


def _write_raw_tar_gz(path: Path, members: list[tuple[tarfile.TarInfo, bytes]]) -> None:
    raw_buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz_file,
        tarfile.open(mode="w", fileobj=gz_file, format=tarfile.PAX_FORMAT) as tf,
    ):
        for info, data in members:
            tf.addfile(info, io.BytesIO(data) if info.isreg() else None)
    path.write_bytes(raw_buf.getvalue())


def _reg_member(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o644
    info.type = tarfile.REGTYPE
    return info, data


def _manifest_for(entries: list[tuple[str, bytes]]) -> bytes:
    manifest = {
        "schema_version": AIRGAP_BUNDLE_SCHEMA_VERSION,
        "depot_version": "0.5.0",
        "generated_utc": "2027-01-01T00:00:00Z",
        "member_count": len(entries),
        "members": [
            {
                "path": name,
                "sha384": hashlib.sha384(data).hexdigest(),
                "size_bytes": len(data),
                "kind": "extra",
            }
            for name, data in entries
        ],
    }
    return canonical_json_bytes(manifest)


def test_deterministic_export_verify_and_extract(tmp_path: Path) -> None:
    fixture = _build_fixture_tree(tmp_path)
    bundle_a = tmp_path / "out_a" / "mirror.tar.gz"
    bundle_b = tmp_path / "out_b" / "mirror.tar.gz"

    receipt_a = export_airgap_mirror_bundle(bundle_a, **fixture)
    receipt_b = export_airgap_mirror_bundle(bundle_b, **fixture)

    assert bundle_a.read_bytes() == bundle_b.read_bytes()
    assert receipt_a.bundle_sha384 == receipt_b.bundle_sha384
    assert receipt_a.manifest_sha384 == receipt_b.manifest_sha384
    assert receipt_a.member_count == 6
    assert receipt_a.size_bytes == len(bundle_a.read_bytes())

    verify_report = verify_airgap_mirror_bundle(bundle_a)
    assert verify_report.valid is True
    assert verify_report.errors == ()
    assert verify_report.member_count == 6
    assert verify_report.manifest_sha384 == receipt_a.manifest_sha384
    assert verify_report.bundle_sha384 == receipt_a.bundle_sha384

    dest_dir = tmp_path / "offline_mirror"
    extract_report = extract_airgap_mirror_bundle(bundle_a, dest_dir)
    assert extract_report.valid is True
    assert (dest_dir / BUNDLE_MANIFEST_NAME).is_file()
    assert (dest_dir / "index" / "root.json").read_bytes() == (
        fixture["index_dir"] / "root.json"
    ).read_bytes()
    assert (dest_dir / "index" / "shards" / "a.json").read_bytes() == (
        fixture["index_dir"] / "shards" / "a.json"
    ).read_bytes()
    assert (dest_dir / "packs" / "alpha" / "alpha.smartscript.json").read_bytes() == (
        fixture["packs_dir"] / "alpha" / "alpha.smartscript.json"
    ).read_bytes()
    assert (dest_dir / "krl" / "revocations.krl.json").read_bytes() == fixture["krl_paths"][
        0
    ].read_bytes()
    assert (dest_dir / "envelopes" / "alpha.pqc.json").read_bytes() == fixture[
        "envelope_paths"
    ][0].read_bytes()


@pytest.mark.parametrize(
    "unsafe_name",
    [
        "../escape.txt",
        "/etc/passwd",
        "C" + ":evil.txt",
        "C" + ":/evil.txt",
        "foo" + "\\" + ".." + "\\" + "escape.txt",
    ],
)
def test_rejects_unsafe_member_paths_and_writes_zero_bytes(
    tmp_path: Path,
    unsafe_name: str,
) -> None:
    bundle = tmp_path / "evil_path.tar.gz"
    payload = b"malicious"
    manifest_bytes = _manifest_for([(unsafe_name, payload)])
    _write_raw_tar_gz(
        bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes),
            _reg_member(unsafe_name, payload),
        ],
    )

    verify_report = verify_airgap_mirror_bundle(bundle)
    assert verify_report.valid is False

    dest_dir = tmp_path / "isolated_dest"
    extract_report = extract_airgap_mirror_bundle(bundle, dest_dir)
    assert extract_report.valid is False
    assert not dest_dir.exists()
    assert not (tmp_path / "escape.txt").exists()


@pytest.mark.parametrize(
    ("member_type", "linkname"),
    [
        (tarfile.SYMTYPE, "target.txt"),
        (tarfile.LNKTYPE, "target.txt"),
        (tarfile.FIFOTYPE, ""),
        (tarfile.CHRTYPE, ""),
    ],
)
def test_rejects_non_regular_file_members(
    tmp_path: Path,
    member_type: bytes,
    linkname: str,
) -> None:
    bundle = tmp_path / "special_member.tar.gz"
    good_data = b"hello"
    manifest_bytes = _manifest_for([("packs/good.txt", good_data)])

    special = tarfile.TarInfo(name="packs/special")
    special.type = member_type
    special.linkname = linkname
    special.mtime = 0

    _write_raw_tar_gz(
        bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes),
            _reg_member("packs/good.txt", good_data),
            (special, b""),
        ],
    )

    assert verify_airgap_mirror_bundle(bundle).valid is False
    dest_dir = tmp_path / "dest_special"
    assert extract_airgap_mirror_bundle(bundle, dest_dir).valid is False
    assert not dest_dir.exists()


def test_rejects_duplicate_member_names(tmp_path: Path) -> None:
    bundle = tmp_path / "duplicate.tar.gz"
    data = b"payload"
    manifest_bytes = _manifest_for([("packs/a.txt", data)])
    _write_raw_tar_gz(
        bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes),
            _reg_member("packs/a.txt", data),
            _reg_member("packs/a.txt", data),
        ],
    )

    report = verify_airgap_mirror_bundle(bundle)
    assert report.valid is False
    assert any("duplicate" in err for err in report.errors)


def test_rejects_tampered_file_bytes(tmp_path: Path) -> None:
    bundle = tmp_path / "tampered_file.tar.gz"
    original = b"original-bytes"
    tampered = b"original-byteX"
    manifest_bytes = _manifest_for([("packs/a.txt", original)])
    _write_raw_tar_gz(
        bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes),
            _reg_member("packs/a.txt", tampered),
        ],
    )

    report = verify_airgap_mirror_bundle(bundle)
    assert report.valid is False
    assert any("sha384 mismatch" in err for err in report.errors)


def test_rejects_tampered_manifest_field(tmp_path: Path) -> None:
    bundle = tmp_path / "tampered_manifest.tar.gz"
    data = b"hello"
    manifest_obj = json.loads(_manifest_for([("packs/a.txt", data)]).decode("utf-8"))
    manifest_obj["schema_version"] = "airgap_mirror_bundle.v999"
    _write_raw_tar_gz(
        bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, canonical_json_bytes(manifest_obj)),
            _reg_member("packs/a.txt", data),
        ],
    )

    report = verify_airgap_mirror_bundle(bundle)
    assert report.valid is False
    assert any("schema_version" in err for err in report.errors)


def test_rejects_missing_and_extra_members_and_missing_manifest(tmp_path: Path) -> None:
    # Missing member listed in manifest
    missing_bundle = tmp_path / "missing_member.tar.gz"
    manifest_bytes = _manifest_for([("packs/a.txt", b"a"), ("packs/b.txt", b"b")])
    _write_raw_tar_gz(
        missing_bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes),
            _reg_member("packs/a.txt", b"a"),
        ],
    )
    missing_report = verify_airgap_mirror_bundle(missing_bundle)
    assert missing_report.valid is False
    assert any("missing from archive" in err for err in missing_report.errors)

    # Extra unlisted member in archive
    extra_bundle = tmp_path / "extra_member.tar.gz"
    manifest_bytes_one = _manifest_for([("packs/a.txt", b"a")])
    _write_raw_tar_gz(
        extra_bundle,
        [
            _reg_member(BUNDLE_MANIFEST_NAME, manifest_bytes_one),
            _reg_member("packs/a.txt", b"a"),
            _reg_member("packs/unlisted.txt", b"sneaky"),
        ],
    )
    extra_report = verify_airgap_mirror_bundle(extra_bundle)
    assert extra_report.valid is False
    assert any("unlisted in manifest" in err for err in extra_report.errors)

    # Missing bundle_manifest.json
    no_manifest_bundle = tmp_path / "no_manifest.tar.gz"
    _write_raw_tar_gz(no_manifest_bundle, [_reg_member("packs/a.txt", b"a")])
    no_manifest_report = verify_airgap_mirror_bundle(no_manifest_bundle)
    assert no_manifest_report.valid is False
    assert any("missing" in err for err in no_manifest_report.errors)

    # Corrupted gzip/tar archive
    corrupt_bundle = tmp_path / "corrupt.tar.gz"
    corrupt_bundle.write_bytes(b"not-a-valid-gzip-archive")
    corrupt_report = verify_airgap_mirror_bundle(corrupt_bundle)
    assert corrupt_report.valid is False
    assert any("corrupted" in err for err in corrupt_report.errors)


def test_index_manifest_reexports_airgap_api() -> None:
    assert index_manifest.AIRGAP_BUNDLE_SCHEMA_VERSION == AIRGAP_BUNDLE_SCHEMA_VERSION
    assert index_manifest.BUNDLE_MANIFEST_NAME == BUNDLE_MANIFEST_NAME
    assert index_manifest.export_airgap_mirror_bundle is export_airgap_mirror_bundle
    assert index_manifest.verify_airgap_mirror_bundle is verify_airgap_mirror_bundle
    assert index_manifest.extract_airgap_mirror_bundle is extract_airgap_mirror_bundle
