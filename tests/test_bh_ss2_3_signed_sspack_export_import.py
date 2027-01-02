"""Behavioral tests for signed ``.sspack`` offline export/verify/import runtime (#365)."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.feed.airgap_mirror_bundle import (
    sha384_hex,
    validate_member_path,
    write_deterministic_tar_gz,
)
from smartscript_depot.feed.pack_archive import (
    SSPACK_MANIFEST_NAME,
    SSPACK_SCHEMA_VERSION,
    SSPACK_SIGNATURE_ALG,
    SSPACK_SIGNATURE_NAME,
    SSPACK_SIGNATURE_SCHEMA_VERSION,
    export_sspack,
    import_sspack,
    verify_sspack,
)

_KEY = b"sspack-test-signing-key-0123456789"
_WRONG_KEY = b"sspack-wrong-signing-key-9876543210"
_FIXED_UTC = "2026-04-01T00:00:00Z"


def _make_sample_pack(root: Path) -> dict[str, bytes]:
    files = {
        "pack.json": b'{"id":"demo-pack","version":"1.2.3"}\n',
        "scripts/run.py": b"print('hello sspack')\n",
        "docs/nested/readme.md": b"# Demo Pack\n\nOffline archive fixture.\n",
    }
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return files


def _read_archive_entries(archive_path: Path, fmt: str) -> dict[str, bytes]:
    raw = archive_path.read_bytes()
    entries: dict[str, bytes] = {}
    if fmt == "tar.gz":
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf.getmembers():
                handle = tf.extractfile(member)
                assert handle is not None
                entries[member.name] = handle.read()
    else:
        with zipfile.ZipFile(io.BytesIO(raw), mode="r") as zf:
            for info in zf.infolist():
                entries[info.filename] = zf.read(info)
    return entries


def _write_raw_archive(
    archive_path: Path,
    fmt: str,
    entries: list[tuple[str, bytes]],
    *,
    tar_extra_infos: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
    zip_extra_infos: list[tuple[zipfile.ZipInfo, bytes]] | None = None,
) -> None:
    buf = io.BytesIO()
    if fmt == "tar.gz":
        with (
            gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz,
            tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tf,
        ):
            for name, data in entries:
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mtime = 0
                info.mode = 0o644
                info.type = tarfile.REGTYPE
                tf.addfile(info, io.BytesIO(data))
            for extra_info, extra_data in tar_extra_infos or []:
                stream = io.BytesIO(extra_data) if extra_data is not None else None
                tf.addfile(extra_info, stream)
    else:
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries:
                info = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                zf.writestr(info, data)
            for extra_info, extra_data in zip_extra_infos or []:
                zf.writestr(extra_info, extra_data)
    archive_path.write_bytes(buf.getvalue())


def _resign_manifest(manifest_bytes: bytes, key: bytes = _KEY) -> bytes:
    manifest_obj = json.loads(manifest_bytes.decode("utf-8"))
    unsigned = {
        "schema_version": SSPACK_SIGNATURE_SCHEMA_VERSION,
        "alg": SSPACK_SIGNATURE_ALG,
        "key_id": "default",
        "manifest_sha384": sha384_hex(manifest_bytes),
        "pack_id": manifest_obj["pack_id"],
        "version": manifest_obj["version"],
        "member_count": manifest_obj["member_count"],
        "signed_utc": manifest_obj["generated_utc"],
    }
    sig = hmac.new(key, canonical_json_bytes(unsigned), hashlib.sha384).hexdigest()
    return canonical_json_bytes({**unsigned, "signature": sig})


@pytest.mark.parametrize("archive_format", ["tar.gz", "zip"])
def test_round_trip_export_verify_import_and_determinism(
    tmp_path: Path,
    archive_format: str,
) -> None:
    pack_dir = tmp_path / "source_pack"
    expected_files = _make_sample_pack(pack_dir)

    ext = "tar.gz" if archive_format == "tar.gz" else "zip"
    out_a = tmp_path / f"out_a.{ext}.sspack"
    out_b = tmp_path / f"out_b.{ext}.sspack"

    receipt_a = export_sspack(
        out_a,
        signing_key=_KEY,
        pack_dir=pack_dir,
        pack_id="demo-pack",
        version="1.2.3",
        archive_format=archive_format,
        generated_utc=_FIXED_UTC,
    )
    receipt_b = export_sspack(
        out_b,
        signing_key=_KEY,
        pack_dir=pack_dir,
        pack_id="demo-pack",
        version="1.2.3",
        archive_format=archive_format,
        generated_utc=_FIXED_UTC,
    )

    assert out_a.read_bytes() == out_b.read_bytes()
    assert receipt_a.archive_sha384 == receipt_b.archive_sha384
    assert receipt_a.manifest_sha384 == receipt_b.manifest_sha384
    assert receipt_a.signature_sha384 == receipt_b.signature_sha384
    assert receipt_a.member_count == len(expected_files)
    assert receipt_a.size_bytes == out_a.stat().st_size
    assert receipt_a.to_dict()["archive_format"] == archive_format

    verify_report = verify_sspack(
        out_a,
        signing_key=_KEY,
        expected_manifest_sha384=receipt_a.manifest_sha384,
        expected_archive_sha384=receipt_a.archive_sha384,
    )
    assert verify_report.valid is True
    assert verify_report.signature_verified is True
    assert verify_report.errors == ()
    assert verify_report.pack_id == "demo-pack"
    assert verify_report.version == "1.2.3"
    assert verify_report.archive_format == archive_format
    assert verify_report.to_dict()["valid"] is True

    dest_dir = tmp_path / "imported_pack"
    import_report = import_sspack(
        out_a,
        dest_dir,
        signing_key=_KEY,
        expected_manifest_sha384=receipt_a.manifest_sha384,
        expected_archive_sha384=receipt_a.archive_sha384,
    )
    assert import_report.valid is True
    assert import_report.signature_verified is True

    actual_files = {
        p.relative_to(dest_dir).as_posix(): p.read_bytes()
        for p in dest_dir.rglob("*")
        if p.is_file()
    }
    assert actual_files == expected_files
    assert not (dest_dir / SSPACK_MANIFEST_NAME).exists()
    assert not (dest_dir / SSPACK_SIGNATURE_NAME).exists()

    # Verify manifest schema fields
    entries = _read_archive_entries(out_a, archive_format)
    manifest = json.loads(entries[SSPACK_MANIFEST_NAME].decode("utf-8"))
    assert manifest["schema_version"] == SSPACK_SCHEMA_VERSION
    assert manifest["member_count"] == len(expected_files)


def test_shared_airgap_helpers_are_reused() -> None:
    assert validate_member_path("scripts/run.py") is None
    assert validate_member_path("../escape.py") is not None
    raw = write_deterministic_tar_gz([("a.txt", b"abc")])
    assert len(sha384_hex(raw)) == 96


def test_explicit_members_export_and_invalid_signing_key(tmp_path: Path) -> None:
    file_src = tmp_path / "extra.txt"
    file_src.write_bytes(b"from-file")
    out = tmp_path / "explicit.sspack"

    receipt = export_sspack(
        out,
        signing_key="string-signing-key",
        members={
            "inline/data.bin": b"\x00\x01\x02",
            "files/extra.txt": file_src,
        },
        pack_id="explicit-pack",
        version="0.1.0",
        archive_format="tar.gz",
    )
    assert receipt.member_count == 2

    dest = tmp_path / "dest"
    report = import_sspack(out, dest, signing_key="string-signing-key")
    assert report.valid is True
    assert (dest / "inline/data.bin").read_bytes() == b"\x00\x01\x02"
    assert (dest / "files/extra.txt").read_bytes() == b"from-file"

    for bad_key in [b"", "", "   "]:
        with pytest.raises(ValueError, match="signing_key"):
            export_sspack(tmp_path / "bad.sspack", signing_key=bad_key, members={"a": b"1"})


def test_export_rejects_reserved_and_escaping_paths(tmp_path: Path) -> None:
    for reserved in [SSPACK_MANIFEST_NAME, SSPACK_SIGNATURE_NAME]:
        with pytest.raises(ValueError, match="reserved"):
            export_sspack(tmp_path / "r.sspack", signing_key=_KEY, members={reserved: b"x"})

    with pytest.raises(ValueError, match="Invalid archive member path"):
        export_sspack(
            tmp_path / "esc.sspack",
            signing_key=_KEY,
            members={"../escape.txt": b"x"},
        )


@pytest.mark.parametrize("archive_format", ["tar.gz", "zip"])
def test_tamper_rejection_cases(tmp_path: Path, archive_format: str) -> None:
    pack_dir = tmp_path / "src"
    _make_sample_pack(pack_dir)
    base = tmp_path / "base.sspack"
    receipt = export_sspack(
        base,
        signing_key=_KEY,
        pack_dir=pack_dir,
        pack_id="tamper-pack",
        version="1.0.0",
        archive_format=archive_format,
    )
    entries = _read_archive_entries(base, archive_format)

    # 1. Wrong signing key
    wrong_key_report = verify_sspack(base, signing_key=_WRONG_KEY)
    assert wrong_key_report.valid is False
    assert wrong_key_report.signature_verified is False

    # 2. Expected manifest / archive sha384 mismatch
    bad_digest = "0" * 96
    assert verify_sspack(base, signing_key=_KEY, expected_manifest_sha384=bad_digest).valid is False
    assert verify_sspack(base, signing_key=_KEY, expected_archive_sha384=bad_digest).valid is False
    assert (
        verify_sspack(
            base,
            signing_key=_KEY,
            expected_manifest_sha384=receipt.manifest_sha384,
            expected_archive_sha384=receipt.archive_sha384,
        ).valid
        is True
    )

    # 3. Mutated payload byte
    mutated_payload = dict(entries)
    mutated_payload["pack.json"] = b'{"id":"demo-pack","version":"9.9.9"}\n'
    p_path = tmp_path / "mutated_payload.sspack"
    _write_raw_archive(p_path, archive_format, list(mutated_payload.items()))
    dest = tmp_path / "dest_mutated_payload"
    assert import_sspack(p_path, dest, signing_key=_KEY).valid is False
    assert not dest.exists()

    # 4. Mutated manifest (signature no longer matches)
    mutated_manifest = dict(entries)
    m_obj = json.loads(mutated_manifest[SSPACK_MANIFEST_NAME].decode("utf-8"))
    m_obj["version"] = "9.9.9"
    mutated_manifest[SSPACK_MANIFEST_NAME] = canonical_json_bytes(m_obj)
    m_path = tmp_path / "mutated_manifest.sspack"
    _write_raw_archive(m_path, archive_format, list(mutated_manifest.items()))
    assert verify_sspack(m_path, signing_key=_KEY).valid is False

    # 5. Missing signature envelope
    no_sig = {k: v for k, v in entries.items() if k != SSPACK_SIGNATURE_NAME}
    ns_path = tmp_path / "no_sig.sspack"
    _write_raw_archive(ns_path, archive_format, list(no_sig.items()))
    ns_report = verify_sspack(ns_path, signing_key=_KEY)
    assert ns_report.valid is False
    assert any("missing" in err for err in ns_report.errors)

    # 6. Missing member
    missing_member = {k: v for k, v in entries.items() if k != "scripts/run.py"}
    mm_path = tmp_path / "missing_member.sspack"
    _write_raw_archive(mm_path, archive_format, list(missing_member.items()))
    assert verify_sspack(mm_path, signing_key=_KEY).valid is False

    # 7. Extra unlisted member
    extra_member = dict(entries)
    extra_member["sneaky/extra.txt"] = b"unlisted"
    em_path = tmp_path / "extra_member.sspack"
    _write_raw_archive(em_path, archive_format, list(extra_member.items()))
    assert verify_sspack(em_path, signing_key=_KEY).valid is False


@pytest.mark.parametrize(
    "evil_name",
    [
        "../escape.txt",
        "/etc/passwd",
        "C" + ":" + "/evil.txt",
        ".." + chr(92) + "evil.txt",
        "safe\x00evil.txt",
    ],
)
@pytest.mark.parametrize("archive_format", ["tar.gz", "zip"])
def test_zip_and_tar_slip_defense(
    tmp_path: Path,
    archive_format: str,
    evil_name: str,
) -> None:
    manifest_bytes = canonical_json_bytes(
        {
            "schema_version": SSPACK_SCHEMA_VERSION,
            "pack_id": "evil-pack",
            "version": "1.0.0",
            "archive_format": archive_format,
            "generated_utc": _FIXED_UTC,
            "member_count": 1,
            "members": [
                {
                    "path": evil_name,
                    "sha384": sha384_hex(b"pwn"),
                    "size_bytes": 3,
                }
            ],
        }
    )
    sig_bytes = _resign_manifest(manifest_bytes)
    evil_archive = tmp_path / "evil.sspack"
    _write_raw_archive(
        evil_archive,
        archive_format,
        [
            (SSPACK_MANIFEST_NAME, manifest_bytes),
            (SSPACK_SIGNATURE_NAME, sig_bytes),
            (evil_name, b"pwn"),
        ],
    )

    sandbox = tmp_path / "sandbox"
    dest_dir = sandbox / "dest"
    report = import_sspack(evil_archive, dest_dir, signing_key=_KEY)
    assert report.valid is False
    assert not dest_dir.exists()
    assert not (sandbox / "escape.txt").exists()


def test_tar_symlink_and_hardlink_entries_rejected(tmp_path: Path) -> None:
    manifest_bytes = canonical_json_bytes(
        {
            "schema_version": SSPACK_SCHEMA_VERSION,
            "pack_id": "link-pack",
            "version": "1.0.0",
            "archive_format": "tar.gz",
            "generated_utc": _FIXED_UTC,
            "member_count": 0,
            "members": [],
        }
    )
    sig_bytes = _resign_manifest(manifest_bytes)

    sym_info = tarfile.TarInfo(name="bad_symlink")
    sym_info.type = tarfile.SYMTYPE
    sym_info.linkname = "../secret"
    sym_archive = tmp_path / "sym.sspack"
    _write_raw_archive(
        sym_archive,
        "tar.gz",
        [(SSPACK_MANIFEST_NAME, manifest_bytes), (SSPACK_SIGNATURE_NAME, sig_bytes)],
        tar_extra_infos=[(sym_info, None)],
    )
    dest_sym = tmp_path / "dest_sym"
    assert import_sspack(sym_archive, dest_sym, signing_key=_KEY).valid is False
    assert not dest_sym.exists()

    link_info = tarfile.TarInfo(name="bad_hardlink")
    link_info.type = tarfile.LNKTYPE
    link_info.linkname = SSPACK_MANIFEST_NAME
    link_archive = tmp_path / "hard.sspack"
    _write_raw_archive(
        link_archive,
        "tar.gz",
        [(SSPACK_MANIFEST_NAME, manifest_bytes), (SSPACK_SIGNATURE_NAME, sig_bytes)],
        tar_extra_infos=[(link_info, None)],
    )
    dest_hard = tmp_path / "dest_hard"
    assert import_sspack(link_archive, dest_hard, signing_key=_KEY).valid is False
    assert not dest_hard.exists()


def test_zip_symlink_entry_rejected(tmp_path: Path) -> None:
    manifest_bytes = canonical_json_bytes(
        {
            "schema_version": SSPACK_SCHEMA_VERSION,
            "pack_id": "zip-sym-pack",
            "version": "1.0.0",
            "archive_format": "zip",
            "generated_utc": _FIXED_UTC,
            "member_count": 0,
            "members": [],
        }
    )
    sig_bytes = _resign_manifest(manifest_bytes)

    sym_info = zipfile.ZipInfo(filename="bad_zip_symlink", date_time=(1980, 1, 1, 0, 0, 0))
    sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    zip_sym_archive = tmp_path / "zip_sym.sspack"
    _write_raw_archive(
        zip_sym_archive,
        "zip",
        [(SSPACK_MANIFEST_NAME, manifest_bytes), (SSPACK_SIGNATURE_NAME, sig_bytes)],
        zip_extra_infos=[(sym_info, b"../secret")],
    )
    dest_dir = tmp_path / "dest_zip_sym"
    report = import_sspack(zip_sym_archive, dest_dir, signing_key=_KEY)
    assert report.valid is False
    assert any("non-regular zip entry" in err for err in report.errors)
    assert not dest_dir.exists()
