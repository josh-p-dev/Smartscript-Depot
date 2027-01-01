"""Tests for SS-W16 #236 deterministic tarball and zero-BOM pre-attestation gate."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from smartscript_depot.feed.attestation import (
    build_bundle_attestation,
    verify_pack_tarball_for_attestation,
)
from smartscript_depot.packaging.reproducible_pack_builder import (
    build_reproducible_pack_tarball,
)
from smartscript_depot.packaging.zero_bom_determinism_gate import (
    DeterminismGateReceipt,
    build_deterministic_tarball_bytes,
    verify_tarball_determinism_and_zero_bom,
)


def _make_raw_tar_bytes(
    members: list[tuple[str, bytes, dict[str, object]]],
    *,
    gzip_compress: bool = True,
) -> bytes:
    """Build a custom tar or tar.gz stream with caller-controlled metadata."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data, meta in members:
            info = tarfile.TarInfo(name=name)
            info.mtime = int(meta.get("mtime", 0))  # type: ignore[arg-type]
            info.uid = int(meta.get("uid", 0))  # type: ignore[arg-type]
            info.gid = int(meta.get("gid", 0))  # type: ignore[arg-type]
            info.uname = str(meta.get("uname", ""))
            info.gname = str(meta.get("gname", ""))
            info.mode = int(meta.get("mode", 0o644))  # type: ignore[arg-type]
            tar_type = meta.get("type", tarfile.REGTYPE)
            if tar_type == tarfile.SYMTYPE:
                info.type = tarfile.SYMTYPE
                info.linkname = str(meta.get("linkname", "target.txt"))
                tf.addfile(info)
            elif tar_type == tarfile.DIRTYPE:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

    raw_tar = tar_buf.getvalue()
    if not gzip_compress:
        return raw_tar
    gz_buf = io.BytesIO()
    with gzip.GzipFile(
        fileobj=gz_buf, filename="", mode="wb", mtime=0, compresslevel=9
    ) as gz:
        gz.write(raw_tar)
    return gz_buf.getvalue()


def _sample_manifest() -> dict[str, object]:
    return {
        "schema_version": "index.v1",
        "packs": [
            {
                "pack_id": "alpha",
                "sha256": "a" * 64,
                "trust_tier": "official",
            }
        ],
    }


def _violation_codes(receipt: DeterminismGateReceipt) -> set[str]:
    return {v.code for v in receipt.violations}


def test_clean_deterministic_tarball_passes() -> None:
    entries = [
        ("b.txt", b"hello world\n"),
        ("a/one.py", b"print('ok')\n"),
    ]
    tarball = build_deterministic_tarball_bytes(entries)
    expected = hashlib.sha384(tarball).hexdigest()

    receipt = verify_tarball_determinism_and_zero_bom(
        tarball,
        expected_sha384=expected,
        checked_at_utc="2027-01-01T00:00:00Z",
    )

    assert receipt.deterministic is True
    assert receipt.sha384 == expected
    assert receipt.member_count == 2
    assert receipt.bom_violations == ()
    assert receipt.violations == ()
    payload = receipt.to_dict()
    assert payload["violation_codes"] == []
    assert json.loads(json.dumps(payload)) == payload


def test_reproducible_pack_builder_tarball_passes(tmp_path: Path) -> None:
    src = tmp_path / "pack_src"
    src.mkdir()
    (src / "README.md").write_bytes(b"# Sample Pack\n")
    (src / "main.py").write_bytes(b"def run() -> int:\n    return 0\n")
    out = tmp_path / "pack.tar.gz"

    built = build_reproducible_pack_tarball(src, out)
    receipt = verify_tarball_determinism_and_zero_bom(
        out,
        expected_sha384=built.sha384,
    )

    assert receipt.deterministic is True
    assert receipt.sha384 == built.sha384
    assert receipt.bom_violations == ()
    assert receipt.violations == ()


def test_uncompressed_clean_tar_passes() -> None:
    raw = _make_raw_tar_bytes(
        [("a.txt", b"line\n", {}), ("b.txt", b"line2\n", {})],
        gzip_compress=False,
    )
    receipt = verify_tarball_determinism_and_zero_bom(raw)
    assert receipt.deterministic is True
    assert receipt.member_count == 2


def test_sha384_mismatch_fails_closed() -> None:
    tarball = build_deterministic_tarball_bytes([("a.txt", b"ok\n")])
    receipt = verify_tarball_determinism_and_zero_bom(
        tarball, expected_sha384="0" * 96
    )
    assert receipt.deterministic is False
    assert "SHA384_MISMATCH" in _violation_codes(receipt)


def test_utf8_bom_detected_fails_closed() -> None:
    tarball = _make_raw_tar_bytes([("bom.txt", b"\xef\xbb\xbfhello\n", {})])
    receipt = verify_tarball_determinism_and_zero_bom(tarball)
    assert receipt.deterministic is False
    assert "UTF8_BOM_DETECTED" in _violation_codes(receipt)
    assert receipt.bom_violations == ("bom.txt",)


def test_crlf_line_ending_behavior() -> None:
    crlf_tar = _make_raw_tar_bytes([("text.txt", b"a\r\nb\r\n", {})])
    receipt_strict = verify_tarball_determinism_and_zero_bom(crlf_tar, check_crlf=True)
    assert receipt_strict.deterministic is False
    assert "CRLF_LINE_ENDING" in _violation_codes(receipt_strict)

    receipt_relaxed = verify_tarball_determinism_and_zero_bom(crlf_tar, check_crlf=False)
    assert receipt_relaxed.deterministic is True

    binary_tar = _make_raw_tar_bytes([("bin.dat", b"\x00\x01\r\n\x02", {})])
    receipt_binary = verify_tarball_determinism_and_zero_bom(binary_tar, check_crlf=True)
    assert receipt_binary.deterministic is True


def test_unsorted_and_duplicate_members_fail_closed() -> None:
    unsorted = _make_raw_tar_bytes(
        [("z.txt", b"z\n", {}), ("a.txt", b"a\n", {})]
    )
    r_unsorted = verify_tarball_determinism_and_zero_bom(unsorted)
    assert r_unsorted.deterministic is False
    assert "UNSORTED_MEMBER" in _violation_codes(r_unsorted)

    duplicate = _make_raw_tar_bytes(
        [("a.txt", b"1\n", {}), ("a.txt", b"2\n", {})]
    )
    r_dup = verify_tarball_determinism_and_zero_bom(duplicate)
    assert r_dup.deterministic is False
    assert "DUPLICATE_MEMBER" in _violation_codes(r_dup)


def test_non_normalized_metadata_fails_closed() -> None:
    bad_meta = _make_raw_tar_bytes(
        [
            (
                "meta.txt",
                b"ok\n",
                {
                    "mtime": 1700000000,
                    "uid": 1000,
                    "gid": 1000,
                    "uname": "builder",
                    "gname": "staff",
                },
            )
        ]
    )
    receipt = verify_tarball_determinism_and_zero_bom(bad_meta)
    assert receipt.deterministic is False
    codes = _violation_codes(receipt)
    assert "NONZERO_MTIME" in codes
    assert "NONZERO_UID" in codes
    assert "NONZERO_GID" in codes
    assert "NON_NORMALIZED_UNAME" in codes
    assert "NON_NORMALIZED_GNAME" in codes


def test_unsafe_paths_and_member_types_fail_closed() -> None:
    backslash_name = "a" + "\\" + "b.txt"
    r_bs = verify_tarball_determinism_and_zero_bom(
        _make_raw_tar_bytes([(backslash_name, b"x\n", {})])
    )
    assert "BACKSLASH_PATH" in _violation_codes(r_bs)

    traversal_name = ".." + "/" + "evil.txt"
    r_trav = verify_tarball_determinism_and_zero_bom(
        _make_raw_tar_bytes([(traversal_name, b"x\n", {})])
    )
    assert "PATH_TRAVERSAL" in _violation_codes(r_trav)

    abs_name = "/" + "etc" + "/" + "passwd"
    r_abs = verify_tarball_determinism_and_zero_bom(
        _make_raw_tar_bytes([(abs_name, b"x\n", {})])
    )
    assert "ABSOLUTE_PATH" in _violation_codes(r_abs)

    r_sym = verify_tarball_determinism_and_zero_bom(
        _make_raw_tar_bytes([("link", b"", {"type": tarfile.SYMTYPE, "linkname": "a.txt"})])
    )
    assert "UNSUPPORTED_MEMBER_TYPE" in _violation_codes(r_sym)


def test_missing_and_corrupt_archive_fail_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.tar.gz"
    r_missing = verify_tarball_determinism_and_zero_bom(missing)
    assert r_missing.deterministic is False
    assert "ARCHIVE_NOT_FOUND" in _violation_codes(r_missing)

    r_corrupt = verify_tarball_determinism_and_zero_bom(b"\x1f\x8bnot-valid-gzip")
    assert r_corrupt.deterministic is False
    assert "ARCHIVE_UNREADABLE" in _violation_codes(r_corrupt)


def test_attestation_pre_gate_wiring() -> None:
    manifest = _sample_manifest()
    clean_tar = build_deterministic_tarball_bytes([("a.txt", b"ok\n")])

    # Backward-compatible without pack_tarballs
    att_compat = build_bundle_attestation(
        manifest,
        issued_utc="2027-01-01T00:00:00Z",
        expires_utc="2027-01-02T00:00:00Z",
    )
    assert att_compat["schema_version"] == "attestation.v1"

    # Succeeds with clean pack tarball
    receipt = verify_pack_tarball_for_attestation("alpha", clean_tar)
    assert receipt.deterministic is True
    att_gated = build_bundle_attestation(
        manifest,
        pack_tarballs={"alpha": clean_tar},
        issued_utc="2027-01-01T00:00:00Z",
        expires_utc="2027-01-02T00:00:00Z",
    )
    assert att_gated["bundle_sha256"] == att_compat["bundle_sha256"]

    # Rejects BOM-tainted tarball
    bom_tar = _make_raw_tar_bytes([("bom.txt", b"\xef\xbb\xbfbad\n", {})])
    with pytest.raises(ValueError, match="UTF8_BOM_DETECTED"):
        verify_pack_tarball_for_attestation("alpha", bom_tar)
    with pytest.raises(ValueError, match="UTF8_BOM_DETECTED"):
        build_bundle_attestation(manifest, pack_tarballs={"alpha": bom_tar})

    # Rejects unsorted tarball
    unsorted_tar = _make_raw_tar_bytes(
        [("z.txt", b"z\n", {}), ("a.txt", b"a\n", {})]
    )
    with pytest.raises(ValueError, match="UNSORTED_MEMBER"):
        build_bundle_attestation(manifest, pack_tarballs={"alpha": unsorted_tar})

    # Rejects non-zero mtime tarball
    mtime_tar = _make_raw_tar_bytes([("a.txt", b"ok\n", {"mtime": 12345})])
    with pytest.raises(ValueError, match="NONZERO_MTIME"):
        build_bundle_attestation(manifest, pack_tarballs={"alpha": mtime_tar})
