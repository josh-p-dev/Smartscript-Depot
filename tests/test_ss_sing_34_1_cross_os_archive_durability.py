"""Adversarial falsification tests for SS-SING-34-1 cross-OS archive durability.

Covers Windows reserved device names, case-insensitive path collisions, and
symlink/hardlink archive-root escapes in ``zero_bom_determinism_gate``.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from smartscript_depot.packaging.zero_bom_determinism_gate import (
    DeterminismGateReceipt,
    build_deterministic_tarball_bytes,
    verify_tarball_determinism_and_zero_bom,
)


def _build_tar_gz(
    members: list[tuple[str, bytes, dict[str, object]]],
) -> bytes:
    """Create a normalized PAX tar.gz archive with caller-controlled members."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:", format=tarfile.PAX_FORMAT) as archive:
        for name, payload, meta in members:
            info = tarfile.TarInfo(name=name)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            tar_type = meta.get("type", tarfile.REGTYPE)
            if tar_type in {tarfile.SYMTYPE, tarfile.LNKTYPE}:
                info.type = tar_type  # type: ignore[assignment]
                linkname = str(meta.get("linkname", ""))
                info.linkname = linkname
                if "\x00" in linkname:
                    info.pax_headers = {"linkpath": linkname}
                archive.addfile(info)
            elif tar_type == tarfile.DIRTYPE:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            else:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(
        fileobj=gz_buf,
        filename="",
        mode="wb",
        mtime=0,
        compresslevel=9,
    ) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def _codes(receipt: DeterminismGateReceipt) -> set[str]:
    return {violation.code for violation in receipt.violations}


@pytest.mark.parametrize(
    "bad_name",
    [
        "aux.json",
        "CON.json",
        "dir/lpt1.txt",
        "nul.",
        "COM1.tar.gz",
        "dir/prn .txt",
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{n}.txt" for n in range(1, 10)),
        *(f"LPT{n}.json" for n in range(1, 10)),
        "com\u00b9.txt",
        "COM\u00b2.json",
        "lpt\u00b3.txt",
        "dir/NUL/file.txt",
        "dir/nul./",
        "aux . .json",
        "dir/prn:stream.txt",
        "dir" + "\\" + "aux.json",
    ],
)
def test_windows_reserved_names_rejected(bad_name: str) -> None:
    is_dir = bad_name.endswith("/")
    meta: dict[str, object] = {"type": tarfile.DIRTYPE} if is_dir else {}
    tarball = _build_tar_gz([(bad_name, b"data\n", meta)])

    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is False
    assert "WINDOWS_RESERVED_NAME" in _codes(receipt)
    assert "WINDOWS_RESERVED_NAME" in receipt.to_dict()["violation_codes"]


def test_build_deterministic_tarball_rejects_windows_reserved_name() -> None:
    with pytest.raises(ValueError, match="WINDOWS_RESERVED_NAME"):
        build_deterministic_tarball_bytes([("dir/lpt1.txt", b"ok\n")])


@pytest.mark.parametrize(
    "safe_name",
    [
        "console.py",
        "aux_helper.py",
        "null.json",
        "com10.txt",
        "lpt0.txt",
        "prn_notes.md",
        " con.txt",
    ],
)
def test_non_reserved_lookalike_names_pass(safe_name: str) -> None:
    tarball = build_deterministic_tarball_bytes([(safe_name, b"ok\n")])
    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is True
    assert "WINDOWS_RESERVED_NAME" not in _codes(receipt)


@pytest.mark.parametrize(
    "names",
    [
        ["A.json", "a.json"],
        ["Pack.json", "pack.json"],
        ["Sub/File.py", "sub/file.py"],
        ["Sub/alpha.txt", "sub/beta.txt"],
        ["Dir/", "dir/"],
        ["Dir/", "dir"],
    ],
)
def test_case_collisions_rejected(names: list[str]) -> None:
    members: list[tuple[str, bytes, dict[str, object]]] = [
        (name, b"x\n", {"type": tarfile.DIRTYPE} if name.endswith("/") else {})
        for name in sorted(names)
    ]
    tarball = _build_tar_gz(members)

    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is False
    assert "CASE_COLLISION" in _codes(receipt)


def test_exact_duplicate_does_not_emit_spurious_case_collision() -> None:
    tarball = _build_tar_gz([("dup.txt", b"1\n", {}), ("dup.txt", b"2\n", {})])
    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is False
    codes = _codes(receipt)
    assert "DUPLICATE_MEMBER" in codes
    assert "CASE_COLLISION" not in codes


@pytest.mark.parametrize(
    ("member_name", "link_type", "linkname"),
    [
        ("escape_sym", tarfile.SYMTYPE, "../escape"),
        ("a/b/escape_sym", tarfile.SYMTYPE, "../../../escape"),
        ("escape_sym", tarfile.SYMTYPE, "a/../../escape"),
        ("abs_sym", tarfile.SYMTYPE, "/" + "etc" + "/" + "passwd"),
        ("win_sym", tarfile.SYMTYPE, "C:" + "\\" + "temp" + "\\" + "file.txt"),
        ("win_rel_sym", tarfile.SYMTYPE, "C:" + "secret.txt"),
        ("unc_sym", tarfile.SYMTYPE, "\\\\" + "server" + "\\" + "share" + "\\" + "x"),
        ("posix_unc_sym", tarfile.SYMTYPE, "//server/share/x"),
        (
            "bs_sym",
            tarfile.SYMTYPE,
            "a" + "\\" + ".." + "\\" + ".." + "\\" + "escape",
        ),
        ("nul_sym", tarfile.SYMTYPE, "ok.txt\x00../escape"),
        ("../evil_link", tarfile.SYMTYPE, "target.txt"),
        ("escape_hard", tarfile.LNKTYPE, "../escape"),
        ("a/b/escape_hard", tarfile.LNKTYPE, "../escape"),
        ("escape_hard", tarfile.LNKTYPE, "a/../../escape"),
        ("abs_hard", tarfile.LNKTYPE, "/" + "etc" + "/" + "passwd"),
        ("win_hard", tarfile.LNKTYPE, "D:" + "\\" + "secret" + "\\" + "key.txt"),
        ("unc_hard", tarfile.LNKTYPE, "\\\\" + "host" + "\\" + "share" + "\\" + "f"),
        (
            "bs_hard",
            tarfile.LNKTYPE,
            "dir" + "\\" + ".." + "\\" + ".." + "\\" + "escape",
        ),
    ],
)
def test_link_escapes_rejected(
    member_name: str,
    link_type: bytes,
    linkname: str,
) -> None:
    tarball = _build_tar_gz(
        [(member_name, b"", {"type": link_type, "linkname": linkname})]
    )

    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is False
    codes = _codes(receipt)
    assert "LINK_ESCAPE" in codes
    assert "UNSUPPORTED_MEMBER_TYPE" in codes


@pytest.mark.parametrize(
    ("member_name", "link_type", "linkname"),
    [
        ("link", tarfile.SYMTYPE, "a.txt"),
        ("dir/sub/link", tarfile.SYMTYPE, "../target.txt"),
        ("a/b/hard", tarfile.LNKTYPE, "a/target.txt"),
    ],
)
def test_in_root_relative_links_avoid_link_escape_but_remain_unsupported(
    member_name: str,
    link_type: bytes,
    linkname: str,
) -> None:
    """Existing contract rejects all non-file/dir members via UNSUPPORTED_MEMBER_TYPE."""
    tarball = _build_tar_gz(
        [(member_name, b"", {"type": link_type, "linkname": linkname})]
    )

    receipt = verify_tarball_determinism_and_zero_bom(tarball)

    assert receipt.deterministic is False
    codes = _codes(receipt)
    assert "LINK_ESCAPE" not in codes
    assert "UNSUPPORTED_MEMBER_TYPE" in codes


def test_gate_is_read_only_and_clean_tarball_preserves_sha384(tmp_path: Path) -> None:
    hazard_bytes = _build_tar_gz(
        [
            ("CON.json", b"{}\n", {}),
            ("Pack.json", b"{}\n", {}),
            ("escape", b"", {"type": tarfile.SYMTYPE, "linkname": "../outside"}),
            ("pack.json", b"{}\n", {}),
        ]
    )
    hazard_path = tmp_path / "hazard.tar.gz"
    hazard_path.write_bytes(hazard_bytes)
    before_sha384 = hashlib.sha384(hazard_bytes).hexdigest()

    hazard_receipt = verify_tarball_determinism_and_zero_bom(hazard_path)

    assert hazard_receipt.deterministic is False
    assert hazard_receipt.sha384 == before_sha384
    assert hazard_path.read_bytes() == hazard_bytes
    assert {"WINDOWS_RESERVED_NAME", "CASE_COLLISION", "LINK_ESCAPE"} <= _codes(
        hazard_receipt
    )

    entries = [
        ("Alpha/readme.md", b"# Alpha\n"),
        ("Beta/main.py", b"print('ok')\n"),
        ("config.json", b'{"ok": true}\n'),
    ]
    clean_first = build_deterministic_tarball_bytes(entries)
    clean_second = build_deterministic_tarball_bytes(list(reversed(entries)))
    assert clean_first == clean_second

    expected_sha384 = hashlib.sha384(clean_first).hexdigest()
    clean_receipt = verify_tarball_determinism_and_zero_bom(
        clean_first,
        expected_sha384=expected_sha384,
        checked_at_utc="2027-01-02T00:00:00Z",
    )
    assert clean_receipt.deterministic is True
    assert clean_receipt.sha384 == expected_sha384
    assert clean_receipt.member_count == len(entries)
    assert clean_receipt.bom_violations == ()
    assert clean_receipt.violations == ()
