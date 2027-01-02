"""Behavioral and adversarial tests for SS-SING-36-3 (#586) pack builder cells."""

from __future__ import annotations

import ast
import gzip
import hashlib
import io
import os
import re
import sys
import tarfile
from pathlib import Path

import pytest

from smartscript_depot.packaging import reproducible_pack_builder as facade
from smartscript_depot.packaging._pack_builder_cells import (
    archive_writer,
    manifest_norm,
    receipt_verify,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packaging"
FACADE_PATH = PKG_DIR / "reproducible_pack_builder.py"
CELLS_DIR = PKG_DIR / "_pack_builder_cells"

_INVENTED_CAP_RE = re.compile(
    r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_WORKERS|MAX_TABS|clamp_[a-z_]*concurrency)\b"
)
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


def _populate_tree(root: Path, *, reverse: bool = False) -> None:
    files = [
        ("alpha.json", b'{"pack": "alpha", "version": "1.0.0"}\n'),
        ("nested/beta.py", b"VALUE = 7\n"),
        ("nested/deep/gamma.bin", bytes(range(24))),
        ("zeta.txt", b"zeta\n"),
    ]
    ordered = list(reversed(files)) if reverse else files
    for rel, content in ordered:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def test_facade_loc_ceiling_and_cell_layout() -> None:
    facade_lines = FACADE_PATH.read_text(encoding="utf-8").splitlines()
    assert len(facade_lines) <= 450, f"Facade exceeded 450 LOC: {len(facade_lines)}"

    expected_cells = {
        "__init__.py",
        "manifest_norm.py",
        "archive_writer.py",
        "receipt_verify.py",
    }
    actual_cells = {p.name for p in CELLS_DIR.glob("*.py")}
    assert expected_cells.issubset(actual_cells)


def test_facade_reexports_all_public_and_compat_symbols() -> None:
    expected_public = {
        "UTF8_BOM",
        "ComponentChange",
        "CrossBuildReproducibilityReceipt",
        "PackBuildError",
        "PackContractSnapshot",
        "PackManifestEntry",
        "PackZeroBomReceipt",
        "ReproduciblePackReceipt",
        "ReproduciblePackVerification",
        "SbomDiffReport",
        "SemanticChange",
        "SemanticDiffReport",
        "build_reproducible_pack_tarball",
        "detect_semantic_breaking_changes",
        "diff_cyclonedx_sboms",
        "verify_cross_build_reproducibility",
        "verify_pack_semantic_compatibility",
        "verify_pack_tree_zero_bom",
        "verify_reproducible_pack_tarball",
        "verify_tarball_zero_bom",
    }
    assert expected_public.issubset(set(facade.__all__))
    for name in expected_public:
        assert hasattr(facade, name), f"Missing re-exported symbol: {name}"

    assert facade._validate_rel_posix is manifest_norm._validate_rel_posix
    assert facade._collect_pack_tree is manifest_norm._collect_pack_tree
    assert facade._build_tarball_bytes is archive_writer._build_tarball_bytes
    assert facade.build_reproducible_pack_tarball is archive_writer.build_reproducible_pack_tarball
    assert facade.verify_reproducible_pack_tarball is receipt_verify.verify_reproducible_pack_tarball
    assert facade.diff_cyclonedx_sboms is manifest_norm.diff_cyclonedx_sboms


def test_cells_and_facade_are_pure_stdlib_and_hygienic() -> None:
    stdlib_names = sys.stdlib_module_names
    targets = [FACADE_PATH, *sorted(CELLS_DIR.glob("*.py"))]
    for path in targets:
        source = path.read_text(encoding="utf-8")
        assert "fractalpus" not in source.lower(), path.name
        assert _INVENTED_CAP_RE.search(source) is None, f"INVENTED_CAP in {path.name}"

        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top in stdlib_names or top == "smartscript_depot", (
                        f"Non-stdlib import {alias.name!r} in {path.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                top = node.module.split(".", 1)[0]
                assert top in stdlib_names or top == "smartscript_depot", (
                    f"Non-stdlib import {node.module!r} in {path.name}"
                )


def test_two_independent_builds_are_byte_identical(tmp_path: Path) -> None:
    src = tmp_path / "pack_src"
    _populate_tree(src)

    out_1 = tmp_path / "build_1" / "pack.tar.gz"
    out_2 = tmp_path / "build_2" / "pack.tar.gz"
    receipt_1 = facade.build_reproducible_pack_tarball(
        src,
        out_1,
        built_at_utc="2027-01-01T00:00:00+00:00",
    )
    receipt_2 = facade.build_reproducible_pack_tarball(
        src,
        out_2,
        built_at_utc="2027-01-02T12:00:00+00:00",
    )

    bytes_1 = out_1.read_bytes()
    bytes_2 = out_2.read_bytes()
    assert bytes_1 == bytes_2
    assert _SHA384_HEX_RE.match(receipt_1.sha384)
    assert receipt_1.sha384 == receipt_2.sha384
    assert receipt_1.sha384 == hashlib.sha384(bytes_1).hexdigest()
    assert receipt_1.manifest_entries == receipt_2.manifest_entries
    assert receipt_1.file_count == 4

    verif = facade.verify_reproducible_pack_tarball(
        src,
        out_1,
        expected_sha384=receipt_2.sha384,
    )
    assert verif.ok is True
    assert verif.errors == ()

    # Verify RFC 1952 gzip header and normalized tar member metadata.
    assert bytes_1[:2] == b"\x1f\x8b"
    assert bytes_1[3] & 0x08 == 0
    assert bytes_1[4:8] == b"\x00\x00\x00\x00"
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(bytes_1)), mode="r:") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        assert names == sorted(names)
        for member in members:
            assert member.mtime == 0
            assert member.uid == 0
            assert member.gid == 0
            assert member.uname == ""
            assert member.gname == ""
            assert member.mode == (0o755 if member.isdir() else 0o644)


def test_adversarial_differing_mtimes_and_creation_order_yield_identical_output(
    tmp_path: Path,
) -> None:
    tree_a = tmp_path / "tree_a"
    tree_b = tmp_path / "tree_b"
    _populate_tree(tree_a, reverse=False)
    _populate_tree(tree_b, reverse=True)

    base_ts = 1_600_000_000
    for idx, item in enumerate(sorted(tree_a.rglob("*"))):
        os.utime(item, (base_ts + idx * 97, base_ts + idx * 97))
    for idx, item in enumerate(sorted(tree_b.rglob("*"))):
        os.utime(item, (base_ts + 180_000_000 + idx * 313, base_ts + 180_000_000 + idx * 313))

    out_dir = tmp_path / "cross_out"
    receipt = facade.verify_cross_build_reproducibility(
        tree_a,
        tree_b,
        out_dir,
        reject_utf8_bom=True,
    )
    assert receipt.ok is True
    assert receipt.bit_identical is True
    assert receipt.zero_bom_verified is True
    assert receipt.build_a_sha384 == receipt.build_b_sha384
    assert (out_dir / "build_a.tar.gz").read_bytes() == (out_dir / "build_b.tar.gz").read_bytes()


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "",
        ".." + "/" + "escape.txt",
        "nested" + "/" + ".." + "/" + ".." + "/" + "escape.txt",
        "/" + "etc" + "/" + "passwd",
        "nested" + "/" + "." + "/" + "file.txt",
        "null" + "\x00" + "byte.txt",
        "trailing" + "/",
    ],
)
def test_adversarial_traversal_and_escape_paths_fail_closed(unsafe_path: str) -> None:
    with pytest.raises(facade.PackBuildError):
        facade._validate_rel_posix(unsafe_path)


def test_adversarial_tarball_with_traversal_member_fails_closed(tmp_path: Path) -> None:
    bad_member_name = ".." + "/" + "outside.txt"
    tar_path = tmp_path / "traversal.tar.gz"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        payload = b"escape-attempt\n"
        info = tarfile.TarInfo(name=bad_member_name)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with gzip.GzipFile(
        fileobj=tar_path.open("wb"),
        filename="",
        mode="wb",
        mtime=0,
        compresslevel=9,
    ) as gz:
        gz.write(tar_buf.getvalue())

    receipt = facade.verify_tarball_zero_bom(tar_path)
    assert receipt.ok is False
    assert any("traversal" in err.lower() or "unsafe" in err.lower() for err in receipt.errors)


def test_adversarial_symlink_escape_in_source_tree_fails_closed(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-pack\n", encoding="utf-8")

    src = tmp_path / "pack_with_escape"
    src.mkdir()
    (src / "ok.txt").write_text("ok\n", encoding="utf-8")
    escape_link = src / "escape.txt"
    try:
        os.symlink(outside, escape_link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation unavailable on this host: {exc}")

    with pytest.raises(facade.PackBuildError, match="Symlinks are not permitted"):
        facade.build_reproducible_pack_tarball(src, tmp_path / "blocked.tar.gz")

    tree_receipt = facade.verify_pack_tree_zero_bom(src)
    assert tree_receipt.ok is False
    assert any("symlink" in err.lower() for err in tree_receipt.errors)


def test_adversarial_sha384_tamper_and_sbom_third_party_gate(tmp_path: Path) -> None:
    src = tmp_path / "pack_src"
    _populate_tree(src)
    archive = tmp_path / "pack.tar.gz"
    receipt = facade.build_reproducible_pack_tarball(src, archive)

    wrong_digest = ("f" if receipt.sha384[0] != "f" else "0") + receipt.sha384[1:]
    verif_wrong = facade.verify_reproducible_pack_tarball(
        src,
        archive,
        expected_sha384=wrong_digest,
    )
    assert verif_wrong.ok is False
    assert any("mismatch" in err.lower() for err in verif_wrong.errors)

    target_file = src / "zeta.txt"
    target_file.write_bytes(b"zeta-tampered\n")
    verif_tampered = facade.verify_reproducible_pack_tarball(src, archive)
    assert verif_tampered.ok is False
    assert any("not reproducible" in err.lower() for err in verif_tampered.errors)

    baseline_sbom = {
        "components": [
            {
                "name": "smartscript-depot-core",
                "group": "smartscript-depot",
                "version": "1.0.0",
                "purl": "pkg:smartscript/smartscript-depot-core@1.0.0",
            }
        ]
    }
    target_sbom = {
        "components": [
            *baseline_sbom["components"],
            {
                "name": "unexpected-pkg",
                "group": "",
                "version": "0.1.0",
                "purl": "pkg:pypi/unexpected-pkg@0.1.0",
            },
        ]
    }
    sbom_report = facade.diff_cyclonedx_sboms(baseline_sbom, target_sbom)
    assert sbom_report.ok is False
    assert sbom_report.unexpected_third_party == ("pkg:pypi/unexpected-pkg@0.1.0",)
