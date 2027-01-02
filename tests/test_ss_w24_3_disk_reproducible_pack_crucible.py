"""Behavioral and adversarial tests for SS-W24-3 (#293) disk reproducible pack crucible."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.disk_reproducible_pack_crucible import (
    VERIFICATION_TIER,
    DiskReproduciblePackCrucibleReceipt,
    main,
    run_disk_reproducible_pack_crucible,
)
from smartscript_depot.packaging.reproducible_pack_builder import (
    UTF8_BOM,
    CrossBuildReproducibilityReceipt,
    PackBuildError,
    PackZeroBomReceipt,
    build_reproducible_pack_tarball,
    verify_cross_build_reproducibility,
    verify_pack_tree_zero_bom,
    verify_reproducible_pack_tarball,
    verify_tarball_zero_bom,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_INVENTED_CAP_RE = re.compile(
    r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_WORKERS|MAX_TABS|clamp_[a-z_]*concurrency)\b"
)
_ETA_RE = re.compile(r"\bETA\b", re.IGNORECASE)


def test_run_disk_reproducible_pack_crucible_passes_end_to_end() -> None:
    receipt = run_disk_reproducible_pack_crucible()
    assert isinstance(receipt, DiskReproduciblePackCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.bit_identical is True
    assert receipt.verification_tier == VERIFICATION_TIER == "live_verified_disk_crucible"
    assert _SHA384_HEX_RE.match(receipt.build_a_sha384)
    assert _SHA384_HEX_RE.match(receipt.build_b_sha384)
    assert receipt.build_a_sha384 == receipt.build_b_sha384
    assert receipt.archive_size_bytes > 0
    assert receipt.file_count == 8
    assert receipt.zero_bom_clean_verified is True
    assert receipt.bom_injection_rejected is True
    assert receipt.bom_tarball_rejected is True
    assert len(receipt.bom_detected_paths) >= 1
    assert receipt.mtime_delta_seconds > 0
    assert 0 < receipt.do_router_loc <= 250
    assert receipt.failure_reason is None

    parsed = json.loads(receipt.to_json())
    assert parsed["passed"] is True
    assert parsed["build_a_sha384"] == receipt.build_a_sha384


def test_cli_main_emits_passing_json_receipt(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["--pack-file-count", "5", "--indent", "0"])
    assert rc == 0
    stdout = capsys.readouterr().out
    payload = json.loads(stdout)
    assert payload["passed"] is True
    assert payload["file_count"] == 5
    assert payload["verification_tier"] == "live_verified_disk_crucible"


def test_run_crucible_invalid_file_count_fails_closed() -> None:
    receipt = run_disk_reproducible_pack_crucible(pack_file_count=0)
    assert receipt.passed is False
    assert receipt.failure_reason is not None


def test_cross_build_scrambled_order_and_mtimes_are_bit_identical(tmp_path: Path) -> None:
    files = [
        ("a.txt", b"alpha\n"),
        ("nested/b.json", b'{"b": 2}\n'),
        ("nested/deep/c.py", b"C = 3\n"),
    ]
    tree_a = tmp_path / "tree_a"
    tree_b = tmp_path / "tree_b"

    for rel, data in files:
        p = tree_a / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    for item in tree_a.rglob("*"):
        os.utime(item, (1_650_000_000, 1_650_000_000))

    for rel, data in reversed(files):
        p = tree_b / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    for item in tree_b.rglob("*"):
        os.utime(item, (1_780_000_000, 1_780_000_000))

    out_dir = tmp_path / "out"
    receipt = verify_cross_build_reproducibility(tree_a, tree_b, out_dir, reject_utf8_bom=True)
    assert isinstance(receipt, CrossBuildReproducibilityReceipt)
    assert receipt.ok is True
    assert receipt.bit_identical is True
    assert receipt.zero_bom_verified is True
    assert receipt.build_a_sha384 == receipt.build_b_sha384
    assert receipt.errors == ()
    assert (out_dir / "build_a.tar.gz").read_bytes() == (out_dir / "build_b.tar.gz").read_bytes()
    assert receipt.to_dict()["ok"] is True


def test_cross_build_single_byte_divergence_fails_closed(tmp_path: Path) -> None:
    tree_a = tmp_path / "tree_a"
    tree_b = tmp_path / "tree_b"
    (tree_a / "sub").mkdir(parents=True)
    (tree_b / "sub").mkdir(parents=True)

    (tree_a / "sub" / "data.txt").write_bytes(b"payload-v1\n")
    (tree_b / "sub" / "data.txt").write_bytes(b"payload-v2\n")

    receipt = verify_cross_build_reproducibility(
        tree_a,
        tree_b,
        tmp_path / "out",
        reject_utf8_bom=True,
    )
    assert receipt.ok is False
    assert receipt.bit_identical is False
    assert receipt.build_a_sha384 != receipt.build_b_sha384
    assert any("diverged" in err.lower() for err in receipt.errors)


def test_utf8_bom_rejected_on_tree_build_and_tarball_scan(tmp_path: Path) -> None:
    pack_dir = tmp_path / "bom_pack"
    nested = pack_dir / "packs" / "nested"
    nested.mkdir(parents=True)
    (pack_dir / "clean.txt").write_bytes(b"clean\n")
    (nested / "contaminated.json").write_bytes(UTF8_BOM + b'{"bad": true}\n')

    tree_receipt = verify_pack_tree_zero_bom(pack_dir)
    assert isinstance(tree_receipt, PackZeroBomReceipt)
    assert tree_receipt.ok is False
    assert tree_receipt.scanned_files == 2
    assert tree_receipt.bom_paths == ("packs/nested/contaminated.json",)
    assert tree_receipt.to_dict()["ok"] is False

    with pytest.raises(PackBuildError, match="UTF-8 BOM detected"):
        build_reproducible_pack_tarball(
            pack_dir,
            tmp_path / "blocked.tar.gz",
            reject_utf8_bom=True,
        )

    unrestricted_archive = tmp_path / "contaminated.tar.gz"
    build_reproducible_pack_tarball(pack_dir, unrestricted_archive, reject_utf8_bom=False)

    verify_verdict = verify_reproducible_pack_tarball(
        pack_dir,
        unrestricted_archive,
        reject_utf8_bom=True,
    )
    assert verify_verdict.ok is False
    assert any("UTF-8 BOM" in err for err in verify_verdict.errors)

    tarball_receipt = verify_tarball_zero_bom(unrestricted_archive)
    assert tarball_receipt.ok is False
    assert tarball_receipt.scanned_files == 2
    assert tarball_receipt.bom_paths == ("packs/nested/contaminated.json",)

    missing_receipt = verify_tarball_zero_bom(tmp_path / "missing.tar.gz")
    assert missing_receipt.ok is False
    assert any("does not exist" in err.lower() for err in missing_receipt.errors)


def test_repo_invariants_do_router_and_hygiene() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250, f"do_router.py exceeded 250 LOC: {len(router_lines)}"

    checked_paths = [
        REPO_ROOT / "src" / "smartscript_depot" / "packaging" / "reproducible_pack_builder.py",
        REPO_ROOT / "src" / "smartscript_depot" / "benchmarks" / "disk_reproducible_pack_crucible.py",
    ]
    for path in checked_paths:
        text = path.read_text(encoding="utf-8")
        assert "import fractalpus" not in text
        assert "from fractalpus" not in text
        assert _INVENTED_CAP_RE.search(text) is None, f"INVENTED_CAP found in {path.name}"
        assert _ETA_RE.search(text) is None, f"ETA string found in {path.name}"
