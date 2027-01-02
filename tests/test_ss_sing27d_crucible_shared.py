"""Behavioral and deduplication tests for ``benchmarks._crucible_shared``."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from smartscript_depot.benchmarks import (
    _crucible_shared,
    airgap_install_crucible,
    dag_algebra_crucible,
    disk_mirror_heal_crucible,
    disk_reproducible_pack_crucible,
    federated_execution_crucible,
    rollback_recovery_crucible,
    verdict_provenance_crucible,
)

_BENCHMARKS_DIR = Path(__file__).resolve().parents[1] / "src" / "smartscript_depot" / "benchmarks"
_CENTRALIZED_HELPERS = frozenset(
    {
        "_canonical_json_bytes",
        "_count_do_router_loc",
        "_count_stray_tmp_files",
        "_flip_single_byte",
        "_is_sha384_hex",
        "_is_valid_sha384_hex",
        "_measure_do_router_loc",
        "_sha384_hex",
        "_utc_now_iso",
    }
)


def test_build_crucible_parser_defaults_and_override() -> None:
    parser = _crucible_shared.build_crucible_parser("Test crucible")
    assert parser.description == "Test crucible"
    assert parser.parse_args([]).indent == 2
    assert parser.parse_args(["--indent", "4"]).indent == 4

    custom = _crucible_shared.build_crucible_parser("Custom", indent_default=0)
    assert custom.parse_args([]).indent == 0


def test_canonical_json_bytes_deterministic() -> None:
    raw = {"b": "caf\u00e9", "a": [2, 1]}
    encoded = _crucible_shared.canonical_json_bytes(raw)
    assert encoded == b'{"a":[2,1],"b":"caf\\u00e9"}'


def test_count_do_router_loc_default_and_fail_closed(tmp_path: Path) -> None:
    loc = _crucible_shared.count_do_router_loc()
    assert 0 < loc <= _crucible_shared.DO_ROUTER_MAX_LOC

    assert _crucible_shared.count_do_router_loc(tmp_path) == 0

    router = tmp_path / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router.parent.mkdir(parents=True)
    router.write_text("a = 1\nb = 2\n", encoding="utf-8")
    assert _crucible_shared.count_do_router_loc(tmp_path) == 2


def test_count_stray_tmp_files_across_roots(tmp_path: Path) -> None:
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    missing = tmp_path / "missing"
    (root_a / "nested").mkdir(parents=True)
    root_b.mkdir(parents=True)
    (root_a / "nested" / "one.tmp").write_text("x", encoding="utf-8")
    (root_a / "keep.json").write_text("{}", encoding="utf-8")
    (root_b / "two.tmp").write_text("y", encoding="utf-8")

    assert _crucible_shared.count_stray_tmp_files(root_a) == 1
    assert _crucible_shared.count_stray_tmp_files(root_a, root_b, missing) == 2
    assert _crucible_shared.count_stray_tmp_files(missing) == 0


def test_flip_single_byte_empty_and_roundtrip() -> None:
    assert _crucible_shared.flip_single_byte(b"") == b"\x01"
    sample = b"hello world"
    flipped = _crucible_shared.flip_single_byte(sample)
    assert flipped != sample
    assert len(flipped) == len(sample)
    assert _crucible_shared.flip_single_byte(flipped) == sample


def test_sha384_hex_and_validator() -> None:
    digest = _crucible_shared.sha384_hex(b"smartscript")
    assert digest == hashlib.sha384(b"smartscript").hexdigest()
    assert _crucible_shared.is_sha384_hex(digest) is True
    assert _crucible_shared.is_sha384_hex(digest.upper()) is False
    assert _crucible_shared.is_sha384_hex(digest[:-1]) is False
    assert _crucible_shared.is_sha384_hex("z" * _crucible_shared.SHA384_HEX_LEN) is False
    assert _crucible_shared.is_sha384_hex(123) is False


def test_utc_now_iso_format() -> None:
    ts = _crucible_shared.utc_now_iso()
    assert ts.endswith("Z")
    assert "T" in ts


def test_crucible_modules_reexport_shared_identities() -> None:
    assert airgap_install_crucible._count_do_router_loc is _crucible_shared.count_do_router_loc
    assert dag_algebra_crucible._is_sha384_hex is _crucible_shared.is_sha384_hex
    assert disk_mirror_heal_crucible._measure_do_router_loc is _crucible_shared.count_do_router_loc
    assert disk_mirror_heal_crucible._canonical_json_bytes is _crucible_shared.canonical_json_bytes
    assert disk_mirror_heal_crucible._flip_single_byte is _crucible_shared.flip_single_byte
    assert disk_mirror_heal_crucible._sha384_hex is _crucible_shared.sha384_hex
    assert disk_mirror_heal_crucible._count_stray_tmp_files is _crucible_shared.count_stray_tmp_files
    assert disk_reproducible_pack_crucible._is_valid_sha384_hex is _crucible_shared.is_sha384_hex
    assert federated_execution_crucible._utc_now_iso is _crucible_shared.utc_now_iso
    assert rollback_recovery_crucible._canonical_json_bytes is _crucible_shared.canonical_json_bytes
    assert verdict_provenance_crucible._is_sha384_hex is _crucible_shared.is_sha384_hex


def test_no_duplicate_helper_defs_or_fractalpus_imports_in_crucibles() -> None:
    crucible_files = sorted(_BENCHMARKS_DIR.glob("*_crucible.py"))
    assert len(crucible_files) >= 20

    redefinitions: list[str] = []
    forbidden_imports: list[str] = []
    for path in crucible_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in _CENTRALIZED_HELPERS:
                redefinitions.append(f"{path.name}:{node.name}")
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("fractalpus"):
                forbidden_imports.append(f"{path.name}:{node.module}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("fractalpus"):
                        forbidden_imports.append(f"{path.name}:{alias.name}")

    assert redefinitions == []
    assert forbidden_imports == []
