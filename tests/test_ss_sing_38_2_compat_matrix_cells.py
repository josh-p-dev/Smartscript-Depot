"""Behavioral and adversarial tests for SS-SING-38-2 _compat_matrix_cells decomposition."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

from smartscript_depot.core.dependency_resolver import SemVer
from smartscript_depot.registry import compat_matrix_verifier as facade
from smartscript_depot.registry._compat_matrix_cells import (
    _compile_python_spec,
    _format_runtime,
    _normalize_python_clause,
    _normalize_runtimes,
    evaluate_compatibility_matrix,
    format_compat_report_json,
    format_compat_report_text,
    load_manifest_specs_from_target,
)
from smartscript_depot.registry.compat_matrix_verifier import (
    CompatibilityIssue,
    CompatMatrixError,
    CompatMatrixReport,
    CompatUpgradeDiff,
    CompatUpgradeIssue,
    PackCompatSpec,
    diff_pack_compat_specs,
    pack_compat_spec_from_pack_spec,
    verify_compatibility_matrix,
    verify_compatibility_matrix_from_disk,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_FACADE_PATH = REPO_ROOT / "src" / "smartscript_depot" / "registry" / "compat_matrix_verifier.py"
_CELLS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "registry" / "_compat_matrix_cells"
_FACADE_MAX_LOC = 450
_EXPECTED_PUBLIC_EXPORTS = {
    "CompatMatrixError",
    "CompatMatrixReport",
    "CompatUpgradeDiff",
    "CompatUpgradeIssue",
    "CompatibilityIssue",
    "PackCompatSpec",
    "diff_pack_compat_specs",
    "pack_compat_spec_from_pack_spec",
    "verify_compatibility_matrix",
    "verify_compatibility_matrix_from_disk",
}


def _strip_timestamp(report: CompatMatrixReport) -> dict[str, object]:
    payload = report.to_dict()
    payload.pop("generated_at", None)
    return payload


def _write_sealed_manifest(path: Path, payload: dict[str, object]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha384(canonical).hexdigest()
    sealed = dict(payload)
    sealed["sha384"] = digest
    path.write_text(json.dumps(sealed, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    return digest


def test_public_api_parity_facade_loc_and_cell_structure() -> None:
    assert set(facade.__all__) == _EXPECTED_PUBLIC_EXPORTS
    for name in _EXPECTED_PUBLIC_EXPORTS:
        assert hasattr(facade, name), f"Missing exported symbol: {name}"

    facade_loc = len(_FACADE_PATH.read_text(encoding="utf-8").splitlines())
    assert 0 < facade_loc <= _FACADE_MAX_LOC, f"Facade LOC {facade_loc} exceeds {_FACADE_MAX_LOC}"

    expected_cells = {"__init__.py", "semver_rules.py", "matrix_eval.py", "report_io.py"}
    actual_cells = {p.name for p in _CELLS_DIR.glob("*.py")}
    assert expected_cells.issubset(actual_cells)

    for py_file in [_FACADE_PATH, *sorted(_CELLS_DIR.glob("*.py"))]:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("fractalpus")
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith("fractalpus")


def test_public_symbols_match_expected_types() -> None:
    assert issubclass(CompatMatrixError, Exception)
    assert callable(diff_pack_compat_specs)
    assert callable(pack_compat_spec_from_pack_spec)
    assert callable(verify_compatibility_matrix)
    assert callable(verify_compatibility_matrix_from_disk)
    assert CompatibilityIssue.__name__ == "CompatibilityIssue"
    assert CompatUpgradeIssue.__name__ == "CompatUpgradeIssue"
    assert CompatUpgradeDiff.__name__ == "CompatUpgradeDiff"


def test_deterministic_semver_precedence_and_python_rules() -> None:
    ordered_versions = [
        "0.9.0",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-beta",
        "1.0.0",
        "1.0.1",
        "1.2.0",
        "2.0.0",
    ]
    parsed = [SemVer.parse(v) for v in ordered_versions]
    reversed_parsed = list(reversed(parsed))
    assert parsed == sorted(reversed_parsed)
    assert SemVer.parse("1.0.0+build.1") == SemVer.parse("1.0.0+build.2")

    assert _format_runtime((3, 12)) == "3.12"
    assert _normalize_runtimes(((3, 11), (3, 12), (3, 11), (3, 13))) == ((3, 11), (3, 12), (3, 13))

    py_compat = _compile_python_spec(">=3.11,<3.14,!=3.12.*")
    assert py_compat.matches(SemVer(3, 11, 0)) is True
    assert py_compat.matches(SemVer(3, 12, 5)) is False
    assert py_compat.matches(SemVer(3, 13, 0)) is True
    assert py_compat.matches(SemVer(3, 14, 0)) is False

    assert _compile_python_spec("*").matches(SemVer(3, 11, 0)) is True
    assert _normalize_python_clause("~=3.11") == ([">=3.11.0", "<4.0.0"], None)
    assert _normalize_python_clause("~=3.11.4") == ([">=3.11.4", "<3.12.0"], None)

    with pytest.raises(ValueError, match="Empty Python version"):
        _normalize_python_clause("   ")
    with pytest.raises(ValueError, match="Wildcard version"):
        _normalize_python_clause(">=3.11.*")
    with pytest.raises(TypeError, match="must be a string"):
        _compile_python_spec(311)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid runtime tuple"):
        _normalize_runtimes(((3, 11, 0),))  # type: ignore[arg-type]


def test_conflicting_major_version_ranges_fail_closed_deterministically() -> None:
    specs_a = [
        PackCompatSpec(org="org-core", name="kernel", version="2.3.0"),
        PackCompatSpec(
            org="org-left",
            name="plugin-a",
            version="1.0.0",
            dependencies={"org-core/kernel": "^1.0.0"},
        ),
        PackCompatSpec(
            org="org-right",
            name="plugin-b",
            version="1.0.0",
            dependencies={"org-core/kernel": "^2.0.0"},
        ),
    ]
    specs_b = list(reversed(specs_a))
    report_a = verify_compatibility_matrix(specs_a)
    report_b = verify_compatibility_matrix(specs_b)

    assert report_a.compatible is False
    assert _strip_timestamp(report_a) == _strip_timestamp(report_b)
    assert ("org-left/plugin-a", "org-core/kernel") in report_a.incompatible_pairs
    assert ("org-right/plugin-b", "org-core/kernel") in report_a.incompatible_pairs
    assert any(i.kind == "cross_org_version_conflict" for i in report_a.issues)


def test_malformed_semver_strings_and_invalid_constraints_fail_closed() -> None:
    bad_specs = [
        PackCompatSpec(org="org-a", name="empty-ver", version=""),
        PackCompatSpec(org="org-a", name="bad-alpha", version="1.two.3"),
        PackCompatSpec(org="org-a", name="leading-zero", version="01.2.3"),
        PackCompatSpec(org="org-a", name="missing-patch", version="1.2"),
        PackCompatSpec(org="org-a", name="bad-py", version="1.0.0", requires_python=">>3.11"),
        PackCompatSpec(
            org="org-a",
            name="bad-dep-constraint",
            version="1.0.0",
            dependencies={"org-a/other": "not-a-constraint"},
        ),
        PackCompatSpec(
            org="org-a",
            name="empty-dep-name",
            version="1.0.0",
            dependencies={"  ": ">=1.0.0"},
        ),
        PackCompatSpec(org="org-a", name="other", version="1.0.0"),
    ]
    report = verify_compatibility_matrix(bad_specs)
    assert report.compatible is False
    invalid_packs = {i.pack for i in report.issues if i.kind == "invalid_spec"}
    assert invalid_packs == {
        "org-a/empty-ver",
        "org-a/bad-alpha",
        "org-a/leading-zero",
        "org-a/missing-patch",
        "org-a/bad-py",
        "org-a/bad-dep-constraint",
        "org-a/empty-dep-name",
    }


def test_cyclic_compatibility_edges_fail_closed_deterministically() -> None:
    self_cycle = verify_compatibility_matrix(
        [PackCompatSpec(org="org-a", name="self", version="1.0.0", dependencies={"org-a/self": ">=1.0.0"})]
    )
    assert self_cycle.compatible is False
    assert any(
        i.kind == "cyclic_dependency" and "org-a/self -> org-a/self" in i.detail
        for i in self_cycle.issues
    )
    assert ("org-a/self", "org-a/self") in self_cycle.incompatible_pairs

    ring = [
        PackCompatSpec(org="org-c", name="gamma", version="1.0.0", dependencies={"org-a/alpha": "^1.0.0"}),
        PackCompatSpec(org="org-a", name="alpha", version="1.0.0", dependencies={"org-b/beta": "^1.0.0"}),
        PackCompatSpec(org="org-b", name="beta", version="1.0.0", dependencies={"org-c/gamma": "^1.0.0"}),
        PackCompatSpec(org="org-ok", name="leaf", version="1.0.0"),
    ]
    report_1 = verify_compatibility_matrix(ring)
    report_2 = verify_compatibility_matrix(list(reversed(ring)))
    assert report_1.compatible is False
    assert _strip_timestamp(report_1) == _strip_timestamp(report_2)
    cycle_issues = [i for i in report_1.issues if i.kind == "cyclic_dependency"]
    assert len(cycle_issues) == 1
    assert cycle_issues[0].pack == "org-a/alpha"
    assert cycle_issues[0].target == "org-b/beta"
    assert "org-a/alpha -> org-b/beta -> org-c/gamma -> org-a/alpha" in cycle_issues[0].detail

    with pytest.raises(CompatMatrixError) as exc_info:
        verify_compatibility_matrix(ring, strict=True)
    assert any(i.kind == "cyclic_dependency" for i in exc_info.value.report.issues)


def test_diamond_dag_and_deep_chain_do_not_false_positive_cycle() -> None:
    diamond = [
        PackCompatSpec(
            org="org-a",
            name="root",
            version="1.0.0",
            dependencies={"org-a/left": "^1.0.0", "org-a/right": "^1.0.0"},
        ),
        PackCompatSpec(org="org-a", name="left", version="1.0.0", dependencies={"org-a/base": "^1.0.0"}),
        PackCompatSpec(org="org-a", name="right", version="1.0.0", dependencies={"org-a/base": "^1.0.0"}),
        PackCompatSpec(org="org-a", name="base", version="1.0.0"),
    ]
    diamond_report = verify_compatibility_matrix(diamond)
    assert diamond_report.compatible is True
    assert diamond_report.issues == ()

    depth = 1200
    chain = [
        PackCompatSpec(
            org="org-d",
            name=f"n{idx:04d}",
            version="1.0.0",
            dependencies={f"org-d/n{idx + 1:04d}": "^1.0.0"} if idx + 1 < depth else {},
        )
        for idx in range(depth)
    ]
    chain_report = evaluate_compatibility_matrix(chain)
    assert chain_report.compatible is True
    assert len(chain_report.checked_packs) == depth


def test_report_io_sha384_and_json_text_formatters(tmp_path: Path) -> None:
    manifest = tmp_path / "org.compat.json"
    _write_sealed_manifest(
        manifest,
        {
            "org": "org-x",
            "packs": [
                {"name": "core", "version": "1.0.0", "requires_python": ">=3.11", "dependencies": {}},
                {
                    "name": "app",
                    "version": "1.0.0",
                    "requires_python": ">=3.12",
                    "dependencies": {"core": "^1.0.0"},
                },
            ],
        },
    )
    loaded = load_manifest_specs_from_target(manifest, verify_digest=True)
    assert len(loaded) == 2

    report = verify_compatibility_matrix_from_disk(manifest, verify_digest=True)
    assert report.compatible is False
    json_out = format_compat_report_json(report)
    parsed = json.loads(json_out)
    assert parsed["compatible"] is False
    assert parsed["compatible_runtimes"] == ["3.12", "3.13"]

    text_out = format_compat_report_text(report)
    assert "Compatibility matrix: INCOMPATIBLE" in text_out
    assert "python_version_incompatible" in text_out
    assert "org-x/app" in text_out
    assert "[py 3.11]" in text_out

    with pytest.raises(FileNotFoundError):
        load_manifest_specs_from_target(tmp_path / "missing.json")
