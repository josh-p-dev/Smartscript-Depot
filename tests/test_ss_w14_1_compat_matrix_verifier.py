"""Tests for SS-W14-1 cross-org pack compatibility matrix & Python-version verifier."""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

import pytest

from smartscript_depot.core.dependency_resolver import (
    PackSpec,
    verify_pack_compatibility_matrix,
)
from smartscript_depot.registry.compat_matrix_verifier import (
    CompatMatrixError,
    PackCompatSpec,
    pack_compat_spec_from_pack_spec,
    verify_compatibility_matrix,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_compatible_multi_org_graph_passes() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="core", version="1.2.0", requires_python=">=3.11"),
        PackCompatSpec(
            org="org-b",
            name="adapter",
            version="2.0.0",
            requires_python=">=3.11,<3.14",
            dependencies={"org-a/core": "^1.0.0"},
        ),
        PackCompatSpec(
            org="org-c",
            name="app",
            version="0.5.0",
            requires_python=">=3.11",
            dependencies={"org-a/core": ">=1.1.0", "org-b/adapter": "~=2.0.0" if False else "^2.0.0"},
        ),
    ]
    report = verify_compatibility_matrix(specs, target_runtimes=((3, 11), (3, 12), (3, 13)))
    assert report.compatible is True
    assert report.compatible_runtimes == ((3, 11), (3, 12), (3, 13))
    assert report.incompatible_pairs == ()
    assert report.issues == ()
    assert report.generated_at.tzinfo == UTC
    payload = json.dumps(report.to_dict())
    assert '"compatible": true' in payload


def test_unsatisfiable_python_floor_fails_closed() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="future", version="1.0.0", requires_python=">=3.14"),
        PackCompatSpec(org="org-b", name="legacy", version="1.0.0", requires_python="<3.11"),
    ]
    report = verify_compatibility_matrix(specs, target_runtimes=((3, 11), (3, 12), (3, 13)))
    assert report.compatible is False
    assert report.compatible_runtimes == ()
    assert ("org-a/future", "3.11") in report.incompatible_pairs
    assert ("org-a/future", "3.12") in report.incompatible_pairs
    assert ("org-a/future", "3.13") in report.incompatible_pairs
    assert ("org-b/legacy", "3.11") in report.incompatible_pairs
    assert ("org-b/legacy", "3.12") in report.incompatible_pairs
    assert ("org-b/legacy", "3.13") in report.incompatible_pairs


def test_partial_runtime_incompatibility() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="modern", version="1.0.0", requires_python=">=3.12"),
    ]
    report = verify_compatibility_matrix(specs, target_runtimes=((3, 11), (3, 12), (3, 13)))
    assert report.compatible is False
    assert report.compatible_runtimes == ((3, 12), (3, 13))
    assert report.incompatible_pairs == (("org-a/modern", "3.11"),)
    assert report.issues[0].kind == "python_version_incompatible"


def test_wildcard_and_compatible_release_python_specs() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="wild", version="1.0.0", requires_python="==3.12.*"),
        PackCompatSpec(org="org-b", name="excl", version="1.0.0", requires_python="!=3.12.*"),
        PackCompatSpec(org="org-c", name="tilde", version="1.0.0", requires_python="~=3.11"),
    ]
    report = verify_compatibility_matrix(specs, target_runtimes=((3, 11), (3, 12), (3, 13)))
    assert report.compatible is False
    assert ("org-a/wild", "3.11") in report.incompatible_pairs
    assert ("org-a/wild", "3.13") in report.incompatible_pairs
    assert ("org-b/excl", "3.12") in report.incompatible_pairs
    assert ("org-c/tilde", "3.11") not in report.incompatible_pairs


def test_conflicting_cross_org_version_ranges_fail_closed() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="shared", version="2.0.0"),
        PackCompatSpec(
            org="org-b",
            name="left",
            version="1.0.0",
            dependencies={"org-a/shared": ">=1.0.0,<2.0.0"},
        ),
        PackCompatSpec(
            org="org-c",
            name="right",
            version="1.0.0",
            dependencies={"org-a/shared": ">=2.0.0,<3.0.0"},
        ),
    ]
    report = verify_compatibility_matrix(specs)
    assert report.compatible is False
    assert ("org-b/left", "org-a/shared") in report.incompatible_pairs
    assert ("org-c/right", "org-a/shared") in report.incompatible_pairs
    assert any(issue.kind == "cross_org_version_conflict" for issue in report.issues)


def test_missing_cross_org_dependency_fails_closed() -> None:
    specs = [
        PackCompatSpec(
            org="org-a",
            name="consumer",
            version="1.0.0",
            dependencies={"org-z/missing": ">=1.0.0"},
        ),
    ]
    report = verify_compatibility_matrix(specs)
    assert report.compatible is False
    assert report.incompatible_pairs == (("org-a/consumer", "org-z/missing"),)
    assert report.issues[0].kind == "missing_dependency"


def test_malformed_semver_and_invalid_python_constraint_fail_closed() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="bad-ver", version="not-semver"),
        PackCompatSpec(org="org-b", name="bad-py", version="1.0.0", requires_python=">=bad"),
        PackCompatSpec(org="", name="empty-org", version="1.0.0"),
    ]
    report = verify_compatibility_matrix(specs)
    assert report.compatible is False
    assert len(report.issues) == 3
    assert all(issue.kind == "invalid_spec" for issue in report.issues)


def test_duplicate_pack_fails_closed() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="dup", version="1.0.0"),
        PackCompatSpec(org="ORG-A", name="DUP", version="2.0.0"),
    ]
    report = verify_compatibility_matrix(specs)
    assert report.compatible is False
    assert report.issues[0].kind == "duplicate_pack"


def test_strict_mode_raises_compat_matrix_error() -> None:
    specs = [
        PackCompatSpec(org="org-a", name="broken", version="1.0.0", requires_python=">=3.14"),
    ]
    with pytest.raises(CompatMatrixError) as exc_info:
        verify_compatibility_matrix(specs, strict=True)
    assert exc_info.value.report.compatible is False
    assert ("org-a/broken", "3.11") in exc_info.value.report.incompatible_pairs


def test_lazy_wrapper_and_pack_spec_converter() -> None:
    pack = PackSpec(
        name="acme/worker",
        version="1.0.0",
        dependencies={"acme/core": ">=1.0.0"},
        uses=("acme/helper@>=0.1.0",),
    )
    compat = pack_compat_spec_from_pack_spec(pack, requires_python=">=3.11")
    assert compat.org == "acme"
    assert compat.name == "worker"
    assert compat.dependencies == {"acme/core": ">=1.0.0", "acme/helper": ">=0.1.0"}

    core = PackCompatSpec(org="acme", name="core", version="1.0.0")
    helper = PackCompatSpec(org="acme", name="helper", version="0.2.0")
    report = verify_pack_compatibility_matrix([compat, core, helper])
    assert report.compatible is True


def test_repo_invariants_router_ceiling_and_zero_coupling() -> None:
    router = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    loc = len(router.read_text(encoding="utf-8").splitlines())
    assert loc <= 250

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "import fractalpus" not in text, f"Forbidden import in {py_file}"
        assert "from fractalpus" not in text, f"Forbidden import in {py_file}"
