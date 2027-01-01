"""Tests for deterministic pure-stdlib SemVer dependency resolver and conflict graph."""

from __future__ import annotations

import itertools

import pytest

from smartscript_depot.core.dag import DagManifest, DagValidationError
from smartscript_depot.core.dependency_resolver import (
    DependencyCycleError,
    PackSpec,
    SemVer,
    VersionConflictError,
    VersionConstraint,
    intersect_constraints,
    resolve_dependencies,
)
from smartscript_depot.core.ref_resolver import StepRefResolver

_SCALE_NODE_COUNT = 10_000


def test_semver_parsing_and_precedence() -> None:
    """SemVer 2.0.0 precedence handles major/minor/patch, prerelease, and build metadata."""
    versions = [
        SemVer.parse("1.0.0-alpha"),
        SemVer.parse("1.0.0-alpha.1"),
        SemVer.parse("1.0.0-alpha.beta"),
        SemVer.parse("1.0.0-beta"),
        SemVer.parse("1.0.0-beta.2"),
        SemVer.parse("1.0.0-beta.11"),
        SemVer.parse("1.0.0-rc.1"),
        SemVer.parse("1.0.0"),
        SemVer.parse("1.0.1"),
        SemVer.parse("1.1.0"),
        SemVer.parse("2.0.0"),
    ]
    for left, right in itertools.pairwise(versions):
        assert left < right
        assert right > left
        assert left != right

    assert SemVer.parse("1.2.3+build.1") == SemVer.parse("1.2.3+build.2")
    assert str(SemVer.parse("1.2.3-rc.1+sha.abc")) == "1.2.3-rc.1+sha.abc"


@pytest.mark.parametrize(
    ("spec", "matching", "non_matching"),
    [
        ("1.2.3", ["1.2.3"], ["1.2.2", "1.2.4", "1.2.3-alpha"]),
        ("=1.2.3", ["1.2.3"], ["1.2.4"]),
        ("==1.2.3", ["1.2.3"], ["1.2.2"]),
        ("!=1.2.3", ["1.2.2", "1.2.4"], ["1.2.3"]),
        (">=1.2.0", ["1.2.0", "1.2.1", "2.0.0"], ["1.1.9", "1.2.0-rc.1"]),
        (">1.2.0", ["1.2.1", "2.0.0"], ["1.2.0", "1.1.9"]),
        ("<=1.2.0", ["1.0.0", "1.2.0"], ["1.2.1", "2.0.0"]),
        ("<1.2.0", ["1.1.9", "1.2.0-alpha"], ["1.2.0", "1.2.1"]),
        ("^1.2.3", ["1.2.3", "1.5.0", "1.9.9"], ["1.2.2", "2.0.0"]),
        ("^0.2.3", ["0.2.3", "0.2.9"], ["0.2.2", "0.3.0", "1.0.0"]),
        ("^0.0.3", ["0.0.3"], ["0.0.2", "0.0.4", "0.1.0"]),
        ("~1.2.3", ["1.2.3", "1.2.9"], ["1.2.2", "1.3.0", "2.0.0"]),
        ("~1.2", ["1.2.0", "1.2.5"], ["1.1.9", "1.3.0"]),
        ("*", ["0.0.1", "1.2.3", "9.9.9"], []),
        ("", ["0.0.1", "1.2.3"], []),
        (">=1.2.0,<2.0.0", ["1.2.0", "1.5.4", "1.9.9"], ["1.1.9", "2.0.0"]),
        (">=1.0.0,!=1.5.0,<2.0.0", ["1.0.0", "1.4.9", "1.5.1"], ["1.5.0", "2.0.0"]),
    ],
)
def test_semver_constraint_operators(
    spec: str, matching: list[str], non_matching: list[str]
) -> None:
    """All required SemVer constraint operators and compound ranges match accurately."""
    constraint = VersionConstraint.parse(spec)
    for ver in matching:
        assert constraint.satisfies(ver), f"Expected {ver} to satisfy {spec!r}"
    for ver in non_matching:
        assert not constraint.satisfies(ver), f"Expected {ver} NOT to satisfy {spec!r}"


def test_intersect_constraints_combines_clauses() -> None:
    """Constraint intersection narrows to the overlap of all clauses."""
    combined = intersect_constraints([">=1.0.0,<3.0.0", "^1.5.0", "!=1.8.0"])
    assert combined.satisfies("1.5.0")
    assert combined.satisfies("1.9.0")
    assert not combined.satisfies("1.4.9")
    assert not combined.satisfies("1.8.0")
    assert not combined.satisfies("2.0.0")


def test_diamond_graph_deterministic_highest_compatible_across_permutations() -> None:
    """Diamond graph resolves to highest compatible version independent of input order."""
    base_packs = [
        PackSpec(name="app", version="1.0.0", uses=("left@^1.0.0", "right@^1.0.0")),
        PackSpec(name="left", version="1.2.0", dependencies={"shared": ">=1.2.0,<2.0.0"}),
        PackSpec(name="right", version="1.1.0", dependencies={"shared": "~1.4.0"}),
        PackSpec(name="shared", version="1.2.0"),
        PackSpec(name="shared", version="1.4.0"),
        PackSpec(name="shared", version="1.4.5"),
        PackSpec(name="shared", version="1.5.0"),
        PackSpec(name="shared", version="2.0.0"),
    ]

    expected_versions = {
        "shared": "1.4.5",
        "left": "1.2.0",
        "right": "1.1.0",
        "app": "1.0.0",
    }
    expected_order = ("shared", "left", "right", "app")

    permutations = [
        base_packs,
        list(reversed(base_packs)),
        [base_packs[5], base_packs[2], base_packs[0], base_packs[7], base_packs[1], base_packs[3], base_packs[6], base_packs[4]],
    ]
    for ordering in permutations:
        res = resolve_dependencies(ordering, roots={"app": "^1.0.0"})
        assert res.resolved_versions == expected_versions
        assert res.order == expected_order


def test_downgrade_purges_stale_constraints_and_orphan_dependencies() -> None:
    """When a later sibling downgrades a shared dep, stale constraints and orphans are pruned."""
    packs = [
        PackSpec(name="app", version="1.0.0", uses=("a@^1.0.0", "z@^1.0.0")),
        PackSpec(name="a", version="1.0.0", dependencies={"shared": ">=1.0.0"}),
        PackSpec(name="z", version="1.0.0", dependencies={"shared": "<2.0.0"}),
        PackSpec(
            name="shared",
            version="2.0.0",
            dependencies={"only_v2": "^1.0.0", "leaf": ">=2.0.0"},
        ),
        PackSpec(name="shared", version="1.5.0", dependencies={"leaf": "^1.0.0"}),
        PackSpec(name="only_v2", version="1.0.0"),
        PackSpec(name="leaf", version="1.2.0"),
        PackSpec(name="leaf", version="2.0.0"),
    ]
    res = resolve_dependencies(packs, roots={"app": "^1.0.0"})
    assert res.resolved_versions == {
        "leaf": "1.2.0",
        "shared": "1.5.0",
        "a": "1.0.0",
        "z": "1.0.0",
        "app": "1.0.0",
    }
    assert "only_v2" not in res.order
    assert "only_v2" not in res.resolved_versions


def test_cycle_detection_two_node_three_node_and_self_loop() -> None:
    """Cyclic graphs (2-node, 3-node, self-loop) fail closed with DependencyCycleError."""
    two_node = [
        PackSpec(name="a", version="1.0.0", uses=("b@>=1.0.0",)),
        PackSpec(name="b", version="1.0.0", uses=("a@>=1.0.0",)),
    ]
    with pytest.raises(DependencyCycleError) as exc_two:
        resolve_dependencies(two_node, roots={"a": "^1.0.0"})
    assert isinstance(exc_two.value, DagValidationError)
    assert exc_two.value.cycle == ("a", "b", "a")
    assert "a -> b -> a" in str(exc_two.value)

    three_node = [
        PackSpec(name="a", version="1.0.0", extends=("b@^1.0.0",)),
        PackSpec(name="b", version="1.0.0", uses=("c@^1.0.0",)),
        PackSpec(name="c", version="1.0.0", dependencies={"a": "^1.0.0"}),
    ]
    with pytest.raises(DependencyCycleError) as exc_three:
        resolve_dependencies(three_node, roots={"a": "^1.0.0"})
    assert exc_three.value.cycle == ("a", "b", "c", "a")
    assert "a -> b -> c -> a" in str(exc_three.value)

    self_loop = [
        PackSpec(name="solo", version="1.0.0", uses=("solo@^1.0.0",)),
    ]
    with pytest.raises(DependencyCycleError) as exc_self:
        resolve_dependencies(self_loop, roots={"solo": "^1.0.0"})
    assert exc_self.value.cycle == ("solo", "solo")
    assert "solo -> solo" in str(exc_self.value)


def test_incompatible_constraints_raise_version_conflict_error() -> None:
    """Diamond version conflicts fail closed naming package, all requirers, and constraints."""
    packs = [
        PackSpec(name="app", version="1.0.0", uses=("left@^1.0.0", "right@^1.0.0")),
        PackSpec(name="left", version="1.0.0", dependencies={"core": ">=2.0.0"}),
        PackSpec(name="right", version="1.0.0", dependencies={"core": "<2.0.0"}),
        PackSpec(name="core", version="1.5.0"),
        PackSpec(name="core", version="2.1.0"),
    ]
    with pytest.raises(VersionConflictError) as exc_info:
        resolve_dependencies(packs, roots={"app": "^1.0.0"})

    err = exc_info.value
    assert isinstance(err, DagValidationError)
    assert err.package == "core"
    assert ("left@1.0.0", ">=2.0.0") in err.requirements
    assert ("right@1.0.0", "<2.0.0") in err.requirements
    msg = str(err)
    assert "core" in msg
    assert "left@1.0.0" in msg
    assert "right@1.0.0" in msg
    assert ">=2.0.0" in msg
    assert "<2.0.0" in msg


def test_scale_10k_node_chain_iterative_without_recursion_error() -> None:
    """10,000-node dependency chain resolves iteratively without RecursionError."""
    packs: list[PackSpec] = []
    for idx in range(_SCALE_NODE_COUNT):
        deps = {f"p{idx + 1:05d}": "^1.0.0"} if idx + 1 < _SCALE_NODE_COUNT else {}
        packs.append(PackSpec(name=f"p{idx:05d}", version="1.0.0", dependencies=deps))

    result = resolve_dependencies(packs, roots={"p00000": "^1.0.0"})
    assert len(result.order) == _SCALE_NODE_COUNT
    assert result.order[0] == f"p{_SCALE_NODE_COUNT - 1:05d}"
    assert result.order[-1] == "p00000"
    assert result.resolved_versions["p00000"] == "1.0.0"


def test_step_ref_resolver_wiring_and_backward_compatibility() -> None:
    """StepRefResolver exposes resolve_dependencies for DagManifest/PackSpec without regressions."""
    resolver = StepRefResolver()

    # Existing S0 builtin resolution still works unchanged
    echo_fn = resolver.resolve("echo")
    assert callable(echo_fn)
    assert echo_fn({"k": "v"})["ok"] is True

    # Wired dependency resolution works with DagManifest objects
    manifests = [
        DagManifest(id="leaf", version="1.3.0"),
        DagManifest(id="mid", version="1.0.0", uses=["leaf@^1.2.0"]),
        DagManifest(id="top", version="1.0.0", extends="mid@^1.0.0"),
    ]
    res = resolver.resolve_dependencies(manifests, roots={"top": "^1.0.0"})
    assert res.order == ("leaf", "mid", "top")
    assert res.resolved_versions == {"leaf": "1.3.0", "mid": "1.0.0", "top": "1.0.0"}


@pytest.mark.parametrize(
    "bad_semver",
    ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.3-01", "v1.2.3", "abc"],
)
def test_invalid_semver_fails_closed(bad_semver: str) -> None:
    """Invalid SemVer strings raise ValueError."""
    with pytest.raises(ValueError, match=r"SemVer|leading zeros"):
        SemVer.parse(bad_semver)


@pytest.mark.parametrize(
    "bad_constraint",
    [">>=1.0.0", ">=abc", "~", "^", ">=1.0.0,", ",<2.0.0", "1.2.3.4"],
)
def test_invalid_constraint_fails_closed(bad_constraint: str) -> None:
    """Invalid constraint strings raise ValueError."""
    with pytest.raises(ValueError, match=r"constraint|SemVer|Empty|Invalid"):
        VersionConstraint.parse(bad_constraint)
