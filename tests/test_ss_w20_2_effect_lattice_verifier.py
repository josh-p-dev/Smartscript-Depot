"""Behavioral and adversarial tests for the pure-stdlib effect-lattice verifier."""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from smartscript_depot.core import effects as effects_mod
from smartscript_depot.core.effect_lattice_verifier import (
    EFFECT_LATTICE_SCHEMA_VERSION,
    EffectLatticePolicy,
    EffectLatticeReceipt,
    EffectStepEscalation,
    compose_effect_join,
    verify_effect_lattice_bounds,
    verify_lattice_laws,
)
from smartscript_depot.core.effects import CANONICAL_EFFECTS


def test_valid_composed_workflow_passes_within_bounds() -> None:
    policy = EffectLatticePolicy(
        policy_id="ci-readonly-plus-fs",
        max_allowed_effects=("fs_write", "net"),
    )
    steps = [
        {"step_id": "fetch", "effects": "read_only"},
        ("download", ["net"]),
        {"step_id": "save", "effects": "fs_write,read_only"},
        "pure",
    ]
    receipt = verify_effect_lattice_bounds(steps, policy)

    assert receipt.within_bounds is True
    assert receipt.policy_id == "ci-readonly-plus-fs"
    assert receipt.allowed_ceiling == ("fs_write", "net")
    assert receipt.composed_effects == ("fs_write", "net")
    assert receipt.escalated_effects == ()
    assert receipt.unknown_effects == ()
    assert receipt.step_violations == ()
    assert receipt.lattice_laws_verified is True
    assert receipt.reason == "OK"
    assert len(receipt.receipt_digest_sha384) == 96

    serialized = receipt.to_dict()
    assert serialized["schema_version"] == EFFECT_LATTICE_SCHEMA_VERSION
    assert serialized["within_bounds"] is True


def test_join_semilattice_laws_across_all_canonical_effects() -> None:
    elements = sorted(CANONICAL_EFFECTS)
    all_pairs = list(itertools.product(elements, repeat=2))
    all_triples = list(itertools.product(elements, repeat=3))

    for a in elements:
        assert compose_effect_join(a, a) == compose_effect_join(a)
        assert compose_effect_join("read_only", a) == compose_effect_join(a)
        assert compose_effect_join(a, "read_only") == compose_effect_join(a)
        assert compose_effect_join("pure", a) == compose_effect_join(a)

    for a, b in all_pairs:
        ab = compose_effect_join(a, b)
        ba = compose_effect_join(b, a)
        assert ab == ba
        ab_set = frozenset(ab)
        if a != "read_only":
            assert a in ab_set
        if b != "read_only":
            assert b in ab_set

    for a, b, c in all_triples:
        lhs = compose_effect_join(compose_effect_join(a, b), c)
        rhs = compose_effect_join(a, compose_effect_join(b, c))
        assert lhs == rhs

    passed, violations = verify_lattice_laws(elements, strict=True)
    assert passed is True
    assert violations == ()


def test_transitive_multi_step_escalation_fails_closed() -> None:
    policy = EffectLatticePolicy(
        policy_id="no-secrets",
        max_allowed_effects=("fs_write", "net"),
    )
    steps = [
        {"step_id": "write_cache", "effects": ("fs_write",)},
        {"step_id": "upload", "effects": ("net",)},
        {"step_id": "read_vault", "effects": ("secret_access",)},
    ]
    receipt = verify_effect_lattice_bounds(steps, policy)

    assert receipt.within_bounds is False
    assert receipt.composed_effects == ("fs_write", "net", "secret_access")
    assert receipt.escalated_effects == ("secret_access",)
    assert receipt.unknown_effects == ()
    assert receipt.lattice_laws_verified is True
    assert receipt.reason == "LATTICE_UPPER_BOUND_BREACH"
    assert len(receipt.step_violations) == 1
    violation = receipt.step_violations[0]
    assert violation.step_id == "read_vault"
    assert violation.step_index == 2
    assert violation.escalated_effects == ("secret_access",)
    assert violation.joined_effects == ("fs_write", "net", "secret_access")


def test_forbidden_effect_overrides_max_allowed_effects() -> None:
    policy = EffectLatticePolicy(
        policy_id="explicit-deny-wins",
        max_allowed_effects=("fs_write", "net", "process"),
        forbidden_effects=("process",),
    )
    assert policy.allowed_set() == frozenset({"fs_write", "net"})

    receipt = verify_effect_lattice_bounds(
        [
            {"step_id": "safe", "effects": "fs_write"},
            {"step_id": "spawn", "effects": "process"},
        ],
        policy,
    )
    assert receipt.within_bounds is False
    assert receipt.escalated_effects == ("process",)
    assert receipt.reason == "FORBIDDEN_EFFECT_ESCALATION"
    assert receipt.step_violations[0].step_id == "spawn"
    assert receipt.step_violations[0].step_index == 1


def test_unknown_spoofed_effect_tags_fail_closed_in_strict_mode() -> None:
    with pytest.raises(ValueError, match="Unknown effect row tag"):
        compose_effect_join("admin_root", strict=True)

    policy = EffectLatticePolicy(
        policy_id="strict-policy",
        max_allowed_effects=("fs_write", "net"),
        strict_canonical=True,
    )
    receipt = verify_effect_lattice_bounds(
        [
            {"step_id": "ok", "effects": "net"},
            {"step_id": "spoof", "effects": "fs_write,shell_exec"},
            {"step_id": "spoof2", "effects": ["admin_root"]},
        ],
        policy,
    )
    assert receipt.within_bounds is False
    assert receipt.reason == "UNKNOWN_EFFECT_TAG"
    assert receipt.unknown_effects == ("admin_root", "shell_exec")
    assert [v.step_id for v in receipt.step_violations] == ["spoof", "spoof2"]
    assert [v.step_index for v in receipt.step_violations] == [1, 2]


def test_malformed_policy_and_steps_fail_closed_without_crashing() -> None:
    bad_policy: Any = {"policy_id": "", "max_allowed_effects": ["net"]}
    receipt = verify_effect_lattice_bounds([{"step_id": "s1", "effects": "net"}], bad_policy)
    assert receipt.within_bounds is False
    assert receipt.reason == "INVALID_POLICY"

    unknown_policy = EffectLatticePolicy(
        policy_id="bad-ceiling",
        max_allowed_effects=("net", "kernel_root"),
        strict_canonical=True,
    )
    receipt_unknown = verify_effect_lattice_bounds([], unknown_policy)
    assert receipt_unknown.within_bounds is False
    assert receipt_unknown.reason == "UNKNOWN_EFFECT_TAG"
    assert receipt_unknown.unknown_effects == ("kernel_root",)

    good_policy = EffectLatticePolicy(
        policy_id="strict-steps",
        max_allowed_effects=("fs_write",),
    )
    bad_steps: Any = [
        {"step_id": "missing_effects"},
        {"step_id": "bad_type", "effects": 123},
        {"step_id": "ok", "effects": "fs_write"},
    ]
    receipt_bad_steps = verify_effect_lattice_bounds(bad_steps, good_policy)
    assert receipt_bad_steps.within_bounds is False
    assert receipt_bad_steps.reason == "MALFORMED_STEP"
    assert len(receipt_bad_steps.step_violations) == 2

    non_seq_receipt = verify_effect_lattice_bounds("net", good_policy)  # type: ignore[arg-type]
    assert non_seq_receipt.within_bounds is False
    assert non_seq_receipt.reason == "MALFORMED_STEP"


def test_policy_roundtrip_reexports_and_deterministic_digest() -> None:
    policy = EffectLatticePolicy(
        policy_id="roundtrip",
        max_allowed_effects=("net", "fs_write"),
        forbidden_effects=("secret_access",),
        strict_canonical=True,
        require_monotonic_join=True,
    )
    rebuilt = EffectLatticePolicy.from_dict(policy.to_dict())
    assert rebuilt.policy_id == policy.policy_id
    assert rebuilt.max_allowed_effects == ("fs_write", "net")
    assert rebuilt.forbidden_effects == ("secret_access",)
    assert rebuilt.strict_canonical is True
    assert rebuilt.require_monotonic_join is True
    assert EffectLatticePolicy.from_dict(rebuilt.to_dict()) == rebuilt

    assert effects_mod.EffectLatticePolicy is EffectLatticePolicy
    assert effects_mod.EffectLatticeReceipt is EffectLatticeReceipt
    assert effects_mod.EffectStepEscalation is EffectStepEscalation
    assert effects_mod.compose_effect_join is compose_effect_join
    assert effects_mod.verify_effect_lattice_bounds is verify_effect_lattice_bounds
    assert effects_mod.verify_lattice_laws is verify_lattice_laws

    steps = [
        {"step_id": "a", "effects": "net"},
        {"step_id": "b", "effects": "fs_write"},
    ]
    r1 = effects_mod.verify_effect_lattice_bounds(steps, rebuilt)
    r2 = effects_mod.verify_effect_lattice_bounds(steps, policy.to_dict())
    assert r1.within_bounds is True
    assert r2.within_bounds is True
    assert r1.receipt_digest_sha384 == r2.receipt_digest_sha384
