"""Tests for strict fail-closed capability-effect verification (Issue #248)."""

from __future__ import annotations

from smartscript_depot.verification.capability_effect_verifier import (
    CANONICAL_CAPABILITY_EFFECTS,
    KNOWN_CAPABILITY_EFFECTS,
    StepEffectSpec,
    StepEffectViolation,
    verify_capability_effects,
)
from smartscript_depot.verification.effect_checker import check_manifest_effects


def test_canonical_and_known_effect_sets() -> None:
    assert frozenset({"read_only", "fs_write", "net", "process", "secret_access"}) == (
        CANONICAL_CAPABILITY_EFFECTS
    )
    assert {"network", "http", "https", "subprocess", "exec", "shell", "secrets"} <= (
        KNOWN_CAPABILITY_EFFECTS
    )


def test_authorized_pack_passes() -> None:
    steps = [
        StepEffectSpec(step_id="load", declared_effects=("read_only",)),
        StepEffectSpec(step_id="save", declared_effects=("fs_write",)),
    ]
    report = verify_capability_effects(steps, ("read_only", "fs_write"))
    assert report.authorized is True
    assert report.checked_steps == 2
    assert report.violations == ()
    assert report.offending_step_ids == ()
    assert report.unauthorized_effects == ()
    assert report.unknown_effects == ()
    assert report.pack_policy_effects == ("fs_write", "read_only")
    assert report.verified_at


def test_undeclared_network_effect_fails_closed() -> None:
    steps = [
        {"id": "step_safe", "declared_effects": ["read_only"]},
        {"id": "step_exfil", "declared_effects": ["network"]},
    ]
    report = verify_capability_effects(steps, ("read_only",))
    assert report.authorized is False
    assert report.offending_step_ids == ("step_exfil",)
    assert report.unauthorized_effects == ("network",)
    assert report.unknown_effects == ()
    assert len(report.violations) == 1
    assert report.violations[0].step_id == "step_exfil"
    assert report.violations[0].unauthorized_effects == ("network",)
    assert "step_exfil" in report.violations[0].reason
    assert "network" in report.violations[0].reason


def test_undeclared_subprocess_effect_fails_closed() -> None:
    steps = [
        StepEffectSpec(step_id="run_tool", declared_effects=("subprocess",)),
    ]
    report = verify_capability_effects(steps, ("read_only", "fs_write"))
    assert report.authorized is False
    assert report.offending_step_ids == ("run_tool",)
    assert report.unauthorized_effects == ("subprocess",)
    assert report.unknown_effects == ()
    assert report.violations[0].step_id == "run_tool"
    assert report.violations[0].unauthorized_effects == ("subprocess",)


def test_unknown_step_effects_fail_closed() -> None:
    steps = [
        {"step_id": "step_a", "effects": ["kernel_exec"]},
        {"step_id": "step_b", "effect_row": "arbitrary_foo"},
    ]
    report = verify_capability_effects(steps, ("read_only", "net", "process"))
    assert report.authorized is False
    assert report.offending_step_ids == ("step_a", "step_b")
    assert report.unknown_effects == ("arbitrary_foo", "kernel_exec")
    assert report.unauthorized_effects == ()


def test_empty_whitespace_and_non_string_effects_fail_closed() -> None:
    steps = [
        {"id": "step_empty", "declared_effects": ["   ", 42]},
    ]
    report = verify_capability_effects(steps, ("read_only",))
    assert report.authorized is False
    assert report.offending_step_ids == ("step_empty",)
    assert report.unknown_effects == ("42", "<empty>")


def test_unknown_effect_in_allowed_policy_fails_closed() -> None:
    steps = [StepEffectSpec(step_id="step_ok", declared_effects=("read_only",))]
    report = verify_capability_effects(steps, ("read_only", "mystery_cap"))
    assert report.authorized is False
    assert report.violations == ()
    assert report.offending_step_ids == ()
    assert report.unknown_effects == ("mystery_cap",)
    assert report.pack_policy_effects == ("read_only",)


def test_empty_effect_in_allowed_policy_fails_closed() -> None:
    steps = [StepEffectSpec(step_id="step_ok", declared_effects=("read_only",))]
    report = verify_capability_effects(steps, ("read_only", " "))
    assert report.authorized is False
    assert report.unknown_effects == ("<empty>",)


def test_alias_equivalence() -> None:
    steps = [
        StepEffectSpec(step_id="fetch", declared_effects=("network",)),
        StepEffectSpec(step_id="spawn", declared_effects=("subprocess",)),
        StepEffectSpec(step_id="read_step", declared_effects=("pure",)),
        StepEffectSpec(step_id="write_step", declared_effects=("write",)),
        StepEffectSpec(step_id="secret_step", declared_effects=("secrets",)),
    ]
    report = verify_capability_effects(
        steps,
        ("net", "process", "read_only", "fs_write", "secret_access"),
    )
    assert report.authorized is True
    assert report.violations == ()
    assert report.checked_steps == 5


def test_string_allowed_capabilities_handled_as_single_item() -> None:
    steps = [StepEffectSpec(step_id="read_step", declared_effects=("read_only",))]
    report = verify_capability_effects(steps, "read_only")
    assert report.authorized is True
    assert report.pack_policy_effects == ("read_only",)


def test_check_manifest_effects_wiring_passes_when_authorized() -> None:
    manifest = {
        "id": "pack.authorized",
        "steps": [
            {"id": "s1", "kind": "det", "declared_effects": ["read_only"]},
            {"id": "s2", "kind": "det", "effects": ["write"]},
        ],
    }
    result = check_manifest_effects(
        manifest,
        step_capability_policy=("read_only", "fs_write"),
    )
    assert result.ok is True
    assert result.capability_effect_report is not None
    assert result.capability_effect_report.authorized is True
    assert result.to_dict()["capability_effect_report"]["authorized"] is True


def test_check_manifest_effects_wiring_fails_closed_on_unauthorized_step() -> None:
    manifest = {
        "id": "pack.unauthorized",
        "steps": [
            {"id": "s1", "kind": "det", "declared_effects": ["read_only"]},
            {"id": "s2", "kind": "det", "declared_effects": ["network"]},
        ],
    }
    result = check_manifest_effects(
        manifest,
        step_capability_policy=("read_only",),
    )
    assert result.ok is False
    assert result.capability_effect_report is not None
    assert result.capability_effect_report.authorized is False
    assert any(v.code == "CAPABILITY_EFFECT_UNAUTHORIZED" for v in result.violations)
    cap_violations = [v for v in result.violations if v.code == "CAPABILITY_EFFECT_UNAUTHORIZED"]
    assert cap_violations[0].node_path == "steps[s2]"
    assert "network" in cap_violations[0].escalated_effects


def test_check_manifest_effects_wiring_fails_closed_on_unknown_policy_effect() -> None:
    manifest = {
        "id": "pack.unknown_policy",
        "steps": [
            {"id": "s1", "kind": "det", "declared_effects": ["read_only"]},
        ],
    }
    result = check_manifest_effects(
        manifest,
        step_capability_policy=("read_only", "bogus_cap"),
    )
    assert result.ok is False
    assert result.capability_effect_report is not None
    assert result.capability_effect_report.authorized is False
    cap_violations = [v for v in result.violations if v.code == "CAPABILITY_EFFECT_UNAUTHORIZED"]
    assert len(cap_violations) == 1
    assert cap_violations[0].node_path == "manifest"
    assert "bogus_cap" in cap_violations[0].escalated_effects


def test_to_dict_serialization_round_trip() -> None:
    spec = StepEffectSpec(
        step_id="step_1",
        declared_effects=("read_only",),
        description="Read input",
        metadata={"tier": "s0"},
    )
    assert spec.to_dict() == {
        "step_id": "step_1",
        "declared_effects": ["read_only"],
        "description": "Read input",
        "metadata": {"tier": "s0"},
    }

    violation = StepEffectViolation(
        step_id="step_2",
        unauthorized_effects=("network",),
        unknown_effects=("kernel_exec",),
        reason="denied",
    )
    assert violation.to_dict() == {
        "step_id": "step_2",
        "unauthorized_effects": ["network"],
        "unknown_effects": ["kernel_exec"],
        "reason": "denied",
    }

    report = verify_capability_effects(
        [spec, {"id": "step_2", "declared_effects": ["network", "kernel_exec"]}],
        ("read_only",),
    )
    payload = report.to_dict()
    assert payload["authorized"] is False
    assert payload["pack_policy_effects"] == ["read_only"]
    assert payload["checked_steps"] == 2
    assert payload["offending_step_ids"] == ["step_2"]
    assert payload["unauthorized_effects"] == ["network"]
    assert payload["unknown_effects"] == ["kernel_exec"]
    assert payload["violations"][0]["step_id"] == "step_2"
    assert payload["verified_at"]
