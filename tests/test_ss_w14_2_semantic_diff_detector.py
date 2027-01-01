"""Tests for SS-W14-2 deterministic offline pack diff and semantic breaking-change detector."""

from __future__ import annotations

import json
import re
from pathlib import Path

from smartscript_depot.packaging.reproducible_pack_builder import (
    PackContractSnapshot,
    SemanticChange,
    SemanticDiffReport,
    detect_semantic_breaking_changes,
    verify_pack_semantic_compatibility,
)

_HEX_96_RE = re.compile(r"^[0-9a-f]{96}$")


def _base_contract(**overrides: object) -> dict[str, object]:
    contract: dict[str, object] = {
        "pack_id": "demo-pack",
        "version": "1.2.3",
        "inputs": {
            "query": {"type": "string", "required": True},
            "limit": {"type": "number", "required": False},
        },
        "outputs": {
            "result": {"type": "string", "required": True},
            "score": {"type": "number", "required": False},
        },
        "capabilities": ["fs:read"],
    }
    contract.update(overrides)
    return contract


def test_additive_optional_input_minor_bump() -> None:
    baseline = _base_contract()
    target = _base_contract(
        version="1.3.0",
        inputs={
            "query": {"type": "string", "required": True},
            "limit": {"type": "number", "required": False},
            "tag": {"type": "string", "required": False},
        },
    )
    report = detect_semantic_breaking_changes(baseline, target)
    assert isinstance(report, SemanticDiffReport)
    assert report.breaking is False
    assert report.semver_valid is True
    assert report.ok is True
    assert report.bump_kind == "minor"
    assert report.breaking_reasons == ()
    assert any("tag" in msg for msg in report.non_breaking_changes)


def test_removing_output_field_on_minor_or_patch_bump() -> None:
    baseline = _base_contract()
    target = _base_contract(
        version="1.2.4",
        outputs={"result": {"type": "string", "required": True}},
    )
    report = detect_semantic_breaking_changes(baseline, target)
    assert report.breaking is True
    assert report.semver_valid is False
    assert report.ok is False
    assert report.bump_kind == "patch"
    assert "Output 'score' removed." in report.breaking_reasons


def test_adding_required_input_on_minor_bump() -> None:
    baseline = _base_contract()
    target = _base_contract(
        version="1.3.0",
        inputs={
            "query": {"type": "string", "required": True},
            "limit": {"type": "number", "required": False},
            "token": {"type": "string", "required": True},
        },
    )
    report = detect_semantic_breaking_changes(baseline, target)
    assert report.breaking is True
    assert report.semver_valid is False
    assert report.ok is False
    assert "Required input 'token' added." in report.breaking_reasons


def test_input_type_narrowing_vs_widening() -> None:
    narrow_cases = [
        ("number", "integer"),
        ("string|number", "string"),
        ("any", "string"),
    ]
    for old_type, new_type in narrow_cases:
        baseline = _base_contract(inputs={"x": {"type": old_type, "required": True}})
        target = _base_contract(
            version="1.3.0",
            inputs={"x": {"type": new_type, "required": True}},
        )
        report = detect_semantic_breaking_changes(baseline, target)
        assert report.breaking is True, (old_type, new_type)
        assert report.semver_valid is False
        assert report.ok is False

    widen_cases = [
        ("integer", "number"),
        ("string", "string|number"),
    ]
    for old_type, new_type in widen_cases:
        baseline = _base_contract(inputs={"x": {"type": old_type, "required": True}})
        target = _base_contract(
            version="1.3.0",
            inputs={"x": {"type": new_type, "required": True}},
        )
        report = detect_semantic_breaking_changes(baseline, target)
        assert report.breaking is False, (old_type, new_type)
        assert report.semver_valid is True
        assert report.ok is True


def test_capability_escalation_on_minor_bump() -> None:
    baseline = _base_contract(capabilities=["fs:read"])
    target = _base_contract(version="1.3.0", capabilities=["fs:read", "net:outbound"])
    report = detect_semantic_breaking_changes(baseline, target)
    assert report.breaking is True
    assert report.semver_valid is False
    assert report.ok is False
    assert report.added_capabilities == ("net:outbound",)
    assert report.removed_capabilities == ()
    assert any(c.change_type == "capability_escalation" for c in report.changes)


def test_proper_major_bump_with_breaking_changes() -> None:
    baseline = _base_contract(capabilities=["fs:read"])
    target = _base_contract(
        version="2.0.0",
        outputs={"result": {"type": "string", "required": True}},
        capabilities=["fs:read", "net:outbound"],
    )
    report = detect_semantic_breaking_changes(baseline, target)
    assert report.breaking is True
    assert report.semver_valid is True
    assert report.ok is True
    assert report.bump_kind == "major"


def test_deterministic_sha384_digest_across_runs_and_key_order() -> None:
    baseline_a = {
        "pack_id": "demo-pack",
        "version": "1.0.0",
        "inputs": {"b": {"type": "string", "required": False}, "a": {"type": "integer", "required": True}},
        "outputs": {"y": {"type": "string", "required": True}},
        "capabilities": ["z", "a"],
    }
    baseline_b = {
        "capabilities": ["a", "z"],
        "outputs": {"y": {"required": True, "type": "string"}},
        "inputs": {"a": {"required": True, "type": "integer"}, "b": {"required": False, "type": "string"}},
        "version": "1.0.0",
        "pack_id": "demo-pack",
    }
    target = {
        "pack_id": "demo-pack",
        "version": "1.1.0",
        "inputs": {"a": {"type": "number", "required": True}, "b": {"type": "string", "required": False}},
        "outputs": {"y": {"type": "string", "required": True}},
        "capabilities": ["a", "z"],
    }
    r1 = detect_semantic_breaking_changes(baseline_a, target, computed_at_utc="2027-01-01T00:00:00+00:00")
    r2 = detect_semantic_breaking_changes(baseline_b, target, computed_at_utc="2027-06-15T12:34:56+00:00")
    assert _HEX_96_RE.match(r1.sha384_digest)
    assert r1.sha384_digest == r2.sha384_digest
    snap_a = PackContractSnapshot.from_mapping(baseline_a)
    snap_b = PackContractSnapshot.from_mapping(baseline_b)
    assert snap_a.digest_sha384() == snap_b.digest_sha384()


def test_fail_closed_invalid_semver_downgrade_and_json_errors(tmp_path: Path) -> None:
    bad_ver = detect_semantic_breaking_changes(
        _base_contract(version="not-semver"),
        _base_contract(version="1.2.3"),
    )
    assert bad_ver.ok is False
    assert bad_ver.breaking is True
    assert bad_ver.semver_valid is False
    assert bad_ver.bump_kind == "invalid"

    downgrade = detect_semantic_breaking_changes(
        _base_contract(version="2.0.0"),
        _base_contract(version="1.9.9"),
    )
    assert downgrade.ok is False
    assert downgrade.breaking is True
    assert downgrade.semver_valid is False
    assert downgrade.bump_kind == "downgrade"

    missing = tmp_path / "missing.json"
    missing_report = detect_semantic_breaking_changes(missing, _base_contract())
    assert missing_report.ok is False
    assert missing_report.breaking is True
    assert missing_report.semver_valid is False

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{bad json", encoding="utf-8")
    corrupt_report = detect_semantic_breaking_changes(corrupt, _base_contract())
    assert corrupt_report.ok is False
    assert corrupt_report.breaking is True

    non_mapping = tmp_path / "array.json"
    non_mapping.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    array_report = detect_semantic_breaking_changes(non_mapping, _base_contract())
    assert array_report.ok is False
    assert array_report.breaking is True


def test_input_enum_and_requiredness_changes() -> None:
    baseline = _base_contract(
        inputs={
            "mode": {"type": "string", "required": True, "enum": ["fast", "safe"]},
            "note": {"type": "string", "required": False},
        }
    )
    tightened = _base_contract(
        version="1.3.0",
        inputs={
            "mode": {"type": "string", "required": True, "enum": ["fast"]},
            "note": {"type": "string", "required": False},
        },
    )
    r_tight = detect_semantic_breaking_changes(baseline, tightened)
    assert r_tight.breaking is True
    assert r_tight.semver_valid is False

    expanded = _base_contract(
        version="1.3.0",
        inputs={
            "mode": {"type": "string", "required": False, "enum": ["fast", "safe", "turbo"]},
            "note": {"type": "string", "required": False},
        },
    )
    r_expand = detect_semantic_breaking_changes(baseline, expanded)
    assert r_expand.breaking is False
    assert r_expand.semver_valid is True

    now_req = _base_contract(
        version="1.3.0",
        inputs={
            "mode": {"type": "string", "required": True, "enum": ["fast", "safe"]},
            "note": {"type": "string", "required": True},
        },
    )
    r_req = detect_semantic_breaking_changes(baseline, now_req)
    assert r_req.breaking is True
    assert r_req.semver_valid is False


def test_wired_helper_in_reproducible_pack_builder() -> None:
    baseline = _base_contract()
    target = _base_contract(version="1.3.0", capabilities=["fs:read", "exec:shell"])
    direct = detect_semantic_breaking_changes(
        baseline,
        target,
        computed_at_utc="2027-01-01T00:00:00+00:00",
    )
    wired = verify_pack_semantic_compatibility(
        baseline,
        target,
        computed_at_utc="2027-01-01T00:00:00+00:00",
    )
    assert wired == direct
    assert wired.sha384_digest == direct.sha384_digest
    assert all(isinstance(c, SemanticChange) for c in wired.changes)


def test_guardrails_router_loc_and_zero_fractalpus_imports() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    router_path = repo_root / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    for rel in (
        "src/smartscript_depot/packaging/semantic_diff_detector.py",
        "src/smartscript_depot/packaging/reproducible_pack_builder.py",
    ):
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert "fractalpus" not in text.lower(), rel
