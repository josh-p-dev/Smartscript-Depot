"""Behavioral tests for SS-SING-30A effect_checker modular split."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification import _effect_inference, _effect_lattice, effect_checker
from smartscript_depot.verification.effect_checker import (
    CANONICAL_EFFECTS,
    EFFECT_PRIVILEGE_RANK,
    EffectCheckResult,
    EffectViolation,
    check_manifest_effects,
    infer_expr_effects,
    is_effect_subtype,
    join_effects,
    normalize_effect_row,
    normalize_effect_tag,
)

PACKS_ROOT = Path(__file__).resolve().parent.parent / "src" / "smartscript_depot" / "packs"


def _make_manifest(
    *,
    manifest_id: str,
    effect_row: list[str] | None = None,
    expr: dict[str, Any] | None = None,
    steps: list[dict[str, Any]] | None = None,
    uses: list[str] | None = None,
    extends: str | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": manifest_id,
        "name": manifest_id,
        "version": "1.0.0",
    }
    if effect_row is not None:
        data["effect_row"] = effect_row
    if expr is not None:
        data["expr"] = expr
    if steps is not None:
        data["steps"] = steps
    if uses is not None:
        data["uses"] = uses
    if extends is not None:
        data["extends"] = extends
    return data


def _strip_timing(payload: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(payload)
    cleaned.pop("elapsed_ms", None)
    return cleaned


def test_reexports_preserve_canonical_identity() -> None:
    assert EffectViolation is _effect_lattice.EffectViolation
    assert EffectCheckResult is _effect_lattice.EffectCheckResult
    assert EFFECT_PRIVILEGE_RANK is _effect_lattice.EFFECT_PRIVILEGE_RANK
    assert normalize_effect_tag is _effect_lattice.normalize_effect_tag
    assert normalize_effect_row is _effect_lattice.normalize_effect_row
    assert join_effects is _effect_lattice.join_effects
    assert is_effect_subtype is _effect_lattice.is_effect_subtype
    assert infer_expr_effects is _effect_inference.infer_expr_effects
    assert effect_checker.check_manifest_effects is check_manifest_effects


def test_bundled_packs_deterministic_and_sound() -> None:
    pack_files = sorted(PACKS_ROOT.rglob("*.json"))
    assert pack_files, "Expected bundled SmartScript packs under src/smartscript_depot/packs"

    checked = 0
    for pack_path in pack_files:
        raw = json.loads(pack_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue
        first = check_manifest_effects(raw)
        second = check_manifest_effects(raw)
        assert _strip_timing(first.to_dict()) == _strip_timing(second.to_dict()), (
            f"Non-deterministic effect verdict for {pack_path.name}"
        )
        assert first.ok == (len(first.violations) == 0)
        assert set(first.inferred_effects).issubset(CANONICAL_EFFECTS)
        for node_path, node_row in first.node_effects.items():
            assert is_effect_subtype(node_row, first.inferred_effects), (
                f"Node {node_path} in {pack_path.name} escaped inferred row {first.inferred_effects}"
            )
        checked += 1

    assert checked > 0


@pytest.mark.parametrize(
    ("declared", "expr", "expected_escalated"),
    [
        (["read_only"], {"op": "store", "backend": "fs", "path": "out.txt"}, ("fs_write",)),
        (["read_only"], {"op": "invoke", "kind": "http", "url": "https://example.invalid"}, ("net",)),
        (["read_only"], {"op": "invoke", "kind": "process", "argv": ["echo", "hi"]}, ("process",)),
        (["net"], {"op": "store", "secret_ref": "vault://token"}, ("secret_access",)),
    ],
)
def test_lattice_subtype_violations(
    declared: list[str],
    expr: dict[str, Any],
    expected_escalated: tuple[str, ...],
) -> None:
    manifest = _make_manifest(manifest_id="test/lattice-violation", effect_row=declared, expr=expr)
    result = check_manifest_effects(manifest)
    assert result.ok is False
    escalation = [v for v in result.violations if v.code == "UNDECLARED_EFFECT_ESCALATION"]
    assert escalation
    assert any(set(expected_escalated).issubset(v.escalated_effects) for v in escalation)
    assert not is_effect_subtype(result.inferred_effects, declared)


def test_descriptive_metadata_tags_do_not_constrain_lattice_declaration() -> None:
    manifest = _make_manifest(
        manifest_id="test/descriptive-only",
        effect_row=["parallel_race", "emit:receipt"],
        expr={"op": "invoke", "kind": "http", "url": "https://example.invalid"},
    )
    result = check_manifest_effects(manifest)
    assert result.declared_effects is None
    assert "net" in result.inferred_effects
    assert result.ok is True


def test_strict_unknown_effects_reports_violation() -> None:
    manifest = _make_manifest(
        manifest_id="test/unknown-effect",
        effect_row=["read_only", "mystery_cap"],
    )
    result = check_manifest_effects(manifest, strict_unknown_effects=True)
    assert result.ok is False
    assert any(v.code == "UNKNOWN_EFFECT" for v in result.violations)


def test_transitive_escalation_detection_and_cycle_handling() -> None:
    manifests = {
        "pkg/mid": _make_manifest(
            manifest_id="pkg/mid",
            effect_row=["read_only"],
            uses=["pkg/leaf"],
        ),
        "pkg/leaf": _make_manifest(
            manifest_id="pkg/leaf",
            effect_row=["process"],
            steps=[{"id": "run", "kind": "process", "params": {"command": "run_cmd"}}],
        ),
    }
    root = _make_manifest(
        manifest_id="pkg/root",
        effect_row=["read_only"],
        extends="pkg/mid",
    )

    result = check_manifest_effects(root, manifest_loader=manifests.__getitem__)
    assert result.ok is False
    assert "process" in result.inferred_effects
    assert "ref:pkg/mid" in result.node_effects
    assert "ref:pkg/leaf" in result.node_effects
    assert any(v.code == "UNDECLARED_EFFECT_ESCALATION" for v in result.violations)

    policy_result = check_manifest_effects(
        root,
        allowed_effects=("read_only", "net"),
        manifest_loader=manifests.__getitem__,
    )
    assert policy_result.ok is False
    assert any(v.code == "POLICY_EFFECT_FORBIDDEN" for v in policy_result.violations)

    cyclic = {
        "pkg/a": _make_manifest(manifest_id="pkg/a", uses=["pkg/b"]),
        "pkg/b": _make_manifest(manifest_id="pkg/b", uses=["pkg/a"]),
    }
    cycle_result = check_manifest_effects(cyclic["pkg/a"], manifest_loader=cyclic.__getitem__)
    assert cycle_result.ok is False
    assert any(v.code == "EFFECT_REF_CYCLE" for v in cycle_result.violations)

    missing_result = check_manifest_effects(
        root,
        manifest_loader=lambda _ref: (_ for _ in ()).throw(KeyError("missing")),
    )
    assert missing_result.ok is False
    assert any(v.code == "REF_LOAD_FAILED" for v in missing_result.violations)


def test_normalize_effect_tag_memoization_hits() -> None:
    normalize_effect_tag.cache_clear()
    info_before = normalize_effect_tag.cache_info()
    assert info_before.maxsize == 512
    assert info_before.hits == 0

    tags = ("  NET  ", "fs:write", "Process", "secret:vault", "read_only")
    for _ in range(4):
        for tag in tags:
            assert normalize_effect_tag(tag) in CANONICAL_EFFECTS
    assert normalize_effect_row(tags) == frozenset({"fs_write", "net", "process", "secret_access"})

    info_after = normalize_effect_tag.cache_info()
    assert info_after.hits > 0
    assert info_after.currsize <= 512


def test_lattice_join_algebraic_laws() -> None:
    rows = (
        normalize_effect_row(["read_only"]),
        normalize_effect_row(["fs_write", "read_only"]),
        normalize_effect_row(["net"]),
        normalize_effect_row(["process", "secret_access"]),
    )
    for row in rows:
        assert join_effects(row, row) == row
        assert is_effect_subtype({"read_only"}, row)
    for left in rows:
        for right in rows:
            assert join_effects(left, right) == join_effects(right, left)
    assert join_effects(join_effects(rows[1], rows[2]), rows[3]) == join_effects(
        rows[1], join_effects(rows[2], rows[3])
    )
