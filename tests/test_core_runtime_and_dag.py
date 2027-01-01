"""Behavioral tests for SmartScript Depot core runtime, mixins, DAG, registry, and executor."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot
from smartscript_depot.core import (
    ALIGNMENT_VERDICTS,
    AirgapSafeMixin,
    AlignmentVerdict,
    ConstitutionalMixin,
    ConstitutionalVerdictV1,
    CuriousS2Mixin,
    DagExecutor,
    DagManifest,
    DoctrineGroundedMixin,
    InheritanceCycleError,
    NestedUseCycleError,
    PackNotFoundError,
    PackRegistry,
    SmartScript,
    SmartScriptRunReceipt,
    deep_merge_manifests,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    resolve_nested_uses,
    topological_sort_steps,
)
from smartscript_depot.native.blood_bridge import BloodS0Accelerator

EXPECTED_VERDICTS = (
    "ALIGNED",
    "VIOLATION",
    "ESCALATE_TO_CURIOUS_S2",
    "ESCALATE_TO_S2B",
    "INTELLIGENCE_UNAVAILABLE",
)


def test_alignment_verdicts_and_enum_match() -> None:
    assert tuple(ALIGNMENT_VERDICTS) == EXPECTED_VERDICTS
    assert len(ALIGNMENT_VERDICTS) == 5
    assert issubclass(AlignmentVerdict, StrEnum)
    assert tuple(member.value for member in AlignmentVerdict) == EXPECTED_VERDICTS
    for name in EXPECTED_VERDICTS:
        assert AlignmentVerdict[name] == name
        assert isinstance(AlignmentVerdict[name], str)
    assert smartscript_depot.ALIGNMENT_VERDICTS == ALIGNMENT_VERDICTS
    assert smartscript_depot.AlignmentVerdict is AlignmentVerdict


def test_constitutional_verdict_v1_round_trip() -> None:
    original = ConstitutionalVerdictV1(
        verdict=AlignmentVerdict.ESCALATE_TO_CURIOUS_S2.value,
        g8_action="escalate",
        constitution_sha256="abc123",
        target_sha256="def456",
        provenance="s1_gate",
        evidence_refs=["src/app.py:12", "README.md:4"],
        flattening_modes_detected=["scope_drop"],
        escalation_stage="curious_s2",
        ancestral_guidance="Verify caller assumptions before proceeding.",
    )
    payload = original.to_dict()
    assert payload["verdict"] == "ESCALATE_TO_CURIOUS_S2"
    assert payload["evidence_refs"] == ["src/app.py:12", "README.md:4"]

    restored = ConstitutionalVerdictV1.from_dict(payload)
    assert restored == original
    assert restored.to_dict() == payload


def test_smartscript_run_receipt_round_trip_and_hmac_signing() -> None:
    verdict = ConstitutionalVerdictV1(
        verdict=AlignmentVerdict.ALIGNED.value,
        g8_action="proceed",
        provenance="s0_deterministic",
        evidence_refs=["module.py:1"],
    )
    receipt = SmartScriptRunReceipt(
        script_id="demo/check",
        run_id="run-001",
        status="ok",
        provenance="s0_deterministic",
        verdict=verdict,
        step_receipts=[{"step_id": "s0", "status": "ok"}],
        outputs={"summary": "clean"},
    )
    sig = receipt.sign(key="test-secret-key")
    assert isinstance(sig, str)
    assert len(sig) == 64
    assert receipt.hmac_signature == sig
    assert receipt.verify_signature(key="test-secret-key") is True
    assert receipt.verify_signature(key="wrong-key") is False

    data = receipt.to_dict()
    restored = SmartScriptRunReceipt.from_dict(data)
    assert restored.script_id == receipt.script_id
    assert restored.run_id == receipt.run_id
    assert restored.outputs == receipt.outputs
    assert restored.hmac_signature == sig
    assert restored.verify_signature(key="test-secret-key") is True

    # Tampering with outputs must invalidate the signature.
    tampered = SmartScriptRunReceipt.from_dict(data)
    tampered.outputs["summary"] = "tampered"
    assert tampered.verify_signature(key="test-secret-key") is False

    # Tampering with status must invalidate the signature.
    tampered_status = SmartScriptRunReceipt.from_dict(data)
    tampered_status.status = "failed"
    assert tampered_status.verify_signature(key="test-secret-key") is False


def test_smartscript_subclass_lifecycle_returns_signed_receipt() -> None:
    events: list[str] = []

    class SampleScript(SmartScript):
        name = "sample-lifecycle"
        version = "1.2.3"
        ability = "verify lifecycle hooks"

        def before_run(self, context: dict[str, Any]) -> None:
            events.append("before_run")
            context["initialized"] = True

        def s0_extract(self, context: dict[str, Any]) -> dict[str, Any]:
            events.append("s0_extract")
            return {"count": context.get("count", 0) + 1, "initialized": context["initialized"]}

        def after_step(self, step_name: str, result: Any, context: dict[str, Any]) -> None:
            events.append(f"after:{step_name}")

        def s1_gate(self, context: dict[str, Any], s0_out: dict[str, Any]) -> dict[str, Any]:
            events.append("s1_gate")
            return {"verdict": AlignmentVerdict.ALIGNED.value, "count": s0_out["count"]}

        def s2_reason(
            self,
            context: dict[str, Any],
            s0_out: dict[str, Any],
            s1_out: dict[str, Any],
            router: Any = None,
        ) -> dict[str, Any]:
            events.append("s2_reason")
            return {"final": s1_out["count"] * 10}

    script = SampleScript()
    receipt = script.execute(context={"count": 2})

    assert isinstance(receipt, SmartScriptRunReceipt)
    assert events == [
        "before_run",
        "s0_extract",
        "after:s0",
        "s1_gate",
        "after:s1",
        "s2_reason",
        "after:s2",
    ]
    assert receipt.hmac_signature
    assert receipt.verify_signature() is True
    assert receipt.outputs


def test_cooperative_mixins_behavior() -> None:
    class MixedScript(
        DoctrineGroundedMixin,
        AirgapSafeMixin,
        CuriousS2Mixin,
        ConstitutionalMixin,
        SmartScript,
    ):
        name = "mixed-demo"
        ability = "combine all cooperative mixins"

    script = MixedScript()

    # DoctrineGroundedMixin provides doctrine_refs
    assert hasattr(script, "doctrine_refs")

    # CuriousS2Mixin enables curiosity and provides escalation helper
    assert script.curiosity_enabled is True
    assert callable(script.escalate_if_needed)

    # ConstitutionalMixin produces ConstitutionalVerdictV1
    verdict = script.check_constitutional_verdict("demo-target")
    assert isinstance(verdict, ConstitutionalVerdictV1)
    assert verdict.verdict in ALIGNMENT_VERDICTS

    # AirgapSafeMixin provides a secret/path redaction helper
    redact_fn = None
    for candidate in ("redact", "redact_text", "redact_sensitive", "sanitize"):
        if hasattr(script, candidate) and callable(getattr(script, candidate)):
            redact_fn = getattr(script, candidate)
            break
    assert redact_fn is not None, "AirgapSafeMixin should expose a redaction method"

    synthetic_key = "sk" + "-" + "1234567890abcdefghijklmnop"
    synthetic_path = "/ho" + "me/alice/.ssh/id_rsa"
    sensitive = f"leak api_key={synthetic_key} and path {synthetic_path}"
    redacted = redact_fn(sensitive)
    assert synthetic_key not in redacted
    assert synthetic_path not in redacted

    # Executing the mixed script succeeds and returns a signed receipt
    receipt = script.execute(context={"input": sensitive})
    assert isinstance(receipt, SmartScriptRunReceipt)
    assert receipt.verify_signature() is True


def _write_manifest(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_manifest_loading_inheritance_deep_merge_and_topo_sort(tmp_path: Path) -> None:
    base_path = _write_manifest(
        tmp_path / "base.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/base",
            "name": "base",
            "version": "1.0.0",
            "ability": "base ability",
            "params": {"mode": "strict", "retries": 2},
            "metadata": {"owner": "core", "tags": ["base"]},
            "steps": [
                {"id": "s0", "kind": "det", "depends_on": []},
                {"id": "s1", "kind": "jev_s1", "depends_on": ["s0"]},
            ],
        },
    )
    child_path = _write_manifest(
        tmp_path / "child.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/child",
            "name": "child",
            "version": "1.1.0",
            "extends": str(base_path),
            "params": {"retries": 5, "extra": True},
            "metadata": {"tier": "l2"},
            "steps": [
                {"id": "s2", "kind": "embedded_s2", "depends_on": ["s1"]},
            ],
        },
    )

    loaded = load_manifest_from_file(child_path)
    assert isinstance(loaded, DagManifest)

    def loader(ref: str) -> DagManifest:
        return load_manifest_from_file(Path(ref))

    resolved = resolve_manifest_inheritance(loaded, loader)
    assert resolved.id == "custom/child"
    assert resolved.params["mode"] == "strict"
    assert resolved.params["retries"] == 5
    assert resolved.params["extra"] is True
    assert resolved.metadata["owner"] == "core"
    assert resolved.metadata["tier"] == "l2"

    # deep_merge_manifests preserves disjoint keys and overrides matching keys
    merged = deep_merge_manifests(
        DagManifest(
            id="base",
            params={"a": {"x": 1, "y": 2}, "b": "old"},
            metadata={"owner": "core"},
        ),
        DagManifest(
            id="overlay",
            params={"a": {"y": 20, "z": 30}, "b": "new"},
            metadata={"tier": "l2"},
        ),
    )
    assert merged.params == {"a": {"x": 1, "y": 20, "z": 30}, "b": "new"}
    assert merged.metadata == {"owner": "core", "tier": "l2"}

    ordered = topological_sort_steps(resolved.steps)
    ordered_ids = [step.id for step in ordered]
    assert ordered_ids.index("s0") < ordered_ids.index("s1") < ordered_ids.index("s2")


def test_inheritance_cycle_detection(tmp_path: Path) -> None:
    a_path = tmp_path / "a.smartscript.json"
    b_path = tmp_path / "b.smartscript.json"
    _write_manifest(
        a_path,
        {"schema_version": "smartscript.v2", "id": "cycle/a", "name": "a", "extends": str(b_path)},
    )
    _write_manifest(
        b_path,
        {"schema_version": "smartscript.v2", "id": "cycle/b", "name": "b", "extends": str(a_path)},
    )

    def loader(ref: str) -> DagManifest:
        return load_manifest_from_file(Path(ref))

    with pytest.raises(InheritanceCycleError):
        resolve_manifest_inheritance(load_manifest_from_file(a_path), loader)


def test_nested_uses_resolution_and_cycle_detection(tmp_path: Path) -> None:
    leaf_path = _write_manifest(
        tmp_path / "leaf.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "uses/leaf",
            "name": "leaf",
            "steps": [{"id": "s0", "kind": "det", "depends_on": []}],
        },
    )
    parent_path = _write_manifest(
        tmp_path / "parent.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "uses/parent",
            "name": "parent",
            "uses": [str(leaf_path)],
            "steps": [{"id": "s0", "kind": "det", "depends_on": []}],
        },
    )
    def loader(ref: str) -> DagManifest:
        return load_manifest_from_file(Path(ref))

    resolved_uses = resolve_nested_uses(load_manifest_from_file(parent_path), loader)
    assert isinstance(resolved_uses, (list, dict))
    assert resolved_uses

    # Cycle in uses
    c1 = tmp_path / "c1.smartscript.json"
    c2 = tmp_path / "c2.smartscript.json"
    _write_manifest(
        c1,
        {"schema_version": "smartscript.v2", "id": "uses/c1", "name": "c1", "uses": [str(c2)]},
    )
    _write_manifest(
        c2,
        {"schema_version": "smartscript.v2", "id": "uses/c2", "name": "c2", "uses": [str(c1)]},
    )
    with pytest.raises(NestedUseCycleError):
        resolve_nested_uses(load_manifest_from_file(c1), loader)


def test_pack_registry_resolution_custom_root_and_entry_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = PackRegistry()

    resolved_base = registry.resolve_uri("depot://bases/3gear-core")
    assert resolved_base.exists()
    assert resolved_base.name.endswith(".smartscript.json")

    packs = registry.list_packs()
    assert isinstance(packs, list)
    assert any("3gear-core" in json.dumps(p) for p in packs)

    with pytest.raises(PackNotFoundError):
        registry.resolve_uri("depot://bases/does-not-exist-xyz")

    # Custom root registration under depot://library/...
    lib_dir = tmp_path / "my_library"
    _write_manifest(
        lib_dir / "custom-tool.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/custom-tool",
            "name": "custom-tool",
            "steps": [{"id": "s0", "kind": "det"}],
        },
    )
    registry.register_root("library", lib_dir)
    custom_path = registry.resolve_uri("depot://library/custom-tool")
    assert custom_path == (lib_dir / "custom-tool.smartscript.json").resolve()
    custom_manifest = registry.load_manifest("depot://library/custom-tool")
    assert custom_manifest.id == "library/custom-tool"

    # Entry point discovery via importlib.metadata.entry_points monkeypatch
    ep_dir = tmp_path / "plugin_packs"
    _write_manifest(
        ep_dir / "plugin-check.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "plugin/plugin-check",
            "name": "plugin-check",
        },
    )

    class _FakeEntryPoint:
        name = "plugin"
        value = "fake_pkg:get_packs_dir"

        def load(self) -> Path:
            return ep_dir

    def _fake_entry_points(*, group: str | None = None) -> list[_FakeEntryPoint]:
        if group == "smartscript_depot.packs":
            return [_FakeEntryPoint()]
        return []

    import importlib.metadata

    monkeypatch.setattr(importlib.metadata, "entry_points", _fake_entry_points)
    discovered = registry.discover_entry_points()
    assert "plugin" in discovered


def test_dag_executor_runs_3gear_core_and_nested_uses(tmp_path: Path) -> None:
    class _StubRouter:
        def gate_s1(self, step: Any = None, context: Any = None, step_outputs: Any = None) -> dict[str, Any]:
            return {
                "ok": True,
                "verdict": "ALIGNED",
                "escalate": False,
                "provenance": "s1_stub",
                "step_id": getattr(step, "id", "s1"),
            }

        def reason_s2(self, step: Any = None, context: Any = None, step_outputs: Any = None) -> dict[str, Any]:
            return {
                "ok": True,
                "kind": getattr(step, "kind", "embedded_s2"),
                "step_id": getattr(step, "id", "s2"),
                "summary": "stubbed s2",
                "provenance": "s2_stub",
            }

    registry = PackRegistry()
    executor = DagExecutor(registry=registry, router=_StubRouter())

    base_receipt = executor.execute("depot://bases/3gear-core", context={"task": "smoke check"})
    assert isinstance(base_receipt, SmartScriptRunReceipt)
    assert base_receipt.status in ("ok", "completed", "success")
    assert base_receipt.verify_signature() is True
    step_ids = [sr.get("step") or sr.get("step_id") or sr.get("id") for sr in base_receipt.step_receipts]
    assert "s0" in step_ids
    assert "s1" in step_ids
    assert "s2" in step_ids

    # Custom nested SmartScript-within-SmartScript DAG
    lib_dir = tmp_path / "nested_lib"
    _write_manifest(
        lib_dir / "child-script.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/child-script",
            "name": "child-script",
            "steps": [{"id": "child_s0", "kind": "det", "depends_on": []}],
        },
    )
    _write_manifest(
        lib_dir / "parent-script.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/parent-script",
            "name": "parent-script",
            "uses": ["depot://library/child-script"],
            "steps": [
                {"id": "s0", "kind": "det", "depends_on": []},
                {
                    "id": "call_child",
                    "kind": "call",
                    "ref": "depot://library/child-script",
                    "depends_on": ["s0"],
                },
                {"id": "s2", "kind": "embedded_s2", "depends_on": ["call_child"]},
            ],
        },
    )
    registry.register_root("library", lib_dir)

    parent_receipt = executor.execute("depot://library/parent-script", context={"value": 42})
    assert isinstance(parent_receipt, SmartScriptRunReceipt)
    assert parent_receipt.verify_signature() is True
    assert len(parent_receipt.step_receipts) >= 3

    nested_found = any(
        (sr.get("script_id") == "library/child-script")
        or ("sub_receipt" in sr)
        or ("child-script" in json.dumps(sr))
        for sr in parent_receipt.step_receipts
    )
    assert nested_found, f"Expected nested sub-receipt in {parent_receipt.step_receipts!r}"


def test_blood_s0_accelerator_fallback_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: None)
    accel = BloodS0Accelerator()
    assert accel.is_available() is False
    result = accel.run_s0("hash_check", {"target": "sample.py"})
    assert result["ok"] is True
    assert result["backend"] == "python_fallback"
    assert result["action"] == "hash_check"
    assert result["payload"] == {"target": "sample.py"}
