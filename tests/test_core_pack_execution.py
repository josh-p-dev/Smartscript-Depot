from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.core as core_pkg
import smartscript_depot.core.algebra as algebra_mod
from smartscript_depot.core import (
    ALIGNMENT_VERDICTS,
    Comb,
    ConstitutionalVerdictV1,
    DagExecutor,
    DagManifest,
    Fallback,
    InheritanceCycleError,
    NestedUseCycleError,
    PackNotFoundError,
    PackRegistry,
    SmartScriptRunReceipt,
    compile_expr,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    resolve_nested_uses,
)
from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.native.blood_bridge import BloodS0Accelerator
from smartscript_depot.native.capability import NativeCapabilityReportV1


def _write_json(path: Path, data: dict[str, Any], *, encoding: str = "utf-8") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding=encoding)
    return path


def _verdict_str(verdict: ConstitutionalVerdictV1 | dict[str, Any] | None) -> str:
    if isinstance(verdict, ConstitutionalVerdictV1):
        return verdict.verdict
    if isinstance(verdict, dict):
        return str(verdict.get("verdict", ""))
    return ""


class _FakeFailingAccelerator(BloodS0Accelerator):
    """Deterministic test double returning ok=False for a configured action."""

    def __init__(self, fail_actions: set[str]) -> None:
        super().__init__()
        self._fail_actions = fail_actions

    def run_s0(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if action in self._fail_actions:
            return {
                "ok": False,
                "backend": "python_fallback",
                "action": action,
                "error": f"simulated failure for {action}",
                "payload": payload,
            }
        return {
            "ok": True,
            "backend": "python_fallback",
            "action": action,
            "payload": payload,
        }


def test_all_bundled_packs_compile_resolve_and_execute() -> None:
    registry = PackRegistry(include_defaults=True, discover_plugins=False)
    packs = registry.list_packs()
    assert len(packs) >= 1

    executor = DagExecutor(registry=registry)
    expr_count = 0

    for entry in packs:
        uri = entry["uri"]
        manifest = registry.load_manifest(uri, resolve_inheritance=True)
        assert manifest.id

        if manifest.expr is not None:
            compiled = compile_expr(manifest.expr)
            assert isinstance(compiled, Comb)
            expr_count += 1

        # Verify all declared `uses` and step `call` references resolve cleanly
        resolve_nested_uses(
            manifest,
            lambda ref: registry.load_manifest(ref, resolve_inheritance=True),
        )

        receipt = executor.execute(uri, context={"query": "health check", "input": "sample"})
        assert isinstance(receipt, SmartScriptRunReceipt)
        assert receipt.verify_signature() is True
        assert receipt.script_id == manifest.id
        assert receipt.status in {"ok", "degraded", "error", "violation"}
        if manifest.expr is not None or manifest.steps or manifest.uses:
            assert len(receipt.step_receipts) >= 1

    assert expr_count >= 1


def test_failure_propagation_det_step_and_on_error_continue() -> None:
    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    accel = _FakeFailingAccelerator(fail_actions={"broken_step"})
    executor = DagExecutor(registry=registry, blood_accelerator=accel)

    failing_manifest = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/failing-det",
            "steps": [
                {"id": "s0", "kind": "det", "params": {"action": "broken_step"}},
            ],
        }
    )
    receipt = executor.execute(failing_manifest)
    assert receipt.verify_signature() is True
    assert receipt.step_receipts[0]["status"] == "error"
    assert receipt.status == "error"
    assert _verdict_str(receipt.verdict) == "NEEDS_WORK"

    continue_manifest = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/continue-det",
            "steps": [
                {
                    "id": "s0",
                    "kind": "det",
                    "params": {"action": "broken_step"},
                    "on_error": "continue",
                },
            ],
        }
    )
    continue_receipt = executor.execute(continue_manifest)
    assert continue_receipt.verify_signature() is True
    assert continue_receipt.step_receipts[0]["status"] == "ok"
    assert continue_receipt.status == "ok"
    assert _verdict_str(continue_receipt.verdict) == "ALIGNED"


def test_nested_failure_propagation_via_call_and_uses(tmp_path: Path) -> None:
    lib_dir = tmp_path / "library"
    _write_json(
        lib_dir / "bad-child.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/bad-child",
            "steps": [
                {"id": "fail_step", "kind": "det", "params": {"action": "broken_child"}},
            ],
        },
    )
    _write_json(
        lib_dir / "caller-parent.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/caller-parent",
            "steps": [
                {"id": "invoke_child", "kind": "call", "ref": "depot://library/bad-child"},
            ],
        },
    )
    _write_json(
        lib_dir / "uses-parent.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "library/uses-parent",
            "uses": ["depot://library/bad-child"],
            "steps": [
                {"id": "after_use", "kind": "det", "params": {"action": "hash_check"}},
            ],
        },
    )

    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    registry.register_root("library", lib_dir)
    accel = _FakeFailingAccelerator(fail_actions={"broken_child"})
    executor = DagExecutor(registry=registry, blood_accelerator=accel)

    call_receipt = executor.execute("depot://library/caller-parent")
    assert call_receipt.verify_signature() is True
    assert call_receipt.status == "error"
    assert _verdict_str(call_receipt.verdict) == "NEEDS_WORK"

    uses_receipt = executor.execute("depot://library/uses-parent")
    assert uses_receipt.verify_signature() is True
    assert uses_receipt.status == "error"
    assert _verdict_str(uses_receipt.verdict) == "NEEDS_WORK"


def test_pure_s0_hash_check_still_succeeds_without_native_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    executor = DagExecutor(registry=registry, blood_accelerator=BloodS0Accelerator())
    manifest = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/pure-s0",
            "steps": [
                {"id": "h0", "kind": "det", "params": {"action": "hash_check"}},
            ],
        }
    )
    receipt = executor.execute(manifest)
    assert receipt.verify_signature() is True
    assert receipt.status == "ok"
    assert _verdict_str(receipt.verdict) == "ALIGNED"
    assert receipt.step_receipts[0]["status"] == "ok"
    assert receipt.outputs["h0"]["ok"] is True


def test_strict_namespace_fragment_stripping_and_plain_json_listing(tmp_path: Path) -> None:
    ns_a = tmp_path / "ns_a"
    ns_b = tmp_path / "ns_b"
    ns_a.mkdir()
    target_path = _write_json(
        ns_b / "plain-pack.json",
        {
            "schema_version": "smartscript.v2",
            "id": "ns_b/plain-pack",
            "version": "1.2.3",
            "ability": "plain json discovery",
        },
    )

    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    registry.register_root("ns_a", ns_a)
    registry.register_root("ns_b", ns_b)

    with pytest.raises(PackNotFoundError):
        registry.resolve_uri("depot://ns_a/plain-pack")

    resolved = registry.resolve_uri("depot://ns_b/plain-pack#step-fragment")
    assert resolved.resolve() == target_path.resolve()

    listed = registry.list_packs()
    uris = [item["uri"] for item in listed]
    assert uris == ["depot://ns_b/plain-pack"]


def test_overlay_depends_on_empty_clears_vs_omitted_inherits() -> None:
    base = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/base",
            "steps": [
                {"id": "s1", "kind": "det", "depends_on": []},
                {"id": "s2", "kind": "det", "depends_on": ["s1"]},
            ],
        }
    )
    child_clear = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/child-clear",
            "extends": "test/base",
            "steps": [
                {"id": "s2", "kind": "det", "depends_on": []},
            ],
        }
    )
    child_inherit = DagManifest.from_dict(
        {
            "schema_version": "smartscript.v2",
            "id": "test/child-inherit",
            "extends": "test/base",
            "steps": [
                {"id": "s2", "kind": "det", "params": {"override": True}},
            ],
        }
    )

    manifests = {"test/base": base}
    resolved_clear = resolve_manifest_inheritance(child_clear, lambda ref: manifests[ref])
    s2_clear = next(step for step in resolved_clear.steps if step.id == "s2")
    assert s2_clear.depends_on == []

    resolved_inherit = resolve_manifest_inheritance(child_inherit, lambda ref: manifests[ref])
    s2_inherit = next(step for step in resolved_inherit.steps if step.id == "s2")
    assert s2_inherit.depends_on == ["s1"]
    assert s2_inherit.params["override"] is True


def test_canonical_cycle_detection_and_diamond_ancestors(tmp_path: Path) -> None:
    # Aliased inheritance cycle: a extends b, b extends depot://custom/a.smartscript.json#frag
    cycle_dir = tmp_path / "cycle"
    a_path = _write_json(
        cycle_dir / "a.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/a",
            "extends": "depot://custom/b",
        },
    )
    _write_json(
        cycle_dir / "b.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/b",
            "extends": "depot://custom/a.smartscript.json#frag",
        },
    )
    reg = PackRegistry(include_defaults=False, discover_plugins=False)
    reg.register_root("custom", cycle_dir)

    with pytest.raises(InheritanceCycleError):
        reg.load_manifest("depot://custom/a", resolve_inheritance=True)

    # Aliased nested-use cycle via filesystem path
    use_dir = tmp_path / "use_cycle"
    u1_path = _write_json(
        use_dir / "u1.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/u1",
            "uses": ["depot://custom/u2"],
        },
    )
    _write_json(
        use_dir / "u2.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/u2",
            "uses": [str(u1_path)],
        },
    )
    use_reg = PackRegistry(include_defaults=False, discover_plugins=False)
    use_reg.register_root("custom", use_dir)
    u1_manifest = load_manifest_from_file(u1_path)
    with pytest.raises(NestedUseCycleError):
        resolve_nested_uses(
            u1_manifest,
            lambda ref: use_reg.load_manifest(ref, resolve_inheritance=False),
        )

    # Valid shared diamond ancestors: A -> [B, C], B -> D, C -> D
    diamond_dir = tmp_path / "diamond"
    _write_json(
        diamond_dir / "d.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "diamond/d",
            "params": {"shared": True},
            "steps": [{"id": "s_d", "kind": "det"}],
        },
    )
    _write_json(
        diamond_dir / "b.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "diamond/b",
            "extends": "depot://diamond/d",
            "uses": ["depot://diamond/d"],
            "params": {"from_b": 1},
        },
    )
    _write_json(
        diamond_dir / "c.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "diamond/c",
            "extends": "depot://diamond/d",
            "uses": ["depot://diamond/d"],
            "params": {"from_c": "c"},
        },
    )
    _write_json(
        diamond_dir / "a.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "diamond/a",
            "extends": ["depot://diamond/b", "depot://diamond/c"],
            "uses": ["depot://diamond/b", "depot://diamond/c"],
        },
    )
    d_reg = PackRegistry(include_defaults=False, discover_plugins=False)
    d_reg.register_root("diamond", diamond_dir)

    resolved_a = d_reg.load_manifest("depot://diamond/a", resolve_inheritance=True)
    assert resolved_a.params["shared"] is True
    assert resolved_a.params["from_b"] == 1
    assert resolved_a.params["from_c"] == "c"
    assert any(step.id == "s_d" for step in resolved_a.steps)

    nested_uses = resolve_nested_uses(
        resolved_a,
        lambda ref: d_reg.load_manifest(ref, resolve_inheritance=False),
    )
    assert "depot://diamond/d" in nested_uses
    assert a_path.is_file()


def test_utf8_bom_tolerance_in_dag_and_registry(tmp_path: Path) -> None:
    bom_dir = tmp_path / "bom_ns"
    bom_file = _write_json(
        bom_dir / "bom-pack.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "bom_ns/bom-pack",
            "version": "0.9.0",
            "ability": "bom tolerance test",
        },
        encoding="utf-8-sig",
    )

    loaded = load_manifest_from_file(bom_file)
    assert loaded.id == "bom_ns/bom-pack"
    assert loaded.version == "0.9.0"

    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    registry.register_root("bom_ns", bom_dir)
    listed = registry.list_packs()
    assert len(listed) == 1
    assert listed[0]["id"] == "bom_ns/bom-pack"
    assert listed[0]["version"] == "0.9.0"


def test_fallback_export_merkle_digest_and_windows_subprocess_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert callable(Fallback)
    assert "Fallback" in core_pkg.__all__
    assert "ALIGNED" in ALIGNMENT_VERDICTS

    sample_a = {"b": 2, "a": 1}
    sample_b = {"a": 1, "b": 2}
    expected = hashlib.sha256(canonical_json_bytes(sample_a)).hexdigest()
    assert algebra_mod._merkle_digest(sample_a) == expected
    assert algebra_mod._merkle_digest(sample_b) == expected

    monkeypatch.setattr(algebra_mod.sys, "platform", "linux")
    assert algebra_mod._windows_subprocess_kwargs() == {}

    if hasattr(subprocess, "CREATE_NO_WINDOW") and hasattr(subprocess, "STARTF_USESHOWWINDOW"):
        monkeypatch.setattr(algebra_mod.sys, "platform", "win32")
        win_kwargs = algebra_mod._windows_subprocess_kwargs()
        assert win_kwargs["creationflags"] == subprocess.CREATE_NO_WINDOW
        assert win_kwargs["startupinfo"].dwFlags & subprocess.STARTF_USESHOWWINDOW


def test_blood_s0_accelerator_skips_oneshot_when_capability_lacks_opcode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    fake_blood = tmp_path / "blood"
    fake_blood.write_text("#!/usr/bin/env sh\nexit 1\n", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: str(fake_blood) if name == "blood" else None)

    spawn_calls: list[list[str]] = []

    def _forbid_spawn(cmd: list[str], **_kwargs: Any) -> Any:
        spawn_calls.append(list(cmd))
        raise AssertionError(f"Unexpected oneshot spawn: {cmd}")

    monkeypatch.setattr(subprocess, "run", _forbid_spawn)

    report = NativeCapabilityReportV1(
        blood_available=True,
        binary_path=str(fake_blood),
        binary_sha256="0" * 64,
        version="blood 0.0.23",
        protocol_version="oneshot-cli.v1",
        persistent_ndjson_supported=False,
        supported_opcodes=("airlock",),
        probed_utc="2027-01-01T00:00:00+00:00",
        probe_duration_ms=1.0,
    )
    accel = BloodS0Accelerator(capability_report=report)

    pure_result = accel.run_s0("query_norm", {"query": "  Hello   WORLD  "})
    assert pure_result["ok"] is True
    assert pure_result["backend"] == "python_fast_path"
    assert pure_result["used_native"] is False
    assert pure_result["result"]["normalized"] == "hello world"

    builtin_result = accel.run_s0("hash_check", {"target": "sample.py"})
    assert builtin_result["ok"] is True
    assert builtin_result["backend"] == "python_fallback"
    assert builtin_result["used_native"] is False
    assert builtin_result["result"]["verified"] is True

    assert spawn_calls == []
