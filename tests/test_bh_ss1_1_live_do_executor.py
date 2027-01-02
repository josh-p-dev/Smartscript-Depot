"""Real behavioral tests for live `/do` pack execution (BH-SS1-1, #359)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.meta.composer import SmartScriptComposer
from smartscript_depot.meta.do_router import DoRouter

_DO_ROUTER_PATH = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "smartscript_depot"
    / "meta"
    / "do_router.py"
)


def _write_pack(root: Path, name: str, manifest: dict[str, Any]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{name}.smartscript.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return path


def test_route_to_existing_executes_real_pack_via_context_uri(tmp_path: Path) -> None:
    ns_dir = tmp_path / "packs" / "custom"
    _write_pack(
        ns_dir,
        "alpha-check",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/alpha-check",
            "name": "Alpha Check",
            "version": "1.0.0",
            "ability": "verify alpha telemetry snapshot",
            "steps": [
                {"id": "step_a", "kind": "s0", "params": {"action": "echo", "label": "alpha"}},
                {
                    "id": "step_b",
                    "kind": "s0",
                    "params": {"action": "hash_check", "label": "beta"},
                    "depends_on": ["step_a"],
                },
            ],
        },
    )
    registry = PackRegistry(include_defaults=False)
    registry.register_root("custom", ns_dir)
    router = DoRouter(
        registry=registry,
        executor=DagExecutor(registry=registry, offline=True),
        composer=SmartScriptComposer(store_dir=tmp_path / "store"),
        enable_live_s1=False,
    )

    receipt = router.dispatch(
        "run alpha telemetry check",
        context={"pack_uri": "depot://custom/alpha-check"},
        s1_scores={"route_action": "ROUTE_TO_EXISTING", "existing_fit_confidence": 0.95},
    )

    assert receipt["route"] == "ROUTE_TO_EXISTING"
    assert receipt["status"] == "ok"
    assert receipt["latency_ms"]["execute"] > 0.0
    execution = receipt["outputs"]["execution"]
    assert execution["status"] == "ok"
    assert execution["pack_uri"] == "depot://custom/alpha-check"
    assert execution["script_id"] == "custom/alpha-check"
    assert "step_a" in execution["outputs"]
    assert "step_b" in execution["outputs"]
    assert len(execution["step_receipts"]) == 2
    assert execution["run_receipt"]["hmac_signature"]


def test_route_to_existing_matches_registry_pack_by_intent_tokens(tmp_path: Path) -> None:
    ns_dir = tmp_path / "packs" / "ops"
    _write_pack(
        ns_dir,
        "telemetry-digest",
        {
            "schema_version": "smartscript.v2",
            "id": "ops/telemetry-digest",
            "name": "Telemetry Digest",
            "version": "1.0.0",
            "ability": "summarize telemetry metrics report",
            "steps": [
                {"id": "digest", "kind": "s0", "params": {"action": "echo", "label": "digest"}},
            ],
        },
    )
    registry = PackRegistry(include_defaults=False)
    registry.register_root("ops", ns_dir)
    router = DoRouter(
        registry=registry,
        executor=DagExecutor(registry=registry, offline=True),
        composer=SmartScriptComposer(store_dir=tmp_path / "store"),
        enable_live_s1=False,
    )

    receipt = router.dispatch(
        "summarize telemetry metrics",
        s1_scores={"route_action": "ROUTE_TO_EXISTING", "existing_fit_confidence": 0.9},
    )

    assert receipt["route"] == "ROUTE_TO_EXISTING"
    assert receipt["status"] == "ok"
    assert receipt["latency_ms"]["execute"] > 0.0
    execution = receipt["outputs"]["execution"]
    assert execution["status"] == "ok"
    assert execution["pack_uri"] == "depot://ops/telemetry-digest"
    assert "digest" in execution["outputs"]


def test_auto_compose_now_executes_composed_manifest(tmp_path: Path) -> None:
    registry = PackRegistry(include_defaults=False)
    router = DoRouter(
        registry=registry,
        executor=DagExecutor(registry=registry, offline=True),
        composer=SmartScriptComposer(store_dir=tmp_path / "store"),
        enable_live_s1=False,
    )

    receipt = router.dispatch(
        "normalize and archive audit snapshot",
        context={"target": "audit"},
        s1_scores={
            "route_action": "AUTO_COMPOSE_NOW",
            "composition_tractable": 0.92,
            "existing_fit_confidence": 0.1,
        },
    )

    assert receipt["route"] == "AUTO_COMPOSE_NOW"
    assert receipt["status"] == "ok"
    assert receipt["latency_ms"]["execute"] > 0.0
    assert "composed" in receipt["outputs"]
    execution = receipt["outputs"]["execution"]
    assert execution["status"] == "ok"
    assert execution["pack_uri"].startswith("depot://ephemeral/ss-")
    assert execution["step_receipts"]
    assert execution["run_receipt"]["hmac_signature"]


def test_route_to_existing_surfaces_missing_pack_error(tmp_path: Path) -> None:
    registry = PackRegistry(include_defaults=False)
    router = DoRouter(
        registry=registry,
        executor=DagExecutor(registry=registry, offline=True),
        composer=SmartScriptComposer(store_dir=tmp_path / "store"),
        enable_live_s1=False,
    )

    receipt = router.dispatch(
        "execute missing pack",
        context={"pack_uri": "depot://missing/does-not-exist"},
        s1_scores={"route_action": "ROUTE_TO_EXISTING", "existing_fit_confidence": 0.9},
    )

    assert receipt["route"] == "ROUTE_TO_EXISTING"
    assert receipt["status"] == "error"
    assert receipt["latency_ms"]["execute"] > 0.0
    execution = receipt["outputs"]["execution"]
    assert execution["status"] == "error"
    assert "PackNotFoundError" in execution["error"]


def test_route_to_existing_surfaces_failing_step_error(tmp_path: Path) -> None:
    ns_dir = tmp_path / "packs" / "broken"
    _write_pack(
        ns_dir,
        "cyclic-pack",
        {
            "schema_version": "smartscript.v2",
            "id": "broken/cyclic-pack",
            "steps": [
                {"id": "a", "kind": "s0", "depends_on": ["b"]},
                {"id": "b", "kind": "s0", "depends_on": ["a"]},
            ],
        },
    )
    registry = PackRegistry(include_defaults=False)
    registry.register_root("broken", ns_dir)
    router = DoRouter(
        registry=registry,
        executor=DagExecutor(registry=registry, offline=True),
        composer=SmartScriptComposer(store_dir=tmp_path / "store"),
        enable_live_s1=False,
    )

    receipt = router.dispatch(
        "run cyclic pack",
        context={"pack_uri": "depot://broken/cyclic-pack"},
        s1_scores={"route_action": "ROUTE_TO_EXISTING", "existing_fit_confidence": 0.9},
    )

    assert receipt["route"] == "ROUTE_TO_EXISTING"
    assert receipt["status"] == "error"
    assert receipt["latency_ms"]["execute"] > 0.0
    execution = receipt["outputs"]["execution"]
    assert execution["status"] == "error"
    assert "Cycle" in execution["error"] or "DagValidationError" in execution["error"]


def test_do_router_line_count_stays_within_ceiling() -> None:
    line_count = len(_DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= 250, f"do_router.py exceeded 250 LOC: {line_count}"
