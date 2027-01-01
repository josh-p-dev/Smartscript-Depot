"""Behavioral tests for Tier 2.5 harness schema, defaults, and 3gear-core escalation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from smartscript_depot.config import default_depot_config, run_doctor
from smartscript_depot.config.schema import (
    ALL_BUILTIN_ABILITY_NAMES,
    BUILTIN_ABILITY_NAMES,
    DEFAULT_S2_5_HARNESS_MODEL,
    DEFAULT_S2_5_HARNESS_PROVIDER,
    HARNESS_ARGV_TEMPLATES,
    S2_5_HARNESS_PROVENANCE,
    HarnessSpec,
)
from smartscript_depot.core import DagExecutor, PackRegistry, SmartScriptRunReceipt
from smartscript_depot.core.dag import topological_sort_steps


def _fake_secret(prefix: str, body: str = "test_key_0123456789abcdef") -> str:
    """Build synthetic env values dynamically to satisfy public hygiene checks."""
    return prefix + body


def test_default_config_includes_s2_5_harness_and_ephemeral_providers() -> None:
    cfg = default_depot_config()

    assert "s2_5_harness" in cfg.abilities
    ability = cfg.abilities["s2_5_harness"]
    assert ability.provider == DEFAULT_S2_5_HARNESS_PROVIDER
    assert ability.model == DEFAULT_S2_5_HARNESS_MODEL
    assert ability.latency == "background"
    assert ability.privacy == "cloud_ok"
    assert "gemini_cli_ephemeral" in ability.fallbacks
    assert ability.extra["airlock_required"] is True
    assert ability.extra["provenance"] == S2_5_HARNESS_PROVENANCE == "s2_5_harness_live"

    for provider_name, expected_harness in (
        ("codex_ephemeral", "codex"),
        ("gemini_cli_ephemeral", "gemini"),
    ):
        assert provider_name in cfg.providers
        provider = cfg.providers[provider_name]
        assert provider.kind == "process"
        assert provider.local is False
        assert provider.api_key_env is None
        assert provider.extra["harness"] == expected_harness
        assert provider.extra["ephemeral"] is True
        assert provider.extra["airlock_required"] is True
        assert provider.extra["provenance"] == "s2_5_harness_live"


def test_builtin_ability_names_backward_compatible_and_all_includes_s2_5_harness() -> None:
    expected_legacy = (
        "s0_exact",
        "s1_gate",
        "s2_fast",
        "s2_curious",
        "s2_creative",
        "local_stt",
        "local_tts",
        "local_wake",
    )
    assert BUILTIN_ABILITY_NAMES == expected_legacy
    assert len(BUILTIN_ABILITY_NAMES) == 8
    assert "s2_5_harness" not in BUILTIN_ABILITY_NAMES
    assert "s2_5_harness" in ALL_BUILTIN_ABILITY_NAMES
    assert ALL_BUILTIN_ABILITY_NAMES[:8] == BUILTIN_ABILITY_NAMES


def test_harness_spec_for_harness_and_render_argv_happy_paths() -> None:
    codex = HarnessSpec.for_harness("codex")
    assert codex.argv_template == HARNESS_ARGV_TEMPLATES["codex"]
    assert codex.airlock_required is True
    assert codex.provenance == "s2_5_harness_live"
    assert codex.render_argv("audit diff") == ["codex", "exec", "audit diff"]

    gemini = HarnessSpec.for_harness("gemini", timeout_s=90.0)
    assert gemini.timeout_s == 90.0
    assert gemini.render_argv("summarize log", extra_args=["--json"]) == [
        "gemini",
        "-p",
        "summarize log",
        "--json",
    ]

    custom = HarnessSpec.for_harness(
        "custom",
        argv_template=("{binary}", "--model", "{model}", "--prompt", "{prompt}"),
    )
    assert custom.render_argv(
        "check schema",
        binary="harness-cli",
        model="fast-v1",
        extra_args=("--strict",),
    ) == ["harness-cli", "--model", "fast-v1", "--prompt", "check schema", "--strict"]


@pytest.mark.parametrize(
    ("harness", "kwargs"),
    [
        ("unknown_harness", {}),
        ("codex", {"timeout_s": 0.0}),
        ("codex", {"timeout_s": -5.0}),
        ("custom", {"argv_template": ()}),
        ("custom", {"argv_template": ("", "{prompt}")}),
    ],
)
def test_harness_spec_for_harness_rejects_invalid_inputs(
    harness: str,
    kwargs: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        HarnessSpec.for_harness(harness, **kwargs)  # type: ignore[arg-type]


def test_harness_spec_render_argv_rejects_unresolved_and_invalid_args() -> None:
    custom = HarnessSpec.for_harness(
        "custom",
        argv_template=("{binary}", "--model", "{model}", "{prompt}"),
    )
    with pytest.raises(ValueError):
        custom.render_argv("hello", model="m1")
    with pytest.raises(ValueError):
        custom.render_argv("hello", binary="tool")
    with pytest.raises(ValueError):
        custom.render_argv("hello", binary="tool", model="m1", extra_args=[""])

    empty_spec = HarnessSpec(name="broken", argv_template=())
    with pytest.raises(ValueError):
        empty_spec.render_argv("hello")


def test_run_doctor_passes_without_warnings_when_api_keys_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", _fake_secret("jev_"))
    monkeypatch.setenv("OPENROUTER_API_KEY", _fake_secret("or_"))

    report = run_doctor(default_depot_config(), live=False)
    assert report["ok"] is True
    assert report["warnings"] == []


def test_3gear_core_loads_sorts_verifies_and_executes_with_s2_5() -> None:
    registry = PackRegistry(include_defaults=True, discover_plugins=False)
    manifest = registry.load_manifest("depot://bases/3gear-core", resolve_inheritance=True)

    ordered_ids = [step.id for step in topological_sort_steps(manifest.steps)]
    assert ordered_ids == ["s0", "s1", "s2", "s2_5"]

    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src_dir}
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "smartscript_depot",
            "verify",
            "depot://bases/3gear-core",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    verify_payload = json.loads(proc.stdout)
    assert verify_payload["ok"] is True
    cert = verify_payload["certificate"]
    assert cert["effect_ok"] is True
    assert cert["taint_ok"] is True
    assert cert["bounds_ok"] is True

    executor = DagExecutor(registry=registry)
    receipt = executor.execute(
        "depot://bases/3gear-core",
        context={"query": "verify 3gear core", "input": "sample"},
    )
    assert isinstance(receipt, SmartScriptRunReceipt)
    assert receipt.verify_signature() is True
    receipt_step_ids = [step["step"] for step in receipt.step_receipts]
    for expected_id in ("s0", "s1", "s2", "s2_5"):
        assert expected_id in receipt_step_ids
