"""Tests for process harness routing, privacy wall, airlock scrubbing, and S2.5 execution."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from smartscript_depot.config.providers import (
    ProcessInvokeClient,
    render_harness_argv,
)
from smartscript_depot.config.router import (
    CapabilityRouter,
    RoutingError,
    _is_provider_local,
)
from smartscript_depot.config.schema import (
    AbilityConfig,
    AbilityNeed,
    CoreConfig,
    DepotConfig,
    ProviderConfig,
)


def _make_config(
    providers: dict[str, ProviderConfig],
    abilities: dict[str, AbilityConfig] | None = None,
) -> DepotConfig:
    return DepotConfig(
        core=CoreConfig(),
        providers=providers,
        abilities=abilities or {},
    )


def _fake_runner(
    *,
    returncode: int = 0,
    stdout: str = '{"status": "ok"}',
    stderr: str = "",
) -> tuple[list[dict[str, Any]], Any]:
    calls: list[dict[str, Any]] = []

    def _run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    return calls, _run


# ---------------------------------------------------------------------------
# 1. Default ProcessInvokeClient auto-instantiation & explicit injection
# ---------------------------------------------------------------------------


def test_router_auto_instantiates_process_client_when_process_provider_exists() -> None:
    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
                timeout_s=45.0,
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    assert isinstance(router.process_client, ProcessInvokeClient)
    assert router.process_client.argv == ["codex"]
    assert router.process_client.timeout_s == 45.0


def test_router_process_client_is_none_when_no_process_providers_exist() -> None:
    cfg = _make_config(
        providers={
            "local_exact": ProviderConfig(
                name="local_exact",
                kind="local_exact",
                local=True,
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    assert router.process_client is None


def test_router_preserves_explicit_process_client_injection() -> None:
    _, runner = _fake_runner()
    injected = ProcessInvokeClient(argv=["custom-cli"], timeout_s=12.0, runner=runner)
    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
            ),
        },
    )
    router = CapabilityRouter(config=cfg, process_client=injected)
    assert router.process_client is injected


# ---------------------------------------------------------------------------
# 2. _is_provider_local() classification for process providers
# ---------------------------------------------------------------------------


def test_is_provider_local_for_cloud_remote_and_local_process_providers() -> None:
    codex = ProviderConfig(name="codex", kind="process", local=False, argv=["codex"])
    gemini = ProviderConfig(name="gemini", kind="process", local=False, argv=["gemini"])
    remote_override = ProviderConfig(
        name="remote_cli",
        kind="process",
        local=True,
        argv=["remote-cli"],
        extra={"remote": True},
    )
    ollama_vlm = ProviderConfig(
        name="ollama_vlm",
        kind="process",
        local=True,
        argv=["ollama", "run", "llava"],
    )

    assert _is_provider_local(codex) is False
    assert _is_provider_local(gemini) is False
    assert _is_provider_local(remote_override) is False
    assert _is_provider_local(ollama_vlm) is True


# ---------------------------------------------------------------------------
# 3. Privacy wall for local_only s2_5_harness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cli_name", ["codex", "gemini"])
def test_privacy_wall_refuses_cloud_process_providers_without_local_fallback(
    cli_name: str,
) -> None:
    cfg = _make_config(
        providers={
            cli_name: ProviderConfig(
                name=cli_name,
                kind="process",
                local=False,
                argv=[cli_name],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider=cli_name,
                model="default",
                privacy="cloud_ok",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    with pytest.raises(RoutingError, match="local_only"):
        router.resolve(AbilityNeed(ability="s2_5_harness", privacy="local_only"))


def test_privacy_wall_routes_to_local_process_fallback_when_configured() -> None:
    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
            ),
            "ollama_vlm": ProviderConfig(
                name="ollama_vlm",
                kind="process",
                local=True,
                argv=["ollama", "run", "{model}", "{prompt}"],
                extra={"default_model": "llava:latest"},
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="codex",
                model="o4-mini",
                privacy="cloud_ok",
                fallbacks=["ollama_vlm"],
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    route = router.resolve(AbilityNeed(ability="s2_5_harness", privacy="local_only"))
    assert route.provider.name == "ollama_vlm"
    assert route.is_local is True
    assert route.model == "llava:latest"


# ---------------------------------------------------------------------------
# 4. Argv templates (render_harness_argv and invoke_harness)
# ---------------------------------------------------------------------------


def test_render_harness_argv_codex_bare_and_explicit_template() -> None:
    cmd_bare, stdin_bare = render_harness_argv(["codex"], "fix the bug")
    assert cmd_bare == ["codex", "exec", "fix the bug"]
    assert stdin_bare is None

    cmd_tpl, stdin_tpl = render_harness_argv(
        ["codex", "exec", "{prompt}"],
        "fix the bug",
    )
    assert cmd_tpl == ["codex", "exec", "fix the bug"]
    assert stdin_tpl is None


def test_render_harness_argv_gemini_bare_and_explicit_template() -> None:
    cmd_bare, stdin_bare = render_harness_argv(["gemini"], "summarize diff")
    assert cmd_bare == ["gemini", "-p", "summarize diff"]
    assert stdin_bare is None

    cmd_tpl, stdin_tpl = render_harness_argv(
        ["gemini", "-p", "{prompt}"],
        "summarize diff",
    )
    assert cmd_tpl == ["gemini", "-p", "summarize diff"]
    assert stdin_tpl is None


def test_invoke_harness_supports_toml_command_extra_key() -> None:
    calls, runner = _fake_runner(stdout="ok")
    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=[],
                extra={"command": ["codex"]},
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="codex",
                model="default",
            ),
        },
    )
    router = CapabilityRouter(
        config=cfg,
        process_client=ProcessInvokeClient(runner=runner),
    )
    result = router.invoke_harness("audit module")
    assert result["ok"] is True
    assert len(calls) == 1
    assert calls[0]["cmd"] == ["codex", "exec", "audit module"]
    assert calls[0]["kwargs"]["input"] is None


def test_render_harness_argv_custom_templates_and_stdin_fallback() -> None:
    cmd_tpl, stdin_tpl = render_harness_argv(
        ["my-cli", "--model={model}", "--prompt", "{prompt}"],
        "check invariants",
        model="local-7b",
        extra_args=["--json"],
    )
    assert cmd_tpl == [
        "my-cli",
        "--model=local-7b",
        "--prompt",
        "check invariants",
        "--json",
    ]
    assert stdin_tpl is None

    cmd_stdin, stdin_text = render_harness_argv(
        ["custom-runner", "--batch"],
        "analyze payload",
        extra_args=["--strict"],
    )
    assert cmd_stdin == ["custom-runner", "--batch", "--strict"]
    assert stdin_text == "analyze payload"


# ---------------------------------------------------------------------------
# 5. Airlock scrubbing BEFORE dispatch and on stdout/stderr return
# ---------------------------------------------------------------------------


def test_airlock_scrubs_secrets_before_dispatch_and_on_return() -> None:
    secret_sk = "sk-" + "a1b2c3d4e5f6g7h8901234"
    secret_jev = "jev_" + "secret1234567890"
    secret_bearer = "Bearer " + "tok_secret_987654321"

    calls, runner = _fake_runner(
        stdout=f"out {secret_sk} and {secret_jev}",
        stderr=f"err {secret_bearer}",
    )
    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="codex",
                model="default",
            ),
        },
    )
    router = CapabilityRouter(
        config=cfg,
        process_client=ProcessInvokeClient(runner=runner),
    )

    prompt = f"Use {secret_sk} and {secret_jev} with {secret_bearer}"
    result = router.invoke_harness(
        prompt,
        extra_args=[f"--token={secret_sk}", f"--auth={secret_bearer}"],
    )

    assert len(calls) == 1
    dispatched_joined = " ".join(calls[0]["cmd"])
    for raw_secret in (secret_sk, secret_jev, secret_bearer):
        assert raw_secret not in dispatched_joined
        assert raw_secret not in result["stdout"]
        assert raw_secret not in result["stderr"]
    assert "[REDACTED]" in dispatched_joined
    assert "[REDACTED]" in result["stdout"]
    assert "[REDACTED]" in result["stderr"]


def test_airlock_scrubs_before_real_subprocess_sees_argv() -> None:
    secret_sk = "sk-" + "a1b2c3d4e5f6g7h8901234"
    secret_jev = "jev_" + "secret1234567890"
    script = "import json, sys; print(json.dumps({'argv': sys.argv[1:]}))"
    cfg = _make_config(
        providers={
            "py_echo": ProviderConfig(
                name="py_echo",
                kind="process",
                local=True,
                argv=[sys.executable, "-c", script, "{prompt}"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="py_echo",
                model="local",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    result = router.invoke_harness(
        f"key={secret_sk}",
        extra_args=[f"jev={secret_jev}"],
    )
    assert result["ok"] is True
    seen_args = result["json"]["argv"]
    joined = " ".join(seen_args)
    assert secret_sk not in joined
    assert secret_jev not in joined
    assert "[REDACTED]" in joined


# ---------------------------------------------------------------------------
# 6. Real subprocess execution (success, non-zero, timeout, missing, dry_run)
# ---------------------------------------------------------------------------


def test_real_subprocess_success_with_json_parsing_and_telemetry() -> None:
    script = (
        "import json, sys; "
        "payload = {'echo': sys.argv[1], 'ok': True}; "
        "print(json.dumps(payload))"
    )
    cfg = _make_config(
        providers={
            "py_harness": ProviderConfig(
                name="py_harness",
                kind="process",
                local=True,
                argv=[sys.executable, "-c", script, "{prompt}"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="py_harness",
                model="local-py",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    result = router.invoke_harness("hello harness")

    assert result["ok"] is True
    assert result["exit_code"] == 0
    assert result["returncode"] == 0
    assert result["wall_ms"] > 0
    assert result["provenance"] == "s2_5_harness_live"
    assert "hello harness" in result["stdout_summary"]
    assert result["json"] == {"echo": "hello harness", "ok": True}


def test_real_subprocess_nonzero_exit_fails_closed() -> None:
    script = "import sys; sys.stderr.write('boom\\n'); sys.exit(2)"
    cfg = _make_config(
        providers={
            "py_fail": ProviderConfig(
                name="py_fail",
                kind="process",
                local=True,
                argv=[sys.executable, "-c", script, "{prompt}"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="py_fail",
                model="local-py",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    result = router.invoke_harness("trigger failure")

    assert result["ok"] is False
    assert result["exit_code"] == 2
    assert result["returncode"] == 2
    assert result["verdict"] == "INTELLIGENCE_UNAVAILABLE"
    assert result["provenance"] == "intelligence_unavailable"


def test_real_subprocess_timeout_returns_124_fail_closed() -> None:
    script = "import time; time.sleep(5)"
    cfg = _make_config(
        providers={
            "py_slow": ProviderConfig(
                name="py_slow",
                kind="process",
                local=True,
                argv=[sys.executable, "-c", script, "{prompt}"],
                timeout_s=0.1,
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="py_slow",
                model="local-py",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    result = router.invoke_harness("wait forever", timeout_s=0.15)

    assert result["ok"] is False
    assert result["timed_out"] is True
    assert result["exit_code"] == 124
    assert result["returncode"] == 124
    assert result["verdict"] == "INTELLIGENCE_UNAVAILABLE"


def test_missing_binary_returns_127_fail_closed() -> None:
    cfg = _make_config(
        providers={
            "ghost_cli": ProviderConfig(
                name="ghost_cli",
                kind="process",
                local=True,
                argv=["nonexistent_smartscript_cli_binary_xyz_99999"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="ghost_cli",
                model="local",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    result = router.invoke_harness("ping")

    assert result["ok"] is False
    assert result["exit_code"] == 127
    assert result["returncode"] == 127
    assert result["verdict"] == "INTELLIGENCE_UNAVAILABLE"


def test_dry_run_does_not_spawn_subprocess() -> None:
    def _exploding_runner(*_args: Any, **_kwargs: Any) -> Any:
        msg = "subprocess should not be spawned during dry_run"
        raise AssertionError(msg)

    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="codex",
                model="default",
            ),
        },
    )
    router = CapabilityRouter(
        config=cfg,
        process_client=ProcessInvokeClient(runner=_exploding_runner),
    )
    result = router.invoke_harness("dry run prompt", dry_run=True)

    assert result["ok"] is True
    assert result["dry_run"] is True
    assert result["provenance"] == "s2_5_harness_dry_run"
    assert result["wall_ms"] == 0.0
    assert result["argv"] == ["codex", "exec", "dry run prompt"]


# ---------------------------------------------------------------------------
# 7. harness_s2_5(...) step adapter behavior
# ---------------------------------------------------------------------------


def test_harness_s2_5_step_adapter_success_attaches_step_id() -> None:
    script = "import json, sys; print(json.dumps({'received': sys.argv[1]}))"
    cfg = _make_config(
        providers={
            "py_step": ProviderConfig(
                name="py_step",
                kind="process",
                local=True,
                argv=[sys.executable, "-c", script, "{prompt}"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="py_step",
                model="local-py",
            ),
        },
    )
    router = CapabilityRouter(config=cfg)
    step = {
        "id": "step_harness_01",
        "kind": "s2_5_harness",
        "params": {"prompt": "verify step output"},
    }
    result = router.harness_s2_5(step=step, context={}, step_outputs={})

    assert result["ok"] is True
    assert result["step_id"] == "step_harness_01"
    assert result["json"] == {"received": "verify step output"}


def test_harness_s2_5_step_adapter_fails_closed_with_scrubbed_error() -> None:
    secret_bearer = "Bearer " + "tok_secret_987654321"

    def _raising_runner(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(f"upstream crash with {secret_bearer}")

    cfg = _make_config(
        providers={
            "codex": ProviderConfig(
                name="codex",
                kind="process",
                local=False,
                argv=["codex"],
            ),
        },
        abilities={
            "s2_5_harness": AbilityConfig(
                name="s2_5_harness",
                provider="codex",
                model="default",
            ),
        },
    )
    router = CapabilityRouter(
        config=cfg,
        process_client=ProcessInvokeClient(runner=_raising_runner),
    )
    step = {
        "id": "step_harness_err",
        "kind": "s2_5_harness",
        "params": {"prompt": "do work"},
    }
    result = router.harness_s2_5(step=step, context={}, step_outputs={})

    assert result["ok"] is False
    assert result["verdict"] == "INTELLIGENCE_UNAVAILABLE"
    assert result["provenance"] == "intelligence_unavailable"
    assert result["step_id"] == "step_harness_err"
    assert secret_bearer not in result["error"]
    assert "[REDACTED]" in result["error"]
