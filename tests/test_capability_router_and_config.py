"""Behavioral tests for smartscript_depot.config and CapabilityRouter."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.config import (
    BUILTIN_ABILITY_NAMES,
    AbilityConfig,
    AbilityNeed,
    CapabilityRouter,
    ConfigSecretLeakError,
    DepotConfig,
    JevS1Client,
    LocalOpenAICompatClient,
    OpenRouterClient,
    RoutingError,
    default_depot_config,
    find_project_config,
    init_global_config,
    load_config,
    run_doctor,
    validate_no_secret_leaks,
)


def _fake_secret(prefix: str, body: str = "abc123XYZ7890defghijklmnop") -> str:
    """Build synthetic token strings dynamically to avoid static scanner hits."""
    return prefix + body


class _RecordingTransport:
    """Minimal callable HTTP transport capturing outgoing requests."""

    def __init__(self, responses: list[dict[str, Any]] | dict[str, Any]) -> None:
        self._responses = responses if isinstance(responses, list) else [responses]
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "url": url,
                "payload": payload,
                "headers": headers,
                "timeout_s": timeout_s,
            }
        )
        idx = min(len(self.calls) - 1, len(self._responses) - 1)
        return self._responses[idx]


# ---------------------------------------------------------------------------
# 1. Schema defaults & extensible app namespaces
# ---------------------------------------------------------------------------


def test_default_config_contains_all_builtin_abilities() -> None:
    cfg = default_depot_config()
    assert isinstance(cfg, DepotConfig)

    expected_abilities = {
        "s0_exact",
        "s1_gate",
        "s2_fast",
        "s2_curious",
        "s2_creative",
        "local_stt",
        "local_tts",
        "local_wake",
    }
    assert set(BUILTIN_ABILITY_NAMES) == expected_abilities
    assert expected_abilities.issubset(cfg.abilities.keys())

    for name in ("s2_fast", "s2_curious", "s2_creative"):
        ability = cfg.abilities[name]
        assert ability.model == "deepseek/deepseek-v4.1-flash-1214"
        assert "local_openai" in ability.fallbacks

    assert cfg.abilities["s1_gate"].provider == "jev"
    assert cfg.abilities["s1_gate"].model == "jev-1.16.0"

    assert cfg.abilities["s0_exact"].provider == "local_exact"
    assert cfg.abilities["s0_exact"].privacy == "local_only"

    for audio_name in ("local_stt", "local_tts", "local_wake"):
        ability = cfg.abilities[audio_name]
        assert ability.provider == "local_audio"
        assert ability.privacy == "local_only"


def test_default_config_providers_and_app_namespaces() -> None:
    cfg = default_depot_config()
    for name in ("local_exact", "local_audio", "local_openai", "jev", "openrouter"):
        assert name in cfg.providers

    assert cfg.providers["local_exact"].local is True
    assert cfg.providers["local_audio"].local is True
    assert cfg.providers["local_openai"].local is True
    assert cfg.providers["jev"].api_key_env == "JEV_API_KEY"
    assert cfg.providers["openrouter"].api_key_env == "OPENROUTER_API_KEY"

    assert cfg.app("nonexistent_plugin") == {}
    cfg.apps["notes"] = {"theme": "dark", "autosave": True}
    assert cfg.app("notes") == {"theme": "dark", "autosave": True}
    assert cfg.app("other") == {}


# ---------------------------------------------------------------------------
# 2. Layered TOML loading & project discovery
# ---------------------------------------------------------------------------


def test_layered_toml_loading_and_walking_up(tmp_path: Path) -> None:
    global_cfg = tmp_path / "global" / "config.toml"
    global_cfg.parent.mkdir(parents=True)
    global_cfg.write_text(
        """
[core]
default_privacy = "local_only"
cache_dir = "custom-global-cache"

[abilities.s2_fast]
provider = "openrouter"
model = "global/fast-model"
fallback_providers = ["local_openai"]

[apps.demo]
mode = "global"
retries = 3
""".strip(),
        encoding="utf-8",
    )

    repo_root = tmp_path / "workspace"
    nested = repo_root / "a" / "b" / "c"
    nested.mkdir(parents=True)

    # Parent repo config
    (repo_root / ".smartscript-depot.toml").write_text(
        """
[core]
default_privacy = "cloud_ok"

[abilities.s2_fast]
model = "project/fast-model"
fallbacks = ["local_openai"]

[apps.demo]
mode = "project"
feature_flag = true
""".strip(),
        encoding="utf-8",
    )

    found = find_project_config(nested)
    assert found == repo_root / ".smartscript-depot.toml"

    # Deeper subdir without any config returns None when rooted outside repo
    orphan = tmp_path / "orphan" / "sub"
    orphan.mkdir(parents=True)
    assert find_project_config(orphan) is None

    # Load full stack: defaults -> global -> project -> runtime overrides
    cfg = load_config(
        repo_root=nested,
        global_config_path=global_cfg,
        overrides={
            "abilities": {
                "s2_fast": {
                    "model": "runtime/fast-model",
                }
            },
            "apps": {
                "demo": {
                    "mode": "runtime",
                }
            },
        },
    )

    assert cfg.core.cache_dir == "custom-global-cache"
    assert cfg.core.default_privacy == "cloud_ok"
    assert cfg.abilities["s2_fast"].model == "runtime/fast-model"
    assert "local_openai" in cfg.abilities["s2_fast"].fallbacks
    assert cfg.app("demo")["mode"] == "runtime"


def test_nearest_project_config_wins_and_fallback_providers_alias(tmp_path: Path) -> None:
    global_cfg = tmp_path / "global.toml"
    global_cfg.write_text("", encoding="utf-8")

    outer = tmp_path / "outer"
    inner = outer / "inner"
    deep = inner / "deep"
    deep.mkdir(parents=True)

    (outer / ".smartscript-depot.toml").write_text(
        """
[abilities.s2_curious]
model = "outer/model"
fallback_providers = ["local_openai"]
""".strip(),
        encoding="utf-8",
    )
    (inner / ".smartscript-depot.toml").write_text(
        """
[abilities.s2_curious]
model = "inner/model"
fallback_providers = ["local_openai"]
""".strip(),
        encoding="utf-8",
    )

    assert find_project_config(deep) == inner / ".smartscript-depot.toml"
    cfg = load_config(repo_root=deep, global_config_path=global_cfg)
    assert cfg.abilities["s2_curious"].model == "inner/model"
    assert cfg.abilities["s2_curious"].fallbacks == ["local_openai"]


# ---------------------------------------------------------------------------
# 3. init_global_config
# ---------------------------------------------------------------------------


def test_init_global_config_valid_toml_and_force_behavior(tmp_path: Path) -> None:
    cfg_path = tmp_path / "nested" / "dir" / "config.toml"

    created = init_global_config(path=cfg_path, force=False)
    assert created == cfg_path
    assert cfg_path.exists()

    text = cfg_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    assert isinstance(parsed, dict)
    validate_no_secret_leaks(parsed, path=str(cfg_path))

    sentinel = '# custom user config\n[core]\ndefault_privacy = "local_only"\n'
    cfg_path.write_text(sentinel, encoding="utf-8")

    init_global_config(path=cfg_path, force=False)
    assert cfg_path.read_text(encoding="utf-8") == sentinel

    init_global_config(path=cfg_path, force=True)
    overwritten = cfg_path.read_text(encoding="utf-8")
    assert overwritten != sentinel
    assert isinstance(tomllib.loads(overwritten), dict)


# ---------------------------------------------------------------------------
# 4. ConfigSecretLeakError detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "prefix",
    ["sk-", "sk-or-", "or-", "jev_", "ghp_"],
)
def test_secret_leak_rejected_in_toml_and_overrides(tmp_path: Path, prefix: str) -> None:
    token = _fake_secret(prefix)

    # Global TOML
    global_cfg = tmp_path / f"global_{prefix.strip('-_')}.toml"
    global_cfg.write_text(
        f'[providers.openrouter]\napi_key_env = "{token}"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigSecretLeakError) as exc_info:
        load_config(repo_root=tmp_path, global_config_path=global_cfg)
    assert token not in str(exc_info.value)

    # Project TOML
    proj_dir = tmp_path / f"proj_{prefix.strip('-_')}"
    proj_dir.mkdir()
    (proj_dir / ".smartscript-depot.toml").write_text(
        f'[apps.demo]\ntoken = "{token}"\n',
        encoding="utf-8",
    )
    clean_global = tmp_path / "clean_global.toml"
    clean_global.write_text("", encoding="utf-8")
    with pytest.raises(ConfigSecretLeakError) as exc_info_proj:
        load_config(repo_root=proj_dir, global_config_path=clean_global)
    assert token not in str(exc_info_proj.value)

    # Runtime overrides (nested list)
    with pytest.raises(ConfigSecretLeakError) as exc_info_ov:
        load_config(
            repo_root=tmp_path,
            global_config_path=clean_global,
            overrides={"apps": {"demo": {"items": [token]}}},
        )
    assert token not in str(exc_info_ov.value)


def test_env_var_names_and_normal_strings_allowed() -> None:
    validate_no_secret_leaks(
        {
            "providers": {
                "openrouter": {
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key_env": "OPENROUTER_API_KEY",
                },
                "jev": {
                    "base_url": "https://api.typesafe.ai/v1",
                    "api_key_env": "JEV_API_KEY",
                },
            },
            "abilities": {
                "s2_fast": {
                    "model": "deepseek/deepseek-v4.1-flash-1214",
                }
            },
        }
    )


# ---------------------------------------------------------------------------
# 5. run_doctor boolean secret presence without leaking values
# ---------------------------------------------------------------------------


def test_run_doctor_reports_boolean_secret_presence_without_leaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    or_secret = _fake_secret("sk-or-")
    monkeypatch.setenv("OPENROUTER_API_KEY", or_secret)
    monkeypatch.delenv("JEV_API_KEY", raising=False)

    cfg = default_depot_config()
    report = run_doctor(config=cfg, live=False)
    serialized = json.dumps(report)

    assert or_secret not in serialized
    assert isinstance(report, dict)

    providers_section = report.get("providers", {})
    assert isinstance(providers_section, dict)

    # Find boolean presence flags for openrouter (True) and jev (False)
    or_entry = providers_section["openrouter"]
    jev_entry = providers_section["jev"]

    or_bools = [v for k, v in or_entry.items() if isinstance(v, bool) and ("secret" in k or "key" in k or "present" in k)]
    jev_bools = [v for k, v in jev_entry.items() if isinstance(v, bool) and ("secret" in k or "key" in k or "present" in k)]
    assert True in or_bools
    assert False in jev_bools


# ---------------------------------------------------------------------------
# 6. CapabilityRouter.resolve
# ---------------------------------------------------------------------------


def test_router_resolve_strictly_enforces_local_only() -> None:
    cfg = default_depot_config()
    router = CapabilityRouter(config=cfg)

    # s2_fast is cloud by default, but has local_openai fallback
    route = router.resolve(AbilityNeed(ability="s2_fast", privacy="local_only"))
    assert route.is_local is True
    assert route.provider.local is True
    assert route.provider.name == "local_openai"

    # s1_gate falls back to local_exact when local_only (never routes to cloud jev)
    s1_route = router.resolve(AbilityNeed(ability="s1_gate", privacy="local_only"))
    assert s1_route.is_local is True
    assert s1_route.provider.local is True
    assert s1_route.provider.name == "local_exact"

    # s1_gate with no local fallback -> must raise RoutingError, never route to cloud
    cfg_s1_cloud_only = default_depot_config()
    cfg_s1_cloud_only.abilities["s1_gate"].fallbacks = []
    with pytest.raises(RoutingError):
        CapabilityRouter(config=cfg_s1_cloud_only).resolve(
            AbilityNeed(ability="s1_gate", privacy="local_only")
        )

    # Cloud ability with no fallbacks and no compatible local provider -> RoutingError
    cfg_no_fallback = default_depot_config()
    cfg_no_fallback.abilities["s2_fast"] = AbilityConfig(
        name="s2_fast",
        provider="openrouter",
        model="cloud/only",
        privacy="cloud_ok",
        fallbacks=[],
    )
    cfg_no_fallback.providers.pop("local_openai", None)
    router_no_local = CapabilityRouter(config=cfg_no_fallback)
    with pytest.raises(RoutingError):
        router_no_local.resolve(AbilityNeed(ability="s2_fast", privacy="local_only"))


def test_router_resolve_enforces_min_context_tokens_and_latency_and_unknown() -> None:
    cfg = default_depot_config()
    cfg.abilities["s2_fast"].context_tokens = 32000
    cfg.abilities["s2_fast"].fallbacks = []
    router = CapabilityRouter(config=cfg)

    with pytest.raises(RoutingError):
        router.resolve(AbilityNeed(ability="s2_fast", min_context_tokens=128000))

    # Fits within context window and preserves requested latency tier
    route = router.resolve(
        AbilityNeed(ability="s2_fast", latency="realtime", min_context_tokens=16000)
    )
    assert route.need.latency == "realtime"
    assert route.ability.name == "s2_fast"
    assert "realtime" in route.reason

    with pytest.raises(RoutingError):
        router.resolve("does_not_exist_ability")


# ---------------------------------------------------------------------------
# 7. CapabilityRouter.invoke_s1
# ---------------------------------------------------------------------------


def test_invoke_s1_unavailable_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    transport = _RecordingTransport({"jev_call_id": "should-not-be-called"})
    jev = JevS1Client(transport=transport)
    router = CapabilityRouter(jev_client=jev)

    res = router.invoke_s1("noul", "Is this safe?")
    assert res["status"] == "INTELLIGENCE_UNAVAILABLE"
    assert res["jev_call_id"] is None
    assert len(transport.calls) == 0


def test_invoke_s1_returns_calibrated_receipt_with_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_jev_key = _fake_secret("jev_")
    monkeypatch.setenv("JEV_API_KEY", fake_jev_key)

    transport = _RecordingTransport(
        {
            "jev_call_id": "call_s1_12345",
            "decision": "yes",
            "probability": 0.91,
            "score": 0.88,
        }
    )
    jev = JevS1Client(transport=transport)
    router = CapabilityRouter(jev_client=jev)

    res = router.invoke_s1("score", "Rate complexity", options=["low", "high"])
    assert res["status"] == "ok"
    assert res["jev_call_id"] == "call_s1_12345"
    assert res["primitive"] == "score"
    assert res["score"] == 0.88
    assert res["probability"] == 0.91
    assert res["decision"] == "yes"

    assert len(transport.calls) == 1
    assert transport.calls[0]["url"] == "https://api.typesafe.ai/v1/systemone"
    assert transport.calls[0]["headers"].get("Authorization") == f"Bearer {fake_jev_key}"
    sent = transport.calls[0]["payload"]
    assert sent["model"] == "jev-1.16.0"
    assert sent["state"] == {"prompt": "Rate complexity"}
    assert sent["questions"] == {"q0": {"type": "score", "instructions": "Rate complexity"}}


def test_invoke_s1_systemone_live_wire_format_and_base_url_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_jev_key = _fake_secret("jev_")
    monkeypatch.setenv("JEV_API_KEY", fake_jev_key)

    transport = _RecordingTransport(
        {
            "model": "jev-1.16.0",
            "answers": {
                "q0": {
                    "type": "choice",
                    "choice": "high",
                    "confidence": 0.97,
                    "probabilities": {"low": 0.03, "high": 0.97},
                }
            },
            "usage": {"input_tokens": 12, "output_tokens": 4},
        }
    )
    jev = JevS1Client(base_url="https://api.typesafe.ai", transport=transport)
    router = CapabilityRouter(jev_client=jev)

    res = router.invoke_s1(
        "choice",
        "Pick priority",
        options=["low", "high"],
        context="production incident",
    )
    assert res["status"] == "ok"
    assert res["primitive"] == "choice"
    assert res["decision"] == "high"
    assert res["probability"] == 0.97
    assert isinstance(res["jev_call_id"], str) and res["jev_call_id"].startswith("jev-")

    assert len(transport.calls) == 1
    assert transport.calls[0]["url"] == "https://api.typesafe.ai/v1/systemone"
    sent = transport.calls[0]["payload"]
    assert sent["model"] == "jev-1.16.0"
    assert sent["state"] == {"prompt": "Pick priority", "context": "production incident"}
    assert sent["questions"] == {
        "q0": {
            "type": "choice",
            "instructions": "Pick priority",
            "criteria": {"low": "low", "high": "high"},
        }
    }


# ---------------------------------------------------------------------------
# 8. OpenRouterClient price sorting & deterministic SHA-256 disk cache
# ---------------------------------------------------------------------------


def test_openrouter_sorts_by_price_and_hits_disk_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_or_key = _fake_secret("sk-or-")
    monkeypatch.setenv("OPENROUTER_API_KEY", fake_or_key)

    transport = _RecordingTransport(
        {"id": "or-1", "choices": [{"message": {"role": "assistant", "content": "hi"}}]}
    )
    client = OpenRouterClient(cache_dir=str(tmp_path / "cache"), transport=transport)

    messages = [{"role": "user", "content": "Say hi"}]
    first = client.chat("deepseek/deepseek-v4.1-flash-1214", messages, use_cache=True)
    second = client.chat("deepseek/deepseek-v4.1-flash-1214", messages, use_cache=True)

    assert len(transport.calls) == 1
    assert transport.calls[0]["payload"]["provider"] == {"sort": "price"}
    assert first["cache_hit"] is False
    assert second["cache_hit"] is True
    assert second["choices"] == first["choices"]

    # Caller-provided provider dict still merges sort="price"
    third = client.chat(
        "deepseek/deepseek-v4.1-flash-1214",
        [{"role": "user", "content": "Different prompt"}],
        use_cache=True,
        provider={"allow_fallbacks": True},
    )
    assert len(transport.calls) == 2
    assert third["cache_hit"] is False
    assert transport.calls[1]["payload"]["provider"]["sort"] == "price"
    assert transport.calls[1]["payload"]["provider"]["allow_fallbacks"] is True

    # use_cache=False bypasses cache
    client.chat("deepseek/deepseek-v4.1-flash-1214", messages, use_cache=False)
    assert len(transport.calls) == 3


# ---------------------------------------------------------------------------
# 9. CapabilityRouter.invoke_s2 routing & optional S1 escalation
# ---------------------------------------------------------------------------


def test_invoke_s2_routes_local_vs_cloud(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", _fake_secret("sk-or-"))

    or_transport = _RecordingTransport(
        {"id": "cloud-resp", "choices": [{"message": {"content": "from cloud"}}]}
    )
    local_transport = _RecordingTransport(
        {"id": "local-resp", "choices": [{"message": {"content": "from local"}}]}
    )
    router = CapabilityRouter(
        openrouter_client=OpenRouterClient(
            cache_dir=str(tmp_path / "cache"), transport=or_transport
        ),
        local_openai_client=LocalOpenAICompatClient(transport=local_transport),
    )

    cloud_res = router.invoke_s2(
        [{"role": "user", "content": "hello cloud"}],
        need=AbilityNeed(ability="s2_fast", privacy="cloud_ok"),
    )
    assert cloud_res["route"]["provider"] == "openrouter"
    assert cloud_res["route"]["is_local"] is False
    assert cloud_res["route"]["escalated"] is False
    assert len(or_transport.calls) == 1
    assert len(local_transport.calls) == 0

    local_res = router.invoke_s2(
        [{"role": "user", "content": "hello local"}],
        need=AbilityNeed(ability="s2_fast", privacy="local_only"),
    )
    assert local_res["route"]["provider"] == "local_openai"
    assert local_res["route"]["is_local"] is True
    assert local_res["route"]["escalated"] is False
    assert len(local_transport.calls) == 1


def test_invoke_s2_s1_escalation_high_low_and_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", _fake_secret("sk-or-"))
    monkeypatch.setenv("JEV_API_KEY", _fake_secret("jev_"))

    or_transport = _RecordingTransport(
        {"id": "or-esc", "choices": [{"message": {"content": "ok"}}]}
    )
    jev_high = _RecordingTransport(
        {"jev_call_id": "jev-high", "score": 0.92, "decision": "complex"}
    )
    router_high = CapabilityRouter(
        openrouter_client=OpenRouterClient(
            cache_dir=str(tmp_path / "cache_high"), transport=or_transport
        ),
        jev_client=JevS1Client(transport=jev_high),
    )

    res_high = router_high.invoke_s2(
        [{"role": "user", "content": "Design a distributed consensus protocol"}],
        need="s2_fast",
        escalate_if_complex=True,
    )
    assert res_high["route"]["escalated"] is True
    assert res_high["route"]["ability"] == "s2_curious"

    # Low complexity stays on s2_fast
    jev_low = _RecordingTransport(
        {"jev_call_id": "jev-low", "score": 0.15, "decision": "simple"}
    )
    router_low = CapabilityRouter(
        openrouter_client=OpenRouterClient(
            cache_dir=str(tmp_path / "cache_low"), transport=or_transport
        ),
        jev_client=JevS1Client(transport=jev_low),
    )
    res_low = router_low.invoke_s2(
        [{"role": "user", "content": "2 + 2?"}],
        need="s2_fast",
        escalate_if_complex=True,
    )
    assert res_low["route"]["escalated"] is False
    assert res_low["route"]["ability"] == "s2_fast"

    # Unavailable S1 stays on s2_fast
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    router_unavail = CapabilityRouter(
        openrouter_client=OpenRouterClient(
            cache_dir=str(tmp_path / "cache_unavail"), transport=or_transport
        ),
        jev_client=JevS1Client(transport=jev_high),
    )
    res_unavail = router_unavail.invoke_s2(
        [{"role": "user", "content": "Hard problem but no S1 key"}],
        need="s2_fast",
        escalate_if_complex=True,
    )
    assert res_unavail["route"]["escalated"] is False
    assert res_unavail["route"]["ability"] == "s2_fast"
