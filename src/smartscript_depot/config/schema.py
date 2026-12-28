"""Configuration schema and built-in defaults for SmartScript Depot."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

LatencyTier = Literal["realtime", "interactive", "background"]
PrivacyTier = Literal["local_only", "cloud_ok"]
ProviderKind = Literal[
    "openrouter",
    "jev",
    "local_openai",
    "local_audio",
    "local_exact",
    "process",
    "http",
]

BUILTIN_ABILITY_NAMES: tuple[str, ...] = (
    "s0_exact",
    "s1_gate",
    "s2_fast",
    "s2_curious",
    "s2_creative",
    "local_stt",
    "local_tts",
    "local_wake",
)

ALL_BUILTIN_ABILITY_NAMES: tuple[str, ...] = (
    *BUILTIN_ABILITY_NAMES,
    "s1_vision_still",
    "s2_video",
)

DEFAULT_S2_MODEL = "deepseek/deepseek-v4.1-flash-1214"


@dataclass
class CoreConfig:
    """Global core settings for SmartScript Depot."""

    cache_dir: str = "~/.smartscript-depot/cache"
    default_privacy: PrivacyTier = "cloud_ok"
    default_latency: LatencyTier = "interactive"
    pack_dirs: list[str] = field(
        default_factory=lambda: ["packs", "~/.smartscript-depot/packs"]
    )
    escalation_enabled: bool = True


@dataclass
class ProviderConfig:
    """Configuration for a model or local execution provider."""

    name: str
    kind: str
    base_url: str = ""
    api_key_env: str | None = None
    local: bool = False
    extra: dict[str, Any] = field(default_factory=dict)
    argv: list[str] = field(default_factory=list)
    timeout_s: float = 60.0


@dataclass
class AbilityConfig:
    """Configuration binding a named ability to a provider and model."""

    name: str
    provider: str
    model: str
    latency: LatencyTier = "interactive"
    privacy: PrivacyTier = "cloud_ok"
    context_tokens: int = 0
    fallbacks: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AbilityNeed:
    """A caller's request describing the ability and constraints required."""

    ability: str
    latency: LatencyTier = "interactive"
    privacy: PrivacyTier = "cloud_ok"
    min_context_tokens: int = 0


@dataclass(frozen=True)
class ResolvedRoute:
    """The concrete provider/model route selected for an AbilityNeed."""

    need: AbilityNeed
    ability: AbilityConfig
    provider: ProviderConfig
    model: str
    is_local: bool
    reason: str


@dataclass
class DepotConfig:
    """Complete resolved configuration for SmartScript Depot."""

    core: CoreConfig = field(default_factory=CoreConfig)
    providers: dict[str, ProviderConfig] = field(default_factory=dict)
    abilities: dict[str, AbilityConfig] = field(default_factory=dict)
    apps: dict[str, dict[str, Any]] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)

    def app(self, name: str) -> dict[str, Any]:
        """Return the open configuration namespace for an app, or {}."""
        return self.apps.get(name, {})


def default_depot_config() -> DepotConfig:
    """Build the default DepotConfig with built-in providers and abilities."""
    providers: dict[str, ProviderConfig] = {
        "local_exact": ProviderConfig(
            name="local_exact",
            kind="local_exact",
            base_url="",
            api_key_env=None,
            local=True,
        ),
        "local_audio": ProviderConfig(
            name="local_audio",
            kind="local_audio",
            base_url="",
            api_key_env=None,
            local=True,
        ),
        "local_openai": ProviderConfig(
            name="local_openai",
            kind="local_openai",
            base_url="http://127.0.0.1:11434/v1",
            api_key_env=None,
            local=True,
        ),
        "jev": ProviderConfig(
            name="jev",
            kind="jev",
            base_url="https://api.typesafe.ai/v1",
            api_key_env="JEV_API_KEY",
            local=False,
        ),
        "openrouter": ProviderConfig(
            name="openrouter",
            kind="openrouter",
            base_url="https://openrouter.ai/api/v1",
            api_key_env="OPENROUTER_API_KEY",
            local=False,
        ),
    }

    abilities: dict[str, AbilityConfig] = {
        "s0_exact": AbilityConfig(
            name="s0_exact",
            provider="local_exact",
            model="deterministic",
            latency="realtime",
            privacy="local_only",
            fallbacks=[],
        ),
        "s1_gate": AbilityConfig(
            name="s1_gate",
            provider="jev",
            model="jev-1.16.0",
            latency="realtime",
            privacy="cloud_ok",
            fallbacks=["local_exact"],
        ),
        "s1_vision_still": AbilityConfig(
            name="s1_vision_still",
            provider="jev",
            model="jev-1.16.0",
            latency="realtime",
            privacy="cloud_ok",
            fallbacks=["local_exact"],
        ),
        "s2_fast": AbilityConfig(
            name="s2_fast",
            provider="openrouter",
            model=DEFAULT_S2_MODEL,
            latency="interactive",
            privacy="cloud_ok",
            fallbacks=["local_openai"],
        ),
        "s2_curious": AbilityConfig(
            name="s2_curious",
            provider="openrouter",
            model=DEFAULT_S2_MODEL,
            latency="background",
            privacy="cloud_ok",
            fallbacks=["local_openai"],
        ),
        "s2_creative": AbilityConfig(
            name="s2_creative",
            provider="openrouter",
            model=DEFAULT_S2_MODEL,
            latency="interactive",
            privacy="cloud_ok",
            fallbacks=["local_openai"],
        ),
        "s2_video": AbilityConfig(
            name="s2_video",
            provider="openrouter",
            model=DEFAULT_S2_MODEL,
            latency="background",
            privacy="cloud_ok",
            fallbacks=["local_openai"],
        ),
        "local_stt": AbilityConfig(
            name="local_stt",
            provider="local_audio",
            model="local-stt",
            latency="realtime",
            privacy="local_only",
            fallbacks=[],
        ),
        "local_tts": AbilityConfig(
            name="local_tts",
            provider="local_audio",
            model="local-tts",
            latency="realtime",
            privacy="local_only",
            fallbacks=[],
        ),
        "local_wake": AbilityConfig(
            name="local_wake",
            provider="local_audio",
            model="local-wake",
            latency="realtime",
            privacy="local_only",
            fallbacks=[],
        ),
    }

    return DepotConfig(
        core=CoreConfig(),
        providers=providers,
        abilities=abilities,
        apps={},
        context={},
    )
