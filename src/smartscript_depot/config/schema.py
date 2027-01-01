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
    "s2_5_harness",
)

DEFAULT_S2_MODEL = "deepseek/deepseek-v4.1-flash-1214"
DEFAULT_S2_5_HARNESS_PROVIDER = "codex_ephemeral"
DEFAULT_S2_5_HARNESS_MODEL = "codex-ephemeral"
S2_5_HARNESS_PROVENANCE = "s2_5_harness_live"
HARNESS_ARGV_TEMPLATES: dict[str, tuple[str, ...]] = {
    "codex": ("codex", "exec", "{prompt}"),
    "gemini": ("gemini", "-p", "{prompt}"),
    "custom": ("{binary}", "{prompt}"),
}


def _validate_argv_sequence(argv: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Validate that an argv template is a non-empty sequence of non-empty strings."""
    if not isinstance(argv, (tuple, list)) or not argv:
        msg = "argv_template must be a non-empty sequence of non-empty strings"
        raise ValueError(msg)
    for item in argv:
        if not isinstance(item, str) or not item:
            msg = "argv_template elements must be non-empty strings"
            raise ValueError(msg)
    return tuple(argv)


@dataclass(frozen=True)
class HarnessSpec:
    """Typed specification for an ephemeral Tier 2.5 CLI harness."""

    name: str
    argv_template: tuple[str, ...]
    timeout_s: float = 120.0
    local: bool = False
    airlock_required: bool = True
    provenance: str = S2_5_HARNESS_PROVENANCE
    capture_fields: tuple[str, ...] = ("exit_code", "wall_ms", "stdout_summary")

    def render_argv(
        self,
        prompt: str,
        *,
        binary: str | None = None,
        model: str | None = None,
        extra_args: tuple[str, ...] | list[str] = (),
    ) -> list[str]:
        """Render the argv template with placeholder substitution and no shell."""
        template = _validate_argv_sequence(self.argv_template)
        rendered: list[str] = []
        for elem in template:
            token = elem.replace("{prompt}", prompt)
            if binary is not None:
                token = token.replace("{binary}", binary)
            if model is not None:
                token = token.replace("{model}", model)
            if "{binary}" in token:
                msg = "unresolved {binary} placeholder in argv_template"
                raise ValueError(msg)
            if "{model}" in token:
                msg = "unresolved {model} placeholder in argv_template"
                raise ValueError(msg)
            rendered.append(token)
        for arg in extra_args:
            if not isinstance(arg, str) or not arg:
                msg = "extra_args elements must be non-empty strings"
                raise ValueError(msg)
            rendered.append(arg)
        return rendered

    @classmethod
    def for_harness(
        cls,
        harness: str,
        *,
        argv_template: tuple[str, ...] | list[str] | None = None,
        timeout_s: float = 120.0,
        local: bool = False,
    ) -> HarnessSpec:
        """Build a validated HarnessSpec for a named or custom harness."""
        if timeout_s <= 0:
            msg = "timeout_s must be positive"
            raise ValueError(msg)
        raw_template: tuple[str, ...] | list[str] | None = argv_template
        if raw_template is None:
            raw_template = HARNESS_ARGV_TEMPLATES.get(harness)
        if raw_template is None:
            msg = f"unknown harness {harness!r} without explicit argv_template"
            raise ValueError(msg)
        validated = _validate_argv_sequence(raw_template)
        return cls(
            name=harness,
            argv_template=validated,
            timeout_s=timeout_s,
            local=local,
        )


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
        "codex_ephemeral": ProviderConfig(
            name="codex_ephemeral",
            kind="process",
            base_url="",
            api_key_env=None,
            local=False,
            timeout_s=120.0,
            argv=["codex", "exec", "{prompt}"],
            extra={
                "harness": "codex",
                "ephemeral": True,
                "airlock_required": True,
                "provenance": S2_5_HARNESS_PROVENANCE,
            },
        ),
        "gemini_cli_ephemeral": ProviderConfig(
            name="gemini_cli_ephemeral",
            kind="process",
            base_url="",
            api_key_env=None,
            local=False,
            timeout_s=120.0,
            argv=["gemini", "-p", "{prompt}"],
            extra={
                "harness": "gemini",
                "ephemeral": True,
                "airlock_required": True,
                "provenance": S2_5_HARNESS_PROVENANCE,
            },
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
        "s2_5_harness": AbilityConfig(
            name="s2_5_harness",
            provider=DEFAULT_S2_5_HARNESS_PROVIDER,
            model=DEFAULT_S2_5_HARNESS_MODEL,
            latency="background",
            privacy="cloud_ok",
            fallbacks=["gemini_cli_ephemeral"],
            extra={
                "tier": "s2_5",
                "provenance": S2_5_HARNESS_PROVENANCE,
                "airlock_required": True,
                "capture": ["exit_code", "wall_ms", "stdout_summary"],
                "argv_templates": {
                    "codex": list(HARNESS_ARGV_TEMPLATES["codex"]),
                    "gemini": list(HARNESS_ARGV_TEMPLATES["gemini"]),
                },
            },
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
