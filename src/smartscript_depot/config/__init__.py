"""Public API for SmartScript Depot configuration and capability routing."""

from __future__ import annotations

from .loader import (
    DEFAULT_CONFIG_TEMPLATE,
    find_project_config,
    init_global_config,
    load_config,
    run_doctor,
)
from .providers import (
    JevS1Client,
    LocalAudioProvider,
    LocalOpenAICompatClient,
    OpenRouterClient,
    TransportFn,
)
from .router import CapabilityRouter, RoutingError
from .schema import (
    BUILTIN_ABILITY_NAMES,
    AbilityConfig,
    AbilityNeed,
    CoreConfig,
    DepotConfig,
    LatencyTier,
    PrivacyTier,
    ProviderConfig,
    ProviderKind,
    ResolvedRoute,
    default_depot_config,
)
from .secrets import ConfigSecretLeakError, resolve_secret, validate_no_secret_leaks

__all__ = [
    "BUILTIN_ABILITY_NAMES",
    "DEFAULT_CONFIG_TEMPLATE",
    "AbilityConfig",
    "AbilityNeed",
    "CapabilityRouter",
    "ConfigSecretLeakError",
    "CoreConfig",
    "DepotConfig",
    "JevS1Client",
    "LatencyTier",
    "LocalAudioProvider",
    "LocalOpenAICompatClient",
    "OpenRouterClient",
    "PrivacyTier",
    "ProviderConfig",
    "ProviderKind",
    "ResolvedRoute",
    "RoutingError",
    "TransportFn",
    "default_depot_config",
    "find_project_config",
    "init_global_config",
    "load_config",
    "resolve_secret",
    "run_doctor",
    "validate_no_secret_leaks",
]
