"""Public API for SmartScript Depot configuration and capability routing."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # loader
    "DEFAULT_CONFIG_TEMPLATE": ("smartscript_depot.config.loader", "DEFAULT_CONFIG_TEMPLATE"),
    "find_project_config": ("smartscript_depot.config.loader", "find_project_config"),
    "init_global_config": ("smartscript_depot.config.loader", "init_global_config"),
    "load_config": ("smartscript_depot.config.loader", "load_config"),
    "run_doctor": ("smartscript_depot.config.loader", "run_doctor"),
    # providers
    "JevS1Client": ("smartscript_depot.config.providers", "JevS1Client"),
    "LocalAudioProvider": ("smartscript_depot.config.providers", "LocalAudioProvider"),
    "LocalOpenAICompatClient": ("smartscript_depot.config.providers", "LocalOpenAICompatClient"),
    "OpenRouterClient": ("smartscript_depot.config.providers", "OpenRouterClient"),
    "TransportFn": ("smartscript_depot.config.providers", "TransportFn"),
    # router
    "CapabilityRouter": ("smartscript_depot.config.router", "CapabilityRouter"),
    "RoutingError": ("smartscript_depot.config.router", "RoutingError"),
    # schema
    "BUILTIN_ABILITY_NAMES": ("smartscript_depot.config.schema", "BUILTIN_ABILITY_NAMES"),
    "AbilityConfig": ("smartscript_depot.config.schema", "AbilityConfig"),
    "AbilityNeed": ("smartscript_depot.config.schema", "AbilityNeed"),
    "CoreConfig": ("smartscript_depot.config.schema", "CoreConfig"),
    "DepotConfig": ("smartscript_depot.config.schema", "DepotConfig"),
    "LatencyTier": ("smartscript_depot.config.schema", "LatencyTier"),
    "PrivacyTier": ("smartscript_depot.config.schema", "PrivacyTier"),
    "ProviderConfig": ("smartscript_depot.config.schema", "ProviderConfig"),
    "ProviderKind": ("smartscript_depot.config.schema", "ProviderKind"),
    "ResolvedRoute": ("smartscript_depot.config.schema", "ResolvedRoute"),
    "default_depot_config": ("smartscript_depot.config.schema", "default_depot_config"),
    # secrets
    "ConfigSecretLeakError": ("smartscript_depot.config.secrets", "ConfigSecretLeakError"),
    "resolve_secret": ("smartscript_depot.config.secrets", "resolve_secret"),
    "validate_no_secret_leaks": ("smartscript_depot.config.secrets", "validate_no_secret_leaks"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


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
