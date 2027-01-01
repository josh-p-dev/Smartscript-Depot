"""TOML configuration loader, global initializer, and doctor diagnostics."""

from __future__ import annotations

import copy
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .schema import (
    AbilityConfig,
    CoreConfig,
    DepotConfig,
    ProviderConfig,
    default_depot_config,
)
from .secrets import resolve_secret, validate_no_secret_leaks

PROJECT_CONFIG_FILENAME = ".smartscript-depot.toml"
DEFAULT_GLOBAL_CONFIG_PATH = "~/.smartscript-depot/config.toml"

DEFAULT_CONFIG_TEMPLATE = """\
# SmartScript Depot configuration
# Reference secrets ONLY by environment variable name (api_key_env).
# Never commit or store raw API keys in this file.

[core]
cache_dir = "~/.smartscript-depot/cache"
default_privacy = "cloud_ok"      # "cloud_ok" or "local_only"
default_latency = "interactive"   # "realtime", "interactive", or "background"
pack_dirs = ["packs", "~/.smartscript-depot/packs"]
escalation_enabled = true

[providers.local_exact]
kind = "local_exact"
base_url = ""
local = true

[providers.local_audio]
kind = "local_audio"
base_url = ""
local = true

[providers.local_openai]
kind = "local_openai"
base_url = "http://127.0.0.1:11434/v1"
local = true

[providers.jev]
kind = "jev"
base_url = "https://api.typesafe.ai/v1"
api_key_env = "JEV_API_KEY"
local = false

[providers.openrouter]
kind = "openrouter"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
local = false

[abilities.s0_exact]
provider = "local_exact"
model = "deterministic"
latency = "realtime"
privacy = "local_only"
fallbacks = []

[abilities.s1_gate]
provider = "jev"
model = "jev-1.16.0"
latency = "realtime"
privacy = "cloud_ok"
fallbacks = ["local_exact"]

[abilities.s2_fast]
provider = "openrouter"
model = "deepseek/deepseek-v4.1-flash-1214"
latency = "interactive"
privacy = "cloud_ok"
fallbacks = ["local_openai"]

[abilities.s2_curious]
provider = "openrouter"
model = "deepseek/deepseek-v4.1-flash-1214"
latency = "background"
privacy = "cloud_ok"
fallbacks = ["local_openai"]

[abilities.s2_creative]
provider = "openrouter"
model = "deepseek/deepseek-v4.1-flash-1214"
latency = "interactive"
privacy = "cloud_ok"
fallbacks = ["local_openai"]

[abilities.local_stt]
provider = "local_audio"
model = "local-stt"
latency = "realtime"
privacy = "local_only"
fallbacks = []

[abilities.local_tts]
provider = "local_audio"
model = "local-tts"
latency = "realtime"
privacy = "local_only"
fallbacks = []

[abilities.local_wake]
provider = "local_audio"
model = "local-wake"
latency = "realtime"
privacy = "local_only"
fallbacks = []

# App-specific namespaces may be added freely under [apps.<name>].
# [apps.example]
# enabled = true
"""

_PROVIDER_SCALAR_KEYS = {
    "kind",
    "base_url",
    "api_key_env",
    "local",
    "argv",
    "timeout_s",
}
_PROVIDER_KNOWN_KEYS = {"name", *_PROVIDER_SCALAR_KEYS, "extra"}
_ABILITY_KNOWN_KEYS = {
    "name",
    "provider",
    "model",
    "latency",
    "privacy",
    "context_tokens",
    "fallbacks",
    "fallback_providers",
    "extra",
}


def find_project_config(repo_root: Path | None = None) -> Path | None:
    """Walk up from repo_root (or cwd) looking for .smartscript-depot.toml."""
    start = Path(repo_root).expanduser().resolve() if repo_root else Path.cwd().resolve()
    if start.is_file():
        start = start.parent

    for directory in (start, *start.parents):
        candidate = directory / PROJECT_CONFIG_FILENAME
        if candidate.is_file():
            return candidate
    return None


def _deep_merge_dict(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_dict(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _merge_core(core: CoreConfig, raw: dict[str, Any]) -> None:
    if "cache_dir" in raw:
        core.cache_dir = str(raw["cache_dir"])
    if "default_privacy" in raw:
        core.default_privacy = raw["default_privacy"]
    if "default_latency" in raw:
        core.default_latency = raw["default_latency"]
    if "pack_dirs" in raw:
        core.pack_dirs = [str(item) for item in raw["pack_dirs"]]
    if "escalation_enabled" in raw:
        core.escalation_enabled = bool(raw["escalation_enabled"])


def _is_nested_provider_namespace(name: str, entry: Any) -> bool:
    return (
        name in ("http", "process")
        and isinstance(entry, dict)
        and bool(entry)
        and all(isinstance(val, dict) for val in entry.values())
        and not any(key in entry for key in _PROVIDER_SCALAR_KEYS)
    )


def _merge_single_provider(
    providers: dict[str, ProviderConfig],
    name: str,
    entry: dict[str, Any],
    *,
    default_kind: str | None = None,
    default_local: bool = False,
) -> None:
    existing = providers.get(name)
    extra: dict[str, Any] = copy.deepcopy(existing.extra) if existing else {}
    if isinstance(entry.get("extra"), dict):
        extra = _deep_merge_dict(extra, entry["extra"])
    for key, value in entry.items():
        if key not in _PROVIDER_KNOWN_KEYS:
            extra[key] = copy.deepcopy(value)

    if existing is None:
        providers[name] = ProviderConfig(
            name=name,
            kind=str(entry.get("kind", default_kind if default_kind is not None else name)),
            base_url=str(entry.get("base_url", "")),
            api_key_env=entry.get("api_key_env"),
            local=bool(entry.get("local", default_local)),
            extra=extra,
            argv=[str(item) for item in entry["argv"]] if "argv" in entry else [],
            timeout_s=float(entry.get("timeout_s", 60.0)),
        )
    else:
        if "kind" in entry:
            existing.kind = str(entry["kind"])
        if "base_url" in entry:
            existing.base_url = str(entry["base_url"])
        if "api_key_env" in entry:
            existing.api_key_env = entry["api_key_env"]
        if "local" in entry:
            existing.local = bool(entry["local"])
        if "argv" in entry:
            existing.argv = [str(item) for item in entry["argv"]]
        if "timeout_s" in entry:
            existing.timeout_s = float(entry["timeout_s"])
        existing.extra = extra


def _merge_providers(
    providers: dict[str, ProviderConfig],
    raw_providers: dict[str, Any],
) -> None:
    for name, entry in raw_providers.items():
        if not isinstance(entry, dict):
            continue
        if _is_nested_provider_namespace(name, entry):
            default_local = name == "process"
            for sub_name, sub_entry in entry.items():
                _merge_single_provider(
                    providers,
                    sub_name,
                    sub_entry,
                    default_kind=name,
                    default_local=default_local,
                )
        else:
            _merge_single_provider(providers, name, entry)


def _merge_abilities(
    abilities: dict[str, AbilityConfig],
    raw_abilities: dict[str, Any],
) -> None:
    for name, entry in raw_abilities.items():
        if not isinstance(entry, dict):
            continue
        existing = abilities.get(name)
        extra: dict[str, Any] = copy.deepcopy(existing.extra) if existing else {}
        if isinstance(entry.get("extra"), dict):
            extra = _deep_merge_dict(extra, entry["extra"])
        for key, value in entry.items():
            if key not in _ABILITY_KNOWN_KEYS:
                extra[key] = copy.deepcopy(value)

        fallbacks: list[str] | None = None
        if "fallbacks" in entry:
            fallbacks = [str(item) for item in entry["fallbacks"]]
        elif "fallback_providers" in entry:
            fallbacks = [str(item) for item in entry["fallback_providers"]]

        if existing is None:
            abilities[name] = AbilityConfig(
                name=name,
                provider=str(entry.get("provider", "")),
                model=str(entry.get("model", "")),
                latency=entry.get("latency", "interactive"),
                privacy=entry.get("privacy", "cloud_ok"),
                context_tokens=int(entry.get("context_tokens", 0)),
                fallbacks=fallbacks if fallbacks is not None else [],
                extra=extra,
            )
        else:
            if "provider" in entry:
                existing.provider = str(entry["provider"])
            if "model" in entry:
                existing.model = str(entry["model"])
            if "latency" in entry:
                existing.latency = entry["latency"]
            if "privacy" in entry:
                existing.privacy = entry["privacy"]
            if "context_tokens" in entry:
                existing.context_tokens = int(entry["context_tokens"])
            if fallbacks is not None:
                existing.fallbacks = fallbacks
            existing.extra = extra


def _apply_layer(config: DepotConfig, layer: dict[str, Any], source: str) -> None:
    validate_no_secret_leaks(layer, path=source)

    raw_core = layer.get("core")
    if isinstance(raw_core, dict):
        _merge_core(config.core, raw_core)

    raw_providers = layer.get("providers")
    if isinstance(raw_providers, dict):
        _merge_providers(config.providers, raw_providers)

    raw_abilities = layer.get("abilities")
    if isinstance(raw_abilities, dict):
        _merge_abilities(config.abilities, raw_abilities)

    raw_apps = layer.get("apps")
    if isinstance(raw_apps, dict):
        for app_name, app_cfg in raw_apps.items():
            if isinstance(app_cfg, dict):
                current = config.apps.get(app_name, {})
                config.apps[app_name] = _deep_merge_dict(current, app_cfg)
            else:
                config.apps[app_name] = copy.deepcopy(app_cfg)

    raw_context = layer.get("context")
    if isinstance(raw_context, dict):
        config.context = _deep_merge_dict(config.context, raw_context)


def _read_toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8-sig"))


def load_config(
    repo_root: Path | None = None,
    global_config_path: Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> DepotConfig:
    """Load and merge SmartScript Depot configuration layers.

    Precedence (lowest to highest):
    1. default_depot_config()
    2. Global config (~/.smartscript-depot/config.toml or global_config_path)
    3. Nearest project .smartscript-depot.toml found walking up from repo_root/cwd
    4. Explicit overrides dict
    """
    config = default_depot_config()

    global_path = (
        Path(global_config_path).expanduser()
        if global_config_path is not None
        else Path(DEFAULT_GLOBAL_CONFIG_PATH).expanduser()
    )
    if global_path.is_file():
        _apply_layer(config, _read_toml(global_path), source=str(global_path))

    project_path = find_project_config(repo_root)
    if project_path is not None and project_path.is_file():
        _apply_layer(config, _read_toml(project_path), source=str(project_path))

    if overrides is not None:
        _apply_layer(config, overrides, source="overrides")

    return config


def init_global_config(path: Path | None = None, force: bool = False) -> Path:
    """Write DEFAULT_CONFIG_TEMPLATE to the global config path.

    Creates parent directories if needed. When force is False and the file
    already exists, leaves the existing file untouched.
    """
    target = (
        Path(path).expanduser()
        if path is not None
        else Path(DEFAULT_GLOBAL_CONFIG_PATH).expanduser()
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not force:
        return target

    target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    return target


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Disallowed URL scheme: only http and https are permitted")
    return url


def _probe_url(url: str, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        validated_url = _validate_http_url(url)
    except ValueError:
        return False, "DisallowedUrlScheme"
    req_cls = urllib.request.Request
    opener = urllib.request.urlopen
    request = req_cls(validated_url, method="HEAD")
    try:
        with opener(request, timeout=timeout) as response:
            return True, f"http_{response.status}"
    except urllib.error.HTTPError as exc:
        # Receiving an HTTP response proves the endpoint is reachable.
        return True, f"http_{exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, type(exc).__name__


def _is_known_provider(
    provider_ref: str, providers: dict[str, ProviderConfig]
) -> bool:
    if provider_ref in providers:
        return True
    for prefix in ("http.", "process."):
        if provider_ref.startswith(prefix) and provider_ref[len(prefix) :] in providers:
            return True
    return False


def doctor_mode_label(live: bool, *, human: bool = False) -> str:
    """Return a mode label describing whether doctor performed live probes."""
    if live:
        return "live_probed"
    if human:
        return "config_only (use --live to probe endpoints)"
    return "config_only"


def summarize_active_packs(registry: Any | None = None) -> dict[str, int]:
    """Summarize active builtin vs plugin pack counts from a PackRegistry."""
    from smartscript_depot.core.registry import _DEFAULT_PACKS_DIR, PackRegistry

    reg = registry if registry is not None else PackRegistry()
    packs = reg.list_packs()
    default_root = _DEFAULT_PACKS_DIR.resolve()
    builtin = 0
    for entry in packs:
        if not isinstance(entry, dict):
            continue
        raw_path = entry.get("path")
        if not raw_path:
            continue
        if Path(raw_path).resolve().is_relative_to(default_root):
            builtin += 1
    total = len(packs)
    return {
        "active_pack_count": total,
        "builtin_pack_count": builtin,
        "plugin_pack_count": total - builtin,
    }


def run_doctor(
    config: DepotConfig | None = None,
    live: bool = False,
) -> dict[str, Any]:
    """Inspect configuration health without ever exposing secret values."""
    cfg = config if config is not None else load_config()
    warnings: list[str] = []

    provider_reports: dict[str, dict[str, Any]] = {}
    for name, provider in cfg.providers.items():
        secret_present: bool | None = None
        if provider.api_key_env:
            secret_present = resolve_secret(provider.api_key_env) is not None
            if not secret_present:
                warnings.append(
                    f"Provider '{name}' env var '{provider.api_key_env}' is not set."
                )

        report: dict[str, Any] = {
            "name": name,
            "kind": provider.kind,
            "base_url": provider.base_url,
            "local": provider.local,
            "api_key_env": provider.api_key_env,
            "secret_present": secret_present,
        }

        if live:
            if provider.base_url:
                reachable, detail = _probe_url(provider.base_url)
                report["reachable"] = reachable
                report["reachability_detail"] = detail
                if not reachable:
                    warnings.append(
                        f"Provider '{name}' endpoint unreachable ({detail})."
                    )
            elif provider.kind == "process":
                report["reachable"] = True
                report["reachability_detail"] = "local_process"
            else:
                report["reachable"] = True
                report["reachability_detail"] = "local_in_process"

        provider_reports[name] = report

    ability_reports: dict[str, dict[str, Any]] = {}
    all_providers_known = True
    for name, ability in cfg.abilities.items():
        provider_known = _is_known_provider(ability.provider, cfg.providers)
        if not provider_known:
            all_providers_known = False
            warnings.append(
                f"Ability '{name}' references unknown provider '{ability.provider}'."
            )
        missing_fallbacks = [
            fb for fb in ability.fallbacks if not _is_known_provider(fb, cfg.providers)
        ]
        if missing_fallbacks:
            warnings.append(
                f"Ability '{name}' has unknown fallback providers: "
                f"{', '.join(missing_fallbacks)}."
            )
        ability_reports[name] = {
            "name": name,
            "provider": ability.provider,
            "model": ability.model,
            "latency": ability.latency,
            "privacy": ability.privacy,
            "fallbacks": list(ability.fallbacks),
            "provider_known": provider_known,
            "missing_fallbacks": missing_fallbacks,
        }

    pack_dir_reports: list[dict[str, Any]] = []
    for raw_dir in cfg.core.pack_dirs:
        expanded = Path(raw_dir).expanduser()
        pack_dir_reports.append(
            {
                "path": raw_dir,
                "exists": expanded.is_dir(),
            }
        )

    return {
        "ok": all_providers_known,
        "live": live,
        "providers": provider_reports,
        "abilities": ability_reports,
        "pack_dirs": pack_dir_reports,
        "warnings": warnings,
    }
