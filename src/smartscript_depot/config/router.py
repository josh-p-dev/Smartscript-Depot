"""Capability router resolving AbilityNeed requests to concrete providers."""

from __future__ import annotations

from typing import Any, Literal

from .loader import load_config
from .providers import (
    JevS1Client,
    LocalOpenAICompatClient,
    OpenRouterClient,
    ProcessInvokeClient,
)
from .schema import AbilityConfig, AbilityNeed, DepotConfig, ProviderConfig, ResolvedRoute


class RoutingError(RuntimeError):
    """Raised when no configured provider satisfies an AbilityNeed."""


def _is_provider_local(provider: ProviderConfig) -> bool:
    if provider.kind == "process":
        return not bool(provider.extra.get("remote", False))
    return bool(
        provider.local
        or provider.kind in ("local_openai", "local_audio", "local_exact")
    )


def _compatible_local_kinds(kind: str) -> tuple[str, ...]:
    if kind in ("openrouter", "local_openai"):
        return ("local_openai",)
    if kind == "http":
        return ("local_openai", "http")
    if kind == "process":
        return ("process",)
    if kind == "local_audio":
        return ("local_audio",)
    if kind == "local_exact":
        return ("local_exact",)
    return ()


def _context_sufficient(ability: AbilityConfig, min_context_tokens: int) -> bool:
    if min_context_tokens <= 0:
        return True
    if ability.context_tokens == 0:
        return True
    return ability.context_tokens >= min_context_tokens


def _is_high_complexity(result: dict[str, Any]) -> bool:
    if result.get("status") != "ok":
        return False
    score = result.get("score")
    if isinstance(score, (int, float)) and not isinstance(score, bool) and score >= 0.7:
        return True
    probability = result.get("probability")
    if (
        isinstance(probability, (int, float))
        and not isinstance(probability, bool)
        and probability >= 0.7
    ):
        return True
    decision = result.get("decision")
    if decision is True:
        return True
    return isinstance(decision, str) and decision.strip().lower() in (
        "yes",
        "complex",
        "escalate",
    )


def _messages_to_complexity_prompt(messages: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            parts.append(content.strip())
    summary = " ".join(parts)
    return (
        "Estimate whether the following request is complex and requires deeper "
        f"reasoning: {summary}"
    )


class CapabilityRouter:
    """Resolves and dispatches ability requests against a DepotConfig."""

    def __init__(
        self,
        config: DepotConfig | None = None,
        *,
        openrouter_client: OpenRouterClient | None = None,
        jev_client: JevS1Client | None = None,
        local_openai_client: LocalOpenAICompatClient | None = None,
        process_client: ProcessInvokeClient | None = None,
    ) -> None:
        self.config: DepotConfig = config if config is not None else load_config()
        self.openrouter_client = openrouter_client or self._build_openrouter_client()
        self.jev_client = jev_client or self._build_jev_client()
        self.local_openai_client = (
            local_openai_client or self._build_local_openai_client()
        )
        self.process_client = process_client

    def _get_provider(self, name: str) -> ProviderConfig | None:
        provider = self.config.providers.get(name)
        if provider is not None:
            return provider
        if name.startswith(("http.", "process.")):
            return self.config.providers.get(name.split(".", 1)[1])
        return None

    def _find_provider_by_kind(self, kind: str) -> ProviderConfig | None:
        for provider in self.config.providers.values():
            if provider.kind == kind:
                return provider
        return None

    def _build_openrouter_client(self) -> OpenRouterClient:
        prov = self.config.providers.get("openrouter") or self._find_provider_by_kind(
            "openrouter"
        )
        if prov is None:
            return OpenRouterClient(cache_dir=self.config.core.cache_dir)
        return OpenRouterClient(
            base_url=prov.base_url or "https://openrouter.ai/api/v1",
            api_key_env=prov.api_key_env or "OPENROUTER_API_KEY",
            cache_dir=self.config.core.cache_dir,
        )

    def _build_jev_client(self) -> JevS1Client:
        prov = self.config.providers.get("jev") or self._find_provider_by_kind("jev")
        s1_ability = self.config.abilities.get("s1_gate")
        model = s1_ability.model if s1_ability else "jev-1.16.0"
        if prov is None:
            return JevS1Client(model=model)
        return JevS1Client(
            base_url=prov.base_url or None,
            api_key_env=prov.api_key_env or "JEV_API_KEY",
            model=model,
        )

    def _build_local_openai_client(self) -> LocalOpenAICompatClient:
        prov = self.config.providers.get("local_openai") or self._find_provider_by_kind(
            "local_openai"
        )
        if prov is None:
            return LocalOpenAICompatClient()
        return LocalOpenAICompatClient(
            base_url=prov.base_url or "http://127.0.0.1:11434/v1",
            api_key_env=prov.api_key_env,
        )

    def _find_fallback_route(
        self,
        ability: AbilityConfig,
        primary_provider: ProviderConfig,
        *,
        require_local: bool,
        min_context_tokens: int,
        latency: str,
        reason_prefix: str,
        need: AbilityNeed,
    ) -> ResolvedRoute | None:
        # 1. Explicit fallbacks declared on the ability (provider name or ability name).
        for fb_name in ability.fallbacks:
            fb_ability = self.config.abilities.get(fb_name)
            if fb_ability is not None:
                fb_prov = self._get_provider(fb_ability.provider)
                if fb_prov is None:
                    continue
                is_local = _is_provider_local(fb_prov)
                if require_local and not is_local:
                    continue
                if not _context_sufficient(fb_ability, min_context_tokens):
                    continue
                return ResolvedRoute(
                    need=need,
                    ability=fb_ability,
                    provider=fb_prov,
                    model=fb_ability.model,
                    is_local=is_local,
                    reason=(
                        f"{reason_prefix} fallback ability {fb_ability.name} "
                        f"via {fb_prov.name} (latency={latency})"
                    ),
                )

            fb_prov = self._get_provider(fb_name)
            if fb_prov is not None:
                is_local = _is_provider_local(fb_prov)
                if require_local and not is_local:
                    continue
                if not _context_sufficient(ability, min_context_tokens):
                    continue
                model = (
                    fb_prov.extra.get("default_model")
                    or fb_prov.extra.get("model")
                    or ability.model
                )
                return ResolvedRoute(
                    need=need,
                    ability=ability,
                    provider=fb_prov,
                    model=model,
                    is_local=is_local,
                    reason=(
                        f"{reason_prefix} fallback provider {fb_prov.name} "
                        f"(latency={latency})"
                    ),
                )

        # 2. If local is required, scan compatible local providers.
        if require_local and _context_sufficient(ability, min_context_tokens):
            allowed_kinds = _compatible_local_kinds(primary_provider.kind)
            for prov in self.config.providers.values():
                if _is_provider_local(prov) and prov.kind in allowed_kinds:
                    model = (
                        prov.extra.get("default_model")
                        or prov.extra.get("model")
                        or ability.model
                    )
                    return ResolvedRoute(
                        need=need,
                        ability=ability,
                        provider=prov,
                        model=model,
                        is_local=True,
                        reason=(
                            f"{reason_prefix} compatible local provider {prov.name} "
                            f"(latency={latency})"
                        ),
                    )

        # 3. If searching for sufficient context, scan other compatible abilities.
        if min_context_tokens > 0 and not _context_sufficient(
            ability, min_context_tokens
        ):
            for cand in self.config.abilities.values():
                if cand.name == ability.name:
                    continue
                cand_prov = self._get_provider(cand.provider)
                if cand_prov is None:
                    continue
                is_local = _is_provider_local(cand_prov)
                if require_local and not is_local:
                    continue
                if cand.context_tokens >= min_context_tokens:
                    return ResolvedRoute(
                        need=need,
                        ability=cand,
                        provider=cand_prov,
                        model=cand.model,
                        is_local=is_local,
                        reason=(
                            f"{reason_prefix} context-capable ability {cand.name} "
                            f"via {cand_prov.name} (latency={latency})"
                        ),
                    )

        return None

    def resolve(self, need: AbilityNeed | str) -> ResolvedRoute:
        if isinstance(need, str):
            resolved_need = AbilityNeed(
                ability=need,
                latency=self.config.core.default_latency,
                privacy=self.config.core.default_privacy,
            )
        else:
            resolved_need = need

        ability = self.config.abilities.get(resolved_need.ability)
        if ability is None:
            raise RoutingError(f"Unknown ability: {resolved_need.ability!r}")

        provider = self._get_provider(ability.provider)
        if provider is None:
            raise RoutingError(
                f"Provider {ability.provider!r} configured for ability "
                f"{ability.name!r} is missing"
            )

        require_local = (
            resolved_need.privacy == "local_only"
            or ability.privacy == "local_only"
        )
        primary_is_local = _is_provider_local(provider)
        context_ok = _context_sufficient(ability, resolved_need.min_context_tokens)

        if require_local and not primary_is_local:
            fallback = self._find_fallback_route(
                ability,
                provider,
                require_local=True,
                min_context_tokens=resolved_need.min_context_tokens,
                latency=resolved_need.latency,
                reason_prefix="local_only",
                need=resolved_need,
            )
            if fallback is None:
                raise RoutingError(
                    f"No local provider satisfies privacy='local_only' "
                    f"for ability {ability.name!r}"
                )
            return fallback

        if not context_ok:
            fallback = self._find_fallback_route(
                ability,
                provider,
                require_local=require_local,
                min_context_tokens=resolved_need.min_context_tokens,
                latency=resolved_need.latency,
                reason_prefix="min_context_tokens",
                need=resolved_need,
            )
            if fallback is None:
                raise RoutingError(
                    f"Ability {ability.name!r} context_tokens "
                    f"({ability.context_tokens}) is below min_context_tokens "
                    f"({resolved_need.min_context_tokens})"
                )
            return fallback

        effective_privacy = "local_only" if require_local else "cloud_ok"
        return ResolvedRoute(
            need=resolved_need,
            ability=ability,
            provider=provider,
            model=ability.model,
            is_local=primary_is_local,
            reason=(
                f"primary provider {provider.name} "
                f"(latency={resolved_need.latency}, privacy={effective_privacy})"
            ),
        )

    def invoke_s1(
        self,
        primitive: Literal["noul", "choice", "score", "box"],
        prompt: str,
        options: list[str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        return self.jev_client.evaluate(
            primitive,
            prompt,
            options=options,
            **extra,
        )

    def invoke_process(
        self,
        need: AbilityNeed | str,
        *,
        stdin_text: str | None = None,
        extra_args: list[str] | None = None,
        timeout_s: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> dict[str, Any]:
        route = self.resolve(need)
        if route.provider.kind != "process":
            raise RoutingError(
                f"Ability {route.ability.name!r} resolved to provider "
                f"{route.provider.name!r} with kind {route.provider.kind!r}, "
                "expected 'process'"
            )
        client = self.process_client or ProcessInvokeClient(
            argv=route.provider.argv,
            timeout_s=route.provider.timeout_s,
        )
        result = client.invoke(
            argv=route.provider.argv or None,
            stdin_text=stdin_text,
            extra_args=extra_args,
            timeout_s=timeout_s,
            env=env,
            cwd=cwd,
        )
        return {
            **result,
            "route": {
                "ability": route.ability.name,
                "provider": route.provider.name,
                "model": route.model,
                "is_local": route.is_local,
                "reason": route.reason,
            },
        }

    def invoke_s2(
        self,
        messages: list[dict[str, Any]],
        need: AbilityNeed | str = "s2_fast",
        escalate_if_complex: bool = False,
        use_cache: bool = True,
        **extra: Any,
    ) -> dict[str, Any]:
        route = self.resolve(need)
        escalated = False

        if (
            escalate_if_complex
            and route.ability.name == "s2_fast"
            and self.config.core.escalation_enabled
        ):
            gate = self.invoke_s1("score", _messages_to_complexity_prompt(messages))
            if _is_high_complexity(gate):
                esc_need = AbilityNeed(
                    ability="s2_curious",
                    latency=route.need.latency,
                    privacy=route.need.privacy,
                    min_context_tokens=route.need.min_context_tokens,
                )
                route = self.resolve(esc_need)
                escalated = True

        if route.provider.kind == "local_openai":
            response = self.local_openai_client.chat(route.model, messages, **extra)
        elif route.provider.kind == "http":
            http_client = LocalOpenAICompatClient(
                base_url=route.provider.base_url,
                api_key_env=route.provider.api_key_env,
                timeout_s=route.provider.timeout_s,
            )
            response = http_client.chat(route.model, messages, **extra)
        elif route.provider.kind == "process":
            proc_client = self.process_client or ProcessInvokeClient(
                argv=route.provider.argv,
                timeout_s=route.provider.timeout_s,
            )
            response = proc_client.chat(route.model, messages, **extra)
        elif route.provider.kind == "openrouter":
            response = self.openrouter_client.chat(
                route.model,
                messages,
                use_cache=use_cache,
                **extra,
            )
        else:
            raise RoutingError(
                f"Unsupported provider kind for S2 chat: {route.provider.kind!r}"
            )

        return {
            **response,
            "route": {
                "ability": route.ability.name,
                "provider": route.provider.name,
                "model": route.model,
                "is_local": route.is_local,
                "reason": route.reason,
                "escalated": escalated,
            },
        }
