"""Capability router resolving AbilityNeed requests to concrete providers."""

from __future__ import annotations

import subprocess
import time
from typing import Any, Literal

from .loader import load_config
from .providers import (
    JevS1Client,
    LocalOpenAICompatClient,
    OpenRouterClient,
    ProcessInvokeClient,
    _summarize_stdout,
    render_harness_argv,
)
from .schema import AbilityConfig, AbilityNeed, DepotConfig, ProviderConfig, ResolvedRoute
from .secrets import scrub_secrets


class RoutingError(RuntimeError):
    """Raised when no configured provider satisfies an AbilityNeed."""


_VALID_ALIGNMENT_VERDICTS: frozenset[str] = frozenset(
    {
        "ALIGNED",
        "ESCALATE_TO_CURIOUS_S2",
        "ESCALATE_TO_S2B",
        "VIOLATION",
        "INTELLIGENCE_UNAVAILABLE",
    }
)


def _extract_step_parts(step: Any) -> tuple[str, str, dict[str, Any]]:
    if isinstance(step, dict):
        step_id = str(step.get("id", ""))
        step_kind = str(step.get("kind", ""))
        raw_params = step.get("params")
    else:
        step_id = str(getattr(step, "id", ""))
        step_kind = str(getattr(step, "kind", ""))
        raw_params = getattr(step, "params", None)
    params = raw_params if isinstance(raw_params, dict) else {}
    return step_id, step_kind, params


def _normalize_s1_primitive(
    value: Any,
) -> Literal["noul", "choice", "score", "box"]:
    candidate = str(value or "noul")
    if candidate == "choice":
        return "choice"
    if candidate == "score":
        return "score"
    if candidate == "box":
        return "box"
    return "noul"


def _extract_s2_content(raw: dict[str, Any]) -> str:
    content = raw.get("content")
    if isinstance(content, str):
        return content
    choices = raw.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict) and isinstance(message.get("content"), str):
                return message["content"]
    text = raw.get("text")
    if isinstance(text, str):
        return text
    return ""


def _is_s1_unavailable(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return True
    status = str(raw.get("status", "")).strip().lower()
    verdict = str(raw.get("verdict", "")).strip().upper()
    return (
        status in ("intelligence_unavailable", "error")
        or verdict == "INTELLIGENCE_UNAVAILABLE"
        or raw.get("ok") is False
        or ("error" in raw and status != "ok")
    )


def _is_s2_unavailable(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return True
    status = str(raw.get("status", "")).strip().lower()
    verdict = str(raw.get("verdict", "")).strip().upper()
    return (
        status in ("intelligence_unavailable", "error")
        or verdict == "INTELLIGENCE_UNAVAILABLE"
        or raw.get("ok") is False
    )


def _is_http_unavailable(resp: Any) -> bool:
    if not isinstance(resp, dict):
        return True
    status = str(resp.get("status", "")).strip().lower()
    verdict = str(resp.get("verdict", "")).strip().upper()
    return (
        status in ("intelligence_unavailable", "error")
        or verdict == "INTELLIGENCE_UNAVAILABLE"
        or resp.get("ok") is False
    )


def _is_provider_local(provider: ProviderConfig) -> bool:
    if provider.kind == "process":
        if bool(provider.extra.get("remote", False)):
            return False
        return bool(provider.local)
    return bool(
        provider.local
        or provider.kind in ("local_openai", "local_audio", "local_exact")
    )


def _validate_argv_entries(entries: list[Any] | tuple[Any, ...]) -> list[str]:
    result: list[str] = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            msg = "provider argv/command entries must be non-empty strings"
            raise ValueError(msg)
        result.append(entry)
    return result


def _resolve_provider_argv(provider: ProviderConfig) -> list[str]:
    if provider.argv:
        return _validate_argv_entries(provider.argv)
    raw = provider.extra.get("command")
    if raw is None:
        raw = provider.extra.get("argv")
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        msg = "provider argv/command must be a list or tuple of non-empty strings"
        raise ValueError(msg)  # noqa: TRY004
    if not raw:
        return []
    return _validate_argv_entries(raw)


def _coerce_stream_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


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
        self.process_client = (
            process_client
            if process_client is not None
            else self._build_process_client()
        )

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

    def _build_process_client(self) -> ProcessInvokeClient | None:
        primary_prov = self._find_provider_by_kind("process")
        if primary_prov is None:
            return None
        primary_argv = _resolve_provider_argv(primary_prov)
        return ProcessInvokeClient(
            argv=primary_argv or None,
            timeout_s=primary_prov.timeout_s,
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
        if hasattr(self.jev_client, "evaluate"):
            return self.jev_client.evaluate(
                primitive,
                prompt,
                options=options,
                **extra,
            )
        if hasattr(self.jev_client, "invoke"):
            return self.jev_client.invoke(
                primitive,
                prompt,
                options=options,
                **extra,
            )
        msg = "Configured jev_client implements neither 'evaluate' nor 'invoke'"
        raise RoutingError(msg)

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
        base_argv = _resolve_provider_argv(route.provider)
        client = self.process_client or ProcessInvokeClient(
            argv=base_argv or None,
            timeout_s=route.provider.timeout_s,
        )
        result = client.invoke(
            argv=base_argv or None,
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

    def invoke_harness(
        self,
        prompt: str,
        *,
        need: AbilityNeed | str = "s2_5_harness",
        model: str | None = None,
        extra_args: list[str] | None = None,
        timeout_s: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        route = self.resolve(need)
        if route.provider.kind != "process":
            raise RoutingError(
                f"Ability {route.ability.name!r} resolved to provider "
                f"{route.provider.name!r} with kind {route.provider.kind!r}, "
                "expected 'process'"
            )
        base_argv = _resolve_provider_argv(route.provider)
        if not base_argv:
            raise RoutingError(
                f"Process provider {route.provider.name!r} has no configured argv"
            )
        cmd, stdin_text = render_harness_argv(
            base_argv,
            prompt,
            model=model or route.model,
            extra_args=extra_args,
        )
        route_meta = {
            "ability": route.ability.name,
            "provider": route.provider.name,
            "model": route.model,
            "is_local": route.is_local,
            "reason": route.reason,
        }
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "provenance": "s2_5_harness_dry_run",
                "harness": route.provider.name,
                "argv": cmd,
                "exit_code": 0,
                "returncode": 0,
                "wall_ms": 0.0,
                "stdout": "",
                "stderr": "",
                "stdout_summary": "",
                "route": route_meta,
            }

        client = (
            self.process_client
            if self.process_client is not None
            else ProcessInvokeClient(
                argv=base_argv,
                timeout_s=route.provider.timeout_s,
            )
        )
        effective_timeout = (
            timeout_s if timeout_s is not None else route.provider.timeout_s
        )
        t0 = time.perf_counter()
        try:
            result = client.invoke(
                argv=cmd,
                stdin_text=stdin_text,
                timeout_s=effective_timeout,
                env=env,
                cwd=cwd,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            timed_out = isinstance(exc, subprocess.TimeoutExpired)
            exit_code = 124 if timed_out else 127
            raw_stdout = _coerce_stream_text(exc.stdout) if timed_out else ""
            raw_stderr = _coerce_stream_text(exc.stderr) if timed_out else ""
            scrubbed_stdout = scrub_secrets(raw_stdout)
            scrubbed_stderr = scrub_secrets(raw_stderr)
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "harness": route.provider.name,
                "exit_code": exit_code,
                "returncode": exit_code,
                "timed_out": timed_out,
                "wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "stdout": scrubbed_stdout,
                "stderr": scrubbed_stderr,
                "stdout_summary": _summarize_stdout(scrubbed_stdout),
                "argv": cmd,
                "error": scrub_secrets(str(exc)),
                "route": route_meta,
            }

        wall_ms = result.get("wall_ms", round((time.perf_counter() - t0) * 1000.0, 3))
        rc = int(result.get("returncode", result.get("exit_code", 0)))
        stdout = str(result.get("stdout", ""))
        stderr = str(result.get("stderr", ""))
        stdout_summary = result.get("stdout_summary", _summarize_stdout(stdout))
        if rc == 0:
            payload: dict[str, Any] = {
                "ok": True,
                "verdict": "ALIGNED",
                "provenance": "s2_5_harness_live",
                "harness": route.provider.name,
                "exit_code": 0,
                "returncode": 0,
                "wall_ms": wall_ms,
                "stdout": stdout,
                "stderr": stderr,
                "stdout_summary": stdout_summary,
                "argv": result["argv"],
                "route": route_meta,
            }
            if "json" in result:
                payload["json"] = result["json"]
            return payload

        return {
            "ok": False,
            "verdict": "INTELLIGENCE_UNAVAILABLE",
            "provenance": "intelligence_unavailable",
            "harness": route.provider.name,
            "exit_code": rc,
            "returncode": rc,
            "wall_ms": wall_ms,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_summary": stdout_summary,
            "argv": result["argv"],
            "error": scrub_secrets(stderr or f"Harness exited with code {rc}"),
            "route": route_meta,
        }

    def harness_s2_5(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        step_id, step_kind, params = _extract_step_parts(step)
        prompt_val = params.get("prompt")
        prompt = (
            str(prompt_val)
            if prompt_val
            else (
                f"Step {step_id} ({step_kind}): "
                f"context={context!r} outputs={step_outputs!r}"
            )
        )
        need = params.get("need") or params.get("ability") or "s2_5_harness"
        model = params.get("model")
        dry_run = bool(params.get("dry_run", False))
        timeout_s = params.get("timeout_s")
        extra_args = params.get("extra_args")
        try:
            result = self.invoke_harness(
                prompt,
                need=need,
                model=model,
                extra_args=extra_args,
                timeout_s=timeout_s,
                dry_run=dry_run,
            )
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(exc)),
                "step_id": step_id,
                "raw": {},
            }
        return {**result, "step_id": step_id}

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
            base_argv = _resolve_provider_argv(route.provider)
            proc_client = (
                self.process_client
                if self.process_client is not None
                else ProcessInvokeClient(
                    argv=base_argv or None,
                    timeout_s=route.provider.timeout_s,
                )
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

    def gate_s1(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        step_id, _, params = _extract_step_parts(step)
        primitive = _normalize_s1_primitive(params.get("primitive"))
        prompt_val = params.get("prompt")
        prompt = (
            str(prompt_val)
            if prompt_val
            else f"Step {step_id}: context={context!r} outputs={step_outputs!r}"
        )
        options = params.get("options")
        try:
            raw = self.invoke_s1(primitive, prompt, options=options)
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "escalate": True,
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(exc)),
                "step_id": step_id,
                "raw": {},
            }

        if _is_s1_unavailable(raw):
            err = (
                raw.get("error") or raw.get("status") or "intelligence_unavailable"
                if isinstance(raw, dict)
                else "intelligence_unavailable"
            )
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "escalate": True,
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(err)),
                "step_id": step_id,
                "raw": raw,
            }

        escalate = (
            bool(raw.get("escalate"))
            or _is_high_complexity(raw)
            or str(raw.get("verdict", "")).upper().startswith("ESCALATE")
        )
        raw_verdict = raw.get("verdict")
        if isinstance(raw_verdict, str) and raw_verdict in _VALID_ALIGNMENT_VERDICTS:
            mapped_verdict = raw_verdict
        else:
            mapped_verdict = "ESCALATE_TO_CURIOUS_S2" if escalate else "ALIGNED"
        return {
            "ok": mapped_verdict not in ("VIOLATION", "INTELLIGENCE_UNAVAILABLE"),
            "verdict": mapped_verdict,
            "escalate": bool(escalate),
            "provenance": "s1_gate",
            "step_id": step_id,
            "raw": raw,
        }

    def reason_s2(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        step_id, step_kind, params = _extract_step_parts(step)
        raw_messages = params.get("messages")
        if isinstance(raw_messages, list) and raw_messages:
            messages = raw_messages
        else:
            prompt_val = params.get("prompt")
            prompt_text = (
                str(prompt_val)
                if prompt_val
                else (
                    f"Step {step_id} ({step_kind}): "
                    f"context={context!r} outputs={step_outputs!r}"
                )
            )
            messages = [{"role": "user", "content": prompt_text}]
        need = params.get("need") or params.get("ability") or "s2_fast"
        try:
            raw = self.invoke_s2(messages, need=need)
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(exc)),
                "step_id": step_id,
                "raw": {},
            }

        if _is_s2_unavailable(raw):
            err = (
                raw.get("error") or raw.get("status") or "intelligence_unavailable"
                if isinstance(raw, dict)
                else "intelligence_unavailable"
            )
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(err)),
                "step_id": step_id,
                "raw": raw,
            }

        content = _extract_s2_content(raw)
        summary_val = raw.get("summary")
        summary = (
            str(summary_val)
            if summary_val
            else (content or f"Completed {step_kind} step '{step_id}'")
        )
        return {
            "ok": True,
            "verdict": "ALIGNED",
            "kind": step_kind,
            "step_id": step_id,
            "content": content,
            "summary": summary,
            "provenance": "s2_router",
            "raw": raw,
        }

    def invoke_http(
        self,
        *,
        url: str | None = None,
        route: str | None = None,
        payload: Any = None,
        prompt: str | None = None,
        idempotent: bool = False,
        ctx: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        _ = (idempotent, ctx)
        if isinstance(payload, dict) and isinstance(payload.get("messages"), list):
            messages = payload["messages"]
        else:
            if prompt is not None:
                text = str(prompt)
            elif payload is None:
                text = ""
            else:
                text = str(payload)
            messages = [{"role": "user", "content": text}]

        try:
            if route is not None or url is None:
                resp = self.invoke_s2(messages, need=route or "s2_fast", **extra)
            else:
                call_extra = dict(extra)
                model = str(call_extra.pop("model", None) or "default")
                resp = LocalOpenAICompatClient(base_url=url).chat(
                    model, messages, **call_extra
                )
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "status": "intelligence_unavailable",
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "error": scrub_secrets(str(exc)),
            }

        if _is_http_unavailable(resp):
            base = resp if isinstance(resp, dict) else {}
            if isinstance(base.get("error"), str):
                base = {**base, "error": scrub_secrets(base["error"])}
            return {
                **base,
                "ok": False,
                "status": "intelligence_unavailable",
                "verdict": "INTELLIGENCE_UNAVAILABLE",
            }
        return {**resp, "ok": True, "verdict": "ALIGNED"}

    def reason(
        self,
        *,
        context: dict[str, Any],
        s0_out: dict[str, Any],
        s1_out: dict[str, Any],
    ) -> dict[str, Any]:
        prompt_text = (
            f"Reason over context={context!r}, s0={s0_out!r}, s1={s1_out!r}"
        )
        messages = [{"role": "user", "content": prompt_text}]
        need = context.get("need") or "s2_fast"
        try:
            raw = self.invoke_s2(messages, need=need)
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(exc)),
                "raw": {},
            }

        if _is_s2_unavailable(raw):
            err = (
                raw.get("error") or raw.get("status") or "intelligence_unavailable"
                if isinstance(raw, dict)
                else "intelligence_unavailable"
            )
            return {
                "ok": False,
                "verdict": "INTELLIGENCE_UNAVAILABLE",
                "provenance": "intelligence_unavailable",
                "error": scrub_secrets(str(err)),
                "raw": raw,
            }

        content = _extract_s2_content(raw)
        summary_val = raw.get("summary")
        summary = (
            str(summary_val)
            if summary_val
            else (content or "Completed S2 reasoning")
        )
        return {
            "ok": True,
            "verdict": "ALIGNED",
            "content": content,
            "summary": summary,
            "provenance": "s2_router",
            "raw": raw,
        }
