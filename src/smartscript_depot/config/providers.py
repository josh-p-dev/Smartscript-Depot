"""Provider client adapters for SmartScript Depot.

Stdlib-only implementations with deterministic disk caching for OpenRouter
and honest unavailability reporting for Jev S1 calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .secrets import resolve_secret

TransportFn = Callable[[str, dict[str, Any], dict[str, str], float], dict[str, Any]]


def _default_json_post_transport(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout_s: float,
) -> dict[str, Any]:
    """POST JSON using stdlib urllib and return the parsed JSON object."""
    req_headers = {"Content-Type": "application/json", **headers}
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"HTTP {exc.code} calling {url}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error calling {url}: {exc.reason}") from exc

    parsed = json.loads(raw) if raw else {}
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object response from {url}")  # noqa: TRY004
    return parsed


class OpenRouterClient:
    """OpenRouter chat client with price sorting and SHA-256 disk caching."""

    def __init__(
        self,
        base_url: str = "https://openrouter.ai/api/v1",
        api_key_env: str = "OPENROUTER_API_KEY",
        cache_dir: str = "~/.smartscript-depot/cache",
        timeout_s: float = 60.0,
        transport: TransportFn | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.cache_dir = Path(cache_dir).expanduser()
        self.timeout_s = timeout_s
        self._transport: TransportFn = transport or _default_json_post_transport

    @staticmethod
    def _cache_key(payload: dict[str, Any]) -> str:
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        use_cache: bool = True,
        **extra: Any,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            **extra,
        }
        raw_provider = payload.get("provider")
        if isinstance(raw_provider, dict):
            payload["provider"] = {**raw_provider, "sort": "price"}
        else:
            payload["provider"] = {"sort": "price"}

        cache_path = self.cache_dir / f"{self._cache_key(payload)}.json"
        if use_cache and cache_path.is_file():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict):
                return {**cached, "cache_hit": True}

        headers: dict[str, str] = {"Content-Type": "application/json"}
        api_key = resolve_secret(self.api_key_env)
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        url = f"{self.base_url}/chat/completions"
        response = self._transport(url, payload, headers, self.timeout_s)

        if use_cache:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(
                json.dumps(response, sort_keys=True, indent=2),
                encoding="utf-8",
            )

        return {**response, "cache_hit": False}


class JevS1Client:
    """Hosted Jev S1 decision/triage client.

    Never fabricates ALIGNED/ok results when credentials are missing.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key_env: str = "JEV_API_KEY",
        model: str = "jev-1.16.0",
        timeout_s: float = 30.0,
        transport: TransportFn | None = None,
    ) -> None:
        resolved_base = (
            base_url
            or os.environ.get("JEV_API_BASE")
            or "https://api.typesafe.ai/v1"
        )
        self.base_url = resolved_base.rstrip("/")
        self.api_key_env = api_key_env
        self.model = model
        self.timeout_s = timeout_s
        self._transport: TransportFn = transport or _default_json_post_transport

    def evaluate(
        self,
        primitive: Literal["noul", "choice", "score", "box"],
        prompt: str,
        options: list[str] | None = None,
        context: str | None = None,
        images: list[str] | None = None,
        image: str | None = None,
        danger_zone_images: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        api_key = resolve_secret(self.api_key_env)
        if not api_key:
            return {
                "status": "INTELLIGENCE_UNAVAILABLE",
                "primitive": primitive,
                "model": self.model,
                "jev_call_id": None,
                "reason": f"Missing secret in env var {self.api_key_env}",
            }

        extra_images = extra.pop("images", None)
        image_list: list[str] = []
        if image is not None:
            image_list.append(image)
        if images:
            image_list.extend(images)
        if isinstance(extra_images, (list, tuple)):
            image_list.extend(extra_images)
        elif isinstance(extra_images, str):
            image_list.append(extra_images)

        q_spec: dict[str, Any] = {"type": primitive}
        if primitive == "choice" and options:
            q_spec["criteria"] = {opt: opt for opt in options}
        else:
            q_spec["instruction"] = prompt

        state: dict[str, Any] = {
            "prompt": prompt,
            **({"context": context} if context is not None else {}),
        }
        if image_list:
            state["images"] = image_list

        payload: dict[str, Any] = {
            "model": self.model,
            "state": state,
            "questions": {"q0": q_spec},
            **extra,
        }

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        if image_list or danger_zone_images:
            headers["TypeSafe-Danger-Zone-Images"] = "true"
        url = (
            f"{self.base_url}/systemone"
            if self.base_url.endswith("/v1")
            else f"{self.base_url}/v1/systemone"
        )
        response = self._transport(url, payload, headers, self.timeout_s)

        q0 = (response.get("answers") or {}).get("q0") or {}
        decision = (
            q0.get("choice")
            or q0.get("answer")
            or q0.get("decision")
            or response.get("decision")
        )
        probability = (
            q0.get("confidence")
            if "confidence" in q0
            else (
                q0.get("probability")
                if "probability" in q0
                else response.get("probability")
            )
        )
        score = q0.get("score") if "score" in q0 else response.get("score")
        jev_call_id = (
            response.get("jev_call_id")
            or response.get("id")
            or f"jev-{uuid.uuid4().hex[:16]}"
        )

        result: dict[str, Any] = {
            "status": "ok",
            "primitive": primitive,
            "model": self.model,
            "jev_call_id": jev_call_id,
            "raw": response,
        }
        if decision is not None:
            result["decision"] = decision
        if probability is not None:
            result["probability"] = probability
        if score is not None:
            result["score"] = score
        return result


class LocalOpenAICompatClient:
    """Client for local OpenAI-compatible servers (e.g. Ollama, vLLM)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434/v1",
        api_key_env: str | None = None,
        timeout_s: float = 60.0,
        transport: TransportFn | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout_s = timeout_s
        self._transport: TransportFn = transport or _default_json_post_transport

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        **extra: Any,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            **extra,
        }
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key_env:
            api_key = resolve_secret(self.api_key_env)
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

        url = f"{self.base_url}/chat/completions"
        return self._transport(url, payload, headers, self.timeout_s)


def _validate_argv(
    argv: list[str] | tuple[str, ...],
    *,
    allow_empty: bool = False,
    name: str = "argv",
) -> list[str]:
    """Validate an argv sequence of non-empty strings (never str/bytes)."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
        raise ValueError(f"{name} must be a list or tuple of non-empty strings")  # noqa: TRY004
    if not allow_empty and not argv:
        raise ValueError(f"{name} must be a non-empty list or tuple of strings")
    validated: list[str] = []
    for item in argv:
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} entries must be non-empty strings")
        validated.append(item)
    return validated


class ProcessInvokeClient:
    """Safe subprocess invocation client (shell=False always)."""

    def __init__(
        self,
        argv: list[str] | tuple[str, ...] | None = None,
        *,
        timeout_s: float = 60.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        runner: Callable[..., Any] | None = None,
    ) -> None:
        self.argv: list[str] | None = (
            _validate_argv(argv, allow_empty=False, name="argv")
            if argv is not None
            else None
        )
        self.timeout_s = timeout_s
        self.env = dict(env) if env is not None else None
        self.cwd = cwd
        self._runner = runner

    def invoke(
        self,
        argv: list[str] | tuple[str, ...] | None = None,
        *,
        stdin_text: str | None = None,
        extra_args: list[str] | tuple[str, ...] | None = None,
        timeout_s: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> dict[str, Any]:
        base = argv if argv is not None else self.argv
        if base is None:
            raise ValueError("argv must be provided to ProcessInvokeClient or invoke()")
        cmd = _validate_argv(base, allow_empty=False, name="argv")
        if extra_args is not None:
            cmd.extend(_validate_argv(extra_args, allow_empty=True, name="extra_args"))

        effective_timeout = self.timeout_s if timeout_s is None else timeout_s
        effective_cwd = self.cwd if cwd is None else cwd
        effective_env: dict[str, str] | None
        if self.env is not None or env is not None:
            effective_env = {**os.environ, **(self.env or {}), **(env or {})}
        else:
            effective_env = None

        run_fn = self._runner if self._runner is not None else subprocess.run
        proc = run_fn(
            cmd,
            shell=False,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            env=effective_env,
            cwd=effective_cwd,
        )

        returncode = int(proc.returncode)
        stdout = (
            proc.stdout
            if isinstance(proc.stdout, str)
            else ("" if proc.stdout is None else str(proc.stdout))
        )
        stderr = (
            proc.stderr
            if isinstance(proc.stderr, str)
            else ("" if proc.stderr is None else str(proc.stderr))
        )

        result: dict[str, Any] = {
            "ok": returncode == 0,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "argv": cmd,
        }
        stripped = stdout.strip()
        if stripped:
            try:
                result["json"] = json.loads(stripped)
            except ValueError:
                pass
        return result

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        **extra: Any,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            **extra,
        }
        return self.invoke(stdin_text=json.dumps(payload))


ProcessInvoke = ProcessInvokeClient


@dataclass
class LocalAudioProvider:
    """Descriptor for local audio capabilities (STT, TTS, wake word)."""

    ability: str
    model: str
    backend: str = "local"
    local: bool = True
    extra: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        return {
            "ability": self.ability,
            "model": self.model,
            "backend": self.backend,
            "local": self.local,
            "extra": dict(self.extra),
        }
