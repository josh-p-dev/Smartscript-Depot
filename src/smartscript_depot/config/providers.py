"""Provider client adapters for SmartScript Depot.

Stdlib-only implementations with deterministic disk caching for OpenRouter
and honest unavailability reporting for Jev S1 calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .secrets import resolve_secret, scrub_env, scrub_secrets

TransportFn = Callable[[str, dict[str, Any], dict[str, str], float], dict[str, Any]]


def _validate_http_url(url: str) -> str:
    """Ensure *url* uses http or https with a non-empty netloc."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Disallowed URL scheme in {scrub_secrets(url)!r}: "
            "only http and https are permitted"
        )
    return url


def _default_json_post_transport(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout_s: float,
) -> dict[str, Any]:
    """POST JSON using stdlib urllib and return the parsed JSON object."""
    _validate_http_url(url)
    req_headers = {"Content-Type": "application/json", **headers}
    body = json.dumps(payload).encode("utf-8")
    req_cls = urllib.request.Request
    opener = urllib.request.urlopen
    request = req_cls(url, data=body, headers=req_headers, method="POST")
    try:
        with opener(request, timeout=timeout_s) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = scrub_secrets(exc.read().decode("utf-8", errors="replace")[:500])
        safe_url = scrub_secrets(url)
        raise RuntimeError(f"HTTP {exc.code} calling {safe_url}: {detail}") from exc
    except urllib.error.URLError as exc:
        safe_url = scrub_secrets(url)
        safe_reason = scrub_secrets(str(exc.reason))
        raise RuntimeError(f"Network error calling {safe_url}: {safe_reason}") from exc

    parsed = json.loads(raw) if raw else {}
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object response from {scrub_secrets(url)}")  # noqa: TRY004
    return parsed


def _is_number(value: Any) -> bool:
    """Return True if *value* is an int or float (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _extract_cost_usd(response: dict[str, Any]) -> float:
    """Extract a deterministic non-null float USD cost from a provider response."""
    top_cost = response.get("cost_usd")
    if _is_number(top_cost):
        return float(top_cost)

    usage = response.get("usage")
    if isinstance(usage, dict):
        for key in ("cost", "total_cost"):
            val = usage.get(key)
            if _is_number(val):
                return float(val)

        raw_prompt = usage.get("prompt_tokens")
        raw_completion = usage.get("completion_tokens")
        prompt_tokens = float(raw_prompt) if _is_number(raw_prompt) else 0.0
        completion_tokens = float(raw_completion) if _is_number(raw_completion) else 0.0
        if prompt_tokens > 0.0 or completion_tokens > 0.0:
            return float(round(prompt_tokens * 1e-7 + completion_tokens * 2e-7, 10))

    return 0.0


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
            with cache_path.open("r", encoding="utf-8") as fh:
                cached = json.load(fh)
            if isinstance(cached, dict):
                return {
                    **cached,
                    "cost_usd": _extract_cost_usd(cached),
                    "cache_hit": True,
                }

        headers: dict[str, str] = {"Content-Type": "application/json"}
        api_key = resolve_secret(self.api_key_env)
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        url = f"{self.base_url}/chat/completions"
        response = self._transport(url, payload, headers, self.timeout_s)
        cost_usd = _extract_cost_usd(response)
        enriched = {**response, "cost_usd": cost_usd}

        if use_cache:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            tmp_path: str | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=self.cache_dir,
                    prefix=f".{cache_path.stem}.",
                    suffix=".tmp",
                    delete=False,
                ) as fh:
                    tmp_path = fh.name
                    json.dump(enriched, fh, sort_keys=True, indent=2)
                    fh.flush()
                os.replace(tmp_path, cache_path)
            except Exception:
                if tmp_path is not None:
                    Path(tmp_path).unlink(missing_ok=True)
                raise

        return {**enriched, "cache_hit": False}


def _parse_image_asset(raw: str) -> dict[str, str]:
    """Normalize a raw base64 string or data URI into a Jev image asset dict."""
    fmt = "png"
    raw_b64 = raw
    if raw.startswith("data:image/") and ";base64," in raw:
        header, raw_b64 = raw.split(";base64,", 1)
        parsed_fmt = header[len("data:image/") :].strip().lower()
        if parsed_fmt in {"png", "jpg", "jpeg", "webp", "gif"}:
            fmt = parsed_fmt
    return {"type": "image", "format": fmt, "data_base64": raw_b64}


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

        image_list: list[str] = []
        if image is not None:
            image_list.append(image)
        if images:
            image_list.extend(images)

        q_spec: dict[str, Any] = {"type": primitive, "instructions": prompt}
        if primitive == "choice" and options:
            q_spec["criteria"] = {opt: opt for opt in options}

        state: dict[str, Any] = {
            "prompt": prompt,
            **({"context": context} if context is not None else {}),
        }

        existing_assets = extra.pop("assets", None)
        assets: dict[str, Any] = dict(existing_assets) if isinstance(existing_assets, dict) else {}
        image_refs: list[str] = []
        if image_list:
            idx = 0
            for raw_img in image_list:
                if raw_img in assets:
                    image_refs.append(raw_img)
                    continue
                while f"<img_{idx}>" in assets:
                    idx += 1
                key = f"<img_{idx}>"
                assets[key] = _parse_image_asset(raw_img)
                image_refs.append(key)
                idx += 1
            state["images"] = list(assets.keys())

        payload: dict[str, Any] = {
            "model": self.model,
            "state": state,
            "questions": {"q0": q_spec},
            **extra,
        }
        if assets:
            payload["assets"] = assets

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
        if "noul" in q0 and _is_number(q0["noul"]):
            probability: Any = float(q0["noul"])
            if decision is None:
                decision = probability >= 0.5
        elif "confidence" in q0:
            probability = q0.get("confidence")
        elif "probability" in q0:
            probability = q0.get("probability")
        else:
            probability = response.get("probability")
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


_ELLIPSIS = "..."


def _summarize_stdout(stdout: str, *, max_chars: int = 240) -> str:
    """Normalize whitespace in *stdout* and truncate cleanly to *max_chars*."""
    normalized = " ".join(stdout.split())
    if not normalized or max_chars <= 0:
        return ""
    if len(normalized) <= max_chars:
        return normalized
    if max_chars <= len(_ELLIPSIS):
        return normalized[:max_chars]
    cutoff = max_chars - len(_ELLIPSIS)
    return f"{normalized[:cutoff].rstrip()}{_ELLIPSIS}"


def render_harness_argv(
    base_argv: list[str] | tuple[str, ...],
    prompt: str,
    *,
    model: str | None = None,
    extra_args: list[str] | tuple[str, ...] | None = None,
) -> tuple[list[str], str | None]:
    """Render a harness CLI argv and optional stdin prompt without shell splitting."""
    validated_base = _validate_argv(base_argv, allow_empty=False, name="base_argv")
    scrubbed_prompt = scrub_secrets(prompt)
    scrubbed_extra = (
        [
            scrub_secrets(item)
            for item in _validate_argv(extra_args, allow_empty=True, name="extra_args")
        ]
        if extra_args is not None
        else []
    )
    scrubbed_model = scrub_secrets(model) if model is not None else None

    if any("{prompt}" in item or "{model}" in item for item in validated_base):
        cmd = [
            item.replace("{prompt}", scrubbed_prompt).replace(
                "{model}", scrubbed_model or ""
            )
            for item in validated_base
        ]
        cmd.extend(scrubbed_extra)
        return (cmd, None)

    if len(validated_base) == 1:
        exe_name = Path(validated_base[0]).name.lower()
        if exe_name in {"codex", "codex.exe", "codex.cmd"}:
            return ([validated_base[0], "exec", scrubbed_prompt, *scrubbed_extra], None)
        if exe_name in {"gemini", "gemini.exe", "gemini.cmd"}:
            return ([validated_base[0], "-p", scrubbed_prompt, *scrubbed_extra], None)

    return ([*validated_base, *scrubbed_extra], scrubbed_prompt)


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
        explicit_env = {**(self.env or {}), **(env or {})}
        effective_env = scrub_env(
            {**os.environ, **explicit_env},
            preserve_keys=explicit_env.keys(),
        )

        run_kwargs: dict[str, Any] = {
            "shell": False,
            "input": stdin_text,
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": effective_timeout,
            "env": effective_env,
            "cwd": effective_cwd,
        }
        if sys.platform == "win32":
            run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        exec_cmd = cmd
        if self._runner is None and not Path(cmd[0]).is_file():
            resolved = shutil.which(cmd[0])
            if resolved:
                exec_cmd = [resolved, *cmd[1:]]

        run_fn = self._runner if self._runner is not None else subprocess.run
        t0 = time.perf_counter()
        proc = run_fn(exec_cmd, **run_kwargs)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)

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
        stdout = scrub_secrets(stdout)
        stderr = scrub_secrets(stderr)

        result: dict[str, Any] = {
            "ok": returncode == 0,
            "returncode": returncode,
            "exit_code": returncode,
            "wall_ms": wall_ms,
            "stdout_summary": _summarize_stdout(stdout),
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
