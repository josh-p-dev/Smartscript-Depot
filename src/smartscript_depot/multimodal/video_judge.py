"""Video-capable judge adapter for SmartScript Depot.

Pure Python 3.11+ stdlib implementation supporting both HTTP OpenAI-compatible
video backends (including OpenRouter price-floor routing) and shell-free local
process/CLI backends. Rejects still-image-only Jev / TypeSafe S1 backends with
``ModalityMismatchError``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.config.providers import (
    TransportFn,
    _default_json_post_transport,
)
from smartscript_depot.config.secrets import resolve_secret

ProcessRunnerFn = Callable[[list[str], float], subprocess.CompletedProcess[str]]

_STILL_ONLY_TOKENS: tuple[str, ...] = ("jev", "typesafe")


class ModalityMismatchError(ValueError):
    """Raised when a still-image-only S1 model/provider is used for video."""


class VideoBackendConfigError(ValueError):
    """Raised when a video backend descriptor is invalid or unsafe."""


def _default_process_runner(
    argv: list[str],
    timeout_s: float,
) -> subprocess.CompletedProcess[str]:
    """Execute a video judge CLI command with ``shell=False``."""
    kwargs: dict[str, Any] = {
        "shell": False,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout_s,
    }
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if os.name == "nt" and creationflags:
        kwargs["creationflags"] = creationflags
    return subprocess.run(argv, check=False, **kwargs)


def _validate_process_argv(argv: Any) -> list[str]:
    """Validate and normalize a process backend argv sequence."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
        raise VideoBackendConfigError(
            "Process video backend 'argv' must be a non-empty list/tuple of "
            "strings, not a command string."
        )
    if len(argv) == 0:
        raise VideoBackendConfigError(
            "Process video backend 'argv' must not be empty."
        )
    normalized: list[str] = []
    for index, part in enumerate(argv):
        if not isinstance(part, str) or not part.strip():
            raise VideoBackendConfigError(
                f"Process video backend 'argv[{index}]' must be a non-empty string."
            )
        normalized.append(part)
    return normalized


@dataclass
class VideoBackendDescriptor:
    """Configuration descriptor for a video-capable judge backend."""

    kind: Literal["http", "process"]
    name: str
    model: str = ""
    endpoint: str | None = None
    api_key_env: str | None = None
    price_floor: bool = False
    argv: list[str] | None = None
    timeout_s: float = 60.0
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in ("http", "process"):
            raise VideoBackendConfigError(
                f"Invalid video backend kind {self.kind!r}; expected 'http' or 'process'."
            )
        if self.kind == "process":
            self.argv = _validate_process_argv(self.argv)
        elif self.argv is not None:
            raise VideoBackendConfigError(
                "HTTP video backend must not define 'argv'."
            )
        assert_video_capable_backend(self)


def assert_video_capable_backend(backend: VideoBackendDescriptor) -> None:
    """Raise ``ModalityMismatchError`` if *backend* targets a still-only S1 provider."""
    candidates: list[tuple[str, str]] = [
        ("name", backend.name or ""),
        ("model", backend.model or ""),
        ("endpoint", backend.endpoint or ""),
    ]
    if backend.argv:
        candidates.append(("argv[0]", backend.argv[0]))

    for field_name, value in candidates:
        lowered = value.lower()
        for token in _STILL_ONLY_TOKENS:
            if token in lowered:
                raise ModalityMismatchError(
                    f"Backend {backend.name!r} field {field_name!r} ({value!r}) "
                    "references a still-only S1 model/provider and cannot be used "
                    "for video judging."
                )


@dataclass
class VideoJudgeResult:
    """Normalized result returned by ``VideoJudgeClient.evaluate``."""

    status: str
    verdict: str
    backend_name: str
    backend_kind: str
    model: str
    reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def _extract_http_verdict(response: dict[str, Any]) -> str:
    """Extract a verdict string from an OpenAI/OpenRouter-style JSON response."""
    choices = response.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            message = first.get("message")
            if isinstance(message, dict) and message.get("content") is not None:
                content = message["content"]
                if isinstance(content, str):
                    return content.strip()
                return json.dumps(content, ensure_ascii=False)
            if first.get("text") is not None:
                return str(first["text"]).strip()

    for key in ("verdict", "content", "text", "result", "answer"):
        value = response.get(key)
        if value is not None:
            return str(value).strip()

    return json.dumps(response, sort_keys=True, ensure_ascii=False)


class VideoJudgeClient:
    """Client that executes video-judging requests against an HTTP or CLI backend."""

    def __init__(
        self,
        backend: VideoBackendDescriptor,
        *,
        transport: TransportFn | None = None,
        runner: ProcessRunnerFn | None = None,
    ) -> None:
        self.backend = backend
        self._transport: TransportFn = transport or _default_json_post_transport
        self._runner: ProcessRunnerFn = runner or _default_process_runner
        self._uses_default_runner: bool = runner is None

    def _unavailable(
        self,
        reason: str,
        raw: dict[str, Any] | None = None,
    ) -> VideoJudgeResult:
        return VideoJudgeResult(
            status="INTELLIGENCE_UNAVAILABLE",
            verdict="INTELLIGENCE_UNAVAILABLE",
            backend_name=self.backend.name,
            backend_kind=self.backend.kind,
            model=self.backend.model,
            reason=reason,
            raw=raw if raw is not None else {},
        )

    def evaluate(
        self,
        media_ref: str,
        prompt: str,
        *,
        offline: bool = False,
        extra_payload: dict[str, Any] | None = None,
    ) -> VideoJudgeResult:
        """Evaluate *media_ref* with *prompt* using the configured video backend."""
        assert_video_capable_backend(self.backend)

        if offline:
            return self._unavailable("Offline mode enabled")

        if self.backend.kind == "http":
            return self._evaluate_http(media_ref, prompt, extra_payload=extra_payload)
        if self.backend.kind == "process":
            return self._evaluate_process(media_ref, prompt)
        raise VideoBackendConfigError(
            f"Unsupported video backend kind: {self.backend.kind!r}"
        )

    def _evaluate_http(
        self,
        media_ref: str,
        prompt: str,
        *,
        extra_payload: dict[str, Any] | None = None,
    ) -> VideoJudgeResult:
        api_key: str | None = None
        if self.backend.api_key_env:
            api_key = resolve_secret(self.backend.api_key_env)
            if not api_key:
                return self._unavailable(
                    f"Missing secret in env var {self.backend.api_key_env}"
                )

        endpoint = self.backend.endpoint
        if not endpoint or not endpoint.strip():
            raise VideoBackendConfigError(
                "HTTP video backend requires a non-empty 'endpoint'."
            )

        payload: dict[str, Any] = {
            "model": self.backend.model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "video_url", "video_url": {"url": media_ref}},
                    ],
                }
            ],
        }
        if extra_payload:
            payload.update(extra_payload)

        use_price_floor = (
            self.backend.price_floor
            or ":floor" in self.backend.model.lower()
            or "openrouter.ai" in endpoint.lower()
        )
        if use_price_floor:
            existing_provider = payload.get("provider")
            if isinstance(existing_provider, dict):
                payload["provider"] = {**existing_provider, "sort": "price"}
            else:
                payload["provider"] = {"sort": "price"}

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        response = self._transport(endpoint, payload, headers, self.backend.timeout_s)
        verdict = _extract_http_verdict(response)
        return VideoJudgeResult(
            status="ok",
            verdict=verdict,
            backend_name=self.backend.name,
            backend_kind=self.backend.kind,
            model=self.backend.model,
            raw=response,
        )

    def _evaluate_process(self, media_ref: str, prompt: str) -> VideoJudgeResult:
        argv = _validate_process_argv(self.backend.argv)

        if self._uses_default_runner and shutil.which(argv[0]) is None:
            return self._unavailable(f"CLI binary not found: {argv[0]}")

        has_placeholder = any(
            "{media_ref}" in arg or "{prompt}" in arg for arg in argv
        )
        if has_placeholder:
            cmd_argv = [
                arg.replace("{media_ref}", media_ref).replace("{prompt}", prompt)
                for arg in argv
            ]
        else:
            cmd_argv = [*argv, "--media", media_ref, "--prompt", prompt]

        completed = self._runner(cmd_argv, self.backend.timeout_s)
        stdout = (completed.stdout or "").strip()
        stderr = (completed.stderr or "").strip()
        raw: dict[str, Any] = {
            "returncode": completed.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }

        if completed.returncode != 0:
            return self._unavailable(
                stderr or f"exit {completed.returncode}",
                raw=raw,
            )

        verdict = stdout
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                raw["parsed"] = parsed
                for key in ("verdict", "result", "answer", "content", "text"):
                    if key in parsed and parsed[key] is not None:
                        verdict = str(parsed[key])
                        break

        return VideoJudgeResult(
            status="ok",
            verdict=verdict,
            backend_name=self.backend.name,
            backend_kind=self.backend.kind,
            model=self.backend.model,
            raw=raw,
        )


def evaluate_video_judge(
    backend: VideoBackendDescriptor,
    media_ref: str,
    prompt: str,
    *,
    offline: bool = False,
    extra_payload: dict[str, Any] | None = None,
    transport: TransportFn | None = None,
    runner: ProcessRunnerFn | None = None,
) -> VideoJudgeResult:
    """Convenience helper to evaluate a single video-judge request."""
    client = VideoJudgeClient(backend, transport=transport, runner=runner)
    return client.evaluate(
        media_ref,
        prompt,
        offline=offline,
        extra_payload=extra_payload,
    )


__all__ = [
    "ModalityMismatchError",
    "ProcessRunnerFn",
    "VideoBackendConfigError",
    "VideoBackendDescriptor",
    "VideoJudgeClient",
    "VideoJudgeResult",
    "assert_video_capable_backend",
    "evaluate_video_judge",
]
