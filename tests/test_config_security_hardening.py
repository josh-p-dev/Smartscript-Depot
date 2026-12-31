"""Behavioral and adversarial tests for config security hardening."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self

import pytest

from smartscript_depot.config.loader import load_config, run_doctor
from smartscript_depot.config.providers import (
    JevS1Client,
    OpenRouterClient,
    ProcessInvokeClient,
    _default_json_post_transport,
    _validate_http_url,
)
from smartscript_depot.config.router import (
    CapabilityRouter,
    _is_http_unavailable,
    _is_s1_unavailable,
    _is_s2_unavailable,
)
from smartscript_depot.config.schema import ProviderConfig, default_depot_config
from smartscript_depot.config.secrets import (
    ConfigSecretLeakError,
    scrub_secrets,
    validate_no_secret_leaks,
)


def _synth_secrets() -> dict[str, str]:
    """Build synthetic secret fixtures dynamically to satisfy hygiene checks."""
    return {
        "sk": "sk-" + "a1b2c3d4e5f6g7h8",
        "sk_or": "sk-or-" + "v1-a1b2c3d4e5f6",
        "or": "or-" + "a1b2c3d4e5f6g7h8i9j0",
        "jev": "jev_" + "a1b2c3d4e5f6g7",
        "github_pat": "github_pat_" + "11AABBCCDD00112233",
        "ghu": "ghu_" + "a1b2c3d4e5f6g7h8",
        "ghs": "ghs_" + "a1b2c3d4e5f6g7h8",
        "ghr": "ghr_" + "a1b2c3d4e5f6g7h8",
        "xoxa": "xoxa-" + "1234567890-abcdef",
        "pem": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "bearer": "Bearer " + "a1b2c3d4e5f6",
    }


def _make_config() -> Any:
    return default_depot_config()


class _FakeJevClient:
    def __init__(self, response: Any = None, exc: Exception | None = None) -> None:
        self._response = response
        self._exc = exc

    def evaluate(
        self,
        primitive: str,
        prompt: str,
        options: list[str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        _ = (primitive, prompt, options, extra)
        if self._exc is not None:
            raise self._exc
        return self._response


class _FakeS2Client:
    def __init__(self, response: Any = None, exc: Exception | None = None) -> None:
        self._response = response
        self._exc = exc

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        **extra: Any,
    ) -> dict[str, Any]:
        _ = (model, messages, extra)
        if self._exc is not None:
            raise self._exc
        return self._response


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> bool:
        return False


# ---------------------------------------------------------------------------
# 1. Fail-Closed INTELLIGENCE_UNAVAILABLE Routing
# ---------------------------------------------------------------------------


def test_jev_missing_key_fails_closed_through_gate_s1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    router = CapabilityRouter(
        config=_make_config(),
        jev_client=JevS1Client(api_key_env="JEV_API_KEY"),
    )
    result = router.gate_s1(
        step={"id": "s1", "kind": "s1_gate", "params": {"primitive": "noul", "prompt": "check"}},
        context={},
        step_outputs={},
    )
    assert result["ok"] is False
    assert result["verdict"] == "INTELLIGENCE_UNAVAILABLE"
    assert result["escalate"] is True
    assert result["verdict"] != "ALIGNED"


@pytest.mark.parametrize(
    "status_value",
    [
        "INTELLIGENCE_UNAVAILABLE",
        "intelligence_unavailable",
        "Intelligence_Unavailable",
    ],
)
def test_intelligence_unavailable_case_insensitive_fail_closed(
    status_value: str,
) -> None:
    payload = {"status": status_value}
    assert _is_s1_unavailable(payload) is True
    assert _is_s2_unavailable(payload) is True
    assert _is_http_unavailable(payload) is True

    step = {"id": "s1", "kind": "s1_gate", "params": {"primitive": "noul", "prompt": "check"}}
    router_s1 = CapabilityRouter(config=_make_config(), jev_client=_FakeJevClient(response=payload))
    s1_res = router_s1.gate_s1(step=step, context={}, step_outputs={})
    assert s1_res["ok"] is False
    assert s1_res["verdict"] == "INTELLIGENCE_UNAVAILABLE"
    assert s1_res["escalate"] is True

    router_s2 = CapabilityRouter(config=_make_config(), openrouter_client=_FakeS2Client(response=payload))
    s2_res = router_s2.reason_s2(
        step={"id": "s2", "kind": "s2_reason", "params": {"prompt": "think"}},
        context={},
        step_outputs={},
    )
    assert s2_res["ok"] is False
    assert s2_res["verdict"] == "INTELLIGENCE_UNAVAILABLE"

    http_res = router_s2.invoke_http(prompt="hello")
    assert http_res["ok"] is False
    assert http_res["verdict"] == "INTELLIGENCE_UNAVAILABLE"

    reason_res = router_s2.reason(context={}, s0_out={}, s1_out={})
    assert reason_res["ok"] is False
    assert reason_res["verdict"] == "INTELLIGENCE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# 2. URL Scheme Allowlist (http/https only)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/x",
        "data:text/plain,hi",
        "javascript:alert(1)",
        "example.com/v1",
    ],
)
def test_disallowed_url_schemes_rejected_in_transport_and_doctor(
    monkeypatch: pytest.MonkeyPatch,
    bad_url: str,
) -> None:
    called = False

    def _forbid_urlopen(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("urlopen must not be called for disallowed URL schemes")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_urlopen)

    with pytest.raises(ValueError, match="http"):
        _default_json_post_transport(bad_url, {"ping": True}, {}, 1.0)
    assert called is False

    cfg = _make_config()
    cfg.providers = {
        "bad_provider": ProviderConfig(
            name="bad_provider",
            kind="http",
            base_url=bad_url,
            local=False,
        )
    }
    report = run_doctor(config=cfg, live=True)
    assert report["providers"]["bad_provider"]["reachable"] is False
    assert called is False


@pytest.mark.parametrize(
    "valid_url",
    [
        "http://127.0.0.1:11434/v1",
        "https://example.com/v1",
    ],
)
def test_valid_http_and_https_urls_pass_scheme_validation(valid_url: str) -> None:
    assert _validate_http_url(valid_url) == valid_url


# ---------------------------------------------------------------------------
# 3. Expanded Secret Detection & Scrubbing (Zero False Positives)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret_key",
    ["sk", "sk_or", "or", "jev", "github_pat", "ghu", "ghs", "ghr", "xoxa", "pem", "bearer"],
)
def test_expanded_secret_patterns_detected_and_scrubbed(secret_key: str) -> None:
    secret = _synth_secrets()[secret_key]
    sample = f"prefix {secret} suffix"
    with pytest.raises(ConfigSecretLeakError):
        validate_no_secret_leaks(sample)
    scrubbed = scrub_secrets(sample)
    assert "[REDACTED]" in scrubbed
    if secret_key == "bearer":
        assert "a1b2c3d4e5f6" not in scrubbed
    else:
        assert secret not in scrubbed


@pytest.mark.parametrize(
    "benign_text",
    [
        "build a task-manager app",
        "ask-for-help",
        "risk-adjusted",
    ],
)
def test_benign_english_has_no_false_positives(benign_text: str) -> None:
    validate_no_secret_leaks(benign_text)
    assert scrub_secrets(benign_text) == benign_text


@pytest.mark.parametrize("status_code", [401, 500])
def test_http_error_body_secrets_scrubbed_in_transport(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    secret = _synth_secrets()["sk"]
    body = f'{{"error":"invalid token {secret}"}}'.encode()

    def _raise_http_error(*args: Any, **kwargs: Any) -> Any:
        raise urllib.error.HTTPError(
            url="https://example.com/v1/chat",
            code=status_code,
            msg="err",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(body),
        )

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http_error)

    with pytest.raises(RuntimeError) as exc_info:
        _default_json_post_transport("https://example.com/v1/chat", {}, {}, 1.0)
    message = str(exc_info.value)
    assert secret not in message
    assert "[REDACTED]" in message


def test_router_scrubs_secrets_in_exception_errors() -> None:
    secret = _synth_secrets()["jev"]
    boom = RuntimeError(f"upstream failed with {secret}")

    router_s1 = CapabilityRouter(config=_make_config(), jev_client=_FakeJevClient(exc=boom))
    s1_res = router_s1.gate_s1(
        step={"id": "s1", "kind": "s1_gate", "params": {"primitive": "noul", "prompt": "p"}},
        context={},
        step_outputs={},
    )
    assert secret not in s1_res["error"]
    assert "[REDACTED]" in s1_res["error"]

    router_s2 = CapabilityRouter(config=_make_config(), openrouter_client=_FakeS2Client(exc=boom))
    s2_res = router_s2.reason_s2(
        step={"id": "s2", "kind": "s2_reason", "params": {"prompt": "p"}},
        context={},
        step_outputs={},
    )
    assert secret not in s2_res["error"]
    assert "[REDACTED]" in s2_res["error"]

    http_res = router_s2.invoke_http(prompt="p")
    assert secret not in http_res["error"]
    assert "[REDACTED]" in http_res["error"]

    reason_res = router_s2.reason(context={}, s0_out={}, s1_out={})
    assert secret not in reason_res["error"]
    assert "[REDACTED]" in reason_res["error"]


# ---------------------------------------------------------------------------
# 4. ProcessInvokeClient Hardening
# ---------------------------------------------------------------------------


def test_process_invoke_strips_secret_env_scrubs_output_and_sets_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = _synth_secrets()
    monkeypatch.setenv("OPENROUTER_API_KEY", secrets["sk_or"])
    monkeypatch.setenv("JEV_API_KEY", secrets["jev"])
    monkeypatch.setenv("GITHUB_TOKEN", secrets["github_pat"])
    monkeypatch.setenv("BENIGN_NAMED_VAR", secrets["ghu"])
    monkeypatch.setattr(sys, "platform", "win32")

    captured: dict[str, Any] = {}

    def _fake_runner(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            returncode=0,
            stdout=f"out {secrets['sk']}",
            stderr=f"err {secrets['bearer']}",
        )

    client = ProcessInvokeClient(argv=["echo", "hi"], runner=_fake_runner)
    result = client.invoke(env={"SAFE_CUSTOM": "1"})

    child_env = captured["kwargs"]["env"]
    assert "OPENROUTER_API_KEY" not in child_env
    assert "JEV_API_KEY" not in child_env
    assert "GITHUB_TOKEN" not in child_env
    assert "BENIGN_NAMED_VAR" not in child_env
    assert child_env.get("SAFE_CUSTOM") == "1"

    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0)

    assert secrets["sk"] not in result["stdout"]
    assert "[REDACTED]" in result["stdout"]
    assert "a1b2c3d4e5f6" not in result["stderr"]
    assert "[REDACTED]" in result["stderr"]


# ---------------------------------------------------------------------------
# 5. Atomic OpenRouterClient Cache Writes & UTF-8 BOM TOML
# ---------------------------------------------------------------------------


def test_openrouter_cache_write_is_atomic_and_cleans_up_on_replace_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    replace_calls: list[tuple[str, Any]] = []
    real_replace = os.replace

    def _tracking_replace(src: Any, dst: Any) -> None:
        replace_calls.append((str(src), dst))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _tracking_replace)

    client = OpenRouterClient(
        cache_dir=str(cache_dir),
        transport=lambda url, payload, headers, timeout: {"choices": [], "usage": {"cost": 0.0}},
    )
    client.chat("test-model", [{"role": "user", "content": "hello"}])

    assert len(replace_calls) == 1
    assert list(cache_dir.glob("*.tmp")) == []
    json_files = list(cache_dir.glob("*.json"))
    assert len(json_files) == 1
    assert json.loads(json_files[0].read_text(encoding="utf-8"))["cost_usd"] == 0.0

    def _failing_replace(src: Any, dst: Any) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _failing_replace)

    with pytest.raises(OSError, match="simulated replace failure"):
        client.chat("test-model", [{"role": "user", "content": "second"}])
    assert list(cache_dir.glob("*.tmp")) == []


def test_load_config_reads_utf8_bom_toml(tmp_path: Path) -> None:
    toml_path = tmp_path / ".smartscript-depot.toml"
    content = b'\xef\xbb\xbf[core]\nescalation_enabled = false\n'
    toml_path.write_bytes(content)

    cfg = load_config(repo_root=tmp_path, global_config_path=tmp_path / "missing.toml")
    assert cfg.core.escalation_enabled is False


# ---------------------------------------------------------------------------
# 6. 6-Key run_doctor() Contract
# ---------------------------------------------------------------------------


def test_run_doctor_preserves_exact_six_key_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_keys = {"ok", "live", "providers", "abilities", "pack_dirs", "warnings"}

    def _fake_urlopen(*args: Any, **kwargs: Any) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(b"{}", status=200)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    cfg = _make_config()
    offline = run_doctor(config=cfg, live=False)
    online = run_doctor(config=cfg, live=True)

    assert set(offline.keys()) == expected_keys
    assert set(online.keys()) == expected_keys
    assert offline["live"] is False
    assert online["live"] is True
