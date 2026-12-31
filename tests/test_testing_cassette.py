"""Tests for smartscript_depot.testing.cassette."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.config.providers import JevS1Client, OpenRouterClient
from smartscript_depot.core.algebra import AlgebraicResult, ExecContext, Invoke
from smartscript_depot.testing.cassette import (
    CassetteAirlockError,
    CassetteEntryV1,
    CassetteHarness,
    CassetteMissError,
    CassetteRecorder,
    CassetteReplayer,
    CassetteStore,
    canonical_request_key,
    scrub_for_cassette,
)

# Obviously synthetic test fixtures assembled dynamically to avoid static scanner false positives
_FAKE_SK = "sk" + "-test-fake-" + ("0" * 20)
_FAKE_GHP = "ghp" + "_testfake" + ("0" * 28)
_FAKE_AIZA = "AIza" + "SyTestFakeKey" + ("0" * 21)
_FAKE_BEARER = "Bearer " + "test-bearer-token-" + ("0" * 12)
_FAKE_PEM = (
    "-----BEGIN " + "RSA PRIVATE KEY-----\n"
    "MIIEFAKEKEYDATA" + ("0" * 22) + "\n"
    "-----END " + "RSA PRIVATE KEY-----"
)
_FAKE_WIN_PATH = "C:" + r"\Users\alice\project\secret.txt"
_FAKE_MAC_PATH = "/" + "Users" + "/alice/project/secret.txt"
_FAKE_LINUX_PATH = "/" + "home" + "/bob/work/secret.txt"


def test_record_scrubs_secrets_and_host_paths_before_disk_write(tmp_path: Path) -> None:
    cassette_path = tmp_path / "scrubbed.jsonl"
    recorder = CassetteRecorder(cassette_path)

    def _live_call() -> dict[str, Any]:
        return {
            "status": "ok",
            "headers": {
                "Authorization": _FAKE_BEARER,
                "x-api-key": _FAKE_SK,
            },
            "tokens": [_FAKE_SK, _FAKE_GHP, _FAKE_AIZA],
            "pem": _FAKE_PEM,
            "paths": [_FAKE_WIN_PATH, _FAKE_MAC_PATH, _FAKE_LINUX_PATH],
            "cost_usd": 0.0012,
        }

    req_payload = {
        "headers": {
            "Authorization": _FAKE_BEARER,
            "X-API-Key": _FAKE_SK,
        },
        "note": f"keys {_FAKE_GHP} and {_FAKE_AIZA} at {_FAKE_WIN_PATH}",
        "paths": [_FAKE_MAC_PATH, _FAKE_LINUX_PATH],
        "pem": _FAKE_PEM,
    }
    recorder.record_call(
        kind="http",
        target="https://example.test/api",
        request_payload=req_payload,
        fn=_live_call,
    )

    raw_bytes = cassette_path.read_bytes()
    raw_text = raw_bytes.decode("utf-8")
    unescaped = raw_text.replace("\\\\", "\\")

    forbidden = [
        _FAKE_SK,
        _FAKE_GHP,
        _FAKE_AIZA,
        "test-bearer-token-000000000000",
        "BEGIN RSA PRIVATE KEY",
        "MIIEFAKEKEYDATA",
        "C:" + r"\Users\alice",
        "/" + "Users" + "/alice",
        "/" + "home" + "/bob",
    ]
    for marker in forbidden:
        assert marker not in raw_text
        assert marker not in unescaped

    # Verify entry loads cleanly through airlock
    store = CassetteStore(cassette_path)
    entries = store.entries()
    assert len(entries) == 1
    assert entries[0].redacted is True
    assert entries[0].request_payload["headers"]["Authorization"] == "[REDACTED_HEADER]"
    assert entries[0].request_payload["headers"]["X-API-Key"] == "[REDACTED_HEADER]"


def test_replay_fast_deterministic_and_canonical_key_normalization(tmp_path: Path) -> None:
    cassette_path = tmp_path / "replay.jsonl"
    recorder = CassetteRecorder(cassette_path)

    payload_a = {"b": 2, "a": {"y": 10, "x": 20}}
    payload_b = {"a": {"x": 20, "y": 10}, "b": 2}
    assert canonical_request_key("http", "svc", payload_a) == canonical_request_key(
        "http", "svc", payload_b
    )

    expected = {"answer": "deterministic-42", "items": [1, 2, 3]}
    recorder.record_call(
        kind="http",
        target="svc",
        request_payload=payload_a,
        fn=lambda: expected,
    )

    replayer = CassetteReplayer(cassette_path, miss_policy="strict")

    # Warm lookup + timed deterministic replay (<1ms)
    first = replayer.replay(kind="http", target="svc", request_payload=payload_b)
    assert first == expected

    start = time.perf_counter()
    for _ in range(50):
        out = replayer.replay(kind="http", target="svc", request_payload=payload_b)
        assert out == expected
    avg_ms = ((time.perf_counter() - start) * 1000.0) / 50.0
    assert avg_ms < 1.0


def test_strict_miss_raises_and_fallback_miss_delegates(tmp_path: Path) -> None:
    cassette_path = tmp_path / "empty.jsonl"

    strict_replayer = CassetteReplayer(cassette_path, miss_policy="strict")
    with pytest.raises(CassetteMissError):
        strict_replayer.replay(
            kind="callable",
            target="missing_fn",
            request_payload={"q": "unrecorded"},
        )

    fallback_replayer = CassetteReplayer(cassette_path, miss_policy="fallback")
    called = {"count": 0}

    def _fallback() -> dict[str, Any]:
        called["count"] += 1
        return {"source": "fallback", "value": 99}

    result = fallback_replayer.replay(
        kind="callable",
        target="missing_fn",
        request_payload={"q": "unrecorded"},
        fallback=_fallback,
    )
    assert result == {"source": "fallback", "value": 99}
    assert called["count"] == 1


@pytest.mark.parametrize(
    "poison_value",
    [
        _FAKE_SK,
        _FAKE_GHP,
        _FAKE_AIZA,
        _FAKE_PEM,
        _FAKE_WIN_PATH,
        _FAKE_MAC_PATH,
        _FAKE_LINUX_PATH,
    ],
)
def test_tampered_cassette_rejected_fail_closed_on_load(
    tmp_path: Path,
    poison_value: str,
) -> None:
    cassette_path = tmp_path / "poisoned.jsonl"
    tampered_entry = CassetteEntryV1(
        key="abc123",
        kind="http",
        target="tampered",
        request_payload={"secret": poison_value},
        response_payload={"ok": True},
        recorded_at_utc="2026-01-01T00:00:00+00:00",
    )
    cassette_path.write_text(
        json.dumps(tampered_entry.to_dict()) + "\n",
        encoding="utf-8",
    )

    store = CassetteStore(cassette_path)
    with pytest.raises(CassetteAirlockError):
        store.entries()

    with pytest.raises(CassetteAirlockError):
        CassetteReplayer(cassette_path)


def test_fail_closed_write_writes_zero_bytes_on_airlock_violation(tmp_path: Path) -> None:
    cassette_path = tmp_path / "never_written.jsonl"
    # Bypass scrubber to prove CassetteStore enforces airlock BEFORE writing any bytes
    recorder = CassetteRecorder(cassette_path, scrubber=lambda v: v)

    with pytest.raises(CassetteAirlockError):
        recorder.record_call(
            kind="http",
            target="leaker",
            request_payload={"token": _FAKE_SK},
            fn=lambda: {"ok": True},
        )

    assert not cassette_path.exists()

    # Also verify Windows backslash path cannot slip past JSON escaping
    with pytest.raises(CassetteAirlockError):
        recorder.record_call(
            kind="http",
            target="path_leaker",
            request_payload={"path": _FAKE_WIN_PATH},
            fn=lambda: {"ok": True},
        )

    assert not cassette_path.exists()


def test_end_to_end_wrap_invoke_jev_and_openrouter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Invoke(kind="local") / Comb in auto -> replay modes
    invoke_cassette = tmp_path / "invoke.jsonl"
    invoke_calls = {"count": 0}

    def _compute(inp: dict[str, Any]) -> dict[str, Any]:
        invoke_calls["count"] += 1
        return {"doubled": inp["n"] * 2}

    comb = Invoke(kind="local", fn=_compute)
    harness_auto = CassetteHarness(invoke_cassette, mode="auto")
    wrapped_comb = harness_auto.wrap_invoke(comb, target="local:double")

    ctx = ExecContext()
    res1 = wrapped_comb({"n": 21}, ctx)
    assert isinstance(res1, AlgebraicResult)
    assert res1.ok is True
    assert res1.value == {"doubled": 42}
    assert invoke_calls["count"] == 1

    # Second call hits cassette without invoking live fn
    res2 = wrapped_comb({"n": 21}, ctx)
    assert isinstance(res2, AlgebraicResult)
    assert res2.value == {"doubled": 42}
    assert invoke_calls["count"] == 1

    # Fresh replay-only harness also reproduces AlgebraicResult with zero live calls
    harness_replay = CassetteHarness(invoke_cassette, mode="replay", miss_policy="strict")
    replayed_comb = harness_replay.wrap_invoke(comb, target="local:double")
    res3 = replayed_comb({"n": 21}, ctx)
    assert isinstance(res3, AlgebraicResult)
    assert res3.value == {"doubled": 42}
    assert invoke_calls["count"] == 1

    # 2. JevS1Client with fake transport (zero network calls)
    monkeypatch.setenv("JEV_API_KEY", _FAKE_SK)
    jev_cassette = tmp_path / "jev.jsonl"
    jev_transport_calls = {"count": 0}

    def _fake_jev_transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        jev_transport_calls["count"] += 1
        return {
            "jev_call_id": "jev-test-001",
            "answers": {"q0": {"choice": "yes", "confidence": 0.94}},
        }

    jev_client = JevS1Client(transport=_fake_jev_transport)
    jev_harness = CassetteHarness(jev_cassette, mode="auto")
    wrapped_jev = jev_harness.wrap_jev_client(jev_client)

    jev_out1 = wrapped_jev.evaluate("choice", "Is it safe?", options=["yes", "no"])
    assert jev_out1["status"] == "ok"
    assert jev_out1["decision"] == "yes"
    assert jev_transport_calls["count"] == 1

    jev_out2 = wrapped_jev.evaluate("choice", "Is it safe?", options=["yes", "no"])
    assert jev_out2 == jev_out1
    assert jev_transport_calls["count"] == 1

    # 3. OpenRouterClient with fake transport (zero network calls)
    monkeypatch.setenv("OPENROUTER_API_KEY", _FAKE_SK)
    or_cassette = tmp_path / "openrouter.jsonl"
    or_transport_calls = {"count": 0}

    def _fake_or_transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        or_transport_calls["count"] += 1
        return {
            "id": "chatcmpl-test-001",
            "choices": [{"message": {"role": "assistant", "content": "hello"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.0001},
        }

    or_client = OpenRouterClient(
        cache_dir=str(tmp_path / "or_cache"),
        transport=_fake_or_transport,
    )
    or_harness = CassetteHarness(or_cassette, mode="record")
    wrapped_or_rec = or_harness.wrap_openrouter_client(or_client)

    or_out1 = wrapped_or_rec.chat(
        "deepseek/deepseek-v4.1-flash-1214",
        [{"role": "user", "content": "hi"}],
        use_cache=False,
    )
    assert or_out1["choices"][0]["message"]["content"] == "hello"
    assert or_transport_calls["count"] == 1

    or_replay_harness = CassetteHarness(or_cassette, mode="replay", miss_policy="strict")
    wrapped_or_rep = or_replay_harness.wrap_openrouter_client(or_client)
    or_out2 = wrapped_or_rep.chat(
        "deepseek/deepseek-v4.1-flash-1214",
        [{"role": "user", "content": "hi"}],
        use_cache=False,
    )
    assert or_out2 == or_out1
    assert or_transport_calls["count"] == 1

    # Ensure scrub_for_cassette handles extra_patterns too
    scrubbed = scrub_for_cassette(
        {"note": "CUSTOM_SECRET_999"},
        extra_patterns=[r"CUSTOM_SECRET_\d+"],
    )
    assert scrubbed == {"note": "[REDACTED_CUSTOM]"}
