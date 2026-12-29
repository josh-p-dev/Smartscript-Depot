"""Behavioral tests for ``smartscript_depot.runtime_async`` (v0.3.0 async streaming)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from email.utils import formatdate
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.algebra import AlgebraicResult, Comb
from smartscript_depot.runtime_async import (
    AdaptiveBackpressureGovernor,
    AsyncComb,
    AsyncExecContext,
    AsyncExecutionTelemetry,
    AsyncFanOut,
    AsyncGate,
    AsyncPipe,
    AsyncRace,
    AsyncSpeculate,
    PressureSnapshot,
    RateLimitError,
    StreamChannel,
    SystemPressureProbe,
    lift_sync_comb,
    parse_retry_after,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_ctx(
    *,
    governor: AdaptiveBackpressureGovernor | None = None,
    telemetry: AsyncExecutionTelemetry | None = None,
    channel: StreamChannel | None = None,
) -> AsyncExecContext:
    gov = governor or AdaptiveBackpressureGovernor()
    tel = telemetry or AsyncExecutionTelemetry()
    ch = channel or StreamChannel(telemetry=tel)
    return AsyncExecContext(exec_ctx=None, governor=gov, telemetry=tel, channel=ch)


def test_parse_retry_after_delta_and_http_date() -> None:
    assert parse_retry_after(None) == 0.0
    assert parse_retry_after("") == 0.0
    assert parse_retry_after(0) == 0.0
    assert parse_retry_after(-5) == 0.0
    assert parse_retry_after(3) == 3.0
    assert parse_retry_after(2.5) == pytest.approx(2.5)
    assert parse_retry_after(" 4.25 ") == pytest.approx(4.25)

    now = 1_700_000_000.0
    future_hdr = formatdate(now + 12.0, usegmt=True)
    parsed_future = parse_retry_after(future_hdr, now=now)
    assert 10.0 <= parsed_future <= 13.0

    past_hdr = formatdate(now - 30.0, usegmt=True)
    assert parse_retry_after(past_hdr, now=now) == 0.0


def test_governor_429_retry_after_backoff_and_aimd_recovery() -> None:
    events: list[Any] = []
    gov = AdaptiveBackpressureGovernor(
        backoff_factor=0.5,
        additive_increase=1.0,
        min_limit=1,
        on_adjust=events.append,
    )

    # Seed an initial finite target by recording a couple of successes, or
    # directly observe 429 clamping from high inflight / current target.
    gov.on_rate_limit(retry_after="0.05")
    limit_after_429 = gov.target_limit
    assert limit_after_429 is not None
    assert limit_after_429 >= 1
    assert gov.cooldown_until_monotonic > time.monotonic() - 1.0
    assert any("429" in str(e.reason) or "rate" in str(e.reason) for e in gov.history)

    # Repeated successes allow AIMD additive recovery once cooldown elapses.
    time.sleep(0.06)
    for _ in range(10):
        gov.on_success(5.0)
    recovered = gov.target_limit
    assert recovered is None or recovered >= limit_after_429


def test_governor_simulated_memory_pressure_throttles_admission() -> None:
    high_pressure = PressureSnapshot(
        memory_used_ratio=0.95,
        memory_available_bytes=256 * 1024 * 1024,
        memory_total_bytes=8 * 1024 * 1024 * 1024,
        cpu_load_ratio=0.2,
        cpu_count=8,
        platform="test",
        ts_monotonic_ms=100.0,
        source="simulated",
    )
    probe = SystemPressureProbe(sample_fn=lambda: high_pressure)
    gov = AdaptiveBackpressureGovernor(
        probe=probe,
        memory_high_water=0.85,
        cpu_high_water=0.90,
        min_limit=1,
        probe_interval_ms=0.0,
    )

    gov.on_pressure(probe.sample())
    assert gov.target_limit is not None
    assert gov.effective_limit <= gov.target_limit
    assert any(adj.reason for adj in gov.history)


def test_governor_latency_gradient_backpressure() -> None:
    gov = AdaptiveBackpressureGovernor(
        gradient_threshold=0.7,
        backoff_factor=0.5,
        min_limit=1,
    )

    # Establish fast baseline RTT.
    for _ in range(5):
        gov.on_success(5.0)
    baseline_limit = gov.target_limit

    # Inject a severe latency spike to trigger gradient backoff.
    for _ in range(10):
        gov.on_success(250.0)

    assert gov.rtt_short_ms >= gov.rtt_no_load_ms
    if baseline_limit is not None and gov.target_limit is not None:
        assert gov.target_limit <= baseline_limit


def test_async_race_quorum_and_immediate_cooperative_cancellation() -> None:
    async def _run() -> None:
        cancelled_flags: dict[str, bool] = {"slow_a": False, "slow_b": False}

        async def fast(inp: Any, ctx: AsyncExecContext) -> str:
            await asyncio.sleep(0.01)
            return f"fast:{inp}"

        async def slow(name: str) -> Any:
            async def _inner(inp: Any, ctx: AsyncExecContext) -> str:
                try:
                    await asyncio.sleep(5.0)
                    return f"{name}:{inp}"
                except asyncio.CancelledError:
                    cancelled_flags[name] = True
                    raise

            return _inner

        race = AsyncRace(
            [
                AsyncComb(fast, node_id="fast"),
                AsyncComb(await slow("slow_a"), node_id="slow_a"),
                AsyncComb(await slow("slow_b"), node_id="slow_b"),
            ],
            quorum=1,
            cancel_losers=True,
            timeout_s=2.0,
            node_id="race_test",
        )

        ctx = _make_ctx()
        t0 = time.monotonic()
        result = await race.arun("ping", ctx)
        elapsed = time.monotonic() - t0

        assert result.ok is True
        assert result.value == "fast:ping"
        assert elapsed < 1.0
        assert cancelled_flags["slow_a"] is True
        assert cancelled_flags["slow_b"] is True

    asyncio.run(_run())


def test_async_speculate_fast_win_cancels_deep_and_low_conf_falls_back() -> None:
    async def _run() -> None:
        deep_cancelled = False

        async def fast_high_conf(inp: Any, ctx: AsyncExecContext) -> dict[str, Any]:
            await asyncio.sleep(0.01)
            return {"answer": f"fast:{inp}", "confidence": 0.95}

        async def slow_deep(inp: Any, ctx: AsyncExecContext) -> dict[str, Any]:
            nonlocal deep_cancelled
            try:
                await asyncio.sleep(5.0)
                return {"answer": f"deep:{inp}", "confidence": 0.99}
            except asyncio.CancelledError:
                deep_cancelled = True
                raise

        spec_fast = AsyncSpeculate(
            AsyncComb(fast_high_conf, node_id="fast_hi"),
            AsyncComb(slow_deep, node_id="deep_slow"),
            confidence_threshold=0.85,
            confidence_fn=lambda r: float(r.value["confidence"]),
            parallel_launch=True,
            timeout_s=2.0,
        )
        res_fast = await spec_fast.arun("q1", _make_ctx())
        assert res_fast.ok is True
        assert res_fast.value["answer"] == "fast:q1"
        assert deep_cancelled is True

        async def fast_low_conf(inp: Any, ctx: AsyncExecContext) -> dict[str, Any]:
            await asyncio.sleep(0.01)
            return {"answer": f"fast:{inp}", "confidence": 0.30}

        async def quick_deep(inp: Any, ctx: AsyncExecContext) -> dict[str, Any]:
            await asyncio.sleep(0.03)
            return {"answer": f"deep:{inp}", "confidence": 0.99}

        spec_fallback = AsyncSpeculate(
            AsyncComb(fast_low_conf, node_id="fast_lo"),
            AsyncComb(quick_deep, node_id="deep_ok"),
            confidence_threshold=0.85,
            confidence_fn=lambda r: float(r.value["confidence"]),
            parallel_launch=True,
            timeout_s=2.0,
        )
        res_deep = await spec_fallback.arun("q2", _make_ctx())
        assert res_deep.ok is True
        assert res_deep.value["answer"] == "deep:q2"

    asyncio.run(_run())


def test_async_gate_three_outcomes() -> None:
    async def _run() -> None:
        async def act_branch(inp: Any, ctx: AsyncExecContext) -> str:
            return f"acted:{inp}"

        async def esc_branch(inp: Any, ctx: AsyncExecContext) -> str:
            return f"escalated:{inp}"

        async def hold_branch(inp: Any, ctx: AsyncExecContext) -> str:
            return f"held:{inp}"

        gate = AsyncGate(
            lambda inp, ctx: inp["decision"],
            on_act=AsyncComb(act_branch, node_id="act"),
            on_escalate=AsyncComb(esc_branch, node_id="esc"),
            on_hold=AsyncComb(hold_branch, node_id="hold"),
            node_id="gate_test",
        )

        ctx = _make_ctx()
        r_act = await gate.arun({"decision": "act"}, ctx)
        assert r_act.ok is True and r_act.value == "acted:{'decision': 'act'}"
        r_esc = await gate.arun({"decision": "escalate"}, ctx)
        assert r_esc.ok is True and r_esc.value == "escalated:{'decision': 'escalate'}"
        r_hold = await gate.arun({"decision": "hold"}, ctx)
        assert r_hold.ok is True and r_hold.value == "held:{'decision': 'hold'}"

    asyncio.run(_run())


def test_async_fanout_550_concurrent_tasks_ordered_and_receipt_verified() -> None:
    async def _run() -> None:
        n = 550

        async def worker(item: int, ctx: AsyncExecContext) -> int:
            # Vary sleep slightly to prove output preserves input order.
            await asyncio.sleep(0.001 * (item % 5))
            return item * 2

        tel = AsyncExecutionTelemetry(run_id="fanout-550")
        gov = AdaptiveBackpressureGovernor()
        ctx = _make_ctx(governor=gov, telemetry=tel)

        fanout = AsyncFanOut.over(
            AsyncComb(worker, node_id="double"),
            governor=gov,
            node_id="fanout_550",
        )
        results = await fanout.arun(list(range(n)), ctx)
        assert results.ok is True
        assert results.value == [i * 2 for i in range(n)]

        receipt = tel.finalize(ok=True, verdict="ALIGNED")
        assert receipt.schema_version == "streaming_run_receipt.v1"
        assert receipt.ok is True
        assert receipt.verify_digest() is True
        assert receipt.inflight_high_water >= 1

    asyncio.run(_run())


def test_lift_sync_comb_and_operator_composition() -> None:
    async def _run() -> None:
        sync_add = Comb(lambda x, _ctx: AlgebraicResult(value=x + 1), op="add_one")
        sync_dbl = Comb(lambda x, _ctx: AlgebraicResult(value=x * 2), op="double")

        c_add = lift_sync_comb(sync_add, run_in_thread=False, node_id="add_one")
        c_dbl = lift_sync_comb(sync_dbl, run_in_thread=True, node_id="double")

        pipe = AsyncPipe(c_add, c_dbl, node_id="pipe_sync")
        r_pipe = await pipe.arun(4, _make_ctx())
        assert r_pipe.ok is True and r_pipe.value == 10

        composed = c_add >> c_dbl
        r_comp = await composed.arun(4, _make_ctx())
        assert r_comp.ok is True and r_comp.value == 10

        parallel = c_add | c_dbl
        r_par = await parallel.arun(4, _make_ctx())
        assert r_par.ok is True and r_par.value == (5, 8)

    asyncio.run(_run())


def test_zero_invented_caps_and_hygiene_audit() -> None:
    forbidden_tokens = [
        "HARD_" + "CAP",
        "MAX_" + "WORKERS",
        "MAX_" + "TABS",
        "clamp_" + "concurrency",
    ]
    pattern = re.compile("|".join(re.escape(tok) for tok in forbidden_tokens))

    runtime_dir = REPO_ROOT / "src" / "smartscript_depot" / "runtime_async"
    if not runtime_dir.exists():
        pytest.skip("runtime_async package not yet present")

    offenders: list[str] = []
    for py_file in sorted(runtime_dir.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        if pattern.search(text):
            offenders.append(str(py_file.relative_to(REPO_ROOT)))
    assert offenders == [], f"Found forbidden cap tokens in: {offenders}"

    # Verify RateLimitError carries structured metadata.
    err = RateLimitError("too many requests", status_code=429, retry_after="2")
    assert err.status_code == 429


def test_streaming_fanout_pack_manifest_valid() -> None:
    manifest_path = (
        REPO_ROOT / "src" / "smartscript_depot" / "packs" / "frontier" / "streaming-fanout.smartscript.json"
    )
    assert manifest_path.exists(), f"Missing pack manifest: {manifest_path}"

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert data.get("id") == "frontier/streaming-fanout"
    assert data.get("schema_version") == "smartscript.v2.1"
    assert data.get("expr", {}).get("op") == "async_pipe"
