"""Hardening regression tests for meta `/do` stack, StageController, BOM/subprocess, and runtime_async."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import canonical_json_str
from smartscript_depot.meta import do_router as do_router_mod
from smartscript_depot.meta._do_stack import (
    DO_STACK_COMPAT_ENV_VAR,
    DO_STACK_PRIMARY_ENV_VAR,
    child_env_with_do_stack,
    current_do_stack,
    do_frame_scope,
)
from smartscript_depot.meta.composer import SmartScriptComposer
from smartscript_depot.meta.do_router import (
    MAX_DO_DEPTH,
    DoCycleError,
    DoDepthError,
    DoRouter,
)
from smartscript_depot.meta.stage_controller import (
    DEFAULT_DO_PIN_FILENAME,
    DEFAULT_STAGE_STATE_FILENAME,
    ActiveDoPinStore,
    StageController,
    StagePromotionError,
    StageTelemetry,
)
from smartscript_depot.meta.verify_slice import (
    _windows_silent_subprocess_kwargs,
    verify_slice,
)
from smartscript_depot.runtime_async.combinators import AsyncComb, AsyncRace
from smartscript_depot.runtime_async.governor import (
    AdaptiveBackpressureGovernor,
    PressureSnapshot,
    SystemPressureProbe,
)
from smartscript_depot.runtime_async.streaming import AsyncExecContext
from smartscript_depot.runtime_async.telemetry import (
    AsyncExecutionTelemetry,
    StreamingRunReceiptV1,
)

# ---------------------------------------------------------------------------
# 1. Concurrent DoRouter.dispatch() threads
# ---------------------------------------------------------------------------


def test_concurrent_do_router_dispatch_no_false_cycle_and_env_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(DO_STACK_PRIMARY_ENV_VAR, raising=False)
    monkeypatch.delenv(DO_STACK_COMPAT_ENV_VAR, raising=False)
    env_before = dict(os.environ)

    num_threads = 8
    barrier = threading.Barrier(num_threads)
    router = DoRouter()

    def _overlapping_leaf() -> dict[str, Any]:
        barrier.wait(timeout=5.0)
        return {"stack_len": len(current_do_stack())}

    router.register_cell("concurrent_leaf", _overlapping_leaf, read_only=True)

    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _worker() -> None:
        try:
            receipt = router.dispatch("concurrent_leaf", read_only_leaf=True)
            with lock:
                results.append(receipt)
        except BaseException as exc:  # noqa: BLE001
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert not errors, f"unexpected concurrent errors: {errors}"
    assert len(results) == num_threads
    for receipt in results:
        assert receipt["status"] == "ok"
        assert receipt["outputs"]["cell_result"]["stack_len"] == 1

    assert DO_STACK_PRIMARY_ENV_VAR not in os.environ
    assert DO_STACK_COMPAT_ENV_VAR not in os.environ
    assert dict(os.environ) == env_before


# ---------------------------------------------------------------------------
# 2. Meta stack semantics (_do_stack.py & do_router.py)
# ---------------------------------------------------------------------------


def test_meta_stack_genuine_nested_cycle() -> None:
    router = DoRouter()

    def _self_calling() -> dict[str, Any]:
        return router.dispatch("self_loop", read_only_leaf=True)

    router.register_cell("self_loop", _self_calling, read_only=True)

    with pytest.raises(DoCycleError, match="DO_CYCLE_DETECTED"):
        router.dispatch("self_loop", read_only_leaf=True)

    assert current_do_stack() == ()


def test_meta_stack_depth_limit() -> None:
    router = DoRouter()

    for idx in range(MAX_DO_DEPTH + 1):
        next_name = f"depth_{idx + 1}"

        def _make_step(target: str) -> Any:
            def _step() -> dict[str, Any]:
                return router.dispatch(target, read_only_leaf=True)

            return _step

        router.register_cell(f"depth_{idx}", _make_step(next_name), read_only=True)

    with pytest.raises(DoDepthError, match="DO_DEPTH_EXCEEDED"):
        router.dispatch("depth_0", read_only_leaf=True)

    assert current_do_stack() == ()


def test_meta_stack_cross_router_recursion_in_same_context() -> None:
    router_a = DoRouter()
    router_b = DoRouter()

    def _call_b() -> dict[str, Any]:
        return router_b.dispatch("shared_verb", read_only_leaf=True)

    router_a.register_cell("shared_verb", _call_b, read_only=True)
    router_b.register_cell("shared_verb", lambda: {"ok": True}, read_only=True)

    with pytest.raises(DoCycleError, match="DO_CYCLE_DETECTED"):
        router_a.dispatch("shared_verb", read_only_leaf=True)

    assert current_do_stack() == ()


def test_meta_stack_env_seeded_ancestry_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seeded_frame = "seeded_verb:0123456789abcdef"
    monkeypatch.setenv(DO_STACK_PRIMARY_ENV_VAR, seeded_frame)
    monkeypatch.delenv(DO_STACK_COMPAT_ENV_VAR, raising=False)

    assert current_do_stack() == (seeded_frame,)

    with do_frame_scope(
        "child_verb",
        "fedcba9876543210",
        max_depth=MAX_DO_DEPTH,
        cycle_exc_cls=DoCycleError,
        depth_exc_cls=DoDepthError,
    ) as stack:
        assert stack == [seeded_frame, "child_verb:fedcba9876543210"]
        assert os.environ[DO_STACK_PRIMARY_ENV_VAR] == seeded_frame

    assert current_do_stack() == (seeded_frame,)

    with (
        pytest.raises(DoCycleError, match="DO_CYCLE_DETECTED"),
        do_frame_scope(
            "seeded_verb",
            "0123456789abcdef",
            max_depth=MAX_DO_DEPTH,
            cycle_exc_cls=DoCycleError,
            depth_exc_cls=DoDepthError,
        ),
    ):
        pass


def test_meta_stack_exception_unwinding() -> None:
    assert current_do_stack() == ()
    with (
        pytest.raises(RuntimeError, match="boom"),
        do_frame_scope(
            "outer_verb",
            "1111222233334444",
            max_depth=MAX_DO_DEPTH,
            cycle_exc_cls=DoCycleError,
            depth_exc_cls=DoDepthError,
        ),
    ):
        assert current_do_stack() == ("outer_verb:1111222233334444",)
        raise RuntimeError("boom")
    assert current_do_stack() == ()


def test_child_env_with_do_stack_real_subprocess_propagation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(DO_STACK_PRIMARY_ENV_VAR, raising=False)
    monkeypatch.delenv(DO_STACK_COMPAT_ENV_VAR, raising=False)

    with do_frame_scope(
        "parent_verb",
        "deadbeef00112233",
        max_depth=MAX_DO_DEPTH,
        cycle_exc_cls=DoCycleError,
        depth_exc_cls=DoDepthError,
    ):
        child_env = child_env_with_do_stack()
        assert DO_STACK_PRIMARY_ENV_VAR not in os.environ
        assert DO_STACK_COMPAT_ENV_VAR not in os.environ

        src_root = str(Path(do_router_mod.__file__).resolve().parents[2])
        existing_py = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = (
            f"{src_root}{os.pathsep}{existing_py}" if existing_py else src_root
        )

        code = (
            "import json, os, sys; "
            f"sys.path.insert(0, {src_root!r}); "
            "from smartscript_depot.meta._do_stack import current_do_stack; "
            "print(json.dumps({"
            "'primary': os.environ.get('SMARTSCRIPT_DO_STACK'), "
            "'compat': os.environ.get('FRACTALPUS_DO_STACK'), "
            "'stack': list(current_do_stack())"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-S", "-c", code],
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=15.0,
            **_windows_silent_subprocess_kwargs(),
        )
        payload = json.loads(proc.stdout.strip())
        assert payload["primary"] == "parent_verb:deadbeef00112233"
        assert payload["compat"] == "parent_verb:deadbeef00112233"
        assert payload["stack"] == ["parent_verb:deadbeef00112233"]

    assert DO_STACK_PRIMARY_ENV_VAR not in os.environ
    assert DO_STACK_COMPAT_ENV_VAR not in os.environ


# ---------------------------------------------------------------------------
# 3. Concurrent StageController transitions
# ---------------------------------------------------------------------------


def test_concurrent_stage_controller_transitions(tmp_path: Path) -> None:
    controller = StageController(state_dir=tmp_path, initial_stage=0, window_size=64)
    telemetry_ok = StageTelemetry(
        do_coverage=0.99,
        do_success_rate=0.99,
        p95_spawn_ms=100.0,
        escape_rate_24h=0.0,
        failure_rate_24h=0.0,
        p0_rollbacks=0,
        router_loc=200,
        n_minus_1_verified=True,
        s0_fast_path_green=True,
        precision_leaf_intact=True,
    )

    num_threads = 6
    barrier = threading.Barrier(num_threads)
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=5.0)
            for step in range(15):
                _ = controller.stage
                controller.record_execution(
                    succeeded=(step % 4 != 0),
                    escaped=(step % 7 == 0),
                    error_signature=f"err_{tid}" if step % 4 == 0 else None,
                )
                lease = controller.mint_escape_lease("read_only", f"race_{tid}_{step}")
                controller.consume_escape_lease(lease.lease_id)
                for target in (1, 2, 3):
                    try:
                        controller.promote(target, telemetry_ok)
                    except StagePromotionError:
                        pass
                if step % 5 == 0:
                    controller.demote(reason=f"demote_{tid}_{step}")
                assert controller.stage in (0, 1, 2, 3)
        except BaseException as exc:  # noqa: BLE001
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert not errors, f"StageController thread errors: {errors}"
    assert controller.stage in (0, 1, 2, 3)
    state_file = tmp_path / DEFAULT_STAGE_STATE_FILENAME
    assert state_file.is_file()
    persisted = json.loads(state_file.read_text(encoding="utf-8-sig"))
    assert persisted["stage"] == controller.stage


# ---------------------------------------------------------------------------
# 4. Windows silent subprocess & BOM tolerance
# ---------------------------------------------------------------------------


def test_windows_silent_subprocess_kwargs(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform == "win32":
        kwargs = _windows_silent_subprocess_kwargs()
        assert kwargs.get("creationflags") == getattr(subprocess, "CREATE_NO_WINDOW", 0)
        startupinfo = kwargs.get("startupinfo")
        assert startupinfo is not None
        assert startupinfo.dwFlags & getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
        assert startupinfo.wShowWindow == getattr(subprocess, "SW_HIDE", 0)

    monkeypatch.setattr(sys, "platform", "linux")
    assert _windows_silent_subprocess_kwargs() == {}


def test_verify_slice_utf8_non_ascii_subprocess_output(tmp_path: Path) -> None:
    test_file = tmp_path / "test_unicode_sample.py"
    test_file.write_text(
        'def test_unicode_print() -> None:\n    print("caf\\u00e9 \\u65e5\\u672c\\u8a9e")\n    assert True\n',
        encoding="utf-8",
    )
    receipt = verify_slice(
        [test_file],
        repo_root=tmp_path,
        checks=("syntax",),
        run_commands=True,
    )
    assert receipt["status"] == "ok"
    cmd_receipts = receipt["outputs"]["command_receipts"]
    assert len(cmd_receipts) == 1
    assert cmd_receipts[0]["passed"] is True
    assert cmd_receipts[0]["exit_code"] == 0


def test_utf8_bom_tolerance_across_meta_modules(tmp_path: Path) -> None:
    # 1) composer.py
    composer_dir = tmp_path / "composer"
    composer_dir.mkdir()
    reg_payload = {
        "ss-bom123456789": {
            "script_id": "ss-bom123456789",
            "intent": "bom intent",
            "tier": "ephemeral",
            "usage_count": 1,
            "success_count": 1,
            "created_utc": "2026-01-01T00:00:00+00:00",
            "expiry_utc": "2026-01-08T00:00:00+00:00",
            "manifest": {},
            "parameters": {},
            "sha256": "abc123",
        }
    }
    (composer_dir / "composer_registry.json").write_text(
        json.dumps(reg_payload),
        encoding="utf-8-sig",
    )
    composer = SmartScriptComposer(store_dir=composer_dir)
    rec = composer.record_usage("ss-bom123456789", succeeded=True)
    assert rec.usage_count == 2

    # 2) stage_controller.py (StageController + ActiveDoPinStore)
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    (stage_dir / DEFAULT_STAGE_STATE_FILENAME).write_text(
        json.dumps({"stage": 2, "capability_gaps_logged": 3}),
        encoding="utf-8-sig",
    )
    ctrl = StageController(state_dir=stage_dir)
    assert ctrl.stage == 2
    assert ctrl.capability_gaps_logged == 3

    (stage_dir / DEFAULT_DO_PIN_FILENAME).write_text(
        json.dumps(
            {
                "active_sha256": "aaa",
                "previous_sha256": "bbb",
                "consecutive_crashes": 0,
                "circuit_open": False,
            }
        ),
        encoding="utf-8-sig",
    )
    pin_store = ActiveDoPinStore(stage_dir)
    loaded_pin = pin_store.load_pin()
    assert loaded_pin["active_sha256"] == "aaa"

    # 3) verify_slice.py
    bom_json = tmp_path / "bom_sample.json"
    bom_json.write_text(json.dumps({"hello": "world"}), encoding="utf-8-sig")
    receipt = verify_slice([bom_json], repo_root=tmp_path, checks=("syntax",))
    assert receipt["status"] == "ok"
    assert receipt["outputs"]["file_results"][0]["checks"]["syntax"]["passed"] is True


# ---------------------------------------------------------------------------
# 5. Async governor.py hardening
# ---------------------------------------------------------------------------


def _make_pressure_snapshot(
    *,
    ts_ms: float,
    mem_ratio: float = 0.2,
    cpu_ratio: float = 0.2,
    cpu_supported: bool = True,
) -> PressureSnapshot:
    return PressureSnapshot(
        memory_used_ratio=mem_ratio,
        memory_available_bytes=1024,
        memory_total_bytes=4096,
        cpu_load_ratio=cpu_ratio,
        cpu_count=4,
        platform="test",
        ts_monotonic_ms=ts_ms,
        source="test_probe",
        cpu_load_supported=cpu_supported,
    )


def test_governor_16_waiters_single_pressure_epoch_single_backoff() -> None:
    async def _run() -> None:
        epoch_snap = _make_pressure_snapshot(ts_ms=1000.0, mem_ratio=0.95)
        probe = SystemPressureProbe(sample_fn=lambda: epoch_snap)
        gov = AdaptiveBackpressureGovernor(
            probe=probe,
            memory_high_water=0.85,
            backoff_factor=0.5,
            min_limit=1,
        )
        # Seed a baseline target_limit so we can observe exact single halving.
        gov._target_limit = 16.0

        async def _waiter(idx: int) -> None:
            async with gov.acquire(f"w-{idx}"):
                await asyncio.sleep(0.005)

        await asyncio.gather(*(_waiter(i) for i in range(16)))
        mem_adjustments = [a for a in gov.history if a.reason == "memory_pressure"]
        assert len(mem_adjustments) == 1
        assert mem_adjustments[0].old_limit == 16.0
        assert mem_adjustments[0].new_limit == 8.0

    asyncio.run(_run())


def test_governor_two_distinct_epochs_recovery_and_retry_after() -> None:
    current_snap = _make_pressure_snapshot(ts_ms=1000.0, mem_ratio=0.95)
    probe = SystemPressureProbe(sample_fn=lambda: current_snap)
    gov = AdaptiveBackpressureGovernor(
        probe=probe,
        memory_high_water=0.85,
        backoff_factor=0.5,
        additive_increase=1.0,
        min_limit=1,
    )
    gov._target_limit = 16.0

    # Epoch 1 -> 1 adjustment (16 -> 8); repeated same epoch -> None
    adj1 = gov.on_pressure(current_snap)
    assert adj1 is not None and adj1.new_limit == 8.0
    assert gov.on_pressure(current_snap) is None

    # Epoch 2 -> 1 adjustment (8 -> 4)
    current_snap = _make_pressure_snapshot(ts_ms=2000.0, mem_ratio=0.95)
    adj2 = gov.on_pressure(current_snap)
    assert adj2 is not None and adj2.new_limit == 4.0

    # Pressure clears -> AIMD recovery increases target_limit
    current_snap = _make_pressure_snapshot(ts_ms=3000.0, mem_ratio=0.30)
    rec_adj = gov.on_success(10.0)
    assert rec_adj is not None
    assert rec_adj.reason == "aimd_recovery"
    assert rec_adj.new_limit == 5.0

    # Independent Retry-After handling
    before_mono = time.monotonic()
    rl_adj = gov.on_rate_limit("0.05")
    assert rl_adj.reason == "http_429"
    assert rl_adj.retry_after_s == pytest.approx(0.05)
    assert gov.cooldown_until_monotonic >= before_mono + 0.04


def test_governor_schedule_notify_waiters_strong_ref_tracking() -> None:
    async def _run() -> None:
        gov = AdaptiveBackpressureGovernor()
        _ = gov._get_condition()
        assert len(gov._bg_tasks) == 0
        gov._schedule_notify_waiters()
        assert len(gov._bg_tasks) == 1
        task = next(iter(gov._bg_tasks))
        await task
        await asyncio.sleep(0)
        assert len(gov._bg_tasks) == 0

    asyncio.run(_run())


def test_governor_honest_cpu_load_supported_flag() -> None:
    live_snap = SystemPressureProbe().sample()
    snap_dict = live_snap.to_dict()
    assert "cpu_load_supported" in snap_dict
    if sys.platform == "win32":
        assert live_snap.cpu_load_supported is False
        assert snap_dict["cpu_load_supported"] is False

    gov = AdaptiveBackpressureGovernor(cpu_high_water=0.90)
    gov._target_limit = 8.0

    unsupported_high_cpu = _make_pressure_snapshot(
        ts_ms=100.0,
        mem_ratio=0.2,
        cpu_ratio=0.99,
        cpu_supported=False,
    )
    assert gov.on_pressure(unsupported_high_cpu) is None
    assert gov.target_limit == 8.0

    supported_high_cpu = _make_pressure_snapshot(
        ts_ms=200.0,
        mem_ratio=0.2,
        cpu_ratio=0.99,
        cpu_supported=True,
    )
    adj = gov.on_pressure(supported_high_cpu)
    assert adj is not None
    assert adj.reason == "cpu_pressure"
    assert adj.new_limit == 4.0


# ---------------------------------------------------------------------------
# 6. Async telemetry.py & combinators.py hardening
# ---------------------------------------------------------------------------


def test_streaming_run_receipt_non_ascii_digest_parity() -> None:
    receipt = StreamingRunReceiptV1(
        run_id="run-café-日本語",
        ok=True,
        verdict="ALIGNED",
        total_events=2,
        total_nodes=1,
        completed_nodes=1,
        failed_nodes=0,
        cancelled_tasks=0,
        cancellation_saved_ms=0.0,
        inflight_high_water=1,
        total_latency_ms=1.5,
        first_event_latency_ms=0.5,
        total_cost_usd=0.0,
        node_stats={"nœud_α": {"count": 1, "label": "日本語"}},
        backpressure_history=[],
    )
    assert receipt.verify_digest() is True
    payload = {k: v for k, v in receipt.to_dict().items() if k != "sha256_digest"}
    expected = hashlib.sha256(canonical_json_str(payload).encode("utf-8")).hexdigest()
    assert receipt.sha256_digest == expected


def test_single_invocation_high_water_is_one() -> None:
    async def _run() -> None:
        ctx = AsyncExecContext()
        comb = AsyncComb(lambda x: x + 1, op="inc", node_id="inc")
        res = await comb.arun(41, ctx)
        assert res.ok is True
        assert res.value == 42
        assert ctx.telemetry.inflight_high_water == 1
        assert ctx.telemetry.inflight == 0

    asyncio.run(_run())


def test_async_race_cancelling_unstarted_loser_preserves_survivor_inflight() -> None:
    # Direct telemetry unit check: unstarted loser cancellation does not decrement survivor
    tel = AsyncExecutionTelemetry()
    tel.record_node_start("survivor")
    assert tel.inflight == 1
    tel.record_cancellation("unstarted_loser", saved_ms=10.0)
    assert tel.inflight == 1
    tel.record_node_done("survivor", 5.0, ok=True)
    assert tel.inflight == 0

    # End-to-end AsyncRace check with an active survivor in the same telemetry context
    async def _run() -> None:
        ctx = AsyncExecContext()
        ctx.telemetry.record_node_start("external_survivor")
        assert ctx.telemetry.inflight == 1

        async def _fast(x: int) -> int:
            return x * 2

        async def _slow(x: int) -> int:
            await asyncio.sleep(5.0)
            return x * 3

        race = AsyncRace(
            {"fast": AsyncComb(_fast, node_id="fast"), "slow": AsyncComb(_slow, node_id="slow")},
            quorum=1,
            cancel_losers=True,
        )
        res = await race.arun(21, ctx)
        assert res.ok is True
        assert res.value == 42
        # External survivor must still be counted as inflight (no double-decrement).
        assert ctx.telemetry.inflight == 1
        ctx.telemetry.record_node_done("external_survivor", 1.0, ok=True)
        assert ctx.telemetry.inflight == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. do_router.py physical LOC guard
# ---------------------------------------------------------------------------


def test_do_router_physical_loc_guard() -> None:
    router_path = Path(do_router_mod.__file__)
    lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 249, f"do_router.py has {len(lines)} lines (> 249)"
