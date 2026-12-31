"""Adaptive backpressure governor for async streaming execution.

Pure Python 3.11+ stdlib implementation providing:
- Live OS RAM/CPU pressure sampling (Windows GlobalMemoryStatusEx, Linux /proc/meminfo, portable fallback).
- Gradient2 queuing-delay tracking (short EWMA vs. no-load RTT baseline).
- HTTP 429 / Retry-After cooldown and multiplicative backoff.
- Additive increase (AIMD) recovery with no artificial concurrency ceiling.
- Loop-safe asyncio coordination across multiple event loop lifecycles.
"""

from __future__ import annotations

import asyncio
import ctypes
import datetime
import email.utils
import logging
import math
import os
import sys
import time
import types
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Self

logger = logging.getLogger(__name__)

__all__ = [
    "AdaptiveBackpressureGovernor",
    "BackpressureAdjustment",
    "BackpressureLease",
    "PressureSnapshot",
    "RateLimitError",
    "SystemPressureProbe",
    "parse_retry_after",
]


def _extract_retry_after_header(headers: Mapping[str, str] | None) -> str | None:
    if not headers:
        return None
    for key, val in headers.items():
        if key.lower() == "retry-after":
            return val
    return None


def parse_retry_after(value: str | float | None, *, now: float | None = None) -> float:
    """Parse an HTTP Retry-After value (delta-seconds or HTTP-date) into non-negative seconds."""
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            return 0.0
        return max(0.0, fval)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return 0.0
        try:
            fval = float(stripped)
        except ValueError:
            pass
        else:
            if math.isnan(fval) or math.isinf(fval):
                return 0.0
            return max(0.0, fval)
        try:
            dt = email.utils.parsedate_to_datetime(stripped)
        except (TypeError, ValueError, IndexError, OverflowError):
            return 0.0
        if dt is None:
            return 0.0
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.UTC)
        ref_now = time.time() if now is None else float(now)
        delta = dt.timestamp() - ref_now
        if math.isnan(delta) or math.isinf(delta):
            return 0.0
        return max(0.0, delta)
    return 0.0


class RateLimitError(RuntimeError):
    """Raised when an upstream service responds with HTTP 429 Too Many Requests."""

    def __init__(
        self,
        message: str = "HTTP 429 Too Many Requests",
        *,
        status_code: int = 429,
        retry_after: str | float | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code: int = int(status_code)
        self.headers: dict[str, str] = dict(headers) if headers is not None else {}
        if retry_after is None:
            retry_after = _extract_retry_after_header(self.headers)
        self.retry_after: str | float | None = retry_after


@dataclass(frozen=True)
class PressureSnapshot:
    """Point-in-time snapshot of host memory and CPU pressure."""

    memory_used_ratio: float
    memory_available_bytes: int
    memory_total_bytes: int
    cpu_load_ratio: float
    cpu_count: int
    platform: str
    ts_monotonic_ms: float
    source: str
    cpu_load_supported: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "memory_used_ratio": self.memory_used_ratio,
            "memory_available_bytes": self.memory_available_bytes,
            "memory_total_bytes": self.memory_total_bytes,
            "cpu_load_ratio": self.cpu_load_ratio,
            "cpu_load_supported": self.cpu_load_supported,
            "cpu_count": self.cpu_count,
            "platform": self.platform,
            "ts_monotonic_ms": self.ts_monotonic_ms,
            "source": self.source,
        }


def _clamp_ratio(value: float) -> float:
    if math.isnan(value) or math.isinf(value):
        return 0.0
    if value < 0.0:
        return 0.0
    if value > 1.0:
        return 1.0
    return value


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class SystemPressureProbe:
    """Cross-platform stdlib-only probe for OS memory and CPU pressure."""

    def __init__(self, *, sample_fn: Callable[[], PressureSnapshot] | None = None) -> None:
        self._sample_fn = sample_fn

    @property
    def has_custom_sampler(self) -> bool:
        return self._sample_fn is not None

    def sample(self) -> PressureSnapshot:
        if self._sample_fn is not None:
            return self._sample_fn()

        now_ms = time.perf_counter() * 1000.0
        cpu_count = os.cpu_count() or 1

        if sys.platform == "win32":
            try:
                status = _MemoryStatusEx()
                status.dwLength = ctypes.sizeof(_MemoryStatusEx)
                kernel32 = getattr(ctypes, "windll", None)
                if kernel32 is not None and kernel32.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                    total = int(status.ullTotalPhys)
                    avail = int(status.ullAvailPhys)
                    if total > 0:
                        ratio = _clamp_ratio((total - avail) / total)
                    else:
                        ratio = _clamp_ratio(float(status.dwMemoryLoad) / 100.0)
                    return PressureSnapshot(
                        memory_used_ratio=ratio,
                        memory_available_bytes=avail,
                        memory_total_bytes=total,
                        cpu_load_ratio=0.0,
                        cpu_count=cpu_count,
                        platform=sys.platform,
                        ts_monotonic_ms=now_ms,
                        source="win32_global_memory_status_ex",
                        cpu_load_supported=False,
                    )
            except (OSError, AttributeError, ValueError, TypeError):
                logger.debug("Win32 GlobalMemoryStatusEx probe failed; falling back", exc_info=True)

        meminfo_path = Path("/proc/meminfo")
        if meminfo_path.is_file():
            try:
                values_kb: dict[str, int] = {}
                with meminfo_path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        if ":" not in line:
                            continue
                        key, rest = line.split(":", 1)
                        parts = rest.strip().split()
                        if not parts:
                            continue
                        try:
                            values_kb[key.strip()] = int(parts[0])
                        except ValueError:
                            continue
                total_kb = values_kb.get("MemTotal", 0)
                if "MemAvailable" in values_kb:
                    avail_kb = values_kb["MemAvailable"]
                else:
                    avail_kb = (
                        values_kb.get("MemFree", 0)
                        + values_kb.get("Buffers", 0)
                        + values_kb.get("Cached", 0)
                    )
                total_bytes = max(0, total_kb * 1024)
                avail_bytes = max(0, avail_kb * 1024)
                ratio = _clamp_ratio((total_bytes - avail_bytes) / total_bytes) if total_bytes > 0 else 0.0
                try:
                    load_1m = os.getloadavg()[0]
                    cpu_load_ratio = max(0.0, float(load_1m) / float(cpu_count))
                    cpu_load_supported = True
                except (OSError, AttributeError):
                    cpu_load_ratio = 0.0
                    cpu_load_supported = False
                return PressureSnapshot(
                    memory_used_ratio=ratio,
                    memory_available_bytes=avail_bytes,
                    memory_total_bytes=total_bytes,
                    cpu_load_ratio=cpu_load_ratio,
                    cpu_count=cpu_count,
                    platform=sys.platform,
                    ts_monotonic_ms=now_ms,
                    source="linux_proc_meminfo",
                    cpu_load_supported=cpu_load_supported,
                )
            except (OSError, ValueError):
                logger.debug("Linux /proc/meminfo probe failed; falling back", exc_info=True)

        return PressureSnapshot(
            memory_used_ratio=0.0,
            memory_available_bytes=0,
            memory_total_bytes=0,
            cpu_load_ratio=0.0,
            cpu_count=cpu_count,
            platform=sys.platform,
            ts_monotonic_ms=now_ms,
            source="portable_fallback",
            cpu_load_supported=False,
        )


@dataclass(frozen=True)
class BackpressureAdjustment:
    """Immutable audit record of a concurrency limit or cooldown adjustment."""

    ts_monotonic_ms: float
    reason: str
    old_limit: float | None
    new_limit: float | None
    inflight: int
    retry_after_s: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts_monotonic_ms": self.ts_monotonic_ms,
            "reason": self.reason,
            "old_limit": self.old_limit,
            "new_limit": self.new_limit,
            "inflight": self.inflight,
            "retry_after_s": self.retry_after_s,
            "details": dict(self.details),
        }


def _is_rate_limit_exception(exc: BaseException) -> bool:
    if isinstance(exc, RateLimitError):
        return True
    for attr in ("status_code", "code", "status"):
        if getattr(exc, attr, None) == 429:
            return True
    return False


class BackpressureLease:
    """Async context manager representing one admitted in-flight unit of work."""

    def __init__(self, governor: AdaptiveBackpressureGovernor, node_id: str = "") -> None:
        self.governor: AdaptiveBackpressureGovernor = governor
        self.node_id: str = node_id
        self.started_monotonic_ms: float = 0.0
        self.waited_ms: float = 0.0
        self.settled: bool = False

    async def __aenter__(self) -> Self:
        enter_ms = time.perf_counter() * 1000.0
        await self.governor._acquire_slot()
        admitted_ms = time.perf_counter() * 1000.0
        self.waited_ms = max(0.0, admitted_ms - enter_ms)
        self.started_monotonic_ms = admitted_ms
        self.settled = False
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> Literal[False]:
        try:
            elapsed_ms = max(0.0, time.perf_counter() * 1000.0 - self.started_monotonic_ms)
            if exc is None:
                if not self.settled:
                    self.governor.on_success(elapsed_ms)
                    self.settled = True
            elif exc_type is asyncio.CancelledError or isinstance(exc, asyncio.CancelledError):
                self.settled = True
            else:
                if not self.settled:
                    if _is_rate_limit_exception(exc):
                        retry_after = getattr(exc, "retry_after", None)
                        raw_headers = getattr(exc, "headers", None)
                        headers = raw_headers if isinstance(raw_headers, Mapping) else None
                        raw_status = getattr(exc, "status_code", getattr(exc, "code", getattr(exc, "status", 429)))
                        status_code = int(raw_status) if isinstance(raw_status, int) else 429
                        self.governor.on_rate_limit(retry_after, status_code=status_code, headers=headers)
                    else:
                        self.governor.on_error(exc)
                    self.settled = True
        finally:
            await self.governor._release_slot()
        return False

    def record_success(self, latency_ms: float | None = None) -> None:
        if self.settled:
            return
        if latency_ms is None:
            elapsed = max(0.0, time.perf_counter() * 1000.0 - self.started_monotonic_ms)
        else:
            elapsed = max(0.0, float(latency_ms))
        self.governor.on_success(elapsed)
        self.settled = True

    def record_rate_limit(
        self,
        retry_after: str | float | None = None,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if self.settled:
            return
        self.governor.on_rate_limit(retry_after, headers=headers)
        self.settled = True


class AdaptiveBackpressureGovernor:
    """Adaptive concurrency governor driven by OS pressure, Gradient2 latency, and HTTP 429."""

    def __init__(
        self,
        *,
        probe: SystemPressureProbe | None = None,
        memory_high_water: float = 0.85,
        cpu_high_water: float = 0.90,
        backoff_factor: float = 0.5,
        additive_increase: float = 1.0,
        gradient_threshold: float = 0.7,
        min_limit: int = 1,
        probe_interval_ms: float = 25.0,
        on_adjust: Callable[[BackpressureAdjustment], None] | None = None,
    ) -> None:
        self._probe: SystemPressureProbe = probe if probe is not None else SystemPressureProbe()
        self._memory_high_water: float = float(memory_high_water)
        self._cpu_high_water: float = float(cpu_high_water)
        self._backoff_factor: float = float(backoff_factor)
        self._additive_increase: float = float(additive_increase)
        self._gradient_threshold: float = float(gradient_threshold)
        self._min_limit: int = max(1, int(min_limit))
        self._probe_interval_ms: float = max(0.0, float(probe_interval_ms))

        self._target_limit: float | None = None
        self._inflight: int = 0
        self._high_water_inflight: int = 0
        self._history: list[BackpressureAdjustment] = []
        self._cooldown_until_monotonic: float = 0.0
        self._rtt_no_load_ms: float | None = None
        self._rtt_short_ms: float | None = None
        self._success_observations: int = 0
        self._last_probe_monotonic_ms: float = 0.0
        self._last_pressure: PressureSnapshot | None = None
        self._last_pressure_epoch_ms: float | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()

        self._listeners: list[Callable[[BackpressureAdjustment], None]] = []
        if on_adjust is not None:
            self._listeners.append(on_adjust)

        self._cond_pair: tuple[asyncio.AbstractEventLoop, asyncio.Condition] | None = None

    @property
    def target_limit(self) -> float | None:
        return self._target_limit

    @property
    def effective_limit(self) -> int | None:
        if self._target_limit is None:
            return None
        return max(self._min_limit, int(self._target_limit))

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def high_water_inflight(self) -> int:
        return self._high_water_inflight

    @property
    def history(self) -> list[BackpressureAdjustment]:
        return list(self._history)

    @property
    def cooldown_until_monotonic(self) -> float:
        return self._cooldown_until_monotonic

    @property
    def rtt_no_load_ms(self) -> float | None:
        return self._rtt_no_load_ms

    @property
    def rtt_short_ms(self) -> float | None:
        return self._rtt_short_ms

    def add_listener(self, cb: Callable[[BackpressureAdjustment], None]) -> None:
        if cb not in self._listeners:
            self._listeners.append(cb)

    def remove_listener(self, cb: Callable[[BackpressureAdjustment], None]) -> None:
        if cb in self._listeners:
            self._listeners.remove(cb)

    def _get_condition(self) -> asyncio.Condition:
        loop = asyncio.get_running_loop()
        if self._cond_pair is None or self._cond_pair[0] is not loop:
            self._cond_pair = (loop, asyncio.Condition())
        return self._cond_pair[1]

    def _record_adjustment(
        self,
        *,
        reason: str,
        old_limit: float | None,
        new_limit: float | None,
        retry_after_s: float = 0.0,
        details: dict[str, Any] | None = None,
    ) -> BackpressureAdjustment:
        adj = BackpressureAdjustment(
            ts_monotonic_ms=time.perf_counter() * 1000.0,
            reason=reason,
            old_limit=old_limit,
            new_limit=new_limit,
            inflight=self._inflight,
            retry_after_s=retry_after_s,
            details=dict(details) if details is not None else {},
        )
        self._history.append(adj)
        for listener in list(self._listeners):
            listener(adj)
        return adj

    def acquire(self, node_id: str = "") -> BackpressureLease:
        return BackpressureLease(self, node_id=node_id)

    async def _acquire_slot(self) -> None:
        while True:
            now = time.monotonic()
            if now < self._cooldown_until_monotonic:
                await asyncio.sleep(self._cooldown_until_monotonic - now)
                continue

            cond = self._get_condition()
            async with cond:
                now_ms = time.perf_counter() * 1000.0
                if (
                    self._probe.has_custom_sampler
                    or self._last_pressure is None
                    or (now_ms - self._last_probe_monotonic_ms) >= self._probe_interval_ms
                ):
                    snap = self._probe.sample()
                    self._last_probe_monotonic_ms = now_ms
                    self._last_pressure = snap
                    self.on_pressure(snap)

                if time.monotonic() < self._cooldown_until_monotonic:
                    continue
                limit = self.effective_limit
                if limit is None or self._inflight < limit:
                    self._inflight += 1
                    self._high_water_inflight = max(self._high_water_inflight, self._inflight)
                    return
                await cond.wait()

    async def _release_slot(self) -> None:
        cond = self._get_condition()
        async with cond:
            self._inflight = max(0, self._inflight - 1)
            cond.notify_all()

    async def _notify_waiters(self) -> None:
        if self._cond_pair is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if self._cond_pair[0] is not loop:
            return
        cond = self._cond_pair[1]
        async with cond:
            cond.notify_all()

    def _schedule_notify_waiters(self) -> None:
        if self._cond_pair is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if self._cond_pair[0] is loop and not loop.is_closed():
            task = loop.create_task(self._notify_waiters())
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

    def _baseline_limit(self) -> float:
        if self._target_limit is not None:
            return self._target_limit
        return float(max(2, self._inflight, self._high_water_inflight, self._min_limit))

    def on_rate_limit(
        self,
        retry_after: str | float | None = None,
        *,
        status_code: int = 429,
        headers: Mapping[str, str] | None = None,
    ) -> BackpressureAdjustment:
        effective_ra = retry_after if retry_after is not None else _extract_retry_after_header(headers)
        retry_s = parse_retry_after(effective_ra)
        if retry_s > 0.0:
            self._cooldown_until_monotonic = max(self._cooldown_until_monotonic, time.monotonic() + retry_s)

        old_limit = self._target_limit
        baseline = self._baseline_limit()
        new_limit = max(float(self._min_limit), baseline * self._backoff_factor)
        self._target_limit = new_limit
        return self._record_adjustment(
            reason="http_429",
            old_limit=old_limit,
            new_limit=new_limit,
            retry_after_s=retry_s,
            details={"status_code": int(status_code), "retry_after_raw": effective_ra},
        )

    def on_pressure(self, snap: PressureSnapshot) -> BackpressureAdjustment | None:
        self._last_pressure = snap
        reason: str | None = None
        if snap.memory_used_ratio >= self._memory_high_water:
            reason = "memory_pressure"
        elif snap.cpu_load_supported and snap.cpu_load_ratio >= self._cpu_high_water:
            reason = "cpu_pressure"

        if reason is None:
            return None

        if self._last_pressure_epoch_ms is not None and snap.ts_monotonic_ms <= self._last_pressure_epoch_ms:
            return None
        self._last_pressure_epoch_ms = snap.ts_monotonic_ms

        old_limit = self._target_limit
        baseline = self._baseline_limit()
        new_limit = max(float(self._min_limit), baseline * self._backoff_factor)
        self._target_limit = new_limit
        return self._record_adjustment(
            reason=reason,
            old_limit=old_limit,
            new_limit=new_limit,
            details={
                "memory_used_ratio": snap.memory_used_ratio,
                "cpu_load_ratio": snap.cpu_load_ratio,
                "source": snap.source,
            },
        )

    def on_success(self, latency_ms: float) -> BackpressureAdjustment | None:
        sample_ms = max(0.001, float(latency_ms))
        self._success_observations += 1
        if self._rtt_no_load_ms is None or self._rtt_short_ms is None:
            self._rtt_no_load_ms = sample_ms
            self._rtt_short_ms = sample_ms
        else:
            self._rtt_short_ms = 0.35 * sample_ms + 0.65 * self._rtt_short_ms
            if sample_ms < self._rtt_no_load_ms:
                self._rtt_no_load_ms = sample_ms
            else:
                self._rtt_no_load_ms = 0.02 * sample_ms + 0.98 * self._rtt_no_load_ms

        gradient = min(1.0, self._rtt_no_load_ms / self._rtt_short_ms) if self._rtt_short_ms > 0.0 else 1.0
        if self._success_observations >= 2 and gradient < self._gradient_threshold:
            old_limit = self._target_limit
            baseline = self._baseline_limit()
            new_limit = max(float(self._min_limit), baseline * max(0.25, gradient))
            self._target_limit = new_limit
            return self._record_adjustment(
                reason="latency_gradient",
                old_limit=old_limit,
                new_limit=new_limit,
                details={
                    "gradient": round(gradient, 4),
                    "rtt_no_load_ms": self._rtt_no_load_ms,
                    "rtt_short_ms": self._rtt_short_ms,
                },
            )

        if self._target_limit is not None:
            snap = self._probe.sample() if self._probe.has_custom_sampler else self._last_pressure
            if snap is not None and (
                snap.memory_used_ratio >= self._memory_high_water
                or (snap.cpu_load_supported and snap.cpu_load_ratio >= self._cpu_high_water)
            ):
                return None
            old_limit = self._target_limit
            new_limit = old_limit + self._additive_increase
            self._target_limit = new_limit
            adj = self._record_adjustment(
                reason="aimd_recovery",
                old_limit=old_limit,
                new_limit=new_limit,
                details={"gradient": round(gradient, 4)},
            )
            self._schedule_notify_waiters()
            return adj

        return None

    def on_error(self, exc: BaseException) -> BackpressureAdjustment | None:
        """Delegate HTTP 429 errors to on_rate_limit; otherwise return None."""
        if _is_rate_limit_exception(exc):
            retry_after = getattr(exc, "retry_after", None)
            raw_headers = getattr(exc, "headers", None)
            headers = raw_headers if isinstance(raw_headers, Mapping) else None
            raw_status = getattr(exc, "status_code", getattr(exc, "code", getattr(exc, "status", 429)))
            status_code = int(raw_status) if isinstance(raw_status, int) else 429
            return self.on_rate_limit(retry_after, status_code=status_code, headers=headers)
        return None

    def snapshot(self) -> dict[str, Any]:
        return {
            "target_limit": self._target_limit,
            "effective_limit": self.effective_limit,
            "inflight": self._inflight,
            "high_water_inflight": self._high_water_inflight,
            "cooldown_until_monotonic": self._cooldown_until_monotonic,
            "rtt_no_load_ms": self._rtt_no_load_ms,
            "rtt_short_ms": self._rtt_short_ms,
            "adjustments_count": len(self._history),
            "last_pressure": self._last_pressure.to_dict() if self._last_pressure is not None else None,
        }
