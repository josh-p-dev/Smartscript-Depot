"""Persistent pipelined NDJSON-RPC S0 worker and warm worker pool.

Provides a cross-platform (Windows, Linux, macOS) persistent subprocess worker
that speaks NDJSON-RPC over stdin/stdout with bounded non-blocking timeouts,
automatic crash recovery, and transparent fail-open fallback to the pure-Python
S0 reference evaluator when the native ``blood`` binary is absent or unhealthy.
"""

from __future__ import annotations

import collections
import json
import os
import queue
import subprocess
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self

from smartscript_depot.native._subprocess import _silent_subprocess_kwargs
from smartscript_depot.native.capability import (
    NativeCapabilityReportV1,
    probe_native_capabilities,
)
from smartscript_depot.native.compiler import eval_s0_python

__all__ = [
    "WORKER_PROTOCOL_VERSION",
    "PersistentS0Worker",
    "PersistentS0WorkerPool",
    "WorkerCallReceiptV1",
    "WorkerHealthV1",
]

WORKER_PROTOCOL_VERSION = "ndjson-rpc.v1"


@dataclass(frozen=True)
class WorkerCallReceiptV1:
    """Immutable execution receipt for a single S0 worker call."""

    ok: bool
    op: str
    backend: str
    used_native: bool
    result: dict[str, Any]
    latency_us: float
    request_id: str
    fallback_reason: str | None = None
    worker_restarts: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the call receipt to a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "op": self.op,
            "backend": self.backend,
            "used_native": self.used_native,
            "result": dict(self.result),
            "latency_us": self.latency_us,
            "request_id": self.request_id,
            "fallback_reason": self.fallback_reason,
            "worker_restarts": self.worker_restarts,
        }


@dataclass(frozen=True)
class WorkerHealthV1:
    """Point-in-time health snapshot for a persistent S0 worker."""

    alive: bool
    pid: int | None
    protocol_version: str
    requests_served: int
    fallback_count: int
    restart_count: int
    last_heartbeat_ok: bool
    last_heartbeat_latency_us: float | None
    last_error: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the health snapshot to a JSON-compatible dictionary."""
        return {
            "alive": self.alive,
            "pid": self.pid,
            "protocol_version": self.protocol_version,
            "requests_served": self.requests_served,
            "fallback_count": self.fallback_count,
            "restart_count": self.restart_count,
            "last_heartbeat_ok": self.last_heartbeat_ok,
            "last_heartbeat_latency_us": self.last_heartbeat_latency_us,
            "last_error": self.last_error,
        }


def _validate_timeout(value: float, *, name: str = "timeout_seconds") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError(f"{name} must be a positive number")
    return float(value)


def _validate_command(command: Sequence[str]) -> tuple[str, ...]:
    if isinstance(command, (str, bytes)):
        raise TypeError("command must be a sequence of argv strings, not str or bytes")
    if not isinstance(command, Sequence):
        raise TypeError("command must be a non-empty sequence of non-empty strings")
    items = tuple(command)
    if not items:
        raise ValueError("command must not be empty")
    for idx, arg in enumerate(items):
        if not isinstance(arg, str) or not arg.strip():
            raise ValueError(f"command[{idx}] must be a non-empty string")
    return items


class PersistentS0Worker:
    """Thread-safe persistent NDJSON-RPC S0 worker with fail-open Python fallback."""

    def __init__(
        self,
        *,
        command: Sequence[str] | None = None,
        capability_report: NativeCapabilityReportV1 | None = None,
        timeout_seconds: float = 5.0,
        restart_limit: int = 3,
        auto_start: bool = False,
    ) -> None:
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        if isinstance(restart_limit, bool) or not isinstance(restart_limit, int) or restart_limit < 0:
            raise ValueError("restart_limit must be an integer >= 0")
        self._restart_limit = restart_limit

        if command is not None:
            self._command: tuple[str, ...] | None = _validate_command(command)
        else:
            report = capability_report if capability_report is not None else probe_native_capabilities()
            if report.blood_available and report.persistent_ndjson_supported and report.binary_path:
                self._command = (report.binary_path, "s0", "--serve-ndjson")
            else:
                self._command = None

        self._lock = threading.RLock()
        self._generation: int = 0
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_queue: queue.Queue[bytes | None] | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=32)

        self._requests_served: int = 0
        self._fallback_count: int = 0
        self._restart_count: int = 0
        self._last_heartbeat_ok: bool = False
        self._last_heartbeat_latency_us: float | None = None
        self._last_error: str | None = None
        self._req_counter: int = 0

        if auto_start:
            self.start()

    def _next_request_id_locked(self) -> str:
        self._req_counter += 1
        return f"s0-{self._req_counter}-{uuid.uuid4().hex[:8]}"

    def _is_alive_locked(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _set_last_error_for_gen(self, gen: int, message: str) -> None:
        with self._lock:
            if self._generation == gen:
                self._last_error = message

    def _spawn_locked(self) -> bool:
        if self._command is None:
            return False
        if self._is_alive_locked():
            return True

        self._terminate_process_locked()
        try:
            proc = subprocess.Popen(
                list(self._command),
                shell=False,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **_silent_subprocess_kwargs(),
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self._last_error = f"spawn_failed: {type(exc).__name__}: {exc}"
            self._proc = None
            self._stdout_queue = None
            return False

        self._generation += 1
        gen = self._generation
        line_queue: queue.Queue[bytes | None] = queue.Queue()
        stderr_tail = self._stderr_tail

        def _read_stdout(stream: Any, out_q: queue.Queue[bytes | None], worker_gen: int) -> None:
            try:
                if stream is not None:
                    for raw_line in stream:
                        out_q.put(raw_line)
            except (OSError, ValueError) as exc:
                self._set_last_error_for_gen(worker_gen, f"stdout_reader_error: {type(exc).__name__}: {exc}")
            finally:
                out_q.put(None)

        def _drain_stderr(stream: Any, tail: collections.deque[str], worker_gen: int) -> None:
            try:
                if stream is not None:
                    for raw_line in stream:
                        stripped = raw_line.decode("utf-8", errors="replace").strip()
                        if stripped:
                            tail.append(stripped)
            except (OSError, ValueError) as exc:
                self._set_last_error_for_gen(worker_gen, f"stderr_reader_error: {type(exc).__name__}: {exc}")

        stdout_thread = threading.Thread(
            target=_read_stdout,
            args=(proc.stdout, line_queue, gen),
            name=f"s0-stdout-{proc.pid}",
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_drain_stderr,
            args=(proc.stderr, stderr_tail, gen),
            name=f"s0-stderr-{proc.pid}",
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        self._proc = proc
        self._stdout_queue = line_queue
        self._stdout_thread = stdout_thread
        self._stderr_thread = stderr_thread
        return True

    def _terminate_process_locked(self) -> None:
        self._generation += 1
        proc = self._proc
        stdout_thread = self._stdout_thread
        stderr_thread = self._stderr_thread

        self._proc = None
        self._stdout_queue = None
        self._stdout_thread = None
        self._stderr_thread = None

        if proc is None:
            return

        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError as exc:
                self._last_error = f"stdin_close_error: {exc}"

        if proc.poll() is None:
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                except OSError as exc:
                    self._last_error = f"terminate_error: {exc}"
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError as exc:
                        self._last_error = f"kill_error: {exc}"
                    try:
                        proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        self._last_error = "process_kill_timeout"

        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError as exc:
                    self._last_error = f"stream_close_error: {exc}"

        for thread in (stdout_thread, stderr_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=0.2)

    def _send_and_recv_locked(
        self,
        req_id: str,
        op: str,
        payload: Mapping[str, Any],
        timeout_seconds: float,
    ) -> tuple[str | None, dict[str, Any] | None]:
        """Send one NDJSON request and await one response line.

        Returns ``(error_kind, parsed_response)`` where ``error_kind`` is ``None``
        on a valid JSON object response, ``"crashed"`` on broken pipe/EOF,
        ``"worker_timeout"`` on queue timeout, or ``"malformed_response"`` on
        invalid JSON.
        """
        proc = self._proc
        line_queue = self._stdout_queue
        if proc is None or line_queue is None or proc.stdin is None or proc.poll() is not None:
            return ("crashed", None)

        wire_line = (
            json.dumps(
                {"id": req_id, "op": op, "payload": dict(payload)},
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        )
        try:
            proc.stdin.write(wire_line.encode("utf-8"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            self._last_error = f"write_failed: {type(exc).__name__}: {exc}"
            return ("crashed", None)

        try:
            raw_line = line_queue.get(timeout=timeout_seconds)
        except queue.Empty:
            self._last_error = f"worker_timeout after {timeout_seconds}s"
            return ("worker_timeout", None)

        if raw_line is None:
            self._last_error = "worker_eof"
            return ("crashed", None)

        try:
            decoded_line = raw_line.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            self._last_error = f"invalid_native_utf8: {exc}"
            return ("malformed_response", None)

        try:
            parsed = json.loads(decoded_line)
        except json.JSONDecodeError as exc:
            self._last_error = f"malformed_json: {exc}"
            return ("malformed_response", None)

        if not isinstance(parsed, dict):
            self._last_error = "malformed_response: non-object JSON"
            return ("malformed_response", None)

        return (None, parsed)

    def _python_fallback_receipt_locked(
        self,
        *,
        op: str,
        payload: Mapping[str, Any],
        req_id: str,
        start_ns: int,
        reason: str,
    ) -> WorkerCallReceiptV1:
        raw_result = eval_s0_python(op, payload)
        result_dict = dict(raw_result) if isinstance(raw_result, Mapping) else {"value": raw_result}
        latency_us = round((time.perf_counter_ns() - start_ns) / 1000.0, 3)
        self._requests_served += 1
        self._fallback_count += 1
        return WorkerCallReceiptV1(
            ok=True,
            op=op,
            backend="python_fallback",
            used_native=False,
            result=result_dict,
            latency_us=latency_us,
            request_id=req_id,
            fallback_reason=reason,
            worker_restarts=self._restart_count,
        )

    def start(self) -> bool:
        """Start the persistent native worker process if configured."""
        with self._lock:
            return self._spawn_locked()

    def health(self) -> WorkerHealthV1:
        """Return a thread-safe health snapshot of the worker."""
        with self._lock:
            alive = self._is_alive_locked()
            pid = self._proc.pid if alive and self._proc is not None else None
            return WorkerHealthV1(
                alive=alive,
                pid=pid,
                protocol_version=WORKER_PROTOCOL_VERSION,
                requests_served=self._requests_served,
                fallback_count=self._fallback_count,
                restart_count=self._restart_count,
                last_heartbeat_ok=self._last_heartbeat_ok,
                last_heartbeat_latency_us=self._last_heartbeat_latency_us,
                last_error=self._last_error,
            )

    def heartbeat(self, *, timeout_seconds: float | None = None) -> WorkerHealthV1:
        """Send an NDJSON ``__ping__`` heartbeat and return updated health."""
        effective_timeout = (
            _validate_timeout(timeout_seconds) if timeout_seconds is not None else self._timeout_seconds
        )
        with self._lock:
            if self._command is None:
                self._last_heartbeat_ok = False
                self._last_heartbeat_latency_us = None
                self._last_error = "native_worker_unavailable"
                return self.health()

            if not self._is_alive_locked():
                if self._proc is not None:
                    self._terminate_process_locked()
                    self._restart_count += 1
                    if self._restart_count > self._restart_limit:
                        self._last_heartbeat_ok = False
                        self._last_heartbeat_latency_us = None
                        self._last_error = "restart_limit_exceeded"
                        return self.health()
                if not self._spawn_locked():
                    self._last_heartbeat_ok = False
                    self._last_heartbeat_latency_us = None
                    return self.health()

            req_id = self._next_request_id_locked()
            start_ns = time.perf_counter_ns()
            err_kind, resp = self._send_and_recv_locked(req_id, "__ping__", {}, effective_timeout)
            latency_us = round((time.perf_counter_ns() - start_ns) / 1000.0, 3)

            if (
                err_kind is None
                and resp is not None
                and resp.get("id") == req_id
                and resp.get("ok") is True
                and isinstance(resp.get("result"), Mapping)
                and resp["result"].get("pong") is True
            ):
                self._last_heartbeat_ok = True
                self._last_heartbeat_latency_us = latency_us
            else:
                self._last_heartbeat_ok = False
                self._last_heartbeat_latency_us = latency_us
                if err_kind is None:
                    self._last_error = "invalid_heartbeat_response"
                self._terminate_process_locked()

            return self.health()

    def call(
        self,
        op: str,
        payload: Mapping[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> WorkerCallReceiptV1:
        """Execute an S0 operation via the persistent native worker or Python fallback."""
        if not isinstance(op, str) or not op.strip():
            raise ValueError("op must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a Mapping")
        effective_timeout = (
            _validate_timeout(timeout_seconds) if timeout_seconds is not None else self._timeout_seconds
        )

        with self._lock:
            req_id = self._next_request_id_locked()
            start_ns = time.perf_counter_ns()

            if self._command is None:
                return self._python_fallback_receipt_locked(
                    op=op,
                    payload=payload,
                    req_id=req_id,
                    start_ns=start_ns,
                    reason="native_worker_unavailable",
                )

            if self._proc is not None and self._proc.poll() is not None:
                self._terminate_process_locked()
                self._restart_count += 1
                if self._restart_count > self._restart_limit:
                    self._last_error = "restart_limit_exceeded"
                    return self._python_fallback_receipt_locked(
                        op=op,
                        payload=payload,
                        req_id=req_id,
                        start_ns=start_ns,
                        reason="restart_limit_exceeded",
                    )

            if not self._is_alive_locked() and not self._spawn_locked():
                return self._python_fallback_receipt_locked(
                    op=op,
                    payload=payload,
                    req_id=req_id,
                    start_ns=start_ns,
                    reason="spawn_failed",
                )

            err_kind, resp = self._send_and_recv_locked(req_id, op, payload, effective_timeout)

            if err_kind == "crashed":
                self._terminate_process_locked()
                self._restart_count += 1
                if self._restart_count <= self._restart_limit and self._spawn_locked():
                    err_kind, resp = self._send_and_recv_locked(req_id, op, payload, effective_timeout)
                else:
                    reason = (
                        "restart_limit_exceeded"
                        if self._restart_count > self._restart_limit
                        else "respawn_failed"
                    )
                    self._last_error = reason
                    return self._python_fallback_receipt_locked(
                        op=op,
                        payload=payload,
                        req_id=req_id,
                        start_ns=start_ns,
                        reason=reason,
                    )

            if err_kind is not None or resp is None:
                self._terminate_process_locked()
                reason = err_kind or "worker_protocol_error"
                return self._python_fallback_receipt_locked(
                    op=op,
                    payload=payload,
                    req_id=req_id,
                    start_ns=start_ns,
                    reason=reason,
                )

            if resp.get("id") != req_id:
                self._last_error = f"mismatched_request_id: expected {req_id}, got {resp.get('id')}"
                self._terminate_process_locked()
                return self._python_fallback_receipt_locked(
                    op=op,
                    payload=payload,
                    req_id=req_id,
                    start_ns=start_ns,
                    reason="mismatched_request_id",
                )

            if resp.get("ok") is not True:
                worker_err = str(resp.get("error", "unknown_error"))
                self._last_error = f"worker_error: {worker_err}"
                self._terminate_process_locked()
                return self._python_fallback_receipt_locked(
                    op=op,
                    payload=payload,
                    req_id=req_id,
                    start_ns=start_ns,
                    reason=f"worker_error:{worker_err}",
                )

            raw_result = resp.get("result")
            result_dict = dict(raw_result) if isinstance(raw_result, Mapping) else {"value": raw_result}
            latency_us = round((time.perf_counter_ns() - start_ns) / 1000.0, 3)
            self._requests_served += 1
            return WorkerCallReceiptV1(
                ok=True,
                op=op,
                backend="persistent_native",
                used_native=True,
                result=result_dict,
                latency_us=latency_us,
                request_id=req_id,
                fallback_reason=None,
                worker_restarts=self._restart_count,
            )

    def close(self) -> None:
        """Idempotently shut down the persistent worker process and reader threads."""
        with self._lock:
            self._terminate_process_locked()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class PersistentS0WorkerPool:
    """Thread-safe pool of warm ``PersistentS0Worker`` instances using LIFO checkout."""

    def __init__(
        self,
        *,
        pool_size: int | None = None,
        command: Sequence[str] | None = None,
        capability_report: NativeCapabilityReportV1 | None = None,
        timeout_seconds: float = 5.0,
        restart_limit: int = 3,
        auto_start: bool = False,
    ) -> None:
        if pool_size is None:
            resolved_size = max(1, os.cpu_count() or 1)
        else:
            if isinstance(pool_size, bool) or not isinstance(pool_size, int) or pool_size < 1:
                raise ValueError("pool_size must be an integer >= 1")
            resolved_size = pool_size

        self._pool_size = resolved_size
        self._idle: queue.LifoQueue[PersistentS0Worker] = queue.LifoQueue()
        self._workers: list[PersistentS0Worker] = []

        shared_report = (
            capability_report
            if capability_report is not None or command is not None
            else probe_native_capabilities()
        )
        for _ in range(self._pool_size):
            worker = PersistentS0Worker(
                command=command,
                capability_report=shared_report,
                timeout_seconds=timeout_seconds,
                restart_limit=restart_limit,
                auto_start=auto_start,
            )
            self._workers.append(worker)
            self._idle.put(worker)

    def call(
        self,
        op: str,
        payload: Mapping[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> WorkerCallReceiptV1:
        """Check out a warm worker, execute ``op``, and return the worker to the pool."""
        worker = self._idle.get()
        try:
            return worker.call(op, payload, timeout_seconds=timeout_seconds)
        finally:
            self._idle.put(worker)

    def heartbeat(self, *, timeout_seconds: float | None = None) -> list[WorkerHealthV1]:
        """Run a heartbeat check on every worker in the pool."""
        return [worker.heartbeat(timeout_seconds=timeout_seconds) for worker in self._workers]

    def health(self) -> dict[str, Any]:
        """Return aggregate pool health metrics and per-worker health snapshots."""
        snapshots = [worker.health() for worker in self._workers]
        return {
            "pool_size": self._pool_size,
            "alive_count": sum(1 for snap in snapshots if snap.alive),
            "requests_served": sum(snap.requests_served for snap in snapshots),
            "fallback_count": sum(snap.fallback_count for snap in snapshots),
            "restart_count": sum(snap.restart_count for snap in snapshots),
            "workers": [snap.to_dict() for snap in snapshots],
        }

    def close(self) -> None:
        """Close all workers in the pool."""
        for worker in self._workers:
            worker.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
