"""Async streaming event schema, channel, and execution context."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from smartscript_depot.core.algebra import ExecContext
from smartscript_depot.runtime_async.governor import AdaptiveBackpressureGovernor
from smartscript_depot.runtime_async.telemetry import AsyncExecutionTelemetry

__all__ = [
    "STREAM_EVENT_TYPES",
    "AsyncExecContext",
    "StreamChannel",
    "StreamEventType",
    "StreamEventV1",
    "ensure_async_context",
]

STREAM_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "node_start",
        "partial_chunk",
        "node_done",
        "backpressure_adjust",
        "race_winner",
        "task_cancelled",
        "final_receipt",
    }
)

StreamEventType = Literal[
    "node_start",
    "partial_chunk",
    "node_done",
    "backpressure_adjust",
    "race_winner",
    "task_cancelled",
    "final_receipt",
]

_SENTINEL = object()


@dataclass(frozen=True)
class StreamEventV1:
    """Immutable versioned event emitted during async streaming execution."""

    event_type: StreamEventType
    node_id: str
    seq: int
    ts_monotonic_ms: float
    payload: Any = None
    provenance: str = "s0_deterministic"
    cost_usd: float = 0.0
    schema_version: str = "stream_event.v1"

    def __post_init__(self) -> None:
        if self.event_type not in STREAM_EVENT_TYPES:
            raise ValueError(f"Invalid event_type {self.event_type!r}; expected one of {sorted(STREAM_EVENT_TYPES)}")
        if isinstance(self.seq, bool) or self.seq < 0:
            raise ValueError(f"Invalid seq {self.seq!r}; must be a non-negative integer")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "event_type": self.event_type,
            "node_id": self.node_id,
            "seq": self.seq,
            "ts_monotonic_ms": self.ts_monotonic_ms,
            "payload": self.payload,
            "provenance": self.provenance,
            "cost_usd": self.cost_usd,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StreamEventV1:
        """Reconstruct a ``StreamEventV1`` from a mapping."""
        return cls(
            event_type=data["event_type"],
            node_id=str(data["node_id"]),
            seq=int(data["seq"]),
            ts_monotonic_ms=float(data["ts_monotonic_ms"]),
            payload=data.get("payload"),
            provenance=str(data.get("provenance", "s0_deterministic")),
            cost_usd=float(data.get("cost_usd", 0.0)),
            schema_version=str(data.get("schema_version", "stream_event.v1")),
        )


class StreamChannel:
    """Async event channel backed by a lazily initialized ``asyncio.Queue``."""

    def __init__(self, *, telemetry: AsyncExecutionTelemetry | None = None) -> None:
        self._telemetry: AsyncExecutionTelemetry | None = telemetry
        self._queue: asyncio.Queue[Any] | None = None
        self._seq: int = 0
        self._closed: bool = False

    def _get_queue(self) -> asyncio.Queue[Any]:
        if self._queue is None:
            self._queue = asyncio.Queue()
        return self._queue

    def emit(
        self,
        event_type: StreamEventType,
        node_id: str,
        payload: Any = None,
        *,
        provenance: str = "s0_deterministic",
        cost_usd: float = 0.0,
    ) -> StreamEventV1:
        """Emit a new ``StreamEventV1``, enqueue it unless closed, and forward to telemetry."""
        self._seq += 1
        ev = StreamEventV1(
            event_type=event_type,
            node_id=node_id,
            seq=self._seq,
            ts_monotonic_ms=time.monotonic() * 1000.0,
            payload=payload,
            provenance=provenance,
            cost_usd=cost_usd,
        )
        if not self._closed:
            self._get_queue().put_nowait(ev)
        if self._telemetry is not None:
            self._telemetry.record_event(ev)
        return ev

    def close(self) -> None:
        """Idempotently close the channel so active iterators terminate cleanly."""
        if self._closed:
            return
        self._closed = True
        self._get_queue().put_nowait(_SENTINEL)

    async def __aiter__(self) -> AsyncIterator[StreamEventV1]:
        queue = self._get_queue()
        while True:
            item = await queue.get()
            if item is _SENTINEL:
                return
            yield item


@dataclass
class AsyncExecContext:
    """Execution context for async streaming combinators."""

    exec_ctx: ExecContext = field(default_factory=ExecContext)
    governor: AdaptiveBackpressureGovernor = field(default_factory=AdaptiveBackpressureGovernor)
    telemetry: AsyncExecutionTelemetry = field(default_factory=AsyncExecutionTelemetry)
    channel: StreamChannel | None = None
    _seq: int = field(default=0, init=False, repr=False)

    @property
    def inputs(self) -> dict[str, Any]:
        return self.exec_ctx.inputs

    @property
    def bindings(self) -> dict[str, Any]:
        return self.exec_ctx.bindings

    @property
    def trace(self) -> list[dict[str, Any]]:
        return self.exec_ctx.trace

    @property
    def budget_remaining_usd(self) -> float | None:
        return self.exec_ctx.budget_remaining_usd

    @budget_remaining_usd.setter
    def budget_remaining_usd(self, value: float | None) -> None:
        self.exec_ctx.budget_remaining_usd = value

    @property
    def router(self) -> Any:
        return self.exec_ctx.router

    @property
    def registry(self) -> Any:
        return self.exec_ctx.registry

    @property
    def store(self) -> Any:
        return self.exec_ctx.store

    def emit(
        self,
        event_type: StreamEventType,
        node_id: str,
        payload: Any = None,
        *,
        provenance: str = "s0_deterministic",
        cost_usd: float = 0.0,
    ) -> StreamEventV1 | None:
        """Emit an event via the attached ``StreamChannel`` or directly to telemetry."""
        if self.channel is not None:
            return self.channel.emit(
                event_type,
                node_id,
                payload,
                provenance=provenance,
                cost_usd=cost_usd,
            )
        self._seq += 1
        ev = StreamEventV1(
            event_type=event_type,
            node_id=node_id,
            seq=self._seq,
            ts_monotonic_ms=time.monotonic() * 1000.0,
            payload=payload,
            provenance=provenance,
            cost_usd=cost_usd,
        )
        self.telemetry.record_event(ev)
        return ev


def ensure_async_context(
    ctx: ExecContext | AsyncExecContext | None = None,
    *,
    governor: AdaptiveBackpressureGovernor | None = None,
    telemetry: AsyncExecutionTelemetry | None = None,
) -> AsyncExecContext:
    """Normalize ``None``, ``ExecContext``, or ``AsyncExecContext`` into an ``AsyncExecContext``."""
    if isinstance(ctx, AsyncExecContext):
        if governor is None and telemetry is None:
            return ctx
        return AsyncExecContext(
            exec_ctx=ctx.exec_ctx,
            governor=governor if governor is not None else ctx.governor,
            telemetry=telemetry if telemetry is not None else ctx.telemetry,
            channel=ctx.channel,
        )
    base_ctx = ctx if ctx is not None else ExecContext()
    return AsyncExecContext(
        exec_ctx=base_ctx,
        governor=governor if governor is not None else AdaptiveBackpressureGovernor(),
        telemetry=telemetry if telemetry is not None else AsyncExecutionTelemetry(),
    )
