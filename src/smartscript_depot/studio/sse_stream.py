from __future__ import annotations

import itertools
import json
import queue
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Self

VALID_EVENT_TYPES: tuple[str, ...] = (
    "step_start",
    "step_done",
    "verdict",
    "receipt_signed",
    "heartbeat",
)

_POLL_SLICE_S = 0.25


def _sanitize_field(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class SSEEvent:
    event: str
    data: dict[str, Any]
    event_id: str
    timestamp_utc: str

    def format_sse(self) -> str:
        safe_event = _sanitize_field(self.event)
        safe_id = _sanitize_field(self.event_id)
        payload = json.dumps(self.data, separators=(",", ":"), ensure_ascii=False, default=str)
        return f"id: {safe_id}\nevent: {safe_event}\ndata: {payload}\n\n"

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event": self.event,
            "timestamp_utc": self.timestamp_utc,
            "data": dict(self.data),
        }


class SSESubscription:
    def __init__(
        self,
        subscriber_id: str,
        max_queue_size: int,
        on_close: Callable[[str], None] | None = None,
    ) -> None:
        self.subscriber_id = subscriber_id
        self._queue: queue.Queue[SSEEvent | None] = queue.Queue(maxsize=max(1, max_queue_size))
        self._closed = False
        self._close_lock = threading.Lock()
        self._on_close = on_close
        self._heartbeat_seq = itertools.count(1)

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _enqueue(self, event: SSEEvent) -> None:
        if self._closed:
            return
        try:
            self._queue.put_nowait(event)
            return
        except queue.Full:
            pass
        try:
            self._queue.get_nowait()
        except queue.Empty:
            pass
        if not self._closed:
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                pass

    def get(self, timeout: float | None = None) -> SSEEvent | None:
        if self._closed:
            return None
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while not self._closed:
            if deadline is None:
                wait_s = _POLL_SLICE_S
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return None
                wait_s = min(_POLL_SLICE_S, remaining)
            try:
                item = self._queue.get(timeout=wait_s)
            except queue.Empty:
                continue
            if item is None:
                return None
            return item
        return None

    def iter_frames(
        self,
        *,
        heartbeat_interval_s: float = 15.0,
        stop_event: threading.Event | None = None,
    ) -> Iterator[bytes]:
        heartbeats_enabled = heartbeat_interval_s > 0.0
        last_emit = time.monotonic()
        while not self._closed:
            if stop_event is not None and stop_event.is_set():
                break
            if heartbeats_enabled:
                elapsed = time.monotonic() - last_emit
                remaining = heartbeat_interval_s - elapsed
                if remaining <= 0.0:
                    hb_event = SSEEvent(
                        event="heartbeat",
                        data={"status": "heartbeat"},
                        event_id=f"hb-{next(self._heartbeat_seq)}",
                        timestamp_utc=_utc_now_iso(),
                    )
                    yield hb_event.format_sse().encode("utf-8")
                    last_emit = time.monotonic()
                    continue
                wait_s = min(_POLL_SLICE_S, remaining)
            else:
                wait_s = _POLL_SLICE_S
            event = self.get(timeout=wait_s)
            if event is not None:
                yield event.format_sse().encode("utf-8")
                last_emit = time.monotonic()

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            callback = self._on_close
            self._on_close = None
        # Wake any waiter blocked in queue.get().
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        if callback is not None:
            callback(self.subscriber_id)


class SSEEventBroker:
    def __init__(
        self,
        *,
        history_limit: int = 128,
        subscriber_queue_size: int = 256,
        scrubber: Callable[[Any], Any] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._history: deque[SSEEvent] = deque(maxlen=max(0, history_limit))
        self._subscriber_queue_size = max(1, subscriber_queue_size)
        self._scrubber = scrubber
        self._subscribers: dict[str, SSESubscription] = {}
        self._event_seq = itertools.count(1)
        self._sub_seq = itertools.count(1)

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def subscribe(self, *, replay_recent: int = 0) -> SSESubscription:
        with self._lock:
            sub_id = f"sub-{next(self._sub_seq)}"
            sub = SSESubscription(
                subscriber_id=sub_id,
                max_queue_size=self._subscriber_queue_size,
                on_close=self._remove_subscriber,
            )
            if replay_recent > 0 and self._history:
                replay_slice = list(self._history)[-replay_recent:]
                for event in replay_slice:
                    sub._enqueue(event)
            self._subscribers[sub_id] = sub
            return sub

    def _remove_subscriber(self, subscriber_id: str) -> None:
        with self._lock:
            self._subscribers.pop(subscriber_id, None)

    def unsubscribe(self, sub_or_id: SSESubscription | str) -> None:
        if isinstance(sub_or_id, SSESubscription):
            sub_id = sub_or_id.subscriber_id
            with self._lock:
                sub = self._subscribers.pop(sub_id, None)
            target = sub or sub_or_id
            target.close()
            return
        with self._lock:
            sub = self._subscribers.pop(sub_or_id, None)
        if sub is not None:
            sub.close()

    def publish(self, event: str, data: Mapping[str, Any] | None = None) -> SSEEvent:
        raw_data: dict[str, Any] = dict(data or {})
        if self._scrubber is not None:
            scrubbed = self._scrubber(raw_data)
            payload_data = dict(scrubbed) if isinstance(scrubbed, Mapping) else {"value": scrubbed}
        else:
            payload_data = raw_data
        with self._lock:
            seq = next(self._event_seq)
            sse_event = SSEEvent(
                event=event,
                data=payload_data,
                event_id=f"evt-{seq}",
                timestamp_utc=_utc_now_iso(),
            )
            self._history.append(sse_event)
            subscribers = list(self._subscribers.values())
        for sub in subscribers:
            sub._enqueue(sse_event)
        return sse_event

    def recent_events(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        with self._lock:
            events = list(self._history)[-limit:]
        return [event.to_dict() for event in events]

    def close_all(self) -> None:
        with self._lock:
            subscribers = list(self._subscribers.values())
            self._subscribers.clear()
        for sub in subscribers:
            sub.close()
