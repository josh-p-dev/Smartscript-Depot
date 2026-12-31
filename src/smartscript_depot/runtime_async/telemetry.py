"""Async streaming execution telemetry and cryptographic run receipts."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import math
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.canonical import canonical_json_str

__all__ = [
    "AsyncExecutionTelemetry",
    "NodeLatencyStats",
    "StreamingRunReceiptV1",
    "canonical_json_dumps",
    "compute_sha256_digest",
]


def canonical_json_dumps(value: Any) -> str:
    """Serialize *value* into deterministic, compact canonical JSON."""
    return canonical_json_str(value)


def compute_sha256_digest(data: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest over *data*, excluding the ``sha256_digest`` key."""
    payload = {key: val for key, val in data.items() if key != "sha256_digest"}
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile in ``[0, 100]`` over a sorted list."""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (n - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(sorted_values[low])
    weight = rank - low
    return float(sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight)


def _to_float(value: Any, default: float = 0.0) -> float:
    """Coerce numeric *value* to float, returning *default* if non-numeric or bool."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        result = float(value)
        return result if math.isfinite(result) else default
    return default


def _extract_field(obj: Any, name: str, default: Any = None) -> Any:
    """Read *name* from either a Mapping or an arbitrary object."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


@dataclass(frozen=True)
class NodeLatencyStats:
    """Per-node latency percentiles, outcome counts, and accumulated cost."""

    node_id: str
    count: int
    ok_count: int
    error_count: int
    cancelled_count: int
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    total_cost_usd: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "node_id": self.node_id,
            "count": self.count,
            "ok_count": self.ok_count,
            "error_count": self.error_count,
            "cancelled_count": self.cancelled_count,
            "min_ms": self.min_ms,
            "mean_ms": self.mean_ms,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "max_ms": self.max_ms,
            "total_cost_usd": self.total_cost_usd,
        }


@dataclass(frozen=True)
class StreamingRunReceiptV1:
    """Immutable, SHA-256-sealed telemetry receipt for an async streaming run."""

    run_id: str
    ok: bool
    verdict: str
    total_events: int
    total_nodes: int
    completed_nodes: int
    failed_nodes: int
    cancelled_tasks: int
    cancellation_saved_ms: float
    inflight_high_water: int
    total_latency_ms: float
    first_event_latency_ms: float
    total_cost_usd: float
    node_stats: dict[str, dict[str, Any]]
    backpressure_history: list[dict[str, Any]]
    schema_version: str = "streaming_run_receipt.v1"
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            digest = compute_sha256_digest(self.to_dict())
            object.__setattr__(self, "sha256_digest", digest)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "run_id": self.run_id,
            "ok": self.ok,
            "verdict": self.verdict,
            "total_events": self.total_events,
            "total_nodes": self.total_nodes,
            "completed_nodes": self.completed_nodes,
            "failed_nodes": self.failed_nodes,
            "cancelled_tasks": self.cancelled_tasks,
            "cancellation_saved_ms": self.cancellation_saved_ms,
            "inflight_high_water": self.inflight_high_water,
            "total_latency_ms": self.total_latency_ms,
            "first_event_latency_ms": self.first_event_latency_ms,
            "total_cost_usd": self.total_cost_usd,
            "node_stats": self.node_stats,
            "backpressure_history": self.backpressure_history,
            "schema_version": self.schema_version,
            "sha256_digest": self.sha256_digest,
        }

    def verify_digest(self) -> bool:
        """Verify receipt integrity against its embedded SHA-256 digest."""
        expected = compute_sha256_digest(self.to_dict())
        return hmac.compare_digest(expected, self.sha256_digest)


class _NodeBucket:
    """Mutable internal accumulator for a single node's telemetry."""

    __slots__ = ("cancelled_count", "error_count", "latencies_ms", "ok_count", "total_cost_usd")

    def __init__(self) -> None:
        self.latencies_ms: list[float] = []
        self.ok_count: int = 0
        self.error_count: int = 0
        self.cancelled_count: int = 0
        self.total_cost_usd: float = 0.0


class AsyncExecutionTelemetry:
    """Collects per-node latency histograms, backpressure history, and run receipts."""

    def __init__(self, *, run_id: str | None = None) -> None:
        self._run_id: str = run_id if run_id else uuid.uuid4().hex
        self._start_perf: float = time.perf_counter()
        self._inflight: int = 0
        self._inflight_high_water: int = 0
        self._total_events: int = 0
        self._cancelled_tasks: int = 0
        self._cancellation_saved_ms: float = 0.0
        self._backpressure_history: list[dict[str, Any]] = []
        self._total_cost_usd: float = 0.0
        self._first_event_latency_ms: float = 0.0
        self._first_event_recorded: bool = False
        self._nodes: dict[str, _NodeBucket] = {}
        self._active_node_counts: dict[str, int] = {}

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def inflight_high_water(self) -> int:
        return self._inflight_high_water

    @property
    def total_events(self) -> int:
        return self._total_events

    @property
    def cancelled_tasks(self) -> int:
        return self._cancelled_tasks

    @property
    def cancellation_saved_ms(self) -> float:
        return self._cancellation_saved_ms

    @property
    def backpressure_history(self) -> list[dict[str, Any]]:
        return [dict(entry) for entry in self._backpressure_history]

    @property
    def total_cost_usd(self) -> float:
        return self._total_cost_usd

    @property
    def first_event_latency_ms(self) -> float:
        return self._first_event_latency_ms

    def _get_or_create_bucket(self, node_id: str) -> _NodeBucket:
        bucket = self._nodes.get(node_id)
        if bucket is None:
            bucket = _NodeBucket()
            self._nodes[node_id] = bucket
        return bucket

    def update_inflight_high_water(self, inflight: int) -> None:
        """Update the observed in-flight high-water mark."""
        self._inflight_high_water = max(self._inflight_high_water, inflight)

    def record_node_start(self, node_id: str) -> None:
        """Record that *node_id* has started executing."""
        self._get_or_create_bucket(node_id)
        if node_id:
            self._active_node_counts[node_id] = self._active_node_counts.get(node_id, 0) + 1
        self._inflight += 1
        self.update_inflight_high_water(self._inflight)

    def release_active_node(self, node_id: str) -> bool:
        """Decrement active tracking for *node_id* if currently running; return True if released."""
        if not node_id:
            return False
        active = self._active_node_counts.get(node_id, 0)
        if active <= 0:
            return False
        if active == 1:
            del self._active_node_counts[node_id]
        else:
            self._active_node_counts[node_id] = active - 1
        self._inflight = max(0, self._inflight - 1)
        return True

    def record_node_done(
        self,
        node_id: str,
        latency_ms: float,
        *,
        ok: bool = True,
        cost_usd: float = 0.0,
    ) -> None:
        """Record completion of *node_id* with latency, outcome, and cost."""
        if not self.release_active_node(node_id):
            self._inflight = max(0, self._inflight - 1)
        bucket = self._get_or_create_bucket(node_id)
        safe_latency = max(0.0, _to_float(latency_ms, 0.0))
        safe_cost = max(0.0, _to_float(cost_usd, 0.0))
        bucket.latencies_ms.append(safe_latency)
        if ok:
            bucket.ok_count += 1
        else:
            bucket.error_count += 1
        bucket.total_cost_usd += safe_cost
        self._total_cost_usd += safe_cost

    def record_backpressure(self, adjustment: Any) -> None:
        """Record a backpressure adjustment (dataclass, object with ``to_dict``, or Mapping)."""
        if isinstance(adjustment, Mapping):
            entry = dict(adjustment)
        elif hasattr(adjustment, "to_dict") and callable(adjustment.to_dict):
            entry = dict(adjustment.to_dict())
        elif dataclasses.is_dataclass(adjustment) and not isinstance(adjustment, type):
            entry = dataclasses.asdict(adjustment)
        else:
            entry = {"value": adjustment}
        self._backpressure_history.append(entry)

    def record_cancellation(self, node_id: str, *, saved_ms: float = 0.0) -> None:
        """Record cancellation of *node_id* and estimated milliseconds saved."""
        self.release_active_node(node_id)
        self._cancelled_tasks += 1
        safe_saved = max(0.0, _to_float(saved_ms, 0.0))
        self._cancellation_saved_ms += safe_saved
        if node_id:
            bucket = self._get_or_create_bucket(node_id)
            bucket.cancelled_count += 1

    def record_event(self, event: Any) -> None:
        """Record a duck-typed stream event (``StreamEventV1`` or ``Mapping``)."""
        self._total_events += 1
        if not self._first_event_recorded:
            self._first_event_recorded = True
            self._first_event_latency_ms = max(0.0, (time.perf_counter() - self._start_perf) * 1000.0)

        event_type = _extract_field(event, "event_type", "")
        raw_payload = _extract_field(event, "payload", None)
        payload: Mapping[str, Any] = raw_payload if isinstance(raw_payload, Mapping) else {}
        node_id = _extract_field(event, "node_id", None) or payload.get("node_id") or ""

        if event_type == "node_start":
            if node_id:
                self.record_node_start(str(node_id))
            else:
                self._inflight += 1
                self.update_inflight_high_water(self._inflight)
        elif event_type == "node_done":
            latency_val = payload.get("latency_ms", _extract_field(event, "latency_ms", 0.0))
            ok_val = payload.get("ok", _extract_field(event, "ok", True))
            cost_val = payload.get("cost_usd", _extract_field(event, "cost_usd", 0.0))
            self.record_node_done(
                str(node_id),
                _to_float(latency_val, 0.0),
                ok=bool(ok_val),
                cost_usd=_to_float(cost_val, 0.0),
            )
        elif event_type == "backpressure_adjust":
            self.record_backpressure(dict(payload) if payload else event)
        elif event_type == "task_cancelled":
            saved_val = payload.get("saved_ms", _extract_field(event, "saved_ms", 0.0))
            self.record_cancellation(str(node_id), saved_ms=_to_float(saved_val, 0.0))

    def node_histogram(self, node_id: str) -> NodeLatencyStats:
        """Compute latency percentile statistics for *node_id*."""
        bucket = self._nodes.get(node_id)
        if bucket is None:
            return NodeLatencyStats(
                node_id=node_id,
                count=0,
                ok_count=0,
                error_count=0,
                cancelled_count=0,
                min_ms=0.0,
                mean_ms=0.0,
                p50_ms=0.0,
                p95_ms=0.0,
                p99_ms=0.0,
                max_ms=0.0,
                total_cost_usd=0.0,
            )

        samples = sorted(bucket.latencies_ms)
        count = len(samples)
        if count == 0:
            min_ms = mean_ms = p50_ms = p95_ms = p99_ms = max_ms = 0.0
        else:
            min_ms = float(samples[0])
            max_ms = float(samples[-1])
            mean_ms = float(sum(samples) / count)
            p50_ms = _percentile(samples, 50.0)
            p95_ms = _percentile(samples, 95.0)
            p99_ms = _percentile(samples, 99.0)

        return NodeLatencyStats(
            node_id=node_id,
            count=count,
            ok_count=bucket.ok_count,
            error_count=bucket.error_count,
            cancelled_count=bucket.cancelled_count,
            min_ms=min_ms,
            mean_ms=mean_ms,
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            p99_ms=p99_ms,
            max_ms=max_ms,
            total_cost_usd=bucket.total_cost_usd,
        )

    def all_node_histograms(self) -> dict[str, NodeLatencyStats]:
        """Return latency statistics for every observed node."""
        return {node_id: self.node_histogram(node_id) for node_id in sorted(self._nodes)}

    def finalize(self, *, ok: bool = True, verdict: str = "ALIGNED") -> StreamingRunReceiptV1:
        """Finalize the run and produce a SHA-256-sealed ``StreamingRunReceiptV1``."""
        total_latency_ms = max(0.0, (time.perf_counter() - self._start_perf) * 1000.0)
        histograms = self.all_node_histograms()
        node_stats = {node_id: stats.to_dict() for node_id, stats in histograms.items()}
        completed_nodes = sum(bucket.ok_count for bucket in self._nodes.values())
        failed_nodes = sum(bucket.error_count for bucket in self._nodes.values())

        return StreamingRunReceiptV1(
            run_id=self._run_id,
            ok=ok,
            verdict=verdict,
            total_events=self._total_events,
            total_nodes=len(self._nodes),
            completed_nodes=completed_nodes,
            failed_nodes=failed_nodes,
            cancelled_tasks=self._cancelled_tasks,
            cancellation_saved_ms=self._cancellation_saved_ms,
            inflight_high_water=self._inflight_high_water,
            total_latency_ms=total_latency_ms,
            first_event_latency_ms=self._first_event_latency_ms,
            total_cost_usd=self._total_cost_usd,
            node_stats=node_stats,
            backpressure_history=self.backpressure_history,
        )

    def snapshot(self) -> dict[str, Any]:
        """Return a non-finalized point-in-time snapshot of telemetry state."""
        elapsed_ms = max(0.0, (time.perf_counter() - self._start_perf) * 1000.0)
        histograms = self.all_node_histograms()
        return {
            "run_id": self._run_id,
            "inflight": self._inflight,
            "inflight_high_water": self._inflight_high_water,
            "total_events": self._total_events,
            "total_nodes": len(self._nodes),
            "cancelled_tasks": self._cancelled_tasks,
            "cancellation_saved_ms": self._cancellation_saved_ms,
            "elapsed_ms": elapsed_ms,
            "first_event_latency_ms": self._first_event_latency_ms,
            "total_cost_usd": self._total_cost_usd,
            "node_stats": {node_id: stats.to_dict() for node_id, stats in histograms.items()},
            "backpressure_history": self.backpressure_history,
        }
