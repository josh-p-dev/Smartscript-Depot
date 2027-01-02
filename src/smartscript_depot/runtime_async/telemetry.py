"""Async streaming execution telemetry and cryptographic run receipts."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import math
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_str

PACK_RUN_TELEMETRY_SCHEMA_VERSION = "pack_run_telemetry.v1"
VALID_PQC_STATUSES = frozenset({"verified", "unsigned", "failed", "revoked"})

__all__ = [
    "PACK_RUN_TELEMETRY_SCHEMA_VERSION",
    "VALID_PQC_STATUSES",
    "AsyncExecutionTelemetry",
    "NodeLatencyStats",
    "PackRunTelemetryRecord",
    "PackTelemetrySummary",
    "PerPackTelemetryStats",
    "StreamingRunReceiptV1",
    "TelemetryIntegrityIssue",
    "TelemetryLoadResult",
    "append_pack_run_record",
    "canonical_json_dumps",
    "compute_sha256_digest",
    "compute_sha384_digest",
    "load_telemetry_records",
    "summarize_telemetry_records",
]


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing ``Z``."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def canonical_json_dumps(value: Any) -> str:
    """Serialize *value* into deterministic, compact canonical JSON."""
    return canonical_json_str(value)


def compute_sha256_digest(data: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest over *data*, excluding the ``sha256_digest`` key."""
    payload = {key: val for key, val in data.items() if key != "sha256_digest"}
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_sha384_digest(data: Mapping[str, Any]) -> str:
    """Compute SHA-384 hex digest over *data*, excluding the ``sha384_digest`` key."""
    payload = {key: val for key, val in data.items() if key != "sha384_digest"}
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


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


def _to_non_neg_int(value: Any, default: int = 0) -> int:
    """Coerce numeric *value* to non-negative int, rejecting booleans."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and math.isfinite(value):
        return max(0, int(value))
    return default


def _normalize_pqc_status(value: Any) -> str:
    """Validate and normalize PQC verification status."""
    status = str(value).strip().lower()
    if status not in VALID_PQC_STATUSES:
        allowed = ", ".join(sorted(VALID_PQC_STATUSES))
        msg = f"Invalid pqc_status {value!r}; expected one of: {allowed}"
        raise ValueError(msg)
    return status


@dataclass(frozen=True)
class PackRunTelemetryRecord:
    """SHA-384-sealed telemetry record for a single pack run."""

    run_id: str
    pack_id: str
    ok: bool
    verdict: str
    latency_ms: float
    timestamp_utc: str
    pqc_status: str = "unsigned"
    pqc_algorithm: str = ""
    pqc_key_id: str = ""
    total_nodes: int = 0
    completed_nodes: int = 0
    failed_nodes: int = 0
    cancelled_tasks: int = 0
    total_cost_usd: float = 0.0
    schema_version: str = PACK_RUN_TELEMETRY_SCHEMA_VERSION
    sha384_digest: str = ""

    def __post_init__(self) -> None:
        normalized_status = _normalize_pqc_status(self.pqc_status)
        object.__setattr__(self, "pqc_status", normalized_status)
        object.__setattr__(self, "latency_ms", max(0.0, _to_float(self.latency_ms, 0.0)))
        object.__setattr__(self, "total_cost_usd", max(0.0, _to_float(self.total_cost_usd, 0.0)))
        object.__setattr__(self, "total_nodes", _to_non_neg_int(self.total_nodes, 0))
        object.__setattr__(self, "completed_nodes", _to_non_neg_int(self.completed_nodes, 0))
        object.__setattr__(self, "failed_nodes", _to_non_neg_int(self.failed_nodes, 0))
        object.__setattr__(self, "cancelled_tasks", _to_non_neg_int(self.cancelled_tasks, 0))
        if not self.sha384_digest:
            digest = compute_sha384_digest(self.to_dict())
            object.__setattr__(self, "sha384_digest", digest)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "run_id": self.run_id,
            "pack_id": self.pack_id,
            "ok": self.ok,
            "verdict": self.verdict,
            "latency_ms": self.latency_ms,
            "timestamp_utc": self.timestamp_utc,
            "pqc_status": self.pqc_status,
            "pqc_algorithm": self.pqc_algorithm,
            "pqc_key_id": self.pqc_key_id,
            "total_nodes": self.total_nodes,
            "completed_nodes": self.completed_nodes,
            "failed_nodes": self.failed_nodes,
            "cancelled_tasks": self.cancelled_tasks,
            "total_cost_usd": self.total_cost_usd,
            "schema_version": self.schema_version,
            "sha384_digest": self.sha384_digest,
        }

    def verify_digest(self) -> bool:
        """Verify record integrity against its embedded SHA-384 digest."""
        if not self.sha384_digest:
            return False
        expected = compute_sha384_digest(self.to_dict())
        return hmac.compare_digest(expected, self.sha384_digest)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackRunTelemetryRecord:
        """Construct a record from a mapping, preserving its stored ``sha384_digest``."""
        if not isinstance(data, Mapping):
            msg = "PackRunTelemetryRecord payload must be a JSON object"
            raise TypeError(msg)
        schema = str(data.get("schema_version", PACK_RUN_TELEMETRY_SCHEMA_VERSION))
        if schema != PACK_RUN_TELEMETRY_SCHEMA_VERSION:
            msg = f"Unsupported PackRunTelemetryRecord schema_version: {schema!r}"
            raise ValueError(msg)
        run_id = str(data.get("run_id", "")).strip()
        pack_id = str(data.get("pack_id", "")).strip()
        if not run_id:
            msg = "PackRunTelemetryRecord missing required field 'run_id'"
            raise ValueError(msg)
        if not pack_id:
            msg = "PackRunTelemetryRecord missing required field 'pack_id'"
            raise ValueError(msg)
        raw_ok = data.get("ok")
        if not isinstance(raw_ok, bool):
            msg = "PackRunTelemetryRecord field 'ok' must be a boolean"
            raise TypeError(msg)
        verdict = str(data.get("verdict", "ALIGNED" if raw_ok else "FAILED"))
        timestamp_utc = str(data.get("timestamp_utc", "")).strip() or _utc_now_iso()
        stored_digest = str(data.get("sha384_digest", "")).strip()
        return cls(
            run_id=run_id,
            pack_id=pack_id,
            ok=raw_ok,
            verdict=verdict,
            latency_ms=_to_float(data.get("latency_ms", 0.0), 0.0),
            timestamp_utc=timestamp_utc,
            pqc_status=data.get("pqc_status", "unsigned"),
            pqc_algorithm=str(data.get("pqc_algorithm", "")),
            pqc_key_id=str(data.get("pqc_key_id", "")),
            total_nodes=_to_non_neg_int(data.get("total_nodes", 0), 0),
            completed_nodes=_to_non_neg_int(data.get("completed_nodes", 0), 0),
            failed_nodes=_to_non_neg_int(data.get("failed_nodes", 0), 0),
            cancelled_tasks=_to_non_neg_int(data.get("cancelled_tasks", 0), 0),
            total_cost_usd=_to_float(data.get("total_cost_usd", 0.0), 0.0),
            schema_version=schema,
            sha384_digest=stored_digest,
        )

    @classmethod
    def from_streaming_receipt(
        cls,
        receipt: StreamingRunReceiptV1 | Mapping[str, Any],
        *,
        pack_id: str,
        pqc_status: str = "unsigned",
        pqc_algorithm: str = "",
        pqc_key_id: str = "",
        timestamp_utc: str | None = None,
    ) -> PackRunTelemetryRecord:
        """Convert a ``StreamingRunReceiptV1`` (or its dict) into a SHA-384 telemetry record."""
        data: Mapping[str, Any]
        if isinstance(receipt, StreamingRunReceiptV1):
            data = receipt.to_dict()
        elif isinstance(receipt, Mapping):
            data = receipt
        else:
            msg = "receipt must be a StreamingRunReceiptV1 or mapping"
            raise TypeError(msg)

        clean_pack_id = pack_id.strip()
        if not clean_pack_id:
            msg = "pack_id must be a non-empty string"
            raise ValueError(msg)

        run_id = str(data.get("run_id", "")).strip() or uuid.uuid4().hex
        ok_val = bool(data.get("ok", False))
        verdict = str(data.get("verdict", "ALIGNED" if ok_val else "FAILED"))
        return cls(
            run_id=run_id,
            pack_id=clean_pack_id,
            ok=ok_val,
            verdict=verdict,
            latency_ms=_to_float(data.get("total_latency_ms", 0.0), 0.0),
            timestamp_utc=timestamp_utc.strip() if timestamp_utc else _utc_now_iso(),
            pqc_status=pqc_status,
            pqc_algorithm=pqc_algorithm,
            pqc_key_id=pqc_key_id,
            total_nodes=_to_non_neg_int(data.get("total_nodes", 0), 0),
            completed_nodes=_to_non_neg_int(data.get("completed_nodes", 0), 0),
            failed_nodes=_to_non_neg_int(data.get("failed_nodes", 0), 0),
            cancelled_tasks=_to_non_neg_int(data.get("cancelled_tasks", 0), 0),
            total_cost_usd=_to_float(data.get("total_cost_usd", 0.0), 0.0),
        )


@dataclass(frozen=True)
class TelemetryIntegrityIssue:
    """Describes a malformed record or failed cryptographic receipt check."""

    source: str
    reason: str
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "source": self.source,
            "reason": self.reason,
            "line_number": self.line_number,
        }


@dataclass(frozen=True)
class TelemetryLoadResult:
    """Loaded telemetry records alongside any fail-closed integrity or parse issues."""

    records: tuple[PackRunTelemetryRecord, ...]
    integrity_errors: tuple[TelemetryIntegrityIssue, ...]
    source_path: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "source_path": self.source_path,
            "records": [record.to_dict() for record in self.records],
            "integrity_errors": [issue.to_dict() for issue in self.integrity_errors],
        }


@dataclass(frozen=True)
class PerPackTelemetryStats:
    """Aggregated telemetry statistics for a single pack ID."""

    pack_id: str
    total_runs: int
    ok_runs: int
    failed_runs: int
    cancelled_tasks: int
    success_rate_pct: float
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    pqc_verified: int
    pqc_unsigned: int
    pqc_failed: int
    pqc_revoked: int
    total_cost_usd: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "pack_id": self.pack_id,
            "total_runs": self.total_runs,
            "ok_runs": self.ok_runs,
            "failed_runs": self.failed_runs,
            "cancelled_tasks": self.cancelled_tasks,
            "success_rate_pct": self.success_rate_pct,
            "min_ms": self.min_ms,
            "mean_ms": self.mean_ms,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "max_ms": self.max_ms,
            "pqc_verified": self.pqc_verified,
            "pqc_unsigned": self.pqc_unsigned,
            "pqc_failed": self.pqc_failed,
            "pqc_revoked": self.pqc_revoked,
            "total_cost_usd": self.total_cost_usd,
        }


@dataclass(frozen=True)
class PackTelemetrySummary:
    """Aggregate telemetry summary across one or more pack runs."""

    total_runs: int
    ok_runs: int
    failed_runs: int
    cancelled_tasks: int
    success_rate_pct: float
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    pqc_verified: int
    pqc_unsigned: int
    pqc_failed: int
    pqc_revoked: int
    pqc_algorithms: tuple[str, ...]
    receipts_integrity_ok: int
    receipts_integrity_failed: int
    integrity_errors: tuple[dict[str, Any], ...]
    total_cost_usd: float
    by_pack: dict[str, PerPackTelemetryStats]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "total_runs": self.total_runs,
            "ok_runs": self.ok_runs,
            "failed_runs": self.failed_runs,
            "cancelled_tasks": self.cancelled_tasks,
            "success_rate_pct": self.success_rate_pct,
            "min_ms": self.min_ms,
            "mean_ms": self.mean_ms,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "max_ms": self.max_ms,
            "pqc_verified": self.pqc_verified,
            "pqc_unsigned": self.pqc_unsigned,
            "pqc_failed": self.pqc_failed,
            "pqc_revoked": self.pqc_revoked,
            "pqc_algorithms": list(self.pqc_algorithms),
            "receipts_integrity_ok": self.receipts_integrity_ok,
            "receipts_integrity_failed": self.receipts_integrity_failed,
            "integrity_errors": [dict(err) for err in self.integrity_errors],
            "total_cost_usd": self.total_cost_usd,
            "by_pack": {pack_id: stats.to_dict() for pack_id, stats in self.by_pack.items()},
        }


def append_pack_run_record(path: str | Path, record: PackRunTelemetryRecord) -> Path:
    """Append a single ``PackRunTelemetryRecord`` as a canonical JSONL line."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = canonical_json_dumps(record.to_dict()) + "\n"
    with target.open("a", encoding="utf-8") as fh:
        fh.write(line)
    return target


def _parse_record_mapping(
    payload: Mapping[str, Any],
    *,
    source: str,
    line_number: int | None = None,
    fallback_pack_id: str = "unknown-pack",
    verify_source_digest: bool = True,
) -> tuple[PackRunTelemetryRecord | None, TelemetryIntegrityIssue | None]:
    """Parse either a ``PackRunTelemetryRecord`` or ``StreamingRunReceiptV1`` mapping."""
    schema = str(payload.get("schema_version", ""))
    if schema == "streaming_run_receipt.v1" or (
        "sha256_digest" in payload and "total_latency_ms" in payload
    ):
        stored_sha256 = str(payload.get("sha256_digest", "")).strip()
        issue: TelemetryIntegrityIssue | None = None
        if verify_source_digest:
            expected_sha256 = compute_sha256_digest(payload)
            if not stored_sha256 or not hmac.compare_digest(expected_sha256, stored_sha256):
                issue = TelemetryIntegrityIssue(
                    source=source,
                    reason="StreamingRunReceiptV1 SHA-256 digest mismatch",
                    line_number=line_number,
                )
        raw_pack = str(payload.get("pack_id", "")).strip() or fallback_pack_id
        record = PackRunTelemetryRecord.from_streaming_receipt(
            payload,
            pack_id=raw_pack,
            pqc_status=str(payload.get("pqc_status", "unsigned")),
            pqc_algorithm=str(payload.get("pqc_algorithm", "")),
            pqc_key_id=str(payload.get("pqc_key_id", "")),
            timestamp_utc=str(payload.get("timestamp_utc", "")).strip() or None,
        )
        return record, issue

    try:
        record = PackRunTelemetryRecord.from_dict(payload)
    except (TypeError, ValueError) as exc:
        return None, TelemetryIntegrityIssue(
            source=source,
            reason=str(exc),
            line_number=line_number,
        )
    return record, None


def _load_jsonl_file(
    file_path: Path,
    *,
    verify_source_digest: bool,
) -> tuple[list[PackRunTelemetryRecord], list[TelemetryIntegrityIssue]]:
    records: list[PackRunTelemetryRecord] = []
    errors: list[TelemetryIntegrityIssue] = []
    try:
        text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(
            TelemetryIntegrityIssue(
                source=str(file_path),
                reason=f"Failed to read telemetry file: {exc}",
            )
        )
        return records, errors

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append(
                TelemetryIntegrityIssue(
                    source=str(file_path),
                    reason=f"Malformed JSON line: {exc}",
                    line_number=line_no,
                )
            )
            continue
        if not isinstance(parsed, Mapping):
            errors.append(
                TelemetryIntegrityIssue(
                    source=str(file_path),
                    reason="Telemetry JSONL entry must be a JSON object",
                    line_number=line_no,
                )
            )
            continue
        record, issue = _parse_record_mapping(
            parsed,
            source=str(file_path),
            line_number=line_no,
            fallback_pack_id=file_path.stem or "unknown-pack",
            verify_source_digest=verify_source_digest,
        )
        if issue is not None:
            errors.append(issue)
        if record is not None:
            records.append(record)
    return records, errors


def _load_json_file(
    file_path: Path,
    *,
    verify_source_digest: bool,
) -> tuple[list[PackRunTelemetryRecord], list[TelemetryIntegrityIssue]]:
    records: list[PackRunTelemetryRecord] = []
    errors: list[TelemetryIntegrityIssue] = []
    try:
        parsed = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(
            TelemetryIntegrityIssue(
                source=str(file_path),
                reason=f"Malformed JSON receipt file: {exc}",
            )
        )
        return records, errors

    if not isinstance(parsed, Mapping):
        errors.append(
            TelemetryIntegrityIssue(
                source=str(file_path),
                reason="Receipt JSON file must contain a JSON object",
            )
        )
        return records, errors

    record, issue = _parse_record_mapping(
        parsed,
        source=str(file_path),
        fallback_pack_id=file_path.stem or "unknown-pack",
        verify_source_digest=verify_source_digest,
    )
    if issue is not None:
        errors.append(issue)
    if record is not None:
        records.append(record)
    return records, errors


def load_telemetry_records(
    source_path: str | Path,
    *,
    verify_source_digest: bool = True,
) -> TelemetryLoadResult:
    """Load telemetry records from a JSONL ledger, single JSON receipt, or directory.

    Malformed lines/files and tampered ``StreamingRunReceiptV1`` SHA-256 digests are
    recorded fail-closed in ``integrity_errors`` rather than fabricating metrics.
    """
    target = Path(source_path)
    if not target.exists():
        return TelemetryLoadResult(
            records=(),
            integrity_errors=(),
            source_path=str(target),
        )

    records: list[PackRunTelemetryRecord] = []
    errors: list[TelemetryIntegrityIssue] = []

    if target.is_dir():
        candidates = sorted(
            path
            for path in target.iterdir()
            if path.is_file() and path.suffix.lower() in {".json", ".jsonl"}
        )
        for child in candidates:
            if child.suffix.lower() == ".jsonl":
                child_records, child_errors = _load_jsonl_file(
                    child,
                    verify_source_digest=verify_source_digest,
                )
            else:
                child_records, child_errors = _load_json_file(
                    child,
                    verify_source_digest=verify_source_digest,
                )
            records.extend(child_records)
            errors.extend(child_errors)
    elif target.suffix.lower() == ".jsonl":
        file_records, file_errors = _load_jsonl_file(
            target,
            verify_source_digest=verify_source_digest,
        )
        records.extend(file_records)
        errors.extend(file_errors)
    elif target.suffix.lower() == ".json":
        file_records, file_errors = _load_json_file(
            target,
            verify_source_digest=verify_source_digest,
        )
        records.extend(file_records)
        errors.extend(file_errors)
    else:
        file_records, file_errors = _load_jsonl_file(
            target,
            verify_source_digest=verify_source_digest,
        )
        records.extend(file_records)
        errors.extend(file_errors)

    return TelemetryLoadResult(
        records=tuple(records),
        integrity_errors=tuple(errors),
        source_path=str(target),
    )


def _compute_latency_metrics(latencies: Sequence[float]) -> tuple[float, float, float, float, float, float]:
    """Return ``(min_ms, mean_ms, p50_ms, p95_ms, p99_ms, max_ms)``."""
    if not latencies:
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    samples = sorted(latencies)
    return (
        float(samples[0]),
        float(sum(samples) / len(samples)),
        _percentile(samples, 50.0),
        _percentile(samples, 95.0),
        _percentile(samples, 99.0),
        float(samples[-1]),
    )


def _build_pack_stats(pack_id: str, group: Sequence[PackRunTelemetryRecord]) -> PerPackTelemetryStats:
    total = len(group)
    ok_runs = sum(1 for rec in group if rec.ok)
    failed_runs = total - ok_runs
    cancelled_tasks = sum(rec.cancelled_tasks for rec in group)
    success_rate = round((ok_runs / total) * 100.0, 2) if total > 0 else 0.0
    min_ms, mean_ms, p50_ms, p95_ms, p99_ms, max_ms = _compute_latency_metrics(
        [rec.latency_ms for rec in group]
    )
    return PerPackTelemetryStats(
        pack_id=pack_id,
        total_runs=total,
        ok_runs=ok_runs,
        failed_runs=failed_runs,
        cancelled_tasks=cancelled_tasks,
        success_rate_pct=success_rate,
        min_ms=min_ms,
        mean_ms=mean_ms,
        p50_ms=p50_ms,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
        max_ms=max_ms,
        pqc_verified=sum(1 for rec in group if rec.pqc_status == "verified"),
        pqc_unsigned=sum(1 for rec in group if rec.pqc_status == "unsigned"),
        pqc_failed=sum(1 for rec in group if rec.pqc_status == "failed"),
        pqc_revoked=sum(1 for rec in group if rec.pqc_status == "revoked"),
        total_cost_usd=sum(rec.total_cost_usd for rec in group),
    )


def summarize_telemetry_records(
    records: Sequence[PackRunTelemetryRecord] | TelemetryLoadResult,
    *,
    pack_filter: str | None = None,
    verify_receipts: bool = True,
    last_n: int | None = None,
    integrity_errors: Sequence[TelemetryIntegrityIssue] = (),
) -> PackTelemetrySummary:
    """Aggregate telemetry records into latency percentiles, PQC counts, and per-pack stats."""
    if isinstance(records, TelemetryLoadResult):
        record_list = list(records.records)
        all_errors: list[TelemetryIntegrityIssue] = [*records.integrity_errors, *integrity_errors]
    else:
        record_list = list(records)
        all_errors = list(integrity_errors)

    if pack_filter:
        target_pack = pack_filter.strip()
        record_list = [rec for rec in record_list if rec.pack_id == target_pack]

    if last_n is not None:
        if last_n <= 0:
            msg = f"last_n must be a positive integer, got {last_n!r}"
            raise ValueError(msg)
        record_list = record_list[-last_n:]

    integrity_ok = 0
    integrity_failed = len(all_errors)
    error_dicts: list[dict[str, Any]] = [issue.to_dict() for issue in all_errors]
    if verify_receipts:
        for rec in record_list:
            if rec.verify_digest():
                integrity_ok += 1
            else:
                integrity_failed += 1
                error_dicts.append(
                    TelemetryIntegrityIssue(
                        source=f"run:{rec.run_id}",
                        reason=f"PackRunTelemetryRecord SHA-384 digest mismatch for pack {rec.pack_id!r}",
                    ).to_dict()
                )
    else:
        integrity_ok = len(record_list)

    total = len(record_list)
    ok_runs = sum(1 for rec in record_list if rec.ok)
    failed_runs = total - ok_runs
    cancelled_tasks = sum(rec.cancelled_tasks for rec in record_list)
    success_rate = round((ok_runs / total) * 100.0, 2) if total > 0 else 0.0
    min_ms, mean_ms, p50_ms, p95_ms, p99_ms, max_ms = _compute_latency_metrics(
        [rec.latency_ms for rec in record_list]
    )
    algorithms = tuple(
        sorted({rec.pqc_algorithm for rec in record_list if rec.pqc_algorithm.strip()})
    )

    grouped: dict[str, list[PackRunTelemetryRecord]] = {}
    for rec in record_list:
        grouped.setdefault(rec.pack_id, []).append(rec)
    by_pack = {
        pack_id: _build_pack_stats(pack_id, grouped[pack_id])
        for pack_id in sorted(grouped)
    }

    return PackTelemetrySummary(
        total_runs=total,
        ok_runs=ok_runs,
        failed_runs=failed_runs,
        cancelled_tasks=cancelled_tasks,
        success_rate_pct=success_rate,
        min_ms=min_ms,
        mean_ms=mean_ms,
        p50_ms=p50_ms,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
        max_ms=max_ms,
        pqc_verified=sum(1 for rec in record_list if rec.pqc_status == "verified"),
        pqc_unsigned=sum(1 for rec in record_list if rec.pqc_status == "unsigned"),
        pqc_failed=sum(1 for rec in record_list if rec.pqc_status == "failed"),
        pqc_revoked=sum(1 for rec in record_list if rec.pqc_status == "revoked"),
        pqc_algorithms=algorithms,
        receipts_integrity_ok=integrity_ok,
        receipts_integrity_failed=integrity_failed,
        integrity_errors=tuple(error_dicts),
        total_cost_usd=sum(rec.total_cost_usd for rec in record_list),
        by_pack=by_pack,
    )
