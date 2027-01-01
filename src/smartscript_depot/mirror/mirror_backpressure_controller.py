"""Multi-tenant pack mirror quota and 429/Retry-After backpressure controller.

Provides per-(tenant_id, mirror_id) adaptive AIMD pacing, HTTP 429 and
``Retry-After`` compliance (numeric delay-seconds and HTTP-date formats),
timeout and high-latency multiplicative decrease, and fail-closed tenant
isolation using strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

DEFAULT_INITIAL_RATE = 4.0
DEFAULT_ADDITIVE_INCREASE = 0.5
DEFAULT_DECREASE_FACTOR = 0.5
DEFAULT_MIN_RATE = 0.1
DEFAULT_BASE_BACKOFF_SECONDS = 1.0
DEFAULT_HIGH_LATENCY_THRESHOLD_MS = 1000.0
HTTP_STATUS_TOO_MANY_REQUESTS = 429
HTTP_OK_MIN = 200
HTTP_OK_MAX = 299


@dataclass
class TenantQuotaWindow:
    """Adaptive per-tenant, per-mirror pacing and backoff state."""

    tenant_id: str
    mirror_id: str
    current_rate: float = DEFAULT_INITIAL_RATE
    min_delay_seconds: float = 1.0 / DEFAULT_INITIAL_RATE
    retry_until_epoch: float = 0.0
    consecutive_ok_count: int = 0
    consecutive_429_count: int = 0
    last_status_code: int | None = None
    last_latency_ms: float | None = None
    updated_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "mirror_id": self.mirror_id,
            "current_rate": self.current_rate,
            "min_delay_seconds": self.min_delay_seconds,
            "retry_until_epoch": self.retry_until_epoch,
            "consecutive_ok_count": self.consecutive_ok_count,
            "consecutive_429_count": self.consecutive_429_count,
            "last_status_code": self.last_status_code,
            "last_latency_ms": self.last_latency_ms,
            "updated_at_utc": self.updated_at_utc,
        }


@dataclass(frozen=True)
class BackpressureDecision:
    """Immutable admission/pacing decision for a single (tenant_id, mirror_id)."""

    allow: bool
    wait_seconds: float
    recommended_rate: float
    retry_after_seconds: float
    reason: str
    tenant_id: str
    mirror_id: str
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "wait_seconds": self.wait_seconds,
            "recommended_rate": self.recommended_rate,
            "retry_after_seconds": self.retry_after_seconds,
            "reason": self.reason,
            "tenant_id": self.tenant_id,
            "mirror_id": self.mirror_id,
            "timestamp_utc": self.timestamp_utc,
        }


def _is_valid_identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _resolve_now_epoch(now_epoch: float | None) -> float:
    if (
        now_epoch is not None
        and not isinstance(now_epoch, bool)
        and math.isfinite(now_epoch)
    ):
        return float(now_epoch)
    return datetime.now(UTC).timestamp()


def _format_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat()


def _compute_exponential_backoff(base_seconds: float, consecutive_429s: int) -> float:
    exponent = max(0, consecutive_429s - 1)
    try:
        delay = base_seconds * (2.0**exponent)
    except OverflowError:
        return math.inf
    return delay if math.isfinite(delay) else base_seconds


def extract_retry_after_header(
    headers: Mapping[str, Any] | None,
) -> str | None:
    """Extract ``Retry-After`` case-insensitively from HTTP headers."""
    if headers is None:
        return None
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == "retry-after":
                if value is None or isinstance(value, bool):
                    return None
                return str(value)
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        value = getter("Retry-After")
        if value is None:
            value = getter("retry-after")
        if value is None or isinstance(value, bool):
            return None
        return str(value)
    return None


def parse_retry_after_header(
    value: str | float | None,
    *,
    now_epoch: float | None = None,
) -> float | None:
    """Parse an HTTP ``Retry-After`` header value into remaining seconds.

    Supports both numeric delay-seconds (``int``, ``float``, numeric ``str``)
    and HTTP-date strings via ``email.utils.parsedate_to_datetime``. Returns
    ``None`` for missing, empty, malformed, negative, or non-finite values.
    Past HTTP-dates clamp to ``0.0``.
    """
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, int | float):
        numeric = float(value)
        if not math.isfinite(numeric) or numeric < 0.0:
            return None
        return numeric

    if not isinstance(value, str):
        return None

    stripped = value.strip()
    if not stripped:
        return None

    try:
        numeric = float(stripped)
    except ValueError:
        pass
    else:
        if not math.isfinite(numeric) or numeric < 0.0:
            return None
        return numeric

    try:
        parsed_dt = parsedate_to_datetime(stripped)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None

    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=UTC)

    reference_epoch = _resolve_now_epoch(now_epoch)
    remaining = parsed_dt.timestamp() - reference_epoch
    return max(0.0, remaining)


def evaluate_mirror_backpressure(
    tenant_id: str,
    mirror_id: str,
    windows: MutableMapping[tuple[str, str], TenantQuotaWindow]
    | TenantQuotaWindow
    | None = None,
    *,
    status_code: int | None = None,
    retry_after: str | float | None = None,
    latency_ms: float | None = None,
    timed_out: bool = False,
    now_epoch: float | None = None,
    initial_rate: float = DEFAULT_INITIAL_RATE,
    additive_increase: float = DEFAULT_ADDITIVE_INCREASE,
    decrease_factor: float = DEFAULT_DECREASE_FACTOR,
    min_rate: float = DEFAULT_MIN_RATE,
    base_backoff_seconds: float = DEFAULT_BASE_BACKOFF_SECONDS,
    high_latency_threshold_ms: float = DEFAULT_HIGH_LATENCY_THRESHOLD_MS,
) -> BackpressureDecision:
    """Evaluate admission and adaptive AIMD pacing for ``(tenant_id, mirror_id)``.

    Fails closed without mutating any healthy tenant window when ``tenant_id``
    or ``mirror_id`` is invalid or when a mismatched single ``TenantQuotaWindow``
    is supplied.
    """
    now = _resolve_now_epoch(now_epoch)
    timestamp = _format_utc(now)

    if not _is_valid_identifier(tenant_id) or not _is_valid_identifier(mirror_id):
        return BackpressureDecision(
            allow=False,
            wait_seconds=0.0,
            recommended_rate=0.0,
            retry_after_seconds=0.0,
            reason="INVALID_TENANT_OR_MIRROR_ID",
            tenant_id=tenant_id if isinstance(tenant_id, str) else "",
            mirror_id=mirror_id if isinstance(mirror_id, str) else "",
            timestamp_utc=timestamp,
        )

    eff_min_rate = (
        float(min_rate)
        if (not isinstance(min_rate, bool) and math.isfinite(min_rate) and min_rate > 0.0)
        else DEFAULT_MIN_RATE
    )
    eff_initial_rate = (
        float(initial_rate)
        if (
            not isinstance(initial_rate, bool)
            and math.isfinite(initial_rate)
            and initial_rate > 0.0
        )
        else DEFAULT_INITIAL_RATE
    )
    eff_initial_rate = max(eff_min_rate, eff_initial_rate)
    eff_add = (
        float(additive_increase)
        if (
            not isinstance(additive_increase, bool)
            and math.isfinite(additive_increase)
            and additive_increase > 0.0
        )
        else DEFAULT_ADDITIVE_INCREASE
    )
    eff_dec = (
        float(decrease_factor)
        if (
            not isinstance(decrease_factor, bool)
            and math.isfinite(decrease_factor)
            and 0.0 < decrease_factor < 1.0
        )
        else DEFAULT_DECREASE_FACTOR
    )
    eff_base_backoff = (
        float(base_backoff_seconds)
        if (
            not isinstance(base_backoff_seconds, bool)
            and math.isfinite(base_backoff_seconds)
            and base_backoff_seconds > 0.0
        )
        else DEFAULT_BASE_BACKOFF_SECONDS
    )
    eff_high_latency = (
        float(high_latency_threshold_ms)
        if (
            not isinstance(high_latency_threshold_ms, bool)
            and math.isfinite(high_latency_threshold_ms)
            and high_latency_threshold_ms > 0.0
        )
        else DEFAULT_HIGH_LATENCY_THRESHOLD_MS
    )

    key = (tenant_id, mirror_id)
    if isinstance(windows, TenantQuotaWindow):
        if (windows.tenant_id, windows.mirror_id) != key:
            return BackpressureDecision(
                allow=False,
                wait_seconds=0.0,
                recommended_rate=0.0,
                retry_after_seconds=0.0,
                reason="TENANT_WINDOW_MISMATCH",
                tenant_id=tenant_id,
                mirror_id=mirror_id,
                timestamp_utc=timestamp,
            )
        window = windows
    elif isinstance(windows, MutableMapping):
        window = windows.get(key)
        if window is None:
            window = TenantQuotaWindow(
                tenant_id=tenant_id,
                mirror_id=mirror_id,
                current_rate=eff_initial_rate,
                min_delay_seconds=1.0 / eff_initial_rate,
                updated_at_utc=timestamp,
            )
            windows[key] = window
    else:
        window = TenantQuotaWindow(
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            current_rate=eff_initial_rate,
            min_delay_seconds=1.0 / eff_initial_rate,
            updated_at_utc=timestamp,
        )

    parsed_retry_after = parse_retry_after_header(retry_after, now_epoch=now)
    valid_latency = (
        latency_ms is not None
        and not isinstance(latency_ms, bool)
        and math.isfinite(latency_ms)
        and latency_ms >= 0.0
    )
    is_high_latency = valid_latency and float(latency_ms) > eff_high_latency

    if status_code == HTTP_STATUS_TOO_MANY_REQUESTS:
        window.consecutive_429_count += 1
        window.consecutive_ok_count = 0
        window.current_rate = max(eff_min_rate, window.current_rate * eff_dec)
        window.min_delay_seconds = 1.0 / window.current_rate
        window.last_status_code = status_code
        if valid_latency:
            window.last_latency_ms = float(latency_ms)
        window.updated_at_utc = timestamp

        exp_backoff = _compute_exponential_backoff(
            eff_base_backoff, window.consecutive_429_count
        )
        retry_after_seconds = (
            parsed_retry_after if parsed_retry_after is not None else 0.0
        )
        backoff_seconds = (
            max(exp_backoff, retry_after_seconds)
            if (parsed_retry_after is not None and parsed_retry_after > 0.0)
            else exp_backoff
        )
        window.retry_until_epoch = max(window.retry_until_epoch, now + backoff_seconds)
        wait_seconds = max(0.0, window.retry_until_epoch - now)
        reason = (
            "HTTP_429_RETRY_AFTER"
            if parsed_retry_after is not None
            else "HTTP_429_BACKOFF"
        )
        return BackpressureDecision(
            allow=False,
            wait_seconds=wait_seconds,
            recommended_rate=window.current_rate,
            retry_after_seconds=retry_after_seconds,
            reason=reason,
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            timestamp_utc=timestamp,
        )

    if timed_out:
        window.consecutive_ok_count = 0
        window.current_rate = max(eff_min_rate, window.current_rate * eff_dec)
        window.min_delay_seconds = 1.0 / window.current_rate
        if status_code is not None:
            window.last_status_code = status_code
        if valid_latency:
            window.last_latency_ms = float(latency_ms)
        window.updated_at_utc = timestamp

        retry_after_seconds = (
            parsed_retry_after if parsed_retry_after is not None else 0.0
        )
        backoff_seconds = max(eff_base_backoff, retry_after_seconds)
        window.retry_until_epoch = max(window.retry_until_epoch, now + backoff_seconds)
        wait_seconds = max(0.0, window.retry_until_epoch - now)
        return BackpressureDecision(
            allow=False,
            wait_seconds=wait_seconds,
            recommended_rate=window.current_rate,
            retry_after_seconds=retry_after_seconds,
            reason="MIRROR_TIMEOUT_BACKOFF",
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            timestamp_utc=timestamp,
        )

    if now < window.retry_until_epoch:
        if status_code is not None:
            window.last_status_code = status_code
        if valid_latency:
            window.last_latency_ms = float(latency_ms)
        window.updated_at_utc = timestamp
        wait_seconds = window.retry_until_epoch - now
        return BackpressureDecision(
            allow=False,
            wait_seconds=wait_seconds,
            recommended_rate=window.current_rate,
            retry_after_seconds=parsed_retry_after if parsed_retry_after is not None else 0.0,
            reason="BACKOFF_ACTIVE",
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            timestamp_utc=timestamp,
        )

    if is_high_latency:
        window.consecutive_ok_count = 0
        window.current_rate = max(eff_min_rate, window.current_rate * eff_dec)
        window.min_delay_seconds = 1.0 / window.current_rate
        if status_code is not None:
            window.last_status_code = status_code
        window.last_latency_ms = float(latency_ms)
        window.updated_at_utc = timestamp
        return BackpressureDecision(
            allow=True,
            wait_seconds=window.min_delay_seconds,
            recommended_rate=window.current_rate,
            retry_after_seconds=0.0,
            reason="HIGH_LATENCY_SLOWDOWN",
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            timestamp_utc=timestamp,
        )

    if status_code is not None and HTTP_OK_MIN <= status_code <= HTTP_OK_MAX:
        window.consecutive_ok_count += 1
        window.consecutive_429_count = 0
        window.current_rate = window.current_rate + eff_add
        window.min_delay_seconds = 1.0 / window.current_rate
        window.last_status_code = status_code
        if valid_latency:
            window.last_latency_ms = float(latency_ms)
        window.updated_at_utc = timestamp
        return BackpressureDecision(
            allow=True,
            wait_seconds=0.0,
            recommended_rate=window.current_rate,
            retry_after_seconds=0.0,
            reason="OK_AIMD_RECOVERY",
            tenant_id=tenant_id,
            mirror_id=mirror_id,
            timestamp_utc=timestamp,
        )

    if status_code is not None:
        window.last_status_code = status_code
    if valid_latency:
        window.last_latency_ms = float(latency_ms)
    window.updated_at_utc = timestamp
    return BackpressureDecision(
        allow=True,
        wait_seconds=0.0,
        recommended_rate=window.current_rate,
        retry_after_seconds=0.0,
        reason="ALLOW",
        tenant_id=tenant_id,
        mirror_id=mirror_id,
        timestamp_utc=timestamp,
    )


class MirrorBackpressureController:
    """Stateful, thread-safe controller isolating quota windows across ``(tenant_id, mirror_id)``."""

    def __init__(
        self,
        *,
        initial_rate: float = DEFAULT_INITIAL_RATE,
        additive_increase: float = DEFAULT_ADDITIVE_INCREASE,
        decrease_factor: float = DEFAULT_DECREASE_FACTOR,
        min_rate: float = DEFAULT_MIN_RATE,
        base_backoff_seconds: float = DEFAULT_BASE_BACKOFF_SECONDS,
        high_latency_threshold_ms: float = DEFAULT_HIGH_LATENCY_THRESHOLD_MS,
    ) -> None:
        self._lock = threading.RLock()
        self._windows: dict[tuple[str, str], TenantQuotaWindow] = {}
        self.initial_rate = initial_rate
        self.additive_increase = additive_increase
        self.decrease_factor = decrease_factor
        self.min_rate = min_rate
        self.base_backoff_seconds = base_backoff_seconds
        self.high_latency_threshold_ms = high_latency_threshold_ms

    @property
    def windows(self) -> dict[tuple[str, str], TenantQuotaWindow]:
        return self._windows

    def snapshot_window(
        self,
        tenant_id: str,
        mirror_id: str,
    ) -> TenantQuotaWindow | None:
        """Return a thread-safe copy of the quota window for ``(tenant_id, mirror_id)``."""
        with self._lock:
            window = self._windows.get((tenant_id, mirror_id))
            if window is None:
                return None
            return TenantQuotaWindow(**window.to_dict())

    def evaluate(
        self,
        tenant_id: str,
        mirror_id: str,
        *,
        status_code: int | None = None,
        retry_after: str | float | None = None,
        latency_ms: float | None = None,
        timed_out: bool = False,
        now_epoch: float | None = None,
    ) -> BackpressureDecision:
        with self._lock:
            return evaluate_mirror_backpressure(
                tenant_id,
                mirror_id,
                self._windows,
                status_code=status_code,
                retry_after=retry_after,
                latency_ms=latency_ms,
                timed_out=timed_out,
                now_epoch=now_epoch,
                initial_rate=self.initial_rate,
                additive_increase=self.additive_increase,
                decrease_factor=self.decrease_factor,
                min_rate=self.min_rate,
                base_backoff_seconds=self.base_backoff_seconds,
                high_latency_threshold_ms=self.high_latency_threshold_ms,
            )

    def evaluate_http_response(
        self,
        tenant_id: str,
        mirror_id: str,
        status_code: int | None,
        headers: Mapping[str, Any] | None = None,
        latency_ms: float | None = None,
        timed_out: bool = False,
        now_epoch: float | None = None,
    ) -> BackpressureDecision:
        """Extract ``Retry-After`` from HTTP headers and evaluate backpressure."""
        retry_after = extract_retry_after_header(headers)
        return self.evaluate(
            tenant_id,
            mirror_id,
            status_code=status_code,
            retry_after=retry_after,
            latency_ms=latency_ms,
            timed_out=timed_out,
            now_epoch=now_epoch,
        )


__all__ = [
    "DEFAULT_ADDITIVE_INCREASE",
    "DEFAULT_BASE_BACKOFF_SECONDS",
    "DEFAULT_DECREASE_FACTOR",
    "DEFAULT_HIGH_LATENCY_THRESHOLD_MS",
    "DEFAULT_INITIAL_RATE",
    "DEFAULT_MIN_RATE",
    "HTTP_OK_MAX",
    "HTTP_OK_MIN",
    "HTTP_STATUS_TOO_MANY_REQUESTS",
    "BackpressureDecision",
    "MirrorBackpressureController",
    "TenantQuotaWindow",
    "evaluate_mirror_backpressure",
    "extract_retry_after_header",
    "parse_retry_after_header",
]
