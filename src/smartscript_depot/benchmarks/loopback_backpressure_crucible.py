"""Real loopback ThreadingHTTPServer HTTP 429 + Retry-After backpressure crucible.

Proves multi-tenant ``MirrorBackpressureController`` isolation and ``Retry-After``
compliance over real ephemeral ``127.0.0.1:0`` HTTP sockets using pure Python
3.11+ standard library modules:

1. ``throttled_tenant`` receives real HTTP ``429 Too Many Requests`` with a real
   ``Retry-After`` header (numeric delay-seconds or HTTP-date), obeys the wait
   window measured via ``time.monotonic()``, paces down via AIMD, and recovers
   with ``200 OK`` after the backoff window elapses.
2. ``healthy_tenant`` executes concurrently in a ``ThreadPoolExecutor`` and
   completes 100% of its ``200 OK`` requests with zero starvation and zero
   cross-tenant backoff pollution.
3. ``persistent_429_tenant`` fails closed with ``allow=False`` and an explicit
   ``reason`` when HTTP ``429`` persists across retries.
"""

from __future__ import annotations

import http.client
import json
import math
import threading
import time
import urllib.parse
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Pre-load feed.index_manifest before smartscript_depot.mirror to avoid the
# pre-existing mirror/feed package-init import cycle outside #286's owned files.
from smartscript_depot.feed import index_manifest as _index_manifest  # noqa: F401
from smartscript_depot.mirror.mirror_backpressure_controller import (
    HTTP_OK_MAX,
    HTTP_OK_MIN,
    HTTP_STATUS_TOO_MANY_REQUESTS,
    MirrorBackpressureController,
)

TENANT_HEADER = "X-Depot-Tenant"
RETRY_AFTER_HEADER = "Retry-After"
VERIFICATION_TIER = "live_verified_loopback_http"
DEFAULT_MIRROR_ID = "loopback-mirror-01"
DEFAULT_THROTTLED_TENANT = "tenant-noisy"
DEFAULT_HEALTHY_TENANT = "tenant-healthy"
DEFAULT_PERSISTENT_429_TENANT = "tenant-persistent-429"
DEFAULT_RETRY_AFTER_SECONDS = 0.08
DEFAULT_REQUEST_TIMEOUT_S = 5.0
DEFAULT_WAIT_TOLERANCE_S = 0.025
_HTTP_OK_STATUS = 200
_DO_ROUTER_MAX_LOC = 250
_LOOPBACK_PREFIX = "http://127.0.0.1:"
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_VALID_RETRY_AFTER_FORMATS = ("numeric", "http_date")

__all__ = [
    "DEFAULT_HEALTHY_TENANT",
    "DEFAULT_MIRROR_ID",
    "DEFAULT_PERSISTENT_429_TENANT",
    "DEFAULT_THROTTLED_TENANT",
    "RETRY_AFTER_HEADER",
    "TENANT_HEADER",
    "VERIFICATION_TIER",
    "LoopbackBackpressureCrucibleReceipt",
    "TenantBackpressureReceipt",
    "fetch_loopback_http",
    "run_loopback_backpressure_crucible",
]


@dataclass(frozen=True)
class TenantBackpressureReceipt:
    """Immutable receipt capturing real socket metrics for one tenant."""

    tenant_id: str
    requests_sent: int
    status_200_count: int
    status_429_count: int
    observed_retry_after_seconds: tuple[float, ...]
    actual_wait_seconds: tuple[float, ...]
    retry_after_honored: bool
    consecutive_429_count: int
    final_rate: float
    starved: bool
    recovered: bool
    last_decision_allow: bool
    last_decision_reason: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize tenant receipt to a JSON-compatible dictionary."""
        return {
            "tenant_id": self.tenant_id,
            "requests_sent": self.requests_sent,
            "status_200_count": self.status_200_count,
            "status_429_count": self.status_429_count,
            "observed_retry_after_seconds": list(self.observed_retry_after_seconds),
            "actual_wait_seconds": list(self.actual_wait_seconds),
            "retry_after_honored": self.retry_after_honored,
            "consecutive_429_count": self.consecutive_429_count,
            "final_rate": self.final_rate,
            "starved": self.starved,
            "recovered": self.recovered,
            "last_decision_allow": self.last_decision_allow,
            "last_decision_reason": self.last_decision_reason,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class LoopbackBackpressureCrucibleReceipt:
    """Immutable end-to-end receipt for the loopback 429 backpressure crucible."""

    passed: bool
    verification_tier: str
    server_port: int
    retry_after_format: str
    throttled_tenant: TenantBackpressureReceipt
    healthy_tenant: TenantBackpressureReceipt
    persistent_429_tenant: TenantBackpressureReceipt
    cross_tenant_isolated: bool
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "server_port": self.server_port,
            "retry_after_format": self.retry_after_format,
            "throttled_tenant": self.throttled_tenant.to_dict(),
            "healthy_tenant": self.healthy_tenant.to_dict(),
            "persistent_429_tenant": self.persistent_429_tenant.to_dict(),
            "cross_tenant_isolated": self.cross_tenant_isolated,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class _HttpResponseObservation:
    status_code: int
    headers: Mapping[str, str]
    latency_ms: float


def _count_do_router_loc(repo_root: Path | str | None) -> int:
    """Count lines in ``src/smartscript_depot/meta/do_router.py`` fail-closed."""
    if repo_root is not None:
        router_path = Path(repo_root) / "src" / "smartscript_depot" / "meta" / "do_router.py"
    else:
        router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    try:
        if not router_path.is_file():
            return 0
        return len(router_path.read_text(encoding="utf-8").splitlines())
    except OSError:
        return 0


def _format_retry_after_value(
    delay_seconds: float,
    retry_after_format: str,
    *,
    now_dt: datetime | None = None,
) -> str:
    """Format a ``Retry-After`` header as numeric seconds or IMF-fixdate."""
    if retry_after_format == "http_date":
        base_dt = (now_dt if now_dt is not None else datetime.now(UTC)).astimezone(UTC)
        wait_seconds = max(1, math.ceil(delay_seconds))
        target_dt = base_dt.replace(microsecond=0) + timedelta(seconds=wait_seconds + 1)
        return format_datetime(target_dt, usegmt=True)
    return f"{delay_seconds:.3f}"


def fetch_loopback_http(
    url: str,
    *,
    tenant_id: str,
    timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
) -> _HttpResponseObservation:
    """Issue a GET request restricted strictly to ``http://127.0.0.1:``."""
    if not url.startswith(_LOOPBACK_PREFIX):
        msg = f"loopback client refuses non-loopback url: {url}"
        raise ValueError(msg)
    if timeout_s <= 0.0:
        msg = "timeout_s must be > 0"
        raise ValueError(msg)

    parsed = urllib.parse.urlsplit(url)
    port = parsed.port
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or port is None:
        msg = f"loopback client refuses non-loopback url: {url}"
        raise ValueError(msg)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    started = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
    try:
        conn.request("GET", target, headers={TENANT_HEADER: tenant_id})
        response = conn.getresponse()
        response.read()
        status_code = int(response.status)
        headers_map = {str(k): str(v) for k, v in response.getheaders()}
    except (http.client.HTTPException, OSError, TimeoutError) as exc:
        msg = f"loopback HTTP transport error: {exc}"
        raise ConnectionError(msg) from exc
    finally:
        with suppress(OSError):
            conn.close()

    latency_ms = max(0.0, (time.monotonic() - started) * 1000.0)
    return _HttpResponseObservation(
        status_code=status_code,
        headers=headers_map,
        latency_ms=latency_ms,
    )


class _LoopbackBackpressureServer:
    """Ephemeral ``127.0.0.1:0`` ``ThreadingHTTPServer`` enforcing per-tenant 429s."""

    def __init__(
        self,
        *,
        throttled_tenant: str,
        healthy_tenant: str,
        persistent_429_tenant: str,
        retry_after_seconds: float,
        retry_after_format: str,
        throttled_429_burst: int,
    ) -> None:
        self._throttled_tenant = throttled_tenant
        self._healthy_tenant = healthy_tenant
        self._persistent_429_tenant = persistent_429_tenant
        self._retry_after_seconds = retry_after_seconds
        self._retry_after_format = retry_after_format
        self._throttled_429_burst = throttled_429_burst
        self._lock = threading.Lock()
        self._throttled_attempts = 0
        self._throttled_allow_after_monotonic = 0.0

        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                tenant = str(self.headers.get(TENANT_HEADER, "")).strip()
                status_code, retry_after_value, payload = owner._route_tenant(tenant)
                body = json.dumps(payload, sort_keys=True).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                if retry_after_value is not None:
                    self.send_header(RETRY_AFTER_HEADER, retry_after_value)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                _ = (format, args)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="loopback-backpressure-crucible",
        )
        self._thread.start()

    def _route_tenant(self, tenant: str) -> tuple[int, str | None, dict[str, Any]]:
        if tenant == self._persistent_429_tenant:
            header_val = _format_retry_after_value(
                self._retry_after_seconds,
                self._retry_after_format,
            )
            return (
                HTTP_STATUS_TOO_MANY_REQUESTS,
                header_val,
                {"tenant": tenant, "status": "persistent_rate_limited"},
            )

        if tenant == self._throttled_tenant:
            with self._lock:
                self._throttled_attempts += 1
                attempt = self._throttled_attempts
                now_mono = time.monotonic()
                if attempt <= self._throttled_429_burst or now_mono < self._throttled_allow_after_monotonic:
                    wait_s = self._retry_after_seconds
                    header_val = _format_retry_after_value(
                        wait_s,
                        self._retry_after_format,
                    )
                    effective_guard = (
                        max(0.0, wait_s - DEFAULT_WAIT_TOLERANCE_S)
                        if self._retry_after_format == "numeric"
                        else 0.0
                    )
                    self._throttled_allow_after_monotonic = max(
                        self._throttled_allow_after_monotonic,
                        now_mono + effective_guard,
                    )
                    return (
                        HTTP_STATUS_TOO_MANY_REQUESTS,
                        header_val,
                        {"tenant": tenant, "status": "rate_limited", "attempt": attempt},
                    )
            return (
                _HTTP_OK_STATUS,
                None,
                {"tenant": tenant, "status": "ok", "attempt": attempt},
            )

        return (
            _HTTP_OK_STATUS,
            None,
            {"tenant": tenant or self._healthy_tenant, "status": "ok"},
        )

    def close(self) -> None:
        """Shut down the server thread and close the listening socket."""
        with suppress(OSError):
            self._server.shutdown()
        self._thread.join(timeout=5.0)
        with suppress(OSError):
            self._server.server_close()


def _run_throttled_tenant(
    *,
    base_url: str,
    controller: MirrorBackpressureController,
    tenant_id: str,
    mirror_id: str,
    timeout_s: float,
    max_attempts: int,
    inject_retry_after_violation: bool,
) -> TenantBackpressureReceipt:
    url = f"{base_url}/packs/index.json"
    requests_sent = 0
    ok_count = 0
    count_429 = 0
    observed_retry_after: list[float] = []
    actual_waits: list[float] = []
    last_allow = False
    last_reason = ""
    recovered = False

    for _ in range(max_attempts):
        obs = fetch_loopback_http(url, tenant_id=tenant_id, timeout_s=timeout_s)
        requests_sent += 1
        decision = controller.evaluate_http_response(
            tenant_id,
            mirror_id,
            obs.status_code,
            headers=obs.headers,
            latency_ms=obs.latency_ms,
        )
        last_allow = decision.allow
        last_reason = decision.reason

        if obs.status_code == HTTP_STATUS_TOO_MANY_REQUESTS:
            count_429 += 1
            observed_retry_after.append(decision.retry_after_seconds)
            if inject_retry_after_violation:
                actual_waits.append(0.0)
                continue
            wait_target = max(0.0, decision.wait_seconds)
            sleep_start = time.monotonic()
            if wait_target > 0.0:
                time.sleep(wait_target)
            actual_waits.append(time.monotonic() - sleep_start)
            continue

        if HTTP_OK_MIN <= obs.status_code <= HTTP_OK_MAX:
            ok_count += 1
            recovered = True
            break

    window = controller.snapshot_window(tenant_id, mirror_id)
    consecutive_429 = window.consecutive_429_count if window is not None else 0
    final_rate = window.current_rate if window is not None else 0.0

    waits_honored = bool(observed_retry_after) and all(
        waited + DEFAULT_WAIT_TOLERANCE_S >= expected
        for expected, waited in zip(observed_retry_after, actual_waits, strict=True)
    )
    failure_reason: str | None = None
    if count_429 == 0:
        failure_reason = "no_http_429_observed"
    elif not waits_honored:
        failure_reason = "retry_after_wait_violated"
    elif not recovered:
        failure_reason = "throttled_tenant_did_not_recover"

    return TenantBackpressureReceipt(
        tenant_id=tenant_id,
        requests_sent=requests_sent,
        status_200_count=ok_count,
        status_429_count=count_429,
        observed_retry_after_seconds=tuple(observed_retry_after),
        actual_wait_seconds=tuple(actual_waits),
        retry_after_honored=waits_honored,
        consecutive_429_count=consecutive_429,
        final_rate=final_rate,
        starved=not recovered,
        recovered=recovered,
        last_decision_allow=last_allow,
        last_decision_reason=last_reason,
        failure_reason=failure_reason,
    )


def _run_healthy_tenant(
    *,
    base_url: str,
    controller: MirrorBackpressureController,
    tenant_id: str,
    mirror_id: str,
    timeout_s: float,
    request_count: int,
) -> TenantBackpressureReceipt:
    url = f"{base_url}/packs/index.json"
    requests_sent = 0
    ok_count = 0
    count_429 = 0
    last_allow = False
    last_reason = ""

    for _ in range(request_count):
        obs = fetch_loopback_http(url, tenant_id=tenant_id, timeout_s=timeout_s)
        requests_sent += 1
        decision = controller.evaluate_http_response(
            tenant_id,
            mirror_id,
            obs.status_code,
            headers=obs.headers,
            latency_ms=obs.latency_ms,
        )
        last_allow = decision.allow
        last_reason = decision.reason
        if obs.status_code == HTTP_STATUS_TOO_MANY_REQUESTS:
            count_429 += 1
        elif HTTP_OK_MIN <= obs.status_code <= HTTP_OK_MAX:
            ok_count += 1

    window = controller.snapshot_window(tenant_id, mirror_id)
    consecutive_429 = window.consecutive_429_count if window is not None else 0
    final_rate = window.current_rate if window is not None else 0.0
    starved = ok_count != request_count or count_429 != 0
    failure_reason: str | None = None
    if ok_count != request_count:
        failure_reason = "healthy_tenant_incomplete_200"
    elif count_429 != 0:
        failure_reason = "healthy_tenant_received_429"
    elif consecutive_429 != 0:
        failure_reason = "healthy_tenant_cross_polluted"

    return TenantBackpressureReceipt(
        tenant_id=tenant_id,
        requests_sent=requests_sent,
        status_200_count=ok_count,
        status_429_count=count_429,
        observed_retry_after_seconds=(),
        actual_wait_seconds=(),
        retry_after_honored=True,
        consecutive_429_count=consecutive_429,
        final_rate=final_rate,
        starved=starved,
        recovered=ok_count == request_count,
        last_decision_allow=last_allow,
        last_decision_reason=last_reason,
        failure_reason=failure_reason,
    )


def _run_persistent_429_tenant(
    *,
    base_url: str,
    controller: MirrorBackpressureController,
    tenant_id: str,
    mirror_id: str,
    timeout_s: float,
    attempts: int,
) -> TenantBackpressureReceipt:
    url = f"{base_url}/packs/index.json"
    requests_sent = 0
    ok_count = 0
    count_429 = 0
    observed_retry_after: list[float] = []
    actual_waits: list[float] = []
    last_allow = True
    last_reason = ""

    for _ in range(attempts):
        obs = fetch_loopback_http(url, tenant_id=tenant_id, timeout_s=timeout_s)
        requests_sent += 1
        decision = controller.evaluate_http_response(
            tenant_id,
            mirror_id,
            obs.status_code,
            headers=obs.headers,
            latency_ms=obs.latency_ms,
        )
        last_allow = decision.allow
        last_reason = decision.reason
        if obs.status_code == HTTP_STATUS_TOO_MANY_REQUESTS:
            count_429 += 1
            observed_retry_after.append(decision.retry_after_seconds)
            actual_waits.append(0.0)
        elif HTTP_OK_MIN <= obs.status_code <= HTTP_OK_MAX:
            ok_count += 1

    window = controller.snapshot_window(tenant_id, mirror_id)
    consecutive_429 = window.consecutive_429_count if window is not None else 0
    final_rate = window.current_rate if window is not None else 0.0
    failed_closed = (
        count_429 == attempts
        and ok_count == 0
        and not last_allow
        and bool(last_reason)
    )
    failure_reason = None if failed_closed else "persistent_429_did_not_fail_closed"

    return TenantBackpressureReceipt(
        tenant_id=tenant_id,
        requests_sent=requests_sent,
        status_200_count=ok_count,
        status_429_count=count_429,
        observed_retry_after_seconds=tuple(observed_retry_after),
        actual_wait_seconds=tuple(actual_waits),
        retry_after_honored=False,
        consecutive_429_count=consecutive_429,
        final_rate=final_rate,
        starved=True,
        recovered=False,
        last_decision_allow=last_allow,
        last_decision_reason=last_reason,
        failure_reason=failure_reason,
    )


def run_loopback_backpressure_crucible(
    *,
    retry_after_format: str = "numeric",
    retry_after_seconds: float = DEFAULT_RETRY_AFTER_SECONDS,
    throttled_429_burst: int = 1,
    healthy_requests: int = 4,
    persistent_429_attempts: int = 2,
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    inject_retry_after_violation: bool = False,
    repo_root: Path | str | None = None,
) -> LoopbackBackpressureCrucibleReceipt:
    """Run the real loopback ``ThreadingHTTPServer`` 429 + ``Retry-After`` crucible."""
    if retry_after_format not in _VALID_RETRY_AFTER_FORMATS:
        msg = f"unsupported retry_after_format: {retry_after_format}"
        raise ValueError(msg)
    if retry_after_seconds <= 0.0:
        msg = "retry_after_seconds must be > 0"
        raise ValueError(msg)
    if throttled_429_burst < 1 or healthy_requests < 1 or persistent_429_attempts < 1:
        msg = "request counts must be >= 1"
        raise ValueError(msg)

    controller = MirrorBackpressureController(base_backoff_seconds=0.05)
    server = _LoopbackBackpressureServer(
        throttled_tenant=DEFAULT_THROTTLED_TENANT,
        healthy_tenant=DEFAULT_HEALTHY_TENANT,
        persistent_429_tenant=DEFAULT_PERSISTENT_429_TENANT,
        retry_after_seconds=retry_after_seconds,
        retry_after_format=retry_after_format,
        throttled_429_burst=throttled_429_burst,
    )
    try:
        server_port = server.port
        with ThreadPoolExecutor(max_workers=3) as pool:
            throttled_future = pool.submit(
                _run_throttled_tenant,
                base_url=server.base_url,
                controller=controller,
                tenant_id=DEFAULT_THROTTLED_TENANT,
                mirror_id=DEFAULT_MIRROR_ID,
                timeout_s=request_timeout_s,
                max_attempts=throttled_429_burst + 3,
                inject_retry_after_violation=inject_retry_after_violation,
            )
            healthy_future = pool.submit(
                _run_healthy_tenant,
                base_url=server.base_url,
                controller=controller,
                tenant_id=DEFAULT_HEALTHY_TENANT,
                mirror_id=DEFAULT_MIRROR_ID,
                timeout_s=request_timeout_s,
                request_count=healthy_requests,
            )
            persistent_future = pool.submit(
                _run_persistent_429_tenant,
                base_url=server.base_url,
                controller=controller,
                tenant_id=DEFAULT_PERSISTENT_429_TENANT,
                mirror_id=DEFAULT_MIRROR_ID,
                timeout_s=request_timeout_s,
                attempts=persistent_429_attempts,
            )
            throttled_receipt = throttled_future.result()
            healthy_receipt = healthy_future.result()
            persistent_receipt = persistent_future.result()
    finally:
        server.close()

    do_router_loc = _count_do_router_loc(repo_root)
    router_ok = 0 < do_router_loc <= _DO_ROUTER_MAX_LOC
    cross_tenant_isolated = (
        healthy_receipt.consecutive_429_count == 0
        and healthy_receipt.status_429_count == 0
        and healthy_receipt.status_200_count == healthy_requests
        and healthy_receipt.final_rate > controller.initial_rate
    )
    failure_reason = _determine_failure_reason(
        throttled_receipt=throttled_receipt,
        healthy_receipt=healthy_receipt,
        persistent_receipt=persistent_receipt,
        cross_tenant_isolated=cross_tenant_isolated,
        router_ok=router_ok,
        do_router_loc=do_router_loc,
    )
    return LoopbackBackpressureCrucibleReceipt(
        passed=failure_reason is None,
        verification_tier=VERIFICATION_TIER,
        server_port=server_port,
        retry_after_format=retry_after_format,
        throttled_tenant=throttled_receipt,
        healthy_tenant=healthy_receipt,
        persistent_429_tenant=persistent_receipt,
        cross_tenant_isolated=cross_tenant_isolated,
        do_router_loc=do_router_loc,
        timestamp_utc=datetime.now(UTC).strftime(_TIMESTAMP_FORMAT),
        failure_reason=failure_reason,
    )


def _determine_failure_reason(
    *,
    throttled_receipt: TenantBackpressureReceipt,
    healthy_receipt: TenantBackpressureReceipt,
    persistent_receipt: TenantBackpressureReceipt,
    cross_tenant_isolated: bool,
    router_ok: bool,
    do_router_loc: int,
) -> str | None:
    if throttled_receipt.failure_reason is not None:
        return throttled_receipt.failure_reason
    if healthy_receipt.failure_reason is not None:
        return healthy_receipt.failure_reason
    if persistent_receipt.failure_reason is not None:
        return persistent_receipt.failure_reason
    if not cross_tenant_isolated:
        return "cross_tenant_isolation_violated"
    if not router_ok:
        return f"do_router_loc_out_of_bounds:{do_router_loc}"
    return None
