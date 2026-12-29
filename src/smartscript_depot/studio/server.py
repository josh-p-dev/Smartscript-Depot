from __future__ import annotations

import ipaddress
import json
import re
import select
import socket
import sys
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self
from urllib.parse import unquote, urlsplit

from smartscript_depot.studio.sse_stream import SSEEvent, SSEEventBroker

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9_-])sk-or-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])or-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])jev_[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])gho_[A-Za-z0-9]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])xoxb-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])xoxp-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._-]{16,}"),
)

_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?i)[A-Za-z]:[\\/]+Users[\\/]+[^\s"'<>|]+"""),
    re.compile(r"""(?i)(?:/Users|/home)/[^\s"'<>|]+"""),
)

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'"
)


class StudioSecurityError(PermissionError):
    """Raised when a studio security policy (e.g., loopback binding) is violated."""


def scrub_text(text: str) -> str:
    """Redact secret tokens and host user home paths from a string."""
    result = text
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub("[REDACTED_SECRET]", result)
    for pattern in _PATH_PATTERNS:
        result = pattern.sub("[REDACTED_PATH]", result)
    return result


def scrub_payload(obj: Any) -> Any:
    """Recursively redact secrets and host paths from JSON-like payloads."""
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, Mapping):
        return {
            (scrub_text(k) if isinstance(k, str) else k): scrub_payload(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [scrub_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(scrub_payload(item) for item in obj)
    return obj


def is_loopback_host(host: str) -> bool:
    """Return True if host refers strictly to a loopback address or localhost."""
    if not host:
        return False
    normalized = host.strip().lower()
    if not normalized:
        return False
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def validate_loopback_origin(origin: str | None) -> bool:
    """Return True if Origin header is absent/empty or a valid loopback HTTP(S) origin."""
    if origin is None or not origin.strip():
        return True
    cleaned = origin.strip()
    if cleaned.lower() == "null":
        return False
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    hostname = parsed.hostname
    if not hostname:
        return False
    return is_loopback_host(hostname)


def validate_loopback_host_header(host_header: str | None) -> bool:
    """Return True if Host header is absent/empty or refers to a loopback host."""
    if host_header is None or not host_header.strip():
        return True
    cleaned = host_header.strip()
    if "," in cleaned or "@" in cleaned or any(ch.isspace() for ch in cleaned):
        return False

    hostname: str
    port_str: str | None = None

    if cleaned.startswith("["):
        close_idx = cleaned.find("]")
        if close_idx == -1:
            return False
        hostname = cleaned[1:close_idx]
        remainder = cleaned[close_idx + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                return False
            port_str = remainder[1:]
    elif cleaned.count(":") == 1:
        hostname, port_str = cleaned.split(":", 1)
    elif cleaned.count(":") > 1:
        return False
    else:
        hostname = cleaned

    if port_str is not None:
        if not port_str.isdigit():
            return False
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            return False

    return is_loopback_host(hostname)


def _format_sse_frame(event: SSEEvent) -> bytes:
    """Serialize an SSEEvent to UTF-8 wire bytes."""
    if hasattr(event, "format_sse") and callable(event.format_sse):
        formatted = event.format_sse()
        return formatted if isinstance(formatted, bytes) else str(formatted).encode("utf-8")
    if hasattr(event, "format") and callable(event.format):
        formatted = event.format()
        return formatted if isinstance(formatted, bytes) else str(formatted).encode("utf-8")
    if hasattr(event, "to_sse") and callable(event.to_sse):
        formatted = event.to_sse()
        return formatted if isinstance(formatted, bytes) else str(formatted).encode("utf-8")
    data_str = json.dumps(scrub_payload(event.data), separators=(",", ":"), ensure_ascii=False)
    lines: list[str] = []
    event_id = getattr(event, "event_id", None)
    if event_id is None:
        event_id = getattr(event, "id", None)
    if event_id is not None:
        lines.append(f"id: {event_id}")
    if getattr(event, "event", None):
        lines.append(f"event: {event.event}")
    lines.append(f"data: {data_str}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


class _StudioHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        studio_server: StudioServer,
        *,
        is_ipv6: bool = False,
    ) -> None:
        self.address_family = socket.AF_INET6 if is_ipv6 else socket.AF_INET
        self.studio_server = studio_server
        super().__init__(server_address, handler_class)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError)):
            return
        super().handle_error(request, client_address)


class _StudioRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError):
            return

    def log_message(self, format: str, *args: Any) -> None:
        return

    @property
    def _studio(self) -> StudioServer:
        return self.server.studio_server  # type: ignore[attr-defined]

    def _add_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _add_cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin.strip() and validate_loopback_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin.strip())
            self.send_header("Vary", "Origin")

    def _send_json(self, status: int, data: Any) -> None:
        scrubbed = scrub_payload(data)
        body = json.dumps(scrubbed, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._add_security_headers()
        self._add_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("Cache-Control", "no-store")
        self._add_security_headers()
        self._add_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _check_headers(self) -> bool:
        if not self._studio._allow_non_loopback:
            host_header = self.headers.get("Host")
            if not validate_loopback_host_header(host_header):
                self._send_json(
                    403,
                    {"error": "forbidden_host", "detail": "Non-loopback Host header rejected"},
                )
                return False
            origin_header = self.headers.get("Origin")
            if not validate_loopback_origin(origin_header):
                self._send_json(
                    403,
                    {"error": "forbidden_origin", "detail": "Non-loopback Origin header rejected"},
                )
                return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or not raw_len.strip():
            return {}
        try:
            content_length = int(raw_len.strip())
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if content_length < 0:
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if content_length > self._studio._max_body_bytes:
            self._send_json(413, {"error": "payload_too_large"})
            return None
        if content_length == 0:
            return {}
        raw_body = self.rfile.read(content_length)
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, {"error": "expected_json_object"})
            return None
        return parsed

    def do_OPTIONS(self) -> None:
        if not self._check_headers():
            return
        path = urlsplit(self.path).path
        if path.startswith("/api/"):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self._add_security_headers()
            self._add_cors_headers()
            self.end_headers()
            return
        self._send_json(404, {"error": "not_found", "path": path})

    def do_GET(self) -> None:
        if not self._check_headers():
            return
        path = urlsplit(self.path).path

        if path in {"/", "/index.html"}:
            from smartscript_depot.studio.frontend import render_studio_html

            self._send_html(200, render_studio_html())
            return

        if path == "/api/health":
            self._send_json(200, self._studio.api.get_health())
            return

        if path == "/api/packs":
            self._send_json(200, self._studio.api.list_packs())
            return

        if path.startswith("/api/packs/"):
            remainder = path[len("/api/packs/") :]
            if remainder:
                pack_id = unquote(remainder)
                try:
                    detail = self._studio.api.get_pack_detail(pack_id)
                except (FileNotFoundError, KeyError):
                    self._send_json(404, {"error": "pack_not_found", "pack_id": pack_id})
                    return
                self._send_json(200, detail)
                return

        if path == "/api/events":
            self._handle_sse()
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:
        if not self._check_headers():
            return
        path = urlsplit(self.path).path

        handlers = {
            "/api/execute": self._studio.api.execute_pack,
            "/api/optimize": self._studio.api.optimize_pack,
            "/api/verify": self._studio.api.verify_pack,
        }
        action = handlers.get(path)
        if action is None:
            self._send_json(404, {"error": "not_found", "path": path})
            return

        body = self._read_json_body()
        if body is None:
            return

        try:
            result = action(body)
        except FileNotFoundError as exc:
            self._send_json(404, {"error": "not_found", "detail": str(exc)})
            return
        except ValueError as exc:
            self._send_json(400, {"error": "bad_request", "detail": str(exc)})
            return
        self._send_json(200, result)

    def _handle_sse(self) -> None:
        broker = self._studio.broker
        sub = broker.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self._add_security_headers()
            self._add_cors_headers()
            self.end_headers()

            initial_event = SSEEvent(
                event="heartbeat",
                data={"status": "connected", "subscribers": broker.subscriber_count},
                event_id=f"hb-connect-{sub.subscriber_id}",
                timestamp_utc=datetime.now(UTC).isoformat(),
            )
            self.wfile.write(_format_sse_frame(initial_event))
            self.wfile.flush()

            heartbeat_interval = float(self._studio._heartbeat_interval_s)
            last_emit = time.monotonic()
            hb_seq = 0
            stop_event = self._studio._stop_event

            while not sub.closed and not stop_event.is_set():
                if _is_client_disconnected(self.connection):
                    return

                event = sub.get(timeout=0.2)
                if event is not None:
                    self.wfile.write(_format_sse_frame(event))
                    self.wfile.flush()
                    last_emit = time.monotonic()
                    continue

                if heartbeat_interval > 0 and (time.monotonic() - last_emit) >= heartbeat_interval:
                    hb_seq += 1
                    hb_event = SSEEvent(
                        event="heartbeat",
                        data={"status": "heartbeat"},
                        event_id=f"hb-{sub.subscriber_id}-{hb_seq}",
                        timestamp_utc=datetime.now(UTC).isoformat(),
                    )
                    self.wfile.write(_format_sse_frame(hb_event))
                    self.wfile.flush()
                    last_emit = time.monotonic()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return
        finally:
            sub.close()


def _is_client_disconnected(sock: socket.socket) -> bool:
    """Return True if the peer has closed or reset the TCP connection."""
    try:
        readable, _, errored = select.select([sock], [], [sock], 0.0)
    except (OSError, ValueError):
        return True
    if errored:
        return True
    if readable:
        try:
            return sock.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True
    return False


class StudioServer:
    """Loopback-only HTTP + SSE server for SmartScript Depot Cognitive Studio."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_non_loopback: bool = False,
        api: Any | None = None,
        broker: SSEEventBroker | None = None,
        heartbeat_interval_s: float = 15.0,
        max_body_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        if not allow_non_loopback and not is_loopback_host(host):
            raise StudioSecurityError(
                f"Refusing to bind StudioServer to non-loopback host {host!r} without allow_non_loopback=True"
            )
        self._host = host
        self._port = port
        self._allow_non_loopback = allow_non_loopback
        self._api = api
        self.broker = broker if broker is not None else SSEEventBroker(scrubber=scrub_payload)
        self._heartbeat_interval_s = heartbeat_interval_s
        self._max_body_bytes = max_body_bytes
        self._stop_event = threading.Event()
        self._httpd: _StudioHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    @property
    def api(self) -> Any:
        if self._api is None:
            from smartscript_depot.studio.api import StudioAPI

            self._api = StudioAPI(broker=self.broker)
        return self._api

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    @property
    def url(self) -> str:
        if ":" in self._host and not self._host.startswith("["):
            return f"http://[{self._host}]:{self._port}"
        return f"http://{self._host}:{self._port}"

    @property
    def is_running(self) -> bool:
        return self._running

    def start_background(self) -> tuple[str, int]:
        """Start the HTTP/SSE server on a background daemon thread."""
        if self._running:
            return (self._host, self._port)

        self._stop_event.clear()
        clean_host = self._host.strip()
        if clean_host.startswith("[") and clean_host.endswith("]"):
            bind_host = clean_host[1:-1]
        else:
            bind_host = clean_host

        is_ipv6 = False
        try:
            is_ipv6 = ipaddress.ip_address(bind_host).version == 6
        except ValueError:
            is_ipv6 = False

        httpd = _StudioHTTPServer(
            (bind_host, self._port),
            _StudioRequestHandler,
            self,
            is_ipv6=is_ipv6,
        )
        bound_host, bound_port = httpd.server_address[:2]
        self._host = str(bound_host)
        self._port = int(bound_port)
        self._httpd = httpd
        self._running = True

        thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="studio-http-server",
            daemon=True,
        )
        self._thread = thread
        thread.start()
        return (self._host, self._port)

    def stop(self) -> None:
        """Stop the HTTP/SSE server and close all SSE subscribers idempotently."""
        self._stop_event.set()
        self.broker.close_all()
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        self._running = False
        if httpd is not None:
            try:
                httpd.shutdown()
            except OSError:
                pass
            try:
                httpd.server_close()
            except OSError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

    def serve_forever(self) -> None:
        """Start the server and block until interrupted."""
        self.start_background()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def __enter__(self) -> Self:
        self.start_background()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
