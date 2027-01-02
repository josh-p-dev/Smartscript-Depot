from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import shutil
import subprocess
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Self

from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.native._subprocess import decode_utf8_strict, run_bounded_subprocess
from smartscript_depot.native.capability import (
    BackendSelectionV1,
    NativeCapabilityReportV1,
    probe_native_capabilities,
    select_s0_backend,
)
from smartscript_depot.native.compiler import PURE_S0_OPS, eval_s0_python
from smartscript_depot.native.persistent_worker import PersistentS0Worker

_logger = logging.getLogger(__name__)
_BUILTIN_PYTHON_S0_OPS = frozenset({"hash_check", "hash", "extract", "echo", "step_echo"})


def _offline_capability_report() -> NativeCapabilityReportV1:
    """Build a deterministic offline capability report without probing PATH."""
    base = NativeCapabilityReportV1(
        blood_available=False,
        binary_path=None,
        binary_sha256=None,
        version=None,
        protocol_version="none",
        persistent_ndjson_supported=False,
        supported_opcodes=(),
        probed_utc=datetime.now(UTC).isoformat(),
        probe_duration_ms=0.0,
        probe_error=None,
    )
    unsigned = {
        k: v
        for k, v in base.to_dict().items()
        if k not in ("receipt_sha256", "signature")
    }
    digest = hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()
    return dataclasses.replace(base, receipt_sha256=digest)


class BloodS0Accelerator:
    """Optional native Blood S0 accelerator with persistent worker and pure-Python fallback."""

    def __init__(
        self,
        binary_path: str | None = None,
        timeout_seconds: float = 15.0,
        *,
        use_persistent_worker: bool = False,
        worker: PersistentS0Worker | None = None,
        capability_report: NativeCapabilityReportV1 | None = None,
    ) -> None:
        self._explicit_binary = binary_path
        self.timeout_seconds = timeout_seconds
        self._use_persistent_worker = use_persistent_worker
        self._worker = worker
        self._owns_worker = False
        self._capability_report = capability_report

    def resolve_binary(self) -> str | None:
        if self._explicit_binary is not None:
            return self._explicit_binary or None
        return shutil.which("blood")

    def is_available(self) -> bool:
        """Return True if a usable `blood` executable is configured or on PATH."""
        return self.resolve_binary() is not None

    def probe_capabilities(self, *, force_refresh: bool = False) -> NativeCapabilityReportV1:
        """Return a cached or freshly probed native capability report."""
        if not force_refresh and self._capability_report is not None:
            return self._capability_report

        if self._explicit_binary == "":
            report = _offline_capability_report()
        else:
            report = probe_native_capabilities(
                binary_path=self._explicit_binary,
                use_cache=not force_refresh,
            )
        self._capability_report = report
        return report

    def select_backend(self, action: str) -> BackendSelectionV1:
        """Select the optimal S0 backend for ``action``."""
        return select_s0_backend(action, report=self.probe_capabilities())

    def _get_or_create_worker(self) -> PersistentS0Worker | None:
        if self._worker is not None:
            return self._worker
        if self._use_persistent_worker:
            report = self.probe_capabilities()
            if report.blood_available and report.persistent_ndjson_supported:
                self._worker = PersistentS0Worker(
                    capability_report=report,
                    timeout_seconds=self.timeout_seconds,
                )
                self._owns_worker = True
                return self._worker
        return None

    def close(self) -> None:
        """Close an owned persistent worker without closing externally injected workers."""
        if self._owns_worker and self._worker is not None:
            self._worker.close()
            self._worker = None
            self._owns_worker = False

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _record_fallback(self, action: str, fallback_reason: str, detail: str) -> str:
        """Emit structured fallback provenance telemetry and return the normalized reason."""
        _logger.warning(
            "BloodS0Accelerator fallback action=%s reason=%s detail=%s",
            action,
            fallback_reason,
            detail,
        )
        return fallback_reason

    def _python_fast_path(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        fallback_reason: str | None = None,
    ) -> dict[str, Any]:
        result = eval_s0_python(action, payload)
        return {
            "ok": True,
            "backend": "python_fast_path",
            "used_native": False,
            "action": action,
            "payload": payload,
            "result": result,
            "fallback_reason": fallback_reason,
        }

    def _builtin_python_fallback(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        fallback_reason: str = "binary_unavailable",
    ) -> dict[str, Any]:
        if action in {"hash_check", "hash"}:
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            return {
                "ok": True,
                "backend": "python_fallback",
                "used_native": False,
                "action": action,
                "payload": payload,
                "result": {"sha256": digest, "verified": True},
                "fallback_reason": fallback_reason,
            }
        if action == "extract":
            context = payload.get("context")
            deps = payload.get("deps")
            if isinstance(deps, dict):
                sorted_deps = sorted(deps.keys())
            elif isinstance(deps, (list, tuple, set)):
                sorted_deps = sorted(deps)
            else:
                sorted_deps = []
            return {
                "ok": True,
                "backend": "python_fallback",
                "used_native": False,
                "action": action,
                "payload": payload,
                "result": {
                    "step_id": payload.get("step_id"),
                    "params": payload.get("params", {}),
                    "context_keys": sorted(context.keys()) if isinstance(context, dict) else [],
                    "deps": sorted_deps,
                },
                "fallback_reason": fallback_reason,
            }
        if action in {"echo", "step_echo"}:
            return {
                "ok": True,
                "backend": "python_fallback",
                "used_native": False,
                "action": action,
                "payload": payload,
                "result": {"echo": payload.get("params", payload)},
                "fallback_reason": fallback_reason,
            }
        return {
            "ok": False,
            "backend": "python_fallback",
            "used_native": False,
            "action": action,
            "payload": payload,
            "error": "native_binary_unavailable",
            "fallback_reason": fallback_reason,
        }

    def _fallback_or_fail_closed(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        fallback_reason: str,
        error: str,
        stderr_text: str = "",
        blood_returncode: int | None = None,
    ) -> dict[str, Any]:
        """Run pure-Python fast path for PURE_S0_OPS or return a fail-closed receipt."""
        if action in PURE_S0_OPS:
            return self._python_fast_path(action, payload, fallback_reason=fallback_reason)
        receipt: dict[str, Any] = {
            "ok": False,
            "backend": "python_fallback",
            "used_native": False,
            "action": action,
            "payload": payload,
            "error": error,
            "fallback_reason": fallback_reason,
        }
        if blood_returncode is not None:
            receipt["blood_returncode"] = blood_returncode
        if stderr_text:
            receipt["stderr"] = stderr_text
        return receipt

    def _run_oneshot_native(
        self,
        binary: str,
        action: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            proc = run_bounded_subprocess(
                [binary, "s0", "--action", str(action)],
                stdin_bytes=json.dumps(payload, default=str).encode("utf-8"),
                timeout_seconds=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            reason = self._record_fallback(
                action,
                "timeout",
                f"exceeded {self.timeout_seconds}s",
            )
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error=f"native_subprocess_timeout: {type(exc).__name__}: {exc}",
            )
        except FileNotFoundError as exc:
            reason = self._record_fallback(action, "binary_unavailable", str(exc))
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error=f"native_binary_unavailable: {type(exc).__name__}: {exc}",
            )
        except (OSError, subprocess.SubprocessError) as exc:
            reason = self._record_fallback(
                action,
                "subprocess_error",
                f"{type(exc).__name__}: {exc}",
            )
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error=f"native_subprocess_error: {type(exc).__name__}: {exc}",
            )

        stderr_text = (
            proc.stderr.decode("utf-8", errors="replace").strip()
            if isinstance(proc.stderr, (bytes, bytearray))
            else str(proc.stderr or "").strip()
        )
        if proc.returncode != 0:
            reason = self._record_fallback(
                action,
                "nonzero_exit",
                f"returncode={proc.returncode}",
            )
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error="native_execution_failed",
                stderr_text=stderr_text,
                blood_returncode=proc.returncode,
            )

        if not proc.stdout or not proc.stdout.strip():
            reason = self._record_fallback(
                action,
                "empty_output",
                "native exited 0 with empty stdout",
            )
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error="empty_native_output",
                stderr_text=stderr_text,
                blood_returncode=proc.returncode,
            )

        try:
            raw_stdout = decode_utf8_strict(proc.stdout)
        except UnicodeDecodeError as exc:
            reason = self._record_fallback(
                action,
                "corrupt_json",
                f"UnicodeDecodeError: {exc}",
            )
            if action in PURE_S0_OPS:
                return self._python_fast_path(action, payload, fallback_reason=reason)
            return {
                "ok": False,
                "backend": "blood",
                "used_native": True,
                "action": action,
                "error": "invalid_native_utf8",
                "fallback_reason": reason,
            }

        stripped_stdout = raw_stdout.strip()
        if not stripped_stdout:
            reason = self._record_fallback(
                action,
                "empty_output",
                "native exited 0 with whitespace/BOM-only stdout",
            )
            return self._fallback_or_fail_closed(
                action,
                payload,
                fallback_reason=reason,
                error="empty_native_output",
                stderr_text=stderr_text,
                blood_returncode=proc.returncode,
            )

        try:
            parsed = json.loads(stripped_stdout)
        except json.JSONDecodeError as exc:
            reason = self._record_fallback(
                action,
                "corrupt_json",
                f"JSONDecodeError: {exc}",
            )
            if action in PURE_S0_OPS:
                return self._python_fast_path(action, payload, fallback_reason=reason)
            return {
                "ok": False,
                "backend": "blood",
                "used_native": True,
                "action": action,
                "error": "malformed_native_json",
                "fallback_reason": reason,
                "raw_output": stripped_stdout,
            }

        if not isinstance(parsed, dict):
            reason = self._record_fallback(
                action,
                "corrupt_json",
                f"unexpected_payload_type={type(parsed).__name__}",
            )
            if action in PURE_S0_OPS:
                return self._python_fast_path(action, payload, fallback_reason=reason)
            return {
                "ok": False,
                "backend": "blood",
                "used_native": True,
                "action": action,
                "error": "malformed_native_json",
                "fallback_reason": reason,
                "raw_output": stripped_stdout,
            }

        return {
            "ok": True,
            "backend": "blood",
            "used_native": True,
            "action": action,
            "result": parsed,
        }

    def run_s0(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute an S0 action via persistent worker, oneshot Blood, or pure Python."""
        if action in PURE_S0_OPS:
            active_worker = self._get_or_create_worker()
            if active_worker is not None:
                receipt = active_worker.call(
                    action,
                    payload,
                    timeout_seconds=self.timeout_seconds,
                )
                return {
                    "ok": receipt.ok,
                    "backend": receipt.backend,
                    "used_native": receipt.used_native,
                    "action": action,
                    "result": receipt.result,
                    "latency_us": receipt.latency_us,
                    "request_id": receipt.request_id,
                    "fallback_reason": receipt.fallback_reason,
                }

        binary = self.resolve_binary()
        if binary:
            explicit_override = (
                self._explicit_binary is not None
                and self._explicit_binary != ""
                and self._capability_report is None
            )
            if explicit_override or self.select_backend(action).used_native:
                return self._run_oneshot_native(binary, action, payload)

        reason = self._record_fallback(
            action,
            "binary_unavailable",
            "native blood binary unavailable or action unsupported by native backend",
        )
        if action in PURE_S0_OPS:
            return self._python_fast_path(action, payload, fallback_reason=reason)

        if action in _BUILTIN_PYTHON_S0_OPS:
            return self._builtin_python_fallback(action, payload, fallback_reason=reason)

        return {
            "ok": False,
            "backend": "python_fallback",
            "used_native": False,
            "action": action,
            "payload": payload,
            "error": "native_binary_unavailable",
            "fallback_reason": reason,
        }
