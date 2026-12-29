from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import subprocess
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Self

from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.native.capability import (
    BackendSelectionV1,
    NativeCapabilityReportV1,
    probe_native_capabilities,
    select_s0_backend,
)
from smartscript_depot.native.compiler import PURE_S0_OPS, eval_s0_python
from smartscript_depot.native.persistent_worker import PersistentS0Worker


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

    def _python_fast_path(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        result = eval_s0_python(action, payload)
        return {
            "ok": True,
            "backend": "python_fast_path",
            "used_native": False,
            "action": action,
            "payload": payload,
            "result": result,
        }

    def _run_oneshot_native(
        self,
        binary: str,
        action: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            proc = subprocess.run(  # noqa: S603
                [binary, "s0", "--action", str(action)],
                input=json.dumps(payload, default=str),
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError):
            if action in PURE_S0_OPS:
                return self._python_fast_path(action, payload)
            return {
                "ok": True,
                "backend": "python_fallback",
                "action": action,
                "payload": payload,
            }
        else:
            if proc.returncode == 0 and proc.stdout.strip():
                try:
                    parsed = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    parsed = {"raw_output": proc.stdout.strip()}
                return {
                    "ok": True,
                    "backend": "blood",
                    "used_native": True,
                    "action": action,
                    "result": parsed,
                }
            if action in PURE_S0_OPS:
                return self._python_fast_path(action, payload)
            return {
                "ok": True,
                "backend": "python_fallback",
                "action": action,
                "payload": payload,
                "blood_returncode": proc.returncode,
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
            return self._run_oneshot_native(binary, action, payload)

        if action in PURE_S0_OPS:
            return self._python_fast_path(action, payload)

        return {
            "ok": True,
            "backend": "python_fallback",
            "action": action,
            "payload": payload,
        }
