"""Native Blood S0 capability discovery, caching, and backend selection.

Pure Python 3.11+ standard-library implementation with fail-closed receipt
hashing/signing and safe fallback to the Python fast path when the native
``blood`` binary is absent or unavailable.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from smartscript_depot.constitution.kernel import (
    canonical_json_bytes,
    sign_receipt,
)
from smartscript_depot.constitution.kernel import verify_receipt as verify_hmac_receipt
from smartscript_depot.native._subprocess import _silent_subprocess_kwargs

__all__ = [
    "CAPABILITY_SCHEMA_VERSION",
    "SUPPORTED_S0_OPCODES",
    "BackendKind",
    "BackendSelectionV1",
    "NativeCapabilityReportV1",
    "clear_capability_cache",
    "probe_native_capabilities",
    "select_s0_backend",
]

CAPABILITY_SCHEMA_VERSION = "native_capability_report.v1"
SUPPORTED_S0_OPCODES: tuple[str, ...] = (
    "airlock",
    "schema_validate",
    "json_codec",
    "query_norm",
    "regex_guard",
    "effect_check",
)
BackendKind = Literal["persistent_native", "oneshot_native", "python_fast_path"]

_SUPPORTED_OPCODE_SET: frozenset[str] = frozenset(SUPPORTED_S0_OPCODES)
_SHA256_CHUNK_SIZE = 65536
_CACHE_LOCK = threading.Lock()
_CAPABILITY_CACHE: dict[tuple[str, str, str], tuple[float, NativeCapabilityReportV1]] = {}


def _compute_receipt_sha256(report_dict: dict[str, Any]) -> str:
    unsigned_body = {k: v for k, v in report_dict.items() if k not in ("receipt_sha256", "signature")}
    return hashlib.sha256(canonical_json_bytes(unsigned_body)).hexdigest()


@dataclass(frozen=True)
class NativeCapabilityReportV1:
    """Immutable, verifiable capability probe receipt for the native Blood binary."""

    blood_available: bool
    binary_path: str | None
    binary_sha256: str | None
    version: str | None
    protocol_version: str
    persistent_ndjson_supported: bool
    supported_opcodes: tuple[str, ...]
    probed_utc: str
    probe_duration_ms: float
    schema_version: str = CAPABILITY_SCHEMA_VERSION
    python_fast_path_available: bool = True
    python_supported_opcodes: tuple[str, ...] = SUPPORTED_S0_OPCODES
    probe_error: str | None = None
    receipt_sha256: str = ""
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the capability report to a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "blood_available": self.blood_available,
            "binary_path": self.binary_path,
            "binary_sha256": self.binary_sha256,
            "version": self.version,
            "protocol_version": self.protocol_version,
            "persistent_ndjson_supported": self.persistent_ndjson_supported,
            "supported_opcodes": list(self.supported_opcodes),
            "probed_utc": self.probed_utc,
            "probe_duration_ms": self.probe_duration_ms,
            "python_fast_path_available": self.python_fast_path_available,
            "python_supported_opcodes": list(self.python_supported_opcodes),
            "probe_error": self.probe_error,
            "receipt_sha256": self.receipt_sha256,
        }
        if self.signature is not None:
            data["signature"] = self.signature
        return data

    def verify_receipt(self, signing_key: str | None = None) -> bool:
        """Verify receipt SHA-256 digest and, if signed or keyed, HMAC-SHA256 signature."""
        if not isinstance(self.receipt_sha256, str) or not self.receipt_sha256:
            return False
        payload = self.to_dict()
        expected_sha = _compute_receipt_sha256(payload)
        if not hmac.compare_digest(self.receipt_sha256, expected_sha):
            return False
        if signing_key is not None or self.signature is not None:
            return verify_hmac_receipt(payload, signing_key or "")
        return True


@dataclass(frozen=True)
class BackendSelectionV1:
    """Result of selecting the S0 execution backend for a given opcode."""

    op: str
    backend: BackendKind
    reason: str
    binary_path: str | None
    protocol_version: str
    used_native: bool
    fallback_available: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize the backend selection to a JSON-compatible dictionary."""
        return {
            "op": self.op,
            "backend": self.backend,
            "reason": self.reason,
            "binary_path": self.binary_path,
            "protocol_version": self.protocol_version,
            "used_native": self.used_native,
            "fallback_available": self.fallback_available,
        }


def clear_capability_cache() -> None:
    """Clear all cached capability probe reports."""
    with _CACHE_LOCK:
        _CAPABILITY_CACHE.clear()


def _resolve_candidate(raw_path: str) -> str | None:
    candidate = raw_path.strip()
    if not candidate:
        return None
    path_obj = Path(candidate)
    direct_resolved: str | None = None
    try:
        if path_obj.is_file():
            direct_resolved = str(path_obj.resolve())
    except OSError:
        direct_resolved = None
    if direct_resolved is not None:
        return direct_resolved
    found = shutil.which(candidate)
    if found:
        try:
            return str(Path(found).resolve())
        except OSError:
            return found
    return None


def _discover_blood_binary(explicit_binary_path: str | None) -> str | None:
    if explicit_binary_path is not None and explicit_binary_path.strip():
        return _resolve_candidate(explicit_binary_path)

    env_bin = os.environ.get("SMARTSCRIPT_BLOOD_BIN", "").strip()
    if env_bin:
        resolved_env = _resolve_candidate(env_bin)
        if resolved_env is not None:
            return resolved_env

    which_blood = shutil.which("blood")
    if which_blood:
        try:
            return str(Path(which_blood).resolve())
        except OSError:
            return which_blood

    exe_name = "blood.exe" if os.name == "nt" else "blood"
    standard_candidates: list[Path] = [Path.home() / ".blood" / "bin" / exe_name]
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        standard_candidates.append(Path(local_app_data) / "Programs" / "Blood" / "bin" / "blood.exe")

    for candidate in standard_candidates:
        try:
            if candidate.is_file():
                return str(candidate.resolve())
        except OSError:
            continue
    return None


def _hash_file_sha256(file_path: str) -> str | None:
    hasher = hashlib.sha256()
    try:
        with Path(file_path).open("rb") as handle:
            while True:
                chunk = handle.read(_SHA256_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest()


def _finalize_report(report: NativeCapabilityReportV1) -> NativeCapabilityReportV1:
    digest = _compute_receipt_sha256(report.to_dict())
    return dataclasses.replace(report, receipt_sha256=digest, signature=None)


def _apply_signature(report: NativeCapabilityReportV1, signing_key: str | None) -> NativeCapabilityReportV1:
    if signing_key is None:
        return report
    signed_dict = sign_receipt(report.to_dict(), signing_key)
    return dataclasses.replace(report, signature=signed_dict["signature"])


def _parse_supported_opcodes(raw_opcodes: Any) -> tuple[str, ...]:
    if not isinstance(raw_opcodes, list):
        return ()
    seen: set[str] = set()
    accepted: list[str] = []
    for item in raw_opcodes:
        if isinstance(item, str) and item in _SUPPORTED_OPCODE_SET and item not in seen:
            seen.add(item)
            accepted.append(item)
    return tuple(accepted)


def _first_nonempty_line(text: Any) -> str | None:
    if not isinstance(text, str):
        return None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def probe_native_capabilities(
    *,
    binary_path: str | None = None,
    timeout_seconds: float = 2.0,
    use_cache: bool = True,
    cache_ttl_seconds: float = 60.0,
    signing_key: str | None = None,
    runner: Callable[..., Any] | None = None,
) -> NativeCapabilityReportV1:
    """Probe the local environment for a native ``blood`` binary and its S0 capabilities.

    Never raises when ``blood`` is absent, unresponsive, or returns invalid output.
    """
    explicit_key = (binary_path or "").strip()
    env_key = os.environ.get("SMARTSCRIPT_BLOOD_BIN", "").strip()
    resolved_binary = _discover_blood_binary(binary_path)
    cache_key = (explicit_key, env_key, resolved_binary or "")

    now_mono = time.monotonic()
    if use_cache and cache_ttl_seconds > 0:
        with _CACHE_LOCK:
            cached = _CAPABILITY_CACHE.get(cache_key)
            if cached is not None:
                cached_at, cached_report = cached
                if (now_mono - cached_at) < cache_ttl_seconds:
                    return _apply_signature(cached_report, signing_key)

    start_mono = time.monotonic()
    probed_utc = datetime.now(UTC).isoformat()
    exec_runner: Callable[..., Any] = runner if runner is not None else subprocess.run

    if resolved_binary is None:
        duration_ms = round((time.monotonic() - start_mono) * 1000.0, 3)
        report = _finalize_report(
            NativeCapabilityReportV1(
                blood_available=False,
                binary_path=None,
                binary_sha256=None,
                version=None,
                protocol_version="none",
                persistent_ndjson_supported=False,
                supported_opcodes=(),
                probed_utc=probed_utc,
                probe_duration_ms=duration_ms,
                probe_error=None,
            )
        )
    else:
        binary_sha = _hash_file_sha256(resolved_binary)
        version_text: str | None = None
        probe_error: str | None = None
        blood_available = False
        protocol_version = "none"
        persistent_ndjson_supported = False
        supported_opcodes: tuple[str, ...] = ()

        try:
            ver_kwargs: dict[str, Any] = {
                "capture_output": True,
                "text": True,
                "timeout": timeout_seconds,
                "check": False,
                "shell": False,
            }
            if exec_runner is subprocess.run:
                ver_kwargs.update(
                    {
                        "encoding": "utf-8",
                        "errors": "replace",
                        **_silent_subprocess_kwargs(),
                    }
                )
            ver_proc = exec_runner([resolved_binary, "--version"], **ver_kwargs)
            if getattr(ver_proc, "returncode", 1) != 0:
                stderr_line = _first_nonempty_line(getattr(ver_proc, "stderr", None))
                probe_error = f"version probe exited with code {getattr(ver_proc, 'returncode', 1)}"
                if stderr_line:
                    probe_error = f"{probe_error}: {stderr_line}"
            else:
                version_text = _first_nonempty_line(getattr(ver_proc, "stdout", None)) or _first_nonempty_line(
                    getattr(ver_proc, "stderr", None)
                )
                blood_available = True
        except (OSError, subprocess.SubprocessError, ValueError, TimeoutError) as exc:
            probe_error = f"version probe failed: {type(exc).__name__}: {exc}"

        if blood_available:
            protocol_version = "oneshot-cli.v1"
            try:
                cap_kwargs: dict[str, Any] = {
                    "capture_output": True,
                    "text": True,
                    "timeout": timeout_seconds,
                    "check": False,
                    "shell": False,
                }
                if exec_runner is subprocess.run:
                    cap_kwargs.update(
                        {
                            "encoding": "utf-8",
                            "errors": "strict",
                            **_silent_subprocess_kwargs(),
                        }
                    )
                cap_proc = exec_runner([resolved_binary, "s0", "--capabilities"], **cap_kwargs)
                if getattr(cap_proc, "returncode", 1) != 0:
                    stderr_line = _first_nonempty_line(getattr(cap_proc, "stderr", None))
                    probe_error = f"s0 capabilities probe exited with code {getattr(cap_proc, 'returncode', 1)}"
                    if stderr_line:
                        probe_error = f"{probe_error}: {stderr_line}"
                else:
                    raw_stdout = (getattr(cap_proc, "stdout", "") or "").lstrip("\ufeff")
                    payload = json.loads(raw_stdout)
                    if not isinstance(payload, dict):
                        probe_error = "s0 capabilities probe returned non-object JSON"
                    else:
                        supported_opcodes = _parse_supported_opcodes(payload.get("opcodes"))
                        persistent_ndjson_supported = payload.get("persistent_ndjson") is True
                        if persistent_ndjson_supported:
                            raw_proto = payload.get("protocol_version")
                            if isinstance(raw_proto, str) and raw_proto.strip():
                                protocol_version = raw_proto.strip()
                            else:
                                protocol_version = "ndjson-rpc.v1"
                        else:
                            protocol_version = "oneshot-cli.v1"
            except (OSError, subprocess.SubprocessError, ValueError, TimeoutError) as exc:
                probe_error = f"s0 capabilities probe failed: {type(exc).__name__}: {exc}"
                persistent_ndjson_supported = False
                supported_opcodes = ()
                protocol_version = "oneshot-cli.v1"

        duration_ms = round((time.monotonic() - start_mono) * 1000.0, 3)
        report = _finalize_report(
            NativeCapabilityReportV1(
                blood_available=blood_available,
                binary_path=resolved_binary,
                binary_sha256=binary_sha,
                version=version_text,
                protocol_version=protocol_version,
                persistent_ndjson_supported=persistent_ndjson_supported,
                supported_opcodes=supported_opcodes,
                probed_utc=probed_utc,
                probe_duration_ms=duration_ms,
                probe_error=probe_error,
            )
        )

    if use_cache and cache_ttl_seconds > 0:
        with _CACHE_LOCK:
            _CAPABILITY_CACHE[cache_key] = (time.monotonic(), report)

    return _apply_signature(report, signing_key)


def select_s0_backend(
    op: str,
    report: NativeCapabilityReportV1 | None = None,
    *,
    prefer_persistent: bool = True,
    allow_native: bool = True,
) -> BackendSelectionV1:
    """Select the optimal S0 backend for ``op`` given a capability report."""
    if not isinstance(op, str) or not op.strip():
        raise ValueError("op must be a non-empty string")
    normalized_op = op.strip()
    active_report = report if report is not None else probe_native_capabilities()

    if (
        allow_native
        and prefer_persistent
        and active_report.blood_available
        and active_report.persistent_ndjson_supported
        and normalized_op in active_report.supported_opcodes
    ):
        return BackendSelectionV1(
            op=normalized_op,
            backend="persistent_native",
            reason="native_persistent_ndjson_available",
            binary_path=active_report.binary_path,
            protocol_version=active_report.protocol_version,
            used_native=True,
            fallback_available=True,
        )

    if allow_native and active_report.blood_available and normalized_op in active_report.supported_opcodes:
        return BackendSelectionV1(
            op=normalized_op,
            backend="oneshot_native",
            reason="native_oneshot_available",
            binary_path=active_report.binary_path,
            protocol_version=active_report.protocol_version,
            used_native=True,
            fallback_available=True,
        )

    if not allow_native:
        reason = "native_disabled"
    elif not active_report.blood_available:
        reason = "blood_unavailable"
    else:
        reason = "opcode_not_native_supported"

    return BackendSelectionV1(
        op=normalized_op,
        backend="python_fast_path",
        reason=reason,
        binary_path=active_report.binary_path,
        protocol_version="python-fast-path.v1",
        used_native=False,
        fallback_available=True,
    )
