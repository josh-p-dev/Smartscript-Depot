"""Algebraic verification nozzle (`depot://verify/slice`) and signed `do.receipt.v1` helpers."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    ReceiptVerificationError,
    assert_valid_receipt,
    check_airlock,
    detect_prompt_injection,
    sign_receipt,
    verify_receipt,
)
from smartscript_depot.meta._do_stack import child_env_with_do_stack

DO_RECEIPT_SCHEMA_VERSION = "do.receipt.v1"
DEFAULT_RECEIPT_SECRET_ENV = "SMARTSCRIPT_DO_RECEIPT_KEY"
DEFAULT_LOCAL_SECRET_KEY = "smartscript-depot-local-dev-key"

VALID_RECEIPT_STATUSES: frozenset[str] = frozenset({"ok", "held", "fallback", "error"})
VALID_RECEIPT_ROUTES: frozenset[str] = frozenset(
    {
        "ROUTE_TO_EXISTING",
        "AUTO_COMPOSE_NOW",
        "PASS_THROUGH",
        "HOLD",
        "S0_PRECISION_LEAF",
    }
)
DEFAULT_PYTEST_TIMEOUT_SECONDS = 60.0


def resolve_receipt_secret(secret_key: str | None = None) -> str:
    """Resolve the HMAC secret key from explicit arg, env var, or local dev fallback."""
    if isinstance(secret_key, str) and secret_key.strip():
        return secret_key
    env_val = os.environ.get(DEFAULT_RECEIPT_SECRET_ENV, "").strip()
    if env_val:
        return env_val
    return DEFAULT_LOCAL_SECRET_KEY


def _normalize_latency_ms(latency_ms: Mapping[str, Any] | None) -> dict[str, float]:
    src = latency_ms or {}
    s0 = round(float(src.get("s0", 0.0)), 3)
    s1 = round(float(src.get("s1", 0.0)), 3)
    s2_compose = round(float(src.get("s2_compose", 0.0)), 3)
    execute = round(float(src.get("execute", 0.0)), 3)
    total_raw = src.get("total")
    total = round(float(total_raw), 3) if total_raw is not None else round(s0 + s1 + s2_compose + execute, 3)
    return {
        "s0": s0,
        "s1": s1,
        "s2_compose": s2_compose,
        "execute": execute,
        "total": total,
    }


def build_signed_do_receipt(
    *,
    status: str,
    route: str,
    pack_uri: str,
    pack_version: str,
    capability_stage: int = 0,
    provenance: str = "live_execution",
    latency_ms: Mapping[str, Any] | None = None,
    outputs: Mapping[str, Any] | None = None,
    n_minus_1_rollback_ref: str | None = None,
    request_id: str | None = None,
    secret_key: str | None = None,
) -> dict[str, Any]:
    """Construct and HMAC-SHA256 sign a canonical `do.receipt.v1` dictionary."""
    if status not in VALID_RECEIPT_STATUSES:
        raise ValueError(f"invalid receipt status {status!r}; expected one of {sorted(VALID_RECEIPT_STATUSES)}")
    if route not in VALID_RECEIPT_ROUTES:
        raise ValueError(f"invalid receipt route {route!r}; expected one of {sorted(VALID_RECEIPT_ROUTES)}")

    payload: dict[str, Any] = {
        "schema_version": DO_RECEIPT_SCHEMA_VERSION,
        "request_id": request_id if isinstance(request_id, str) and request_id.strip() else uuid.uuid4().hex,
        "status": status,
        "route": route,
        "pack_uri": str(pack_uri),
        "pack_version": str(pack_version),
        "capability_stage": int(capability_stage),
        "provenance": str(provenance),
        "latency_ms": _normalize_latency_ms(latency_ms),
        "outputs": dict(outputs) if outputs is not None else {},
        "n_minus_1_rollback_ref": n_minus_1_rollback_ref,
    }
    return sign_receipt(payload, secret_key=resolve_receipt_secret(secret_key))


def verify_do_receipt(receipt: Mapping[str, Any], *, secret_key: str) -> bool:
    """Verify schema version and HMAC-SHA256 signature of a `do.receipt.v1` receipt."""
    if not isinstance(receipt, Mapping):
        return False
    if receipt.get("schema_version") != DO_RECEIPT_SCHEMA_VERSION:
        return False
    return verify_receipt(receipt, secret_key=secret_key)


def assert_valid_do_receipt(receipt: Mapping[str, Any], *, secret_key: str) -> None:
    """Raise ReceiptVerificationError if signature or `do.receipt.v1` schema is invalid."""
    assert_valid_receipt(receipt, secret_key=secret_key)
    schema_version = receipt.get("schema_version") if isinstance(receipt, Mapping) else None
    if schema_version != DO_RECEIPT_SCHEMA_VERSION:
        raise ReceiptVerificationError(
            f"unexpected receipt schema_version {schema_version!r}; expected {DO_RECEIPT_SCHEMA_VERSION!r}"
        )


def _resolve_target_path(raw_path: str | Path, root: Path | None) -> Path:
    path = Path(raw_path)
    if not path.is_absolute() and root is not None:
        return (root / path).resolve()
    return path.resolve()


def _display_path(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    return path.name


def _run_file_checks(path: Path, display_name: str, checks: Sequence[str]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": display_name,
        "passed": True,
        "checks": {},
        "errors": [],
    }
    if not path.exists() or not path.is_file():
        result["passed"] = False
        result["errors"].append("target file does not exist")
        return result

    try:
        encoding = "utf-8-sig" if path.suffix.lower() == ".json" else "utf-8"
        content = path.read_text(encoding=encoding)
    except (OSError, UnicodeDecodeError) as exc:
        result["passed"] = False
        result["errors"].append(f"failed to read file: {exc}")
        return result

    suffix = path.suffix.lower()
    for check_name in checks:
        if check_name == "syntax":
            if suffix == ".py":
                try:
                    ast.parse(content, filename=display_name)
                    result["checks"]["syntax"] = {"passed": True}
                except SyntaxError as exc:
                    result["passed"] = False
                    msg = f"python syntax error at line {exc.lineno}: {exc.msg}"
                    result["checks"]["syntax"] = {"passed": False, "error": msg}
                    result["errors"].append(msg)
            elif suffix == ".json":
                try:
                    json.loads(content)
                    result["checks"]["syntax"] = {"passed": True}
                except json.JSONDecodeError as exc:
                    result["passed"] = False
                    msg = f"json syntax error at line {exc.lineno}: {exc.msg}"
                    result["checks"]["syntax"] = {"passed": False, "error": msg}
                    result["errors"].append(msg)
            else:
                result["checks"]["syntax"] = {"passed": True, "skipped": True}
        elif check_name == "airlock":
            try:
                check_airlock(content)
                result["checks"]["airlock"] = {"passed": True}
            except AirlockViolationError as exc:
                result["passed"] = False
                result["checks"]["airlock"] = {"passed": False, "error": exc.message}
                result["errors"].append(f"airlock: {exc.message}")
        elif check_name == "injection":
            hits = detect_prompt_injection(content)
            if hits:
                result["passed"] = False
                result["checks"]["injection"] = {"passed": False, "matches": hits}
                result["errors"].append(f"injection patterns detected: {', '.join(hits)}")
            else:
                result["checks"]["injection"] = {"passed": True, "matches": []}
        else:
            result["passed"] = False
            msg = f"unknown check: {check_name}"
            result["checks"][check_name] = {"passed": False, "error": msg}
            result["errors"].append(msg)

    return result


def _windows_silent_subprocess_kwargs() -> dict[str, Any]:
    if sys.platform != "win32":
        return {}
    kwargs: dict[str, Any] = {}
    create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if create_no_window:
        kwargs["creationflags"] = create_no_window
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    startf_useshowwindow = getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
    if startupinfo_cls is not None and startf_useshowwindow:
        startupinfo = startupinfo_cls()
        startupinfo.dwFlags |= startf_useshowwindow
        startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        kwargs["startupinfo"] = startupinfo
    return kwargs


def _run_pytest_command(
    resolved_paths: Sequence[Path],
    root: Path | None,
    timeout_seconds: float = DEFAULT_PYTEST_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    test_targets = [
        str(p)
        for p in resolved_paths
        if p.exists() and p.is_file() and p.suffix.lower() == ".py" and p.name.startswith("test_")
    ]
    cmd = [sys.executable, "-m", "pytest", "-q", *test_targets]
    cwd = str(root) if root is not None else None
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env_with_do_stack(),
            timeout=timeout_seconds,
            check=False,
            **_windows_silent_subprocess_kwargs(),
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "command": "pytest -q",
            "targets": [Path(t).name for t in test_targets],
            "exit_code": int(proc.returncode),
            "passed": proc.returncode == 0,
            "duration_ms": elapsed_ms,
            "stdout_tail": proc.stdout[-500:] if proc.stdout else "",
            "stderr_tail": proc.stderr[-500:] if proc.stderr else "",
        }
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "command": "pytest -q",
            "targets": [Path(t).name for t in test_targets],
            "exit_code": -1,
            "passed": False,
            "duration_ms": elapsed_ms,
            "stdout_tail": "",
            "stderr_tail": f"pytest timed out after {timeout_seconds}s",
        }
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "command": "pytest -q",
            "targets": [Path(t).name for t in test_targets],
            "exit_code": -1,
            "passed": False,
            "duration_ms": elapsed_ms,
            "stdout_tail": "",
            "stderr_tail": str(exc),
        }


def verify_slice(
    target_paths: Sequence[str | Path] | None = None,
    *,
    repo_root: Path | str | None = None,
    secret_key: str | None = None,
    request_id: str | None = None,
    capability_stage: int = 0,
    checks: Sequence[str] = ("syntax", "airlock", "injection"),
    run_commands: bool = False,
) -> dict[str, Any]:
    """Run S0 verification checks over target files and return a signed `do.receipt.v1`."""
    t_total_start = time.perf_counter()
    root = Path(repo_root).resolve() if repo_root is not None else None
    resolved_paths = [_resolve_target_path(p, root) for p in (target_paths or ())]

    t_s0_start = time.perf_counter()
    file_results = [
        _run_file_checks(path, _display_path(path, root), checks)
        for path in resolved_paths
    ]
    s0_ms = (time.perf_counter() - t_s0_start) * 1000.0

    command_receipts: list[dict[str, Any]] = []
    execute_ms = 0.0
    if run_commands:
        t_exec_start = time.perf_counter()
        command_receipts.append(_run_pytest_command(resolved_paths, root))
        execute_ms = (time.perf_counter() - t_exec_start) * 1000.0

    all_files_passed = all(item["passed"] for item in file_results)
    all_commands_passed = all(item["passed"] for item in command_receipts)
    status = "ok" if (all_files_passed and all_commands_passed) else "error"
    total_ms = (time.perf_counter() - t_total_start) * 1000.0

    remediation_diagnostics: list[dict[str, Any]] = []
    remediation_text = ""
    if status == "error":
        from smartscript_depot.verification.remediation_diagnostics import (
            diagnose_verification_failure,
            format_diagnostic_text,
        )

        for item in file_results:
            if not item["passed"]:
                target = str(item.get("path") or "")
                errors = item.get("errors") or []
                if errors:
                    for err in errors:
                        remediation_diagnostics.append(
                            diagnose_verification_failure(err, target_path=target)
                        )
                else:
                    remediation_diagnostics.append(
                        diagnose_verification_failure(
                            "verification failed",
                            target_path=target,
                        )
                    )
        for cmd in command_receipts:
            if not cmd["passed"]:
                targets = cmd.get("targets") or []
                target = str(targets[0]) if targets else None
                cmd_detail = (
                    str(cmd.get("stderr_tail") or "").strip()
                    or str(cmd.get("stdout_tail") or "").strip()
                    or f"{cmd.get('command', 'command')} exited with code {cmd.get('exit_code')}"
                )
                remediation_diagnostics.append(
                    diagnose_verification_failure(
                        cmd_detail,
                        target_path=target,
                        field="command_receipts",
                    )
                )
        remediation_text = format_diagnostic_text(remediation_diagnostics)

    outputs: dict[str, Any] = {
        "checks_requested": list(checks),
        "target_count": len(file_results),
        "passed_count": sum(1 for item in file_results if item["passed"]),
        "failed_count": sum(1 for item in file_results if not item["passed"]),
        "file_results": file_results,
        "command_receipts": command_receipts,
        "remediation_diagnostics": remediation_diagnostics,
        "remediation_text": remediation_text,
    }

    return build_signed_do_receipt(
        status=status,
        route="S0_PRECISION_LEAF",
        pack_uri="depot://verify/slice",
        pack_version="0.2.0",
        capability_stage=capability_stage,
        provenance="live_execution",
        latency_ms={
            "s0": s0_ms,
            "s1": 0.0,
            "s2_compose": 0.0,
            "execute": execute_ms,
            "total": total_ms,
        },
        outputs=outputs,
        n_minus_1_rollback_ref=None,
        request_id=request_id,
        secret_key=secret_key,
    )
