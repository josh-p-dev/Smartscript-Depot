"""Static dry-run plan verification and optional offline DagExecutor smoke probe."""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import sha384_canonical_json
from smartscript_depot.bridge._dev_check_cells._common import elapsed_ms, make_check
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    validate_entry_point_path,
)
from smartscript_depot.explain import build_dry_run_plan

_ENTRY_POINT_KEYS: tuple[str, ...] = ("entrypoint", "entry_point", "script", "path")
_PLAN_COPY_FIELDS: tuple[str, ...] = (
    "uri",
    "description",
    "input_schema",
    "output_schema",
    "abilities",
    "effect_row",
    "effects",
)
_OFFLINE_EXEC_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    LookupError,
    RuntimeError,
)


def check_dry_run_plan(
    manifest: DagManifest | None,
    parsed: Mapping[str, Any] | None,
    pack_root: Path,
) -> dict[str, Any]:
    """Validate step IDs, dependencies, entry-point airlocks, cycles, and dry-run plan digest."""
    start_ns = time.perf_counter_ns()

    def _res(
        status: str,
        message: str,
        fix_hint: str,
        sha: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        return make_check(
            "dry_run_plan",
            "Dry-Run Plan Verification",
            status,
            message,
            fix_hint,
            elapsed_ms(start_ns),
            sha,
            evidence,
        )

    if manifest is None or parsed is None:
        return _res(
            "fail",
            "Cannot build dry-run plan because manifest validation failed.",
            "Fix the manifest schema errors first, then re-run dev-check.",
            "",
            {"step_count": 0},
        )

    seen_ids: set[str] = set()
    duplicates: list[str] = []
    dangling_refs: list[str] = []
    airlock_errors: list[str] = []

    for step in manifest.steps:
        if step.id in seen_ids:
            duplicates.append(step.id)
        seen_ids.add(step.id)

    for step in manifest.steps:
        for dep in step.depends_on:
            if dep not in seen_ids:
                dangling_refs.append(f"{step.id} -> {dep}")
        for key in _ENTRY_POINT_KEYS:
            value = step.params.get(key)
            if isinstance(value, str) and value.strip():
                try:
                    validate_entry_point_path(value, pack_root=pack_root)
                except EntryPointAirlockError as exc:
                    airlock_errors.append(f"{step.id}.{key}: {exc}")

    issues: list[str] = []
    if duplicates:
        issues.append(f"duplicate step id(s): {', '.join(sorted(set(duplicates)))}")
    if dangling_refs:
        issues.append(f"dangling depends_on ref(s): {', '.join(dangling_refs)}")
    if airlock_errors:
        issues.append(f"entry-point airlock violation(s): {'; '.join(airlock_errors)}")

    if issues:
        return _res(
            "fail",
            f"Dry-run plan failed: {'; '.join(issues)}.",
            "Fix duplicate step IDs, dangling depends_on references, or escaping entry-point paths.",
            "",
            {
                "step_count": len(manifest.steps),
                "duplicates": duplicates,
                "dangling_refs": dangling_refs,
                "airlock_errors": airlock_errors,
            },
        )

    try:
        ordered_nodes = topological_sort_steps(manifest.steps)
    except DagValidationError as exc:
        return _res(
            "fail",
            f"DAG topological sort failed: {exc}",
            "Break the dependency cycle in step 'depends_on' links.",
            "",
            {"step_count": len(manifest.steps), "cycle_error": str(exc)},
        )

    ordered_steps = [node.to_dict() for node in ordered_nodes]
    plan_manifest = manifest.to_dict()
    for field in _PLAN_COPY_FIELDS:
        if field in parsed and parsed[field] is not None:
            plan_manifest[field] = parsed[field]

    plan = build_dry_run_plan(plan_manifest, ordered_steps, source_path=str(pack_root))
    plan_digest = sha384_canonical_json(plan)
    return _res(
        "pass",
        f"Dry-run plan verified ({len(ordered_steps)} step(s), sha384={plan_digest[:12]}...).",
        "",
        plan_digest,
        {
            "step_count": len(ordered_steps),
            "execution_order": [node.id for node in ordered_nodes],
            "plan_sha384": plan_digest,
        },
    )


def _extract_verdict_label(verdict: Any) -> str:
    if isinstance(verdict, str):
        return verdict
    if isinstance(verdict, Mapping):
        return str(verdict.get("verdict") or "")
    label = getattr(verdict, "verdict", None)
    return str(label) if label is not None else ""


def _collect_unresolved_refs(obj: Any, found: list[str]) -> None:
    """Recursively collect ``UNRESOLVED_REF`` diagnostics from receipts and traces."""
    if isinstance(obj, Mapping):
        err_code = obj.get("error_code")
        verdict = obj.get("verdict")
        error = obj.get("error")
        if err_code == "UNRESOLVED_REF" or verdict == "UNRESOLVED_REF":
            detail = str(error or err_code or verdict)
            if detail not in found:
                found.append(detail)
        elif isinstance(error, str) and "UNRESOLVED_REF" in error and error not in found:
            found.append(error)
        for key in ("evidence_refs", "trace", "step_receipts", "sub_receipt", "outputs"):
            if key in obj:
                _collect_unresolved_refs(obj[key], found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_unresolved_refs(item, found)
    elif isinstance(obj, str) and "unresolved_ref" in obj.lower() and obj not in found:
        found.append(obj)


def _digest_offline_evidence(payload: dict[str, Any]) -> str:
    return sha384_canonical_json(payload)


def check_offline_exec(manifest: DagManifest | None) -> dict[str, Any]:
    """Execute *manifest* via ``DagExecutor(..., offline=True)`` to catch ref/runtime failures."""
    start_ns = time.perf_counter_ns()

    def _res(
        status: str,
        message: str,
        fix_hint: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        digest_payload = {
            "ok": evidence.get("ok", False),
            "exec_status": evidence.get("exec_status", ""),
            "verdict": evidence.get("verdict", ""),
            "error_code": evidence.get("error_code"),
            "unresolved_refs": evidence.get("unresolved_refs", []),
            "errors": evidence.get("errors", []),
            "step_count": evidence.get("step_count", 0),
        }
        return make_check(
            "offline_exec",
            "Offline Execution Smoke Probe",
            status,
            message,
            fix_hint,
            elapsed_ms(start_ns),
            _digest_offline_evidence(digest_payload),
            evidence,
        )

    if manifest is None:
        return _res(
            "fail",
            "Cannot run offline execution smoke probe because manifest validation failed.",
            "Fix the manifest schema errors first, then re-run dev-check --offline-exec.",
            {
                "ok": False,
                "offline": True,
                "exec_status": "skipped",
                "verdict": "",
                "error_code": "MANIFEST_INVALID",
                "unresolved_refs": [],
                "errors": ["manifest validation failed"],
                "step_count": 0,
            },
        )

    from smartscript_depot.core.executor import DagExecutor
    from smartscript_depot.core.registry import PackRegistry

    registry = PackRegistry(pqc_strict=False)
    executor = DagExecutor(registry=registry, offline=True, pqc_strict=False)

    try:
        receipt = executor.execute(
            manifest,
            context={"run_id": f"dev-check-offline:{manifest.id}"},
            offline=True,
        )
    except _OFFLINE_EXEC_ERRORS as exc:
        err_text = str(exc)
        is_unresolved = "UNRESOLVED_REF" in err_text
        error_code = "UNRESOLVED_REF" if is_unresolved else type(exc).__name__
        unresolved = [err_text] if is_unresolved else []
        return _res(
            "fail",
            f"Offline execution failed ({error_code}): {err_text}",
            (
                "Ensure all 'uses', 'call', and algebraic step references resolve offline."
                if is_unresolved or error_code == "PackNotFoundError"
                else "Fix the runtime error raised during offline DagExecutor execution."
            ),
            {
                "ok": False,
                "offline": True,
                "exec_status": "exception",
                "verdict": "",
                "error_code": error_code,
                "unresolved_refs": unresolved,
                "errors": [err_text],
                "step_count": 0,
            },
        )

    exec_status = str(receipt.status)
    verdict_label = _extract_verdict_label(receipt.verdict)
    step_count = len(receipt.step_receipts)
    unresolved_refs: list[str] = []
    _collect_unresolved_refs(receipt.to_dict(), unresolved_refs)

    error_code = receipt.outputs.get("error_code")
    top_error = receipt.outputs.get("error")
    errors: list[str] = [str(top_error)] if top_error else []
    if unresolved_refs:
        error_code = "UNRESOLVED_REF"
        preview = "; ".join(unresolved_refs[:3])
        return _res(
            "fail",
            f"Offline execution detected UNRESOLVED_REF: {preview}",
            "Fix or declare all unresolved step/compose references before publishing.",
            {
                "ok": False,
                "offline": True,
                "exec_status": exec_status,
                "verdict": verdict_label,
                "error_code": "UNRESOLVED_REF",
                "unresolved_refs": unresolved_refs,
                "errors": errors or unresolved_refs,
                "step_count": step_count,
            },
        )

    if exec_status in {"error", "violation"}:
        final_code = str(error_code or ("EXECUTION_VIOLATION" if exec_status == "violation" else "EXECUTION_ERROR"))
        detail = f": {top_error}" if top_error else ""
        return _res(
            "fail",
            f"Offline execution returned status '{exec_status}' ({final_code}){detail}",
            "Inspect failing step outputs and fix broken actions, guards, or references.",
            {
                "ok": False,
                "offline": True,
                "exec_status": exec_status,
                "verdict": verdict_label,
                "error_code": final_code,
                "unresolved_refs": [],
                "errors": errors or [f"execution status={exec_status}"],
                "step_count": step_count,
            },
        )

    if exec_status == "degraded":
        return _res(
            "warn",
            (
                f"Offline execution completed with degraded intelligence step(s) "
                f"({verdict_label or 'INTELLIGENCE_UNAVAILABLE'}); 0 unresolved refs."
            ),
            "Live S1/S2 gears are disabled in --offline-exec mode; verify live gears separately if required.",
            {
                "ok": True,
                "offline": True,
                "exec_status": exec_status,
                "verdict": verdict_label,
                "error_code": None,
                "unresolved_refs": [],
                "errors": [],
                "step_count": step_count,
            },
        )

    if exec_status != "ok":
        return _res(
            "fail",
            f"Offline execution returned unexpected status '{exec_status}'.",
            "Ensure DagExecutor returns a recognized status ('ok', 'degraded', 'error', 'violation').",
            {
                "ok": False,
                "offline": True,
                "exec_status": exec_status,
                "verdict": verdict_label,
                "error_code": "UNEXPECTED_STATUS",
                "unresolved_refs": [],
                "errors": [f"unexpected status={exec_status}"],
                "step_count": step_count,
            },
        )

    return _res(
        "pass",
        f"Offline execution succeeded ({step_count} step receipt(s), verdict={verdict_label or 'ALIGNED'}).",
        "",
        {
            "ok": True,
            "offline": True,
            "exec_status": exec_status,
            "verdict": verdict_label,
            "error_code": None,
            "unresolved_refs": [],
            "errors": [],
            "step_count": step_count,
        },
    )
