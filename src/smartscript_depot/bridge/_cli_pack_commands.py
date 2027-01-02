"""Pack authoring, inspection, audit, doctor, router, and stdio server CLI handlers."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

    from smartscript_depot.core.registry import PackRegistry

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve ``name`` through ``smartscript_depot.bridge.cli`` if present in its ``__dict__``."""
    cli_mod = sys.modules.get("smartscript_depot.bridge.cli")
    if cli_mod is not None and name in cli_mod.__dict__:
        return cli_mod.__dict__[name]
    return default


def _get_emit(emit_fn: Callable[..., None] | None) -> Callable[..., None]:
    if emit_fn is not None:
        return emit_fn
    from smartscript_depot.bridge.cli import _emit

    return _emit


def _validate_safe_ident(value: str, label: str) -> str | None:
    if not value or value != value.strip():
        return f"Invalid {label} {value!r}: must be non-empty without leading/trailing whitespace."
    if ".." in value or "/" in value or "\\" in value:
        return f"Invalid {label} {value!r}: must not contain '..', '/', or '\\'."
    if not _SAFE_IDENT_RE.fullmatch(value):
        return (
            f"Invalid {label} {value!r}: must start with an alphanumeric character "
            "and contain only letters, digits, '.', '_', or '-'."
        )
    return None


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".new-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _cmd_new(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    emit = _get_emit(emit_fn)
    validate_safe_ident = _facade_attr("_validate_safe_ident", _validate_safe_ident)
    atomic_write_json = _facade_attr("_atomic_write_json", _atomic_write_json)
    name_err = validate_safe_ident(args.name, "name")
    if name_err is not None:
        print(f"Error: {name_err}", file=sys.stderr)
        return 2
    ns_err = validate_safe_ident(args.namespace, "namespace")
    if ns_err is not None:
        print(f"Error: {ns_err}", file=sys.stderr)
        return 2

    target = Path(args.dir) / f"{args.name}.smartscript.json"
    if target.exists() and not args.force:
        print(
            f"Error: Target file already exists: {target}. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    pack_id = f"{args.namespace}.{args.name}"
    uri = f"depot://{args.namespace}/{args.name}"
    description = args.description or f"SmartScript pack {pack_id}."
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "uri": uri,
        "name": args.name,
        "version": "0.1.0",
        "description": description,
        "effect_row": ["read_only"],
        "uses": [],
        "mixins": [],
        "params": {},
        "steps": [
            {
                "id": "canonicalize_sample",
                "kind": "det",
                "params": {
                    "action": "json_codec",
                    "mode": "canonicalize",
                    "payload": {"hello": "smartscript"},
                },
            }
        ],
        "metadata": {
            "namespace": args.namespace,
            "description": description,
        },
    }
    atomic_write_json(target, manifest)

    payload = {
        "ok": True,
        "path": str(target),
        "uri": uri,
        "id": pack_id,
        "name": args.name,
        "namespace": args.namespace,
        "schema_version": "smartscript.v2.1",
    }
    if args.json:
        emit(payload, as_json=True)
    else:
        print(f"Created SmartScript pack '{pack_id}' at {target}")
        print(f"uri: {uri}")
        print(f"schema_version: {payload['schema_version']}")
    return 0


def _cmd_list(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    emit = _get_emit(emit_fn)
    packs = registry.list_packs()
    if args.json:
        emit({"packs": packs}, as_json=True)
    else:
        for pack in packs:
            if isinstance(pack, dict):
                print(pack.get("uri") or pack.get("id") or pack)
            else:
                print(pack)
    return 0


def _cmd_inspect(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.bridge.jsonrpc import _serialize_manifest

    emit = _get_emit(emit_fn)
    manifest = registry.load_manifest(args.uri)
    payload = _serialize_manifest(manifest)
    emit(payload, as_json=bool(args.json))
    return 0


def _cmd_explain(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.explain import explain_pack, explain_pack_dict

    emit = _get_emit(emit_fn)
    if args.json:
        data = dict(explain_pack_dict(args.target))
        data["target"] = args.target
        emit(data, as_json=True)
    else:
        print(explain_pack(args.target))
    return 0


def _cmd_audit(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.testing.perturbation import audit_pack_resilience

    emit = _get_emit(emit_fn)
    receipt = audit_pack_resilience(args.target, registry=registry)
    if args.json:
        emit(receipt.to_dict(), as_json=True)
        return 0 if receipt.passed else 1

    verdict = "PASS" if receipt.passed else "FAIL"
    print(f"Audit: {verdict} ({receipt.pack_id})")
    print(f"stage_graduation_ready: {receipt.stage_graduation_ready}")
    print("Checks:")
    for name in (
        "prompt_injection",
        "airlock_secret_leak",
        "offline_fail_closed",
        "perturbation_stability",
    ):
        res = receipt.checks.get(name)
        status = res.status if res is not None else "UNKNOWN"
        print(f"  - {name}: {status}")
    maturity_status = "PASS" if receipt.maturity_valid else "FAIL"
    print(f"  - maturity: {maturity_status}")
    if receipt.failures:
        print("Findings:")
        for finding in receipt.failures:
            print(f"  - {finding}")
    return 0 if receipt.passed else 1


def _cmd_serve_rpc(_args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.bridge.jsonrpc import JsonRpcServer

    server = JsonRpcServer(registry=registry)
    return server.serve_stdio()


def _cmd_init(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    emit = _get_emit(emit_fn)
    try:
        from smartscript_depot.config.loader import init_global_config  # type: ignore[import-not-found]

        result = init_global_config()
        if isinstance(result, Path):
            if args.json:
                emit({"ok": True, "path": str(result)}, as_json=True)
            else:
                emit(str(result), as_json=False)
        else:
            emit(result, as_json=args.json)
    except ImportError:
        payload = {
            "ok": True,
            "status": "skipped",
            "message": "Config package (smartscript_depot.config) is not installed; skipping global config init.",
        }
        if args.json:
            emit(payload, as_json=True)
        else:
            print(payload["message"])
    return 0


def _format_doctor_providers(providers: dict[str, Any]) -> list[str]:
    lines = ["", "Providers:"]
    for name, info in providers.items():
        if not isinstance(info, dict):
            lines.append(f"  - {name}: {info}")
            continue
        kind = info.get("kind", "unknown")
        scope = "local" if info.get("local") else "cloud"
        details = [f"kind={kind}", scope]
        api_key_env = info.get("api_key_env")
        if api_key_env:
            secret_state = "set" if info.get("secret_present") else "missing"
            details.append(f"{api_key_env}={secret_state}")
        if "reachable" in info:
            reach_state = "reachable" if info.get("reachable") else "unreachable"
            reach_detail = info.get("reachability_detail")
            details.append(f"{reach_state} ({reach_detail})" if reach_detail else reach_state)
        lines.append(f"  - {name}: {', '.join(details)}")
    return lines


def _format_doctor_abilities(abilities: dict[str, Any]) -> list[str]:
    lines = ["", "Abilities:"]
    for name, info in abilities.items():
        if not isinstance(info, dict):
            lines.append(f"  - {name}: {info}")
            continue
        provider = info.get("provider", "?")
        model = info.get("model", "?")
        state = "ok" if info.get("provider_known", True) else "unknown-provider"
        fallbacks = info.get("fallbacks") or []
        fb_text = f", fallbacks={','.join(str(fb) for fb in fallbacks)}" if fallbacks else ""
        lines.append(f"  - {name}: {provider}/{model} [{state}]{fb_text}")
    return lines


def _format_doctor_pack_dirs(pack_dirs: list[Any]) -> list[str]:
    lines = ["", "Pack Directories:"]
    if not pack_dirs:
        lines.append("  (none)")
        return lines
    for entry in pack_dirs:
        if isinstance(entry, dict):
            marker = "exists" if entry.get("exists") else "missing"
            lines.append(f"  - [{marker}] {entry.get('path', '')}")
        else:
            lines.append(f"  - {entry}")
    return lines


def _format_doctor_report(report: dict[str, Any]) -> str:
    """Render a doctor report dict into clean, grouped human-readable sections."""
    status_label = "OK" if report.get("ok") else "ISSUES FOUND"
    if report.get("live"):
        banner = f"SmartScript Depot Doctor: {status_label} (mode: live_probed)"
    else:
        banner = (
            f"SmartScript Depot Doctor: {status_label} "
            "(mode: config_only (use --live to probe endpoints))"
        )
    lines: list[str] = [banner]

    providers = report.get("providers")
    if isinstance(providers, dict):
        lines.extend(_format_doctor_providers(providers))

    abilities = report.get("abilities")
    if isinstance(abilities, dict):
        lines.extend(_format_doctor_abilities(abilities))

    pack_dirs = report.get("pack_dirs")
    active_pack_line: str | None = None
    if "active_pack_count" in report:
        total = report.get("active_pack_count", 0)
        builtin = report.get("builtin_pack_count", 0)
        plugin = report.get("plugin_pack_count", 0)
        active_pack_line = f"Active Packs: {total} (built-in: {builtin}, plugin: {plugin})"

    if isinstance(pack_dirs, list):
        lines.extend(_format_doctor_pack_dirs(pack_dirs))
        if active_pack_line is not None:
            lines.append(active_pack_line)
    elif active_pack_line is not None:
        lines.extend(["", active_pack_line])

    warnings = report.get("warnings")
    if isinstance(warnings, list):
        lines.extend(["", "Warnings:"])
        lines.extend([f"  - {w}" for w in warnings] if warnings else ["  (none)"])

    if not any(isinstance(report.get(k), (dict, list)) for k in ("providers", "abilities", "pack_dirs")):
        excluded = {
            "ok",
            "mode",
            "live",
            "active_pack_count",
            "builtin_pack_count",
            "plugin_pack_count",
        }
        for key, value in report.items():
            if key not in excluded:
                lines.append(f"  {key}: {value}")

    return "\n".join(lines)


def _cmd_doctor(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    emit = _get_emit(emit_fn)
    try:
        from smartscript_depot.config.loader import run_doctor  # type: ignore[import-not-found]

        try:
            report = run_doctor(live=bool(args.live))
        except TypeError:
            report = run_doctor()
    except ImportError:
        from smartscript_depot.bridge.jsonrpc import _local_doctor

        report = _local_doctor(registry)

    report = dict(report)
    is_live = bool(report.get("live"))
    try:
        from smartscript_depot.config.loader import (  # type: ignore[import-not-found]
            doctor_mode_label,
            summarize_active_packs,
        )

        report["mode"] = doctor_mode_label(is_live, human=False)
        pack_summary = summarize_active_packs(registry)
    except ImportError:
        report["mode"] = "live_probed" if is_live else "config_only"
        packs = registry.list_packs()
        total = len(packs)
        pack_summary = {
            "active_pack_count": total,
            "builtin_pack_count": total,
            "plugin_pack_count": 0,
        }
    report.update(pack_summary)

    if args.json:
        emit(report, as_json=True)
    else:
        print(_facade_attr("_format_doctor_report", _format_doctor_report)(report))
    return 0


def _cmd_do(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.meta.do_router import DoRouter
    from smartscript_depot.meta.stage_controller import StageController

    emit = _get_emit(emit_fn)
    controller = StageController()
    if args.stage_status:
        payload = {
            "stage": controller.stage,
            "escape_rate": controller.escape_rate,
            "failure_rate": controller.failure_rate,
            "capability_gaps_logged": controller.capability_gaps_logged,
        }
        emit(payload, as_json=args.json)
        return 0
    if args.stage_demote:
        payload = controller.demote(reason="cli_stage_demote")
        emit(payload, as_json=args.json)
        return 0
    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2
    router = DoRouter(registry=registry, stage_controller=controller)
    receipt = router.dispatch(
        args.intent,
        context=ctx,
        read_only_leaf=bool(args.read_only_leaf),
    )
    emit(receipt, as_json=args.json)
    return 0


def _cmd_mcp(_args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.bridge.mcp_server import run_stdio_server

    return run_stdio_server()


__all__ = [
    "_SAFE_IDENT_RE",
    "_atomic_write_json",
    "_cmd_audit",
    "_cmd_do",
    "_cmd_doctor",
    "_cmd_explain",
    "_cmd_init",
    "_cmd_inspect",
    "_cmd_list",
    "_cmd_mcp",
    "_cmd_new",
    "_cmd_serve_rpc",
    "_format_doctor_abilities",
    "_format_doctor_pack_dirs",
    "_format_doctor_providers",
    "_format_doctor_report",
    "_validate_safe_ident",
]
