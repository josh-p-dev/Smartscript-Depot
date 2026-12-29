"""Command-line interface for SmartScript Depot."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from smartscript_depot import __version__
from smartscript_depot.bridge.jsonrpc import JsonRpcServer, _local_doctor, _serialize_manifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry


def _emit(data: Any, *, as_json: bool, out: str | None = None) -> None:
    if as_json:
        rendered = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    elif isinstance(data, dict):
        rendered = "\n".join(f"{key}: {value}" for key, value in data.items())
    elif isinstance(data, list):
        rendered = "\n".join(str(item) for item in data)
    else:
        rendered = str(data)

    if out:
        out_path = Path(out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)


def _split_tokens(values: list[str] | None) -> tuple[str, ...]:
    if not values:
        return ()
    tokens: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)
    return tuple(tokens)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot",
        description="Composable 3-gear SmartScript runtime, DAG composer, and agentic engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute a SmartScript pack URI or file path.")
    run_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    run_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    run_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    list_p = sub.add_parser("list", help="List available SmartScript packs.")
    list_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    inspect_p = sub.add_parser("inspect", help="Inspect a resolved SmartScript manifest.")
    inspect_p.add_argument("uri", help="Pack URI (depot://...) or filesystem path.")
    inspect_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    explain_p = sub.add_parser("explain", help="Explain a SmartScript pack tree and inferred effects.")
    explain_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    explain_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("serve-rpc", help="Run newline-delimited JSON-RPC 2.0 server over stdio.")

    init_p = sub.add_parser("init", help="Initialize global SmartScript Depot configuration.")
    init_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    doctor_p = sub.add_parser("doctor", help="Run SmartScript Depot environment self-check.")
    doctor_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    do_p = sub.add_parser("do", help="Route an intent through the meta /do router.")
    do_p.add_argument("intent", nargs="?", default="", help="Intent string to route.")
    do_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    do_p.add_argument("--read-only-leaf", action="store_true", help="Execute via S0 precision leaf bypass.")
    do_p.add_argument("--stage-demote", action="store_true", help="Immediately demote capability stage.")
    do_p.add_argument("--stage-status", action="store_true", help="Show current capability stage status.")
    do_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("mcp", help="Run Model Context Protocol (MCP) server over stdio.")

    verify_p = sub.add_parser("verify", help="Statically verify a SmartScript manifest.")
    verify_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    verify_p.add_argument("--allowed-effects", nargs="+", default=None, help="Allowed effect tags.")
    verify_p.add_argument("--max-cost", type=float, default=None, help="Maximum allowed USD cost.")
    verify_p.add_argument("--max-depth", type=int, default=32, help="Maximum call/recursion depth.")
    verify_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    verify_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    return parser


def _cmd_verify(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static

    manifest = registry.load_manifest(args.target)
    allowed_tokens = _split_tokens(args.allowed_effects)
    policy = VerificationPolicy(
        allowed_effects=allowed_tokens or None,
        max_cost_usd=args.max_cost,
        max_depth=args.max_depth,
    )
    report = verify_manifest_static(
        manifest,
        policy=policy,
        manifest_loader=registry.load_manifest,
    )
    payload: dict[str, Any] = (
        report.to_dict()
        if args.json
        else {
            "ok": report.ok,
            "manifest_id": report.manifest_id,
            "effect_ok": report.effect_result.ok,
            "taint_ok": report.taint_result.ok,
            "bounds_ok": report.bounds_result.ok,
            "elapsed_ms": round(report.elapsed_ms, 3),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0 if report.ok else 1


def _cmd_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2

    executor = DagExecutor(registry=registry)
    receipt = executor.execute(args.target, context=ctx)
    payload = receipt.to_dict() if hasattr(receipt, "to_dict") else receipt
    if args.json:
        _emit(payload, as_json=True)
    else:
        print(f"status: {payload.get('status')}")
        print(f"script_id: {payload.get('script_id')}")
        print(f"provenance: {payload.get('provenance')}")
        verdict = payload.get("verdict")
        if isinstance(verdict, dict):
            print(f"verdict: {verdict.get('verdict')}")
    return 0


def _cmd_list(args: argparse.Namespace, registry: PackRegistry) -> int:
    packs = registry.list_packs()
    if args.json:
        _emit({"packs": packs}, as_json=True)
    else:
        for pack in packs:
            if isinstance(pack, dict):
                print(pack.get("uri") or pack.get("id") or pack)
            else:
                print(pack)
    return 0


def _cmd_inspect(args: argparse.Namespace, registry: PackRegistry) -> int:
    manifest = registry.load_manifest(args.uri)
    payload = _serialize_manifest(manifest)
    _emit(payload, as_json=bool(args.json))
    return 0


def _cmd_explain(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.explain import explain_pack

    rendered = explain_pack(args.target)
    if args.json:
        _emit({"target": args.target, "explanation": rendered}, as_json=True)
    else:
        print(rendered)
    return 0


def _cmd_serve_rpc(_args: argparse.Namespace, registry: PackRegistry) -> int:
    server = JsonRpcServer(registry=registry)
    return server.serve_stdio()


def _cmd_init(args: argparse.Namespace, _registry: PackRegistry) -> int:
    try:
        from smartscript_depot.config.loader import init_global_config  # type: ignore[import-not-found]

        result = init_global_config()
        if isinstance(result, Path):
            if args.json:
                _emit({"ok": True, "path": str(result)}, as_json=True)
            else:
                _emit(str(result), as_json=False)
        else:
            _emit(result, as_json=args.json)
    except ImportError:
        payload = {
            "ok": True,
            "status": "skipped",
            "message": "Config package (smartscript_depot.config) is not installed; skipping global config init.",
        }
        if args.json:
            _emit(payload, as_json=True)
        else:
            print(payload["message"])
    return 0


def _cmd_doctor(args: argparse.Namespace, registry: PackRegistry) -> int:
    try:
        from smartscript_depot.config.loader import run_doctor  # type: ignore[import-not-found]

        report = run_doctor()
    except ImportError:
        report = _local_doctor(registry)
    _emit(report, as_json=args.json)
    return 0


def _cmd_do(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.meta.do_router import DoRouter
    from smartscript_depot.meta.stage_controller import StageController

    controller = StageController()
    if args.stage_status:
        payload = {
            "stage": controller.stage,
            "escape_rate": controller.escape_rate,
            "failure_rate": controller.failure_rate,
            "capability_gaps_logged": controller.capability_gaps_logged,
        }
        _emit(payload, as_json=args.json)
        return 0
    if args.stage_demote:
        payload = controller.demote(reason="cli_stage_demote")
        _emit(payload, as_json=args.json)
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
    _emit(receipt, as_json=args.json)
    return 0


def _cmd_mcp(_args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.bridge.mcp_server import run_stdio_server

    return run_stdio_server()


_COMMAND_HANDLERS: dict[str, Callable[[argparse.Namespace, PackRegistry], int]] = {
    "run": _cmd_run,
    "list": _cmd_list,
    "inspect": _cmd_inspect,
    "explain": _cmd_explain,
    "serve-rpc": _cmd_serve_rpc,
    "init": _cmd_init,
    "doctor": _cmd_doctor,
    "do": _cmd_do,
    "mcp": _cmd_mcp,
    "verify": _cmd_verify,
}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``smartscript-depot``."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    registry = PackRegistry()

    handler = _COMMAND_HANDLERS.get(args.command)
    if handler is not None:
        return handler(args, registry)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
