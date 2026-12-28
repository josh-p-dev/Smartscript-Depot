"""Command-line interface for SmartScript Depot."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.jsonrpc import JsonRpcServer, _local_doctor, _serialize_manifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry


def _emit(data: Any, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
        return
    if isinstance(data, dict):
        for key, value in data.items():
            print(f"{key}: {value}")
    elif isinstance(data, list):
        for item in data:
            print(item)
    else:
        print(data)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot",
        description="Composable 3-gear SmartScript runtime, DAG composer, and agentic engine.",
    )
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

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``smartscript-depot``."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    registry = PackRegistry()

    if args.command == "run":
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

    if args.command == "list":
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

    if args.command == "inspect":
        manifest = registry.load_manifest(args.uri)
        payload = _serialize_manifest(manifest)
        _emit(payload, as_json=bool(args.json))
        return 0

    if args.command == "explain":
        from smartscript_depot.explain import explain_pack

        rendered = explain_pack(args.target)
        if args.json:
            _emit({"target": args.target, "explanation": rendered}, as_json=True)
        else:
            print(rendered)
        return 0

    if args.command == "serve-rpc":
        server = JsonRpcServer(registry=registry)
        return server.serve_stdio()

    if args.command == "init":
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

    if args.command == "doctor":
        try:
            from smartscript_depot.config.loader import run_doctor  # type: ignore[import-not-found]

            report = run_doctor()
        except ImportError:
            report = _local_doctor(registry)
        _emit(report, as_json=args.json)
        return 0

    if args.command == "do":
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

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
