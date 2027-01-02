"""Command-line interface for SmartScript Depot."""

from __future__ import annotations

import importlib
import sys
from typing import TYPE_CHECKING, Any

from smartscript_depot import __version__

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable

    from smartscript_depot.core.registry import PackRegistry

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "DagExecutor": ("smartscript_depot.core.executor", "DagExecutor"),
    "_CassetteRouterAdapter": ("smartscript_depot.bridge._cli_run_cassette", "_CassetteRouterAdapter"),
    "_bind_explicit_envelope": ("smartscript_depot.bridge._cli_run_cassette", "_bind_explicit_envelope"),
    "_execute_with_optional_cassette": ("smartscript_depot.bridge._cli_run_cassette", "_execute_with_optional_cassette"),
    "_prepare_run_registry": ("smartscript_depot.bridge._cli_run_cassette", "_prepare_run_registry"),
    "_report_cassette_errors": ("smartscript_depot.bridge._cli_run_cassette", "_report_cassette_errors"),
    "_run_dry_run": ("smartscript_depot.bridge._cli_run_cassette", "_run_dry_run"),
    "_step_to_dict": ("smartscript_depot.bridge._cli_run_cassette", "_step_to_dict"),
    "_strip_volatile_context": ("smartscript_depot.bridge._cli_run_cassette", "_strip_volatile_context"),
    "_try_default_router": ("smartscript_depot.bridge._cli_run_cassette", "_try_default_router"),
    "_validate_envelope_signature_b64": ("smartscript_depot.bridge._cli_run_cassette", "_validate_envelope_signature_b64"),
    "_atomic_write_bytes": ("smartscript_depot.bridge._cli_pqc_commands", "_atomic_write_bytes"),
    "_cmd_attestation": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_attestation"),
    "_cmd_install": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_install"),
    "_cmd_revoke_key": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_revoke_key"),
    "_cmd_rotate_key": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_rotate_key"),
    "_cmd_sign": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_sign"),
    "_cmd_verify": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_verify"),
    "_load_pack_bytes_for_pqc": ("smartscript_depot.bridge._cli_pqc_commands", "_load_pack_bytes_for_pqc"),
    "_verify_pack_pqc": ("smartscript_depot.bridge._cli_pqc_commands", "_verify_pack_pqc"),
    "_SAFE_IDENT_RE": ("smartscript_depot.bridge._cli_pack_commands", "_SAFE_IDENT_RE"),
    "_atomic_write_json": ("smartscript_depot.bridge._cli_pack_commands", "_atomic_write_json"),
    "_cmd_audit": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_audit"),
    "_cmd_do": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_do"),
    "_cmd_doctor": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_doctor"),
    "_cmd_explain": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_explain"),
    "_cmd_init": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_init"),
    "_cmd_inspect": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_inspect"),
    "_cmd_list": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_list"),
    "_cmd_mcp": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_mcp"),
    "_cmd_new": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_new"),
    "_cmd_serve_rpc": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_serve_rpc"),
    "_format_doctor_abilities": ("smartscript_depot.bridge._cli_pack_commands", "_format_doctor_abilities"),
    "_format_doctor_pack_dirs": ("smartscript_depot.bridge._cli_pack_commands", "_format_doctor_pack_dirs"),
    "_format_doctor_providers": ("smartscript_depot.bridge._cli_pack_commands", "_format_doctor_providers"),
    "_format_doctor_report": ("smartscript_depot.bridge._cli_pack_commands", "_format_doctor_report"),
    "_validate_safe_ident": ("smartscript_depot.bridge._cli_pack_commands", "_validate_safe_ident"),
}


def __getattr__(name: str) -> Any:
    """Lazy-load extracted CLI helpers and ``DagExecutor`` for monkeypatch compatibility."""
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        module_name, attr_name = target
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)


def _get_dag_executor() -> Any:
    executor_cls = globals().get("DagExecutor")
    if executor_cls is None:
        from smartscript_depot.core.executor import DagExecutor as executor_cls

        globals()["DagExecutor"] = executor_cls
    return executor_cls


def _get_default_router_factory() -> Callable[[], Any]:
    factory = globals().get("_try_default_router")
    if factory is None:
        from smartscript_depot.bridge._cli_run_cassette import _try_default_router as factory

        globals()["_try_default_router"] = factory
    return factory


def _format_human(data: Any, *, indent: int = 0) -> str:
    prefix = "  " * indent
    if isinstance(data, dict):
        if not data:
            return f"{prefix}(none)"
        lines: list[str] = []
        for key, value in data.items():
            if isinstance(value, dict):
                if not value:
                    lines.append(f"{prefix}{key}: (none)")
                else:
                    lines.append(f"{prefix}{key}:")
                    lines.append(_format_human(value, indent=indent + 1))
            elif isinstance(value, list):
                if not value:
                    lines.append(f"{prefix}{key}: (none)")
                elif all(not isinstance(item, (dict, list)) for item in value):
                    lines.append(f"{prefix}{key}: {', '.join(str(item) for item in value)}")
                else:
                    lines.append(f"{prefix}{key}:")
                    for item in value:
                        if isinstance(item, (dict, list)):
                            nested = _format_human(item, indent=indent + 2).lstrip()
                            lines.append(f"{prefix}  - {nested}")
                        else:
                            lines.append(f"{prefix}  - {item}")
            else:
                lines.append(f"{prefix}{key}: {value}")
        return "\n".join(lines)
    if isinstance(data, list):
        if not data:
            return f"{prefix}(none)"
        lines = []
        for item in data:
            if isinstance(item, (dict, list)):
                nested = _format_human(item, indent=indent + 1).lstrip()
                lines.append(f"{prefix}- {nested}")
            else:
                lines.append(f"{prefix}- {item}")
        return "\n".join(lines)
    return f"{prefix}{data}"


def _emit(data: Any, *, as_json: bool, out: str | None = None) -> None:
    if as_json:
        import json

        rendered = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    else:
        rendered = _format_human(data)
    if out:
        from pathlib import Path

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
    import argparse

    parser = argparse.ArgumentParser(
        prog="smartscript-depot",
        description="Composable 3-gear SmartScript runtime, DAG composer, and agentic engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute a SmartScript pack URI or file path.")
    run_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    run_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    run_p.add_argument("--dry-run", action="store_true", help="Resolve and display the execution plan without running any steps.")
    run_p.add_argument("--trace", action="store_true", help="Include step-by-step execution trace in output.")
    run_p.add_argument("--cassette", default=None, help="Path to a JSONL cassette file for recording/replaying intelligence calls.")
    run_p.add_argument("--cassette-mode", choices=("record", "replay", "auto"), default="auto", help="Cassette mode: record, replay (strict offline), or auto (default).")
    run_p.add_argument("--offline", action="store_true", help="Run offline without attaching a live CapabilityRouter.")
    run_p.add_argument("--pqc-strict", action="store_true", help="Enforce fail-closed FIPS 205 SLH-DSA PQC verification before execution.")
    run_p.add_argument("--envelope", default=None, help="Path to detached PackEnvelopeV2 JSON file for PQC verification.")
    run_p.add_argument("--public-key", default=None, help="Path to FIPS 205 SLH-DSA *.pk.json public key file for PQC verification.")
    run_p.add_argument("--trust-store-dir", default=None, help="Directory containing pinned *.pk.json public keys for PQC verification.")
    run_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    new_p = sub.add_parser("new", help="Scaffold a new smartscript.v2.1 pack file.")
    new_p.add_argument("name", help="Pack name (alphanumeric, dots, underscores, hyphens).")
    new_p.add_argument("--dir", default=".", help="Output directory (default: current directory).")
    new_p.add_argument("--namespace", default="local", help="Pack namespace (default: local).")
    new_p.add_argument("--description", default="", help="Optional pack description.")
    new_p.add_argument("--force", action="store_true", help="Overwrite existing target file.")
    new_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    audit_p = sub.add_parser("audit", help="Run adversarial resilience audit on a SmartScript pack.")
    audit_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    audit_p.add_argument("--json", action="store_true", help="Emit JSON output.")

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
    doctor_p.add_argument("--live", action="store_true", help="Probe configured provider endpoints for live reachability.")

    do_p = sub.add_parser("do", help="Route an intent through the meta /do router.")
    do_p.add_argument("intent", nargs="?", default="", help="Intent string to route.")
    do_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    do_p.add_argument("--read-only-leaf", action="store_true", help="Execute via S0 precision leaf bypass.")
    do_p.add_argument("--stage-demote", action="store_true", help="Immediately demote capability stage.")
    do_p.add_argument("--stage-status", action="store_true", help="Show current capability stage status.")
    do_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("mcp", help="Run Model Context Protocol (MCP) server over stdio.")

    verify_p = sub.add_parser("verify", help="Statically and optionally PQC-verify a SmartScript manifest.")
    verify_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    verify_p.add_argument("--allowed-effects", nargs="+", default=None, help="Allowed effect tags.")
    verify_p.add_argument("--max-cost", type=float, default=None, help="Maximum allowed USD cost.")
    verify_p.add_argument("--max-depth", type=int, default=32, help="Maximum call/recursion depth.")
    verify_p.add_argument("--envelope", default=None, help="Path to detached PackEnvelopeV2 JSON file.")
    verify_p.add_argument("--public-key", default=None, help="Path to SLH-DSA public key JSON file.")
    verify_p.add_argument("--pqc-strict", action="store_true", help="Fail closed unless a valid FIPS 205 SLH-DSA PQC envelope signature is verified.")
    verify_p.add_argument("--require-signature", action="store_true", help="Fail closed unless a valid FIPS 205 SLH-DSA signature is present and verified.")
    verify_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    verify_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    install_p = sub.add_parser("install", help="Verify and install a SmartScript pack.")
    install_p.add_argument("target", help="Pack file path or depot:// URI to install.")
    install_p.add_argument("--dest", default=None, help="Destination directory (default: ~/.smartscript-depot/packs).")
    install_p.add_argument("--envelope", default=None, help="Path to detached PackEnvelopeV2 JSON file.")
    install_p.add_argument("--public-key", default=None, help="Path to SLH-DSA public key JSON file.")
    install_p.add_argument("--pqc-strict", action="store_true", help="Require valid FIPS 205 SLH-DSA PQC signature verification before installing.")
    install_p.add_argument("--force", action="store_true", help="Overwrite existing installed pack.")
    install_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    att_p = sub.add_parser("attestation", help="Verify offline bundle attestations.")
    att_sub = att_p.add_subparsers(dest="attestation_command", required=True)
    att_verify_p = att_sub.add_parser("verify", help="Verify a bundle attestation JSON file.")
    att_verify_p.add_argument("bundle_path", help="Path to the bundle attestation JSON file.")
    att_verify_p.add_argument("--manifest", default=None, help="Optional path to manifest JSON file.")
    att_verify_p.add_argument("--secret-env", default=None, help="Environment variable holding the HMAC signing key.")
    att_verify_p.add_argument("--now-utc", default=None, help="Optional ISO-8601 UTC timestamp override.")
    att_verify_p.add_argument("--require-signature", action="store_true", help="Fail closed if the attestation lacks a valid signature.")
    att_verify_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    rotate_p = sub.add_parser("rotate-key", help="Generate a new SLH-DSA signing keypair for the next epoch.")
    rotate_p.add_argument("--key-dir", required=True, help="Directory to store key files.")
    rotate_p.add_argument("--current-epoch", type=int, default=0, help="Current key epoch (default: 0).")
    rotate_p.add_argument("--alg", default="slh-dsa-shake-256f", help="SLH-DSA algorithm (default: slh-dsa-shake-256f).")
    rotate_p.add_argument("--key-id", default=None, help="Optional explicit key ID.")
    rotate_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sign_p = sub.add_parser("sign", help="Sign a SmartScript pack file into a PackEnvelopeV2 JSON envelope.")
    sign_p.add_argument("pack_path", help="Path to the SmartScript pack file to sign.")
    sign_p.add_argument("--key", required=True, help="Path to the SLH-DSA secret key JSON file.")
    sign_p.add_argument("--out", default=None, help="Optional output path for the signed envelope JSON.")
    sign_p.add_argument("--key-id", default=None, help="Optional key ID override.")
    sign_p.add_argument("--alg", default=None, help="Optional SLH-DSA algorithm override.")
    sign_p.add_argument("--digest-alg", default="sha384", help="Payload digest algorithm (default: sha384).")
    sign_p.add_argument("--deterministic", action="store_true", help="Use deterministic SLH-DSA signing.")
    sign_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    revoke_p = sub.add_parser("revoke-key", help="Append a key ID to a depot.krl.v1 Key Revocation List.")
    revoke_p.add_argument("--krl", required=True, help="Path to the KRL JSON file.")
    revoke_p.add_argument("--key-id", required=True, help="Key ID to revoke.")
    revoke_p.add_argument("--reason", default="compromised", help="Revocation reason (default: compromised).")
    revoke_p.add_argument("--epoch", type=int, default=None, help="Optional key epoch.")
    revoke_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    from smartscript_depot.bridge._cli_registry import discover_cli_entries

    for entry in discover_cli_entries(builtin_commands=_BUILTIN_COMMANDS):
        sub.add_parser(entry.command, aliases=list(entry.aliases), help=entry.help_text, add_help=False)

    return parser


def _cmd_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    import json

    from smartscript_depot.bridge._cli_run_cassette import _execute_with_optional_cassette, _run_dry_run

    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2

    if args.dry_run:
        return _run_dry_run(args, registry, emit_fn=_emit)

    payload, err_code = _execute_with_optional_cassette(
        args,
        registry,
        ctx,
        router_factory=_get_default_router_factory(),
        executor_getter=_get_dag_executor,
    )
    if err_code is not None or payload is None:
        return err_code if err_code is not None else 1

    if args.trace:
        from smartscript_depot.explain import format_execution_trace, trace_to_dict

        if args.json:
            payload = dict(payload)
            payload["trace"] = trace_to_dict(payload)
            _emit(payload, as_json=True)
        else:
            print(f"status: {payload.get('status')}")
            print(f"script_id: {payload.get('script_id')}")
            print(f"provenance: {payload.get('provenance')}")
            verdict = payload.get("verdict")
            if isinstance(verdict, dict):
                print(f"verdict: {verdict.get('verdict')}")
            print(format_execution_trace(payload))
    elif args.json:
        _emit(payload, as_json=True)
    else:
        print(f"status: {payload.get('status')}")
        print(f"script_id: {payload.get('script_id')}")
        print(f"provenance: {payload.get('provenance')}")
        verdict = payload.get("verdict")
        if isinstance(verdict, dict):
            print(f"verdict: {verdict.get('verdict')}")
    status = payload.get("status") if isinstance(payload, dict) else None
    return 0 if status == "ok" else 1


def _dispatch_builtin(command: str, args: argparse.Namespace, registry: PackRegistry) -> int | None:
    if command == "run":
        return _cmd_run(args, registry)
    target = _COMMAND_TARGETS.get(command)
    if target is None:
        return None
    module_name, attr_name = target
    handler = getattr(importlib.import_module(module_name), attr_name)
    return handler(args, registry)


_COMMAND_TARGETS: dict[str, tuple[str, str]] = {
    "new": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_new"),
    "audit": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_audit"),
    "list": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_list"),
    "inspect": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_inspect"),
    "explain": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_explain"),
    "serve-rpc": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_serve_rpc"),
    "init": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_init"),
    "doctor": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_doctor"),
    "do": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_do"),
    "mcp": ("smartscript_depot.bridge._cli_pack_commands", "_cmd_mcp"),
    "verify": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_verify"),
    "install": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_install"),
    "attestation": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_attestation"),
    "rotate-key": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_rotate_key"),
    "sign": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_sign"),
    "revoke-key": ("smartscript_depot.bridge._cli_pqc_commands", "_cmd_revoke_key"),
}

_BUILTIN_COMMANDS: frozenset[str] = frozenset({"run", *_COMMAND_TARGETS})


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``smartscript-depot``."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and not raw_argv[0].startswith("-"):
        from smartscript_depot.bridge._cli_registry import (
            dispatch_lazy_command,
            resolve_lazy_command,
        )

        lazy_entry = resolve_lazy_command(raw_argv[0], builtin_commands=_BUILTIN_COMMANDS)
        if lazy_entry is not None:
            return dispatch_lazy_command(lazy_entry, raw_argv[1:])

    import json

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

    registry = PackRegistry()

    try:
        rc = _dispatch_builtin(args.command, args, registry)
    except PackNotFoundError as exc:
        print(
            f"Error: Pack not found ({exc}). "
            "Hint: run 'smartscript-depot list' to see available packs or check the URI/path.",
            file=sys.stderr,
        )
        return 1
    except FileNotFoundError as exc:
        print(
            f"Error: File not found ({exc}). "
            "Hint: verify the file path exists and is readable.",
            file=sys.stderr,
        )
        return 1
    except json.JSONDecodeError as exc:
        print(
            f"Error: Malformed JSON ({exc}). "
            "Hint: check the JSON syntax (quotes, commas, braces) and try again.",
            file=sys.stderr,
        )
        return 1
    except ValueError as exc:
        print(
            f"Error: Invalid value ({exc}). "
            "Hint: check your command arguments or run with --help.",
            file=sys.stderr,
        )
        return 1

    if rc is not None:
        return rc
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
