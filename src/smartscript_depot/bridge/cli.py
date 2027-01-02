"""Command-line interface for SmartScript Depot."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from smartscript_depot import __version__
from smartscript_depot.bridge._cli_registry import (
    build_command_index,
    discover_cli_entries,
    dispatch_lazy_command,
)

if TYPE_CHECKING:
    from smartscript_depot.core.registry import PackRegistry

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def __getattr__(name: str) -> Any:
    """Lazy-load ``DagExecutor`` on attribute access for monkeypatch compatibility."""
    if name == "DagExecutor":
        from smartscript_depot.core.executor import DagExecutor

        globals()[name] = DagExecutor
        return DagExecutor
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)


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
        rendered = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    else:
        rendered = _format_human(data)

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
    run_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve and display the execution plan without running any steps.",
    )
    run_p.add_argument(
        "--trace",
        action="store_true",
        help="Include step-by-step execution trace in output.",
    )
    run_p.add_argument(
        "--cassette",
        default=None,
        help="Path to a JSONL cassette file for recording/replaying intelligence calls.",
    )
    run_p.add_argument(
        "--cassette-mode",
        choices=("record", "replay", "auto"),
        default="auto",
        help="Cassette mode: record, replay (strict offline), or auto (default).",
    )
    run_p.add_argument(
        "--offline",
        action="store_true",
        help="Run offline without attaching a live CapabilityRouter.",
    )
    run_p.add_argument(
        "--pqc-strict",
        action="store_true",
        help="Enforce fail-closed FIPS 205 SLH-DSA PQC verification before execution.",
    )
    run_p.add_argument(
        "--envelope",
        default=None,
        help="Path to detached PackEnvelopeV2 JSON file for PQC verification.",
    )
    run_p.add_argument(
        "--public-key",
        default=None,
        help="Path to FIPS 205 SLH-DSA *.pk.json public key file for PQC verification.",
    )
    run_p.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing pinned *.pk.json public keys for PQC verification.",
    )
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
    doctor_p.add_argument(
        "--live",
        action="store_true",
        help="Probe configured provider endpoints for live reachability.",
    )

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
    verify_p.add_argument(
        "--pqc-strict",
        action="store_true",
        help="Fail closed unless a valid FIPS 205 SLH-DSA PQC envelope signature is verified.",
    )
    verify_p.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed unless a valid FIPS 205 SLH-DSA signature is present and verified.",
    )
    verify_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    verify_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    install_p = sub.add_parser("install", help="Verify and install a SmartScript pack.")
    install_p.add_argument("target", help="Pack file path or depot:// URI to install.")
    install_p.add_argument(
        "--dest",
        default=None,
        help="Destination directory (default: ~/.smartscript-depot/packs).",
    )
    install_p.add_argument("--envelope", default=None, help="Path to detached PackEnvelopeV2 JSON file.")
    install_p.add_argument("--public-key", default=None, help="Path to SLH-DSA public key JSON file.")
    install_p.add_argument(
        "--pqc-strict",
        action="store_true",
        help="Require valid FIPS 205 SLH-DSA PQC signature verification before installing.",
    )
    install_p.add_argument("--force", action="store_true", help="Overwrite existing installed pack.")
    install_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    att_p = sub.add_parser("attestation", help="Verify offline bundle attestations.")
    att_sub = att_p.add_subparsers(dest="attestation_command", required=True)
    att_verify_p = att_sub.add_parser("verify", help="Verify a bundle attestation JSON file.")
    att_verify_p.add_argument("bundle_path", help="Path to the bundle attestation JSON file.")
    att_verify_p.add_argument("--manifest", default=None, help="Optional path to manifest JSON file.")
    att_verify_p.add_argument(
        "--secret-env",
        default=None,
        help="Environment variable holding the HMAC signing key.",
    )
    att_verify_p.add_argument("--now-utc", default=None, help="Optional ISO-8601 UTC timestamp override.")
    att_verify_p.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed if the attestation lacks a valid signature.",
    )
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

    for entry in discover_cli_entries(builtin_commands=_BUILTIN_COMMANDS):
        sub.add_parser(
            entry.command,
            aliases=list(entry.aliases),
            help=entry.help_text,
            add_help=False,
        )

    return parser


def _load_pack_bytes_for_pqc(target: str, manifest: Any) -> bytes:
    target_path = Path(target)
    if target_path.is_file():
        return target_path.read_bytes()
    manifest_dict = manifest.to_dict() if hasattr(manifest, "to_dict") else manifest
    return json.dumps(manifest_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _verify_pack_pqc(
    *,
    pack_bytes: bytes,
    envelope_path: str | None,
    public_key_path: str | None,
    pqc_strict: bool,
) -> dict[str, Any]:
    from smartscript_depot.verification.pqc_envelope import verify_pack_envelope
    from smartscript_depot.verification.pqc_key_rotation import load_public_key

    if not envelope_path:
        return {
            "ok": False,
            "error": "MISSING_PQC_ENVELOPE",
            "pqc_strict": pqc_strict,
        }
    if not public_key_path:
        return {
            "ok": False,
            "error": "MISSING_PUBLIC_KEY",
            "pqc_strict": pqc_strict,
        }
    env_data = json.loads(Path(envelope_path).read_text(encoding="utf-8-sig"))
    if not isinstance(env_data, dict):
        return {
            "ok": False,
            "error": "INVALID_ENVELOPE_FORMAT",
            "pqc_strict": pqc_strict,
        }
    public_key, _key_id, _alg = load_public_key(public_key_path)
    result = verify_pack_envelope(
        pack_bytes,
        env_data,
        public_key=public_key,
        pqc_strict=pqc_strict,
    )
    payload = result.to_dict()
    payload["pqc_strict"] = pqc_strict
    return payload


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".install-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _cmd_verify(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static
    from smartscript_depot.verification.pqc_key_rotation import load_public_key

    manifest = registry.load_manifest(args.target)
    raw_bytes: bytes | None = None
    raw_manifest: dict[str, Any] | None = None
    target_path = Path(args.target)
    source_path = target_path if target_path.is_file() else getattr(manifest, "_source_path", None)
    if source_path is not None:
        sp = Path(source_path)
        if sp.is_file():
            raw_bytes = sp.read_bytes()
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
            if isinstance(parsed, dict):
                raw_manifest = parsed

    env_data: dict[str, Any] | None = None
    if args.envelope:
        loaded_env = json.loads(Path(args.envelope).read_text(encoding="utf-8-sig"))
        env_data = loaded_env if isinstance(loaded_env, dict) else {"_invalid": loaded_env}

    pub_key_bytes: bytes | None = None
    if args.public_key:
        pub_key_bytes, _, _ = load_public_key(args.public_key)

    require_sig = bool(args.require_signature or args.pqc_strict)
    allowed_tokens = _split_tokens(args.allowed_effects)
    policy = VerificationPolicy(
        allowed_effects=allowed_tokens or None,
        max_cost_usd=args.max_cost,
        max_depth=args.max_depth,
        require_signature=require_sig,
        public_key=pub_key_bytes,
        envelope=env_data,
        pqc_strict=True,
    )
    report = verify_manifest_static(
        manifest,
        policy=policy,
        manifest_loader=registry.load_manifest,
        raw_manifest=raw_manifest,
        raw_bytes=raw_bytes,
    )

    pqc_requested = bool(args.pqc_strict or args.envelope or args.public_key)
    pqc_result: dict[str, Any] | None = None
    if pqc_requested:
        sig_res = report.signature_result
        pqc_result = {
            "ok": bool(sig_res.ok and sig_res.signature_verified) if sig_res is not None else False,
            "error": (sig_res.reason if sig_res is not None and not sig_res.signature_verified else None),
            "alg": sig_res.alg if sig_res is not None else "",
            "digest_alg": sig_res.digest_alg if sig_res is not None else "",
            "key_id": sig_res.key_id if sig_res is not None else "",
            "pqc_strict": bool(args.pqc_strict),
        }
        if args.pqc_strict and not args.envelope and not (sig_res and sig_res.signature_present):
            pqc_result["error"] = "MISSING_PQC_ENVELOPE"

    overall_ok = bool(report.ok and (pqc_result["ok"] if pqc_result is not None else True))
    if args.json:
        payload = report.to_dict()
        payload["ok"] = overall_ok
        if pqc_result is not None:
            payload["pqc"] = pqc_result
    else:
        payload = {
            "ok": overall_ok,
            "manifest_id": report.manifest_id,
            "static_policy_ok": report.static_policy_ok,
            "signature_verified": report.signature_verified,
            "signature_reason": report.signature_reason,
            "effect_ok": report.effect_result.ok,
            "taint_ok": report.taint_result.ok,
            "bounds_ok": report.bounds_result.ok,
            "elapsed_ms": round(report.elapsed_ms, 3),
        }
        if pqc_result is not None:
            payload["pqc_ok"] = pqc_result["ok"]
            if pqc_result.get("error"):
                payload["pqc_error"] = pqc_result["error"]
            if pqc_result.get("alg"):
                payload["pqc_alg"] = pqc_result["alg"]
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0 if overall_ok else 1


def _cmd_install(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static

    manifest = registry.load_manifest(args.target)
    report = verify_manifest_static(
        manifest,
        policy=VerificationPolicy(),
        manifest_loader=registry.load_manifest,
    )
    if not report.ok:
        payload: dict[str, Any] = {
            "ok": False,
            "error": "STATIC_VERIFICATION_FAILED",
            "manifest_id": report.manifest_id,
        }
        _emit(payload, as_json=bool(args.json))
        return 1

    pack_bytes = _load_pack_bytes_for_pqc(args.target, manifest)
    pqc_requested = bool(args.pqc_strict or args.envelope or args.public_key)
    pqc_result: dict[str, Any] | None = None
    if pqc_requested:
        pqc_result = _verify_pack_pqc(
            pack_bytes=pack_bytes,
            envelope_path=args.envelope,
            public_key_path=args.public_key,
            pqc_strict=bool(args.pqc_strict),
        )
        if not pqc_result["ok"]:
            fail_payload: dict[str, Any] = {
                "ok": False,
                "error": pqc_result.get("error") or "PQC_VERIFICATION_FAILED",
                "manifest_id": report.manifest_id,
                "pqc": pqc_result,
            }
            _emit(fail_payload, as_json=bool(args.json))
            return 1

    dest_dir = Path(args.dest) if args.dest else Path.home() / ".smartscript-depot" / "packs"
    target_path = Path(args.target)
    if target_path.is_file():
        filename = target_path.name
    else:
        raw_name = str(manifest.name or manifest.id or "pack").replace("/", "_")
        filename = raw_name if raw_name.endswith(".json") else f"{raw_name}.smartscript.json"
    install_path = dest_dir / filename
    if install_path.exists() and not args.force:
        print(
            f"Error: Target file already exists: {install_path}. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    _atomic_write_bytes(install_path, pack_bytes)
    success_payload: dict[str, Any] = {
        "ok": True,
        "manifest_id": report.manifest_id,
        "installed_path": str(install_path),
        "pqc_verified": bool(pqc_result is not None and pqc_result["ok"]),
        "pqc_strict": bool(args.pqc_strict),
    }
    if pqc_result is not None:
        success_payload["pqc"] = pqc_result
    _emit(success_payload, as_json=bool(args.json))
    return 0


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


def _cmd_new(args: argparse.Namespace, _registry: PackRegistry) -> int:
    name_err = _validate_safe_ident(args.name, "name")
    if name_err is not None:
        print(f"Error: {name_err}", file=sys.stderr)
        return 2
    ns_err = _validate_safe_ident(args.namespace, "namespace")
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
    _atomic_write_json(target, manifest)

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
        _emit(payload, as_json=True)
    else:
        print(f"Created SmartScript pack '{pack_id}' at {target}")
        print(f"uri: {uri}")
        print(f"schema_version: {payload['schema_version']}")
    return 0


def _strip_volatile_context(context: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(context, dict):
        return {}
    return {k: v for k, v in context.items() if k != "run_id"}


def _try_default_router() -> Any:
    try:
        from smartscript_depot.config.router import CapabilityRouter  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return CapabilityRouter()
    except Exception:  # noqa: BLE001
        return None


def _step_to_dict(step: Any) -> Any:
    if hasattr(step, "to_dict") and callable(step.to_dict):
        return step.to_dict()
    return step


class _CassetteRouterAdapter:
    """Router adapter intercepting S1/S2/HTTP calls through CassetteHarness."""

    def __init__(self, harness: Any, base_router: Any = None, *, cassette_path: str = "") -> None:
        self._harness = harness
        self._base_router = base_router
        self._cassette_path = cassette_path
        self.misses: list[str] = []
        self.airlock_errors: list[str] = []

    def _dispatch(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
        live_fn: Callable[[], Any],
    ) -> Any:
        from smartscript_depot.testing.cassette import CassetteAirlockError, CassetteMissError

        def _guarded_live() -> Any:
            if self._harness.mode == "replay":
                msg = (
                    f"Replay miss for kind={kind!r} target={target!r} "
                    f"in cassette {self._cassette_path}"
                )
                raise CassetteMissError(msg)
            return live_fn()

        try:
            return self._harness.execute(
                kind=kind,
                target=target,
                request_payload=request_payload,
                live_fn=_guarded_live,
            )
        except CassetteMissError as exc:
            self.misses.append(str(exc))
            raise
        except CassetteAirlockError as exc:
            self.airlock_errors.append(str(exc))
            raise

    def _call_base(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        if self._base_router is None:
            msg = f"No live router available to handle {method_name}()"
            raise RuntimeError(msg)
        method = getattr(self._base_router, method_name, None)
        if method is None:
            msg = f"Live router does not implement {method_name}()"
            raise AttributeError(msg)
        return method(*args, **kwargs)

    def gate_s1(
        self,
        step: Any = None,
        context: dict[str, Any] | None = None,
        step_outputs: dict[str, Any] | None = None,
    ) -> Any:
        step_id = str(getattr(step, "id", "s1"))
        req = {
            "method": "gate_s1",
            "step": _step_to_dict(step),
            "context": _strip_volatile_context(context),
            "step_outputs": dict(step_outputs) if isinstance(step_outputs, dict) else {},
        }
        return self._dispatch(
            kind="jev_s1",
            target=f"gate_s1:{step_id}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "gate_s1", step=step, context=context, step_outputs=step_outputs
            ),
        )

    def reason_s2(
        self,
        step: Any = None,
        context: dict[str, Any] | None = None,
        step_outputs: dict[str, Any] | None = None,
    ) -> Any:
        step_id = str(getattr(step, "id", "s2"))
        req = {
            "method": "reason_s2",
            "step": _step_to_dict(step),
            "context": _strip_volatile_context(context),
            "step_outputs": dict(step_outputs) if isinstance(step_outputs, dict) else {},
        }
        return self._dispatch(
            kind="openrouter",
            target=f"reason_s2:{step_id}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "reason_s2", step=step, context=context, step_outputs=step_outputs
            ),
        )

    def invoke_s1(
        self,
        primitive: Any,
        prompt: Any,
        options: dict[str, Any] | None = None,
        **extra: Any,
    ) -> Any:
        req = {
            "method": "invoke_s1",
            "primitive": primitive,
            "prompt": prompt,
            "options": options,
            "extra": extra,
        }
        return self._dispatch(
            kind="jev_s1",
            target=f"invoke_s1:{primitive}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "invoke_s1", primitive, prompt, options=options, **extra
            ),
        )

    def invoke_s2(
        self,
        messages: Any,
        need: str = "reasoning",
        **extra: Any,
    ) -> Any:
        req = {
            "method": "invoke_s2",
            "messages": messages,
            "need": need,
            "extra": extra,
        }
        return self._dispatch(
            kind="openrouter",
            target=f"invoke_s2:{need}",
            request_payload=req,
            live_fn=lambda: self._call_base("invoke_s2", messages, need=need, **extra),
        )

    def invoke_http(
        self,
        *,
        url: str = "",
        route: str = "",
        payload: Any = None,
        prompt: str = "",
        **extra: Any,
    ) -> Any:
        target = route or url or "http"
        req = {
            "method": "invoke_http",
            "url": url,
            "route": route,
            "payload": payload,
            "prompt": prompt,
            "extra": extra,
        }
        return self._dispatch(
            kind="http",
            target=target,
            request_payload=req,
            live_fn=lambda: self._call_base(
                "invoke_http",
                url=url,
                route=route,
                payload=payload,
                prompt=prompt,
                **extra,
            ),
        )

    def reason(
        self,
        context: dict[str, Any] | None = None,
        s0_out: Any = None,
        s1_out: Any = None,
    ) -> Any:
        req = {
            "method": "reason",
            "context": _strip_volatile_context(context),
            "s0_out": s0_out,
            "s1_out": s1_out,
        }
        return self._dispatch(
            kind="openrouter",
            target="reason",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "reason", context=context, s0_out=s0_out, s1_out=s1_out
            ),
        )


def _run_dry_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.core.dag import topological_sort_steps
    from smartscript_depot.core.effects import join_effects, order_effects
    from smartscript_depot.explain import format_dry_run_plan, infer_effects

    manifest = registry.load_manifest(args.target, resolve_inheritance=True)
    sorted_steps = topological_sort_steps(manifest.steps)
    steps_info: list[dict[str, Any]] = []
    collected_effects: list[tuple[str, ...]] = []
    for step in sorted_steps:
        step_dict = step.to_dict()
        effects = infer_effects(step_dict)
        collected_effects.append(effects)
        steps_info.append(
            {
                "id": step.id,
                "kind": step.kind,
                "ref": step.ref,
                "depends_on": list(step.depends_on),
                "effects": list(effects),
            }
        )
    aggregate_effects = list(order_effects(join_effects(*collected_effects)))
    manifest_dict = manifest.to_dict()
    script_id = manifest.id or manifest.name or "unnamed"
    uri = str(manifest_dict.get("uri") or f"depot://{script_id}")
    has_expr = manifest.expr is not None
    payload: dict[str, Any] = {
        "status": "ok",
        "dry_run": True,
        "steps_executed": 0,
        "script_id": script_id,
        "uri": uri,
        "uses": list(manifest.uses),
        "has_expr": has_expr,
        "steps": steps_info,
        "plan": {
            "steps": steps_info,
            "uses": list(manifest.uses),
            "has_expr": has_expr,
            "aggregate_effects": aggregate_effects,
        },
        "aggregate_effects": aggregate_effects,
    }
    if args.json:
        _emit(payload, as_json=True)
    else:
        print(format_dry_run_plan(manifest_dict, steps_info))
    return 0


def _report_cassette_errors(
    adapter: _CassetteRouterAdapter,
    cassette_path: str,
) -> bool:
    if adapter.misses:
        print(
            f"Error: Cassette replay miss ({cassette_path}): {adapter.misses[0]}",
            file=sys.stderr,
        )
        return True
    if adapter.airlock_errors:
        print(
            f"Error: Cassette airlock violation ({cassette_path}): {adapter.airlock_errors[0]}",
            file=sys.stderr,
        )
        return True
    return False


def _validate_envelope_signature_b64(signature_b64: str) -> None:
    from smartscript_depot.core.registry import PackTrustError

    sig_str = signature_b64.strip()
    if not sig_str:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 is missing required 'signature_b64'"
        raise PackTrustError(msg)
    try:
        decoded = base64.b64decode(sig_str, validate=True)
    except (binascii.Error, ValueError) as exc:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 contains malformed base64 in 'signature_b64'"
        raise PackTrustError(msg) from exc
    if not decoded:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 'signature_b64' decoded to empty bytes"
        raise PackTrustError(msg)


def _bind_explicit_envelope(
    registry: PackRegistry,
    target_path: Path,
    envelope_path: str,
) -> None:
    from smartscript_depot.core.registry import PackTrustError
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2

    env_file = Path(envelope_path)
    try:
        env_data = json.loads(env_file.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"PQC_ENVELOPE_INVALID: failed to read envelope {env_file.name!r}: {exc}"
        raise PackTrustError(msg) from exc
    if not isinstance(env_data, dict):
        msg = f"PQC_ENVELOPE_INVALID: envelope {env_file.name!r} must be a JSON object"
        raise PackTrustError(msg)

    envelope = PackEnvelopeV2.from_dict(env_data)
    _validate_envelope_signature_b64(envelope.signature_b64)

    resolved_target = target_path.resolve()
    orig_loader = registry._load_envelope_for_pack

    def _explicit_loader(path: Path, raw_bytes: bytes) -> tuple[dict[str, Any], bytes | dict[str, Any]]:
        if path.resolve() == resolved_target:
            return env_data, raw_bytes
        return orig_loader(path, raw_bytes)

    registry._load_envelope_for_pack = _explicit_loader  # type: ignore[method-assign]


def _prepare_run_registry(
    args: argparse.Namespace,
    registry: PackRegistry,
) -> tuple[PackRegistry, bool]:
    pqc_strict = bool(getattr(args, "pqc_strict", False))
    envelope_path = getattr(args, "envelope", None)
    public_key_path = getattr(args, "public_key", None)
    trust_store_dir = getattr(args, "trust_store_dir", None)
    if not pqc_strict:
        return registry, False

    from smartscript_depot.core.registry import PackRegistry

    strict_registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=True,
        trust_store_dir=trust_store_dir,
    )
    for ns, roots in getattr(registry, "_roots", {}).items():
        for root_dir in roots:
            strict_registry.register_root(ns, root_dir)

    if public_key_path is not None:
        from smartscript_depot.verification.pqc_key_rotation import load_public_key

        pk_bytes, key_id, _alg = load_public_key(public_key_path)
        strict_registry.register_trusted_key(key_id, pk_bytes)

    if envelope_path is not None:
        strict_registry._airlock_uri_input(args.target)
        resolved = strict_registry.resolve_uri(args.target)
        strict_registry._airlock_resolved_path(args.target, resolved)
        _bind_explicit_envelope(strict_registry, resolved, envelope_path)

    strict_registry.verify_pack_path(args.target)
    return strict_registry, True


def _get_dag_executor() -> Any:
    executor_cls = globals().get("DagExecutor")
    if executor_cls is None:
        from smartscript_depot.core.executor import DagExecutor as executor_cls

        globals()["DagExecutor"] = executor_cls
    return executor_cls


def _execute_with_optional_cassette(
    args: argparse.Namespace,
    registry: PackRegistry,
    ctx: dict[str, Any],
) -> tuple[dict[str, Any] | None, int | None]:
    from smartscript_depot.core.registry import PackTrustError
    from smartscript_depot.testing.cassette import (
        CassetteAirlockError,
        CassetteHarness,
        CassetteMissError,
    )

    try:
        run_registry, pqc_strict = _prepare_run_registry(args, registry)
    except PackTrustError as exc:
        print(f"Error: PQC trust verification failed ({exc})", file=sys.stderr)
        return None, 1

    executor_cls = _get_dag_executor()
    adapter: _CassetteRouterAdapter | None = None
    if args.cassette:
        is_offline = bool(getattr(args, "offline", False))
        harness = CassetteHarness(
            args.cassette,
            mode=args.cassette_mode,
            miss_policy="strict",
        )
        if args.cassette_mode == "replay":
            base_router = None
            adapter = _CassetteRouterAdapter(
                harness,
                base_router=base_router,
                cassette_path=str(args.cassette),
            )
            executor = executor_cls(
                registry=run_registry,
                router=adapter,
                offline=True,
                pqc_strict=pqc_strict,
            )
        else:
            base_router = None if is_offline else _try_default_router()
            adapter = _CassetteRouterAdapter(
                harness,
                base_router=base_router,
                cassette_path=str(args.cassette),
            )
            executor = executor_cls(
                registry=run_registry,
                router=adapter,
                offline=is_offline,
                pqc_strict=pqc_strict,
            )
    elif getattr(args, "offline", False):
        executor = executor_cls(registry=run_registry, offline=True, pqc_strict=pqc_strict)
    else:
        default_router = _try_default_router()
        executor = executor_cls(
            registry=run_registry,
            router=default_router,
            offline=False,
            pqc_strict=pqc_strict,
        )

    try:
        receipt = executor.execute(args.target, context=ctx)
    except PackTrustError as exc:
        print(f"Error: PQC trust verification failed ({exc})", file=sys.stderr)
        return None, 1
    except CassetteMissError as exc:
        print(
            f"Error: Cassette replay miss ({args.cassette}): {exc}",
            file=sys.stderr,
        )
        return None, 1
    except CassetteAirlockError as exc:
        print(
            f"Error: Cassette airlock violation ({args.cassette}): {exc}",
            file=sys.stderr,
        )
        return None, 1

    if adapter is not None and _report_cassette_errors(adapter, str(args.cassette)):
        return None, 1

    payload = receipt.to_dict() if hasattr(receipt, "to_dict") else receipt
    return payload, None


def _cmd_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2

    if args.dry_run:
        return _run_dry_run(args, registry)

    payload, err_code = _execute_with_optional_cassette(args, registry, ctx)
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
    from smartscript_depot.bridge.jsonrpc import _serialize_manifest

    manifest = registry.load_manifest(args.uri)
    payload = _serialize_manifest(manifest)
    _emit(payload, as_json=bool(args.json))
    return 0


def _cmd_explain(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.explain import explain_pack, explain_pack_dict

    if args.json:
        data = dict(explain_pack_dict(args.target))
        data["target"] = args.target
        _emit(data, as_json=True)
    else:
        print(explain_pack(args.target))
    return 0


def _cmd_audit(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.testing.perturbation import audit_pack_resilience

    receipt = audit_pack_resilience(args.target, registry=registry)
    if args.json:
        _emit(receipt.to_dict(), as_json=True)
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


def _cmd_doctor(args: argparse.Namespace, registry: PackRegistry) -> int:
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
        _emit(report, as_json=True)
    else:
        print(_format_doctor_report(report))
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


def _cmd_attestation(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.feed.attestation import verify_bundle_attestation

    bundle_data = json.loads(Path(args.bundle_path).read_text(encoding="utf-8-sig"))
    if not isinstance(bundle_data, dict):
        msg = "Bundle attestation file must contain a JSON object"
        raise TypeError(msg)

    manifest_data: dict[str, Any] | None = None
    if args.manifest is not None:
        loaded_manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8-sig"))
        if not isinstance(loaded_manifest, dict):
            msg = "Manifest file must contain a JSON object"
            raise TypeError(msg)
        manifest_data = loaded_manifest

    hmac_key: str | None = None
    if args.secret_env is not None:
        raw_secret = os.environ.get(args.secret_env)
        if not raw_secret or not raw_secret.strip():
            print(
                f"Error: Missing or empty secret environment variable '{args.secret_env}'.",
                file=sys.stderr,
            )
            return 1
        hmac_key = raw_secret

    report = verify_bundle_attestation(
        bundle_data,
        manifest=manifest_data,
        hmac_key=hmac_key,
        require_signature=bool(args.require_signature),
        now_utc=args.now_utc,
    )
    _emit(report.to_dict(), as_json=bool(args.json))
    return 0 if report.ok else 1


def _cmd_rotate_key(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch

    receipt = rotate_signing_epoch(
        args.key_dir,
        current_epoch=args.current_epoch,
        alg=args.alg,
        key_id=args.key_id,
    )
    _emit(receipt, as_json=bool(args.json))
    return 0


def _cmd_sign(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.verification.pqc_key_rotation import sign_pack_file

    receipt = sign_pack_file(
        args.pack_path,
        secret_key_path=args.key,
        out_path=args.out,
        key_id=args.key_id,
        alg=args.alg,
        digest_alg=args.digest_alg,
        deterministic=bool(args.deterministic),
    )
    _emit(receipt, as_json=bool(args.json))
    return 0


def _cmd_revoke_key(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.verification.pqc_key_rotation import append_krl_revocation

    receipt = append_krl_revocation(
        args.krl,
        key_id=args.key_id,
        reason=args.reason,
        epoch=args.epoch,
    )
    _emit(receipt, as_json=bool(args.json))
    return 0


def _cmd_mcp(_args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.bridge.mcp_server import run_stdio_server

    return run_stdio_server()


_COMMAND_HANDLERS: dict[str, Callable[[argparse.Namespace, PackRegistry], int]] = {
    "run": _cmd_run,
    "new": _cmd_new,
    "audit": _cmd_audit,
    "list": _cmd_list,
    "inspect": _cmd_inspect,
    "explain": _cmd_explain,
    "serve-rpc": _cmd_serve_rpc,
    "init": _cmd_init,
    "doctor": _cmd_doctor,
    "do": _cmd_do,
    "mcp": _cmd_mcp,
    "verify": _cmd_verify,
    "install": _cmd_install,
    "attestation": _cmd_attestation,
    "rotate-key": _cmd_rotate_key,
    "sign": _cmd_sign,
    "revoke-key": _cmd_revoke_key,
}


_BUILTIN_COMMANDS: frozenset[str] = frozenset(_COMMAND_HANDLERS)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``smartscript-depot``."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and not raw_argv[0].startswith("-"):
        lazy_index = build_command_index(
            discover_cli_entries(builtin_commands=_BUILTIN_COMMANDS)
        )
        lazy_entry = lazy_index.get(raw_argv[0])
        if lazy_entry is not None:
            return dispatch_lazy_command(lazy_entry, raw_argv[1:])

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

    registry = PackRegistry()

    handler = _COMMAND_HANDLERS.get(args.command)
    if handler is not None:
        try:
            return handler(args, registry)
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
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
