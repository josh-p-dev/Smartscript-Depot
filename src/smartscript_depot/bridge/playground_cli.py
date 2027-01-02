"""Live isolated pack playground CLI for Smartscript-Depot.

Resolves a SmartScript pack under entry-point airlock checks, provisions an
isolated temporary sandbox workspace, verifies sandbox isolation and algebraic
effects fail-closed, executes the pack via ``DagExecutor`` with captured
``stdout``/``stderr`` and millisecond timing, evaluates PQC envelope trust,
emits a deterministic SHA-384 execution receipt, and guarantees sandbox
cleanup in ``finally:``.

Supports both ``playground <pack> [options]`` and direct ``<pack> [options]``:
    python -m smartscript_depot.bridge.playground_cli playground <pack> [--json]
    python -m smartscript_depot.bridge.playground_cli <pack> [--json]
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagManifest, DagValidationError, load_manifest_from_file
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
)
from smartscript_depot.verification.effect_checker import (
    EffectCheckResult,
    check_manifest_effects,
)
from smartscript_depot.verification.pqc_envelope import (
    PackEnvelopeV2,
    verify_pack_envelope,
)
from smartscript_depot.verification.sandbox_isolation_verifier import (
    IsolationVerificationReceipt,
    SandboxIsolationProfile,
    verify_sandbox_isolation,
)

SCHEMA_VERSION = "depot.bridge.playground.v1"

_ENVELOPE_SIDECAR_SUFFIXES: tuple[str, ...] = (
    ".envelope.json",
    ".sig.json",
)

__all__ = [
    "SCHEMA_VERSION",
    "main",
    "run_playground",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: UP017


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _parse_registry_roots(raw_roots: Sequence[str]) -> list[tuple[str, Path]]:
    parsed: list[tuple[str, Path]] = []
    for item in raw_roots:
        if "=" not in item:
            msg = f"Invalid --registry-root value {item!r}; expected <namespace>=<dir>"
            raise ValueError(msg)
        ns, raw_dir = item.split("=", 1)
        ns_clean = ns.strip()
        dir_clean = raw_dir.strip()
        if not ns_clean or not dir_clean:
            msg = f"Invalid --registry-root value {item!r}; namespace and directory must be non-empty"
            raise ValueError(msg)
        parsed.append((ns_clean, Path(dir_clean)))
    return parsed


def _parse_inputs(
    input_pairs: Sequence[str],
    inputs_json: str | None,
) -> dict[str, Any]:
    context: dict[str, Any] = {}
    if inputs_json is not None and inputs_json.strip():
        try:
            loaded = json.loads(inputs_json)
        except json.JSONDecodeError as exc:
            msg = f"Invalid --inputs-json payload: {exc}"
            raise ValueError(msg) from exc
        if not isinstance(loaded, dict):
            msg = "--inputs-json must decode to a JSON object"
            raise ValueError(msg)
        context.update(loaded)

    for pair in input_pairs:
        if "=" not in pair:
            msg = f"Invalid --input value {pair!r}; expected key=value"
            raise ValueError(msg)
        key, raw_val = pair.split("=", 1)
        key_clean = key.strip()
        if not key_clean:
            msg = f"Invalid --input value {pair!r}; key must be non-empty"
            raise ValueError(msg)
        try:
            context[key_clean] = json.loads(raw_val)
        except json.JSONDecodeError:
            context[key_clean] = raw_val
    return context


def _find_envelope_sidecar(path: Path) -> Path | None:
    candidates: list[Path] = []
    for suffix in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(path.with_suffix(path.suffix + suffix))
        candidates.append(path.with_suffix(suffix))
    candidates.append(path.parent / "envelope.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _stage_pack_into_sandbox(resolved_path: Path, sandbox_path: Path) -> tuple[Path, Path | None]:
    workspace = sandbox_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    staged_manifest = workspace / resolved_path.name
    shutil.copy2(resolved_path, staged_manifest)

    staged_sidecar: Path | None = None
    sidecar = _find_envelope_sidecar(resolved_path)
    if sidecar is not None and sidecar.is_file():
        staged_sidecar = workspace / sidecar.name
        shutil.copy2(sidecar, staged_sidecar)
    return staged_manifest, staged_sidecar


def _evaluate_pqc_trust(
    manifest_path: Path,
    sidecar_path: Path | None,
    trusted_keys: Mapping[str, bytes],
) -> dict[str, Any]:
    raw_bytes = manifest_path.read_bytes()
    env_data: dict[str, Any] | None = None
    payload: bytes | dict[str, Any] = raw_bytes
    source = "none"

    if sidecar_path is not None and sidecar_path.is_file():
        source = "sidecar"
        try:
            parsed_env = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "status": "invalid",
                "signed": True,
                "verified": False,
                "source": source,
                "key_id": "",
                "algorithm": "",
                "error": f"PQC_ENVELOPE_INVALID: {exc}",
            }
        if not isinstance(parsed_env, dict):
            return {
                "status": "invalid",
                "signed": True,
                "verified": False,
                "source": source,
                "key_id": "",
                "algorithm": "",
                "error": "PQC_ENVELOPE_INVALID: sidecar must be a JSON object",
            }
        env_data = parsed_env
    else:
        try:
            parsed_manifest = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_manifest = None
        if isinstance(parsed_manifest, dict):
            embedded = parsed_manifest.get("pqc_envelope") or parsed_manifest.get("envelope")
            if isinstance(embedded, dict):
                source = "embedded"
                env_data = embedded
                payload = {
                    k: v
                    for k, v in parsed_manifest.items()
                    if k not in {"pqc_envelope", "envelope"}
                }

    if env_data is None:
        return {
            "status": "unsigned",
            "signed": False,
            "verified": False,
            "source": "none",
            "key_id": "",
            "algorithm": "",
            "error": "",
        }

    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (TypeError, ValueError, KeyError) as exc:
        return {
            "status": "invalid",
            "signed": True,
            "verified": False,
            "source": source,
            "key_id": str(env_data.get("key_id", "")),
            "algorithm": str(env_data.get("alg", "")),
            "error": f"PQC_ENVELOPE_INVALID: {exc}",
        }

    key_id = envelope.key_id.strip()
    public_key = trusted_keys.get(key_id)
    if public_key is None:
        return {
            "status": "signed_unverified",
            "signed": True,
            "verified": False,
            "source": source,
            "key_id": key_id,
            "algorithm": envelope.alg,
            "error": "",
        }

    result = verify_pack_envelope(
        payload,
        envelope,
        public_key=public_key,
        pqc_strict=True,
    )
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed_obj = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_obj = None
        if isinstance(parsed_obj, dict):
            alt = verify_pack_envelope(
                parsed_obj,
                envelope,
                public_key=public_key,
                pqc_strict=True,
            )
            if alt.ok:
                result = alt

    if not result.ok:
        return {
            "status": "invalid",
            "signed": True,
            "verified": False,
            "source": source,
            "key_id": key_id,
            "algorithm": envelope.alg,
            "error": result.error or "PQC_VERIFY_FAILED",
        }

    return {
        "status": "verified",
        "signed": True,
        "verified": True,
        "source": source,
        "key_id": key_id,
        "algorithm": envelope.alg,
        "error": "",
    }


def _build_isolation_profile(
    effect_result: EffectCheckResult,
    sandbox_name: str,
    *,
    allow_write: bool,
) -> SandboxIsolationProfile:
    logical_root = f"/sandbox/{sandbox_name}"
    combined: set[str] = set(effect_result.inferred_effects)
    if effect_result.declared_effects:
        combined.update(effect_result.declared_effects)
    if not combined:
        combined = {"read_only"}

    if allow_write and "fs_write" in combined:
        combined.discard("read_only")

    allowed_write_paths = (logical_root,) if (allow_write and "fs_write" in combined) else ()
    return SandboxIsolationProfile(
        declared_effects=tuple(sorted(combined)),
        allowed_read_paths=(logical_root,),
        allowed_write_paths=allowed_write_paths,
        allow_network_egress=False,
        allowed_egress_hosts=(),
        allow_privilege_escalation=False,
        allow_dynamic_escape=False,
        workspace_root=logical_root,
        read_only=not allow_write,
    )


def _compute_receipt_sha384(receipt_core: Mapping[str, Any]) -> str:
    return _sha384_hex(_canonical_json_bytes(receipt_core))


def _resolve_pack_airlocked(
    registry: PackRegistry,
    pack_ref: str,
) -> Path:
    registry._airlock_uri_input(pack_ref)
    resolved = registry.resolve_uri(pack_ref)
    validate_entry_point_path(resolved)
    registry._airlock_resolved_path(pack_ref, resolved)
    return resolved


def run_playground(
    pack: str,
    *,
    registry_roots: Sequence[str] = (),
    inputs: Sequence[str] = (),
    inputs_json: str | None = None,
    offline: bool = False,
    allow_write: bool = False,
    keep_sandbox: bool = False,
    receipt_out: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run a SmartScript pack inside an isolated temporary sandbox and return ``(exit_code, receipt)``."""
    t0 = time.perf_counter()
    sandbox_path: Path | None = None
    pack_identity = str(pack)
    status = "error"
    outputs: dict[str, Any] = {}
    captured_stdout = ""
    captured_stderr = ""
    isolation_dict: dict[str, Any] = {"isolated": False, "digest": "", "violations": []}
    effects_dict: dict[str, Any] = {"ok": False, "inferred_effects": [], "violations": []}
    pqc_trust: dict[str, Any] = {
        "status": "unsigned",
        "signed": False,
        "verified": False,
        "source": "none",
        "key_id": "",
        "algorithm": "",
        "error": "",
    }
    error_message = ""
    exit_code = 1

    try:
        parsed_roots = _parse_registry_roots(registry_roots)
        context = _parse_inputs(inputs, inputs_json)

        registry = PackRegistry(
            include_defaults=True,
            discover_plugins=False,
            trust_store_dir=trust_store_dir,
        )
        for ns, root_dir in parsed_roots:
            registry.register_root(ns, root_dir)

        resolved_path = _resolve_pack_airlocked(registry, pack)
        sandbox_path = Path(tempfile.mkdtemp(prefix="ssdepot_playground_"))
        staged_manifest, staged_sidecar = _stage_pack_into_sandbox(resolved_path, sandbox_path)

        manifest: DagManifest = load_manifest_from_file(staged_manifest)
        raw_manifest = json.loads(staged_manifest.read_text(encoding="utf-8-sig"))
        pack_identity = manifest.id or manifest.name or resolved_path.stem

        pqc_trust = _evaluate_pqc_trust(
            staged_manifest,
            staged_sidecar,
            getattr(registry, "_trusted_keys", {}),
        )

        allowed_effects = ("read_only", "fs_write") if allow_write else ("read_only",)
        effect_target: Mapping[str, Any] | DagManifest = (
            raw_manifest if isinstance(raw_manifest, dict) else manifest
        )
        effect_result = check_manifest_effects(effect_target, allowed_effects=allowed_effects)
        effects_dict = effect_result.to_dict()

        profile = _build_isolation_profile(
            effect_result,
            sandbox_path.name,
            allow_write=allow_write,
        )
        isolation_receipt: IsolationVerificationReceipt = verify_sandbox_isolation(profile)
        isolation_dict = isolation_receipt.to_dict()

        disallowed_declared = sorted(
            set(effect_result.declared_effects or ()) - set(allowed_effects)
        )
        if not isolation_receipt.isolated or not effect_result.ok or disallowed_declared:
            status = "blocked"
            error_message = (
                f"Disallowed declared effects: {', '.join(disallowed_declared)}"
                if disallowed_declared
                else "Sandbox isolation or effect check failed closed; execution skipped."
            )
            exit_code = 1
        else:
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            executor = DagExecutor(registry=registry, offline=offline)
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                run_receipt = executor.execute(
                    str(staged_manifest),
                    context=context,
                    offline=offline,
                )
            captured_stdout = stdout_buf.getvalue()
            captured_stderr = stderr_buf.getvalue()
            outputs = dict(run_receipt.outputs)
            status = run_receipt.status
            exit_code = 0 if status in {"ok", "degraded"} else 1
    except (
        EntryPointAirlockError,
        PackNotFoundError,
        PackTrustError,
        DagValidationError,
        ValueError,
        OSError,
    ) as exc:
        status = "blocked" if isinstance(exc, (EntryPointAirlockError, PackTrustError)) else "error"
        error_message = str(exc)
        exit_code = 1
    finally:
        if sandbox_path is not None:
            if not keep_sandbox and sandbox_path.exists():
                shutil.rmtree(sandbox_path, ignore_errors=False)
            sandbox_cleaned = not sandbox_path.exists()
        else:
            sandbox_cleaned = True

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    receipt_core = {
        "pack": pack_identity,
        "status": status,
        "outputs": outputs,
        "stdout": captured_stdout,
        "stderr": captured_stderr,
        "isolation_digest": str(isolation_dict.get("digest", "")),
        "pqc_trust": pqc_trust,
    }
    receipt_sha384 = _compute_receipt_sha384(receipt_core)

    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": _utc_now_iso(),
        "pack": pack_identity,
        "pack_input": str(pack),
        "status": status,
        "exit_code": exit_code,
        "elapsed_ms": elapsed_ms,
        "sandbox_cleaned": sandbox_cleaned,
        "sandbox_kept": bool(keep_sandbox),
        "sandbox_dir": str(sandbox_path) if (keep_sandbox and sandbox_path is not None) else "",
        "outputs": outputs,
        "stdout": captured_stdout,
        "stderr": captured_stderr,
        "isolation": isolation_dict,
        "effects": effects_dict,
        "pqc_trust": pqc_trust,
        "error": error_message,
        "receipt_sha384": receipt_sha384,
    }

    if receipt_out is not None:
        out_path = Path(receipt_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return exit_code, receipt


def _format_plain_summary(receipt: Mapping[str, Any]) -> str:
    lines = [
        f"Playground: {receipt['pack']} ({receipt['status']})",
        f"Elapsed: {receipt['elapsed_ms']} ms",
        f"Sandbox cleaned: {receipt['sandbox_cleaned']}",
        f"Isolation: {'isolated' if receipt['isolation'].get('isolated') else 'blocked'}",
        f"PQC trust: {receipt['pqc_trust'].get('status', 'unsigned')}",
        f"Receipt SHA-384: {receipt['receipt_sha384']}",
    ]
    if receipt.get("error"):
        lines.append(f"Error: {receipt['error']}")
    if receipt.get("stdout"):
        lines.append(f"Stdout:\n{receipt['stdout'].rstrip()}")
    if receipt.get("stderr"):
        lines.append(f"Stderr:\n{receipt['stderr'].rstrip()}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot playground",
        description="Run a SmartScript pack inside an isolated temporary sandbox.",
    )
    parser.add_argument("pack", help="Pack filesystem path or depot:// URI")
    parser.add_argument(
        "--registry-root",
        action="append",
        default=[],
        metavar="NS=DIR",
        help="Register an additional namespace root directory (repeatable).",
    )
    parser.add_argument(
        "--input",
        dest="inputs",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Pass an input key=value pair to the pack (repeatable).",
    )
    parser.add_argument(
        "--inputs-json",
        default=None,
        metavar="JSON",
        help="JSON object string of inputs for the pack.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Execute without network/intelligence router calls.",
    )
    parser.add_argument(
        "--allow-write",
        action="store_true",
        help="Allow sandbox-confined filesystem writes.",
    )
    parser.add_argument(
        "--keep-sandbox",
        action="store_true",
        help="Keep the temporary sandbox directory after execution.",
    )
    parser.add_argument(
        "--receipt-out",
        default=None,
        metavar="FILE",
        help="Write the JSON execution receipt to FILE outside the sandbox.",
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        metavar="DIR",
        help="Optional directory of *.pk.json PQC public keys.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point supporting ``playground <pack>`` and direct ``<pack>``."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args and raw_args[0] == "playground":
        raw_args = raw_args[1:]

    parser = _build_parser()
    args = parser.parse_args(raw_args)

    exit_code, receipt = run_playground(
        args.pack,
        registry_roots=args.registry_root,
        inputs=args.inputs,
        inputs_json=args.inputs_json,
        offline=args.offline,
        allow_write=args.allow_write,
        keep_sandbox=args.keep_sandbox,
        receipt_out=args.receipt_out,
        trust_store_dir=args.trust_store,
    )

    if args.as_json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(_format_plain_summary(receipt))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
