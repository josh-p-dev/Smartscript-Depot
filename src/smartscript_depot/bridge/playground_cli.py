"""Live isolated pack playground CLI for Smartscript-Depot.

Resolves a SmartScript pack under entry-point airlock checks, provisions an
isolated temporary sandbox workspace, verifies sandbox isolation and algebraic
effects fail-closed, executes the pack via ``DagExecutor`` with captured
``stdout``/``stderr`` and millisecond timing, evaluates PQC envelope trust,
emits a deterministic SHA-384 execution receipt, and guarantees sandbox
cleanup in ``finally:``.

Supports both ``playground <pack> [options]`` and direct ``<pack> [options]``:
    python -m smartscript_depot.bridge.playground_cli playground <pack> [--json]
    python -m smartscript_depot.bridge.playground_cli <pack> [--dry-run] [--save-receipt FILE] [--compare-receipt FILE]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    airlock_and_resolve,
    atomic_write_json,
    build_registry,
    emit_json_or_text,
    extract_envelope_data,
    find_envelope_sidecar,
    is_valid_sha384_hex,
    run_cli_main,
    sha384_canonical_json,
    utc_now_iso,
)
from smartscript_depot.core.dag import DagManifest, DagValidationError, load_manifest_from_file
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackTrustError,
)
from smartscript_depot.verification.effect_checker import EffectCheckResult, check_manifest_effects
from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2, verify_pack_envelope
from smartscript_depot.verification.sandbox_isolation_verifier import (
    IsolationVerificationReceipt,
    SandboxIsolationProfile,
    verify_sandbox_isolation,
)

SCHEMA_VERSION = "depot.bridge.playground.v1"
_LOGICAL_SANDBOX_NAME = "workspace"
_RECEIPT_CORE_KEYS = ("pack", "status", "outputs", "stdout", "stderr", "pqc_trust")

__all__ = [
    "SCHEMA_VERSION",
    "main",
    "run_playground",
]


def _pqc_result(
    status: str,
    *,
    signed: bool,
    verified: bool,
    source: str,
    key_id: str = "",
    algorithm: str = "",
    error: str = "",
) -> dict[str, Any]:
    return {
        "status": status,
        "signed": signed,
        "verified": verified,
        "source": source,
        "key_id": key_id,
        "algorithm": algorithm,
        "error": error,
    }


def _parse_inputs(input_pairs: Sequence[str], inputs_json: str | None) -> dict[str, Any]:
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


def _stage_pack_into_sandbox(resolved_path: Path, sandbox_path: Path) -> tuple[Path, Path | None]:
    workspace = sandbox_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    staged_manifest = workspace / resolved_path.name
    shutil.copy2(resolved_path, staged_manifest)

    sidecar = find_envelope_sidecar(resolved_path)
    staged_sidecar: Path | None = None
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
    try:
        parsed_manifest = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed_manifest = None
    manifest_obj = parsed_manifest if isinstance(parsed_manifest, dict) else None

    env_data, resolved_sidecar, env_err = extract_envelope_data(manifest_path, manifest_obj)
    source = "sidecar" if (sidecar_path is not None or resolved_sidecar is not None) else ("embedded" if env_data is not None else "none")
    if env_err is not None:
        return _pqc_result("invalid", signed=True, verified=False, source=source, error=f"PQC_ENVELOPE_INVALID: {env_err}")
    if env_data is None:
        return _pqc_result("unsigned", signed=False, verified=False, source="none")

    payload: bytes | dict[str, Any] = (
        {k: v for k, v in manifest_obj.items() if k not in {"pqc_envelope", "envelope"}}
        if (source == "embedded" and manifest_obj is not None)
        else raw_bytes
    )

    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (TypeError, ValueError, KeyError) as exc:
        return _pqc_result(
            "invalid",
            signed=True,
            verified=False,
            source=source,
            key_id=str(env_data.get("key_id", "")),
            algorithm=str(env_data.get("alg", "")),
            error=f"PQC_ENVELOPE_INVALID: {exc}",
        )

    key_id = envelope.key_id.strip()
    public_key = trusted_keys.get(key_id)
    if public_key is None:
        return _pqc_result("signed_unverified", signed=True, verified=False, source=source, key_id=key_id, algorithm=envelope.alg)

    result = verify_pack_envelope(payload, envelope, public_key=public_key, pqc_strict=True)
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes) and manifest_obj is not None:
        alt = verify_pack_envelope(manifest_obj, envelope, public_key=public_key, pqc_strict=True)
        if alt.ok:
            result = alt

    if not result.ok:
        return _pqc_result("invalid", signed=True, verified=False, source=source, key_id=key_id, algorithm=envelope.alg, error=result.error or "PQC_VERIFY_FAILED")
    return _pqc_result("verified", signed=True, verified=True, source=source, key_id=key_id, algorithm=envelope.alg)


def _build_isolation_profile(
    effect_result: EffectCheckResult,
    sandbox_name: str,
    *,
    allow_write: bool,
) -> SandboxIsolationProfile:
    logical_root = f"/sandbox/{sandbox_name}"
    combined = set(effect_result.inferred_effects) | set(effect_result.declared_effects or ()) or {"read_only"}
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


def _build_comparison_result(
    *,
    prior_path: str,
    parity: bool,
    status_match: bool,
    digest_match: bool,
    prior_status: str,
    current_status: str,
    prior_digest: str,
    current_digest: str,
    error: str = "",
) -> dict[str, Any]:
    return {
        "prior_path": prior_path,
        "parity": parity,
        "status_match": status_match,
        "digest_match": digest_match,
        "prior_status": prior_status,
        "current_status": current_status,
        "prior_digest_sha384": prior_digest,
        "current_digest_sha384": current_digest,
        "error": error,
    }


def _compare_against_prior_receipt(
    prior_path: str | Path,
    *,
    current_status: str,
    current_digest: str,
) -> dict[str, Any]:
    target = Path(prior_path)
    label = str(prior_path)

    if not target.is_file():
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=False,
            digest_match=False,
            prior_status="",
            current_status=current_status,
            prior_digest="",
            current_digest=current_digest,
            error=f"Prior receipt not found: {target.name}",
        )

    try:
        loaded = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=False,
            digest_match=False,
            prior_status="",
            current_status=current_status,
            prior_digest="",
            current_digest=current_digest,
            error=f"Failed to read prior receipt: {exc}",
        )

    if not isinstance(loaded, dict):
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=False,
            digest_match=False,
            prior_status="",
            current_status=current_status,
            prior_digest="",
            current_digest=current_digest,
            error="Prior receipt must be a JSON object.",
        )

    raw_status = loaded.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=False,
            digest_match=False,
            prior_status="",
            current_status=current_status,
            prior_digest="",
            current_digest=current_digest,
            error="Prior receipt is missing a valid string 'status'.",
        )
    prior_status = raw_status

    digest_new = loaded.get("receipt_digest_sha384")
    digest_legacy = loaded.get("receipt_sha384")
    if digest_new is not None and digest_legacy is not None and digest_new != digest_legacy:
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=(prior_status == current_status),
            digest_match=False,
            prior_status=prior_status,
            current_status=current_status,
            prior_digest=str(digest_new),
            current_digest=current_digest,
            error="Prior receipt integrity mismatch: receipt_digest_sha384 and receipt_sha384 disagree.",
        )

    raw_digest = digest_new if digest_new is not None else digest_legacy
    if not is_valid_sha384_hex(raw_digest):
        return _build_comparison_result(
            prior_path=label,
            parity=False,
            status_match=(prior_status == current_status),
            digest_match=False,
            prior_status=prior_status,
            current_status=current_status,
            prior_digest=str(raw_digest or ""),
            current_digest=current_digest,
            error="Prior receipt is missing a valid 96-hex-char SHA-384 digest.",
        )
    prior_digest = str(raw_digest)

    # Re-verify prior receipt SHA-384 integrity whenever core fields are present.
    has_iso_field = "isolation_digest" in loaded or isinstance(loaded.get("isolation"), Mapping)
    if all(key in loaded for key in _RECEIPT_CORE_KEYS) and has_iso_field:
        prior_iso = loaded.get("isolation")
        prior_iso_digest = (
            str(prior_iso.get("digest", ""))
            if isinstance(prior_iso, Mapping)
            else str(loaded.get("isolation_digest", ""))
        )
        prior_core = {
            "pack": loaded["pack"],
            "status": loaded["status"],
            "outputs": loaded["outputs"],
            "stdout": loaded["stdout"],
            "stderr": loaded["stderr"],
            "isolation_digest": prior_iso_digest,
            "pqc_trust": loaded["pqc_trust"],
        }
        if sha384_canonical_json(prior_core) != prior_digest:
            return _build_comparison_result(
                prior_path=label,
                parity=False,
                status_match=(prior_status == current_status),
                digest_match=False,
                prior_status=prior_status,
                current_status=current_status,
                prior_digest=prior_digest,
                current_digest=current_digest,
                error="Prior receipt integrity check failed: computed SHA-384 does not match stored digest.",
            )

    status_match = prior_status == current_status
    digest_match = prior_digest == current_digest
    return _build_comparison_result(
        prior_path=label,
        parity=(status_match and digest_match),
        status_match=status_match,
        digest_match=digest_match,
        prior_status=prior_status,
        current_status=current_status,
        prior_digest=prior_digest,
        current_digest=current_digest,
    )


def _write_receipt_targets(receipt: Mapping[str, Any], *targets: str | Path | None) -> None:
    seen: set[Path] = set()
    for raw in targets:
        if raw is None:
            continue
        target = Path(raw)
        resolved = target.resolve(strict=False)
        if resolved in seen:
            continue
        seen.add(resolved)
        atomic_write_json(target, receipt)


def run_playground(
    pack: str,
    *,
    registry_roots: Sequence[str] = (),
    inputs: Sequence[str] = (),
    inputs_json: str | None = None,
    offline: bool = False,
    allow_write: bool = False,
    keep_sandbox: bool = False,
    dry_run: bool = False,
    receipt_out: str | Path | None = None,
    save_receipt: str | Path | None = None,
    compare_receipt: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run (or dry-run preflight) a SmartScript pack inside an isolated temporary sandbox."""
    t0 = time.perf_counter()
    sandbox_path: Path | None = None
    pack_identity = str(pack)
    mode = "dry_run" if dry_run else "live"
    executed = False
    steps_executed = 0
    status, error_message, exit_code = "error", "", 1
    outputs: dict[str, Any] = {}
    captured_stdout = captured_stderr = ""
    isolation_dict: dict[str, Any] = {"isolated": False, "digest": "", "violations": []}
    effects_dict: dict[str, Any] = {"ok": False, "inferred_effects": [], "violations": []}
    pqc_trust = _pqc_result("unsigned", signed=False, verified=False, source="none")

    try:
        context = _parse_inputs(inputs, inputs_json)
        registry = build_registry(registry_roots, trust_store_dir=trust_store_dir)
        resolved_path = airlock_and_resolve(pack, registry)

        sandbox_path = Path(tempfile.mkdtemp(prefix="ssdepot_playground_"))
        staged_manifest, staged_sidecar = _stage_pack_into_sandbox(resolved_path, sandbox_path)

        manifest: DagManifest = load_manifest_from_file(staged_manifest)
        raw_manifest = json.loads(staged_manifest.read_text(encoding="utf-8-sig"))
        pack_identity = manifest.id or manifest.name or resolved_path.stem
        pqc_trust = _evaluate_pqc_trust(staged_manifest, staged_sidecar, getattr(registry, "_trusted_keys", {}))

        allowed_effects = ("read_only", "fs_write") if allow_write else ("read_only",)
        effect_result = check_manifest_effects(raw_manifest if isinstance(raw_manifest, dict) else manifest, allowed_effects=allowed_effects)
        effects_dict = effect_result.to_dict()

        isolation_receipt: IsolationVerificationReceipt = verify_sandbox_isolation(
            _build_isolation_profile(effect_result, _LOGICAL_SANDBOX_NAME, allow_write=allow_write)
        )
        isolation_dict = isolation_receipt.to_dict()

        disallowed = sorted(set(effect_result.declared_effects or ()) - set(allowed_effects))
        if not isolation_receipt.isolated or not effect_result.ok or disallowed:
            status = "blocked"
            error_message = (
                f"Disallowed declared effects: {', '.join(disallowed)}"
                if disallowed
                else "Sandbox isolation or effect check failed closed; execution skipped."
            )
        elif dry_run:
            status = "dry_run_ok"
            exit_code = 0
        else:
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            executor = DagExecutor(registry=registry, offline=offline)
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                run_receipt = executor.execute(str(staged_manifest), context=context, offline=offline)
            executed = True
            steps_executed = len(run_receipt.step_receipts)
            captured_stdout, captured_stderr = stdout_buf.getvalue(), stderr_buf.getvalue()
            outputs, status = dict(run_receipt.outputs), run_receipt.status
            exit_code = 0 if status in {"ok", "degraded"} else 1
    except (EntryPointAirlockError, PackNotFoundError, PackTrustError, DagValidationError, ValueError, OSError) as exc:
        status = "blocked" if isinstance(exc, (EntryPointAirlockError, PackTrustError)) else "error"
        error_message = str(exc)
    finally:
        if sandbox_path is not None:
            if not keep_sandbox and sandbox_path.exists():
                shutil.rmtree(sandbox_path, ignore_errors=False)
            sandbox_cleaned = not sandbox_path.exists()
        else:
            sandbox_cleaned = True

    receipt_core = {
        "pack": pack_identity,
        "status": status,
        "outputs": outputs,
        "stdout": captured_stdout,
        "stderr": captured_stderr,
        "isolation_digest": str(isolation_dict.get("digest", "")),
        "pqc_trust": pqc_trust,
    }
    receipt_digest = sha384_canonical_json(receipt_core)
    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": utc_now_iso(),
        "pack": pack_identity,
        "pack_input": str(pack),
        "mode": mode,
        "executed": executed,
        "steps_executed": steps_executed,
        "status": status,
        "exit_code": exit_code,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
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
        "receipt_sha384": receipt_digest,
        "receipt_digest_sha384": receipt_digest,
    }
    if compare_receipt is not None:
        comparison = _compare_against_prior_receipt(
            compare_receipt,
            current_status=status,
            current_digest=receipt_digest,
        )
        receipt["comparison"] = comparison
        if not comparison["parity"]:
            exit_code = 1
            receipt["exit_code"] = exit_code

    if save_receipt is not None:
        receipt["saved_receipt"] = str(save_receipt)
    _write_receipt_targets(receipt, receipt_out, save_receipt)
    return exit_code, receipt


def _format_plain_summary(receipt: Mapping[str, Any]) -> str:
    lines = [
        f"Playground: {receipt['pack']} ({receipt['status']})",
        f"Mode: {receipt.get('mode', 'live')}",
        f"Elapsed: {receipt['elapsed_ms']} ms",
        f"Sandbox cleaned: {receipt['sandbox_cleaned']}",
        f"Isolation: {'isolated' if receipt['isolation'].get('isolated') else 'blocked'}",
        f"PQC trust: {receipt['pqc_trust'].get('status', 'unsigned')}",
        f"Receipt SHA-384: {receipt['receipt_sha384']}",
    ]
    if receipt.get("saved_receipt"):
        lines.append(f"Saved receipt: {receipt['saved_receipt']}")
    comparison = receipt.get("comparison")
    if isinstance(comparison, Mapping):
        verdict = "parity" if comparison.get("parity") else "drift"
        lines.append(
            f"Comparison: {verdict} "
            f"(status_match={comparison.get('status_match')}, digest_match={comparison.get('digest_match')})"
        )
        if comparison.get("error"):
            lines.append(f"Comparison error: {comparison['error']}")
    for key, label in (("error", "Error: "), ("stdout", "Stdout:\n"), ("stderr", "Stderr:\n")):
        if receipt.get(key):
            lines.append(f"{label}{receipt[key].rstrip()}")
    return "\n".join(lines)


def _handle_cli(args: argparse.Namespace) -> int:
    exit_code, receipt = run_playground(
        args.pack,
        registry_roots=args.registry_root or (),
        inputs=args.inputs,
        inputs_json=args.inputs_json,
        offline=args.offline,
        allow_write=args.allow_write,
        keep_sandbox=args.keep_sandbox,
        dry_run=args.dry_run,
        receipt_out=args.receipt_out,
        save_receipt=args.save_receipt,
        compare_receipt=args.compare_receipt,
        trust_store_dir=args.trust_store,
    )
    emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=_format_plain_summary)
    return exit_code


_CLI_SPEC = CliSpec(
    prog="smartscript-depot playground",
    description="Run a SmartScript pack inside an isolated temporary sandbox.",
    handler=_handle_cli,
    subcommand="playground",
    add_registry_root=True,
    add_json=True,
    json_help="Emit machine-readable JSON output.",
    args=(
        (("pack",), {"help": "Pack filesystem path or depot:// URI"}),
        (("--input",), {"dest": "inputs", "action": "append", "default": [], "metavar": "KEY=VALUE", "help": "Pass an input key=value pair to the pack (repeatable)."}),
        (("--inputs-json",), {"default": None, "metavar": "JSON", "help": "JSON object string of inputs for the pack."}),
        (("--offline",), {"action": "store_true", "help": "Execute without network/intelligence router calls."}),
        (("--allow-write",), {"action": "store_true", "help": "Allow sandbox-confined filesystem writes."}),
        (("--keep-sandbox",), {"action": "store_true", "help": "Keep the temporary sandbox directory after execution."}),
        (("--dry-run",), {"action": "store_true", "help": "Run all static preflight gates without invoking DagExecutor."}),
        (("--receipt-out",), {"default": None, "metavar": "FILE", "help": "Write the JSON execution receipt to FILE outside the sandbox."}),
        (("--save-receipt",), {"default": None, "metavar": "FILE", "help": "Atomically write the JSON execution receipt (with SHA-384 digest) to FILE."}),
        (("--compare-receipt",), {"default": None, "metavar": "FILE", "help": "Compare current status and SHA-384 receipt digest against a prior receipt FILE."}),
        (("--trust-store",), {"default": None, "metavar": "DIR", "help": "Optional directory of *.pk.json PQC public keys."}),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point supporting ``playground <pack>`` and direct ``<pack>``."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
