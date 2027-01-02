"""Standalone live pack dry-run and permission/trust planner CLI.

Inspects SmartScript packs without executing any step, subprocess, or network
call. Resolves pack URIs or filesystem paths through ``PackRegistry`` with
entry-point airlock enforcement, resolves ``extends`` inheritance and DAG
topological ordering, extracts required/optional inputs and declared/inferred
effects, and evaluates FIPS 205 SLH-DSA PQC trust state.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    build_cli_parser,
    emit_error,
    emit_json_or_text,
    find_envelope_sidecar,
    load_explicit_revocations,
    normalize_argv,
    sha384_bytes,
)
from smartscript_depot.bridge._cli_shared import airlock_and_resolve as _airlock_and_resolve
from smartscript_depot.bridge._cli_shared import build_registry as _build_registry
from smartscript_depot.bridge._cli_shared import resolve_raw_metadata as _resolve_raw_metadata
from smartscript_depot.bridge.trust_cli import TrustStoreError
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
)
from smartscript_depot.explain import build_dry_run_plan, format_rich_dry_run_plan
from smartscript_depot.verification import PackEnvelopeV2, verify_pack_envelope

PLAN_SCHEMA_VERSION = "depot.plan.v1"
TRUST_STATUS_VERIFIED = "verified"
TRUST_STATUS_UNSIGNED = "unsigned"
TRUST_STATUS_UNTRUSTED_KEY = "untrusted_key"
TRUST_STATUS_INVALID_SIGNATURE = "invalid_signature"
TRUST_STATUS_REVOKED = "revoked"

__all__ = [
    "PLAN_SCHEMA_VERSION",
    "TRUST_STATUS_INVALID_SIGNATURE",
    "TRUST_STATUS_REVOKED",
    "TRUST_STATUS_UNSIGNED",
    "TRUST_STATUS_UNTRUSTED_KEY",
    "TRUST_STATUS_VERIFIED",
    "evaluate_pack_trust",
    "main",
    "plan_pack",
]


def _load_envelope_and_payload(
    path: Path,
    raw_bytes: bytes,
) -> tuple[dict[str, Any] | None, bytes | dict[str, Any], Path | None, str | None]:
    sidecar = find_envelope_sidecar(path)
    if sidecar is not None:
        try:
            env_data = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, raw_bytes, sidecar, f"Malformed envelope sidecar {sidecar.name!r}: {exc}"
        if not isinstance(env_data, dict):
            return None, raw_bytes, sidecar, f"Envelope sidecar {sidecar.name!r} must be a JSON object."
        return env_data, raw_bytes, sidecar, None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, raw_bytes, None, None
    if isinstance(parsed, dict):
        embedded = parsed.get("pqc_envelope") if parsed.get("pqc_envelope") is not None else parsed.get("envelope")
        if isinstance(embedded, dict):
            return embedded, {k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}}, None, None
    return None, raw_bytes, None, None


def _trust_summary(
    *,
    status: str,
    algorithm: str | None,
    key_id: str | None,
    payload_sha384: str,
    source_path: Path,
    envelope_path: Path | None,
    revoked: bool,
    reason: str,
) -> dict[str, Any]:
    return {
        "status": status,
        "algorithm": algorithm,
        "key_id": key_id,
        "payload_sha384": payload_sha384,
        "source_path": str(source_path),
        "envelope_path": str(envelope_path) if envelope_path is not None else None,
        "revoked": revoked,
        "reason": reason,
    }


def _verify_envelope_with_fallback(payload: bytes | dict[str, Any], envelope: PackEnvelopeV2, public_key: bytes) -> Any:
    result = verify_pack_envelope(payload, envelope, public_key=public_key, pqc_strict=True)
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            return verify_pack_envelope(parsed, envelope, public_key=public_key, pqc_strict=True)
    return result


def evaluate_pack_trust(
    pack_path: Path,
    *,
    registry: PackRegistry,
    trust_store_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate FIPS 205 SLH-DSA PQC trust state for *pack_path* without executing anything."""
    raw_bytes = pack_path.read_bytes()
    payload_sha384 = sha384_bytes(raw_bytes)
    revoked_key_ids, revoked_digests = load_explicit_revocations(trust_store_path)
    env_data, payload, envelope_path, load_err = _load_envelope_and_payload(pack_path, raw_bytes)
    base = {"payload_sha384": payload_sha384, "source_path": pack_path, "envelope_path": envelope_path}
    if load_err is not None:
        return _trust_summary(status=TRUST_STATUS_INVALID_SIGNATURE, algorithm=None, key_id=None, revoked=False, reason=load_err, **base)
    if env_data is None:
        return _trust_summary(status=TRUST_STATUS_UNSIGNED, algorithm=None, key_id=None, revoked=False, reason="No FIPS 205 PQC envelope sidecar or embedded signature found.", **{**base, "envelope_path": None})
    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (TypeError, ValueError) as exc:
        return _trust_summary(status=TRUST_STATUS_INVALID_SIGNATURE, algorithm=str(env_data.get("pqc_alg") or env_data.get("algorithm") or "") or None, key_id=str(env_data.get("key_id") or "") or None, revoked=False, reason=f"Malformed PQC envelope: {exc}", **base)
    key_id, alg = envelope.key_id.strip(), envelope.alg
    if key_id and key_id in revoked_key_ids:
        return _trust_summary(status=TRUST_STATUS_REVOKED, algorithm=alg, key_id=key_id, revoked=True, reason=f"Signer key_id {key_id!r} is revoked in the trust store or revocation log.", **base)
    public_key = getattr(registry, "_trusted_keys", {}).get(key_id)
    if not key_id or public_key is None:
        return _trust_summary(status=TRUST_STATUS_UNTRUSTED_KEY, algorithm=alg, key_id=key_id or None, revoked=False, reason=f"Signer key_id {key_id!r} is not pinned in the trusted public key store.", **base)
    if sha384_bytes(public_key) in revoked_digests:
        return _trust_summary(status=TRUST_STATUS_REVOKED, algorithm=alg, key_id=key_id, revoked=True, reason=f"Signer key_id {key_id!r} public key digest is revoked in the revocation log.", **base)
    result = _verify_envelope_with_fallback(payload, envelope, public_key)
    if result.ok:
        return _trust_summary(status=TRUST_STATUS_VERIFIED, algorithm=alg, key_id=key_id, revoked=False, reason="FIPS 205 SLH-DSA signature verified against a pinned trusted public key.", **base)
    return _trust_summary(status=TRUST_STATUS_INVALID_SIGNATURE, algorithm=alg, key_id=key_id, revoked=False, reason=f"FIPS 205 PQC verification failed ({result.error or 'SIGNATURE_INVALID'}).", **base)


def plan_pack(
    target: str,
    *,
    trust_store_path: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Produce a structured zero-execution dry-run plan for a SmartScript pack."""
    registry = _build_registry(registry_roots, trust_store_dir=trust_store_dir)
    pack_path = _airlock_and_resolve(target, registry)
    trust_summary = evaluate_pack_trust(pack_path, registry=registry, trust_store_path=trust_store_path)
    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            p = _airlock_and_resolve(ref, registry)
            pm = load_manifest_from_file(p)
            registry._airlock_manifest_refs(pm, pack_root=p.parent)
            return pm

        manifest = resolve_manifest_inheritance(manifest, _load_parent)
    ordered_steps = [node.to_dict() for node in topological_sort_steps(manifest.steps)]
    merged_raw = _resolve_raw_metadata(pack_path, registry)
    plan_manifest = manifest.to_dict()
    for field in ("uri", "description", "input_schema", "output_schema", "abilities", "effect_row", "effects"):
        if field in merged_raw and merged_raw[field] is not None:
            plan_manifest[field] = merged_raw[field]
    if target.startswith("depot://") and not plan_manifest.get("uri"):
        plan_manifest["uri"] = target.split("#", 1)[0]
    return build_dry_run_plan(plan_manifest, ordered_steps, trust_summary=trust_summary, source_path=str(pack_path))


def _handle_plan(args: argparse.Namespace) -> int:
    as_json = bool(args.json)
    try:
        plan = plan_pack(args.pack, trust_store_path=args.trust_store, trust_store_dir=args.trust_store_dir, registry_roots=args.registry_root)
    except EntryPointAirlockError as exc:
        return emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return emit_error("pack_not_found", str(exc), as_json=as_json)
    except (PackTrustError, TrustStoreError) as exc:
        return emit_error("trust_error", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError) as exc:
        return emit_error("plan_error", str(exc), as_json=as_json)
    emit_json_or_text(plan, as_json=as_json, plain_formatter=format_rich_dry_run_plan)
    if args.strict_pqc:
        trust = plan.get("trust") if isinstance(plan.get("trust"), dict) else {}
        if trust.get("status") != TRUST_STATUS_VERIFIED:
            return emit_error("strict_pqc_rejected", f"Strict PQC verification required; got trust status {trust.get('status')!r}.", as_json=as_json)
    return 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-plan",
    description="Live zero-execution dry-run planner and FIPS 205 PQC trust inspector.",
    handler=_handle_plan,
    subcommand="plan",
    args=(
        (("pack",), {"help": "Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path."}),
        (("--trust-store",), {"default": None, "help": "Optional trust_cli JSON trust store file (also loads sibling revocation log)."}),
        (("--trust-store-dir",), {"default": None, "help": "Optional directory containing pinned *.pk.json FIPS 205 public keys."}),
        (("--strict-pqc",), {"action": "store_true", "help": "Fail closed unless FIPS 205 SLH-DSA verification succeeds (status == verified)."}),
    ),
    add_registry_root=True,
    add_json=True,
    json_help="Emit deterministic machine-readable JSON plan output.",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript dry-run planner CLI."""
    return _handle_plan(build_cli_parser(_CLI_SPEC).parse_args(normalize_argv(argv, "plan")))


if __name__ == "__main__":
    raise SystemExit(main())
