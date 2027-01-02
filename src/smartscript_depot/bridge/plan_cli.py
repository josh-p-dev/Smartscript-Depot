"""Standalone live pack dry-run and permission/trust planner CLI.

Inspects SmartScript packs without executing any step, subprocess, or network
call. Resolves pack URIs or filesystem paths through ``PackRegistry`` with
entry-point airlock enforcement, resolves ``extends`` inheritance and DAG
topological ordering, extracts required/optional inputs and declared/inferred
effects, and evaluates FIPS 205 SLH-DSA PQC trust state (including optional
``trust_cli`` trust store and SHA-384 revocation log checks).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    TrustStoreError,
    load_revocation_state,
    load_trust_store,
)
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    _ENVELOPE_SIDECAR_SUFFIXES,
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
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


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    """Parse a ``namespace=dir`` CLI flag value."""
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _find_envelope_sidecar(path: Path) -> Path | None:
    """Locate a detached PQC envelope sidecar adjacent to *path*."""
    candidates: list[Path] = []
    for suffix in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(path.with_suffix(path.suffix + suffix))
        candidates.append(path.with_suffix(suffix))
    candidates.append(path.parent / "envelope.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _load_envelope_and_payload(
    path: Path,
    raw_bytes: bytes,
) -> tuple[dict[str, Any] | None, bytes | dict[str, Any], Path | None, str | None]:
    """Extract an envelope dictionary and signing payload from sidecar or manifest JSON."""
    sidecar = _find_envelope_sidecar(path)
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
        embedded = parsed.get("pqc_envelope")
        if embedded is None:
            embedded = parsed.get("envelope")
        if isinstance(embedded, dict):
            payload = {
                key: value
                for key, value in parsed.items()
                if key not in {"pqc_envelope", "envelope"}
            }
            return embedded, payload, None, None
    return None, raw_bytes, None, None


def _load_trust_cli_revocations(
    trust_store_path: str | Path | None,
) -> tuple[set[str], set[str]]:
    """Load revoked key IDs and SHA-384 digests from a ``trust_cli`` JSON store and log."""
    if trust_store_path is None:
        return set(), set()

    store_path = Path(trust_store_path)
    store = load_trust_store(store_path)
    revoked_key_ids: set[str] = set()
    revoked_digests: set[str] = set()

    for entry in store.get("keys", []):
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("status", "")).lower() == "revoked":
            key_id = str(entry.get("key_id", "")).strip()
            digest = str(entry.get("root_sha384", "")).strip().lower()
            if key_id:
                revoked_key_ids.add(key_id)
            if digest:
                revoked_digests.add(digest)

    log_path = store_path.parent / "revocation_log.json"
    ckpt_path = store_path.parent / "revocation_checkpoint.json"
    reg_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))
    entries, _log, _ckpt = load_revocation_state(log_path, ckpt_path, registry_id=reg_id)
    for entry in entries:
        key_id = str(entry.get("key_id", "")).strip()
        digest = str(entry.get("root_sha384", "")).strip().lower()
        if key_id:
            revoked_key_ids.add(key_id)
        if digest:
            revoked_digests.add(digest)

    return revoked_key_ids, revoked_digests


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


def _verify_envelope_with_fallback(
    payload: bytes | dict[str, Any],
    envelope: PackEnvelopeV2,
    public_key: bytes,
) -> Any:
    """Verify *envelope* against raw bytes, falling back to parsed JSON dict when needed."""
    result = verify_pack_envelope(
        payload,
        envelope,
        public_key=public_key,
        pqc_strict=True,
    )
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            alt_result = verify_pack_envelope(
                parsed,
                envelope,
                public_key=public_key,
                pqc_strict=True,
            )
            if alt_result.ok:
                return alt_result
            return alt_result
    return result


def evaluate_pack_trust(
    pack_path: Path,
    *,
    registry: PackRegistry,
    trust_store_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate FIPS 205 SLH-DSA PQC trust state for *pack_path* without executing anything."""
    raw_bytes = pack_path.read_bytes()
    payload_sha384 = hashlib.sha384(raw_bytes).hexdigest()
    revoked_key_ids, revoked_digests = _load_trust_cli_revocations(trust_store_path)

    env_data, payload, envelope_path, load_err = _load_envelope_and_payload(pack_path, raw_bytes)
    if load_err is not None:
        return _trust_summary(
            status=TRUST_STATUS_INVALID_SIGNATURE,
            algorithm=None,
            key_id=None,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=False,
            reason=load_err,
        )

    if env_data is None:
        return _trust_summary(
            status=TRUST_STATUS_UNSIGNED,
            algorithm=None,
            key_id=None,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=None,
            revoked=False,
            reason="No FIPS 205 PQC envelope sidecar or embedded signature found.",
        )

    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (TypeError, ValueError) as exc:
        return _trust_summary(
            status=TRUST_STATUS_INVALID_SIGNATURE,
            algorithm=str(env_data.get("pqc_alg") or env_data.get("algorithm") or "") or None,
            key_id=str(env_data.get("key_id") or "") or None,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=False,
            reason=f"Malformed PQC envelope: {exc}",
        )

    key_id = envelope.key_id.strip()
    alg = envelope.alg
    if key_id and key_id in revoked_key_ids:
        return _trust_summary(
            status=TRUST_STATUS_REVOKED,
            algorithm=alg,
            key_id=key_id,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=True,
            reason=f"Signer key_id {key_id!r} is revoked in the trust store or revocation log.",
        )

    trusted_keys = getattr(registry, "_trusted_keys", {})
    public_key = trusted_keys.get(key_id)
    if not key_id or public_key is None:
        return _trust_summary(
            status=TRUST_STATUS_UNTRUSTED_KEY,
            algorithm=alg,
            key_id=key_id or None,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=False,
            reason=f"Signer key_id {key_id!r} is not pinned in the trusted public key store.",
        )

    pk_fingerprint = hashlib.sha384(public_key).hexdigest()
    if pk_fingerprint in revoked_digests:
        return _trust_summary(
            status=TRUST_STATUS_REVOKED,
            algorithm=alg,
            key_id=key_id,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=True,
            reason=f"Signer key_id {key_id!r} public key digest is revoked in the revocation log.",
        )

    result = _verify_envelope_with_fallback(payload, envelope, public_key)
    if result.ok:
        return _trust_summary(
            status=TRUST_STATUS_VERIFIED,
            algorithm=alg,
            key_id=key_id,
            payload_sha384=payload_sha384,
            source_path=pack_path,
            envelope_path=envelope_path,
            revoked=False,
            reason="FIPS 205 SLH-DSA signature verified against a pinned trusted public key.",
        )

    error_code = str(result.error or "SIGNATURE_INVALID")
    return _trust_summary(
        status=TRUST_STATUS_INVALID_SIGNATURE,
        algorithm=alg,
        key_id=key_id,
        payload_sha384=payload_sha384,
        source_path=pack_path,
        envelope_path=envelope_path,
        revoked=False,
        reason=f"FIPS 205 PQC verification failed ({error_code}).",
    )


def _merge_raw_manifests(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Shallow-merge top-level manifest metadata while preserving inherited schema fields."""
    merged = dict(base)
    for key, value in overlay.items():
        if value is not None:
            merged[key] = value
    return merged


def _resolve_raw_metadata(
    pack_path: Path,
    registry: PackRegistry,
    visited: set[Path] | None = None,
) -> dict[str, Any]:
    """Load raw JSON manifest metadata, merging ``extends`` parent fields recursively."""
    seen = visited if visited is not None else set()
    resolved_path = pack_path.resolve()
    if resolved_path in seen:
        return {}
    seen.add(resolved_path)

    raw = json.loads(resolved_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        msg = f"Expected JSON object in pack manifest: {resolved_path}"
        raise DagValidationError(msg)

    extends = raw.get("extends")
    parents: list[str] = []
    if isinstance(extends, str) and extends.strip():
        parents = [extends.strip()]
    elif isinstance(extends, list):
        parents = [str(item).strip() for item in extends if str(item).strip()]

    merged_parent: dict[str, Any] = {}
    for parent_ref in parents:
        registry._airlock_uri_input(parent_ref)
        parent_path = registry.resolve_uri(parent_ref)
        registry._airlock_resolved_path(parent_ref, parent_path)
        parent_raw = _resolve_raw_metadata(parent_path, registry, seen)
        merged_parent = _merge_raw_manifests(merged_parent, parent_raw)

    return _merge_raw_manifests(merged_parent, raw)


def _airlock_and_resolve(target: str, registry: PackRegistry) -> Path:
    """Resolve *target* through the entry-point airlock without executing any code."""
    registry._airlock_uri_input(target)
    if not target.startswith("depot://"):
        validate_entry_point_path(target)
    resolved = registry.resolve_uri(target)
    registry._airlock_resolved_path(target, resolved)
    return resolved


def _build_registry(
    *,
    trust_store_dir: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
        trust_store_dir=trust_store_dir,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def plan_pack(
    target: str,
    *,
    trust_store_path: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Produce a structured zero-execution dry-run plan for a SmartScript pack."""
    registry = _build_registry(
        trust_store_dir=trust_store_dir,
        registry_roots=registry_roots,
    )
    pack_path = _airlock_and_resolve(target, registry)

    trust_summary = evaluate_pack_trust(
        pack_path,
        registry=registry,
        trust_store_path=trust_store_path,
    )

    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            parent_path = _airlock_and_resolve(ref, registry)
            parent_manifest = load_manifest_from_file(parent_path)
            registry._airlock_manifest_refs(parent_manifest, pack_root=parent_path.parent)
            return parent_manifest

        manifest = resolve_manifest_inheritance(manifest, _load_parent)

    ordered_nodes = topological_sort_steps(manifest.steps)
    ordered_steps = [node.to_dict() for node in ordered_nodes]

    merged_raw = _resolve_raw_metadata(pack_path, registry)
    plan_manifest = manifest.to_dict()
    for field in ("uri", "description", "input_schema", "output_schema", "abilities", "effect_row", "effects"):
        if field in merged_raw and merged_raw[field] is not None:
            plan_manifest[field] = merged_raw[field]
    if target.startswith("depot://") and not plan_manifest.get("uri"):
        plan_manifest["uri"] = target.split("#", 1)[0]

    return build_dry_run_plan(
        plan_manifest,
        ordered_steps,
        trust_summary=trust_summary,
        source_path=str(pack_path),
    )


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``plan <pack>`` and direct ``<pack>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "plan":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-plan",
        description="Live zero-execution dry-run planner and FIPS 205 PQC trust inspector.",
    )
    parser.add_argument(
        "pack",
        help="Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON plan output.",
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Optional trust_cli JSON trust store file (also loads sibling revocation log).",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Optional directory containing pinned *.pk.json FIPS 205 public keys.",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--strict-pqc",
        action="store_true",
        help="Fail closed unless FIPS 205 SLH-DSA verification succeeds (status == verified).",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript dry-run planner CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        plan = plan_pack(
            args.pack,
            trust_store_path=args.trust_store,
            trust_store_dir=args.trust_store_dir,
            registry_roots=args.registry_root,
        )
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (PackTrustError, TrustStoreError) as exc:
        return _emit_error("trust_error", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError) as exc:
        return _emit_error("plan_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_rich_dry_run_plan(plan))

    if args.strict_pqc:
        trust = plan.get("trust") if isinstance(plan.get("trust"), dict) else {}
        if trust.get("status") != TRUST_STATUS_VERIFIED:
            return _emit_error(
                "strict_pqc_rejected",
                f"Strict PQC verification required; got trust status {trust.get('status')!r}.",
                as_json=as_json,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
