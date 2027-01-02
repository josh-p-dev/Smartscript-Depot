"""Live PQC key-rotation and trust-store CLI backed by SHA-384 transparency logs."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    SubparserSpec,
    atomic_write_bytes,
    canonical_json_bytes,
    emit_error,
    emit_json_or_text,
    is_valid_sha384_hex,
    run_cli_main,
    utc_now_iso,
)
from smartscript_depot.security.key_rotation_ceremony import (
    KeyRotationCeremony,
    create_key_rotation_ceremony,
    is_supported_pqc_algorithm,
    normalize_pqc_algorithm,
    verify_key_rotation_ceremony,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    RevocationTransparencyLog,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    load_checkpoint_from_disk,
    save_checkpoint_to_disk,
)

TRUST_STORE_SCHEMA_VERSION = "depot.bridge.pqc_trust_store.v1"
REVOCATION_LOG_SCHEMA_VERSION = "depot.bridge.revocation_log.v1"
DEFAULT_TRUST_STORE_PATH = Path(".depot/trust_store.json")
DEFAULT_PQC_ALGORITHM = "slh-dsa-shake-128f"
DEFAULT_REGISTRY_ID = "smartscript-depot"

__all__ = [
    "DEFAULT_PQC_ALGORITHM",
    "DEFAULT_REGISTRY_ID",
    "DEFAULT_TRUST_STORE_PATH",
    "REVOCATION_LOG_SCHEMA_VERSION",
    "TRUST_STORE_SCHEMA_VERSION",
    "TrustStoreError",
    "load_revocation_state",
    "load_trust_store",
    "main",
    "save_revocation_state",
    "save_trust_store",
]


class TrustStoreError(ValueError):
    """Raised when trust-store validation, persistence, or integrity fails closed."""


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_sha384(value: str, field_name: str = "digest") -> str:
    if not isinstance(value, str):
        msg = f"{field_name} must be a 96-character hex SHA-384 string"
        raise TrustStoreError(msg)
    norm = value.strip().lower()
    if not is_valid_sha384_hex(norm):
        msg = f"{field_name} must be a 96-char hex SHA-384 string"
        raise TrustStoreError(msg)
    return norm


def _write_json(target: Path, payload: Mapping[str, Any]) -> None:
    try:
        atomic_write_bytes(target, canonical_json_bytes(payload), fsync=True)
    except OSError as exc:
        msg = f"Atomic write failed for {target}: {exc}"
        raise TrustStoreError(msg) from exc


def _read_json_mapping(path: Path, label: str) -> Mapping[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Failed to read {label} {path}: {exc}"
        raise TrustStoreError(msg) from exc
    if not isinstance(raw, Mapping):
        msg = f"{label.capitalize()} must be a JSON object"
        raise TrustStoreError(msg)
    return raw


def _resolve_log_paths(
    store_path: Path, revocation_log: str | Path | None, checkpoint: str | Path | None
) -> tuple[Path, Path]:
    return (
        Path(revocation_log) if revocation_log is not None else store_path.parent / "revocation_log.json",
        Path(checkpoint) if checkpoint is not None else store_path.parent / "revocation_checkpoint.json",
    )


def _empty_store(registry_id: str) -> dict[str, Any]:
    return {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "registry_id": registry_id,
        "epoch": 0,
        "active_root_sha384": "",
        "keys": [],
        "rotation_history": [],
        "updated_utc": utc_now_iso(),
    }


def _validate_store_payload(store: Any) -> dict[str, Any]:
    if not isinstance(store, Mapping):
        msg = "Trust store payload must be a JSON object"
        raise TrustStoreError(msg)
    if store.get("schema_version") != TRUST_STORE_SCHEMA_VERSION:
        msg = "Trust store schema_version mismatch"
        raise TrustStoreError(msg)
    epoch = store.get("epoch")
    if not _is_non_bool_int(epoch) or epoch < 0:
        msg = "Trust store epoch must be a non-negative integer"
        raise TrustStoreError(msg)
    keys = store.get("keys")
    if not isinstance(keys, list):
        msg = "Trust store keys must be a list"
        raise TrustStoreError(msg)
    for idx, entry in enumerate(keys):
        if not isinstance(entry, Mapping):
            msg = f"Trust store keys[{idx}] must be an object"
            raise TrustStoreError(msg)
        if not isinstance(entry.get("key_id"), str) or not entry["key_id"].strip():
            msg = f"Trust store keys[{idx}] missing valid key_id"
            raise TrustStoreError(msg)
        alg = entry.get("pqc_algorithm", "")
        if not isinstance(alg, str) or not is_supported_pqc_algorithm(alg):
            msg = f"Trust store keys[{idx}] has unsupported algorithm {alg!r}"
            raise TrustStoreError(msg)
        _normalize_sha384(str(entry.get("root_sha384", "")), f"keys[{idx}].root_sha384")
    if not isinstance(store.get("rotation_history", []), list):
        msg = "Trust store rotation_history must be a list"
        raise TrustStoreError(msg)
    if active_root := store.get("active_root_sha384", ""):
        _normalize_sha384(str(active_root), "active_root_sha384")
    return dict(store)


def save_trust_store(store: Mapping[str, Any], path: str | Path) -> Path:
    """Atomically save a trust-store payload wrapped in a SHA-384 integrity envelope."""
    validated = _validate_store_payload(store)
    validated["updated_utc"] = utc_now_iso()
    digest = hashlib.sha384(canonical_json_bytes(validated)).hexdigest()
    target = Path(path)
    _write_json(target, {"schema_version": TRUST_STORE_SCHEMA_VERSION, "store": validated, "integrity_sha384": digest})
    return target


def load_trust_store(path: str | Path) -> dict[str, Any]:
    """Load and SHA-384 verify a trust-store envelope from disk, failing closed."""
    envelope = _read_json_mapping(Path(path), "trust store")
    if envelope.get("schema_version") != TRUST_STORE_SCHEMA_VERSION:
        msg = "Trust store envelope schema_version mismatch"
        raise TrustStoreError(msg)
    recorded = _normalize_sha384(str(envelope.get("integrity_sha384", "")), "integrity_sha384")
    payload = envelope.get("store")
    if not isinstance(payload, Mapping):
        msg = "Trust store envelope missing valid 'store' object"
        raise TrustStoreError(msg)
    computed = hashlib.sha384(canonical_json_bytes(payload)).hexdigest()
    if not hmac.compare_digest(computed, recorded):
        msg = "Trust store SHA-384 integrity mismatch"
        raise TrustStoreError(msg)
    return _validate_store_payload(payload)


def load_revocation_state(
    log_path: str | Path, checkpoint_path: str | Path, *, registry_id: str = DEFAULT_REGISTRY_ID
) -> tuple[list[dict[str, Any]], RevocationTransparencyLog, TransparencyLogCheckpoint | None]:
    """Load and verify the revocation entries log against its persisted Merkle checkpoint."""
    lpath, cpath = Path(log_path), Path(checkpoint_path)
    if not lpath.exists() and not cpath.exists():
        return [], RevocationTransparencyLog(registry_id=registry_id), None
    if lpath.exists() != cpath.exists():
        msg = "Revocation log and checkpoint must both exist; partial state rejected"
        raise TrustStoreError(msg)
    raw_log = _read_json_mapping(lpath, "revocation log")
    if raw_log.get("schema_version") != REVOCATION_LOG_SCHEMA_VERSION:
        msg = "Revocation log schema_version mismatch"
        raise TrustStoreError(msg)
    raw_entries = raw_log.get("entries")
    if not isinstance(raw_entries, list) or not all(isinstance(item, Mapping) for item in raw_entries):
        msg = "Revocation log entries must be a list of objects"
        raise TrustStoreError(msg)
    entries = [dict(item) for item in raw_entries]
    log = RevocationTransparencyLog(registry_id=str(raw_log.get("registry_id", registry_id)), leaves=entries)
    try:
        checkpoint = load_checkpoint_from_disk(cpath)
    except CheckpointIntegrityError as exc:
        msg = f"Checkpoint verification failed: {exc}"
        raise TrustStoreError(msg) from exc
    if log.tree_size != checkpoint.tree_size or not hmac.compare_digest(log.root_hash, checkpoint.root_hash):
        msg = (
            "Revocation log does not match persisted checkpoint "
            f"(log tree_size={log.tree_size}, checkpoint tree_size={checkpoint.tree_size})"
        )
        raise TrustStoreError(msg)
    return entries, log, checkpoint


def save_revocation_state(
    entries: Sequence[Mapping[str, Any]],
    log: RevocationTransparencyLog,
    log_path: str | Path,
    checkpoint_path: str | Path,
    *,
    registry_id: str = DEFAULT_REGISTRY_ID,
) -> TransparencyLogCheckpoint:
    """Atomically persist revocation entries JSON and its SHA-384 Merkle checkpoint."""
    now_utc = utc_now_iso()
    _write_json(
        Path(log_path),
        {
            "schema_version": REVOCATION_LOG_SCHEMA_VERSION,
            "registry_id": registry_id,
            "entries": [dict(item) for item in entries],
            "updated_utc": now_utc,
        },
    )
    checkpoint = log.checkpoint(timestamp_utc=now_utc, checkpoint_id=f"ckpt-{log.tree_size}")
    try:
        save_checkpoint_to_disk(checkpoint, checkpoint_path)
    except CheckpointIntegrityError as exc:
        msg = f"Failed to persist checkpoint: {exc}"
        raise TrustStoreError(msg) from exc
    return checkpoint


def _emit(payload: Mapping[str, Any], *, as_json: bool) -> int:
    emit_json_or_text(
        dict(payload),
        as_json=as_json,
        plain_formatter=lambda data: "\n".join(f"{k}: {v}" for k, v in data.items()),
        indent=2,
    )
    return 0


def _active_algorithm(store: Mapping[str, Any]) -> str:
    for entry in reversed(store.get("keys", [])):
        if isinstance(entry, Mapping) and entry.get("status") == "active" and isinstance(entry.get("pqc_algorithm"), str) and entry["pqc_algorithm"]:
            return entry["pqc_algorithm"]
    return DEFAULT_PQC_ALGORITHM


def _load_or_build_ceremony(args: argparse.Namespace, store: Mapping[str, Any]) -> tuple[KeyRotationCeremony, str]:
    old_root = str(store.get("active_root_sha384", ""))
    if not old_root:
        msg = "Trust store has no active root to rotate from"
        raise TrustStoreError(msg)
    if args.ceremony_file is not None:
        ceremony = KeyRotationCeremony.from_dict(_read_json_mapping(Path(args.ceremony_file), "ceremony file"))
        return ceremony, args.new_key_id or f"key-epoch-{ceremony.new_epoch}"
    if args.new_digest is None or args.new_epoch is None:
        msg = "rotate requires --new-digest and --new-epoch (or --ceremony-file)"
        raise TrustStoreError(msg)
    signers = [p.strip() for raw in (args.signers or ()) for p in raw.split(",") if p.strip()]
    total_n = args.total_signers if args.total_signers is not None else max(args.threshold, len(signers))
    ceremony = create_key_rotation_ceremony(
        old_epoch=int(store["epoch"]),
        new_epoch=args.new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=args.new_digest.strip().lower(),
        threshold_m=args.threshold,
        total_signers_n=total_n,
        pqc_algorithm=normalize_pqc_algorithm(args.algorithm or _active_algorithm(store)),
        signer_ids=signers,
    )
    return ceremony, args.new_key_id or f"key-epoch-{args.new_epoch}"


def _cmd_list(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    store = load_trust_store(store_path)
    log_path, ckpt_path = _resolve_log_paths(store_path, args.revocation_log, args.checkpoint)
    entries, log, checkpoint = load_revocation_state(log_path, ckpt_path, registry_id=str(store.get("registry_id", DEFAULT_REGISTRY_ID)))
    revoked_ids = {str(entry.get("key_id", "")) for entry in entries}
    keys_view = [{**dict(item), "revoked_in_log": str(item.get("key_id", "")) in revoked_ids} for item in store["keys"]]
    return _emit(
        {
            "ok": True,
            "command": "list",
            "store_path": str(store_path),
            "registry_id": store.get("registry_id", DEFAULT_REGISTRY_ID),
            "epoch": store["epoch"],
            "active_root_sha384": store.get("active_root_sha384", ""),
            "key_count": len(keys_view),
            "keys": keys_view,
            "rotation_count": len(store.get("rotation_history", [])),
            "revocation_log": {"tree_size": log.tree_size, "root_hash": log.root_hash, "checkpoint_id": checkpoint.checkpoint_id if checkpoint is not None else ""},
        },
        as_json=args.json,
    )


def _cmd_pin(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    key_id = args.key_id.strip()
    if not key_id:
        return emit_error("invalid_key_id", "key_id must be non-empty", as_json=args.json)
    alg = normalize_pqc_algorithm(args.algorithm)
    if not is_supported_pqc_algorithm(alg):
        return emit_error("unsupported_pqc_algorithm", f"Unsupported PQC algorithm: {args.algorithm!r}", as_json=args.json)
    digest = _normalize_sha384(args.digest, "digest")
    store = load_trust_store(store_path) if store_path.exists() else _empty_store(args.registry_id)
    epoch = store["epoch"] if args.epoch is None else args.epoch
    if not _is_non_bool_int(epoch) or epoch < 0:
        return emit_error("invalid_epoch", "epoch must be a non-negative integer", as_json=args.json)
    now_utc = utc_now_iso()
    keys = [dict(item) for item in store["keys"]]
    for existing in keys:
        if existing.get("status") != "active":
            continue
        same_id = existing.get("key_id") == key_id
        same_digest = hmac.compare_digest(str(existing.get("root_sha384", "")), digest)
        if (same_id or same_digest) and not args.force:
            return emit_error("duplicate_active_key", f"Active key already exists (key_id={existing.get('key_id')!r})", as_json=args.json)
        if same_id and args.force:
            existing["status"] = "replaced"
            existing["replaced_utc"] = now_utc
    keys.append({"key_id": key_id, "pqc_algorithm": alg, "root_sha384": digest, "epoch": epoch, "status": "active", "pinned_utc": now_utc})
    store["keys"] = keys
    if epoch >= store["epoch"] or not store.get("active_root_sha384"):
        store["epoch"], store["active_root_sha384"] = epoch, digest
    save_trust_store(store, store_path)
    return _emit(
        {"ok": True, "command": "pin", "store_path": str(store_path), "key_id": key_id, "pqc_algorithm": alg, "root_sha384": digest, "epoch": store["epoch"], "pinned_utc": now_utc},
        as_json=args.json,
    )


def _cmd_rotate(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    store = load_trust_store(store_path)
    old_epoch, old_root = int(store["epoch"]), str(store.get("active_root_sha384", ""))
    ceremony, new_key_id = _load_or_build_ceremony(args, store)
    if ceremony.old_epoch != old_epoch:
        return emit_error("epoch_rollback", f"Ceremony old_epoch ({ceremony.old_epoch}) does not match store epoch ({old_epoch})", as_json=args.json)
    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=old_root)
    if not receipt.valid:
        return emit_error(receipt.error_code or "ceremony_verification_failed", receipt.reason, as_json=args.json)
    now_utc = utc_now_iso()
    keys = [{**dict(item), "status": "rotated", "rotated_utc": now_utc} if item.get("status") == "active" else dict(item) for item in store["keys"]]
    keys.append({"key_id": new_key_id, "pqc_algorithm": receipt.pqc_algorithm, "root_sha384": receipt.new_root_sha384, "epoch": receipt.new_epoch, "status": "active", "pinned_utc": now_utc})
    store["keys"], store["epoch"], store["active_root_sha384"] = keys, receipt.new_epoch, receipt.new_root_sha384
    store["rotation_history"] = [
        *store.get("rotation_history", []),
        {
            "old_epoch": receipt.old_epoch,
            "new_epoch": receipt.new_epoch,
            "old_root_sha384": receipt.old_root_sha384,
            "new_root_sha384": receipt.new_root_sha384,
            "pqc_algorithm": receipt.pqc_algorithm,
            "threshold_m": receipt.threshold_m,
            "total_signers_n": receipt.total_signers_n,
            "valid_signers": list(receipt.valid_signers),
            "continuity_proof": ceremony.continuity_proof,
            "verified_utc": receipt.verified_utc,
        },
    ]
    save_trust_store(store, store_path)
    return _emit(
        {
            "ok": True,
            "command": "rotate",
            "store_path": str(store_path),
            "new_key_id": new_key_id,
            "old_epoch": receipt.old_epoch,
            "new_epoch": receipt.new_epoch,
            "old_root_sha384": receipt.old_root_sha384,
            "new_root_sha384": receipt.new_root_sha384,
            "pqc_algorithm": receipt.pqc_algorithm,
            "valid_signers": list(receipt.valid_signers),
            "continuity_proof": ceremony.continuity_proof,
            "verified_utc": receipt.verified_utc,
        },
        as_json=args.json,
    )


def _cmd_revoke(args: argparse.Namespace) -> int:
    if not args.key_id and not args.digest:
        return emit_error("missing_target", "revoke requires --key-id or --digest", as_json=args.json)
    store_path = Path(args.store)
    store = load_trust_store(store_path)
    reg_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))
    log_path, ckpt_path = _resolve_log_paths(store_path, args.revocation_log, args.checkpoint)
    entries, log, _ = load_revocation_state(log_path, ckpt_path, registry_id=reg_id)
    norm_digest = _normalize_sha384(args.digest, "digest") if args.digest else None
    keys = [dict(item) for item in store["keys"]]
    target_idx = next(
        (
            idx
            for idx, entry in enumerate(keys)
            if (args.key_id and entry.get("key_id") == args.key_id)
            or (norm_digest and hmac.compare_digest(str(entry.get("root_sha384", "")), norm_digest))
        ),
        None,
    )
    if target_idx is None:
        return emit_error("unknown_key", "Target key not found in trust store", as_json=args.json)
    target = keys[target_idx]
    if target.get("status") == "revoked":
        return emit_error("already_revoked", f"Key {target.get('key_id')!r} is already revoked", as_json=args.json)
    now_utc = utc_now_iso()
    rev_entry = {"key_id": target["key_id"], "root_sha384": target["root_sha384"], "pqc_algorithm": target["pqc_algorithm"], "epoch": target["epoch"], "reason": args.reason, "revoked_utc": now_utc}
    leaf_index = log.append(rev_entry)
    entries.append(rev_entry)
    checkpoint = save_revocation_state(entries, log, log_path, ckpt_path, registry_id=reg_id)
    target.update({"status": "revoked", "revoked_utc": now_utc, "revocation_leaf_index": leaf_index, "revocation_reason": args.reason})
    keys[target_idx] = target
    store["keys"] = keys
    save_trust_store(store, store_path)
    return _emit(
        {
            "ok": True,
            "command": "revoke",
            "store_path": str(store_path),
            "key_id": target["key_id"],
            "root_sha384": target["root_sha384"],
            "leaf_index": leaf_index,
            "tree_size": checkpoint.tree_size,
            "merkle_root_sha384": checkpoint.root_hash,
            "checkpoint_id": checkpoint.checkpoint_id,
            "inclusion_proof": log.inclusion_proof(leaf_index).to_dict(),
            "revoked_utc": now_utc,
        },
        as_json=args.json,
    )


_HANDLERS = {"list": _cmd_list, "pin": _cmd_pin, "rotate": _cmd_rotate, "revoke": _cmd_revoke}
_STORE_ARG = (("--store",), {"default": str(DEFAULT_TRUST_STORE_PATH)})
_LOG_ARGS = ((("--revocation-log",), {"default": None}), (("--checkpoint",), {"default": None}))
_CLI_SPEC = CliSpec(
    prog="smartscript-depot-trust",
    description="Live PQC key-rotation and trust-store CLI with SHA-384 revocation log.",
    handler=lambda args: _HANDLERS[args.command](args),
    subparsers=(
        SubparserSpec(name="list", help="List pinned trust-store keys and revocation status.", args=(_STORE_ARG, *_LOG_ARGS), add_json=True),
        SubparserSpec(
            name="pin",
            help="Pin a FIPS 205 SLH-DSA / ML-DSA-87 key into the store.",
            args=(
                _STORE_ARG,
                (("--key-id",), {"required": True}),
                (("--algorithm",), {"default": DEFAULT_PQC_ALGORITHM}),
                (("--digest",), {"required": True}),
                (("--epoch",), {"type": int, "default": None}),
                (("--registry-id",), {"default": DEFAULT_REGISTRY_ID}),
                (("--force",), {"action": "store_true"}),
            ),
            add_json=True,
        ),
        SubparserSpec(
            name="rotate",
            help="Execute a verified M-of-N PQC key-rotation ceremony.",
            args=(
                _STORE_ARG,
                (("--new-key-id",), {"default": None}),
                (("--new-digest",), {"default": None}),
                (("--new-epoch",), {"type": int, "default": None}),
                (("--algorithm",), {"default": None}),
                (("--threshold",), {"type": int, "default": 2}),
                (("--total-signers",), {"type": int, "default": None}),
                (("--signers",), {"action": "append", "default": None}),
                (("--ceremony-file",), {"default": None}),
            ),
            add_json=True,
        ),
        SubparserSpec(
            name="revoke",
            help="Revoke a key and append to the SHA-384 Merkle log.",
            args=(_STORE_ARG, *_LOG_ARGS, (("--key-id",), {"default": None}), (("--digest",), {"default": None}), (("--reason",), {"default": "revoked_by_operator"})),
            add_json=True,
        ),
    ),
    error_types=(TrustStoreError, TransparencyLogError, CheckpointIntegrityError),
    default_error_code="trust_store_error",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the PQC key-rotation and trust-store CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
