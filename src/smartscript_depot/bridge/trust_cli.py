"""Live PQC key-rotation and trust-store CLI backed by SHA-384 transparency logs.

Provides four fail-closed subcommands operating on atomic on-disk JSON state:
  - ``list``: inspect pinned keys, epochs, algorithms, and revocation status
  - ``pin``: atomically pin a FIPS 205 SLH-DSA / ML-DSA-87 trust root entry
  - ``rotate``: verify and execute an M-of-N PQC key-rotation ceremony
  - ``revoke``: append a key revocation entry to the SHA-384 Merkle log and checkpoint
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")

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


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_sha384(value: str, field_name: str = "digest") -> str:
    if not isinstance(value, str):
        msg = f"{field_name} must be a 96-character hex SHA-384 string"
        raise TrustStoreError(msg)
    norm = value.strip().lower()
    if len(norm) != _SHA384_HEX_LEN or any(ch not in _HEX_CHARS for ch in norm):
        msg = f"{field_name} must be a {_SHA384_HEX_LEN}-char hex SHA-384 string"
        raise TrustStoreError(msg)
    return norm


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Atomic write failed for {target}: {exc}"
        raise TrustStoreError(msg) from exc


def _resolve_log_paths(
    store_path: Path,
    revocation_log: str | Path | None,
    checkpoint: str | Path | None,
) -> tuple[Path, Path]:
    log_path = (
        Path(revocation_log)
        if revocation_log is not None
        else store_path.parent / "revocation_log.json"
    )
    ckpt_path = (
        Path(checkpoint)
        if checkpoint is not None
        else store_path.parent / "revocation_checkpoint.json"
    )
    return log_path, ckpt_path


def _empty_store(registry_id: str) -> dict[str, Any]:
    return {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "registry_id": registry_id,
        "epoch": 0,
        "active_root_sha384": "",
        "keys": [],
        "rotation_history": [],
        "updated_utc": _utc_now_iso(),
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
    history = store.get("rotation_history", [])
    if not isinstance(history, list):
        msg = "Trust store rotation_history must be a list"
        raise TrustStoreError(msg)
    active_root = store.get("active_root_sha384", "")
    if active_root:
        _normalize_sha384(str(active_root), "active_root_sha384")
    return dict(store)


def save_trust_store(store: Mapping[str, Any], path: str | Path) -> Path:
    """Atomically save a trust-store payload wrapped in a SHA-384 integrity envelope."""
    validated = _validate_store_payload(store)
    validated["updated_utc"] = _utc_now_iso()
    digest = hashlib.sha384(_canonical_json_bytes(validated)).hexdigest()
    envelope = {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "store": validated,
        "integrity_sha384": digest,
    }
    target = Path(path)
    _atomic_write_bytes(target, _canonical_json_bytes(envelope))
    return target


def load_trust_store(path: str | Path) -> dict[str, Any]:
    """Load and SHA-384 verify a trust-store envelope from disk, failing closed."""
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        msg = f"Failed to read trust store {target}: {exc}"
        raise TrustStoreError(msg) from exc
    try:
        envelope = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed JSON in trust store {target}: {exc}"
        raise TrustStoreError(msg) from exc

    if not isinstance(envelope, Mapping):
        msg = "Trust store envelope must be a JSON object"
        raise TrustStoreError(msg)
    if envelope.get("schema_version") != TRUST_STORE_SCHEMA_VERSION:
        msg = "Trust store envelope schema_version mismatch"
        raise TrustStoreError(msg)

    recorded = _normalize_sha384(str(envelope.get("integrity_sha384", "")), "integrity_sha384")
    payload = envelope.get("store")
    if not isinstance(payload, Mapping):
        msg = "Trust store envelope missing valid 'store' object"
        raise TrustStoreError(msg)

    computed = hashlib.sha384(_canonical_json_bytes(payload)).hexdigest()
    if not hmac.compare_digest(computed, recorded):
        msg = "Trust store SHA-384 integrity mismatch"
        raise TrustStoreError(msg)

    return _validate_store_payload(payload)


def load_revocation_state(
    log_path: str | Path,
    checkpoint_path: str | Path,
    *,
    registry_id: str = DEFAULT_REGISTRY_ID,
) -> tuple[list[dict[str, Any]], RevocationTransparencyLog, TransparencyLogCheckpoint | None]:
    """Load and verify the revocation entries log against its persisted Merkle checkpoint."""
    lpath = Path(log_path)
    cpath = Path(checkpoint_path)
    log_exists = lpath.exists()
    ckpt_exists = cpath.exists()

    if not log_exists and not ckpt_exists:
        return [], RevocationTransparencyLog(registry_id=registry_id), None
    if log_exists != ckpt_exists:
        msg = "Revocation log and checkpoint must both exist; partial state rejected"
        raise TrustStoreError(msg)

    try:
        raw_log = json.loads(lpath.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Failed to read revocation log {lpath}: {exc}"
        raise TrustStoreError(msg) from exc

    if not isinstance(raw_log, Mapping):
        msg = "Revocation log must be a JSON object"
        raise TrustStoreError(msg)
    if raw_log.get("schema_version") != REVOCATION_LOG_SCHEMA_VERSION:
        msg = "Revocation log schema_version mismatch"
        raise TrustStoreError(msg)
    raw_entries = raw_log.get("entries")
    if not isinstance(raw_entries, list) or not all(isinstance(item, Mapping) for item in raw_entries):
        msg = "Revocation log entries must be a list of objects"
        raise TrustStoreError(msg)

    entries = [dict(item) for item in raw_entries]
    reg_id = str(raw_log.get("registry_id", registry_id))
    log = RevocationTransparencyLog(registry_id=reg_id, leaves=entries)

    try:
        checkpoint = load_checkpoint_from_disk(cpath)
    except CheckpointIntegrityError as exc:
        msg = f"Checkpoint verification failed: {exc}"
        raise TrustStoreError(msg) from exc

    if log.tree_size != checkpoint.tree_size or not hmac.compare_digest(
        log.root_hash, checkpoint.root_hash
    ):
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
    now_utc = _utc_now_iso()
    payload = {
        "schema_version": REVOCATION_LOG_SCHEMA_VERSION,
        "registry_id": registry_id,
        "entries": [dict(item) for item in entries],
        "updated_utc": now_utc,
    }
    _atomic_write_bytes(Path(log_path), _canonical_json_bytes(payload))
    checkpoint = log.checkpoint(
        timestamp_utc=now_utc,
        checkpoint_id=f"ckpt-{log.tree_size}",
    )
    try:
        save_checkpoint_to_disk(checkpoint, checkpoint_path)
    except CheckpointIntegrityError as exc:
        msg = f"Failed to persist checkpoint: {exc}"
        raise TrustStoreError(msg) from exc
    return checkpoint


def _emit(payload: Mapping[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=True))
        return
    for key, value in payload.items():
        print(f"{key}: {value}")


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    payload = {"ok": False, "error_code": error_code, "error": message}
    if as_json:
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def _cmd_list(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    store = load_trust_store(store_path)
    log_path, ckpt_path = _resolve_log_paths(store_path, args.revocation_log, args.checkpoint)
    entries, log, checkpoint = load_revocation_state(
        log_path,
        ckpt_path,
        registry_id=str(store.get("registry_id", DEFAULT_REGISTRY_ID)),
    )
    revoked_ids = {str(entry.get("key_id", "")) for entry in entries}
    keys_view = [
        {
            **dict(item),
            "revoked_in_log": str(item.get("key_id", "")) in revoked_ids,
        }
        for item in store["keys"]
    ]
    result: dict[str, Any] = {
        "ok": True,
        "command": "list",
        "store_path": str(store_path),
        "registry_id": store.get("registry_id", DEFAULT_REGISTRY_ID),
        "epoch": store["epoch"],
        "active_root_sha384": store.get("active_root_sha384", ""),
        "key_count": len(keys_view),
        "keys": keys_view,
        "rotation_count": len(store.get("rotation_history", [])),
        "revocation_log": {
            "tree_size": log.tree_size,
            "root_hash": log.root_hash,
            "checkpoint_id": checkpoint.checkpoint_id if checkpoint is not None else "",
        },
    }
    _emit(result, as_json=args.json)
    return 0


def _cmd_pin(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    key_id = args.key_id.strip()
    if not key_id:
        return _emit_error("invalid_key_id", "key_id must be non-empty", as_json=args.json)

    alg = normalize_pqc_algorithm(args.algorithm)
    if not is_supported_pqc_algorithm(alg):
        return _emit_error(
            "unsupported_pqc_algorithm",
            f"Unsupported PQC algorithm: {args.algorithm!r}",
            as_json=args.json,
        )

    digest = _normalize_sha384(args.digest, "digest")

    if store_path.exists():
        store = load_trust_store(store_path)
    else:
        store = _empty_store(args.registry_id)

    epoch = store["epoch"] if args.epoch is None else args.epoch
    if not _is_non_bool_int(epoch) or epoch < 0:
        return _emit_error("invalid_epoch", "epoch must be a non-negative integer", as_json=args.json)

    keys: list[dict[str, Any]] = [dict(item) for item in store["keys"]]
    for existing in keys:
        if existing.get("status") != "active":
            continue
        same_id = existing.get("key_id") == key_id
        same_digest = hmac.compare_digest(str(existing.get("root_sha384", "")), digest)
        if (same_id or same_digest) and not args.force:
            return _emit_error(
                "duplicate_active_key",
                f"Active key already exists (key_id={existing.get('key_id')!r})",
                as_json=args.json,
            )
        if same_id and args.force:
            existing["status"] = "replaced"
            existing["replaced_utc"] = _utc_now_iso()

    now_utc = _utc_now_iso()
    new_entry = {
        "key_id": key_id,
        "pqc_algorithm": alg,
        "root_sha384": digest,
        "epoch": epoch,
        "status": "active",
        "pinned_utc": now_utc,
    }
    keys.append(new_entry)
    store["keys"] = keys
    if epoch >= store["epoch"] or not store.get("active_root_sha384"):
        store["epoch"] = epoch
        store["active_root_sha384"] = digest

    save_trust_store(store, store_path)
    _emit(
        {
            "ok": True,
            "command": "pin",
            "store_path": str(store_path),
            "key_id": key_id,
            "pqc_algorithm": alg,
            "root_sha384": digest,
            "epoch": store["epoch"],
            "pinned_utc": now_utc,
        },
        as_json=args.json,
    )
    return 0


def _split_signers(raw_values: Sequence[str] | None) -> list[str]:
    if not raw_values:
        return []
    signers: list[str] = []
    for raw in raw_values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                signers.append(cleaned)
    return signers


def _load_or_build_ceremony(
    args: argparse.Namespace,
    store: Mapping[str, Any],
) -> tuple[KeyRotationCeremony, str]:
    old_epoch = int(store["epoch"])
    old_root = str(store.get("active_root_sha384", ""))
    if not old_root:
        msg = "Trust store has no active root to rotate from"
        raise TrustStoreError(msg)

    if args.ceremony_file is not None:
        cfile = Path(args.ceremony_file)
        try:
            raw = json.loads(cfile.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            msg = f"Failed to read ceremony file {cfile}: {exc}"
            raise TrustStoreError(msg) from exc
        if not isinstance(raw, Mapping):
            msg = "Ceremony file must contain a JSON object"
            raise TrustStoreError(msg)
        ceremony = KeyRotationCeremony.from_dict(raw)
        new_key_id = args.new_key_id or f"key-epoch-{ceremony.new_epoch}"
        return ceremony, new_key_id

    if args.new_digest is None or args.new_epoch is None:
        msg = "rotate requires --new-digest and --new-epoch (or --ceremony-file)"
        raise TrustStoreError(msg)

    alg = normalize_pqc_algorithm(args.algorithm or _active_algorithm(store))
    signers = _split_signers(args.signers)
    total_n = args.total_signers if args.total_signers is not None else max(args.threshold, len(signers))
    ceremony = create_key_rotation_ceremony(
        old_epoch=old_epoch,
        new_epoch=args.new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=args.new_digest.strip().lower(),
        threshold_m=args.threshold,
        total_signers_n=total_n,
        pqc_algorithm=alg,
        signer_ids=signers,
    )
    new_key_id = args.new_key_id or f"key-epoch-{args.new_epoch}"
    return ceremony, new_key_id


def _active_algorithm(store: Mapping[str, Any]) -> str:
    for entry in reversed(store.get("keys", [])):
        if isinstance(entry, Mapping) and entry.get("status") == "active":
            alg = entry.get("pqc_algorithm")
            if isinstance(alg, str) and alg:
                return alg
    return DEFAULT_PQC_ALGORITHM


def _cmd_rotate(args: argparse.Namespace) -> int:
    store_path = Path(args.store)
    store = load_trust_store(store_path)
    old_epoch = int(store["epoch"])
    old_root = str(store.get("active_root_sha384", ""))

    ceremony, new_key_id = _load_or_build_ceremony(args, store)
    if ceremony.old_epoch != old_epoch:
        return _emit_error(
            "epoch_rollback",
            f"Ceremony old_epoch ({ceremony.old_epoch}) does not match store epoch ({old_epoch})",
            as_json=args.json,
        )

    receipt = verify_key_rotation_ceremony(ceremony, expected_old_root_sha384=old_root)
    if not receipt.valid:
        return _emit_error(
            receipt.error_code or "ceremony_verification_failed",
            receipt.reason,
            as_json=args.json,
        )

    now_utc = _utc_now_iso()
    keys: list[dict[str, Any]] = []
    for item in store["keys"]:
        entry = dict(item)
        if entry.get("status") == "active":
            entry["status"] = "rotated"
            entry["rotated_utc"] = now_utc
        keys.append(entry)

    keys.append(
        {
            "key_id": new_key_id,
            "pqc_algorithm": receipt.pqc_algorithm,
            "root_sha384": receipt.new_root_sha384,
            "epoch": receipt.new_epoch,
            "status": "active",
            "pinned_utc": now_utc,
        }
    )
    history = [*store.get("rotation_history", []), {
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
    }]
    store["keys"] = keys
    store["epoch"] = receipt.new_epoch
    store["active_root_sha384"] = receipt.new_root_sha384
    store["rotation_history"] = history
    save_trust_store(store, store_path)

    _emit(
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
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    if not args.key_id and not args.digest:
        return _emit_error(
            "missing_target",
            "revoke requires --key-id or --digest",
            as_json=args.json,
        )

    store_path = Path(args.store)
    store = load_trust_store(store_path)
    reg_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))
    log_path, ckpt_path = _resolve_log_paths(store_path, args.revocation_log, args.checkpoint)
    entries, log, _ = load_revocation_state(log_path, ckpt_path, registry_id=reg_id)

    norm_digest = _normalize_sha384(args.digest, "digest") if args.digest else None
    keys: list[dict[str, Any]] = [dict(item) for item in store["keys"]]
    target_idx: int | None = None
    for idx, entry in enumerate(keys):
        if args.key_id and entry.get("key_id") == args.key_id:
            target_idx = idx
            break
        if norm_digest and hmac.compare_digest(str(entry.get("root_sha384", "")), norm_digest):
            target_idx = idx
            break

    if target_idx is None:
        return _emit_error("unknown_key", "Target key not found in trust store", as_json=args.json)

    target = keys[target_idx]
    if target.get("status") == "revoked":
        return _emit_error(
            "already_revoked",
            f"Key {target.get('key_id')!r} is already revoked",
            as_json=args.json,
        )

    now_utc = _utc_now_iso()
    revocation_entry = {
        "key_id": target["key_id"],
        "root_sha384": target["root_sha384"],
        "pqc_algorithm": target["pqc_algorithm"],
        "epoch": target["epoch"],
        "reason": args.reason,
        "revoked_utc": now_utc,
    }
    leaf_index = log.append(revocation_entry)
    entries.append(revocation_entry)
    checkpoint = save_revocation_state(
        entries,
        log,
        log_path,
        ckpt_path,
        registry_id=reg_id,
    )

    target["status"] = "revoked"
    target["revoked_utc"] = now_utc
    target["revocation_leaf_index"] = leaf_index
    target["revocation_reason"] = args.reason
    keys[target_idx] = target
    store["keys"] = keys
    save_trust_store(store, store_path)

    proof = log.inclusion_proof(leaf_index)
    _emit(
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
            "inclusion_proof": proof.to_dict(),
            "revoked_utc": now_utc,
        },
        as_json=args.json,
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-trust",
        description="Live PQC key-rotation and trust-store CLI with SHA-384 revocation log.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_p = sub.add_parser("list", help="List pinned trust-store keys and revocation status.")
    list_p.add_argument("--store", default=str(DEFAULT_TRUST_STORE_PATH))
    list_p.add_argument("--revocation-log", default=None)
    list_p.add_argument("--checkpoint", default=None)
    list_p.add_argument("--json", action="store_true")

    pin_p = sub.add_parser("pin", help="Pin a FIPS 205 SLH-DSA / ML-DSA-87 key into the store.")
    pin_p.add_argument("--store", default=str(DEFAULT_TRUST_STORE_PATH))
    pin_p.add_argument("--key-id", required=True)
    pin_p.add_argument("--algorithm", default=DEFAULT_PQC_ALGORITHM)
    pin_p.add_argument("--digest", required=True)
    pin_p.add_argument("--epoch", type=int, default=None)
    pin_p.add_argument("--registry-id", default=DEFAULT_REGISTRY_ID)
    pin_p.add_argument("--force", action="store_true")
    pin_p.add_argument("--json", action="store_true")

    rot_p = sub.add_parser("rotate", help="Execute a verified M-of-N PQC key-rotation ceremony.")
    rot_p.add_argument("--store", default=str(DEFAULT_TRUST_STORE_PATH))
    rot_p.add_argument("--new-key-id", default=None)
    rot_p.add_argument("--new-digest", default=None)
    rot_p.add_argument("--new-epoch", type=int, default=None)
    rot_p.add_argument("--algorithm", default=None)
    rot_p.add_argument("--threshold", type=int, default=2)
    rot_p.add_argument("--total-signers", type=int, default=None)
    rot_p.add_argument("--signers", action="append", default=None)
    rot_p.add_argument("--ceremony-file", default=None)
    rot_p.add_argument("--json", action="store_true")

    rev_p = sub.add_parser("revoke", help="Revoke a key and append to the SHA-384 Merkle log.")
    rev_p.add_argument("--store", default=str(DEFAULT_TRUST_STORE_PATH))
    rev_p.add_argument("--revocation-log", default=None)
    rev_p.add_argument("--checkpoint", default=None)
    rev_p.add_argument("--key-id", default=None)
    rev_p.add_argument("--digest", default=None)
    rev_p.add_argument("--reason", default="revoked_by_operator")
    rev_p.add_argument("--json", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the PQC key-rotation and trust-store CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "list": _cmd_list,
        "pin": _cmd_pin,
        "rotate": _cmd_rotate,
        "revoke": _cmd_revoke,
    }
    try:
        return handlers[args.command](args)
    except (TrustStoreError, TransparencyLogError, CheckpointIntegrityError) as exc:
        return _emit_error("trust_store_error", str(exc), as_json=bool(getattr(args, "json", False)))


if __name__ == "__main__":
    raise SystemExit(main())
