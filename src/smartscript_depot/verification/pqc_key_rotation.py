"""Pure-stdlib PQC signing, key-epoch rotation, and KRL revocation helpers.

Builds on ``pqc_slh_dsa``, ``pqc_envelope``, and ``krl_lockfile_verifier`` using
strictly Python 3.11+ standard library modules with zero third-party runtime
dependencies.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.verification.key_rotation_grace_gate import (
    GraceGateVerdict,
    RotationGraceWindow,
    build_rotation_grace_window,
    evaluate_key_rotation_grace_gate,
)
from smartscript_depot.verification.krl_lockfile_verifier import KRL_SCHEMA_VERSION
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    generate_keypair,
    resolve_slh_dsa_params,
)

_SECRET_KEY_SCHEMA_VERSION = "depot.pqc.sk.v1"
_PUBLIC_KEY_SCHEMA_VERSION = "depot.pqc.pk.v1"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _atomic_write_json(path: Path, data: dict[str, Any], *, secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".pqc-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if secret and os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        if secret and os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def derive_key_id(
    public_key: bytes,
    *,
    epoch: int,
    alg: str = DEFAULT_PQC_ALG,
) -> str:
    """Derive a deterministic public key identifier from ``public_key``, ``epoch``, and ``alg``."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) == 0:
        raise ValueError("public_key must be non-empty bytes")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError("epoch must be a non-negative integer")
    params = resolve_slh_dsa_params(alg)
    material = f"{params.canonical_alg}:{epoch}:".encode() + bytes(public_key)
    digest = hashlib.sha384(material).hexdigest()
    return f"pqc-e{epoch}-{digest[:16]}"


def rotate_signing_epoch(
    key_dir: str | Path,
    *,
    current_epoch: int = 0,
    alg: str = DEFAULT_PQC_ALG,
    key_id: str | None = None,
    sk_seed: bytes | None = None,
    sk_prf: bytes | None = None,
    pk_seed: bytes | None = None,
    created_utc: str | None = None,
) -> dict[str, Any]:
    """Generate a new SLH-DSA keypair for ``current_epoch + 1`` and store keys in ``key_dir``.

    Secret key material is written strictly to ``<key_dir>/<key_id>.sk.json`` and
    never returned in the public receipt dictionary.
    """
    if isinstance(current_epoch, bool) or not isinstance(current_epoch, int) or current_epoch < 0:
        raise ValueError("current_epoch must be a non-negative integer")

    params = resolve_slh_dsa_params(alg)
    next_epoch = current_epoch + 1
    public_key, secret_key = generate_keypair(
        params.canonical_alg,
        sk_seed=sk_seed,
        sk_prf=sk_prf,
        pk_seed=pk_seed,
    )

    if key_id is not None:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id must be a non-empty string")
        resolved_key_id = key_id.strip()
    else:
        resolved_key_id = derive_key_id(public_key, epoch=next_epoch, alg=params.canonical_alg)

    ts = created_utc or _utc_now_iso()
    pk_b64 = base64.b64encode(public_key).decode("ascii")
    pk_sha384 = hashlib.sha384(public_key).hexdigest()

    target_dir = Path(key_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    sk_path = target_dir / f"{resolved_key_id}.sk.json"
    pk_path = target_dir / f"{resolved_key_id}.pk.json"

    sk_payload: dict[str, Any] = {
        "schema_version": _SECRET_KEY_SCHEMA_VERSION,
        "key_id": resolved_key_id,
        "alg": params.canonical_alg,
        "epoch": next_epoch,
        "secret_key_b64": base64.b64encode(secret_key).decode("ascii"),
        "created_utc": ts,
    }
    pk_payload: dict[str, Any] = {
        "schema_version": _PUBLIC_KEY_SCHEMA_VERSION,
        "key_id": resolved_key_id,
        "alg": params.canonical_alg,
        "epoch": next_epoch,
        "public_key_b64": pk_b64,
        "public_key_sha384": pk_sha384,
        "created_utc": ts,
    }

    _atomic_write_json(sk_path, sk_payload, secret=True)
    _atomic_write_json(pk_path, pk_payload, secret=False)

    return {
        "ok": True,
        "epoch": next_epoch,
        "previous_epoch": current_epoch,
        "key_id": resolved_key_id,
        "alg": params.canonical_alg,
        "public_key_b64": pk_b64,
        "public_key_sha384": pk_sha384,
        "public_key_path": str(pk_path),
        "secret_key_path": str(sk_path),
        "created_utc": ts,
    }


def _load_key_file(
    key_path: str | Path,
    *,
    b64_field: str,
    expected_len_attr: str,
    label: str,
) -> tuple[bytes, str, str]:
    raw_text = Path(key_path).read_text(encoding="utf-8-sig")
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"{label} file must contain a JSON object")  # noqa: TRY004

    raw_key_id = data.get("key_id")
    if not isinstance(raw_key_id, str) or not raw_key_id.strip():
        raise ValueError(f"{label} file is missing a non-empty key_id")

    raw_alg = data.get("alg")
    if not isinstance(raw_alg, str) or not raw_alg.strip():
        raise ValueError(f"{label} file is missing a non-empty alg")
    params = resolve_slh_dsa_params(raw_alg)

    raw_b64 = data.get(b64_field)
    if not isinstance(raw_b64, str) or not raw_b64.strip():
        raise ValueError(f"{label} file is missing {b64_field}")

    try:
        key_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"Malformed base64 in {b64_field}") from exc

    expected_len = int(getattr(params, expected_len_attr))
    if len(key_bytes) != expected_len:
        raise ValueError(
            f"Invalid {label} length for {params.canonical_alg}: expected {expected_len}, got {len(key_bytes)}"
        )

    return key_bytes, raw_key_id.strip(), params.canonical_alg


def load_secret_key(secret_key_path: str | Path) -> tuple[bytes, str, str]:
    """Load ``(secret_key_bytes, key_id, alg)`` from a key file written by ``rotate_signing_epoch``."""
    return _load_key_file(
        secret_key_path,
        b64_field="secret_key_b64",
        expected_len_attr="sk_bytes",
        label="secret key",
    )


def load_public_key(public_key_path: str | Path) -> tuple[bytes, str, str]:
    """Load ``(public_key_bytes, key_id, alg)`` from a public key file written by ``rotate_signing_epoch``."""
    return _load_key_file(
        public_key_path,
        b64_field="public_key_b64",
        expected_len_attr="pk_bytes",
        label="public key",
    )


def sign_pack_file(
    pack_path: str | Path,
    *,
    secret_key_path: str | Path,
    out_path: str | Path | None = None,
    key_id: str | None = None,
    alg: str | None = None,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    deterministic: bool = False,
    created_utc: str | None = None,
) -> dict[str, Any]:
    """Sign raw bytes of ``pack_path`` into a ``PackEnvelopeV2`` using ``secret_key_path``."""
    pack_file = Path(pack_path)
    raw_bytes = pack_file.read_bytes()
    secret_key, loaded_key_id, loaded_alg = load_secret_key(secret_key_path)

    resolved_key_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else loaded_key_id
    if key_id is not None and not resolved_key_id:
        raise ValueError("key_id must be a non-empty string")
    resolved_alg = alg if alg is not None else loaded_alg

    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=resolved_key_id,
        alg=resolved_alg,
        digest_alg=digest_alg,
        created_utc=created_utc,
        deterministic=deterministic,
    )
    envelope_dict = envelope.to_dict()

    envelope_path_str: str | None = None
    if out_path is not None:
        out_file = Path(out_path)
        _atomic_write_json(out_file, envelope_dict, secret=False)
        envelope_path_str = str(out_file)

    return {
        "ok": True,
        "pack_path": str(pack_file),
        "envelope_path": envelope_path_str,
        "key_id": envelope.key_id,
        "alg": envelope.alg,
        "digest_alg": envelope.digest_alg,
        "payload_digest": envelope.payload_digest,
        "envelope": envelope_dict,
    }


def _load_or_init_krl(path: Path) -> tuple[dict[str, Any], list[str], list[Any]]:
    if not path.exists():
        doc: dict[str, Any] = {
            "schema_version": KRL_SCHEMA_VERSION,
            "revoked_key_ids": [],
            "revoked_keys": [],
        }
        return doc, doc["revoked_key_ids"], doc["revoked_keys"]

    try:
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed KRL JSON: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ValueError("KRL file must contain a JSON object")  # noqa: TRY004

    schema_version = loaded.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise ValueError("KRL file is missing a non-empty string schema_version")

    has_ids = "revoked_key_ids" in loaded
    has_keys = "revoked_keys" in loaded
    if not has_ids and not has_keys:
        raise ValueError("KRL file must contain revoked_key_ids or revoked_keys")

    raw_ids = loaded.get("revoked_key_ids", [])
    if not isinstance(raw_ids, list) or any(not isinstance(x, str) or not x.strip() for x in raw_ids):
        raise ValueError("KRL revoked_key_ids must be a list of non-empty strings")

    raw_keys = loaded.get("revoked_keys", [])
    if not isinstance(raw_keys, list):
        raise ValueError("KRL revoked_keys must be a list")  # noqa: TRY004
    for entry in raw_keys:
        if isinstance(entry, str):
            if not entry.strip():
                raise ValueError("KRL revoked_keys contains an empty string")
        elif isinstance(entry, dict):
            kid = entry.get("key_id")
            if not isinstance(kid, str) or not kid.strip():
                raise ValueError("KRL revoked_keys entry is missing non-empty key_id")
        else:
            raise ValueError("KRL revoked_keys contains an invalid entry")  # noqa: TRY004

    doc = dict(loaded)
    revoked_ids = [x.strip() for x in raw_ids]
    revoked_keys = list(raw_keys)
    doc["revoked_key_ids"] = revoked_ids
    doc["revoked_keys"] = revoked_keys
    return doc, revoked_ids, revoked_keys


def append_krl_revocation(
    krl_path: str | Path,
    *,
    key_id: str,
    reason: str = "compromised",
    revoked_utc: str | None = None,
    epoch: int | None = None,
) -> dict[str, Any]:
    """Idempotently append ``key_id`` to a ``depot.krl.v1`` Key Revocation List file."""
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("key_id must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    if epoch is not None and (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0):
        raise ValueError("epoch must be a non-negative integer")

    normalized_key_id = key_id.strip()
    normalized_reason = reason.strip()
    ts = revoked_utc or _utc_now_iso()

    target = Path(krl_path)
    doc, revoked_ids, revoked_keys = _load_or_init_krl(target)

    existing_ids: set[str] = set(revoked_ids)
    for entry in revoked_keys:
        if isinstance(entry, str):
            existing_ids.add(entry.strip())
        elif isinstance(entry, dict):
            existing_ids.add(str(entry["key_id"]).strip())

    already_revoked = normalized_key_id in existing_ids
    if not already_revoked:
        revoked_ids.append(normalized_key_id)
        entry_obj: dict[str, Any] = {
            "key_id": normalized_key_id,
            "reason": normalized_reason,
            "revoked_utc": ts,
        }
        if epoch is not None:
            entry_obj["epoch"] = epoch
        revoked_keys.append(entry_obj)
        _atomic_write_json(target, doc, secret=False)

    return {
        "ok": True,
        "krl_path": str(target),
        "schema_version": str(doc["schema_version"]),
        "revoked_key_id": normalized_key_id,
        "already_revoked": already_revoked,
        "revoked_count": len(revoked_ids),
        "revoked_utc": ts,
    }


__all__ = [
    "GraceGateVerdict",
    "RotationGraceWindow",
    "append_krl_revocation",
    "build_rotation_grace_window",
    "derive_key_id",
    "evaluate_key_rotation_grace_gate",
    "load_public_key",
    "load_secret_key",
    "rotate_signing_epoch",
    "sign_pack_file",
]
