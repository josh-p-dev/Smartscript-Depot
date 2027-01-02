"""Atomic disk persistence and integrity verification for revocation transparency log checkpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.security._transparency_log_cells.models import (
    CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
    CheckpointIntegrityError,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    _require_sha384_hex,
)


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def save_checkpoint_to_disk(
    checkpoint: TransparencyLogCheckpoint,
    path: str | Path,
) -> Path:
    """Atomically persist a transparency log checkpoint with a SHA-384 integrity envelope."""
    if not isinstance(checkpoint, TransparencyLogCheckpoint):
        msg = "checkpoint must be a TransparencyLogCheckpoint"
        raise CheckpointIntegrityError(msg)

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    cp_dict = checkpoint.to_dict()
    integrity_sha384 = hashlib.sha384(_canonical_json_bytes(cp_dict)).hexdigest()
    envelope = {
        "schema_version": CHECKPOINT_ENVELOPE_SCHEMA_VERSION,
        "checkpoint": cp_dict,
        "integrity_sha384": integrity_sha384,
    }
    envelope_bytes = _canonical_json_bytes(envelope)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".checkpoint.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(envelope_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Failed to atomically persist checkpoint to {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc
    return target


def load_checkpoint_from_disk(path: str | Path) -> TransparencyLogCheckpoint:
    """Load and SHA-384 verify a persisted transparency log checkpoint, failing closed."""
    target = Path(path)
    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        msg = f"Failed to read checkpoint file {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc

    try:
        envelope = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed JSON in checkpoint file {target}: {exc}"
        raise CheckpointIntegrityError(msg) from exc

    if not isinstance(envelope, Mapping):
        msg = "Checkpoint envelope must be a JSON object"
        raise CheckpointIntegrityError(msg)
    if envelope.get("schema_version") != CHECKPOINT_ENVELOPE_SCHEMA_VERSION:
        msg = "Checkpoint envelope schema_version mismatch"
        raise CheckpointIntegrityError(msg)

    cp_dict = envelope.get("checkpoint")
    if not isinstance(cp_dict, Mapping):
        msg = "Checkpoint envelope missing valid 'checkpoint' object"
        raise CheckpointIntegrityError(msg)

    recorded_digest = _require_sha384_hex(
        envelope.get("integrity_sha384"),
        "integrity_sha384",
        CheckpointIntegrityError,
    )
    computed_digest = hashlib.sha384(_canonical_json_bytes(cp_dict)).hexdigest()
    if not hmac.compare_digest(computed_digest, recorded_digest):
        msg = (
            "Checkpoint SHA-384 integrity mismatch: "
            f"expected {recorded_digest}, got {computed_digest}"
        )
        raise CheckpointIntegrityError(msg)

    try:
        return TransparencyLogCheckpoint.from_dict(cp_dict)
    except TransparencyLogError as exc:
        msg = f"Invalid checkpoint payload: {exc}"
        raise CheckpointIntegrityError(msg) from exc
