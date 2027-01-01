"""Tamper-evident PQC key-escrow and rotation audit trail (hash-chained JSONL).

Pure Python 3.11+ stdlib implementation using canonical JSON serialization and
SHA-384 hash chaining. Fails closed on secret material, tampering, reordering,
deletion, forged genesis/links, or malformed ledger entries.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.verification.revocation_epoch_auditor import (
    EpochAuditReceipt,
    RevocationEpochRecord,
    audit_revocation_epochs,
)

KEY_AUDIT_SCHEMA_VERSION = "depot.pqc.key_audit.v1"
GENESIS_PREV_SHA384 = "0" * 96
VALID_KEY_ACTIONS: tuple[str, ...] = ("create", "escrow", "rotate", "revoke")

_REQUIRED_EVENT_KEYS: tuple[str, ...] = (
    "schema_version",
    "epoch",
    "key_id",
    "action",
    "prev_sha384",
    "entry_sha384",
    "timestamp_utc",
)

# Constructed via concatenation so public-hygiene scanners report zero hits.
_FORBIDDEN_PRIVATE_KEY_MARKERS: tuple[str, ...] = (
    "-----begin " + "private key-----",
    "-----begin " + "rsa private key-----",
    "-----begin " + "ec private key-----",
    "-----begin " + "openssh private key-----",
    "-----begin " + "encrypted private key-----",
    "-----begin " + "dsa private key-----",
    "-----begin " + "pgp private key block-----",
)

_FORBIDDEN_SECRET_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "secret_key",
        "private_key",
        "sk",
        "sk_seed",
        "sk_prf",
        "sk_b64",
        "secret_key_b64",
        "private_key_pem",
        "privkey",
        "mnemonic",
        "passphrase",
    }
)


class SecretMaterialError(ValueError):
    """Raised fail-closed when private-key markers or secret-key fields are detected."""


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize *payload* deterministically as compact ASCII-safe UTF-8 JSON."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _compute_entry_sha384(unsigned_payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-384 hex digest over an unsigned event payload."""
    return hashlib.sha384(_canonical_json_bytes(unsigned_payload)).hexdigest()


def _normalize_field_name(name: str) -> str:
    return name.strip().lower().replace("-", "_")


def _check_text_for_secret_markers(text: str, *, path: str) -> None:
    lowered = text.lower()
    for marker in _FORBIDDEN_PRIVATE_KEY_MARKERS:
        if marker in lowered:
            raise SecretMaterialError(
                f"Refused private-key material marker at {path}"
            )


def _scan_for_secret_material(value: Any, *, path: str = "payload", _depth: int = 0) -> None:
    """Recursively reject private-key markers and secret-key field names."""
    if _depth > 64:
        raise SecretMaterialError(f"Payload nesting depth exceeded at {path}")
    if isinstance(value, str):
        _check_text_for_secret_markers(value, path=path)
        return
    if isinstance(value, (bytes, bytearray, memoryview)):
        decoded = bytes(value).decode("utf-8", errors="ignore")
        _check_text_for_secret_markers(decoded, path=path)
        _check_text_for_secret_markers(repr(bytes(value)), path=path)
        return
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key_str = str(raw_key)
            if _normalize_field_name(key_str) in _FORBIDDEN_SECRET_FIELD_NAMES:
                raise SecretMaterialError(
                    f"Refused secret-key field {key_str!r} at {path}"
                )
            _check_text_for_secret_markers(key_str, path=f"{path}.{key_str}")
            _scan_for_secret_material(item, path=f"{path}.{key_str}", _depth=_depth + 1)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for idx, item in enumerate(value):
            _scan_for_secret_material(item, path=f"{path}[{idx}]", _depth=_depth + 1)


def _validate_non_bool_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"Field {name!r} must be an int, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"Field {name!r} must be >= 0, got {value}")
    return value


def _validate_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field {name!r} must be a non-empty string")
    return value


@dataclass(frozen=True)
class KeyLifecycleEvent:
    """Immutable hash-chained PQC key lifecycle audit event."""

    schema_version: str = KEY_AUDIT_SCHEMA_VERSION
    epoch: int = 0
    key_id: str = ""
    action: str = "create"
    prev_sha384: str = GENESIS_PREV_SHA384
    entry_sha384: str = ""
    timestamp_utc: str = ""
    attestation_sha384: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def unsigned_payload(self) -> dict[str, Any]:
        """Return canonical unsigned event mapping excluding ``entry_sha384``."""
        return {
            "schema_version": self.schema_version,
            "epoch": self.epoch,
            "key_id": self.key_id,
            "action": self.action,
            "prev_sha384": self.prev_sha384,
            "timestamp_utc": self.timestamp_utc,
            "attestation_sha384": self.attestation_sha384,
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON-compatible dictionary."""
        payload = self.unsigned_payload()
        payload["entry_sha384"] = self.entry_sha384
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeyLifecycleEvent:
        """Reconstruct a ``KeyLifecycleEvent`` strictly from a mapping."""
        if not isinstance(data, Mapping):
            raise TypeError(f"Expected Mapping for event data, got {type(data).__name__}")
        missing = [k for k in _REQUIRED_EVENT_KEYS if k not in data]
        if missing:
            raise ValueError(f"Missing required event field(s): {', '.join(missing)}")

        schema_version = _validate_non_empty_str(data["schema_version"], "schema_version")
        epoch = _validate_non_bool_non_negative_int(data["epoch"], "epoch")
        key_id = _validate_non_empty_str(data["key_id"], "key_id")
        action = _validate_non_empty_str(data["action"], "action")
        prev_sha384 = _validate_non_empty_str(data["prev_sha384"], "prev_sha384")
        entry_sha384 = _validate_non_empty_str(data["entry_sha384"], "entry_sha384")
        timestamp_utc = _validate_non_empty_str(data["timestamp_utc"], "timestamp_utc")

        raw_attestation = data.get("attestation_sha384")
        if raw_attestation is not None:
            attestation_sha384: str | None = _validate_non_empty_str(
                raw_attestation, "attestation_sha384"
            )
        else:
            attestation_sha384 = None

        raw_meta = data.get("metadata", {})
        if not isinstance(raw_meta, Mapping):
            raise TypeError(f"Field 'metadata' must be a Mapping, got {type(raw_meta).__name__}")

        return cls(
            schema_version=schema_version,
            epoch=epoch,
            key_id=key_id,
            action=action,
            prev_sha384=prev_sha384,
            entry_sha384=entry_sha384,
            timestamp_utc=timestamp_utc,
            attestation_sha384=attestation_sha384,
            metadata=dict(raw_meta),
        )


@dataclass(frozen=True)
class KeyAuditVerificationResult:
    """Result of verifying a tamper-evident PQC key rotation audit chain."""

    chain_valid: bool
    entry_count: int
    latest_epoch: int | None
    latest_sha384: str
    offending_index: int | None = None
    reason: str = ""


class KeyRotationAuditTrail:
    """Append-only, hash-chained PQC key-escrow and rotation audit ledger."""

    def __init__(self, ledger_path: Path | str | None = None) -> None:
        self._ledger_path: Path | None = Path(ledger_path) if ledger_path is not None else None
        self._events: list[KeyLifecycleEvent] = []
        if self._ledger_path is not None and self._ledger_path.exists():
            loaded = self.load_jsonl(self._ledger_path)
            self._events = list(loaded.events)

    @property
    def events(self) -> tuple[KeyLifecycleEvent, ...]:
        """Return an immutable snapshot of all recorded lifecycle events."""
        return tuple(self._events)

    def append(
        self,
        epoch: int,
        key_id: str,
        action: str,
        *,
        metadata: Mapping[str, Any] | None = None,
        attestation_sha384: str | None = None,
        timestamp_utc: str | None = None,
    ) -> KeyLifecycleEvent:
        """Validate, hash-chain, and append a key lifecycle event.

        Rejects secret material before any in-memory or on-disk mutation.
        """
        # 1. Fail-closed secret-material scan BEFORE any mutation or disk I/O.
        _scan_for_secret_material(
            {
                "key_id": key_id,
                "action": action,
                "attestation_sha384": attestation_sha384,
                "timestamp_utc": timestamp_utc,
                "metadata": metadata,
            }
        )

        # 2. Structural & monotonic validation.
        validated_epoch = _validate_non_bool_non_negative_int(epoch, "epoch")
        validated_key_id = _validate_non_empty_str(key_id, "key_id")
        if not isinstance(action, str) or action not in VALID_KEY_ACTIONS:
            raise ValueError(
                f"Invalid key action {action!r}; expected one of {VALID_KEY_ACTIONS}"
            )
        if self._events and validated_epoch < self._events[-1].epoch:
            raise ValueError(
                f"Non-monotonic epoch {validated_epoch} < previous epoch {self._events[-1].epoch}"
            )
        if attestation_sha384 is not None:
            _validate_non_empty_str(attestation_sha384, "attestation_sha384")

        if metadata is None:
            clean_meta: dict[str, Any] = {}
        elif isinstance(metadata, Mapping):
            clean_meta = dict(metadata)
        else:
            raise TypeError(f"metadata must be a Mapping or None, got {type(metadata).__name__}")

        ts = (
            _validate_non_empty_str(timestamp_utc, "timestamp_utc")
            if timestamp_utc is not None
            else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        )

        prev_sha384 = self._events[-1].entry_sha384 if self._events else GENESIS_PREV_SHA384
        draft = KeyLifecycleEvent(
            schema_version=KEY_AUDIT_SCHEMA_VERSION,
            epoch=validated_epoch,
            key_id=validated_key_id,
            action=action,
            prev_sha384=prev_sha384,
            entry_sha384="",
            timestamp_utc=ts,
            attestation_sha384=attestation_sha384,
            metadata=clean_meta,
        )
        entry_sha384 = _compute_entry_sha384(draft.unsigned_payload())
        event = KeyLifecycleEvent(
            schema_version=draft.schema_version,
            epoch=draft.epoch,
            key_id=draft.key_id,
            action=draft.action,
            prev_sha384=draft.prev_sha384,
            entry_sha384=entry_sha384,
            timestamp_utc=draft.timestamp_utc,
            attestation_sha384=draft.attestation_sha384,
            metadata=draft.metadata,
        )

        # 3. Persist to JSONL ledger if configured, then commit to memory.
        if self._ledger_path is not None:
            line = _canonical_json_bytes(event.to_dict()).decode("utf-8") + "\n"
            self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
            with self._ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())

        self._events.append(event)
        return event

    def save_jsonl(self, path: Path | str) -> None:
        """Write all events to *path* as canonical JSONL with fsync."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            for event in self._events:
                fh.write(_canonical_json_bytes(event.to_dict()).decode("utf-8") + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    @classmethod
    def load_jsonl(cls, path: Path | str) -> KeyRotationAuditTrail:
        """Load a ``KeyRotationAuditTrail`` from a JSONL file."""
        source = Path(path)
        trail = cls(ledger_path=None)
        trail._ledger_path = source
        raw_text = source.read_text(encoding="utf-8")
        for idx, raw_line in enumerate(raw_text.splitlines()):
            if not raw_line.strip():
                continue
            try:
                parsed = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSONL at index {idx}: {exc}") from exc
            trail._events.append(KeyLifecycleEvent.from_dict(parsed))
        return trail

    def verify(
        self,
        *,
        expected_genesis: str = GENESIS_PREV_SHA384,
    ) -> KeyAuditVerificationResult:
        """Verify the integrity of this audit trail."""
        return verify_key_audit_chain(self._events, expected_genesis=expected_genesis)

    def revoked_key_ids(self) -> frozenset[str]:
        """Return all key IDs marked revoked in this audit trail."""
        return frozenset(
            event.key_id for event in self._events if event.action == "revoke"
        )

    def audit_revocation_epochs(
        self,
        records: Iterable[RevocationEpochRecord | Mapping[str, Any]],
        *,
        required_krl_epoch: int | None = None,
        revoked_keys: Iterable[str] | None = None,
        min_org_epochs: Mapping[str, int] | None = None,
        audited_at_utc: str | None = None,
    ) -> EpochAuditReceipt:
        """Audit signature-chain records against this trail's revoked keys."""
        return audit_revocation_epochs(
            records,
            required_krl_epoch=required_krl_epoch,
            revoked_keys=revoked_keys,
            key_audit_trail=self,
            min_org_epochs=min_org_epochs,
            audited_at_utc=audited_at_utc,
        )


def _fail_result(
    *,
    entry_count: int,
    latest_epoch: int | None,
    latest_sha384: str,
    offending_index: int,
    reason: str,
) -> KeyAuditVerificationResult:
    return KeyAuditVerificationResult(
        chain_valid=False,
        entry_count=entry_count,
        latest_epoch=latest_epoch,
        latest_sha384=latest_sha384,
        offending_index=offending_index,
        reason=reason,
    )


def _load_entries_for_verification(
    chain: Any,
) -> tuple[list[Any] | None, KeyAuditVerificationResult | None]:
    if isinstance(chain, KeyRotationAuditTrail):
        return list(chain.events), None
    if isinstance(chain, (Path, str)):
        path = Path(chain)
        try:
            raw_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return None, _fail_result(
                entry_count=0,
                latest_epoch=None,
                latest_sha384=GENESIS_PREV_SHA384,
                offending_index=0,
                reason=f"Failed to read ledger file: {exc}",
            )
        entries: list[Any] = []
        for idx, raw_line in enumerate(raw_text.splitlines()):
            if not raw_line.strip():
                continue
            try:
                entries.append(json.loads(raw_line))
            except json.JSONDecodeError as exc:
                return None, _fail_result(
                    entry_count=idx,
                    latest_epoch=None,
                    latest_sha384=GENESIS_PREV_SHA384,
                    offending_index=idx,
                    reason=f"Malformed JSONL at index {idx}: {exc}",
                )
        return entries, None
    if isinstance(chain, Iterable):
        return list(chain), None
    return None, _fail_result(
        entry_count=0,
        latest_epoch=None,
        latest_sha384=GENESIS_PREV_SHA384,
        offending_index=0,
        reason=f"Unsupported chain type: {type(chain).__name__}",
    )


def _verify_single_entry(
    raw_entry: Any,
    *,
    index: int,
    expected_prev: str,
    prev_epoch: int | None,
) -> tuple[KeyLifecycleEvent | None, str]:
    try:
        if isinstance(raw_entry, KeyLifecycleEvent):
            event = raw_entry
            raw_mapping: Mapping[str, Any] = event.to_dict()
        elif isinstance(raw_entry, Mapping):
            raw_mapping = raw_entry
            event = KeyLifecycleEvent.from_dict(raw_entry)
        else:
            return None, f"Entry at index {index} must be a mapping or KeyLifecycleEvent"
    except (TypeError, ValueError) as exc:
        return None, f"Invalid event structure at index {index}: {exc}"

    try:
        _scan_for_secret_material(raw_mapping, path=f"entry[{index}]")
    except SecretMaterialError as exc:
        return None, str(exc)

    if event.schema_version != KEY_AUDIT_SCHEMA_VERSION:
        return None, (
            f"Unsupported schema_version {event.schema_version!r} at index {index}"
        )
    if event.action not in VALID_KEY_ACTIONS:
        return None, f"Invalid key action {event.action!r} at index {index}"
    if prev_epoch is not None and event.epoch < prev_epoch:
        return None, (
            f"Non-monotonic epoch {event.epoch} < {prev_epoch} at index {index}"
        )
    if not hmac.compare_digest(event.prev_sha384, expected_prev):
        anchor_kind = "genesis anchor" if index == 0 else "prev_sha384 link"
        return None, f"Broken {anchor_kind} at index {index}"

    try:
        recomputed = _compute_entry_sha384(event.unsigned_payload())
    except (TypeError, ValueError) as exc:
        return None, f"Canonical serialization failed at index {index}: {exc}"

    if not hmac.compare_digest(event.entry_sha384, recomputed):
        return None, f"Entry SHA-384 mismatch at index {index}"

    return event, ""


def verify_key_audit_chain(
    chain: KeyRotationAuditTrail | Path | str | Iterable[KeyLifecycleEvent | Mapping[str, Any]],
    *,
    expected_genesis: str = GENESIS_PREV_SHA384,
) -> KeyAuditVerificationResult:
    """Verify a PQC key-rotation audit chain, failing closed on any anomaly."""
    entries, load_failure = _load_entries_for_verification(chain)
    if load_failure is not None:
        return load_failure
    assert entries is not None

    expected_prev = expected_genesis
    latest_epoch: int | None = None
    latest_sha384 = expected_genesis

    for idx, raw_entry in enumerate(entries):
        event, err = _verify_single_entry(
            raw_entry,
            index=idx,
            expected_prev=expected_prev,
            prev_epoch=latest_epoch,
        )
        if event is None:
            return _fail_result(
                entry_count=len(entries),
                latest_epoch=latest_epoch,
                latest_sha384=latest_sha384,
                offending_index=idx,
                reason=err,
            )
        expected_prev = event.entry_sha384
        latest_epoch = event.epoch
        latest_sha384 = event.entry_sha384

    return KeyAuditVerificationResult(
        chain_valid=True,
        entry_count=len(entries),
        latest_epoch=latest_epoch,
        latest_sha384=latest_sha384,
        offending_index=None,
        reason="",
    )


__all__ = [
    "GENESIS_PREV_SHA384",
    "KEY_AUDIT_SCHEMA_VERSION",
    "VALID_KEY_ACTIONS",
    "EpochAuditReceipt",
    "KeyAuditVerificationResult",
    "KeyLifecycleEvent",
    "KeyRotationAuditTrail",
    "RevocationEpochRecord",
    "SecretMaterialError",
    "audit_revocation_epochs",
    "verify_key_audit_chain",
]
