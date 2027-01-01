"""Fail-closed Key Revocation List (KRL) and ``depot.lock.v1`` lockfile verifier.

Pure Python 3.11+ stdlib module with zero network calls and constant-time
digest / key-id comparisons via ``hmac.compare_digest``.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.registry.pack_rollback_manager import (
    RollbackSnapshot,
    capture_rollback_snapshot,
    verify_rollback_snapshot,
)

LOCKFILE_SCHEMA_VERSION = "depot.lock.v1"
KRL_SCHEMA_VERSION = "depot.krl.v1"

# Explicit error codes
KRL_MALFORMED = "KRL_MALFORMED"
KRL_KEY_ID_INVALID = "KRL_KEY_ID_INVALID"
KEY_REVOKED = "KEY_REVOKED"
LOCKFILE_MALFORMED = "LOCKFILE_MALFORMED"
LOCKFILE_SCHEMA_VERSION_INVALID = "LOCKFILE_SCHEMA_VERSION_INVALID"
LOCKFILE_ENTRY_MISSING = "LOCKFILE_ENTRY_MISSING"
LOCKFILE_ENTRY_MALFORMED = "LOCKFILE_ENTRY_MALFORMED"
LOCKFILE_DIGEST_MISSING = "LOCKFILE_DIGEST_MISSING"
LOCKFILE_DIGEST_INVALID = "LOCKFILE_DIGEST_INVALID"
LOCKFILE_DIGEST_MISMATCH = "LOCKFILE_DIGEST_MISMATCH"

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_DIGEST_HEX_LENGTHS: dict[str, int] = {
    "sha256": 64,
    "sha384": 96,
}


@dataclass(frozen=True)
class KrlLockfileVerificationResult:
    """Immutable result of a KRL and/or lockfile verification check."""

    valid: bool
    error_code: str | None = None
    reason: str = ""
    pack_id: str | None = None
    key_id: str | None = None
    verified_digests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a plain dictionary."""
        return {
            "valid": self.valid,
            "error_code": self.error_code,
            "reason": self.reason,
            "pack_id": self.pack_id,
            "key_id": self.key_id,
            "verified_digests": list(self.verified_digests),
        }


def _normalize_hex_digest(value: Any, algo: str) -> str | None:
    """Return lowercased hex digest if valid for *algo*, otherwise ``None``."""
    expected_len = _DIGEST_HEX_LENGTHS[algo]
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if len(stripped) != expected_len:
        return None
    if not all(ch in _HEX_DIGITS for ch in stripped):
        return None
    return stripped.lower()


def _extract_revoked_ids(krl: Mapping[str, Any]) -> tuple[str, ...] | None:
    """Extract revoked key IDs from ``revoked_key_ids`` or ``revoked_keys``.

    Returns ``None`` if neither field is present or if any entry is malformed.
    """
    has_ids = "revoked_key_ids" in krl
    has_keys = "revoked_keys" in krl
    if not has_ids and not has_keys:
        return None

    collected: list[str] = []
    if has_ids:
        raw_ids = krl["revoked_key_ids"]
        if not isinstance(raw_ids, (list, tuple, set, frozenset)):
            return None
        for item in raw_ids:
            if not isinstance(item, str) or not item.strip():
                return None
            collected.append(item.strip())

    if has_keys:
        raw_keys = krl["revoked_keys"]
        if not isinstance(raw_keys, (list, tuple, set, frozenset)):
            return None
        for item in raw_keys:
            if isinstance(item, str):
                if not item.strip():
                    return None
                collected.append(item.strip())
            elif isinstance(item, Mapping):
                kid = item.get("key_id")
                if not isinstance(kid, str) or not kid.strip():
                    return None
                collected.append(kid.strip())
            else:
                return None

    return tuple(collected)


def verify_krl(
    krl: Mapping[str, Any],
    key_id: str | None,
) -> KrlLockfileVerificationResult:
    """Verify *key_id* is not revoked by *krl*, failing closed on malformed inputs."""
    if not isinstance(krl, Mapping):
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=KRL_MALFORMED,
            reason="KRL must be a mapping",
            key_id=key_id if isinstance(key_id, str) else None,
        )

    schema_version = krl.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=KRL_MALFORMED,
            reason="KRL is missing a non-empty string schema_version",
            key_id=key_id if isinstance(key_id, str) else None,
        )

    revoked_ids = _extract_revoked_ids(krl)
    if revoked_ids is None:
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=KRL_MALFORMED,
            reason="KRL must contain valid revoked_key_ids or revoked_keys",
            key_id=key_id if isinstance(key_id, str) else None,
        )

    if not isinstance(key_id, str) or not key_id.strip():
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=KRL_KEY_ID_INVALID,
            reason="key_id must be a non-empty string",
            key_id=None,
        )

    normalized_key_id = key_id.strip()
    for revoked_id in revoked_ids:
        if hmac.compare_digest(normalized_key_id, revoked_id):
            return KrlLockfileVerificationResult(
                valid=False,
                error_code=KEY_REVOKED,
                reason=f"Key ID {normalized_key_id!r} is revoked",
                key_id=normalized_key_id,
            )

    return KrlLockfileVerificationResult(
        valid=True,
        error_code=None,
        reason="Key ID is not revoked",
        key_id=normalized_key_id,
    )


def verify_lockfile_entry(
    lockfile: Mapping[str, Any],
    pack_id: str,
    *,
    expected_sha256: str | None = None,
    expected_sha384: str | None = None,
    payload_bytes: bytes | None = None,
) -> KrlLockfileVerificationResult:
    """Verify *pack_id* entry and cryptographic digests in a ``depot.lock.v1`` lockfile."""
    norm_pack_id = pack_id.strip() if isinstance(pack_id, str) else None
    if not isinstance(lockfile, Mapping):
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_MALFORMED,
            reason="Lockfile must be a mapping",
            pack_id=norm_pack_id,
        )

    if lockfile.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_SCHEMA_VERSION_INVALID,
            reason=f"Lockfile schema_version must be {LOCKFILE_SCHEMA_VERSION!r}",
            pack_id=norm_pack_id,
        )

    entries_raw: Any = None
    if "entries" in lockfile:
        entries_raw = lockfile["entries"]
    elif "packs" in lockfile:
        entries_raw = lockfile["packs"]
    if not isinstance(entries_raw, Mapping):
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_MALFORMED,
            reason="Lockfile must contain an 'entries' or 'packs' mapping",
            pack_id=norm_pack_id,
        )

    if not norm_pack_id or norm_pack_id not in entries_raw:
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_ENTRY_MISSING,
            reason=f"Pack ID {norm_pack_id!r} not found in lockfile",
            pack_id=norm_pack_id,
        )

    entry = entries_raw[norm_pack_id]
    if not isinstance(entry, Mapping):
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_ENTRY_MALFORMED,
            reason=f"Lockfile entry for {norm_pack_id!r} must be a mapping",
            pack_id=norm_pack_id,
        )

    entry_digests: dict[str, str] = {}
    for algo in ("sha256", "sha384"):
        if algo in entry and entry[algo] is not None:
            normalized = _normalize_hex_digest(entry[algo], algo)
            if normalized is None:
                return KrlLockfileVerificationResult(
                    valid=False,
                    error_code=LOCKFILE_DIGEST_INVALID,
                    reason=f"Lockfile entry {algo} digest for {norm_pack_id!r} is invalid",
                    pack_id=norm_pack_id,
                )
            entry_digests[algo] = normalized

    if not entry_digests:
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_DIGEST_MISSING,
            reason=f"Lockfile entry for {norm_pack_id!r} has no sha256 or sha384 digest",
            pack_id=norm_pack_id,
        )

    expected_map: dict[str, str] = {}
    supplied_explicit = {"sha256": expected_sha256, "sha384": expected_sha384}
    for algo, raw_expected in supplied_explicit.items():
        if raw_expected is not None:
            normalized_exp = _normalize_hex_digest(raw_expected, algo)
            if normalized_exp is None:
                return KrlLockfileVerificationResult(
                    valid=False,
                    error_code=LOCKFILE_DIGEST_INVALID,
                    reason=f"Expected {algo} digest for {norm_pack_id!r} is invalid",
                    pack_id=norm_pack_id,
                )
            if algo not in entry_digests:
                return KrlLockfileVerificationResult(
                    valid=False,
                    error_code=LOCKFILE_DIGEST_MISSING,
                    reason=f"Lockfile entry for {norm_pack_id!r} is missing required {algo} digest",
                    pack_id=norm_pack_id,
                )
            expected_map[algo] = normalized_exp

    if payload_bytes is not None:
        if "sha256" in entry_digests and "sha256" not in expected_map:
            expected_map["sha256"] = hashlib.sha256(payload_bytes).hexdigest()
        if "sha384" in entry_digests and "sha384" not in expected_map:
            expected_map["sha384"] = hashlib.sha384(payload_bytes).hexdigest()

    verified: list[str] = []
    for algo, expected_digest in expected_map.items():
        actual_digest = entry_digests[algo]
        if not hmac.compare_digest(actual_digest, expected_digest):
            return KrlLockfileVerificationResult(
                valid=False,
                error_code=LOCKFILE_DIGEST_MISMATCH,
                reason=f"Lockfile {algo} digest mismatch for {norm_pack_id!r}",
                pack_id=norm_pack_id,
            )
        verified.append(algo)

    if not verified:
        return KrlLockfileVerificationResult(
            valid=False,
            error_code=LOCKFILE_DIGEST_MISMATCH,
            reason=f"No digests could be verified for {norm_pack_id!r}",
            pack_id=norm_pack_id,
        )

    return KrlLockfileVerificationResult(
        valid=True,
        error_code=None,
        reason="Lockfile entry and digests verified",
        pack_id=norm_pack_id,
        verified_digests=tuple(verified),
    )


def verify_krl_and_lockfile(
    *,
    pack_id: str,
    krl: Mapping[str, Any] | None = None,
    key_id: str | None = None,
    lockfile: Mapping[str, Any] | None = None,
    expected_sha256: str | None = None,
    expected_sha384: str | None = None,
    payload_bytes: bytes | None = None,
) -> KrlLockfileVerificationResult:
    """Run KRL and/or lockfile verification, failing closed on the first error."""
    resolved_key_id: str | None = None
    if krl is not None:
        krl_result = verify_krl(krl, key_id)
        if not krl_result.valid:
            return KrlLockfileVerificationResult(
                valid=False,
                error_code=krl_result.error_code,
                reason=krl_result.reason,
                pack_id=pack_id if isinstance(pack_id, str) else None,
                key_id=krl_result.key_id,
            )
        resolved_key_id = krl_result.key_id

    verified_digests: tuple[str, ...] = ()
    if lockfile is not None:
        lock_result = verify_lockfile_entry(
            lockfile,
            pack_id,
            expected_sha256=expected_sha256,
            expected_sha384=expected_sha384,
            payload_bytes=payload_bytes,
        )
        if not lock_result.valid:
            return KrlLockfileVerificationResult(
                valid=False,
                error_code=lock_result.error_code,
                reason=lock_result.reason,
                pack_id=lock_result.pack_id,
                key_id=resolved_key_id,
            )
        verified_digests = lock_result.verified_digests

    return KrlLockfileVerificationResult(
        valid=True,
        error_code=None,
        reason="KRL and lockfile checks passed",
        pack_id=pack_id if isinstance(pack_id, str) else None,
        key_id=resolved_key_id,
        verified_digests=verified_digests,
    )


def capture_verified_rollback_snapshot(
    lockfile: Mapping[str, Any] | Path | str,
    *,
    krl: Mapping[str, Any] | None = None,
    key_id: str | None = None,
    snapshot_id: str | None = None,
    created_at: str | None = None,
) -> tuple[KrlLockfileVerificationResult, RollbackSnapshot | None]:
    """Verify optional KRL and capture a SHA-384-sealed rollback snapshot."""
    resolved_key_id: str | None = None
    if krl is not None:
        krl_result = verify_krl(krl, key_id)
        if not krl_result.valid:
            return (krl_result, None)
        resolved_key_id = krl_result.key_id

    try:
        snapshot = capture_rollback_snapshot(
            lockfile,
            snapshot_id=snapshot_id,
            created_at=created_at,
        )
    except (ValueError, TypeError, OSError) as exc:
        return (
            KrlLockfileVerificationResult(
                valid=False,
                error_code=LOCKFILE_MALFORMED,
                reason=str(exc),
                key_id=resolved_key_id,
            ),
            None,
        )

    return (
        KrlLockfileVerificationResult(
            valid=True,
            error_code=None,
            reason="Verified and captured rollback snapshot",
            key_id=resolved_key_id,
            verified_digests=("sha384",),
        ),
        snapshot,
    )


def verify_rollback_snapshot_integrity(
    snapshot: RollbackSnapshot | Mapping[str, Any] | Path | str,
    *,
    blob_store: Path | str | Mapping[str, bytes | Path] | None = None,
    krl: Mapping[str, Any] | None = None,
    key_id: str | None = None,
) -> KrlLockfileVerificationResult:
    """Verify optional KRL and rollback snapshot cryptographic integrity."""
    resolved_key_id: str | None = None
    if krl is not None:
        krl_result = verify_krl(krl, key_id)
        if not krl_result.valid:
            return krl_result
        resolved_key_id = krl_result.key_id

    ok, err_code, reason, _verified_ids = verify_rollback_snapshot(
        snapshot,
        blob_store=blob_store,
    )
    return KrlLockfileVerificationResult(
        valid=ok,
        error_code=err_code,
        reason=reason,
        key_id=resolved_key_id,
        verified_digests=("sha384",) if ok else (),
    )
