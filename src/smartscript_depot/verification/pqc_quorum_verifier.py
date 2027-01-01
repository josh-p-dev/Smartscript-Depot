"""Pure-stdlib PQC M-of-N multi-key quorum threshold verifier.

Verifies that at least ``threshold_m`` distinct, trusted, non-revoked post-quantum
signers (FIPS 205 SLH-DSA ``PackEnvelopeV2``) have validly signed a pack payload.
Fails closed on invalid thresholds, duplicate signer submissions, malformed KRLs,
revoked keys, unknown signers, or forged/invalid signatures.
"""

from __future__ import annotations

import hmac
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from smartscript_depot.security.key_rotation_ceremony import (
    CeremonyVerificationReceipt,
    KeyRotationCeremony,
    verify_key_rotation_ceremony,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_MALFORMED,
    verify_krl,
)
from smartscript_depot.verification.pqc_envelope import (
    PackEnvelopeV2,
    verify_pack_envelope,
)

ERROR_INVALID_THRESHOLD = "invalid_threshold"
ERROR_DUPLICATE_SIGNER_REJECTED = "duplicate_signer_rejected"
ERROR_KRL_MALFORMED = "krl_malformed"
ERROR_QUORUM_NOT_MET = "quorum_not_met"
ERROR_UNKNOWN_SIGNER = "unknown_signer"
ERROR_KEY_REVOKED = "key_revoked"
ERROR_INVALID_SIGNATURE = "invalid_signature"
ERROR_MALFORMED_ENVELOPE = "malformed_envelope"


@dataclass(frozen=True)
class PqcQuorumReport:
    """Structured fail-closed report for M-of-N PQC quorum verification."""

    ok: bool
    error_code: str | None
    reason: str
    threshold_m: int
    trusted_count_n: int
    submitted_count: int
    valid_distinct_signers: tuple[str, ...] = ()
    rejected_signers: tuple[dict[str, str], ...] = ()
    revoked_signers: tuple[str, ...] = ()
    duplicate_signers: tuple[str, ...] = ()
    unknown_signers: tuple[str, ...] = ()
    invalid_signers: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize quorum verification report to a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "error_code": self.error_code,
            "reason": self.reason,
            "threshold_m": self.threshold_m,
            "trusted_count_n": self.trusted_count_n,
            "submitted_count": self.submitted_count,
            "valid_distinct_signers": list(self.valid_distinct_signers),
            "rejected_signers": [dict(item) for item in self.rejected_signers],
            "revoked_signers": list(self.revoked_signers),
            "duplicate_signers": list(self.duplicate_signers),
            "unknown_signers": list(self.unknown_signers),
            "invalid_signers": list(self.invalid_signers),
        }


def _normalize_trusted_keys(trusted_public_keys: Any) -> dict[str, bytes] | None:
    """Validate and normalize ``trusted_public_keys`` into a non-empty ``dict[str, bytes]``."""
    if not isinstance(trusted_public_keys, Mapping) or len(trusted_public_keys) == 0:
        return None
    normalized: dict[str, bytes] = {}
    for raw_id, raw_key in trusted_public_keys.items():
        if not isinstance(raw_id, str) or not raw_id.strip():
            return None
        if not isinstance(raw_key, bytes) or len(raw_key) == 0:
            return None
        kid = raw_id.strip()
        if kid in normalized:
            return None
        normalized[kid] = raw_key
    return normalized


def _lookup_trusted_key(trusted: Mapping[str, bytes], key_id: str) -> bytes | None:
    """Look up *key_id* in *trusted* using constant-time key-id comparison."""
    for candidate_id, pub_key in trusted.items():
        if hmac.compare_digest(key_id, candidate_id):
            return pub_key
    return None


def _contains_key_id(collection: list[str], key_id: str) -> bool:
    """Return True if *key_id* matches any entry in *collection* (constant-time)."""
    return any(hmac.compare_digest(key_id, existing) for existing in collection)


def _coerce_envelope(raw_env: PackEnvelopeV2 | Mapping[str, Any]) -> PackEnvelopeV2 | None:
    """Coerce a raw envelope object or mapping into ``PackEnvelopeV2``."""
    if isinstance(raw_env, PackEnvelopeV2):
        return raw_env
    if isinstance(raw_env, Mapping):
        return PackEnvelopeV2.from_dict(raw_env)
    return None


def _extract_envelopes(envelopes: Any) -> list[PackEnvelopeV2 | Mapping[str, Any]] | None:
    """Materialize an iterable of envelopes, rejecting strings/bytes/mappings."""
    if isinstance(envelopes, (str, bytes, Mapping)) or not isinstance(envelopes, Iterable):
        return None
    return list(envelopes)


@dataclass
class _QuorumAccumulator:
    """Mutable per-run accumulator for evaluating submitted quorum envelopes."""

    seen_signers: list[str]
    valid_distinct_signers: list[str]
    rejected_signers: list[dict[str, str]]
    revoked_signers: list[str]
    duplicate_signers: list[str]
    unknown_signers: list[str]
    invalid_signers: list[str]

    @classmethod
    def empty(cls) -> _QuorumAccumulator:
        return cls([], [], [], [], [], [], [])

    def record_rejection(self, key_id: str, error_code: str, reason: str) -> None:
        self.rejected_signers.append(
            {"key_id": key_id, "error_code": error_code, "reason": reason}
        )

    def build_report(
        self,
        *,
        ok: bool,
        error_code: str | None,
        reason: str,
        threshold_m: int,
        trusted_count_n: int,
        submitted_count: int,
    ) -> PqcQuorumReport:
        return PqcQuorumReport(
            ok=ok,
            error_code=error_code,
            reason=reason,
            threshold_m=threshold_m,
            trusted_count_n=trusted_count_n,
            submitted_count=submitted_count,
            valid_distinct_signers=tuple(self.valid_distinct_signers),
            rejected_signers=tuple(self.rejected_signers),
            revoked_signers=tuple(self.revoked_signers),
            duplicate_signers=tuple(self.duplicate_signers),
            unknown_signers=tuple(self.unknown_signers),
            invalid_signers=tuple(self.invalid_signers),
        )


def _process_single_envelope(
    raw_env: PackEnvelopeV2 | Mapping[str, Any],
    *,
    payload: Mapping[str, Any] | bytes | str,
    trusted: Mapping[str, bytes],
    krl: Mapping[str, Any] | None,
    pqc_strict: bool,
    acc: _QuorumAccumulator,
) -> str | None:
    """Process one envelope into *acc*; return fatal error reason on malformed KRL."""
    env = _coerce_envelope(raw_env)
    if env is None or not isinstance(env.key_id, str) or not env.key_id.strip():
        acc.invalid_signers.append("")
        acc.record_rejection("", ERROR_MALFORMED_ENVELOPE, "Envelope is malformed or missing key_id")
        return None

    key_id = env.key_id.strip()
    if _contains_key_id(acc.seen_signers, key_id):
        if not _contains_key_id(acc.duplicate_signers, key_id):
            acc.duplicate_signers.append(key_id)
        acc.record_rejection(
            key_id,
            ERROR_DUPLICATE_SIGNER_REJECTED,
            f"Duplicate submission for signer {key_id!r}",
        )
        return None
    acc.seen_signers.append(key_id)

    if krl is not None:
        krl_res = verify_krl(krl, key_id)
        if not krl_res.valid:
            if krl_res.error_code == KRL_MALFORMED:
                return krl_res.reason
            if krl_res.error_code == KEY_REVOKED:
                acc.revoked_signers.append(key_id)
                acc.record_rejection(key_id, ERROR_KEY_REVOKED, krl_res.reason)
                return None
            acc.invalid_signers.append(key_id)
            acc.record_rejection(key_id, ERROR_INVALID_SIGNATURE, krl_res.reason)
            return None

    pub_key = _lookup_trusted_key(trusted, key_id)
    if pub_key is None:
        acc.unknown_signers.append(key_id)
        acc.record_rejection(
            key_id,
            ERROR_UNKNOWN_SIGNER,
            f"Signer {key_id!r} is not in trusted_public_keys",
        )
        return None

    verify_res = verify_pack_envelope(
        payload,
        env,
        public_key=pub_key,
        pqc_strict=pqc_strict,
    )
    if not verify_res.ok:
        acc.invalid_signers.append(key_id)
        acc.record_rejection(
            key_id,
            ERROR_INVALID_SIGNATURE,
            verify_res.error or "Signature verification failed",
        )
        return None

    acc.valid_distinct_signers.append(key_id)
    return None


def verify_pqc_quorum(
    payload: Mapping[str, Any] | bytes | str,
    envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]],
    trusted_public_keys: Mapping[str, bytes],
    threshold_m: int,
    *,
    krl: Mapping[str, Any] | None = None,
    pqc_strict: bool = True,
) -> PqcQuorumReport:
    """Verify an M-of-N PQC signature quorum against *payload*, failing closed."""
    trusted = _normalize_trusted_keys(trusted_public_keys)
    trusted_n = len(trusted) if trusted is not None else 0
    envelope_list = _extract_envelopes(envelopes)
    submitted_count = len(envelope_list) if envelope_list is not None else 0

    valid_threshold_type = isinstance(threshold_m, int) and not isinstance(threshold_m, bool)
    safe_threshold = threshold_m if valid_threshold_type else 0
    if not valid_threshold_type or trusted is None or threshold_m < 1 or threshold_m > trusted_n:
        return PqcQuorumReport(
            ok=False,
            error_code=ERROR_INVALID_THRESHOLD,
            reason=(
                f"Invalid quorum threshold {threshold_m!r} for trusted key set of size {trusted_n}"
            ),
            threshold_m=safe_threshold,
            trusted_count_n=trusted_n,
            submitted_count=submitted_count,
        )

    if krl is not None:
        krl_probe = verify_krl(krl, "__quorum_krl_probe__")
        if not krl_probe.valid and krl_probe.error_code == KRL_MALFORMED:
            return PqcQuorumReport(
                ok=False,
                error_code=ERROR_KRL_MALFORMED,
                reason=krl_probe.reason,
                threshold_m=threshold_m,
                trusted_count_n=trusted_n,
                submitted_count=submitted_count,
            )

    if envelope_list is None:
        return PqcQuorumReport(
            ok=False,
            error_code=ERROR_QUORUM_NOT_MET,
            reason="envelopes must be an iterable of PackEnvelopeV2 or mapping objects",
            threshold_m=threshold_m,
            trusted_count_n=trusted_n,
            submitted_count=0,
        )

    acc = _QuorumAccumulator.empty()
    for raw_env in envelope_list:
        fatal_krl_reason = _process_single_envelope(
            raw_env,
            payload=payload,
            trusted=trusted,
            krl=krl,
            pqc_strict=pqc_strict,
            acc=acc,
        )
        if fatal_krl_reason is not None:
            return acc.build_report(
                ok=False,
                error_code=ERROR_KRL_MALFORMED,
                reason=fatal_krl_reason,
                threshold_m=threshold_m,
                trusted_count_n=trusted_n,
                submitted_count=submitted_count,
            )

    if acc.duplicate_signers:
        return acc.build_report(
            ok=False,
            error_code=ERROR_DUPLICATE_SIGNER_REJECTED,
            reason=(
                f"Duplicate signer submission(s) rejected: {', '.join(acc.duplicate_signers)}"
            ),
            threshold_m=threshold_m,
            trusted_count_n=trusted_n,
            submitted_count=submitted_count,
        )

    if len(acc.valid_distinct_signers) < threshold_m:
        return acc.build_report(
            ok=False,
            error_code=ERROR_QUORUM_NOT_MET,
            reason=(
                f"Quorum not met: {len(acc.valid_distinct_signers)} valid distinct signer(s), "
                f"required {threshold_m} of {trusted_n}"
            ),
            threshold_m=threshold_m,
            trusted_count_n=trusted_n,
            submitted_count=submitted_count,
        )

    return acc.build_report(
        ok=True,
        error_code=None,
        reason=(
            f"Quorum met: {len(acc.valid_distinct_signers)} of {trusted_n} valid distinct "
            f"PQC signer(s) (threshold {threshold_m})"
        ),
        threshold_m=threshold_m,
        trusted_count_n=trusted_n,
        submitted_count=submitted_count,
    )


__all__ = [
    "ERROR_DUPLICATE_SIGNER_REJECTED",
    "ERROR_INVALID_SIGNATURE",
    "ERROR_INVALID_THRESHOLD",
    "ERROR_KEY_REVOKED",
    "ERROR_KRL_MALFORMED",
    "ERROR_MALFORMED_ENVELOPE",
    "ERROR_QUORUM_NOT_MET",
    "ERROR_UNKNOWN_SIGNER",
    "CeremonyVerificationReceipt",
    "KeyRotationCeremony",
    "PqcQuorumReport",
    "verify_key_rotation_ceremony",
    "verify_pqc_quorum",
]
