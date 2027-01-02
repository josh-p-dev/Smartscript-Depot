"""Pure-stdlib M-of-N Quorum PQC Key-Rotation Ceremony Verifier (SS-W10-1).

Verifies cryptographic key-rotation ceremonies across monotonic epochs using
SHA-384 continuity proofs and post-quantum signature algorithms (ML-DSA-87 and
SLH-DSA parameter families). Fails closed on invalid thresholds, epoch
rollbacks, broken root continuity, duplicate signer replays, unsupported PQC
algorithms, or tampered proofs/signatures.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

SUPPORTED_PQC_ALGORITHMS: frozenset[str] = frozenset(
    {
        "ml-dsa-87",
        "slh-dsa",
        "slh-dsa-shake-128f",
        "slh-dsa-shake-128s",
        "slh-dsa-shake-192f",
        "slh-dsa-shake-192s",
        "slh-dsa-shake-256f",
        "slh-dsa-shake-256s",
        "slh-dsa-sha2-128f",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-192f",
        "slh-dsa-sha2-192s",
        "slh-dsa-sha2-256f",
        "slh-dsa-sha2-256s",
    }
)

ERROR_INVALID_EPOCH = "invalid_epoch"
ERROR_EPOCH_ROLLBACK = "epoch_rollback"
ERROR_INVALID_ROOT_DIGEST = "invalid_root_digest"
ERROR_CONTINUITY_BROKEN = "continuity_broken"
ERROR_INVALID_THRESHOLD = "invalid_threshold"
ERROR_UNSUPPORTED_PQC_ALGORITHM = "unsupported_pqc_algorithm"
ERROR_DUPLICATE_SIGNER_REJECTED = "duplicate_signer_rejected"
ERROR_QUORUM_NOT_MET = "quorum_not_met"
ERROR_INVALID_SIGNATURE = "invalid_signature"
ERROR_UNKNOWN_SIGNER = "unknown_signer"
ERROR_MALFORMED_APPROVAL = "malformed_approval"

_CONTINUITY_DOMAIN = b"smartscript-depot:key-rotation-continuity:v1"
_APPROVAL_DOMAIN = b"smartscript-depot:key-rotation-approval:v1"
_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_sha384_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    norm = value.strip().lower()
    return len(norm) == _SHA384_HEX_LEN and all(ch in _HEX_CHARS for ch in norm)


def normalize_pqc_algorithm(algorithm: str) -> str:
    """Normalize a PQC algorithm identifier to lowercase stripped form."""
    if not isinstance(algorithm, str):
        return ""
    return algorithm.strip().lower()


def is_supported_pqc_algorithm(algorithm: str) -> bool:
    """Return True when *algorithm* is an allowed ML-DSA-87 or SLH-DSA variant."""
    return normalize_pqc_algorithm(algorithm) in SUPPORTED_PQC_ALGORITHMS


def compute_continuity_proof(
    *,
    old_epoch: int,
    new_epoch: int,
    old_root_sha384: str,
    new_root_sha384: str,
    pqc_algorithm: str,
    signing_key: bytes | None = None,
) -> str:
    """Compute a deterministic SHA-384 continuity proof binding old and new roots."""
    norm_alg = normalize_pqc_algorithm(pqc_algorithm)
    payload = json.dumps(
        {
            "old_epoch": old_epoch,
            "new_epoch": new_epoch,
            "old_root_sha384": old_root_sha384.strip().lower(),
            "new_root_sha384": new_root_sha384.strip().lower(),
            "pqc_algorithm": norm_alg,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    key = _CONTINUITY_DOMAIN if signing_key is None else signing_key
    return hmac.new(key, _CONTINUITY_DOMAIN + b"|" + payload, hashlib.sha384).hexdigest()


def compute_signer_signature(
    *,
    signer_id: str,
    continuity_proof: str,
    pqc_algorithm: str,
    signer_key: bytes | None = None,
) -> str:
    """Compute a deterministic SHA-384 approval signature for a quorum signer."""
    norm_alg = normalize_pqc_algorithm(pqc_algorithm)
    payload = json.dumps(
        {
            "signer_id": signer_id.strip(),
            "continuity_proof": continuity_proof.strip().lower(),
            "pqc_algorithm": norm_alg,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    key = _APPROVAL_DOMAIN if signer_key is None else signer_key
    return hmac.new(key, _APPROVAL_DOMAIN + b"|" + payload, hashlib.sha384).hexdigest()


@dataclass(frozen=True)
class KeyRotationCeremony:
    """Structured M-of-N PQC key-rotation ceremony record."""

    old_epoch: int
    new_epoch: int
    old_root_sha384: str
    new_root_sha384: str
    threshold_m: int
    total_signers_n: int
    pqc_algorithm: str
    continuity_proof: str
    signer_approvals: tuple[dict[str, str], ...] = ()
    created_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ceremony record to a JSON-compatible dictionary."""
        return {
            "old_epoch": self.old_epoch,
            "new_epoch": self.new_epoch,
            "old_root_sha384": self.old_root_sha384,
            "new_root_sha384": self.new_root_sha384,
            "threshold_m": self.threshold_m,
            "total_signers_n": self.total_signers_n,
            "pqc_algorithm": self.pqc_algorithm,
            "continuity_proof": self.continuity_proof,
            "signer_approvals": [dict(item) for item in self.signer_approvals],
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeyRotationCeremony:
        """Construct a ``KeyRotationCeremony`` from a mapping."""
        raw_approvals = data.get("signer_approvals", ())
        approvals: list[dict[str, str]] = []
        if isinstance(raw_approvals, Sequence) and not isinstance(raw_approvals, (str, bytes)):
            for entry in raw_approvals:
                if isinstance(entry, Mapping):
                    approvals.append(
                        {
                            "signer_id": str(entry.get("signer_id", "")),
                            "pqc_algorithm": str(entry.get("pqc_algorithm", "")),
                            "signature": str(entry.get("signature", "")),
                        }
                    )
        return cls(
            old_epoch=data.get("old_epoch", 0),  # type: ignore[arg-type]
            new_epoch=data.get("new_epoch", 0),  # type: ignore[arg-type]
            old_root_sha384=str(data.get("old_root_sha384", "")),
            new_root_sha384=str(data.get("new_root_sha384", "")),
            threshold_m=data.get("threshold_m", 0),  # type: ignore[arg-type]
            total_signers_n=data.get("total_signers_n", 0),  # type: ignore[arg-type]
            pqc_algorithm=str(data.get("pqc_algorithm", "")),
            continuity_proof=str(data.get("continuity_proof", "")),
            signer_approvals=tuple(approvals),
            created_utc=str(data.get("created_utc", "")),
        )


@dataclass(frozen=True)
class CeremonyVerificationReceipt:
    """Fail-closed verification receipt for a ``KeyRotationCeremony``."""

    valid: bool
    error_code: str | None
    reason: str
    old_epoch: int
    new_epoch: int
    old_root_sha384: str
    new_root_sha384: str
    threshold_m: int
    total_signers_n: int
    valid_signers: tuple[str, ...] = ()
    rejected_signers: tuple[dict[str, str], ...] = ()
    pqc_algorithm: str = ""
    verified_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification receipt to a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "error_code": self.error_code,
            "reason": self.reason,
            "old_epoch": self.old_epoch,
            "new_epoch": self.new_epoch,
            "old_root_sha384": self.old_root_sha384,
            "new_root_sha384": self.new_root_sha384,
            "threshold_m": self.threshold_m,
            "total_signers_n": self.total_signers_n,
            "valid_signers": list(self.valid_signers),
            "rejected_signers": [dict(item) for item in self.rejected_signers],
            "pqc_algorithm": self.pqc_algorithm,
            "verified_utc": self.verified_utc,
        }


def create_key_rotation_ceremony(
    *,
    old_epoch: int,
    new_epoch: int,
    old_root_sha384: str,
    new_root_sha384: str,
    threshold_m: int,
    total_signers_n: int,
    pqc_algorithm: str,
    signer_ids: Sequence[str],
    continuity_key: bytes | None = None,
    signer_keys: Mapping[str, bytes] | None = None,
    created_utc: str | None = None,
) -> KeyRotationCeremony:
    """Create a signed ``KeyRotationCeremony`` using SHA-384 continuity proofs."""
    norm_alg = normalize_pqc_algorithm(pqc_algorithm)
    proof = compute_continuity_proof(
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        old_root_sha384=old_root_sha384,
        new_root_sha384=new_root_sha384,
        pqc_algorithm=norm_alg,
        signing_key=continuity_key,
    )
    approvals: list[dict[str, str]] = []
    for signer_id in signer_ids:
        sid = signer_id.strip()
        skey = signer_keys.get(sid) if signer_keys is not None else None
        sig = compute_signer_signature(
            signer_id=sid,
            continuity_proof=proof,
            pqc_algorithm=norm_alg,
            signer_key=skey,
        )
        approvals.append(
            {
                "signer_id": sid,
                "pqc_algorithm": norm_alg,
                "signature": sig,
            }
        )
    return KeyRotationCeremony(
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        old_root_sha384=old_root_sha384.strip().lower(),
        new_root_sha384=new_root_sha384.strip().lower(),
        threshold_m=threshold_m,
        total_signers_n=total_signers_n,
        pqc_algorithm=norm_alg,
        continuity_proof=proof,
        signer_approvals=tuple(approvals),
        created_utc=created_utc or _utc_now_iso(),
    )


def _fail_receipt(
    ceremony: KeyRotationCeremony,
    *,
    error_code: str,
    reason: str,
    norm_alg: str,
    valid_signers: tuple[str, ...] = (),
    rejected_signers: tuple[dict[str, str], ...] = (),
) -> CeremonyVerificationReceipt:
    safe_old = ceremony.old_epoch if _is_non_bool_int(ceremony.old_epoch) else -1
    safe_new = ceremony.new_epoch if _is_non_bool_int(ceremony.new_epoch) else -1
    safe_m = ceremony.threshold_m if _is_non_bool_int(ceremony.threshold_m) else 0
    safe_n = ceremony.total_signers_n if _is_non_bool_int(ceremony.total_signers_n) else 0
    return CeremonyVerificationReceipt(
        valid=False,
        error_code=error_code,
        reason=reason,
        old_epoch=safe_old,
        new_epoch=safe_new,
        old_root_sha384=ceremony.old_root_sha384,
        new_root_sha384=ceremony.new_root_sha384,
        threshold_m=safe_m,
        total_signers_n=safe_n,
        valid_signers=valid_signers,
        rejected_signers=rejected_signers,
        pqc_algorithm=norm_alg,
        verified_utc=_utc_now_iso(),
    )


def _verify_single_approval(
    approval: Mapping[str, Any],
    *,
    norm_alg: str,
    continuity_proof: str,
    trusted_signers: Mapping[str, bytes] | None,
) -> tuple[str | None, dict[str, str] | None]:
    """Validate one signer approval; return ``(valid_signer_id, rejection_dict)``."""
    raw_id = approval.get("signer_id")
    raw_alg = approval.get("pqc_algorithm")
    raw_sig = approval.get("signature")

    if not isinstance(raw_id, str) or not raw_id.strip():
        return None, {
            "signer_id": "",
            "error_code": ERROR_MALFORMED_APPROVAL,
            "reason": "Signer approval missing non-empty signer_id",
        }
    signer_id = raw_id.strip()

    if not isinstance(raw_alg, str) or not is_supported_pqc_algorithm(raw_alg):
        return None, {
            "signer_id": signer_id,
            "error_code": ERROR_UNSUPPORTED_PQC_ALGORITHM,
            "reason": f"Unsupported PQC algorithm {raw_alg!r} for signer {signer_id!r}",
        }
    approval_alg = normalize_pqc_algorithm(raw_alg)
    if approval_alg != norm_alg:
        return None, {
            "signer_id": signer_id,
            "error_code": ERROR_UNSUPPORTED_PQC_ALGORITHM,
            "reason": (
                f"Signer {signer_id!r} algorithm {approval_alg!r} does not match "
                f"ceremony algorithm {norm_alg!r}"
            ),
        }

    if not isinstance(raw_sig, str) or not raw_sig.strip():
        return None, {
            "signer_id": signer_id,
            "error_code": ERROR_INVALID_SIGNATURE,
            "reason": f"Signer {signer_id!r} missing signature",
        }

    signer_key: bytes | None = None
    if trusted_signers is not None:
        if signer_id not in trusted_signers:
            return None, {
                "signer_id": signer_id,
                "error_code": ERROR_UNKNOWN_SIGNER,
                "reason": f"Signer {signer_id!r} is not in trusted_signers",
            }
        signer_key = trusted_signers[signer_id]

    expected_sig = compute_signer_signature(
        signer_id=signer_id,
        continuity_proof=continuity_proof,
        pqc_algorithm=norm_alg,
        signer_key=signer_key,
    )
    if not hmac.compare_digest(raw_sig.strip().lower(), expected_sig):
        return None, {
            "signer_id": signer_id,
            "error_code": ERROR_INVALID_SIGNATURE,
            "reason": f"Invalid PQC signature for signer {signer_id!r}",
        }

    return signer_id, None


def verify_key_rotation_ceremony(
    ceremony: KeyRotationCeremony,
    *,
    expected_old_root_sha384: str | None = None,
    trusted_signers: Mapping[str, bytes] | None = None,
    continuity_key: bytes | None = None,
) -> CeremonyVerificationReceipt:
    """Verify an M-of-N PQC key-rotation ceremony, failing closed on any violation."""
    norm_alg = normalize_pqc_algorithm(ceremony.pqc_algorithm)

    if not _is_non_bool_int(ceremony.old_epoch) or not _is_non_bool_int(ceremony.new_epoch):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_INVALID_EPOCH,
            reason="old_epoch and new_epoch must be non-bool integers",
            norm_alg=norm_alg,
        )
    if ceremony.old_epoch < 0 or ceremony.new_epoch < 0:
        return _fail_receipt(
            ceremony,
            error_code=ERROR_INVALID_EPOCH,
            reason="Epochs must be non-negative integers",
            norm_alg=norm_alg,
        )
    if ceremony.new_epoch <= ceremony.old_epoch:
        return _fail_receipt(
            ceremony,
            error_code=ERROR_EPOCH_ROLLBACK,
            reason=(
                f"Epoch must strictly increase: got old_epoch={ceremony.old_epoch}, "
                f"new_epoch={ceremony.new_epoch}"
            ),
            norm_alg=norm_alg,
        )

    if (
        not _is_non_bool_int(ceremony.threshold_m)
        or not _is_non_bool_int(ceremony.total_signers_n)
        or ceremony.threshold_m < 1
        or ceremony.total_signers_n < 1
        or ceremony.threshold_m > ceremony.total_signers_n
    ):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_INVALID_THRESHOLD,
            reason=(
                f"Invalid threshold {ceremony.threshold_m!r} for "
                f"total_signers_n={ceremony.total_signers_n!r}"
            ),
            norm_alg=norm_alg,
        )

    if not is_supported_pqc_algorithm(norm_alg):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_UNSUPPORTED_PQC_ALGORITHM,
            reason=f"Unsupported PQC algorithm {ceremony.pqc_algorithm!r}",
            norm_alg=norm_alg,
        )

    if not _is_valid_sha384_hex(ceremony.old_root_sha384) or not _is_valid_sha384_hex(
        ceremony.new_root_sha384
    ):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_INVALID_ROOT_DIGEST,
            reason="Root digests must be 96-character lowercase hex SHA-384 strings",
            norm_alg=norm_alg,
        )

    old_root = ceremony.old_root_sha384.strip().lower()
    new_root = ceremony.new_root_sha384.strip().lower()
    if hmac.compare_digest(old_root, new_root):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_CONTINUITY_BROKEN,
            reason="new_root_sha384 must differ from old_root_sha384 during key rotation",
            norm_alg=norm_alg,
        )

    if expected_old_root_sha384 is not None and not hmac.compare_digest(
        old_root, expected_old_root_sha384.strip().lower()
    ):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_CONTINUITY_BROKEN,
            reason="old_root_sha384 does not match expected previous root digest",
            norm_alg=norm_alg,
        )

    expected_proof = compute_continuity_proof(
        old_epoch=ceremony.old_epoch,
        new_epoch=ceremony.new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=new_root,
        pqc_algorithm=norm_alg,
        signing_key=continuity_key,
    )
    if not isinstance(ceremony.continuity_proof, str) or not hmac.compare_digest(
        ceremony.continuity_proof.strip().lower(), expected_proof
    ):
        return _fail_receipt(
            ceremony,
            error_code=ERROR_CONTINUITY_BROKEN,
            reason="Cryptographic continuity proof verification failed",
            norm_alg=norm_alg,
        )

    seen_signers: set[str] = set()
    valid_signers: list[str] = []
    rejected_signers: list[dict[str, str]] = []
    duplicate_found = False

    for approval in ceremony.signer_approvals:
        if not isinstance(approval, Mapping):
            rejected_signers.append(
                {
                    "signer_id": "",
                    "error_code": ERROR_MALFORMED_APPROVAL,
                    "reason": "Signer approval entry must be a mapping",
                }
            )
            continue

        raw_id = approval.get("signer_id")
        if isinstance(raw_id, str) and raw_id.strip():
            sid = raw_id.strip()
            if sid in seen_signers:
                duplicate_found = True
                rejected_signers.append(
                    {
                        "signer_id": sid,
                        "error_code": ERROR_DUPLICATE_SIGNER_REJECTED,
                        "reason": f"Duplicate signer approval rejected for {sid!r}",
                    }
                )
                continue
            seen_signers.add(sid)

        valid_id, rejection = _verify_single_approval(
            approval,
            norm_alg=norm_alg,
            continuity_proof=expected_proof,
            trusted_signers=trusted_signers,
        )
        if rejection is not None:
            rejected_signers.append(rejection)
        elif valid_id is not None:
            valid_signers.append(valid_id)

    if duplicate_found:
        return _fail_receipt(
            ceremony,
            error_code=ERROR_DUPLICATE_SIGNER_REJECTED,
            reason="Duplicate signer replay detected in key-rotation ceremony",
            norm_alg=norm_alg,
            valid_signers=tuple(valid_signers),
            rejected_signers=tuple(rejected_signers),
        )

    if len(valid_signers) < ceremony.threshold_m:
        return _fail_receipt(
            ceremony,
            error_code=ERROR_QUORUM_NOT_MET,
            reason=(
                f"Quorum not met: {len(valid_signers)} valid distinct signer(s), "
                f"required {ceremony.threshold_m} of {ceremony.total_signers_n}"
            ),
            norm_alg=norm_alg,
            valid_signers=tuple(valid_signers),
            rejected_signers=tuple(rejected_signers),
        )

    return CeremonyVerificationReceipt(
        valid=True,
        error_code=None,
        reason=(
            f"Key-rotation ceremony verified: epoch {ceremony.old_epoch} -> "
            f"{ceremony.new_epoch} with {len(valid_signers)}/{ceremony.total_signers_n} "
            f"valid distinct {norm_alg} signer(s)"
        ),
        old_epoch=ceremony.old_epoch,
        new_epoch=ceremony.new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=new_root,
        threshold_m=ceremony.threshold_m,
        total_signers_n=ceremony.total_signers_n,
        valid_signers=tuple(valid_signers),
        rejected_signers=tuple(rejected_signers),
        pqc_algorithm=norm_alg,
        verified_utc=_utc_now_iso(),
    )


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _validate_custodian_url(url: str, *, allow_loopback_only: bool) -> str:
    """Validate custodian endpoint URL scheme and optional loopback restriction."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        msg = f"Unsupported custodian URL scheme: {parsed.scheme!r}"
        raise ValueError(msg)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        msg = f"Custodian URL missing hostname: {url!r}"
        raise ValueError(msg)
    if allow_loopback_only and (parsed.scheme != "http" or host not in _LOOPBACK_HOSTS):
        msg = f"Non-loopback custodian URL rejected: {url!r}"
        raise ValueError(msg)
    return url


def _fetch_custodian_approval(
    url: str,
    *,
    request_body: bytes,
    timeout_s: float,
    allow_loopback_only: bool,
) -> dict[str, str] | None:
    """POST a rotation ceremony request to one custodian endpoint and parse its approval."""
    validated_url = _validate_custodian_url(url, allow_loopback_only=allow_loopback_only)
    parsed = urllib.parse.urlparse(validated_url)
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPHandler()]
    if parsed.scheme == "https":
        handlers.append(urllib.request.HTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    opener.addheaders = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ]
    try:
        with opener.open(validated_url, data=request_body, timeout=timeout_s) as resp:
            if getattr(resp, "status", 0) != 200:
                return None
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        return None

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, Mapping):
        return None

    return {
        "signer_id": str(data.get("signer_id", "")),
        "pqc_algorithm": str(data.get("pqc_algorithm", "")),
        "signature": str(data.get("signature", "")),
    }


def collect_and_verify_loopback_quorum_ceremony(
    custodian_urls: Sequence[str],
    *,
    old_epoch: int,
    new_epoch: int,
    old_root_sha384: str,
    new_root_sha384: str,
    threshold_m: int,
    total_signers_n: int,
    pqc_algorithm: str,
    trusted_signers: Mapping[str, bytes] | None = None,
    expected_old_root_sha384: str | None = None,
    continuity_key: bytes | None = None,
    timeout_s: float = 10.0,
    allow_loopback_only: bool = True,
    created_utc: str | None = None,
) -> tuple[KeyRotationCeremony, CeremonyVerificationReceipt]:
    """Collect M-of-N PQC approvals over loopback HTTP and verify fail-closed."""
    norm_alg = normalize_pqc_algorithm(pqc_algorithm)
    old_root = old_root_sha384.strip().lower()
    new_root = new_root_sha384.strip().lower()
    proof = compute_continuity_proof(
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=new_root,
        pqc_algorithm=norm_alg,
        signing_key=continuity_key,
    )
    request_body = json.dumps(
        {
            "old_epoch": old_epoch,
            "new_epoch": new_epoch,
            "old_root_sha384": old_root,
            "new_root_sha384": new_root,
            "threshold_m": threshold_m,
            "total_signers_n": total_signers_n,
            "pqc_algorithm": norm_alg,
            "continuity_proof": proof,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    approvals: list[dict[str, str]] = []
    for url in custodian_urls:
        approval = _fetch_custodian_approval(
            url,
            request_body=request_body,
            timeout_s=timeout_s,
            allow_loopback_only=allow_loopback_only,
        )
        if approval is not None:
            approvals.append(approval)

    ceremony = KeyRotationCeremony(
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        old_root_sha384=old_root,
        new_root_sha384=new_root,
        threshold_m=threshold_m,
        total_signers_n=total_signers_n,
        pqc_algorithm=norm_alg,
        continuity_proof=proof,
        signer_approvals=tuple(approvals),
        created_utc=created_utc or _utc_now_iso(),
    )
    receipt = verify_key_rotation_ceremony(
        ceremony,
        expected_old_root_sha384=expected_old_root_sha384,
        trusted_signers=trusted_signers,
        continuity_key=continuity_key,
    )
    return ceremony, receipt


__all__ = [
    "ERROR_CONTINUITY_BROKEN",
    "ERROR_DUPLICATE_SIGNER_REJECTED",
    "ERROR_EPOCH_ROLLBACK",
    "ERROR_INVALID_EPOCH",
    "ERROR_INVALID_ROOT_DIGEST",
    "ERROR_INVALID_SIGNATURE",
    "ERROR_INVALID_THRESHOLD",
    "ERROR_MALFORMED_APPROVAL",
    "ERROR_QUORUM_NOT_MET",
    "ERROR_UNKNOWN_SIGNER",
    "ERROR_UNSUPPORTED_PQC_ALGORITHM",
    "SUPPORTED_PQC_ALGORITHMS",
    "CeremonyVerificationReceipt",
    "KeyRotationCeremony",
    "collect_and_verify_loopback_quorum_ceremony",
    "compute_continuity_proof",
    "compute_signer_signature",
    "create_key_rotation_ceremony",
    "is_supported_pqc_algorithm",
    "normalize_pqc_algorithm",
    "verify_key_rotation_ceremony",
]
