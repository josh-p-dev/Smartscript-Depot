"""Federated trust bridge verification for cross-organization SmartScript packs.

Pure Python 3.11+ stdlib implementation providing fail-closed, SHA-384
cross-signature receipt verification across explicitly scoped organization
trust bridges.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "DEFAULT_ALLOWED_PQC_ALGORITHMS",
    "REQUIRED_DIGEST_ALGORITHM",
    "CrossSignatureReceipt",
    "TrustBridgePolicy",
    "TrustBridgeVerificationResult",
    "compute_cross_signature_digest",
    "sign_cross_signature_receipt",
    "verify_federated_trust_bridge",
]

DEFAULT_ALLOWED_PQC_ALGORITHMS: tuple[str, ...] = (
    "ML-DSA-87",
    "ML-DSA-65",
    "SLH-DSA-SHA2-256F",
    "SLH-DSA-SHAKE-256F",
    "SLH-DSA",
)

REQUIRED_DIGEST_ALGORITHM = "SHA-384"


def _coerce_str_tuple(raw: Iterable[str] | str | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    return tuple(item.strip() for item in raw if isinstance(item, str) and item.strip())


def _add_code(codes: list[str], code: str) -> None:
    if code not in codes:
        codes.append(code)


def _parse_utc_timestamp(raw: str) -> datetime | None:
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _namespace_matches(namespace: str, patterns: Iterable[str]) -> bool:
    ns = namespace.strip().lower()
    if not ns:
        return False
    for raw_pat in patterns:
        pat = raw_pat.strip().lower()
        if not pat:
            continue
        if ns == pat or ns.startswith(pat.rstrip("/") + "/") or fnmatch.fnmatchcase(ns, pat):
            return True
    return False


@dataclass(frozen=True)
class TrustBridgePolicy:
    """Declarative cross-organization trust bridge policy."""

    bridge_id: str
    local_org_id: str
    partner_org_id: str
    allowed_namespace_prefixes: tuple[str, ...] = ()
    max_hop_depth: int = 1
    expires_at_utc: str = ""
    allowed_pqc_algorithms: tuple[str, ...] = DEFAULT_ALLOWED_PQC_ALGORITHMS

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allowed_namespace_prefixes",
            _coerce_str_tuple(self.allowed_namespace_prefixes),
        )
        object.__setattr__(
            self,
            "allowed_pqc_algorithms",
            _coerce_str_tuple(self.allowed_pqc_algorithms),
        )

    @property
    def policy_digest_sha384(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return hashlib.sha384(canonical).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "bridge_id": self.bridge_id,
            "local_org_id": self.local_org_id,
            "partner_org_id": self.partner_org_id,
            "allowed_namespace_prefixes": list(self.allowed_namespace_prefixes),
            "max_hop_depth": self.max_hop_depth,
            "expires_at_utc": self.expires_at_utc,
            "allowed_pqc_algorithms": list(self.allowed_pqc_algorithms),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustBridgePolicy:
        raw_algs = data.get("allowed_pqc_algorithms")
        algs = (
            DEFAULT_ALLOWED_PQC_ALGORITHMS
            if raw_algs is None
            else _coerce_str_tuple(raw_algs)
        )
        return cls(
            bridge_id=str(data.get("bridge_id", "")),
            local_org_id=str(data.get("local_org_id", "")),
            partner_org_id=str(data.get("partner_org_id", "")),
            allowed_namespace_prefixes=_coerce_str_tuple(
                data.get("allowed_namespace_prefixes")
            ),
            max_hop_depth=int(data.get("max_hop_depth", 1)),
            expires_at_utc=str(data.get("expires_at_utc", "")),
            allowed_pqc_algorithms=algs,
        )


@dataclass(frozen=True)
class CrossSignatureReceipt:
    """Cross-organization signature attestation receipt for a pack."""

    bridge_id: str
    issuer_org_id: str
    target_org_id: str
    pack_id: str
    org_namespace: str
    pqc_algorithm: str
    digest_algorithm: str = REQUIRED_DIGEST_ALGORITHM
    payload_digest_sha384: str = ""
    cross_signature_digest_sha384: str = ""
    hop_depth: int = 1
    issued_at_utc: str = ""
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "bridge_id": self.bridge_id,
            "issuer_org_id": self.issuer_org_id,
            "target_org_id": self.target_org_id,
            "pack_id": self.pack_id,
            "org_namespace": self.org_namespace,
            "pqc_algorithm": self.pqc_algorithm,
            "digest_algorithm": self.digest_algorithm,
            "payload_digest_sha384": self.payload_digest_sha384,
            "cross_signature_digest_sha384": self.cross_signature_digest_sha384,
            "hop_depth": self.hop_depth,
            "issued_at_utc": self.issued_at_utc,
            "verified": self.verified,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CrossSignatureReceipt:
        return cls(
            bridge_id=str(data.get("bridge_id", "")),
            issuer_org_id=str(data.get("issuer_org_id", "")),
            target_org_id=str(data.get("target_org_id", "")),
            pack_id=str(data.get("pack_id", "")),
            org_namespace=str(data.get("org_namespace", "")),
            pqc_algorithm=str(data.get("pqc_algorithm", "")),
            digest_algorithm=str(data.get("digest_algorithm", REQUIRED_DIGEST_ALGORITHM)),
            payload_digest_sha384=str(data.get("payload_digest_sha384", "")),
            cross_signature_digest_sha384=str(data.get("cross_signature_digest_sha384", "")),
            hop_depth=int(data.get("hop_depth", 1)),
            issued_at_utc=str(data.get("issued_at_utc", "")),
            verified=bool(data.get("verified", True)),
        )


@dataclass(frozen=True)
class TrustBridgeVerificationResult:
    """Deterministic verification outcome for a federated trust bridge receipt."""

    trusted: bool
    decision: str
    denial_codes: tuple[str, ...]
    bridge_id: str
    evaluated_at_utc: str
    policy_digest_sha384: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "trusted": self.trusted,
            "decision": self.decision,
            "denial_codes": list(self.denial_codes),
            "bridge_id": self.bridge_id,
            "evaluated_at_utc": self.evaluated_at_utc,
            "policy_digest_sha384": self.policy_digest_sha384,
        }


def compute_cross_signature_digest(
    receipt: CrossSignatureReceipt,
    policy: TrustBridgePolicy,
) -> str:
    """Compute canonical SHA-384 digest binding a receipt to a trust bridge policy."""
    payload = {
        "bridge_id": receipt.bridge_id,
        "issuer_org_id": receipt.issuer_org_id,
        "target_org_id": receipt.target_org_id,
        "pack_id": receipt.pack_id,
        "org_namespace": receipt.org_namespace,
        "pqc_algorithm": receipt.pqc_algorithm,
        "digest_algorithm": receipt.digest_algorithm,
        "payload_digest_sha384": receipt.payload_digest_sha384,
        "hop_depth": receipt.hop_depth,
        "issued_at_utc": receipt.issued_at_utc,
        "policy_digest_sha384": policy.policy_digest_sha384,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def sign_cross_signature_receipt(
    receipt: CrossSignatureReceipt,
    policy: TrustBridgePolicy,
) -> CrossSignatureReceipt:
    """Return a copy of the receipt stamped with its canonical cross-signature digest."""
    digest = compute_cross_signature_digest(receipt, policy)
    return replace(receipt, cross_signature_digest_sha384=digest)


def verify_federated_trust_bridge(
    receipt: CrossSignatureReceipt,
    policy: TrustBridgePolicy,
    *,
    now_utc: datetime | None = None,
) -> TrustBridgeVerificationResult:
    """Verify a cross-signature receipt against a federated trust bridge policy."""
    denial_codes: list[str] = []
    now = datetime.now(UTC) if now_utc is None else now_utc
    if now.tzinfo is None or now.utcoffset() is None:
        now = now.replace(tzinfo=UTC)
    else:
        now = now.astimezone(UTC)

    policy_invalid = (
        not policy.bridge_id.strip()
        or not policy.local_org_id.strip()
        or not policy.partner_org_id.strip()
        or not any(p.strip() for p in policy.allowed_namespace_prefixes)
        or policy.max_hop_depth < 1
        or not any(a.strip() for a in policy.allowed_pqc_algorithms)
    )
    if policy_invalid:
        _add_code(denial_codes, "BRIDGE_POLICY_INVALID")

    if receipt.bridge_id.strip() != policy.bridge_id.strip():
        _add_code(denial_codes, "BRIDGE_ID_MISMATCH")

    if (
        receipt.issuer_org_id.strip().lower() != policy.partner_org_id.strip().lower()
        or receipt.target_org_id.strip().lower() != policy.local_org_id.strip().lower()
    ):
        _add_code(denial_codes, "BRIDGE_ORG_MISMATCH")

    if not _namespace_matches(receipt.org_namespace, policy.allowed_namespace_prefixes):
        _add_code(denial_codes, "BRIDGE_NAMESPACE_OUT_OF_SCOPE")

    if receipt.hop_depth <= 0 or receipt.hop_depth > policy.max_hop_depth:
        _add_code(denial_codes, "BRIDGE_TRANSITIVE_HOP_DENIED")

    expires_at = _parse_utc_timestamp(policy.expires_at_utc)
    issued_at = _parse_utc_timestamp(receipt.issued_at_utc)
    if expires_at is None or issued_at is None:
        _add_code(denial_codes, "BRIDGE_TIMESTAMP_INVALID")
    elif now >= expires_at:
        _add_code(denial_codes, "BRIDGE_EXPIRED")

    if receipt.digest_algorithm.strip().upper() != REQUIRED_DIGEST_ALGORITHM:
        _add_code(denial_codes, "BRIDGE_DIGEST_ALGORITHM_UNAPPROVED")

    allowed_algs = {a.strip().upper() for a in policy.allowed_pqc_algorithms if a.strip()}
    if receipt.pqc_algorithm.strip().upper() not in allowed_algs:
        _add_code(denial_codes, "BRIDGE_PQC_ALGORITHM_UNAPPROVED")

    cross_sig = receipt.cross_signature_digest_sha384.strip()
    if not receipt.verified or not receipt.payload_digest_sha384.strip() or not cross_sig:
        _add_code(denial_codes, "BRIDGE_SIGNATURE_UNVERIFIED")

    if cross_sig:
        expected_digest = compute_cross_signature_digest(receipt, policy).lower()
        if not hmac.compare_digest(cross_sig.lower(), expected_digest):
            _add_code(denial_codes, "BRIDGE_SIGNATURE_TAMPERED")

    trusted = len(denial_codes) == 0
    return TrustBridgeVerificationResult(
        trusted=trusted,
        decision="ALLOW" if trusted else "DENY",
        denial_codes=tuple(denial_codes),
        bridge_id=policy.bridge_id,
        evaluated_at_utc=now.isoformat(),
        policy_digest_sha384=policy.policy_digest_sha384,
    )
