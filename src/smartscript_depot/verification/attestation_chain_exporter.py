"""Cross-org post-quantum attestation chain verifier and transparency audit exporter.

Pure Python 3.11+ stdlib implementation enforcing fail-closed PQC-first algorithm
verification, canonical SHA-384 chain linkage, cycle/replay detection, and
deterministic canonical JSON transparency audit export.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS

ATTESTATION_CHAIN_SCHEMA_VERSION = "depot.pqc.attestation_chain.v1"
GENESIS_PARENT_DIGEST_SHA384 = "0" * 96
APPROVED_DIGEST_ALGS: frozenset[str] = frozenset({"sha384", "sha512"})
APPROVED_SIGNATURE_ALGS: frozenset[str] = frozenset(SUPPORTED_SLH_DSA_PARAMS) | frozenset(
    {
        "slh-dsa-shake-192f",
        "slh-dsa-shake-128f",
        "slh-dsa-sha2-192f",
        "slh-dsa-sha2-128f",
        "slh-dsa-shake-256s",
        "slh-dsa-shake-192s",
        "slh-dsa-shake-128s",
        "slh-dsa-sha2-256s",
        "slh-dsa-sha2-192s",
        "slh-dsa-sha2-128s",
        "ml-dsa-87",
    }
)

_REQUIRED_LINK_FIELDS: tuple[str, ...] = (
    "link_id",
    "org_id",
    "parent_digest_sha384",
    "payload_digest_sha384",
    "link_digest_sha384",
    "signature_alg",
    "digest_alg",
    "signature_b64",
    "issued_at_utc",
)


def _canonical_json(payload: Any) -> str:
    """Serialize ``payload`` to deterministic compact ASCII JSON."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def compute_link_digest_sha384(link: AttestationLink | Mapping[str, Any]) -> str:
    """Compute the deterministic canonical SHA-384 hex digest for an attestation link."""
    data = link.to_dict() if isinstance(link, AttestationLink) else link
    canonical_fields = {
        "link_id": str(data.get("link_id", "")),
        "org_id": str(data.get("org_id", "")),
        "parent_digest_sha384": str(data.get("parent_digest_sha384", "")),
        "payload_digest_sha384": str(data.get("payload_digest_sha384", "")),
        "signature_alg": str(data.get("signature_alg", "")),
        "digest_alg": str(data.get("digest_alg", "")),
        "signature_b64": str(data.get("signature_b64", "")),
        "issued_at_utc": str(data.get("issued_at_utc", "")),
    }
    encoded = _canonical_json(canonical_fields).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


@dataclass(frozen=True)
class AttestationLink:
    """Single immutable hop in a cross-org PQC attestation chain."""

    link_id: str
    org_id: str
    parent_digest_sha384: str
    payload_digest_sha384: str
    link_digest_sha384: str
    signature_alg: str
    digest_alg: str
    signature_b64: str
    issued_at_utc: str

    def to_dict(self) -> dict[str, str]:
        """Serialize link fields to a JSON-compatible dictionary."""
        return {
            "link_id": self.link_id,
            "org_id": self.org_id,
            "parent_digest_sha384": self.parent_digest_sha384,
            "payload_digest_sha384": self.payload_digest_sha384,
            "link_digest_sha384": self.link_digest_sha384,
            "signature_alg": self.signature_alg,
            "digest_alg": self.digest_alg,
            "signature_b64": self.signature_b64,
            "issued_at_utc": self.issued_at_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AttestationLink:
        """Construct an ``AttestationLink`` from a mapping."""
        return cls(
            link_id=str(data.get("link_id", "")),
            org_id=str(data.get("org_id", "")),
            parent_digest_sha384=str(data.get("parent_digest_sha384", "")),
            payload_digest_sha384=str(data.get("payload_digest_sha384", "")),
            link_digest_sha384=str(data.get("link_digest_sha384", "")),
            signature_alg=str(data.get("signature_alg", "")),
            digest_alg=str(data.get("digest_alg", "")),
            signature_b64=str(data.get("signature_b64", "")),
            issued_at_utc=str(data.get("issued_at_utc", "")),
        )

    @classmethod
    def create(cls, data: Mapping[str, Any]) -> AttestationLink:
        """Construct an ``AttestationLink`` and compute its canonical ``link_digest_sha384``."""
        normalized = {
            "link_id": str(data.get("link_id", "")),
            "org_id": str(data.get("org_id", "")),
            "parent_digest_sha384": str(data.get("parent_digest_sha384", "")),
            "payload_digest_sha384": str(data.get("payload_digest_sha384", "")),
            "signature_alg": str(data.get("signature_alg", "")).strip().lower(),
            "digest_alg": str(data.get("digest_alg", "")).strip().lower(),
            "signature_b64": str(data.get("signature_b64", "")),
            "issued_at_utc": str(data.get("issued_at_utc", "")),
        }
        normalized["link_digest_sha384"] = compute_link_digest_sha384(normalized)
        return cls.from_dict(normalized)


@dataclass(frozen=True)
class AttestationChainVerificationResult:
    """Structured fail-closed verification result for an attestation chain."""

    verified: bool
    errors: tuple[str, ...]
    root_digest_sha384: str
    link_count: int
    orgs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a JSON-compatible dictionary."""
        return {
            "verified": self.verified,
            "errors": list(self.errors),
            "root_digest_sha384": self.root_digest_sha384,
            "link_count": self.link_count,
            "orgs": list(self.orgs),
        }


@dataclass(frozen=True)
class AttestationAuditExport:
    """Deterministic transparency audit bundle for a cross-org attestation chain."""

    schema_version: str
    verified: bool
    root_digest_sha384: str
    link_count: int
    orgs: tuple[str, ...]
    links: tuple[dict[str, str], ...]
    errors: tuple[str, ...]
    exported_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize audit export to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "verified": self.verified,
            "root_digest_sha384": self.root_digest_sha384,
            "link_count": self.link_count,
            "orgs": list(self.orgs),
            "links": [dict(item) for item in self.links],
            "errors": list(self.errors),
            "exported_at_utc": self.exported_at_utc,
        }

    def to_canonical_json(self) -> str:
        """Encode the audit export as deterministic compact ASCII JSON."""
        return _canonical_json(self.to_dict())


def _coerce_link(raw_link: AttestationLink | Mapping[str, Any]) -> AttestationLink | None:
    """Coerce a raw link entry into an ``AttestationLink`` or return ``None``."""
    if isinstance(raw_link, AttestationLink):
        return raw_link
    if isinstance(raw_link, Mapping):
        return AttestationLink.from_dict(raw_link)
    return None


def _validate_link_fields_and_algs(idx: int, link: AttestationLink) -> list[str]:
    """Validate required fields and PQC-first algorithm allowlists for a single link."""
    errors: list[str] = []
    as_dict = link.to_dict()
    for field_name in _REQUIRED_LINK_FIELDS:
        if not as_dict[field_name].strip():
            errors.append(f"link[{idx}]: missing or empty required field '{field_name}'")

    norm_sig_alg = link.signature_alg.strip().lower()
    if norm_sig_alg and norm_sig_alg not in APPROVED_SIGNATURE_ALGS:
        errors.append(
            f"link[{idx}]: rejected downgraded or unsupported signature_alg {link.signature_alg!r}"
        )

    norm_digest_alg = link.digest_alg.strip().lower()
    if norm_digest_alg and norm_digest_alg not in APPROVED_DIGEST_ALGS:
        errors.append(
            f"link[{idx}]: rejected downgraded or unsupported digest_alg {link.digest_alg!r}"
        )

    return errors


def _validate_link_continuity(
    idx: int,
    link: AttestationLink,
    *,
    expected_parent: str,
    seen_link_ids: set[str],
    seen_link_digests: set[str],
) -> list[str]:
    """Validate cycle freedom, parent linkage, and canonical link digest integrity."""
    errors: list[str] = []

    if link.link_id and link.link_id in seen_link_ids:
        errors.append(f"link[{idx}]: duplicate link_id {link.link_id!r} (cycle or replay detected)")

    if link.link_digest_sha384 and link.link_digest_sha384 in seen_link_digests:
        errors.append(f"link[{idx}]: duplicate link_digest_sha384 (cycle detected)")

    if (
        link.parent_digest_sha384
        and link.link_digest_sha384
        and hmac.compare_digest(link.parent_digest_sha384, link.link_digest_sha384)
    ):
        errors.append(f"link[{idx}]: self-referential parent_digest_sha384 (cycle detected)")

    if idx == 0:
        if not hmac.compare_digest(link.parent_digest_sha384, expected_parent):
            errors.append(f"link[{idx}]: genesis parent_digest_sha384 mismatch")
    else:
        if (
            link.parent_digest_sha384 in seen_link_digests
            and not hmac.compare_digest(link.parent_digest_sha384, expected_parent)
        ):
            errors.append(f"link[{idx}]: cyclic parent_digest_sha384 referencing earlier link")
        elif not hmac.compare_digest(link.parent_digest_sha384, expected_parent):
            errors.append(
                f"link[{idx}]: parent_digest_sha384 does not match link[{idx - 1}].link_digest_sha384"
            )

    expected_digest = compute_link_digest_sha384(link)
    if not hmac.compare_digest(link.link_digest_sha384, expected_digest):
        errors.append(f"link[{idx}]: link_digest_sha384 integrity mismatch")

    return errors


def _compute_chain_root_digest(links: Sequence[AttestationLink]) -> str:
    """Compute the deterministic SHA-384 root digest over the ordered chain."""
    payload = {
        "schema_version": ATTESTATION_CHAIN_SCHEMA_VERSION,
        "links": [link.to_dict() for link in links],
    }
    return hashlib.sha384(_canonical_json(payload).encode("utf-8")).hexdigest()


def verify_attestation_chain(
    links: Sequence[AttestationLink | Mapping[str, Any]],
    *,
    expected_genesis_digest: str = GENESIS_PARENT_DIGEST_SHA384,
) -> AttestationChainVerificationResult:
    """Verify a cross-org PQC attestation chain fail-closed."""
    if not links:
        return AttestationChainVerificationResult(
            verified=False,
            errors=("link[0]: attestation chain must contain at least one link",),
            root_digest_sha384="",
            link_count=0,
            orgs=(),
        )

    errors: list[str] = []
    parsed_links: list[AttestationLink] = []
    seen_link_ids: set[str] = set()
    seen_link_digests: set[str] = set()
    orgs: list[str] = []
    seen_orgs: set[str] = set()
    expected_parent = expected_genesis_digest

    for idx, raw_link in enumerate(links):
        link = _coerce_link(raw_link)
        if link is None:
            errors.append(f"link[{idx}]: invalid link entry (expected AttestationLink or mapping)")
            continue

        parsed_links.append(link)
        if link.org_id.strip() and link.org_id not in seen_orgs:
            seen_orgs.add(link.org_id)
            orgs.append(link.org_id)

        errors.extend(_validate_link_fields_and_algs(idx, link))
        errors.extend(
            _validate_link_continuity(
                idx,
                link,
                expected_parent=expected_parent,
                seen_link_ids=seen_link_ids,
                seen_link_digests=seen_link_digests,
            )
        )

        if link.link_id:
            seen_link_ids.add(link.link_id)
        if link.link_digest_sha384:
            seen_link_digests.add(link.link_digest_sha384)
        expected_parent = link.link_digest_sha384

    if errors:
        return AttestationChainVerificationResult(
            verified=False,
            errors=tuple(errors),
            root_digest_sha384="",
            link_count=len(links),
            orgs=tuple(orgs),
        )

    root_digest = _compute_chain_root_digest(parsed_links)
    return AttestationChainVerificationResult(
        verified=True,
        errors=(),
        root_digest_sha384=root_digest,
        link_count=len(parsed_links),
        orgs=tuple(orgs),
    )


def export_transparency_audit(
    links: Sequence[AttestationLink | Mapping[str, Any]],
    *,
    expected_genesis_digest: str = GENESIS_PARENT_DIGEST_SHA384,
    exported_at_utc: str | None = None,
) -> AttestationAuditExport:
    """Verify an attestation chain and export a deterministic transparency audit bundle."""
    result = verify_attestation_chain(links, expected_genesis_digest=expected_genesis_digest)
    timestamp = exported_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    serialized_links: list[dict[str, str]] = []
    for raw_link in links:
        coerced = _coerce_link(raw_link)
        if coerced is not None:
            serialized_links.append(coerced.to_dict())

    return AttestationAuditExport(
        schema_version=ATTESTATION_CHAIN_SCHEMA_VERSION,
        verified=result.verified,
        root_digest_sha384=result.root_digest_sha384 if result.verified else "",
        link_count=result.link_count,
        orgs=result.orgs,
        links=tuple(serialized_links),
        errors=result.errors,
        exported_at_utc=timestamp,
    )


__all__ = [
    "APPROVED_DIGEST_ALGS",
    "APPROVED_SIGNATURE_ALGS",
    "ATTESTATION_CHAIN_SCHEMA_VERSION",
    "GENESIS_PARENT_DIGEST_SHA384",
    "AttestationAuditExport",
    "AttestationChainVerificationResult",
    "AttestationLink",
    "compute_link_digest_sha384",
    "export_transparency_audit",
    "verify_attestation_chain",
]
