"""Offline bundle attestation builder and fail-closed trust-chain verifier.

Pure Python 3.11+ stdlib implementation of the ``attestation.v1`` schema.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
    sign_hmac,
    verify_hmac,
)
from smartscript_depot.feed.content_addressed_delta_sync import (
    DeltaSyncPlan,
    compute_delta_sync_plan,
)
from smartscript_depot.feed.index_manifest import _scan_hygiene_text
from smartscript_depot.packaging.zero_bom_determinism_gate import (
    DeterminismGateReceipt,
    verify_tarball_determinism_and_zero_bom,
)

__all__ = [
    "ATTESTATION_SCHEMA_VERSION",
    "LOCKFILE_SCHEMA_VERSION",
    "AttestationVerificationReport",
    "DeterminismGateReceipt",
    "LockfileVerificationReport",
    "build_bundle_attestation",
    "build_pack_lockfile",
    "compute_attestation_delta_sync_plan",
    "verify_bundle_attestation",
    "verify_pack_lockfile",
    "verify_pack_tarball_for_attestation",
]

ATTESTATION_SCHEMA_VERSION = "attestation.v1"
LOCKFILE_SCHEMA_VERSION = "depot.pack_lockfile.v1"

_GENESIS_DIGEST = "0" * 64
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_ENVELOPE_SIDECAR_SUFFIXES: tuple[str, ...] = (".envelope.json", ".sig.json")
_REQUIRED_TOP_STR_FIELDS = (
    "bundle_sha256",
    "manifest_sha256",
    "trust_tier",
    "issued_utc",
    "expires_utc",
)


@dataclass(frozen=True)
class AttestationVerificationReport:
    """Fail-closed verification report for a bundle attestation."""

    ok: bool
    errors: tuple[str, ...]
    bundle_sha256: str
    manifest_sha256: str
    pack_count: int
    chain_length: int
    trust_tier: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this report."""
        return {
            "ok": self.ok,
            "errors": list(self.errors),
            "bundle_sha256": self.bundle_sha256,
            "manifest_sha256": self.manifest_sha256,
            "pack_count": self.pack_count,
            "chain_length": self.chain_length,
            "trust_tier": self.trust_tier,
        }


def _parse_utc(value: Any, *, field_name: str) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            msg = f"{field_name}: must include UTC timezone info"
            raise ValueError(msg)
        return value.astimezone(UTC)
    if not isinstance(value, str) or not value.strip():
        msg = f"{field_name}: must be a non-empty ISO-8601 UTC string"
        raise ValueError(msg)
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        msg = f"{field_name}: invalid ISO-8601 UTC timestamp {value!r}"
        raise ValueError(msg) from exc
    if parsed.tzinfo is None:
        msg = f"{field_name}: must include UTC timezone info"
        raise ValueError(msg)
    return parsed.astimezone(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_manifest_sha256(manifest: Mapping[str, Any]) -> str:
    unsigned_core = {
        k: v for k, v in manifest.items() if k not in {"manifest_sha256", "signature"}
    }
    return sha256_canonical(unsigned_core)


def _validate_sha256(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        msg = f"{field_name}: must be a 64-character lowercase hex SHA-256 digest"
        raise ValueError(msg)
    return value


def _build_packs(
    manifest: Mapping[str, Any],
    *,
    pack_digests: Mapping[str, str] | None,
    trust_tier: str,
) -> list[dict[str, str]]:
    packs: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    if pack_digests is not None:
        if not isinstance(pack_digests, Mapping):
            msg = "pack_digests: must be a mapping"
            raise ValueError(msg)
        for raw_id, raw_digest in pack_digests.items():
            if not isinstance(raw_id, str) or not raw_id.strip():
                msg = "pack_digests: pack_id must be a non-empty string"
                raise ValueError(msg)
            if raw_id in seen_ids:
                msg = f"Duplicate pack_id detected: {raw_id!r}"
                raise ValueError(msg)
            seen_ids.add(raw_id)
            digest = _validate_sha256(raw_digest, field_name=f"pack_digests[{raw_id!r}]")
            packs.append({"pack_id": raw_id, "sha256": digest, "trust_tier": trust_tier})
    else:
        raw_packs = manifest.get("packs", [])
        if not isinstance(raw_packs, list):
            msg = "manifest.packs: must be a list"
            raise ValueError(msg)
        for idx, entry in enumerate(raw_packs):
            if not isinstance(entry, Mapping):
                msg = f"manifest.packs[{idx}]: must be a mapping"
                raise ValueError(msg)  # noqa: TRY004
            pack_id = entry.get("pack_id")
            if not isinstance(pack_id, str) or not pack_id.strip():
                msg = f"manifest.packs[{idx}].pack_id: must be a non-empty string"
                raise ValueError(msg)
            if pack_id in seen_ids:
                msg = f"Duplicate pack_id detected: {pack_id!r}"
                raise ValueError(msg)
            seen_ids.add(pack_id)
            digest = _validate_sha256(
                entry.get("sha256"), field_name=f"manifest.packs[{idx}].sha256"
            )
            entry_tier = entry.get("trust_tier")
            resolved_tier = (
                entry_tier if isinstance(entry_tier, str) and entry_tier.strip() else trust_tier
            )
            packs.append({"pack_id": pack_id, "sha256": digest, "trust_tier": resolved_tier})

    packs.sort(key=lambda item: item["pack_id"])
    return packs


def _make_chain_entry(
    *,
    index: int,
    prev_digest: str,
    issued_utc: str,
    expires_utc: str,
    issuer: str,
    subject_digest: str,
    trust_tier: str,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "index": index,
        "prev_digest": prev_digest,
        "issued_utc": issued_utc,
        "expires_utc": expires_utc,
        "issuer": issuer,
        "subject_digest": subject_digest,
        "trust_tier": trust_tier,
    }
    entry["entry_digest"] = sha256_canonical(entry)
    return entry


def _build_chain(
    *,
    manifest_sha256: str,
    trust_tier: str,
    issuer: str,
    issued_utc: str,
    expires_utc: str,
    chain: Sequence[Mapping[str, Any]] | None,
    previous_attestation: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    if previous_attestation is not None:
        prev_chain = previous_attestation.get("chain")
        if not isinstance(prev_chain, list) or not prev_chain:
            msg = "previous_attestation.chain: must be a non-empty list"
            raise ValueError(msg)
        copied: list[dict[str, Any]] = []
        for idx, item in enumerate(prev_chain):
            if not isinstance(item, Mapping):
                msg = f"previous_attestation.chain[{idx}]: must be a mapping"
                raise ValueError(msg)  # noqa: TRY004
            copied.append(dict(item))
        last_digest = _validate_sha256(
            copied[-1].get("entry_digest"),
            field_name="previous_attestation.chain[-1].entry_digest",
        )
        copied.append(
            _make_chain_entry(
                index=len(copied),
                prev_digest=last_digest,
                issued_utc=issued_utc,
                expires_utc=expires_utc,
                issuer=issuer,
                subject_digest=manifest_sha256,
                trust_tier=trust_tier,
            )
        )
        return copied

    if chain is not None:
        if not isinstance(chain, Sequence) or isinstance(chain, str | bytes) or not chain:
            msg = "chain: must be a non-empty sequence of mappings"
            raise ValueError(msg)
        built: list[dict[str, Any]] = []
        prev_digest = _GENESIS_DIGEST
        for idx, raw in enumerate(chain):
            if not isinstance(raw, Mapping):
                msg = f"chain[{idx}]: must be a mapping"
                raise ValueError(msg)  # noqa: TRY004
            entry_issued = str(raw.get("issued_utc") or issued_utc)
            entry_expires = str(raw.get("expires_utc") or expires_utc)
            issued_dt = _parse_utc(entry_issued, field_name=f"chain[{idx}].issued_utc")
            expires_dt = _parse_utc(entry_expires, field_name=f"chain[{idx}].expires_utc")
            if expires_dt <= issued_dt:
                msg = f"chain[{idx}].expires_utc: must be after issued_utc"
                raise ValueError(msg)
            entry_issuer = str(raw.get("issuer") or issuer)
            entry_subject = str(raw.get("subject_digest") or manifest_sha256)
            entry_tier = str(raw.get("trust_tier") or trust_tier)
            built_entry = _make_chain_entry(
                index=idx,
                prev_digest=prev_digest,
                issued_utc=entry_issued,
                expires_utc=entry_expires,
                issuer=entry_issuer,
                subject_digest=entry_subject,
                trust_tier=entry_tier,
            )
            prev_digest = built_entry["entry_digest"]
            built.append(built_entry)
        return built

    return [
        _make_chain_entry(
            index=0,
            prev_digest=_GENESIS_DIGEST,
            issued_utc=issued_utc,
            expires_utc=expires_utc,
            issuer=issuer,
            subject_digest=manifest_sha256,
            trust_tier=trust_tier,
        )
    ]


def verify_pack_tarball_for_attestation(
    pack_id: str,
    tarball: Path | str | bytes,
    *,
    expected_sha384: str | None = None,
    check_crlf: bool = True,
) -> DeterminismGateReceipt:
    """Verify a pack tarball passes determinism and zero-BOM checks before attestation."""
    receipt = verify_tarball_determinism_and_zero_bom(
        tarball,
        expected_sha384=expected_sha384,
        check_crlf=check_crlf,
    )
    if not receipt.deterministic:
        codes = sorted({v.code for v in receipt.violations})
        msg = f"Pre-attestation determinism gate failed for pack {pack_id!r}: {', '.join(codes)}"
        raise ValueError(msg)
    return receipt


def build_bundle_attestation(
    manifest: Mapping[str, Any],
    *,
    pack_digests: Mapping[str, str] | None = None,
    pack_tarballs: Mapping[str, Path | str | bytes] | None = None,
    check_crlf: bool = True,
    trust_tier: str = "official",
    chain: Sequence[Mapping[str, Any]] | None = None,
    issuer: str = "depot-local",
    issued_utc: str | None = None,
    expires_utc: str | None = None,
    previous_attestation: Mapping[str, Any] | None = None,
    hmac_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Build a deterministic ``attestation.v1`` bundle attestation."""
    if not isinstance(manifest, Mapping):
        msg = "manifest: must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    if not isinstance(trust_tier, str) or not trust_tier.strip():
        msg = "trust_tier: must be a non-empty string"
        raise ValueError(msg)
    if not isinstance(issuer, str) or not issuer.strip():
        msg = "issuer: must be a non-empty string"
        raise ValueError(msg)
    if pack_tarballs is not None:
        if not isinstance(pack_tarballs, Mapping):
            msg = "pack_tarballs: must be a mapping"
            raise ValueError(msg)
        for pack_id in sorted(pack_tarballs):
            verify_pack_tarball_for_attestation(
                pack_id,
                pack_tarballs[pack_id],
                check_crlf=check_crlf,
            )

    manifest_sha256 = _compute_manifest_sha256(manifest)
    if "manifest_sha256" in manifest and manifest["manifest_sha256"] != manifest_sha256:
        msg = "manifest.manifest_sha256: digest mismatch with canonical manifest body"
        raise ValueError(msg)

    resolved_issued_dt = (
        _parse_utc(issued_utc, field_name="issued_utc")
        if issued_utc is not None
        else datetime.now(UTC)
    )
    resolved_issued = (
        issued_utc if issued_utc is not None else _format_utc(resolved_issued_dt)
    )
    resolved_expires_dt = (
        _parse_utc(expires_utc, field_name="expires_utc")
        if expires_utc is not None
        else resolved_issued_dt + timedelta(hours=24)
    )
    resolved_expires = (
        expires_utc if expires_utc is not None else _format_utc(resolved_expires_dt)
    )
    if resolved_expires_dt <= resolved_issued_dt:
        msg = "expires_utc: must be after issued_utc"
        raise ValueError(msg)

    packs = _build_packs(manifest, pack_digests=pack_digests, trust_tier=trust_tier)
    built_chain = _build_chain(
        manifest_sha256=manifest_sha256,
        trust_tier=trust_tier,
        issuer=issuer,
        issued_utc=resolved_issued,
        expires_utc=resolved_expires,
        chain=chain,
        previous_attestation=previous_attestation,
    )

    unsigned_core: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "manifest_sha256": manifest_sha256,
        "trust_tier": trust_tier,
        "issued_utc": resolved_issued,
        "expires_utc": resolved_expires,
        "packs": packs,
        "chain": built_chain,
    }
    attestation: dict[str, Any] = dict(unsigned_core)
    attestation["bundle_sha256"] = sha256_canonical(unsigned_core)

    if hmac_key is not None:
        sig_val = sign_hmac(attestation, key=hmac_key, allow_default=False)
        attestation["signature"] = {"alg": "hmac-sha256", "value": sig_val}

    hygiene_hits = _scan_hygiene_text(canonical_json_bytes(attestation).decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in attestation: {', '.join(hygiene_hits)}"
        raise ValueError(msg)

    return attestation


def _verify_packs(
    packs_raw: Any,
    manifest: Mapping[str, Any] | None,
    errors: list[str],
) -> int:
    if not isinstance(packs_raw, list):
        errors.append("packs: must be a list")
        return 0

    seen: dict[str, str] = {}
    for idx, entry in enumerate(packs_raw):
        prefix = f"packs[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{prefix}: must be a mapping")
            continue
        pack_id = entry.get("pack_id")
        if not isinstance(pack_id, str) or not pack_id.strip():
            errors.append(f"{prefix}.pack_id: must be a non-empty string")
            continue
        if pack_id in seen:
            errors.append(f"{prefix}.pack_id: duplicate pack_id {pack_id!r}")
        sha_val = entry.get("sha256")
        if not isinstance(sha_val, str) or not _SHA256_HEX_RE.match(sha_val):
            errors.append(f"{prefix}.sha256: must be a 64-character lowercase hex digest")
        else:
            seen[pack_id] = sha_val
        tier = entry.get("trust_tier")
        if not isinstance(tier, str) or not tier.strip():
            errors.append(f"{prefix}.trust_tier: must be a non-empty string")

    if manifest is not None and isinstance(manifest.get("packs"), list):
        for idx, m_pack in enumerate(manifest["packs"]):
            if not isinstance(m_pack, Mapping):
                continue
            m_id = m_pack.get("pack_id")
            m_sha = m_pack.get("sha256")
            if not isinstance(m_id, str) or not m_id.strip():
                continue
            if m_id not in seen:
                errors.append(f"manifest.packs[{idx}]: pack {m_id!r} missing from attestation")
            elif isinstance(m_sha, str) and seen[m_id] != m_sha:
                errors.append(f"manifest.packs[{idx}]: sha256 mismatch for pack {m_id!r}")

    return len(packs_raw)


def _verify_chain(
    chain_raw: Any,
    now_dt: datetime,
    errors: list[str],
) -> int:
    if not isinstance(chain_raw, list) or not chain_raw:
        errors.append("chain: must be a non-empty list")
        return 0

    prev_expected = _GENESIS_DIGEST
    for idx, entry in enumerate(chain_raw):
        prefix = f"chain[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{prefix}: must be a mapping")
            continue
        if entry.get("index") != idx:
            errors.append(f"{prefix}.index: expected {idx}")
        if entry.get("prev_digest") != prev_expected:
            errors.append(f"{prefix}.prev_digest: chain link mismatch")
        entry_digest = entry.get("entry_digest")
        unsigned_entry = {k: v for k, v in entry.items() if k != "entry_digest"}
        expected_digest = sha256_canonical(unsigned_entry)
        if not isinstance(entry_digest, str) or entry_digest != expected_digest:
            errors.append(f"{prefix}.entry_digest: digest mismatch")
        prev_expected = entry_digest if isinstance(entry_digest, str) else ""

        try:
            issued_dt = _parse_utc(entry.get("issued_utc"), field_name=f"{prefix}.issued_utc")
            expires_dt = _parse_utc(entry.get("expires_utc"), field_name=f"{prefix}.expires_utc")
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if expires_dt <= issued_dt:
            errors.append(f"{prefix}.expires_utc: must be after issued_utc")
        if now_dt > expires_dt:
            errors.append(f"{prefix}: entry expired")

    return len(chain_raw)


def _verify_signature(
    attestation: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
) -> None:
    signature = attestation.get("signature")
    if signature is None:
        if require_signature:
            errors.append("signature: required but missing")
        elif hmac_key is not None:
            errors.append("signature: missing while hmac_key was provided")
        return

    if not isinstance(signature, Mapping):
        errors.append("signature: must be a mapping")
        return

    alg = signature.get("alg")
    sig_val = signature.get("value")
    if alg != "hmac-sha256":
        errors.append("signature.alg: must be 'hmac-sha256'")
    if not isinstance(sig_val, str) or not sig_val or not _HEX_RE.match(sig_val):
        errors.append("signature.value: must be a non-empty hex string")
        return

    if hmac_key is None:
        if require_signature:
            errors.append("signature: require_signature=True requires hmac_key for verification")
        return

    unsigned_payload = {k: v for k, v in attestation.items() if k != "signature"}
    if not verify_hmac(unsigned_payload, sig_val, key=hmac_key, allow_default=False):
        errors.append("signature: HMAC verification failed")


def verify_bundle_attestation(
    attestation: Mapping[str, Any],
    *,
    manifest: Mapping[str, Any] | None = None,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
    now_utc: str | datetime | None = None,
) -> AttestationVerificationReport:
    """Verify a bundle attestation fail-closed and return a verification report."""
    if not isinstance(attestation, Mapping):
        return AttestationVerificationReport(
            ok=False,
            errors=("attestation: must be a mapping",),
            bundle_sha256="",
            manifest_sha256="",
            pack_count=0,
            chain_length=0,
            trust_tier="",
        )

    errors: list[str] = []
    bundle_sha = str(attestation.get("bundle_sha256") or "")
    manifest_sha = str(attestation.get("manifest_sha256") or "")
    trust_tier = str(attestation.get("trust_tier") or "")

    if attestation.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {ATTESTATION_SCHEMA_VERSION!r}")

    for field in _REQUIRED_TOP_STR_FIELDS:
        val = attestation.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    unsigned_core = {
        k: v for k, v in attestation.items() if k not in {"bundle_sha256", "signature"}
    }
    expected_bundle_sha = sha256_canonical(unsigned_core)
    if attestation.get("bundle_sha256") != expected_bundle_sha:
        errors.append("bundle_sha256: digest mismatch")

    if manifest is not None:
        if not isinstance(manifest, Mapping):
            errors.append("manifest: must be a mapping")
        else:
            expected_manifest_sha = _compute_manifest_sha256(manifest)
            if attestation.get("manifest_sha256") != expected_manifest_sha:
                errors.append("manifest_sha256: mismatch with provided manifest")

    try:
        now_dt = (
            _parse_utc(now_utc, field_name="now_utc")
            if now_utc is not None
            else datetime.now(UTC)
        )
    except ValueError as exc:
        errors.append(str(exc))
        now_dt = datetime.now(UTC)

    try:
        issued_dt = _parse_utc(attestation.get("issued_utc"), field_name="issued_utc")
        expires_dt = _parse_utc(attestation.get("expires_utc"), field_name="expires_utc")
        if expires_dt <= issued_dt:
            errors.append("expires_utc: must be after issued_utc")
        if now_dt > expires_dt:
            errors.append("attestation: expired")
    except ValueError as exc:
        errors.append(str(exc))

    pack_count = _verify_packs(
        attestation.get("packs"),
        manifest if isinstance(manifest, Mapping) else None,
        errors,
    )
    chain_length = _verify_chain(attestation.get("chain"), now_dt, errors)

    serialized_text = canonical_json_bytes(attestation).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        attestation,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return AttestationVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        bundle_sha256=bundle_sha,
        manifest_sha256=manifest_sha,
        pack_count=pack_count,
        chain_length=chain_length,
        trust_tier=trust_tier,
    )


def _extract_attestation_sha384_digests(
    attestation: Mapping[str, Any],
    *,
    field_name: str,
) -> dict[str, str]:
    if not isinstance(attestation, Mapping):
        msg = f"{field_name}: must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    packs = attestation.get("packs")
    if not isinstance(packs, list):
        msg = f"{field_name}.packs: must be a list"
        raise ValueError(msg)  # noqa: TRY004
    digests: dict[str, str] = {}
    for idx, entry in enumerate(packs):
        if not isinstance(entry, Mapping):
            msg = f"{field_name}.packs[{idx}]: must be a mapping"
            raise ValueError(msg)  # noqa: TRY004
        pack_id = entry.get("pack_id")
        if not isinstance(pack_id, str) or not pack_id.strip():
            msg = f"{field_name}.packs[{idx}].pack_id: must be a non-empty string"
            raise ValueError(msg)
        sha384 = entry.get("sha384")
        if not isinstance(sha384, str):
            msg = f"{field_name}.packs[{idx}].sha384: must be a 96-character lowercase hex SHA-384 digest"
            raise ValueError(msg)  # noqa: TRY004
        digests[pack_id] = sha384
    return digests


def compute_attestation_delta_sync_plan(
    local_attestation: Mapping[str, Any],
    remote_attestation: Mapping[str, Any],
    *,
    local_sha384_digests: Mapping[str, str] | None = None,
    remote_sha384_digests: Mapping[str, str] | None = None,
) -> DeltaSyncPlan:
    """Compute a SHA-384 delta sync plan between two bundle attestations."""
    resolved_local = (
        local_sha384_digests
        if local_sha384_digests is not None
        else _extract_attestation_sha384_digests(
            local_attestation, field_name="local_attestation"
        )
    )
    resolved_remote = (
        remote_sha384_digests
        if remote_sha384_digests is not None
        else _extract_attestation_sha384_digests(
            remote_attestation, field_name="remote_attestation"
        )
    )
    return compute_delta_sync_plan(resolved_local, resolved_remote)


@dataclass(frozen=True)
class LockfileVerificationReport:
    """Fail-closed verification report for a deterministic pack lockfile."""

    ok: bool
    errors: tuple[str, ...]
    lockfile_sha384: str
    pack_count: int
    verified_count: int
    pqc_verified_count: int
    drifted_packs: tuple[str, ...] = ()
    missing_packs: tuple[str, ...] = ()
    extra_packs: tuple[str, ...] = ()
    revoked_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this report."""
        return {
            "ok": self.ok,
            "errors": list(self.errors),
            "lockfile_sha384": self.lockfile_sha384,
            "pack_count": self.pack_count,
            "verified_count": self.verified_count,
            "pqc_verified_count": self.pqc_verified_count,
            "drifted_packs": list(self.drifted_packs),
            "missing_packs": list(self.missing_packs),
            "extra_packs": list(self.extra_packs),
            "revoked_keys": list(self.revoked_keys),
        }


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _validate_relative_pack_path(raw_rel: Any, *, packs_root: Path) -> Path:
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        msg = "relative_path: must be a non-empty relative path string"
        raise ValueError(msg)
    normalized = raw_rel.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        msg = f"relative_path: absolute path rejected ({raw_rel!r})"
        raise ValueError(msg)
    segments = normalized.split("/")
    if any(seg in {"", ".", ".."} for seg in segments):
        msg = f"relative_path: path traversal or invalid segment rejected ({raw_rel!r})"
        raise ValueError(msg)
    root_resolved = packs_root.resolve()
    candidate = root_resolved.joinpath(*segments)
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        msg = f"relative_path: path escapes packs directory ({raw_rel!r})"
        raise ValueError(msg) from exc
    return resolved


def _discover_pack_files(packs_root: Path) -> list[Path]:
    if not packs_root.is_dir():
        msg = f"packs_dir: directory not found ({packs_root})"
        raise ValueError(msg)
    root_resolved = packs_root.resolve()
    found: list[Path] = []
    for path in sorted(packs_root.rglob("*.smartscript.json")):
        if not path.is_file():
            continue
        try:
            path.resolve().relative_to(root_resolved)
        except ValueError as exc:
            msg = f"packs_dir: symlink escapes packs directory ({path.name!r})"
            raise ValueError(msg) from exc
        found.append(path)
    return found


def _load_trusted_keys(
    *,
    trusted_keys: Mapping[str, bytes] | None,
    trust_store_dir: Path | str | None,
) -> dict[str, bytes]:
    resolved: dict[str, bytes] = {}
    if trusted_keys is not None:
        for key_id, pk in trusted_keys.items():
            norm_id = str(key_id).strip()
            if norm_id and isinstance(pk, (bytes, bytearray)) and pk:
                resolved[norm_id] = bytes(pk)
    if trust_store_dir is not None:
        from smartscript_depot.verification.pqc_key_rotation import load_public_key

        store_dir = Path(trust_store_dir)
        if not store_dir.is_dir():
            msg = f"trust_store_dir: directory not found ({store_dir})"
            raise ValueError(msg)
        for pk_file in sorted(store_dir.glob("*.pk.json")):
            pk_bytes, key_id, _alg = load_public_key(pk_file)
            resolved[key_id] = pk_bytes
    return resolved


def _load_revoked_key_ids(
    *,
    trust_store_path: Path | str | None,
    revocation_log_path: Path | str | None,
    revocation_checkpoint_path: Path | str | None,
) -> set[str]:
    if (
        trust_store_path is None
        and revocation_log_path is None
        and revocation_checkpoint_path is None
    ):
        return set()

    from smartscript_depot.bridge.trust_cli import (
        DEFAULT_REGISTRY_ID,
        load_revocation_state,
        load_trust_store,
    )

    revoked: set[str] = set()
    registry_id = DEFAULT_REGISTRY_ID
    store_parent: Path | None = None
    if trust_store_path is not None:
        store_file = Path(trust_store_path)
        store_parent = store_file.parent
        store = load_trust_store(store_file)
        registry_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))
        for item in store.get("keys", []):
            if isinstance(item, Mapping) and item.get("status") == "revoked":
                key_id = str(item.get("key_id", "")).strip()
                if key_id:
                    revoked.add(key_id)

    log_path = (
        Path(revocation_log_path)
        if revocation_log_path is not None
        else (store_parent / "revocation_log.json" if store_parent is not None else None)
    )
    ckpt_path = (
        Path(revocation_checkpoint_path)
        if revocation_checkpoint_path is not None
        else (store_parent / "revocation_checkpoint.json" if store_parent is not None else None)
    )
    if log_path is not None and ckpt_path is not None:
        entries, _log, _ckpt = load_revocation_state(
            log_path,
            ckpt_path,
            registry_id=registry_id,
        )
        for entry in entries:
            key_id = str(entry.get("key_id", "")).strip()
            if key_id:
                revoked.add(key_id)
    return revoked


def _find_pack_envelope(
    pack_path: Path,
    raw_bytes: bytes,
    parsed_manifest: Mapping[str, Any],
) -> tuple[dict[str, Any], bytes | dict[str, Any], str] | None:
    candidates: list[Path] = []
    for suf in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(pack_path.with_suffix(pack_path.suffix + suf))
        candidates.append(pack_path.with_suffix(suf))
    for candidate in candidates:
        if candidate.is_file():
            try:
                env_data = json.loads(candidate.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                msg = f"PQC_ENVELOPE_INVALID: failed to read {candidate.name!r}: {exc}"
                raise ValueError(msg) from exc
            if not isinstance(env_data, dict):
                msg = f"PQC_ENVELOPE_INVALID: {candidate.name!r} must be a JSON object"
                raise ValueError(msg)
            return env_data, raw_bytes, "sidecar"

    embedded = parsed_manifest.get("pqc_envelope") or parsed_manifest.get("envelope")
    if isinstance(embedded, dict):
        payload = {
            k: v for k, v in parsed_manifest.items() if k not in {"pqc_envelope", "envelope"}
        }
        return embedded, payload, "embedded"
    return None


def _verify_pack_pqc_envelope(
    env_data: Mapping[str, Any],
    payload: bytes | dict[str, Any],
    *,
    pack_label: str,
    trusted_keys: Mapping[str, bytes],
    revoked_keys: set[str],
    pqc_strict: bool,
) -> tuple[str, str]:
    from smartscript_depot.verification.pqc_envelope import (
        PackEnvelopeV2,
        verify_pack_envelope,
    )

    env = PackEnvelopeV2.from_dict(env_data)
    key_id = env.key_id.strip()
    if not key_id:
        msg = f"PQC_ENVELOPE_INVALID: missing key_id for {pack_label!r}"
        raise ValueError(msg)
    if key_id in revoked_keys:
        msg = f"PQC_KEY_REVOKED: key_id {key_id!r} is revoked for {pack_label!r}"
        raise ValueError(msg)

    public_key = trusted_keys.get(key_id)
    if public_key is None:
        if pqc_strict:
            msg = f"PQC_UNTRUSTED_KEY: key_id {key_id!r} is not in trust store for {pack_label!r}"
            raise ValueError(msg)
        return env.alg, key_id

    result = verify_pack_envelope(payload, env, public_key=public_key, pqc_strict=True)
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            alt = verify_pack_envelope(parsed, env, public_key=public_key, pqc_strict=True)
            if alt.ok:
                return env.alg, key_id
            result = alt

    if not result.ok:
        msg = f"PQC_VERIFY_FAILED: {result.error or 'SIGNATURE_INVALID'} for {pack_label!r}"
        raise ValueError(msg)
    return env.alg, key_id


def build_pack_lockfile(
    packs_dir: Path | str,
    *,
    generated_utc: str | None = None,
    pqc_strict: bool = False,
    trusted_keys: Mapping[str, bytes] | None = None,
    trust_store_dir: Path | str | None = None,
    trust_store_path: Path | str | None = None,
    revocation_log_path: Path | str | None = None,
    revocation_checkpoint_path: Path | str | None = None,
) -> dict[str, Any]:
    """Build a deterministic SHA-384 + FIPS 205 pack lockfile for *packs_dir*."""
    packs_root = Path(packs_dir)
    pack_files = _discover_pack_files(packs_root)
    resolved_keys = _load_trusted_keys(
        trusted_keys=trusted_keys,
        trust_store_dir=trust_store_dir,
    )
    revoked_keys = _load_revoked_key_ids(
        trust_store_path=trust_store_path,
        revocation_log_path=revocation_log_path,
        revocation_checkpoint_path=revocation_checkpoint_path,
    )

    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    root_resolved = packs_root.resolve()
    for pack_path in pack_files:
        rel_posix = pack_path.resolve().relative_to(root_resolved).as_posix()
        raw_bytes = pack_path.read_bytes()
        try:
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            msg = f"Invalid pack JSON in {rel_posix!r}: {exc}"
            raise ValueError(msg) from exc
        if not isinstance(parsed, dict):
            msg = f"Pack manifest must be a JSON object: {rel_posix!r}"
            raise ValueError(msg)  # noqa: TRY004

        pack_id = str(parsed.get("id") or parsed.get("pack_id") or pack_path.stem).strip()
        if not pack_id:
            msg = f"Pack manifest missing non-empty id: {rel_posix!r}"
            raise ValueError(msg)
        if pack_id in seen_ids:
            msg = f"Duplicate pack_id detected: {pack_id!r}"
            raise ValueError(msg)
        seen_ids.add(pack_id)

        version = str(parsed.get("version") or "0.0.0").strip()
        entry: dict[str, Any] = {
            "pack_id": pack_id,
            "version": version,
            "relative_path": rel_posix,
            "sha384": _sha384_hex(raw_bytes),
        }

        found_env = _find_pack_envelope(pack_path, raw_bytes, parsed)
        if found_env is None:
            if pqc_strict:
                msg = f"PQC_UNSIGNED_PACK: no FIPS 205 envelope found for {rel_posix!r}"
                raise ValueError(msg)
        else:
            env_data, payload, source = found_env
            alg, key_id = _verify_pack_pqc_envelope(
                env_data,
                payload,
                pack_label=rel_posix,
                trusted_keys=resolved_keys,
                revoked_keys=revoked_keys,
                pqc_strict=pqc_strict,
            )
            entry["attestation"] = {
                "algorithm": alg,
                "key_id": key_id,
                "source": source,
                "envelope_sha384": _sha384_hex(canonical_json_bytes(env_data)),
            }

        entries.append(entry)

    entries.sort(key=lambda item: (item["pack_id"], item["relative_path"]))
    unsigned_core: dict[str, Any] = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "hash_algorithm": "sha384",
        "pqc_strict": bool(pqc_strict),
        "packs": entries,
    }
    if generated_utc is not None:
        _parse_utc(generated_utc, field_name="generated_utc")
        unsigned_core["generated_utc"] = generated_utc

    lockfile: dict[str, Any] = dict(unsigned_core)
    lockfile["lockfile_sha384"] = _sha384_hex(canonical_json_bytes(unsigned_core))

    hygiene_hits = _scan_hygiene_text(canonical_json_bytes(lockfile).decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in lockfile: {', '.join(hygiene_hits)}"
        raise ValueError(msg)

    return lockfile


def verify_pack_lockfile(
    lockfile: Mapping[str, Any],
    packs_dir: Path | str,
    *,
    pqc_strict: bool = False,
    trusted_keys: Mapping[str, bytes] | None = None,
    trust_store_dir: Path | str | None = None,
    trust_store_path: Path | str | None = None,
    revocation_log_path: Path | str | None = None,
    revocation_checkpoint_path: Path | str | None = None,
    allow_extra_packs: bool = False,
) -> LockfileVerificationReport:
    """Verify a pack lockfile against *packs_dir* fail-closed."""
    if not isinstance(lockfile, Mapping):
        return LockfileVerificationReport(
            ok=False,
            errors=("lockfile: must be a mapping",),
            lockfile_sha384="",
            pack_count=0,
            verified_count=0,
            pqc_verified_count=0,
        )

    errors: list[str] = []
    drifted_packs: list[str] = []
    missing_packs: list[str] = []
    extra_packs: list[str] = []
    revoked_keys_found: list[str] = []
    recorded_sha = str(lockfile.get("lockfile_sha384") or "")

    if lockfile.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {LOCKFILE_SCHEMA_VERSION!r}")

    unsigned_core = {k: v for k, v in lockfile.items() if k != "lockfile_sha384"}
    expected_sha = _sha384_hex(canonical_json_bytes(unsigned_core))
    if not _SHA384_HEX_RE.match(recorded_sha) or not hmac.compare_digest(
        recorded_sha, expected_sha
    ):
        errors.append("lockfile_sha384: digest mismatch (lockfile tampered)")

    for rule_name in _scan_hygiene_text(canonical_json_bytes(lockfile).decode("utf-8")):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    packs_root = Path(packs_dir)
    if not packs_root.is_dir():
        errors.append(f"packs_dir: directory not found ({packs_root})")
        return LockfileVerificationReport(
            ok=False,
            errors=tuple(errors),
            lockfile_sha384=recorded_sha,
            pack_count=0,
            verified_count=0,
            pqc_verified_count=0,
        )

    try:
        resolved_keys = _load_trusted_keys(
            trusted_keys=trusted_keys,
            trust_store_dir=trust_store_dir,
        )
        revoked_set = _load_revoked_key_ids(
            trust_store_path=trust_store_path,
            revocation_log_path=revocation_log_path,
            revocation_checkpoint_path=revocation_checkpoint_path,
        )
    except (ValueError, OSError) as exc:
        errors.append(f"trust_state: {exc}")
        resolved_keys = {}
        revoked_set = set()

    raw_packs = lockfile.get("packs")
    if not isinstance(raw_packs, list):
        errors.append("packs: must be a list")
        return LockfileVerificationReport(
            ok=False,
            errors=tuple(errors),
            lockfile_sha384=recorded_sha,
            pack_count=0,
            verified_count=0,
            pqc_verified_count=0,
        )

    effective_strict = bool(pqc_strict or lockfile.get("pqc_strict", False))
    verified_count = 0
    pqc_verified_count = 0
    locked_rel_paths: set[str] = set()

    for idx, entry in enumerate(raw_packs):
        prefix = f"packs[{idx}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{prefix}: must be a mapping")
            continue

        pack_id = str(entry.get("pack_id") or "").strip()
        expected_version = str(entry.get("version") or "").strip()
        expected_digest = str(entry.get("sha384") or "").strip()
        raw_rel = entry.get("relative_path")
        if not pack_id:
            errors.append(f"{prefix}.pack_id: must be a non-empty string")
            continue
        if not _SHA384_HEX_RE.match(expected_digest):
            errors.append(f"{prefix}.sha384: must be a 96-character lowercase hex SHA-384 digest")
            continue

        try:
            pack_path = _validate_relative_pack_path(raw_rel, packs_root=packs_root)
        except ValueError as exc:
            errors.append(f"{prefix}: {exc}")
            continue

        rel_posix = str(raw_rel).replace("\\", "/")
        locked_rel_paths.add(rel_posix)

        if not pack_path.is_file():
            missing_packs.append(pack_id)
            errors.append(f"{prefix}: missing pack file {rel_posix!r}")
            continue

        raw_bytes = pack_path.read_bytes()
        actual_digest = _sha384_hex(raw_bytes)
        entry_ok = True
        if not hmac.compare_digest(actual_digest, expected_digest):
            drifted_packs.append(pack_id)
            errors.append(f"{prefix}: sha384 mismatch for pack {pack_id!r}")
            entry_ok = False

        try:
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"{prefix}: invalid JSON in {rel_posix!r}: {exc}")
            continue
        if not isinstance(parsed, dict):
            errors.append(f"{prefix}: pack manifest must be a JSON object")
            continue

        actual_version = str(parsed.get("version") or "0.0.0").strip()
        if actual_version != expected_version:
            if pack_id not in drifted_packs:
                drifted_packs.append(pack_id)
            errors.append(
                f"{prefix}: version drift for {pack_id!r} "
                f"(locked={expected_version!r}, actual={actual_version!r})"
            )
            entry_ok = False

        locked_att = entry.get("attestation")
        if effective_strict or locked_att is not None:
            try:
                found_env = _find_pack_envelope(pack_path, raw_bytes, parsed)
                if found_env is None:
                    msg = f"PQC_UNSIGNED_PACK: missing FIPS 205 envelope for {pack_id!r}"
                    raise ValueError(msg)
                env_data, payload, _source = found_env
                if isinstance(locked_att, Mapping):
                    locked_env_sha = str(locked_att.get("envelope_sha384") or "")
                    actual_env_sha = _sha384_hex(canonical_json_bytes(env_data))
                    if locked_env_sha and not hmac.compare_digest(actual_env_sha, locked_env_sha):
                        msg = f"PQC_ENVELOPE_DRIFT: envelope sha384 mismatch for {pack_id!r}"
                        raise ValueError(msg)
                    locked_key_id = str(locked_att.get("key_id") or "").strip()
                    if locked_key_id and locked_key_id in revoked_set:
                        if locked_key_id not in revoked_keys_found:
                            revoked_keys_found.append(locked_key_id)
                        msg = f"PQC_KEY_REVOKED: key_id {locked_key_id!r} is revoked"
                        raise ValueError(msg)
                _alg, key_id = _verify_pack_pqc_envelope(
                    env_data,
                    payload,
                    pack_label=pack_id,
                    trusted_keys=resolved_keys,
                    revoked_keys=revoked_set,
                    pqc_strict=effective_strict,
                )
                if key_id in resolved_keys:
                    pqc_verified_count += 1
            except ValueError as exc:
                err_text = str(exc)
                if "PQC_KEY_REVOKED" in err_text and isinstance(locked_att, Mapping):
                    kid = str(locked_att.get("key_id") or "").strip()
                    if kid and kid not in revoked_keys_found:
                        revoked_keys_found.append(kid)
                errors.append(f"{prefix}: {err_text}")
                entry_ok = False

        if entry_ok:
            verified_count += 1

    if not allow_extra_packs:
        root_resolved = packs_root.resolve()
        try:
            on_disk = _discover_pack_files(packs_root)
        except ValueError as exc:
            errors.append(str(exc))
            on_disk = []
        for disk_path in on_disk:
            rel_posix = disk_path.resolve().relative_to(root_resolved).as_posix()
            if rel_posix not in locked_rel_paths:
                extra_packs.append(rel_posix)
                errors.append(f"extra_pack: unlocked pack found on disk {rel_posix!r}")

    return LockfileVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        lockfile_sha384=recorded_sha,
        pack_count=len(raw_packs),
        verified_count=verified_count,
        pqc_verified_count=pqc_verified_count,
        drifted_packs=tuple(drifted_packs),
        missing_packs=tuple(missing_packs),
        extra_packs=tuple(extra_packs),
        revoked_keys=tuple(revoked_keys_found),
    )
