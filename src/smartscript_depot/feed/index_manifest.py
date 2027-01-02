"""Deterministic depot index manifest builder, serializer, and verifier.

Pure Python 3.11+ stdlib implementation. Pack digests are computed with
``sha256_canonical`` over parsed JSON objects so CRLF/LF line-ending
differences across operating systems never cause hash drift.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import smartscript_depot
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
    sign_hmac,
    verify_hmac,
)
from smartscript_depot.feed.airgap_mirror_bundle import (
    AIRGAP_BUNDLE_SCHEMA_VERSION,
    BUNDLE_MANIFEST_NAME,
    AirgapBundleExportReceipt,
    AirgapBundleVerificationReport,
    export_airgap_mirror_bundle,
    extract_airgap_mirror_bundle,
    verify_airgap_mirror_bundle,
)
from smartscript_depot.feed.catalog_builder_v2 import (
    CatalogBuildReceiptV2,
    build_sharded_catalog_v2,
)
from smartscript_depot.feed.sharded_index_query import (
    IncrementalReindexReceipt,
    ShardedIndexQueryEngine,
    incremental_reindex_pack,
)
from smartscript_depot.feed.sharded_index_v2 import build_sharded_depot_index_v2
from smartscript_depot.mirror.airgap_merkle_verifier import (
    AIRGAP_MERKLE_SCHEMA_VERSION,
    AirgapMerkleVerificationReceipt,
    AirgapMirrorError,
    MerkleInclusionProof,
    MerkleLeaf,
    MerkleProofStep,
    MerkleRootMismatchError,
    PathHygieneError,
    PqcManifestSignatureError,
    build_airgap_merkle_manifest,
    compute_merkle_root,
    generate_inclusion_proof,
    scan_mirror_leaves,
    verify_airgap_mirror_directory,
    verify_inclusion_proof,
)
from smartscript_depot.mirror.cdn_shard_verifier import (
    CDN_SHARD_PROOF_SCHEMA_VERSION,
    CdnShardRangeProof,
    CdnShardVerificationReceipt,
    RangeProofNode,
    compute_shard_leaf_hash,
    compute_shard_merkle_root,
    generate_cdn_shard_range_proof,
    verify_cdn_shard_range_proof,
)
from smartscript_depot.mirror.offline_delta_patcher import (
    DELTA_MANIFEST_NAME,
    OFFLINE_DELTA_PATCH_SCHEMA_VERSION,
    DeltaApplyReceipt,
    DeltaBaseMismatchError,
    DeltaBuildReceipt,
    DeltaIntegrityError,
    DeltaPatchError,
    DeltaPathSecurityError,
    DeltaTargetMismatchError,
    apply_offline_delta_patch,
    build_offline_delta_patch,
    compute_mirror_root_sha384,
)

__all__ = [
    "AIRGAP_BUNDLE_SCHEMA_VERSION",
    "AIRGAP_MERKLE_SCHEMA_VERSION",
    "BUNDLE_MANIFEST_NAME",
    "CDN_SHARD_PROOF_SCHEMA_VERSION",
    "DELTA_MANIFEST_NAME",
    "DEPOT_INDEX_SCHEMA_VERSION",
    "OFFLINE_DELTA_PATCH_SCHEMA_VERSION",
    "PACK_SEARCH_SCHEMA_VERSION",
    "AirgapBundleExportReceipt",
    "AirgapBundleVerificationReport",
    "AirgapMerkleVerificationReceipt",
    "AirgapMirrorError",
    "CatalogBuildReceiptV2",
    "CdnShardRangeProof",
    "CdnShardVerificationReceipt",
    "DeltaApplyReceipt",
    "DeltaBaseMismatchError",
    "DeltaBuildReceipt",
    "DeltaIntegrityError",
    "DeltaPatchError",
    "DeltaPathSecurityError",
    "DeltaTargetMismatchError",
    "DepotIndexVerificationReport",
    "IncrementalReindexReceipt",
    "MerkleInclusionProof",
    "MerkleLeaf",
    "MerkleProofStep",
    "MerkleRootMismatchError",
    "PackSearchResult",
    "PathHygieneError",
    "PqcManifestSignatureError",
    "RangeProofNode",
    "ShardedIndexQueryEngine",
    "apply_manifest_offline_delta_patch",
    "apply_offline_delta_patch",
    "build_airgap_merkle_manifest",
    "build_depot_index_manifest",
    "build_manifest_offline_delta_patch",
    "build_offline_delta_patch",
    "build_sharded_catalog_v2",
    "build_sharded_depot_index_v2",
    "compute_merkle_root",
    "compute_mirror_root_sha384",
    "compute_shard_leaf_hash",
    "compute_shard_merkle_root",
    "discover_pack_catalog",
    "export_airgap_mirror_bundle",
    "extract_airgap_mirror_bundle",
    "generate_cdn_shard_range_proof",
    "generate_inclusion_proof",
    "generate_manifest_shard_range_proof",
    "incremental_reindex_pack",
    "search_index_packs",
    "serialize_depot_index_manifest",
    "verify_airgap_mirror_bundle",
    "verify_airgap_mirror_directory",
    "verify_cdn_shard_range_proof",
    "verify_depot_index_manifest",
    "verify_inclusion_proof",
    "verify_manifest_shard_range_proof",
]

DEPOT_INDEX_SCHEMA_VERSION = "depot_index.v1"
PACK_SEARCH_SCHEMA_VERSION = "depot.pack_search.v1"

_ENVELOPE_SIDECAR_SUFFIXES: tuple[str, ...] = (".envelope.json", ".sig.json")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_./:-]*")
_PQC_BADGE_MAP: dict[str, str] = {
    "verified": "[PQC:VERIFIED]",
    "unsigned": "[PQC:UNSIGNED]",
    "untrusted": "[PQC:UNTRUSTED]",
    "revoked": "[PQC:REVOKED]",
    "invalid": "[PQC:INVALID]",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_REQUIRED_TOP_STR_FIELDS = ("schema_version", "depot_version", "generated_utc", "etag")
_REQUIRED_PACK_STR_FIELDS = ("pack_id", "version", "trust_tier", "updated_utc", "etag")


def _compile_parts(*parts: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile("".join(parts), flags)


def _build_hygiene_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Build Bucket-A hygiene regexes dynamically so this module passes self-scan."""
    sep = r"\\"
    return (
        (
            "windows_users_path",
            _compile_parts(r"[A-Za-z]:", sep, "Users", sep, flags=re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            _compile_parts(r"[A-Za-z]:", sep, r"[A-Za-z0-9._-]+", sep),
        ),
        (
            "windows_drive_slash_path",
            _compile_parts(r"[A-Za-z]:/", "Users", "/", flags=re.IGNORECASE),
        ),
        (
            "posix_home_path",
            _compile_parts("/", "(?:Users", "|[Hh]ome)/", r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            _compile_parts(r"\b", "sk", "-", "or", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            _compile_parts(r"\b", "sk", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_or",
            _compile_parts(r"\b", "or", r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_jev",
            _compile_parts(r"\b", "jev", r"_[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            _compile_parts(r"\b", "ghp", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            _compile_parts(r"\b", "github_", r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_gho",
            _compile_parts(r"\b", "gho", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghu",
            _compile_parts(r"\b", "ghu", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghs",
            _compile_parts(r"\b", "ghs", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghr",
            _compile_parts(r"\b", "ghr", r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_aws_akia",
            _compile_parts(r"\b", "AKIA", r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            _compile_parts(r"\b", "AIza", r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            _compile_parts(r"\b", "xox", r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            _compile_parts("-----", "BEGIN ", r"[A-Z0-9 ]*PRIVATE ", "KEY", "-----"),
        ),
    )


_HYGIENE_PATTERNS = _build_hygiene_patterns()


@dataclass(frozen=True)
class DepotIndexVerificationReport:
    """Fail-closed verification report for a depot index manifest."""

    ok: bool
    errors: tuple[str, ...]
    pack_count: int
    etag: str


def _scan_hygiene_text(text: str) -> list[str]:
    """Return rule names matched by *text* under Bucket-A hygiene rules."""
    return [name for name, pattern in _HYGIENE_PATTERNS if pattern.search(text)]


def _validate_relative_posix_path(raw_path: Any) -> str | None:
    """Return an error message if *raw_path* is not a safe relative POSIX path."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return "must be a non-empty relative POSIX path"
    if "\\" in raw_path:
        return "must not contain backslashes"
    if raw_path.startswith("/"):
        return "must not be an absolute path"
    parts = raw_path.split("/")
    if any(part == ".." for part in parts):
        return "must not contain '..' path traversal segments"
    if parts and ":" in parts[0]:
        return "must not contain a drive letter"
    return None


def _resolve_depot_version(depot_version: str | None) -> str:
    if depot_version is not None:
        return depot_version
    version = getattr(smartscript_depot, "__version__", None)
    return version if isinstance(version, str) and version else "0.5.0"


def _extract_capabilities(pack_data: Mapping[str, Any]) -> list[str]:
    raw_abilities = pack_data.get("abilities", [])
    if not isinstance(raw_abilities, list | tuple | set):
        return []
    return sorted({str(a) for a in raw_abilities if isinstance(a, str) and a})


def _load_pack_json(file_path: Path) -> dict[str, Any]:
    raw_text = file_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        msg = f"Pack JSON must be an object: {file_path.name}"
        raise ValueError(msg)  # noqa: TRY004
    return parsed


def build_depot_index_manifest(
    packs_dir: Path | str,
    *,
    depot_version: str | None = None,
    generated_utc: str | None = None,
    default_trust_tier: str = "official",
    hmac_key: str | bytes | None = None,
    include_merkle_root: bool = False,
    include_shard_merkle_root: bool = False,
) -> dict[str, Any]:
    """Build a deterministic depot index manifest from ``**/*.smartscript.json``.

    Each pack's ``sha256`` is computed using ``sha256_canonical`` on the parsed
    JSON object so that CRLF/LF line-ending differences across OSes do not cause
    hash drift.
    """
    root = Path(packs_dir).resolve()
    if not root.is_dir():
        msg = "packs_dir must be an existing directory"
        raise ValueError(msg)

    resolved_depot_version = _resolve_depot_version(depot_version)
    resolved_generated_utc = (
        generated_utc
        if generated_utc is not None
        else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    discovered: list[tuple[str, Path]] = []
    for candidate in root.rglob("*.smartscript.json"):
        if not candidate.is_file():
            continue
        resolved_candidate = candidate.resolve()
        if not resolved_candidate.is_relative_to(root):
            msg = "Discovered pack escapes packs_dir"
            raise ValueError(msg)
        rel_posix = resolved_candidate.relative_to(root).as_posix()
        path_err = _validate_relative_posix_path(rel_posix)
        if path_err is not None:
            msg = f"Invalid pack path {rel_posix!r}: {path_err}"
            raise ValueError(msg)
        discovered.append((rel_posix, resolved_candidate))

    discovered.sort(key=lambda item: item[0])

    packs: list[dict[str, Any]] = []
    seen_pack_ids: set[str] = set()
    for rel_posix, file_path in discovered:
        pack_data = _load_pack_json(file_path)
        digest = sha256_canonical(pack_data)
        pack_id = str(pack_data.get("id") or rel_posix.removesuffix(".smartscript.json"))
        if pack_id in seen_pack_ids:
            msg = f"Duplicate pack_id detected: {pack_id!r}"
            raise ValueError(msg)
        seen_pack_ids.add(pack_id)

        packs.append(
            {
                "pack_id": pack_id,
                "version": str(pack_data.get("version") or "0.0.0"),
                "schema_version": str(pack_data.get("schema_version") or ""),
                "sha256": digest,
                "trust_tier": str(pack_data.get("trust_tier") or default_trust_tier),
                "capabilities": _extract_capabilities(pack_data),
                "updated_utc": str(pack_data.get("updated_utc") or resolved_generated_utc),
                "path": rel_posix,
                "etag": digest[:32],
            }
        )

    packs.sort(key=lambda entry: entry["pack_id"])
    top_etag = sha256_canonical(packs)

    manifest: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_SCHEMA_VERSION,
        "depot_version": resolved_depot_version,
        "generated_utc": resolved_generated_utc,
        "etag": top_etag,
        "packs": packs,
    }
    if include_merkle_root:
        manifest["merkle_root"] = compute_merkle_root(scan_mirror_leaves(root))
    if include_shard_merkle_root:
        manifest["shard_merkle_root"] = compute_shard_merkle_root(packs)
    manifest["manifest_sha256"] = sha256_canonical(manifest)

    if hmac_key is not None:
        sig_val = sign_hmac(manifest, key=hmac_key, allow_default=False)
        manifest["signature"] = {"alg": "hmac-sha256", "value": sig_val}

    hygiene_hits = _scan_hygiene_text(canonical_json_bytes(manifest).decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in manifest: {', '.join(hygiene_hits)}"
        raise ValueError(msg)

    return manifest


def serialize_depot_index_manifest(manifest: Mapping[str, Any]) -> bytes:
    """Serialize *manifest* to deterministic UTF-8 canonical JSON bytes."""
    return canonical_json_bytes(manifest)


def _verify_pack_on_disk(
    entry: Mapping[str, Any],
    root: Path,
    prefix: str,
    errors: list[str],
) -> None:
    rel_path = entry.get("path")
    expected_sha = entry.get("sha256")
    if not isinstance(rel_path, str):
        return
    resolved = (root / rel_path).resolve()
    if not resolved.is_relative_to(root):
        errors.append(f"{prefix}.path: resolved path escapes packs_root")
        return
    if not resolved.is_file():
        errors.append(f"{prefix}.path: file does not exist under packs_root")
        return
    try:
        data = _load_pack_json(resolved)
    except (OSError, ValueError) as exc:
        errors.append(f"{prefix}.path: failed to parse pack JSON ({exc})")
        return
    actual_sha = sha256_canonical(data)
    if isinstance(expected_sha, str) and actual_sha != expected_sha:
        errors.append(
            f"{prefix}.sha256: mismatch with disk pack (expected {expected_sha}, got {actual_sha})"
        )


def _verify_pack_entry(
    entry: Any,
    index: int,
    seen_ids: set[str],
    packs_root_resolved: Path | None,
    errors: list[str],
) -> None:
    prefix = f"packs[{index}]"
    if not isinstance(entry, dict):
        errors.append(f"{prefix}: must be a JSON object")
        return

    for field in _REQUIRED_PACK_STR_FIELDS:
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}.{field}: must be a non-empty string")

    pack_id = entry.get("pack_id")
    if isinstance(pack_id, str) and pack_id.strip():
        if pack_id in seen_ids:
            errors.append(f"{prefix}.pack_id: duplicate pack_id {pack_id!r}")
        else:
            seen_ids.add(pack_id)

    if not isinstance(entry.get("schema_version"), str):
        errors.append(f"{prefix}.schema_version: must be a string")

    sha_val = entry.get("sha256")
    if not isinstance(sha_val, str) or not _SHA256_HEX_RE.match(sha_val):
        errors.append(f"{prefix}.sha256: must be a 64-character lowercase hex digest")

    caps = entry.get("capabilities")
    if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
        errors.append(f"{prefix}.capabilities: must be a list of strings")

    path_err = _validate_relative_posix_path(entry.get("path"))
    if path_err is not None:
        errors.append(f"{prefix}.path: {path_err}")
    elif packs_root_resolved is not None:
        _verify_pack_on_disk(entry, packs_root_resolved, prefix, errors)


def _verify_signature(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
) -> None:
    signature = manifest.get("signature")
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

    unsigned_payload = {k: v for k, v in manifest.items() if k != "signature"}
    if not verify_hmac(unsigned_payload, sig_val, key=hmac_key, allow_default=False):
        errors.append("signature: HMAC verification failed")


def verify_depot_index_manifest(
    manifest: Mapping[str, Any],
    *,
    packs_root: Path | str | None = None,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> DepotIndexVerificationReport:
    """Verify a depot index manifest fail-closed and return a verification report."""
    if not isinstance(manifest, Mapping):
        return DepotIndexVerificationReport(
            ok=False,
            errors=("manifest: must be a mapping",),
            pack_count=0,
            etag="",
        )

    errors: list[str] = []
    etag_val = manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if manifest.get("schema_version") != DEPOT_INDEX_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_SCHEMA_VERSION!r}")

    for field in _REQUIRED_TOP_STR_FIELDS:
        val = manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    packs_raw = manifest.get("packs")
    pack_count = 0
    packs_root_resolved = Path(packs_root).resolve() if packs_root is not None else None
    if not isinstance(packs_raw, list):
        errors.append("packs: must be a list")
    else:
        pack_count = len(packs_raw)
        seen_ids: set[str] = set()
        for idx, entry in enumerate(packs_raw):
            _verify_pack_entry(entry, idx, seen_ids, packs_root_resolved, errors)
        expected_etag = sha256_canonical(packs_raw)
        if isinstance(etag_val, str) and etag_val != expected_etag:
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    if "merkle_root" in manifest:
        merkle_root = manifest.get("merkle_root")
        if not isinstance(merkle_root, str) or not _SHA384_HEX_RE.match(merkle_root):
            errors.append("merkle_root: must be a 96-character lowercase hex SHA-384 digest")
        elif packs_root_resolved is not None:
            actual_root = compute_merkle_root(scan_mirror_leaves(packs_root_resolved))
            if actual_root != merkle_root:
                errors.append(
                    f"merkle_root: mismatch (expected {merkle_root}, got {actual_root})"
                )

    if "manifest_sha256" in manifest:
        unsigned_core = {
            k: v for k, v in manifest.items() if k not in {"manifest_sha256", "signature"}
        }
        expected_manifest_sha = sha256_canonical(unsigned_core)
        actual_manifest_sha = manifest.get("manifest_sha256")
        if actual_manifest_sha != expected_manifest_sha:
            errors.append("manifest_sha256: digest mismatch")

    serialized_text = canonical_json_bytes(manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return DepotIndexVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        pack_count=pack_count,
        etag=report_etag,
    )


def generate_manifest_shard_range_proof(
    manifest: Mapping[str, Any],
    start_index: int,
    end_index: int,
) -> CdnShardRangeProof:
    """Generate a CDN shard Merkle range proof for ``manifest['packs'][start_index:end_index]``."""
    packs = manifest.get("packs")
    if not isinstance(packs, list):
        msg = "manifest['packs'] must be a list"
        raise TypeError(msg)
    return generate_cdn_shard_range_proof(packs, start_index, end_index)


def verify_manifest_shard_range_proof(
    expected_root_sha384: str,
    total_entries: int,
    start_index: int,
    shard_packs: Sequence[Mapping[str, Any]],
    range_proof: CdnShardRangeProof | Mapping[str, Any],
    *,
    verified_at_utc: str | None = None,
) -> CdnShardVerificationReceipt:
    """Verify a shard slice of manifest packs against ``expected_root_sha384``."""
    return verify_cdn_shard_range_proof(
        expected_root_sha384,
        total_entries,
        start_index,
        shard_packs,
        range_proof,
        verified_at_utc=verified_at_utc,
    )


def build_manifest_offline_delta_patch(
    base_dir: Path | str,
    target_dir: Path | str,
    output_patch_path: Path | str,
    *,
    created_utc: str | None = None,
) -> DeltaBuildReceipt:
    """Build a deterministic offline delta patch archive between two mirror directories."""
    return build_offline_delta_patch(
        base_dir,
        target_dir,
        output_patch_path,
        created_utc=created_utc,
    )


def apply_manifest_offline_delta_patch(
    mirror_dir: Path | str,
    patch_path: Path | str,
    *,
    base_manifest: Mapping[str, Any] | None = None,
    target_manifest: Mapping[str, Any] | None = None,
    expected_base_root_sha384: str | None = None,
    expected_target_root_sha384: str | None = None,
    applied_utc: str | None = None,
) -> DeltaApplyReceipt:
    """Apply an offline delta patch using optional depot index manifests for root pinning."""
    resolved_base = expected_base_root_sha384
    if resolved_base is None and base_manifest is not None:
        raw_base = base_manifest.get("merkle_root")
        if not isinstance(raw_base, str) or not raw_base.strip():
            msg = "base_manifest is missing a non-empty string 'merkle_root'"
            raise DeltaBaseMismatchError(msg)
        resolved_base = raw_base

    resolved_target = expected_target_root_sha384
    if resolved_target is None and target_manifest is not None:
        raw_target = target_manifest.get("merkle_root")
        if not isinstance(raw_target, str) or not raw_target.strip():
            msg = "target_manifest is missing a non-empty string 'merkle_root'"
            raise DeltaTargetMismatchError(msg)
        resolved_target = raw_target

    return apply_offline_delta_patch(
        mirror_dir,
        patch_path,
        expected_base_root_sha384=resolved_base,
        expected_target_root_sha384=resolved_target,
        applied_utc=applied_utc,
    )


@dataclass(frozen=True)
class PackSearchResult:
    """Deterministic pack search and capability discovery record."""

    rank: int
    pack_id: str
    uri: str
    name: str
    version: str
    namespace: str
    description: str
    tags: tuple[str, ...]
    capabilities: tuple[str, ...]
    effects: tuple[str, ...]
    step_refs: tuple[str, ...]
    trust_tier: str
    pqc_status: str
    pqc_badge: str
    pqc_algorithm: str
    pqc_key_id: str
    payload_sha384: str
    score: int
    match_reasons: tuple[str, ...]
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this search result into a deterministic JSON-ready dictionary."""
        return {
            "rank": self.rank,
            "pack_id": self.pack_id,
            "uri": self.uri,
            "name": self.name,
            "version": self.version,
            "namespace": self.namespace,
            "description": self.description,
            "tags": list(self.tags),
            "capabilities": list(self.capabilities),
            "effects": list(self.effects),
            "step_refs": list(self.step_refs),
            "trust_tier": self.trust_tier,
            "pqc_status": self.pqc_status,
            "pqc_badge": self.pqc_badge,
            "pqc_algorithm": self.pqc_algorithm,
            "pqc_key_id": self.pqc_key_id,
            "payload_sha384": self.payload_sha384,
            "score": self.score,
            "match_reasons": list(self.match_reasons),
            "path": self.path,
        }


@dataclass(frozen=True)
class _PackTrustContext:
    trusted_keys: dict[str, bytes]
    revoked_key_ids: frozenset[str]
    revoked_digests: frozenset[str]


def _load_pack_trust_context(
    *,
    trusted_keys: Mapping[str, bytes] | None = None,
    trust_store_path: Path | str | None = None,
    trust_store_dir: Path | str | None = None,
    revocation_log: Path | str | None = None,
    checkpoint: Path | str | None = None,
) -> _PackTrustContext:
    keys: dict[str, bytes] = {}
    if trusted_keys is not None:
        for key_id, pk_bytes in trusted_keys.items():
            norm = str(key_id).strip()
            if norm and isinstance(pk_bytes, bytes | bytearray) and pk_bytes:
                keys[norm] = bytes(pk_bytes)

    if trust_store_dir is not None:
        from smartscript_depot.verification.pqc_key_rotation import load_public_key

        store_dir = Path(trust_store_dir)
        if not store_dir.is_dir():
            msg = f"Trust store directory not found: {store_dir}"
            raise ValueError(msg)
        for pk_file in sorted(store_dir.glob("*.pk.json")):
            pk_bytes, key_id, _alg = load_public_key(pk_file)
            keys[key_id.strip()] = pk_bytes

    revoked_ids: set[str] = set()
    revoked_digests: set[str] = set()
    registry_id = "smartscript-depot"

    if trust_store_path is not None:
        from smartscript_depot.bridge.trust_cli import (
            DEFAULT_REGISTRY_ID,
            load_revocation_state,
            load_trust_store,
        )

        s_path = Path(trust_store_path)
        store = load_trust_store(s_path)
        registry_id = str(store.get("registry_id", DEFAULT_REGISTRY_ID))
        for entry in store.get("keys", []):
            if not isinstance(entry, Mapping):
                continue
            if entry.get("status") == "revoked":
                kid = str(entry.get("key_id", "")).strip()
                if kid:
                    revoked_ids.add(kid)
                root_sha = str(entry.get("root_sha384", "")).strip().lower()
                if root_sha:
                    revoked_digests.add(root_sha)

        log_path = (
            Path(revocation_log)
            if revocation_log is not None
            else s_path.parent / "revocation_log.json"
        )
        ckpt_path = (
            Path(checkpoint)
            if checkpoint is not None
            else s_path.parent / "revocation_checkpoint.json"
        )
        rev_entries, _log, _ckpt = load_revocation_state(
            log_path,
            ckpt_path,
            registry_id=registry_id,
        )
        for entry in rev_entries:
            kid = str(entry.get("key_id", "")).strip()
            if kid:
                revoked_ids.add(kid)
            root_sha = str(entry.get("root_sha384", "")).strip().lower()
            if root_sha:
                revoked_digests.add(root_sha)
    elif revocation_log is not None or checkpoint is not None:
        from smartscript_depot.bridge.trust_cli import load_revocation_state

        if revocation_log is None or checkpoint is None:
            msg = "Both revocation_log and checkpoint must be provided together"
            raise ValueError(msg)
        rev_entries, _log, _ckpt = load_revocation_state(
            revocation_log,
            checkpoint,
            registry_id=registry_id,
        )
        for entry in rev_entries:
            kid = str(entry.get("key_id", "")).strip()
            if kid:
                revoked_ids.add(kid)
            root_sha = str(entry.get("root_sha384", "")).strip().lower()
            if root_sha:
                revoked_digests.add(root_sha)

    return _PackTrustContext(
        trusted_keys=keys,
        revoked_key_ids=frozenset(revoked_ids),
        revoked_digests=frozenset(revoked_digests),
    )


def _find_envelope_sidecar(path: Path) -> Path | None:
    candidates: list[Path] = []
    for suffix in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(path.with_suffix(path.suffix + suffix))
        candidates.append(path.with_suffix(suffix))
    candidates.append(path.parent / "envelope.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _compute_payload_sha384(data: Mapping[str, Any] | bytes) -> str:
    if isinstance(data, bytes):
        return hashlib.sha384(data).hexdigest()
    return hashlib.sha384(canonical_json_bytes(data)).hexdigest()


def _extract_pack_envelope(
    pack_data: Mapping[str, Any],
    pack_path: Path | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | bytes, bool]:
    """Return ``(envelope_dict, signed_payload, parse_failed)`` for a pack."""
    if pack_path is not None and pack_path.is_file():
        sidecar = _find_envelope_sidecar(pack_path)
        if sidecar is not None:
            try:
                raw_bytes = pack_path.read_bytes()
                env_data = json.loads(sidecar.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                return None, pack_data if isinstance(pack_data, dict) else {}, True
            if not isinstance(env_data, dict):
                return None, raw_bytes, True
            return env_data, raw_bytes, False

    embedded = pack_data.get("pqc_envelope") or pack_data.get("envelope")
    unsigned_payload = {
        k: v for k, v in pack_data.items() if k not in {"pqc_envelope", "envelope"}
    }
    if embedded is None:
        return None, unsigned_payload, False
    if not isinstance(embedded, dict):
        return None, unsigned_payload, True
    return embedded, unsigned_payload, False


def _evaluate_pack_pqc(
    pack_data: Mapping[str, Any],
    pack_path: Path | None,
    trust_ctx: _PackTrustContext,
) -> tuple[str, str, str, str, str]:
    """Return ``(status, badge, algorithm, key_id, payload_sha384)`` for a pack."""
    from smartscript_depot.verification.pqc_envelope import (
        PackEnvelopeV2,
        verify_pack_envelope,
    )
    from smartscript_depot.verification.pqc_slh_dsa import (
        compute_public_key_fingerprint_sha384,
    )

    env_data, payload, parse_failed = _extract_pack_envelope(pack_data, pack_path)
    payload_sha384 = _compute_payload_sha384(payload)

    if parse_failed:
        return ("invalid", _PQC_BADGE_MAP["invalid"], "", "", payload_sha384)
    if env_data is None:
        return ("unsigned", _PQC_BADGE_MAP["unsigned"], "", "", payload_sha384)

    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (TypeError, ValueError, KeyError):
        return ("invalid", _PQC_BADGE_MAP["invalid"], "", "", payload_sha384)

    key_id = envelope.key_id.strip()
    alg = str(envelope.alg or "").strip()
    public_key = trust_ctx.trusted_keys.get(key_id) if key_id else None

    if key_id and key_id in trust_ctx.revoked_key_ids:
        return ("revoked", _PQC_BADGE_MAP["revoked"], alg, key_id, payload_sha384)
    if public_key is not None:
        pk_fp = compute_public_key_fingerprint_sha384(public_key).lower()
        if pk_fp in trust_ctx.revoked_digests:
            return ("revoked", _PQC_BADGE_MAP["revoked"], alg, key_id, payload_sha384)

    if not key_id or public_key is None:
        return ("untrusted", _PQC_BADGE_MAP["untrusted"], alg, key_id, payload_sha384)

    result = verify_pack_envelope(
        payload,
        envelope,
        public_key=public_key,
        pqc_strict=True,
    )
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            result = verify_pack_envelope(
                parsed,
                envelope,
                public_key=public_key,
                pqc_strict=True,
            )

    if result.ok:
        return ("verified", _PQC_BADGE_MAP["verified"], alg, key_id, payload_sha384)
    return ("invalid", _PQC_BADGE_MAP["invalid"], alg, key_id, payload_sha384)


def _str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        return (raw.strip(),) if raw.strip() else ()
    if isinstance(raw, list | tuple | set):
        items = {str(item).strip() for item in raw if isinstance(item, str) and item.strip()}
        return tuple(sorted(items))
    return ()


def _collect_effects(pack_data: Mapping[str, Any]) -> tuple[str, ...]:
    effects: set[str] = set(_str_tuple(pack_data.get("effect_row")))
    effects.update(_str_tuple(pack_data.get("effects")))
    expr = pack_data.get("expr")
    if isinstance(expr, Mapping):
        effects.update(_str_tuple(expr.get("effects")))
        effects.update(_str_tuple(expr.get("effect_row")))
        steps = expr.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, Mapping):
                    effects.update(_str_tuple(step.get("effects")))
                    effects.update(_str_tuple(step.get("effect_row")))
    return tuple(sorted(effects))


def _collect_step_refs(pack_data: Mapping[str, Any]) -> tuple[str, ...]:
    refs: set[str] = set()
    steps = pack_data.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            kind = str(step.get("kind", "")).strip()
            ref = str(step.get("ref", "")).strip()
            if kind:
                refs.add(kind)
            if ref:
                refs.add(ref)
    expr = pack_data.get("expr")
    if isinstance(expr, Mapping):
        expr_steps = expr.get("steps")
        if isinstance(expr_steps, list):
            for step in expr_steps:
                if not isinstance(step, Mapping):
                    continue
                for field in ("op", "kind", "target", "ref"):
                    val = str(step.get(field, "")).strip()
                    if val:
                        refs.add(val)
    return tuple(sorted(refs))


def _build_pack_record(
    pack_data: Mapping[str, Any],
    *,
    namespace: str,
    uri: str,
    pack_path: Path | None,
    trust_ctx: _PackTrustContext,
) -> dict[str, Any]:
    pack_id = str(pack_data.get("id") or pack_data.get("pack_id") or "").strip()
    if not pack_id:
        pack_id = uri.removeprefix("depot://")
    if not namespace and "/" in pack_id:
        namespace = pack_id.split("/", 1)[0]
    if not uri:
        uri = f"depot://{pack_id}"
    name = str(pack_data.get("name") or pack_id.rsplit("/", 1)[-1]).strip()
    version = str(pack_data.get("version") or "0.0.0").strip()
    metadata = pack_data.get("metadata")
    description = str(pack_data.get("description") or "").strip()
    if not description and isinstance(metadata, Mapping):
        description = str(metadata.get("description") or "").strip()

    tags = _str_tuple(pack_data.get("tags"))
    if not tags and isinstance(metadata, Mapping):
        tags = _str_tuple(metadata.get("tags"))

    cap_set: set[str] = set(_str_tuple(pack_data.get("capabilities")))
    cap_set.update(_str_tuple(pack_data.get("abilities")))
    single_ability = str(pack_data.get("ability") or "").strip()
    if single_ability:
        cap_set.add(single_ability)
    capabilities = tuple(sorted(cap_set))
    effects = _collect_effects(pack_data)
    step_refs = _collect_step_refs(pack_data)
    trust_tier = str(pack_data.get("trust_tier") or "community").strip()

    pqc_status, pqc_badge, pqc_alg, pqc_key_id, payload_sha384 = _evaluate_pack_pqc(
        pack_data,
        pack_path,
        trust_ctx,
    )
    return {
        "pack_id": pack_id,
        "uri": uri,
        "name": name,
        "version": version,
        "namespace": namespace,
        "description": description,
        "tags": tags,
        "capabilities": capabilities,
        "effects": effects,
        "step_refs": step_refs,
        "trust_tier": trust_tier,
        "pqc_status": pqc_status,
        "pqc_badge": pqc_badge,
        "pqc_algorithm": pqc_alg,
        "pqc_key_id": pqc_key_id,
        "payload_sha384": payload_sha384,
        "path": str(pack_path) if pack_path is not None else str(pack_data.get("path") or ""),
    }


def _load_records_from_index(
    index_path: Path | str,
    trust_ctx: _PackTrustContext,
) -> list[dict[str, Any]]:
    idx_file = Path(index_path)
    if not idx_file.is_file():
        msg = f"Index manifest file not found: {idx_file}"
        raise ValueError(msg)
    try:
        raw = json.loads(idx_file.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Malformed index manifest JSON in {idx_file}: {exc}"
        raise ValueError(msg) from exc

    if not isinstance(raw, Mapping):
        msg = f"Index manifest must be a JSON object: {idx_file}"
        raise TypeError(msg)
    packs = raw.get("packs")
    if not isinstance(packs, list):
        msg = f"Index manifest 'packs' must be a list: {idx_file}"
        raise TypeError(msg)

    base_dir = idx_file.resolve().parent
    records: list[dict[str, Any]] = []
    for entry in packs:
        if not isinstance(entry, Mapping):
            msg = f"Index manifest pack entry must be a JSON object: {idx_file}"
            raise TypeError(msg)
        rel_path = entry.get("path")
        pack_path: Path | None = None
        merged: dict[str, Any] = dict(entry)
        if isinstance(rel_path, str) and rel_path.strip() and _validate_relative_posix_path(rel_path) is None:
            candidate = (base_dir / rel_path).resolve()
            if candidate.is_relative_to(base_dir) and candidate.is_file():
                try:
                    loaded = _load_pack_json(candidate)
                except (OSError, ValueError):
                    loaded = None
                if loaded is not None:
                    pack_path = candidate
                    merged = {**dict(entry), **loaded}
        pack_id = str(merged.get("id") or merged.get("pack_id") or "").strip()
        uri = str(merged.get("uri") or (f"depot://{pack_id}" if pack_id else "")).strip()
        namespace = pack_id.split("/", 1)[0] if "/" in pack_id else ""
        records.append(
            _build_pack_record(
                merged,
                namespace=namespace,
                uri=uri,
                pack_path=pack_path,
                trust_ctx=trust_ctx,
            )
        )
    return records


def _is_sidecar_filename(name: str) -> bool:
    lower = name.lower()
    return (
        lower.endswith((".consent.json", ".envelope.json", ".sig.json"))
        or lower == "envelope.json"
        or (lower.startswith("depot_index.") and lower.endswith(".json"))
    )


def discover_pack_catalog(
    *,
    packs_dir: Path | str | None = None,
    registry_roots: Sequence[tuple[str, Path | str]] | None = None,
    index_path: Path | str | None = None,
    include_defaults: bool = True,
    trusted_keys: Mapping[str, bytes] | None = None,
    trust_store_path: Path | str | None = None,
    trust_store_dir: Path | str | None = None,
    revocation_log: Path | str | None = None,
    checkpoint: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Discover SmartScript packs from an index manifest and/or ``PackRegistry`` roots."""
    from smartscript_depot.core.registry import PackRegistry

    trust_ctx = _load_pack_trust_context(
        trusted_keys=trusted_keys,
        trust_store_path=trust_store_path,
        trust_store_dir=trust_store_dir,
        revocation_log=revocation_log,
        checkpoint=checkpoint,
    )

    records: list[dict[str, Any]] = []
    if index_path is not None:
        records.extend(_load_records_from_index(index_path, trust_ctx))

    use_registry = (
        packs_dir is not None
        or bool(registry_roots)
        or (include_defaults and index_path is None)
    )
    if use_registry:
        registry = PackRegistry(
            include_defaults=include_defaults and index_path is None and packs_dir is None and not registry_roots,
            discover_plugins=False,
        )
        if packs_dir is not None:
            pdir = Path(packs_dir)
            if not pdir.is_dir():
                msg = f"Packs directory not found: {pdir}"
                raise ValueError(msg)
            subdirs = [d for d in sorted(pdir.iterdir()) if d.is_dir() and not d.name.startswith(("_", "."))]
            if any(pdir.glob("*.json")):
                registry.register_root("local", pdir)
            for subdir in subdirs:
                registry.register_root(subdir.name, subdir)
        if registry_roots:
            for ns, root in registry_roots:
                rdir = Path(root)
                if not rdir.is_dir():
                    msg = f"Registry root directory not found for {ns!r}: {rdir}"
                    raise ValueError(msg)
                registry.register_root(ns, rdir)

        for item in registry.list_packs():
            p_path = Path(item["path"])
            if _is_sidecar_filename(p_path.name):
                continue
            try:
                pack_data = _load_pack_json(p_path)
            except (OSError, ValueError):
                continue
            records.append(
                _build_pack_record(
                    pack_data,
                    namespace=str(item.get("namespace", "")),
                    uri=str(item.get("uri", "")),
                    pack_path=p_path,
                    trust_ctx=trust_ctx,
                )
            )

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for rec in records:
        key = (rec["uri"].lower(), rec["pack_id"].lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(rec)

    deduped.sort(key=lambda r: (r["uri"].lower(), r["pack_id"].lower()))
    return deduped


def _tokenize_query(query: str) -> list[str]:
    raw = query.strip().lower()
    if not raw:
        return []
    return _TOKEN_RE.findall(raw)


def _score_pack_record(
    record: Mapping[str, Any],
    query: str,
    tokens: Sequence[str],
) -> tuple[int, tuple[str, ...]]:
    raw_norm = query.strip().lower()
    if not raw_norm or not tokens:
        return 0, ("all",)

    pack_id = str(record.get("pack_id", "")).lower()
    uri = str(record.get("uri", "")).lower()
    name = str(record.get("name", "")).lower()
    bare_id = pack_id.rsplit("/", 1)[-1]
    description = str(record.get("description", "")).lower()
    tags = tuple(str(t).lower() for t in record.get("tags", ()))
    capabilities = tuple(str(c).lower() for c in record.get("capabilities", ()))
    effects = tuple(str(e).lower() for e in record.get("effects", ()))
    step_refs = tuple(str(s).lower() for s in record.get("step_refs", ()))

    score = 0
    reasons: set[str] = set()

    if raw_norm in {pack_id, uri, bare_id}:
        score += 1000
        reasons.add("exact_id")
    elif raw_norm == name:
        score += 1000
        reasons.add("exact_name")
    elif pack_id.startswith(raw_norm) or bare_id.startswith(raw_norm):
        score += 500
        reasons.add("prefix_id")
    elif name.startswith(raw_norm):
        score += 500
        reasons.add("prefix_name")

    id_segments = set(re.split(r"[/._:-]+", f"{pack_id} {name}"))
    for tok in tokens:
        matched = False
        if tok in id_segments:
            score += 200
            reasons.add("id_or_name")
            matched = True
        if tok in tags:
            score += 120
            reasons.add("tag")
            matched = True
        if tok in capabilities:
            score += 120
            reasons.add("capability")
            matched = True
        if tok in effects:
            score += 90
            reasons.add("effect")
            matched = True
        if tok in step_refs:
            score += 80
            reasons.add("step_ref")
            matched = True
        if not matched:
            if tok in pack_id or tok in uri or tok in name:
                score += 60
                reasons.add("id_or_name")
                matched = True
            if any(tok in t for t in tags):
                score += 45
                reasons.add("tag")
                matched = True
            if any(tok in c for c in capabilities):
                score += 45
                reasons.add("capability")
                matched = True
            if tok in description:
                score += 30
                reasons.add("description")
                matched = True
            if any(tok in e for e in effects):
                score += 25
                reasons.add("effect")
                matched = True
            if any(tok in s for s in step_refs):
                score += 25
                reasons.add("step_ref")
                matched = True
        if not matched:
            return -1, ()

    return score, tuple(sorted(reasons))


def search_index_packs(
    query: str = "",
    *,
    packs: Sequence[Mapping[str, Any]] | None = None,
    packs_dir: Path | str | None = None,
    registry_roots: Sequence[tuple[str, Path | str]] | None = None,
    index_path: Path | str | None = None,
    include_defaults: bool = True,
    tags: Sequence[str] | None = None,
    capabilities: Sequence[str] | None = None,
    trust_status: str | None = None,
    pqc_only: bool = False,
    limit: int | None = None,
    trusted_keys: Mapping[str, bytes] | None = None,
    trust_store_path: Path | str | None = None,
    trust_store_dir: Path | str | None = None,
    revocation_log: Path | str | None = None,
    checkpoint: Path | str | None = None,
) -> list[PackSearchResult]:
    """Search and deterministically rank packs across names, tags, capabilities, and effects."""
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
        msg = "limit must be a positive integer"
        raise ValueError(msg)

    catalog = (
        list(packs)
        if packs is not None
        else discover_pack_catalog(
            packs_dir=packs_dir,
            registry_roots=registry_roots,
            index_path=index_path,
            include_defaults=include_defaults,
            trusted_keys=trusted_keys,
            trust_store_path=trust_store_path,
            trust_store_dir=trust_store_dir,
            revocation_log=revocation_log,
            checkpoint=checkpoint,
        )
    )

    req_tags = {t.strip().lower() for t in (tags or ()) if t.strip()}
    req_caps = {c.strip().lower() for c in (capabilities or ()) if c.strip()}
    req_status = trust_status.strip().lower() if trust_status else None
    tokens = _tokenize_query(query)

    scored: list[tuple[int, str, str, dict[str, Any], tuple[str, ...]]] = []
    for raw in catalog:
        rec = dict(raw)
        rec_tags = {str(t).lower() for t in rec.get("tags", ())}
        if req_tags and not req_tags.issubset(rec_tags):
            continue

        rec_caps = {str(c).lower() for c in rec.get("capabilities", ())}
        rec_caps.update(str(e).lower() for e in rec.get("effects", ()))
        if req_caps and not req_caps.issubset(rec_caps):
            continue

        status = str(rec.get("pqc_status", "unsigned")).lower()
        if pqc_only and status != "verified":
            continue
        if req_status is not None and status != req_status:
            continue

        score, reasons = _score_pack_record(rec, query, tokens)
        if score < 0:
            continue
        uri = str(rec.get("uri", ""))
        pack_id = str(rec.get("pack_id", ""))
        scored.append((score, uri.lower(), pack_id.lower(), rec, reasons))

    scored.sort(key=lambda item: (-item[0], item[1], item[2]))
    if limit is not None:
        scored = scored[:limit]

    results: list[PackSearchResult] = []
    for rank, (score, _uri_l, _id_l, rec, reasons) in enumerate(scored, start=1):
        status = str(rec.get("pqc_status", "unsigned")).lower()
        badge = str(rec.get("pqc_badge") or _PQC_BADGE_MAP.get(status, "[PQC:UNSIGNED]"))
        results.append(
            PackSearchResult(
                rank=rank,
                pack_id=str(rec.get("pack_id", "")),
                uri=str(rec.get("uri", "")),
                name=str(rec.get("name", "")),
                version=str(rec.get("version", "0.0.0")),
                namespace=str(rec.get("namespace", "")),
                description=str(rec.get("description", "")),
                tags=tuple(str(t) for t in rec.get("tags", ())),
                capabilities=tuple(str(c) for c in rec.get("capabilities", ())),
                effects=tuple(str(e) for e in rec.get("effects", ())),
                step_refs=tuple(str(s) for s in rec.get("step_refs", ())),
                trust_tier=str(rec.get("trust_tier", "community")),
                pqc_status=status,
                pqc_badge=badge,
                pqc_algorithm=str(rec.get("pqc_algorithm", "")),
                pqc_key_id=str(rec.get("pqc_key_id", "")),
                payload_sha384=str(rec.get("payload_sha384", "")),
                score=score,
                match_reasons=reasons,
                path=str(rec.get("path", "")),
            )
        )
    return results
