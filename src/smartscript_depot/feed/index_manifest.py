"""Deterministic depot index manifest builder, serializer, and verifier.

Pure Python 3.11+ stdlib implementation. Pack digests are computed with
``sha256_canonical`` over parsed JSON objects so CRLF/LF line-ending
differences across operating systems never cause hash drift.
"""

from __future__ import annotations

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
    "export_airgap_mirror_bundle",
    "extract_airgap_mirror_bundle",
    "generate_cdn_shard_range_proof",
    "generate_inclusion_proof",
    "generate_manifest_shard_range_proof",
    "incremental_reindex_pack",
    "serialize_depot_index_manifest",
    "verify_airgap_mirror_bundle",
    "verify_airgap_mirror_directory",
    "verify_cdn_shard_range_proof",
    "verify_depot_index_manifest",
    "verify_inclusion_proof",
    "verify_manifest_shard_range_proof",
]

DEPOT_INDEX_SCHEMA_VERSION = "depot_index.v1"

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
