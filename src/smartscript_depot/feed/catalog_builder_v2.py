"""Deterministic sharded ``depot_index.v2`` catalog builder and ETag emitter.

Pure Python 3.11+ stdlib implementation. Scans a packs directory for
``**/*.smartscript.json`` packs, verifies sibling ``*.consent.json`` SHA-256
bindings fail-closed, partitions packs by namespace, and atomically emits:

- ``<out_dir>/shards/<namespace>.json`` (per-namespace ``depot_index_shard.v2``)
- ``<out_dir>/index.v2.json`` (compact root ``depot_index.v2`` referencing shards)

When ``generated_utc`` is omitted, a deterministic epoch timestamp is used so
repeated runs on unchanged packs produce byte-for-byte identical files and
identical ETags across all namespaces.
"""

from __future__ import annotations

import hmac
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    _attach_digests,
    _build_shard_manifest,
    _extract_capabilities,
    _load_pack_json,
    _resolve_depot_version,
    _scan_hygiene_text,
    _validate_relative_posix_path,
    namespace_for_rel_path,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
)
from smartscript_depot.reporting.pack_audit_formatter import (
    PackAuditSummary,
    build_pack_audit_summary_from_entry,
    format_catalog_audit_report,
)

__all__ = [
    "DEFAULT_DETERMINISTIC_GENERATED_UTC",
    "CatalogBuildReceiptV2",
    "build_sharded_catalog_v2",
    "query_sharded_catalog_v2",
]

DEFAULT_DETERMINISTIC_GENERATED_UTC = "1970-01-01T00:00:00Z"


@dataclass(frozen=True)
class CatalogBuildReceiptV2:
    """Deterministic build receipt emitted by :func:`build_sharded_catalog_v2`."""

    shards_written: tuple[str, ...]
    packs_indexed: int
    root_etag: str
    root_sha256_canonical: str
    root_sha384_canonical: str
    shard_etags: dict[str, str]
    shard_sha256: dict[str, str]
    shard_sha384: dict[str, str]
    root_path: str
    consent_files_skipped: int
    consent_bindings_verified: int
    audit_report_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "shards_written": list(self.shards_written),
            "packs_indexed": self.packs_indexed,
            "root_etag": self.root_etag,
            "root_sha256_canonical": self.root_sha256_canonical,
            "root_sha384_canonical": self.root_sha384_canonical,
            "shard_etags": dict(self.shard_etags),
            "shard_sha256": dict(self.shard_sha256),
            "shard_sha384": dict(self.shard_sha384),
            "root_path": self.root_path,
            "consent_files_skipped": self.consent_files_skipped,
            "consent_bindings_verified": self.consent_bindings_verified,
            "audit_report_path": self.audit_report_path,
        }


def _is_consent_file(path: Path) -> bool:
    return path.name == "consent.json" or path.name.endswith(".consent.json")


def _count_consent_files(root: Path) -> int:
    seen: set[Path] = set()
    for pattern in ("*.consent.json", "consent.json"):
        for candidate in root.rglob(pattern):
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved.is_relative_to(root):
                seen.add(resolved)
    return len(seen)


def _discover_packs(root: Path) -> list[tuple[str, Path]]:
    discovered: list[tuple[str, Path]] = []
    for candidate in root.rglob("*.smartscript.json"):
        if not candidate.is_file() or _is_consent_file(candidate):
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
    return discovered


def _verify_consent_sidecar(pack_path: Path, expected_sha256: str) -> bool:
    consent_path = pack_path.with_name(f"{pack_path.stem}.consent.json")
    if not consent_path.is_file():
        return False
    try:
        raw_text = consent_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Malformed consent sidecar {consent_path.name}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(parsed, dict):
        msg = f"Consent sidecar must be a JSON object: {consent_path.name}"
        raise ValueError(msg)  # noqa: TRY004
    recorded_sha = parsed.get("pack_sha256")
    if not isinstance(recorded_sha, str) or not recorded_sha.strip():
        msg = f"Consent sidecar missing pack_sha256: {consent_path.name}"
        raise ValueError(msg)
    if recorded_sha.strip().lower() != expected_sha256:
        msg = (
            f"Consent sidecar pack_sha256 mismatch for {pack_path.name}: "
            f"expected {expected_sha256}, got {recorded_sha.strip().lower()}"
        )
        raise ValueError(msg)
    return True


def _atomic_write_bytes(target_path: Path, data: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _check_hygiene(payload_bytes: bytes, label: str) -> None:
    hygiene_hits = _scan_hygiene_text(payload_bytes.decode("utf-8"))
    if hygiene_hits:
        msg = f"Bucket-A hygiene violation in {label}: {', '.join(hygiene_hits)}"
        raise ValueError(msg)


def _index_packs_by_namespace(
    discovered: list[tuple[str, Path]],
    *,
    resolved_generated_utc: str,
    default_trust_tier: str,
    verify_consent_bindings: bool,
    consent_verified_ids: set[str] | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], int]:
    packs_by_ns: dict[str, list[dict[str, Any]]] = {}
    seen_pack_ids: set[str] = set()
    consent_bindings_verified = 0

    for rel_posix, file_path in discovered:
        pack_data = _load_pack_json(file_path)
        digest = sha256_canonical(pack_data)
        consent_verified = verify_consent_bindings and _verify_consent_sidecar(file_path, digest)

        pack_id = str(pack_data.get("id") or rel_posix.removesuffix(".smartscript.json"))
        if pack_id in seen_pack_ids:
            msg = f"Duplicate pack_id detected: {pack_id!r}"
            raise ValueError(msg)
        seen_pack_ids.add(pack_id)

        if consent_verified:
            consent_bindings_verified += 1
            if consent_verified_ids is not None:
                consent_verified_ids.add(pack_id)

        ns = namespace_for_rel_path(rel_posix)
        entry = {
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
        packs_by_ns.setdefault(ns, []).append(entry)

    return packs_by_ns, consent_bindings_verified


def build_sharded_catalog_v2(
    packs_dir: Path | str,
    out_dir: Path | str,
    *,
    depot_version: str | None = None,
    generated_utc: str | None = None,
    default_trust_tier: str = "official",
    hmac_key: str | bytes | None = None,
    verify_consent_bindings: bool = True,
    strict_hygiene: bool = True,
    emit_audit_report: bool = False,
) -> CatalogBuildReceiptV2:
    """Build and atomically emit a sharded ``depot_index.v2`` catalog on disk.

    Emits ``<out_dir>/shards/<ns>.json`` for each namespace and
    ``<out_dir>/index.v2.json`` for the compact root manifest.
    """
    root = Path(packs_dir).resolve()
    if not root.is_dir():
        msg = "packs_dir must be an existing directory"
        raise ValueError(msg)

    output_root = Path(out_dir).resolve()
    resolved_depot_version = _resolve_depot_version(depot_version)
    resolved_generated_utc = (
        generated_utc if generated_utc is not None else DEFAULT_DETERMINISTIC_GENERATED_UTC
    )
    require_sig = hmac_key is not None

    consent_files_skipped = _count_consent_files(root)
    discovered = _discover_packs(root)
    consent_verified_ids: set[str] = set()
    packs_by_ns, consent_bindings_verified = _index_packs_by_namespace(
        discovered,
        resolved_generated_utc=resolved_generated_utc,
        default_trust_tier=default_trust_tier,
        verify_consent_bindings=verify_consent_bindings,
        consent_verified_ids=consent_verified_ids,
    )

    shards_descriptors: dict[str, dict[str, Any]] = {}
    shard_payloads: list[tuple[str, bytes]] = []
    shard_etags: dict[str, str] = {}
    shard_sha256: dict[str, str] = {}
    shard_sha384: dict[str, str] = {}
    total_packs = 0

    for ns in sorted(packs_by_ns):
        shard_manifest = _build_shard_manifest(
            ns,
            packs_by_ns[ns],
            depot_version=resolved_depot_version,
            generated_utc=resolved_generated_utc,
            hmac_key=hmac_key,
        )
        shard_bytes = canonical_json_bytes(shard_manifest)
        if strict_hygiene:
            _check_hygiene(shard_bytes, f"shard {ns!r}")

        shard_report = verify_shard_manifest(
            shard_manifest,
            hmac_key=hmac_key,
            require_signature=require_sig,
        )
        if not shard_report.ok:
            msg = f"Shard {ns!r} failed self-verification: {'; '.join(shard_report.errors)}"
            raise ValueError(msg)

        shard_rel_path = f"shards/{ns}.json"
        shard_payloads.append((shard_rel_path, shard_bytes))
        shard_etags[ns] = shard_manifest["etag"]
        shard_sha256[ns] = shard_manifest["sha256_canonical"]
        shard_sha384[ns] = shard_manifest["sha384_canonical"]
        total_packs += shard_manifest["pack_count"]
        shards_descriptors[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": shard_manifest["pack_count"],
            "etag": shard_manifest["etag"],
            "sha256_canonical": shard_manifest["sha256_canonical"],
            "sha384_canonical": shard_manifest["sha384_canonical"],
            "path": shard_rel_path,
        }

    root_manifest: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": resolved_depot_version,
        "generated_utc": resolved_generated_utc,
        "shard_count": len(shards_descriptors),
        "pack_count": total_packs,
        "etag": sha256_canonical(shards_descriptors),
        "shards": shards_descriptors,
    }
    _attach_digests(root_manifest, hmac_key=hmac_key)

    root_bytes = canonical_json_bytes(root_manifest)
    if strict_hygiene:
        _check_hygiene(root_bytes, "root index.v2.json")

    root_report = verify_sharded_depot_index_v2(
        root_manifest,
        hmac_key=hmac_key,
        require_signature=require_sig,
    )
    if not root_report.ok:
        msg = f"Root index.v2.json failed self-verification: {'; '.join(root_report.errors)}"
        raise ValueError(msg)

    shards_written: list[str] = []
    for shard_rel_path, shard_bytes in shard_payloads:
        _atomic_write_bytes(output_root / shard_rel_path, shard_bytes)
        shards_written.append(shard_rel_path)

    root_rel_path = "index.v2.json"
    _atomic_write_bytes(output_root / root_rel_path, root_bytes)

    audit_report_path: str | None = None
    if emit_audit_report:
        summaries: list[PackAuditSummary] = [
            build_pack_audit_summary_from_entry(
                entry,
                namespace=ns,
                consent_verified=(entry["pack_id"] in consent_verified_ids),
                signature_verified=(True if require_sig else None),
                audited_utc=resolved_generated_utc,
            )
            for ns in sorted(packs_by_ns)
            for entry in sorted(packs_by_ns[ns], key=lambda item: item["pack_id"])
        ]
        audit_text = format_catalog_audit_report(summaries, output_format="markdown")
        audit_bytes = audit_text.encode("utf-8")
        if strict_hygiene:
            _check_hygiene(audit_bytes, "AUDIT_REPORT.md")
        audit_report_path = "AUDIT_REPORT.md"
        _atomic_write_bytes(output_root / audit_report_path, audit_bytes)

    return CatalogBuildReceiptV2(
        shards_written=tuple(shards_written),
        packs_indexed=total_packs,
        root_etag=root_manifest["etag"],
        root_sha256_canonical=root_manifest["sha256_canonical"],
        root_sha384_canonical=root_manifest["sha384_canonical"],
        shard_etags=shard_etags,
        shard_sha256=shard_sha256,
        shard_sha384=shard_sha384,
        root_path=root_rel_path,
        consent_files_skipped=consent_files_skipped,
        consent_bindings_verified=consent_bindings_verified,
        audit_report_path=audit_report_path,
    )


def _load_verified_root_manifest(
    catalog_root: Path,
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
) -> dict[str, Any]:
    root_path = catalog_root / "index.v2.json"
    if not root_path.is_file():
        msg = f"Catalog root index not found: {root_path.name}"
        raise ValueError(msg)
    try:
        root_manifest = json.loads(root_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Corrupt root index.v2.json: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(root_manifest, dict):
        msg = "Root index.v2.json must be a JSON object"
        raise ValueError(msg)  # noqa: TRY004
    root_report = verify_sharded_depot_index_v2(
        root_manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not root_report.ok:
        msg = f"Root index.v2.json failed SHA-384 verification: {'; '.join(root_report.errors)}"
        raise ValueError(msg)
    return root_manifest


def _load_verified_shard_manifest(
    catalog_root: Path,
    namespace: str,
    shard_desc: dict[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
) -> dict[str, Any]:
    shard_rel_path = shard_desc.get("path")
    path_err = _validate_relative_posix_path(shard_rel_path)
    if path_err is not None or not isinstance(shard_rel_path, str):
        msg = f"Invalid shard path for namespace {namespace!r}: {path_err}"
        raise ValueError(msg)
    shard_path = (catalog_root / shard_rel_path).resolve()
    if not shard_path.is_relative_to(catalog_root):
        msg = f"Shard path for namespace {namespace!r} escapes catalog directory"
        raise ValueError(msg)
    if not shard_path.is_file():
        msg = f"Shard file missing for namespace {namespace!r}: {shard_rel_path}"
        raise ValueError(msg)
    try:
        shard_manifest = json.loads(shard_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Corrupt shard JSON for namespace {namespace!r}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(shard_manifest, dict):
        msg = f"Shard manifest for namespace {namespace!r} must be a JSON object"
        raise ValueError(msg)  # noqa: TRY004

    expected_sha384 = shard_desc.get("sha384_canonical")
    actual_sha384 = shard_manifest.get("sha384_canonical")
    if (
        not isinstance(expected_sha384, str)
        or not isinstance(actual_sha384, str)
        or not hmac.compare_digest(expected_sha384, actual_sha384)
    ):
        msg = f"Shard {namespace!r} SHA-384 digest does not match root manifest"
        raise ValueError(msg)

    shard_report = verify_shard_manifest(
        shard_manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not shard_report.ok:
        msg = f"Shard {namespace!r} failed verification: {'; '.join(shard_report.errors)}"
        raise ValueError(msg)
    if shard_manifest.get("namespace") != namespace:
        msg = f"Shard namespace mismatch: expected {namespace!r}"
        raise ValueError(msg)
    expected_etag = shard_desc.get("etag")
    if not isinstance(expected_etag, str) or not hmac.compare_digest(
        expected_etag,
        str(shard_manifest.get("etag", "")),
    ):
        msg = f"Shard {namespace!r} ETag does not match root manifest"
        raise ValueError(msg)
    return shard_manifest


def query_sharded_catalog_v2(
    catalog_dir: Path | str,
    *,
    namespace: str,
    pack_id: str | None = None,
    capability: str | None = None,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> tuple[dict[str, Any], ...]:
    """Query a built on-disk sharded ``depot_index.v2`` catalog fail-closed.

    Reads ``index.v2.json`` and the target namespace shard from disk, verifies
    root and shard ``SHA-384`` integrity fail-closed, and returns matching pack
    entries as a tuple of dictionaries.
    """
    catalog_root = Path(catalog_dir).resolve()
    if not catalog_root.is_dir():
        msg = "catalog_dir must be an existing directory"
        raise ValueError(msg)
    if not isinstance(namespace, str) or not namespace.strip():
        msg = "namespace must be a non-empty string"
        raise ValueError(msg)

    root_manifest = _load_verified_root_manifest(
        catalog_root,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    shards = root_manifest.get("shards")
    if not isinstance(shards, dict):
        msg = "Root index.v2.json shards field must be a mapping"
        raise ValueError(msg)  # noqa: TRY004
    shard_desc = shards.get(namespace)
    if shard_desc is None:
        return ()
    if not isinstance(shard_desc, dict):
        msg = f"Invalid shard descriptor for namespace {namespace!r}"
        raise ValueError(msg)  # noqa: TRY004

    shard_manifest = _load_verified_shard_manifest(
        catalog_root,
        namespace,
        shard_desc,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    raw_packs = shard_manifest.get("packs")
    if not isinstance(raw_packs, list):
        msg = f"Shard {namespace!r} packs field must be a list"
        raise ValueError(msg)  # noqa: TRY004

    matches: list[dict[str, Any]] = []
    for entry in raw_packs:
        if not isinstance(entry, dict):
            continue
        if pack_id is not None and entry.get("pack_id") != pack_id:
            continue
        if capability is not None:
            caps = entry.get("capabilities")
            if not isinstance(caps, list) or capability not in caps:
                continue
        matches.append(dict(entry))
    return tuple(matches)
