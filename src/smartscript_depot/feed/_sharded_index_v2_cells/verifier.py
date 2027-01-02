"""Fail-closed verifiers for ``depot_index.v2`` roots, shards, and incremental deltas."""

from __future__ import annotations

import hmac
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
    verify_hmac,
)

from .models import (
    _DESCRIPTOR_TO_SHARD_FIELDS,
    _DIGEST_AND_SIG_FIELDS,
    _HEX_RE,
    _REQUIRED_PACK_STR_FIELDS,
    _REQUIRED_ROOT_STR_FIELDS,
    _REQUIRED_SHARD_STR_FIELDS,
    _SHA256_HEX_RE,
    _SHA384_HEX_RE,
    _SHARD_BINDING_FIELDS,
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    IncrementalShardVerificationReport,
    ShardedIndexVerificationReport,
    ShardVerificationReport,
    _binding_value_equal,
    _load_pack_json,
    _read_json_object,
    _resolve_shard_file,
    _scan_hygiene_text,
    _validate_namespace,
    _validate_relative_posix_path,
    sha384_canonical,
)

__all__ = [
    "verify_changed_shards_v2",
    "verify_shard_manifest",
    "verify_sharded_depot_index_v2",
]


def _verify_signature(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
    prefix: str = "",
) -> None:
    label = f"{prefix}signature" if prefix else "signature"
    signature = manifest.get("signature")
    if signature is None:
        if require_signature:
            errors.append(f"{label}: required but missing")
        elif hmac_key is not None:
            errors.append(f"{label}: missing while hmac_key was provided")
        return

    if not isinstance(signature, Mapping):
        errors.append(f"{label}: must be a mapping")
        return

    alg = signature.get("alg")
    sig_val = signature.get("value")
    if alg != "hmac-sha256":
        errors.append(f"{label}.alg: must be 'hmac-sha256'")
    if not isinstance(sig_val, str) or not sig_val or not _HEX_RE.match(sig_val):
        errors.append(f"{label}.value: must be a non-empty hex string")
        return

    if hmac_key is None:
        if require_signature:
            errors.append(f"{label}: require_signature=True requires hmac_key for verification")
        return

    unsigned_payload = {k: v for k, v in manifest.items() if k != "signature"}
    if not verify_hmac(unsigned_payload, sig_val, key=hmac_key, allow_default=False):
        errors.append(f"{label}: HMAC verification failed")


def _verify_pack_entry(
    entry: Any,
    index: int,
    seen_ids: set[str],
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


def _verify_canonical_digests(
    payload: Mapping[str, Any],
    errors: list[str],
    *,
    prefix: str = "",
) -> None:
    core = {k: v for k, v in payload.items() if k not in _DIGEST_AND_SIG_FIELDS}
    expected_256 = sha256_canonical(core)
    actual_256 = payload.get("sha256_canonical")
    if not isinstance(actual_256, str) or not _SHA256_HEX_RE.match(actual_256):
        errors.append(f"{prefix}sha256_canonical: must be a 64-character lowercase hex digest")
    elif actual_256 != expected_256:
        errors.append(f"{prefix}sha256_canonical: digest mismatch")

    expected_384 = sha384_canonical(core)
    actual_384 = payload.get("sha384_canonical")
    if not isinstance(actual_384, str) or not _SHA384_HEX_RE.match(actual_384):
        errors.append(f"{prefix}sha384_canonical: must be a 96-character lowercase hex digest")
    elif actual_384 != expected_384:
        errors.append(f"{prefix}sha384_canonical: digest mismatch")


def verify_shard_manifest(
    shard_manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> ShardVerificationReport:
    """Verify a single ``depot_index_shard.v2`` manifest fail-closed."""
    if not isinstance(shard_manifest, Mapping):
        return ShardVerificationReport(
            ok=False,
            errors=("shard_manifest: must be a mapping",),
            namespace="",
            pack_count=0,
            etag="",
        )

    errors: list[str] = []
    ns_val = shard_manifest.get("namespace")
    report_ns = ns_val if isinstance(ns_val, str) else ""
    etag_val = shard_manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if shard_manifest.get("schema_version") != DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION!r}")

    for field in _REQUIRED_SHARD_STR_FIELDS:
        val = shard_manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    packs_raw = shard_manifest.get("packs")
    pack_count = 0
    if not isinstance(packs_raw, list):
        errors.append("packs: must be a list")
    else:
        pack_count = len(packs_raw)
        if shard_manifest.get("pack_count") != pack_count:
            errors.append(f"pack_count: mismatch (expected {pack_count})")
        seen_ids: set[str] = set()
        for idx, entry in enumerate(packs_raw):
            _verify_pack_entry(entry, idx, seen_ids, errors)
        expected_etag = sha256_canonical(packs_raw)
        if isinstance(etag_val, str) and etag_val != expected_etag:
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    _verify_canonical_digests(shard_manifest, errors)

    serialized_text = canonical_json_bytes(shard_manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        shard_manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return ShardVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        namespace=report_ns,
        pack_count=pack_count,
        etag=report_etag,
    )


def _verify_shard_descriptor(
    ns: str,
    desc: Any,
    shard_manifests: Mapping[str, Any] | None,
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
) -> int:
    prefix = f"shards[{ns!r}]."
    if not isinstance(desc, Mapping):
        errors.append(f"shards[{ns!r}]: must be a mapping")
        return 0
    if desc.get("namespace") != ns:
        errors.append(f"{prefix}namespace: must match key {ns!r}")
    if desc.get("schema_version") != DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION:
        errors.append(f"{prefix}schema_version: expected {DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION!r}")
    for field in ("etag", "sha256_canonical", "sha384_canonical", "path"):
        val = desc.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}{field}: must be a non-empty string")
    path_err = _validate_relative_posix_path(desc.get("path"))
    if path_err is not None:
        errors.append(f"{prefix}path: {path_err}")

    pack_count = desc.get("pack_count")
    if not isinstance(pack_count, int) or pack_count < 0:
        errors.append(f"{prefix}pack_count: must be a non-negative int")
        pack_count = 0

    if shard_manifests is None:
        return pack_count

    if ns not in shard_manifests:
        errors.append(f"shard_manifests[{ns!r}]: missing shard manifest")
        return pack_count

    shard_report = verify_shard_manifest(
        shard_manifests[ns],
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not shard_report.ok:
        for err in shard_report.errors:
            errors.append(f"shard_manifests[{ns!r}].{err}")
        return pack_count

    shard_obj = shard_manifests[ns]
    for field in _DESCRIPTOR_TO_SHARD_FIELDS:
        if desc.get(field) != shard_obj.get(field):
            errors.append(f"{prefix}{field}: mismatch with shard_manifests[{ns!r}]")
    return shard_report.pack_count


def verify_sharded_depot_index_v2(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> ShardedIndexVerificationReport:
    """Verify a root ``depot_index.v2`` manifest (and embedded shards) fail-closed."""
    if not isinstance(manifest, Mapping):
        return ShardedIndexVerificationReport(
            ok=False,
            errors=("manifest: must be a mapping",),
            shard_count=0,
            pack_count=0,
            etag="",
        )

    errors: list[str] = []
    etag_val = manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if manifest.get("schema_version") != DEPOT_INDEX_V2_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_V2_SCHEMA_VERSION!r}")

    for field in _REQUIRED_ROOT_STR_FIELDS:
        val = manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    shards_raw = manifest.get("shards")
    shard_manifests_raw = manifest.get("shard_manifests")
    shard_manifests: Mapping[str, Any] | None = None
    if shard_manifests_raw is not None:
        if isinstance(shard_manifests_raw, Mapping):
            shard_manifests = shard_manifests_raw
        else:
            errors.append("shard_manifests: must be a mapping when present")

    shard_count = 0
    total_packs = 0
    if not isinstance(shards_raw, Mapping):
        errors.append("shards: must be a mapping")
    else:
        shard_count = len(shards_raw)
        if manifest.get("shard_count") != shard_count:
            errors.append(f"shard_count: mismatch (expected {shard_count})")
        for ns, desc in shards_raw.items():
            total_packs += _verify_shard_descriptor(
                str(ns),
                desc,
                shard_manifests,
                hmac_key=hmac_key,
                require_signature=require_signature,
                errors=errors,
            )
        if shard_manifests is not None:
            for extra_ns in sorted(set(shard_manifests) - set(shards_raw)):
                errors.append(f"shard_manifests[{extra_ns!r}]: unindexed extra shard manifest")
        if manifest.get("pack_count") != total_packs:
            errors.append(f"pack_count: mismatch (expected {total_packs})")
        expected_etag = sha256_canonical(shards_raw)
        if isinstance(etag_val, str) and etag_val != expected_etag:
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    _verify_canonical_digests(manifest, errors)

    serialized_text = canonical_json_bytes(manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_signature(
        manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return ShardedIndexVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        shard_count=shard_count,
        pack_count=total_packs,
        etag=report_etag,
    )


def _verify_root_only_signature_shape(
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
    if signature.get("alg") != "hmac-sha256":
        errors.append("signature.alg: must be 'hmac-sha256'")
    sig_val = signature.get("value")
    if not isinstance(sig_val, str) or not sig_val or not _HEX_RE.match(sig_val):
        errors.append("signature.value: must be a non-empty hex string")
    if hmac_key is None and require_signature:
        errors.append("signature: require_signature=True requires hmac_key for verification")


def _verify_root_manifest_for_incremental(
    manifest: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    require_signature: bool,
) -> ShardedIndexVerificationReport:
    """Verify either a full root manifest or a disk root-only ``index.v2.json``.

    ``write_sharded_depot_index_v2`` omits ``shard_manifests`` from on-disk
    ``index.v2.json`` while the root canonical digests cover the full tree.
    When ``shard_manifests`` is present, delegate to full
    :func:`verify_sharded_depot_index_v2`; when omitted, validate every
    verifiable root invariant without touching unchanged shard files.
    """
    if not isinstance(manifest, Mapping) or "shard_manifests" in manifest:
        return verify_sharded_depot_index_v2(
            manifest,
            hmac_key=hmac_key,
            require_signature=require_signature,
        )

    errors: list[str] = []
    etag_val = manifest.get("etag")
    report_etag = etag_val if isinstance(etag_val, str) else ""

    if manifest.get("schema_version") != DEPOT_INDEX_V2_SCHEMA_VERSION:
        errors.append(f"schema_version: expected {DEPOT_INDEX_V2_SCHEMA_VERSION!r}")

    for field in _REQUIRED_ROOT_STR_FIELDS:
        val = manifest.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field}: must be a non-empty string")

    sha256_val = manifest.get("sha256_canonical")
    if not isinstance(sha256_val, str) or not _SHA256_HEX_RE.match(sha256_val):
        errors.append("sha256_canonical: must be a 64-character lowercase hex digest")

    sha384_val = manifest.get("sha384_canonical")
    if not isinstance(sha384_val, str) or not _SHA384_HEX_RE.match(sha384_val):
        errors.append("sha384_canonical: must be a 96-character lowercase hex digest")

    shards_raw = manifest.get("shards")
    shard_count = 0
    total_packs = 0
    if not isinstance(shards_raw, Mapping):
        errors.append("shards: must be a mapping")
    else:
        shard_count = len(shards_raw)
        if manifest.get("shard_count") != shard_count:
            errors.append(f"shard_count: mismatch (expected {shard_count})")
        for ns, desc in shards_raw.items():
            total_packs += _verify_shard_descriptor(
                str(ns),
                desc,
                None,
                hmac_key=hmac_key,
                require_signature=require_signature,
                errors=errors,
            )
        if manifest.get("pack_count") != total_packs:
            errors.append(f"pack_count: mismatch (expected {total_packs})")
        expected_etag = sha256_canonical(shards_raw)
        if isinstance(etag_val, str) and not hmac.compare_digest(etag_val, expected_etag):
            errors.append(f"etag: mismatch (expected {expected_etag}, got {etag_val})")

    serialized_text = canonical_json_bytes(manifest).decode("utf-8")
    for rule_name in _scan_hygiene_text(serialized_text):
        errors.append(f"hygiene: matched Bucket-A rule {rule_name!r}")

    _verify_root_only_signature_shape(
        manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        errors=errors,
    )

    return ShardedIndexVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        shard_count=shard_count,
        pack_count=total_packs,
        etag=report_etag,
    )


def _fail_incremental(
    errors: list[str] | tuple[str, ...],
    *,
    verified_namespaces: tuple[str, ...] = (),
    skipped_namespaces: tuple[str, ...] = (),
    removed_namespaces: tuple[str, ...] = (),
    shard_count: int = 0,
    etag: str = "",
) -> IncrementalShardVerificationReport:
    return IncrementalShardVerificationReport(
        ok=False,
        errors=tuple(errors),
        verified_shards=len(verified_namespaces),
        skipped_shards=len(skipped_namespaces),
        verified_namespaces=verified_namespaces,
        skipped_namespaces=skipped_namespaces,
        removed_namespaces=removed_namespaces,
        shard_count=shard_count,
        etag=etag,
    )


def _validate_descriptor_digests(
    shards: Mapping[str, Any],
    *,
    label_prefix: str,
    errors: list[str],
) -> None:
    for ns, desc in shards.items():
        if not isinstance(desc, Mapping):
            errors.append(f"{label_prefix}shards[{ns!r}]: must be a mapping")
            continue
        etag = desc.get("etag")
        if not isinstance(etag, str) or not _SHA256_HEX_RE.match(etag):
            errors.append(
                f"{label_prefix}shards[{ns!r}].etag: must be a 64-character lowercase hex digest"
            )
        sha256_val = desc.get("sha256_canonical")
        if not isinstance(sha256_val, str) or not _SHA256_HEX_RE.match(sha256_val):
            errors.append(
                f"{label_prefix}shards[{ns!r}].sha256_canonical: "
                "must be a 64-character lowercase hex digest"
            )
        sha384_val = desc.get("sha384_canonical")
        if not isinstance(sha384_val, str) or not _SHA384_HEX_RE.match(sha384_val):
            errors.append(
                f"{label_prefix}shards[{ns!r}].sha384_canonical: "
                "must be a 96-character lowercase hex digest"
            )


def _verify_shard_pack_digests(
    ns: str,
    shard_obj: Mapping[str, Any],
    packs_root: Path,
    errors: list[str],
) -> None:
    packs = shard_obj.get("packs")
    if not isinstance(packs, list):
        return
    for idx, entry in enumerate(packs):
        if not isinstance(entry, Mapping):
            continue
        rel_path = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(rel_path, str) or not isinstance(expected_sha, str):
            continue
        path_err = _validate_relative_posix_path(rel_path)
        if path_err is not None:
            errors.append(f"shard_manifests[{ns!r}].packs[{idx}].path: {path_err}")
            continue
        pack_path = (packs_root / rel_path).resolve()
        if not pack_path.is_relative_to(packs_root):
            errors.append(f"shard_manifests[{ns!r}].packs[{idx}].path: escapes packs_dir")
            continue
        if not pack_path.is_file():
            errors.append(f"shard_manifests[{ns!r}].packs[{idx}].path: pack file missing")
            continue
        try:
            pack_data = _load_pack_json(pack_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"shard_manifests[{ns!r}].packs[{idx}]: failed to load pack ({exc})")
            continue
        actual_sha = sha256_canonical(pack_data)
        if not hmac.compare_digest(actual_sha, expected_sha):
            errors.append(f"shard_manifests[{ns!r}].packs[{idx}].sha256: pack digest mismatch")


def _partition_namespaces(
    current_shards: Mapping[str, Any],
    baseline_shards: Mapping[str, Any],
    explicit_changed: set[str] | None,
    errors: list[str],
) -> tuple[list[str], list[str]]:
    to_verify: list[str] = []
    skipped: list[str] = []

    if explicit_changed is not None:
        for ns in sorted(explicit_changed):
            if ns not in current_shards:
                errors.append(f"changed_namespaces: {ns!r} missing from current root manifest")

    for ns in sorted(current_shards):
        current_desc = current_shards[ns]
        if explicit_changed is not None and ns in explicit_changed:
            to_verify.append(ns)
            continue

        baseline_desc = baseline_shards.get(ns)
        if baseline_desc is None:
            if explicit_changed is not None:
                errors.append(f"shards[{ns!r}]: unexpected new shard not in changed_namespaces")
            else:
                to_verify.append(ns)
            continue

        mismatched = [
            field
            for field in _SHARD_BINDING_FIELDS
            if not _binding_value_equal(baseline_desc.get(field), current_desc.get(field))
        ]
        if not mismatched:
            skipped.append(ns)
        elif explicit_changed is not None or "etag" not in mismatched:
            for field in mismatched:
                errors.append(
                    f"shards[{ns!r}].{field}: unchanged shard binding mismatch against baseline"
                )
        else:
            to_verify.append(ns)

    return to_verify, skipped


def _verify_changed_shard_on_disk(
    root_dir: Path,
    ns: str,
    descriptor: Mapping[str, Any],
    *,
    packs_root: Path | None,
    hmac_key: str | bytes | None,
    require_signature: bool,
    errors: list[str],
) -> None:
    try:
        shard_path = _resolve_shard_file(root_dir, ns, descriptor)
        shard_obj = _read_json_object(shard_path, f"shard file {descriptor['path']!r}")
    except ValueError as exc:
        errors.append(f"shards[{ns!r}]: {exc}")
        return

    report = verify_shard_manifest(
        shard_obj,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not report.ok:
        for err in report.errors:
            errors.append(f"shard_manifests[{ns!r}].{err}")
        return

    if shard_obj.get("namespace") != ns:
        errors.append(f"shard_manifests[{ns!r}].namespace: must match key {ns!r}")
    for field in _DESCRIPTOR_TO_SHARD_FIELDS:
        if not _binding_value_equal(descriptor.get(field), shard_obj.get(field)):
            errors.append(f"shards[{ns!r}].{field}: mismatch with shard_manifests[{ns!r}]")

    if packs_root is not None:
        _verify_shard_pack_digests(ns, shard_obj, packs_root, errors)


def verify_changed_shards_v2(
    index_dir: Path | str,
    baseline_root_manifest: Mapping[str, Any],
    *,
    changed_namespaces: Iterable[str] | None = None,
    packs_dir: Path | str | None = None,
    hmac_key: str | bytes | None = None,
    require_signature: bool = False,
) -> IncrementalShardVerificationReport:
    """Incrementally verify only changed shards against a trusted root baseline.

    Unchanged shards are NEVER opened or read from disk when every binding field
    (``namespace``, ``schema_version``, ``pack_count``, ``etag``,
    ``sha256_canonical``, ``sha384_canonical``, ``path``) in ``index.v2.json``
    matches *baseline_root_manifest* identically. Any binding forgery, root
    digest/signature mismatch, or changed-shard tamper fails closed with
    ``ok=False``.
    """
    errors: list[str] = []
    baseline_report = _verify_root_manifest_for_incremental(
        baseline_root_manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    if not baseline_report.ok:
        return _fail_incremental([f"baseline: {err}" for err in baseline_report.errors])

    baseline_shards = baseline_root_manifest["shards"]
    _validate_descriptor_digests(baseline_shards, label_prefix="baseline: ", errors=errors)
    if errors:
        return _fail_incremental(errors)

    explicit_changed: set[str] | None = None
    if changed_namespaces is not None:
        explicit_changed = set()
        for raw_ns in changed_namespaces:
            try:
                explicit_changed.add(_validate_namespace(raw_ns))
            except ValueError as exc:
                errors.append(f"changed_namespaces: {exc}")
        if errors:
            return _fail_incremental(errors)

    root_dir = Path(index_dir).resolve()
    root_path = (root_dir / "index.v2.json").resolve()
    if not root_path.is_relative_to(root_dir) or not root_path.is_file():
        return _fail_incremental(["index.v2.json is missing or escapes index_dir"])

    try:
        current_root = _read_json_object(root_path, "index.v2.json")
    except ValueError as exc:
        return _fail_incremental([str(exc)])

    current_report = _verify_root_manifest_for_incremental(
        current_root,
        hmac_key=hmac_key,
        require_signature=require_signature,
    )
    current_etag = current_report.etag
    if not current_report.ok:
        return _fail_incremental(
            current_report.errors,
            shard_count=current_report.shard_count,
            etag=current_etag,
        )

    current_shards = current_root["shards"]
    _validate_descriptor_digests(current_shards, label_prefix="", errors=errors)
    if errors:
        return _fail_incremental(errors, shard_count=len(current_shards), etag=current_etag)

    removed = tuple(sorted(set(baseline_shards) - set(current_shards)))
    to_verify, skipped = _partition_namespaces(
        current_shards,
        baseline_shards,
        explicit_changed,
        errors,
    )

    packs_root: Path | None = None
    if packs_dir is not None:
        resolved_packs = Path(packs_dir).resolve()
        if not resolved_packs.is_dir():
            errors.append("packs_dir: must be an existing directory")
        else:
            packs_root = resolved_packs

    for ns in to_verify:
        _verify_changed_shard_on_disk(
            root_dir,
            ns,
            current_shards[ns],
            packs_root=packs_root,
            hmac_key=hmac_key,
            require_signature=require_signature,
            errors=errors,
        )

    return IncrementalShardVerificationReport(
        ok=not errors,
        errors=tuple(errors),
        verified_shards=len(to_verify),
        skipped_shards=len(skipped),
        verified_namespaces=tuple(to_verify),
        skipped_namespaces=tuple(skipped),
        removed_namespaces=removed,
        shard_count=len(current_shards),
        etag=current_etag,
    )
