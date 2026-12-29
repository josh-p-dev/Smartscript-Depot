"""Content-addressed signed pack bundles and lockfile pinning for SmartScript Depot.

Provides deterministic bundle construction, HMAC-SHA256 signing and verification,
and tamper-evident lockfile generation and drift detection using pure Python stdlib.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.verdicts import (
    canonical_json_dumps,
    compute_hmac_signature,
    verify_hmac_signature,
)
from smartscript_depot.verification import compute_manifest_sha256, normalize_effect_row

BUNDLE_SCHEMA_VERSION = "pack_bundle.v1"
LOCKFILE_SCHEMA_VERSION = "smartscript_lock.v1"


class BundleError(ValueError):
    """Raised when a pack bundle cannot be constructed, parsed, or signed."""


class LockfileError(ValueError):
    """Raised when a lockfile cannot be generated, loaded, or parsed."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _clone_json_mapping(raw: Mapping[str, Any]) -> dict[str, Any]:
    cloned = json.loads(canonical_json_dumps(dict(raw)))
    if not isinstance(cloned, dict):
        msg = "Expected JSON object mapping"
        raise BundleError(msg)
    return cloned


def _coerce_manifest(manifest: Mapping[str, Any] | DagManifest) -> dict[str, Any]:
    if isinstance(manifest, DagManifest):
        return _clone_json_mapping(manifest.to_dict())
    if isinstance(manifest, Mapping):
        return _clone_json_mapping(manifest)
    msg = f"Unsupported manifest type: {type(manifest).__name__}"
    raise BundleError(msg)


def _normalize_effects(raw: Any) -> tuple[str, ...]:
    source = raw or ("read_only",)
    return tuple(sorted(normalize_effect_row(source)))


def _require_non_empty_str(value: Any, field_name: str, exc_cls: type[ValueError]) -> str:
    if not isinstance(value, str) or not value.strip():
        msg = f"Missing or empty '{field_name}'"
        raise exc_cls(msg)
    return value.strip()


def _is_non_empty_key(key: str | bytes | None) -> bool:
    if isinstance(key, bytes):
        return len(key) > 0
    if isinstance(key, str):
        return bool(key.strip())
    return False


def _extract_manifest_fields(manifest: Mapping[str, Any]) -> tuple[str, str, str, tuple[str, ...], str]:
    pack_id = str(manifest.get("id") or manifest.get("name") or "anonymous")
    pack_uri = str(manifest.get("uri") or f"depot://{pack_id}")
    version = str(manifest.get("version") or "0.0.0")
    effect_row = _normalize_effects(manifest.get("effect_row"))
    manifest_sha256 = compute_manifest_sha256(manifest)
    return pack_uri, pack_id, version, effect_row, manifest_sha256


@dataclass(frozen=True)
class PackBundleEntry:
    """Single content-addressed manifest entry inside a :class:`PackBundleV1`."""

    pack_uri: str
    pack_id: str
    version: str
    manifest_sha256: str
    effect_row: tuple[str, ...]
    manifest: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the bundle entry as a JSON-safe dictionary."""
        return {
            "pack_uri": self.pack_uri,
            "pack_id": self.pack_id,
            "version": self.version,
            "manifest_sha256": self.manifest_sha256,
            "effect_row": list(self.effect_row),
            "manifest": _clone_json_mapping(self.manifest),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackBundleEntry:
        """Parse and validate a :class:`PackBundleEntry` from a mapping."""
        if not isinstance(data, Mapping):
            msg = "Bundle entry must be a mapping"
            raise BundleError(msg)
        raw_manifest = data.get("manifest")
        if not isinstance(raw_manifest, Mapping):
            msg = "Bundle entry 'manifest' must be a mapping"
            raise BundleError(msg)
        raw_effects = data.get("effect_row")
        if raw_effects is None or not isinstance(raw_effects, (list, tuple)):
            msg = "Bundle entry 'effect_row' must be a sequence"
            raise BundleError(msg)
        return cls(
            pack_uri=_require_non_empty_str(data.get("pack_uri"), "pack_uri", BundleError),
            pack_id=_require_non_empty_str(data.get("pack_id"), "pack_id", BundleError),
            version=_require_non_empty_str(data.get("version"), "version", BundleError),
            manifest_sha256=_require_non_empty_str(data.get("manifest_sha256"), "manifest_sha256", BundleError),
            effect_row=_normalize_effects(raw_effects),
            manifest=_clone_json_mapping(raw_manifest),
        )


@dataclass(frozen=True)
class PackBundleV1:
    """Deterministic, signable pack bundle containing verified manifests."""

    schema_version: str = BUNDLE_SCHEMA_VERSION
    bundle_id: str = ""
    signer_id: str = ""
    created_utc: str = ""
    entries: tuple[PackBundleEntry, ...] = ()
    bundle_sha256: str = ""
    signature: str = ""

    def unsigned_payload(self) -> dict[str, Any]:
        """Return the canonical payload hashed for ``bundle_sha256``."""
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "signer_id": self.signer_id,
            "created_utc": self.created_utc,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete bundle including digest and signature."""
        payload = self.unsigned_payload()
        payload["bundle_sha256"] = self.bundle_sha256
        payload["signature"] = self.signature
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackBundleV1:
        """Parse and validate a :class:`PackBundleV1` from a mapping."""
        if not isinstance(data, Mapping):
            msg = "Bundle root must be a mapping"
            raise BundleError(msg)
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, (list, tuple)):
            msg = "Bundle 'entries' must be a sequence"
            raise BundleError(msg)
        entries = tuple(PackBundleEntry.from_dict(item) for item in raw_entries)
        return cls(
            schema_version=str(data.get("schema_version") or BUNDLE_SCHEMA_VERSION),
            bundle_id=str(data.get("bundle_id") or ""),
            signer_id=str(data.get("signer_id") or ""),
            created_utc=str(data.get("created_utc") or ""),
            entries=entries,
            bundle_sha256=str(data.get("bundle_sha256") or ""),
            signature=str(data.get("signature") or ""),
        )

    def get_entry(self, pack_uri: str) -> PackBundleEntry | None:
        """Return the entry matching *pack_uri*, or ``None`` if absent."""
        for entry in self.entries:
            if entry.pack_uri == pack_uri:
                return entry
        return None


@dataclass(frozen=True)
class BundleVerificationResult:
    """Outcome of verifying a :class:`PackBundleV1` digest, entries, and signature."""

    valid: bool
    bundle_id: str
    bundle_sha256: str
    signer_id: str
    digest_valid: bool
    signature_valid: bool
    entry_digests_valid: bool
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification result as a JSON-safe dictionary."""
        return {
            "valid": self.valid,
            "bundle_id": self.bundle_id,
            "bundle_sha256": self.bundle_sha256,
            "signer_id": self.signer_id,
            "digest_valid": self.digest_valid,
            "signature_valid": self.signature_valid,
            "entry_digests_valid": self.entry_digests_valid,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class LockfileEntry:
    """Pinned supply-chain metadata for a single pack URI."""

    pack_uri: str
    version: str
    manifest_sha256: str
    bundle_sha256: str
    effect_row: tuple[str, ...]
    signer_id: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the lockfile entry as a JSON-safe dictionary."""
        return {
            "pack_uri": self.pack_uri,
            "version": self.version,
            "manifest_sha256": self.manifest_sha256,
            "bundle_sha256": self.bundle_sha256,
            "effect_row": list(self.effect_row),
            "signer_id": self.signer_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LockfileEntry:
        """Parse and validate a :class:`LockfileEntry` from a mapping."""
        if not isinstance(data, Mapping):
            msg = "Lockfile entry must be a mapping"
            raise LockfileError(msg)
        raw_effects = data.get("effect_row")
        if raw_effects is None or not isinstance(raw_effects, (list, tuple)):
            msg = "Lockfile entry 'effect_row' must be a sequence"
            raise LockfileError(msg)
        return cls(
            pack_uri=_require_non_empty_str(data.get("pack_uri"), "pack_uri", LockfileError),
            version=_require_non_empty_str(data.get("version"), "version", LockfileError),
            manifest_sha256=_require_non_empty_str(data.get("manifest_sha256"), "manifest_sha256", LockfileError),
            bundle_sha256=_require_non_empty_str(data.get("bundle_sha256"), "bundle_sha256", LockfileError),
            effect_row=_normalize_effects(raw_effects),
            signer_id=_require_non_empty_str(data.get("signer_id"), "signer_id", LockfileError),
        )


@dataclass(frozen=True)
class LockfileVerificationResult:
    """Outcome of verifying a bundle or manifest against a lockfile."""

    valid: bool
    checked_count: int
    errors: tuple[str, ...] = ()
    drifted_uris: tuple[str, ...] = ()
    missing_uris: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the lockfile verification result as a JSON-safe dictionary."""
        return {
            "valid": self.valid,
            "checked_count": self.checked_count,
            "errors": list(self.errors),
            "drifted_uris": list(self.drifted_uris),
            "missing_uris": list(self.missing_uris),
        }


def compute_bundle_sha256(unsigned_payload: Mapping[str, Any]) -> str:
    """Compute hex SHA-256 over the canonical JSON encoding of *unsigned_payload*."""
    canonical = canonical_json_dumps(unsigned_payload).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_pack_bundle(
    manifests: Iterable[Mapping[str, Any] | DagManifest],
    *,
    bundle_id: str,
    signer_id: str = "unsigned",
    created_utc: str | None = None,
) -> PackBundleV1:
    """Build a deterministic, unsigned :class:`PackBundleV1` from manifests."""
    clean_bundle_id = _require_non_empty_str(bundle_id, "bundle_id", BundleError)
    seen_uris: set[str] = set()
    entries: list[PackBundleEntry] = []

    for raw_manifest in manifests:
        coerced = _coerce_manifest(raw_manifest)
        pack_uri, pack_id, version, effect_row, manifest_sha256 = _extract_manifest_fields(coerced)
        if pack_uri in seen_uris:
            msg = f"Duplicate pack_uri in bundle: {pack_uri}"
            raise BundleError(msg)
        seen_uris.add(pack_uri)
        entries.append(
            PackBundleEntry(
                pack_uri=pack_uri,
                pack_id=pack_id,
                version=version,
                manifest_sha256=manifest_sha256,
                effect_row=effect_row,
                manifest=coerced,
            )
        )

    if not entries:
        msg = "Cannot build an empty pack bundle"
        raise BundleError(msg)

    sorted_entries = tuple(sorted(entries, key=lambda entry: entry.pack_uri))
    timestamp = created_utc if created_utc is not None else _utc_now_iso()
    draft = PackBundleV1(
        schema_version=BUNDLE_SCHEMA_VERSION,
        bundle_id=clean_bundle_id,
        signer_id=signer_id,
        created_utc=timestamp,
        entries=sorted_entries,
    )
    return replace(draft, bundle_sha256=compute_bundle_sha256(draft.unsigned_payload()))


def _signature_envelope(bundle_sha256: str, unsigned_payload: Mapping[str, Any]) -> dict[str, Any]:
    return {"bundle_sha256": bundle_sha256, "payload": unsigned_payload}


def sign_bundle(
    bundle: PackBundleV1,
    *,
    signing_key: str | bytes,
    signer_id: str | None = None,
) -> PackBundleV1:
    """Sign a :class:`PackBundleV1` with HMAC-SHA256, committing ``signer_id`` into the digest."""
    if not _is_non_empty_key(signing_key):
        msg = "signing_key must be non-empty"
        raise BundleError(msg)

    target = bundle
    if signer_id is not None:
        clean_signer = _require_non_empty_str(signer_id, "signer_id", BundleError)
        target = replace(bundle, signer_id=clean_signer)

    unsigned = target.unsigned_payload()
    digest = compute_bundle_sha256(unsigned)
    signature = compute_hmac_signature(_signature_envelope(digest, unsigned), key=signing_key)
    return replace(target, bundle_sha256=digest, signature=signature)


def _check_entry_digests(entries: tuple[PackBundleEntry, ...]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    for entry in entries:
        actual = compute_manifest_sha256(entry.manifest)
        if not hmac.compare_digest(actual, entry.manifest_sha256):
            errors.append(f"entry_digest_mismatch:{entry.pack_uri}")
    return len(errors) == 0, errors


def _check_bundle_signature(
    bundle: PackBundleV1,
    unsigned: Mapping[str, Any],
    *,
    signing_key: str | bytes | None,
    trusted_signers: Mapping[str, str | bytes] | None,
) -> tuple[bool, list[str]]:
    resolved_key: str | bytes | None = signing_key
    if resolved_key is None and trusted_signers is not None:
        resolved_key = trusted_signers.get(bundle.signer_id)

    if not _is_non_empty_key(resolved_key):
        return False, ["missing_signing_key"]
    if not bundle.signature:
        return False, ["missing_signature"]

    envelope = _signature_envelope(bundle.bundle_sha256, unsigned)
    if not verify_hmac_signature(envelope, bundle.signature, key=resolved_key):
        return False, ["signature_mismatch"]
    return True, []


def verify_bundle(
    bundle: PackBundleV1 | Mapping[str, Any],
    *,
    signing_key: str | bytes | None = None,
    trusted_signers: Mapping[str, str | bytes] | None = None,
) -> BundleVerificationResult:
    """Verify entry digests, bundle digest, and HMAC signature of a pack bundle."""
    if isinstance(bundle, PackBundleV1):
        parsed = bundle
    else:
        try:
            parsed = PackBundleV1.from_dict(bundle)
        except (BundleError, ValueError, TypeError) as exc:
            return BundleVerificationResult(
                valid=False,
                bundle_id="",
                bundle_sha256="",
                signer_id="",
                digest_valid=False,
                signature_valid=False,
                entry_digests_valid=False,
                errors=(f"invalid_bundle:{exc}",),
            )

    entry_digests_valid, errors = _check_entry_digests(parsed.entries)
    unsigned = parsed.unsigned_payload()
    expected_digest = compute_bundle_sha256(unsigned)
    digest_valid = bool(parsed.bundle_sha256) and hmac.compare_digest(expected_digest, parsed.bundle_sha256)
    if not digest_valid:
        errors.append("bundle_digest_mismatch")

    signature_valid, sig_errors = _check_bundle_signature(
        parsed,
        unsigned,
        signing_key=signing_key,
        trusted_signers=trusted_signers,
    )
    errors.extend(sig_errors)

    valid = entry_digests_valid and digest_valid and signature_valid
    return BundleVerificationResult(
        valid=valid,
        bundle_id=parsed.bundle_id,
        bundle_sha256=parsed.bundle_sha256,
        signer_id=parsed.signer_id,
        digest_valid=digest_valid,
        signature_valid=signature_valid,
        entry_digests_valid=entry_digests_valid,
        errors=tuple(errors),
    )


def _lockfile_unsigned_payload(generated_utc: str, entries: Mapping[str, Any], schema_version: str) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "generated_utc": generated_utc,
        "entries": dict(entries),
    }


def _compare_lockfile_entry(
    pinned: LockfileEntry,
    observed: LockfileEntry,
    *,
    check_bundle_sha256: bool = True,
    check_signer_id: bool = True,
) -> list[str]:
    uri = pinned.pack_uri
    mismatches: list[str] = []
    if observed.version != pinned.version:
        mismatches.append(f"version_mismatch:{uri}")
    if not hmac.compare_digest(observed.manifest_sha256, pinned.manifest_sha256):
        mismatches.append(f"manifest_sha256_mismatch:{uri}")
    if observed.effect_row != pinned.effect_row:
        mismatches.append(f"effect_row_mismatch:{uri}")
    if check_bundle_sha256 and not hmac.compare_digest(observed.bundle_sha256, pinned.bundle_sha256):
        mismatches.append(f"bundle_sha256_mismatch:{uri}")
    if check_signer_id and observed.signer_id != pinned.signer_id:
        mismatches.append(f"signer_id_mismatch:{uri}")
    return mismatches


def _parse_pinned_entries(lockfile_data: Mapping[str, Any]) -> tuple[dict[str, LockfileEntry], list[str]]:
    raw_entries = lockfile_data.get("entries")
    if not isinstance(raw_entries, Mapping):
        return {}, ["invalid_lockfile_entries"]
    parsed: dict[str, LockfileEntry] = {}
    errors: list[str] = []
    for uri, raw_entry in raw_entries.items():
        try:
            entry = LockfileEntry.from_dict(raw_entry)
        except LockfileError as exc:
            errors.append(f"invalid_lockfile_entry:{uri}:{exc}")
            continue
        parsed[str(uri)] = entry
    return parsed, errors


class LockfileManager:
    """Generator, loader, integrity checker, and drift verifier for lockfiles."""

    @classmethod
    def generate(
        cls,
        bundles: Iterable[PackBundleV1],
        *,
        generated_utc: str | None = None,
    ) -> dict[str, Any]:
        """Build a sealed lockfile dictionary pinning every entry across *bundles*."""
        collected: dict[str, LockfileEntry] = {}
        for bundle in bundles:
            for entry in bundle.entries:
                candidate = LockfileEntry(
                    pack_uri=entry.pack_uri,
                    version=entry.version,
                    manifest_sha256=entry.manifest_sha256,
                    bundle_sha256=bundle.bundle_sha256,
                    effect_row=entry.effect_row,
                    signer_id=bundle.signer_id,
                )
                existing = collected.get(entry.pack_uri)
                if existing is not None and existing != candidate:
                    msg = f"Conflicting duplicate pack_uri in lockfile: {entry.pack_uri}"
                    raise LockfileError(msg)
                collected[entry.pack_uri] = candidate

        sorted_entries = {uri: collected[uri].to_dict() for uri in sorted(collected)}
        timestamp = generated_utc if generated_utc is not None else _utc_now_iso()
        unsigned = _lockfile_unsigned_payload(timestamp, sorted_entries, LOCKFILE_SCHEMA_VERSION)
        digest = compute_bundle_sha256(unsigned)
        unsigned["lockfile_sha256"] = digest
        return unsigned

    @classmethod
    def write(cls, lockfile_data: Mapping[str, Any], path: Path | str) -> Path:
        """Write canonical JSON lockfile data to *path*."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(canonical_json_dumps(dict(lockfile_data)) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Path | str) -> dict[str, Any]:
        """Load a lockfile JSON object from *path*, raising :class:`LockfileError` on failure."""
        target = Path(path)
        if not target.is_file():
            msg = f"Lockfile not found: {target}"
            raise LockfileError(msg)
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            msg = f"Invalid lockfile JSON: {exc}"
            raise LockfileError(msg) from exc
        if not isinstance(loaded, dict):
            msg = "Lockfile root must be a JSON object"
            raise LockfileError(msg)
        return loaded

    @classmethod
    def verify_lockfile_integrity(cls, lockfile_data: Mapping[str, Any]) -> tuple[bool, tuple[str, ...]]:
        """Verify the schema, entries container, and ``lockfile_sha256`` seal."""
        if not isinstance(lockfile_data, Mapping):
            return False, ("invalid_lockfile_root",)
        schema_version = lockfile_data.get("schema_version")
        if schema_version != LOCKFILE_SCHEMA_VERSION:
            return False, (f"unsupported_lockfile_schema:{schema_version}",)
        expected_seal = lockfile_data.get("lockfile_sha256")
        if not isinstance(expected_seal, str) or not expected_seal.strip():
            return False, ("missing_lockfile_sha256",)
        raw_entries = lockfile_data.get("entries")
        if not isinstance(raw_entries, Mapping):
            return False, ("invalid_lockfile_entries",)
        generated_utc = str(lockfile_data.get("generated_utc") or "")
        unsigned = _lockfile_unsigned_payload(generated_utc, raw_entries, str(schema_version))
        actual_seal = compute_bundle_sha256(unsigned)
        if not hmac.compare_digest(actual_seal, expected_seal):
            return False, ("lockfile_digest_mismatch",)
        return True, ()

    @classmethod
    def verify_bundle_against_lockfile(
        cls,
        bundle: PackBundleV1,
        lockfile_data: Mapping[str, Any],
        *,
        require_all_pinned: bool = True,
    ) -> LockfileVerificationResult:
        """Verify all entries in *bundle* against a sealed lockfile."""
        integrity_ok, integrity_errors = cls.verify_lockfile_integrity(lockfile_data)
        if not integrity_ok:
            return LockfileVerificationResult(
                valid=False,
                checked_count=0,
                errors=integrity_errors,
            )

        pinned_map, errors = _parse_pinned_entries(lockfile_data)
        drifted: list[str] = []
        missing: list[str] = []
        seen_uris: set[str] = set()

        for entry in bundle.entries:
            seen_uris.add(entry.pack_uri)
            pinned = pinned_map.get(entry.pack_uri)
            if pinned is None:
                missing.append(entry.pack_uri)
                errors.append(f"unpinned_uri:{entry.pack_uri}")
                continue
            observed = LockfileEntry(
                pack_uri=entry.pack_uri,
                version=entry.version,
                manifest_sha256=entry.manifest_sha256,
                bundle_sha256=bundle.bundle_sha256,
                effect_row=entry.effect_row,
                signer_id=bundle.signer_id,
            )
            mismatches = _compare_lockfile_entry(pinned, observed)
            if mismatches:
                drifted.append(entry.pack_uri)
                errors.extend(mismatches)

        if require_all_pinned:
            for uri in sorted(pinned_map):
                if uri not in seen_uris:
                    missing.append(uri)
                    errors.append(f"missing_pinned_uri:{uri}")

        return LockfileVerificationResult(
            valid=len(errors) == 0,
            checked_count=len(bundle.entries),
            errors=tuple(errors),
            drifted_uris=tuple(drifted),
            missing_uris=tuple(missing),
        )

    @classmethod
    def verify_manifest_against_lockfile(
        cls,
        manifest: Mapping[str, Any],
        lockfile_data: Mapping[str, Any],
        *,
        pack_uri: str | None = None,
        bundle_sha256: str | None = None,
        signer_id: str | None = None,
    ) -> LockfileVerificationResult:
        """Verify a single manifest against its pinned entry in a sealed lockfile."""
        integrity_ok, integrity_errors = cls.verify_lockfile_integrity(lockfile_data)
        if not integrity_ok:
            return LockfileVerificationResult(
                valid=False,
                checked_count=0,
                errors=integrity_errors,
            )

        pinned_map, parse_errors = _parse_pinned_entries(lockfile_data)
        if parse_errors:
            return LockfileVerificationResult(
                valid=False,
                checked_count=0,
                errors=tuple(parse_errors),
            )

        derived_uri, _pack_id, version, effect_row, manifest_sha256 = _extract_manifest_fields(manifest)
        resolved_uri = pack_uri if pack_uri is not None else derived_uri
        pinned = pinned_map.get(resolved_uri)
        if pinned is None:
            return LockfileVerificationResult(
                valid=False,
                checked_count=1,
                errors=(f"unpinned_uri:{resolved_uri}",),
                missing_uris=(resolved_uri,),
            )

        observed = LockfileEntry(
            pack_uri=resolved_uri,
            version=version,
            manifest_sha256=manifest_sha256,
            bundle_sha256=bundle_sha256 if bundle_sha256 is not None else "",
            effect_row=effect_row,
            signer_id=signer_id if signer_id is not None else "",
        )
        mismatches = _compare_lockfile_entry(
            pinned,
            observed,
            check_bundle_sha256=bundle_sha256 is not None,
            check_signer_id=signer_id is not None,
        )
        drifted = (resolved_uri,) if mismatches else ()
        return LockfileVerificationResult(
            valid=len(mismatches) == 0,
            checked_count=1,
            errors=tuple(mismatches),
            drifted_uris=drifted,
        )
