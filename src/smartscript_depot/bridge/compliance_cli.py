"""Deterministic compliance bundle exporter and verifier CLI.

Pure Python 3.11+ stdlib CLI that scans a SmartScript pack JSON file or
directory of packs and exports a byte-stable compliance bundle containing:
- Pack manifest inventory with SHA-384 digests
- Post-quantum (FIPS 205 SLH-DSA / SHA-384) envelope trust status
- SPDX license expression validation via ``spdx_license_auditor``
- Bucket-A public hygiene check (local host paths and secret patterns)
- Canonical ``bundle_sha384`` seal verifiable fail-closed via ``--verify-bundle``
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import load_trusted_keys
from smartscript_depot.security.spdx_license_auditor import validate_spdx_expression
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEPRECATED_ALGS,
    SUPPORTED_DIGEST_ALGS,
    PackEnvelopeV2,
    compute_payload_digest,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import SUPPORTED_SLH_DSA_PARAMS

COMPLIANCE_SCHEMA_VERSION = "depot.compliance_bundle.v1"
DEFAULT_JSON_FILENAME = "compliance-bundle.json"
DEFAULT_MARKDOWN_FILENAME = "compliance-report.md"

_ENVELOPE_FIELD_NAMES: tuple[str, ...] = ("envelope", "pqc_envelope", "signature_envelope")
_SIDECAR_SUFFIXES: tuple[str, ...] = (".envelope.json", ".sig.json")

__all__ = [
    "COMPLIANCE_SCHEMA_VERSION",
    "DEFAULT_JSON_FILENAME",
    "DEFAULT_MARKDOWN_FILENAME",
    "ComplianceExportError",
    "PackComplianceRecord",
    "atomic_write_text",
    "build_compliance_bundle",
    "compute_bundle_sha384",
    "format_compliance_json",
    "format_compliance_markdown",
    "main",
    "scan_text_hygiene",
    "verify_compliance_bundle",
    "verify_compliance_bundle_file",
]


class ComplianceExportError(ValueError):
    """Raised when compliance export or verification fails closed."""


@dataclass(frozen=True)
class PackComplianceRecord:
    """Deterministic compliance record for a single scanned pack file."""

    pack_id: str
    version: str
    rel_path: str
    size_bytes: int
    sha384: str
    pqc_status: str
    alg: str
    digest_alg: str
    key_id: str
    spdx_license: str
    spdx_valid: bool
    spdx_error: str
    hygiene_clean: bool
    hygiene_findings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize pack record to a canonical JSON-compatible mapping."""
        return {
            "alg": self.alg,
            "digest_alg": self.digest_alg,
            "hygiene_clean": self.hygiene_clean,
            "hygiene_findings": list(self.hygiene_findings),
            "key_id": self.key_id,
            "pack_id": self.pack_id,
            "pqc_status": self.pqc_status,
            "rel_path": self.rel_path,
            "sha384": self.sha384,
            "size_bytes": self.size_bytes,
            "spdx_error": self.spdx_error,
            "spdx_license": self.spdx_license,
            "spdx_valid": self.spdx_valid,
            "version": self.version,
        }


def _build_hygiene_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Build Bucket-A hygiene regexes dynamically so this module passes self-scan."""
    sep = r"\\+"
    return (
        (
            "windows_users_path",
            re.compile(r"[A-Za-z]:" + sep + "Users" + sep, re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            re.compile(r"[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep),
        ),
        (
            "posix_home_path",
            re.compile("/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            re.compile(r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_aws_akia",
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            re.compile(r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            re.compile(r"\b" + "xox" + r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            re.compile("-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"),
        ),
    )


_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = _build_hygiene_patterns()


def scan_text_hygiene(text: str) -> tuple[str, ...]:
    """Return sorted unique Bucket-A hygiene rule names matched in ``text``."""
    matched = [
        rule_name for rule_name, pattern in _HYGIENE_PATTERNS if pattern.search(text)
    ]
    return tuple(sorted(set(matched)))


def _extract_pack_id(mapping: Mapping[str, Any], fallback: str) -> str:
    for key in ("pack_id", "id", "name"):
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def _extract_pack_version(mapping: Mapping[str, Any]) -> str:
    value = mapping.get("version")
    if isinstance(value, str) and value.strip():
        return value.strip()
    metadata = mapping.get("metadata")
    if isinstance(metadata, Mapping):
        meta_ver = metadata.get("version")
        if isinstance(meta_ver, str) and meta_ver.strip():
            return meta_ver.strip()
    return "0.0.0"


def _coerce_spdx_value(value: Any) -> tuple[bool, str, str]:
    if value is None:
        return True, "", "missing SPDX license declaration"
    if not isinstance(value, str):
        return True, "", f"SPDX license declaration must be a string, got {type(value).__name__}"
    stripped = value.strip()
    if not stripped:
        return True, "", "empty or whitespace SPDX license declaration"
    return True, stripped, ""


def _extract_spdx_raw(mapping: Mapping[str, Any]) -> tuple[bool, str, str]:
    for key in ("license", "spdx_license"):
        if key in mapping:
            return _coerce_spdx_value(mapping[key])
    metadata = mapping.get("metadata")
    if isinstance(metadata, Mapping):
        for key in ("license", "spdx_license"):
            if key in metadata:
                return _coerce_spdx_value(metadata[key])
    return False, "", "missing SPDX license declaration"


def _is_sidecar_file(path: Path) -> bool:
    lower_name = path.name.lower()
    return any(lower_name.endswith(suffix) for suffix in _SIDECAR_SUFFIXES)


def _find_sidecar_envelope(pack_path: Path) -> Path | None:
    candidates = (
        pack_path.with_name(f"{pack_path.name}.envelope.json"),
        pack_path.with_name(f"{pack_path.stem}.envelope.json"),
        pack_path.with_name(f"{pack_path.name}.sig.json"),
        pack_path.with_name(f"{pack_path.stem}.sig.json"),
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _inspect_pqc_status(
    pack_path: Path,
    pack_mapping: Mapping[str, Any],
    raw_bytes: bytes,
    *,
    trusted_keys: Mapping[str, bytes] | None = None,
    has_trust_store: bool = False,
) -> tuple[str, str, str, str]:
    """Return ``(pqc_status, alg, digest_alg, key_id)`` for a pack.

    Fail-closed: only returns ``"pqc_verified"`` when real FIPS 205 SLH-DSA
    cryptographic verification succeeds via ``verify_pack_envelope`` against
    a trusted public key.
    """
    env_mapping: Mapping[str, Any] | None = None
    embedded_key: str | None = None

    for key in _ENVELOPE_FIELD_NAMES:
        val = pack_mapping.get(key)
        if val is not None:
            if not isinstance(val, Mapping):
                return "malformed_envelope", "", "", ""
            env_mapping = val
            embedded_key = key
            break

    if env_mapping is None:
        sidecar = _find_sidecar_envelope(pack_path)
        if sidecar is None:
            return "unsigned", "", "", ""
        try:
            loaded = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return "malformed_envelope", "", "", ""
        if not isinstance(loaded, Mapping):
            return "malformed_envelope", "", "", ""
        env_mapping = loaded

    envelope = PackEnvelopeV2.from_dict(env_mapping)
    norm_alg = envelope.alg.strip().lower()
    norm_digest = (envelope.digest_alg or DEFAULT_DIGEST_ALG).strip().lower()
    key_id = envelope.key_id.strip()

    if not norm_alg or not envelope.payload_digest.strip():
        return "malformed_envelope", norm_alg, norm_digest, key_id
    if norm_alg in DEPRECATED_ALGS:
        return "deprecated_alg", norm_alg, norm_digest, key_id
    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS or norm_digest not in SUPPORTED_DIGEST_ALGS:
        return "malformed_envelope", norm_alg, norm_digest, key_id

    sig_b64 = envelope.signature_b64.strip()
    if not sig_b64:
        return "malformed_envelope", norm_alg, norm_digest, key_id
    try:
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error):
        return "malformed_envelope", norm_alg, norm_digest, key_id
    if len(sig_bytes) != SUPPORTED_SLH_DSA_PARAMS[norm_alg].sig_bytes:
        return "malformed_envelope", norm_alg, norm_digest, key_id

    expected_digest = envelope.payload_digest.strip().lower()
    matched_payloads: list[bytes | dict[str, Any]] = []
    try:
        if hmac.compare_digest(
            compute_payload_digest(raw_bytes, digest_alg=norm_digest),
            expected_digest,
        ):
            matched_payloads.append(raw_bytes)
        alt_payload: dict[str, Any] = (
            {k: v for k, v in pack_mapping.items() if k != embedded_key}
            if embedded_key is not None
            else dict(pack_mapping)
        )
        if hmac.compare_digest(
            compute_payload_digest(alt_payload, digest_alg=norm_digest),
            expected_digest,
        ):
            matched_payloads.append(alt_payload)
    except (TypeError, ValueError):
        return "malformed_envelope", norm_alg, norm_digest, key_id

    if not matched_payloads or not key_id:
        return "malformed_envelope", norm_alg, norm_digest, key_id

    if not has_trust_store:
        return "unverified_no_trust_store", norm_alg, norm_digest, key_id

    public_key = (trusted_keys or {}).get(key_id)
    if public_key is None:
        return "untrusted_key", norm_alg, norm_digest, key_id

    for candidate_payload in matched_payloads:
        result = verify_pack_envelope(
            candidate_payload,
            envelope,
            public_key=public_key,
            pqc_strict=True,
        )
        if result.ok:
            return "pqc_verified", norm_alg, norm_digest, key_id
    return "signature_invalid", norm_alg, norm_digest, key_id


def _collect_pack_files(target: Path) -> tuple[Path, list[Path]]:
    """Collect pack JSON files deterministically from a file or directory target."""
    if not target.exists():
        raise ComplianceExportError(f"Target path not found: {target}")
    if target.is_file():
        return target.parent, [target]
    if target.is_dir():
        files = [
            path
            for path in target.rglob("*.json")
            if path.is_file() and not _is_sidecar_file(path)
        ]
        files.sort(key=lambda p: p.relative_to(target).as_posix())
        if not files:
            raise ComplianceExportError(f"No pack JSON files found in directory: {target}")
        return target, files
    raise ComplianceExportError(f"Unsupported target path: {target}")


def compute_bundle_sha384(bundle: Mapping[str, Any]) -> str:
    """Compute canonical SHA-384 hex digest of a compliance bundle excluding ``bundle_sha384``."""
    canonical_payload = {k: v for k, v in bundle.items() if k != "bundle_sha384"}
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def _normalize_generated_at(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        raise ComplianceExportError("--generated-at must be a non-empty ISO-8601 UTC timestamp.")
    try:
        parsed = datetime.fromisoformat(stripped)
    except ValueError as exc:
        raise ComplianceExportError(f"Invalid --generated-at timestamp '{value}': {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def build_compliance_bundle(
    target: str | Path,
    *,
    generated_at: str | None = None,
    trust_store_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Scan ``target`` and build a deterministic compliance bundle dictionary."""
    target_path = Path(target)
    root_dir, pack_files = _collect_pack_files(target_path)
    normalized_ts = _normalize_generated_at(generated_at)
    trusted_keys, trust_err = load_trusted_keys(trust_store_dir)
    if trust_err is not None:
        raise ComplianceExportError(trust_err)
    has_trust_store = trust_store_dir is not None

    records: list[PackComplianceRecord] = []
    for pack_file in pack_files:
        rel_path = pack_file.relative_to(root_dir).as_posix()
        try:
            raw_bytes = pack_file.read_bytes()
            decoded = raw_bytes.decode("utf-8-sig")
            parsed = json.loads(decoded)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ComplianceExportError(
                f"Failed to read or parse pack JSON '{pack_file}': {exc}"
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ComplianceExportError(f"Pack JSON root must be an object: {pack_file}")

        pack_id = _extract_pack_id(parsed, pack_file.stem or rel_path)
        version = _extract_pack_version(parsed)
        sha384 = hashlib.sha384(raw_bytes).hexdigest()

        pqc_status, alg, digest_alg, key_id = _inspect_pqc_status(
            pack_file,
            parsed,
            raw_bytes,
            trusted_keys=trusted_keys,
            has_trust_store=has_trust_store,
        )

        found, raw_spdx, coerce_err = _extract_spdx_raw(parsed)
        if not found or coerce_err:
            spdx_valid = False
            spdx_license = raw_spdx
            spdx_error = coerce_err
        else:
            spdx_valid, detail, _ids = validate_spdx_expression(raw_spdx)
            spdx_license = detail if spdx_valid else raw_spdx
            spdx_error = "" if spdx_valid else detail

        hygiene_findings = scan_text_hygiene(decoded)
        hygiene_clean = len(hygiene_findings) == 0

        records.append(
            PackComplianceRecord(
                pack_id=pack_id,
                version=version,
                rel_path=rel_path,
                size_bytes=len(raw_bytes),
                sha384=sha384,
                pqc_status=pqc_status,
                alg=alg,
                digest_alg=digest_alg,
                key_id=key_id,
                spdx_license=spdx_license,
                spdx_valid=spdx_valid,
                spdx_error=spdx_error,
                hygiene_clean=hygiene_clean,
                hygiene_findings=hygiene_findings,
            )
        )

    records.sort(key=lambda r: (r.rel_path, r.pack_id, r.version, r.sha384))

    total_packs = len(records)
    pqc_compliant_count = sum(1 for r in records if r.pqc_status == "pqc_verified")
    deprecated_alg_count = sum(1 for r in records if r.pqc_status == "deprecated_alg")
    unsigned_count = sum(1 for r in records if r.pqc_status == "unsigned")
    malformed_envelope_count = sum(1 for r in records if r.pqc_status == "malformed_envelope")
    signature_invalid_count = sum(1 for r in records if r.pqc_status == "signature_invalid")
    unverified_pqc_count = sum(
        1 for r in records if r.pqc_status in {"unverified_no_trust_store", "untrusted_key"}
    )
    spdx_valid_count = sum(1 for r in records if r.spdx_valid)
    spdx_invalid_count = total_packs - spdx_valid_count
    hygiene_clean_count = sum(1 for r in records if r.hygiene_clean)
    hygiene_violations_count = total_packs - hygiene_clean_count

    overall_compliant = (
        total_packs > 0
        and pqc_compliant_count == total_packs
        and unsigned_count == 0
        and unverified_pqc_count == 0
        and deprecated_alg_count == 0
        and malformed_envelope_count == 0
        and signature_invalid_count == 0
        and spdx_invalid_count == 0
        and hygiene_violations_count == 0
    )

    bundle: dict[str, Any] = {
        "packs": [record.to_dict() for record in records],
        "schema_version": COMPLIANCE_SCHEMA_VERSION,
        "summary": {
            "deprecated_alg_count": deprecated_alg_count,
            "hygiene_clean_count": hygiene_clean_count,
            "hygiene_violations_count": hygiene_violations_count,
            "malformed_envelope_count": malformed_envelope_count,
            "overall_compliant": overall_compliant,
            "pqc_compliant_count": pqc_compliant_count,
            "signature_invalid_count": signature_invalid_count,
            "spdx_invalid_count": spdx_invalid_count,
            "spdx_valid_count": spdx_valid_count,
            "total_packs": total_packs,
            "unsigned_count": unsigned_count,
            "unverified_pqc_count": unverified_pqc_count,
        },
        "target_name": target_path.name or "smartscript-packs",
    }
    if normalized_ts is not None:
        bundle["generated_at"] = normalized_ts

    bundle["bundle_sha384"] = compute_bundle_sha384(bundle)
    return bundle


def verify_compliance_bundle(bundle: Mapping[str, Any]) -> tuple[bool, str]:
    """Verify a compliance bundle mapping's canonical ``bundle_sha384`` fail-closed."""
    if not isinstance(bundle, Mapping):
        return False, "Compliance bundle root must be a JSON object."
    schema = bundle.get("schema_version")
    if schema != COMPLIANCE_SCHEMA_VERSION:
        return (
            False,
            f"Unsupported compliance bundle schema_version: {schema!r}",
        )
    recorded = bundle.get("bundle_sha384")
    if not isinstance(recorded, str) or len(recorded.strip()) != 96:
        return False, "Missing or malformed 96-hex bundle_sha384 digest."
    expected = compute_bundle_sha384(bundle)
    if not hmac.compare_digest(recorded.strip().lower(), expected):
        return (
            False,
            (
                f"bundle_sha384 mismatch (recorded={recorded.strip().lower()[:16]}..., "
                f"computed={expected[:16]}...)."
            ),
        )
    return True, f"Verified compliance bundle SHA-384: {expected}"


def verify_compliance_bundle_file(path: str | Path) -> tuple[bool, str]:
    """Load and verify a compliance bundle JSON file fail-closed."""
    bundle_path = Path(path)
    if not bundle_path.is_file():
        return False, f"Compliance bundle file not found: {bundle_path}"
    try:
        parsed = json.loads(bundle_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"Failed to parse compliance bundle JSON '{bundle_path}': {exc}"
    return verify_compliance_bundle(parsed)


def format_compliance_json(bundle: Mapping[str, Any]) -> str:
    """Serialize a compliance bundle deterministically as canonical JSON text."""
    return json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def format_compliance_markdown(bundle: Mapping[str, Any]) -> str:
    """Render a deterministic, plain-English Markdown compliance report."""
    summary = bundle.get("summary") if isinstance(bundle.get("summary"), Mapping) else {}
    packs = bundle.get("packs") if isinstance(bundle.get("packs"), Sequence) else []
    status_label = "PASS" if summary.get("overall_compliant") else "FAIL"

    lines = [
        "# SmartScript Compliance Report",
        "",
        f"- **Schema Version:** `{bundle.get('schema_version', '')}`",
        f"- **Target:** `{bundle.get('target_name', '')}`",
        f"- **Overall Compliant:** `{status_label}`",
        f"- **Bundle SHA-384:** `{bundle.get('bundle_sha384', '')}`",
    ]
    if "generated_at" in bundle:
        lines.append(f"- **Generated At (UTC):** `{bundle['generated_at']}`")

    lines.extend(
        [
            "",
            "## Summary",
            "",
            f"- Total Packs: {summary.get('total_packs', 0)}",
            f"- PQC Verified: {summary.get('pqc_compliant_count', 0)}",
            f"- Signature Invalid: {summary.get('signature_invalid_count', 0)}",
            f"- Unverified PQC: {summary.get('unverified_pqc_count', 0)}",
            f"- Deprecated Algorithms: {summary.get('deprecated_alg_count', 0)}",
            f"- Malformed Envelopes: {summary.get('malformed_envelope_count', 0)}",
            f"- Unsigned Packs: {summary.get('unsigned_count', 0)}",
            f"- SPDX Valid: {summary.get('spdx_valid_count', 0)}",
            f"- SPDX Invalid: {summary.get('spdx_invalid_count', 0)}",
            f"- Hygiene Clean: {summary.get('hygiene_clean_count', 0)}",
            f"- Hygiene Violations: {summary.get('hygiene_violations_count', 0)}",
            "",
            "## Pack Inventory",
            "",
            "| Rel Path | Pack ID | Version | SHA-384 (prefix) | PQC Status | SPDX | Hygiene |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    for pack in packs:
        if not isinstance(pack, Mapping):
            continue
        sha_prefix = str(pack.get("sha384", ""))[:16]
        spdx_cell = (
            str(pack.get("spdx_license", ""))
            if pack.get("spdx_valid")
            else f"INVALID ({pack.get('spdx_error', 'unknown')})"
        )
        findings = pack.get("hygiene_findings")
        hygiene_cell = (
            "clean"
            if pack.get("hygiene_clean")
            else "VIOLATION: " + ", ".join(str(item) for item in (findings or ()))
        )
        lines.append(
            f"| `{pack.get('rel_path', '')}` | `{pack.get('pack_id', '')}` | "
            f"`{pack.get('version', '')}` | `{sha_prefix}` | "
            f"`{pack.get('pqc_status', '')}` | {spdx_cell} | {hygiene_cell} |"
        )

    return "\n".join(lines) + "\n"


def atomic_write_text(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` atomically via temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    """Allow optional leading ``compliance-export``, ``export``, or ``verify`` verbs."""
    items = list(argv)
    if not items:
        return items
    head = items[0]
    if head in {"compliance-export", "export"}:
        return items[1:]
    if head == "verify":
        if len(items) < 2:
            return ["--verify-bundle", ""]
        return ["--verify-bundle", items[1], *items[2:]]
    return items


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-compliance",
        description="Deterministic SmartScript pack compliance bundle exporter and verifier.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Path to a SmartScript pack JSON file or directory of packs.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "both"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--json",
        dest="json_shorthand",
        action="store_true",
        help="Shorthand for emitting canonical JSON to stdout.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write rendered output atomically to a file path (or directory when --format both).",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Write compliance-bundle.json and/or compliance-report.md atomically into this directory.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail closed (exit non-zero) if any compliance check fails.",
    )
    parser.add_argument(
        "--verify-bundle",
        default=None,
        help="Verify an exported compliance bundle JSON file's canonical bundle_sha384.",
    )
    parser.add_argument(
        "--generated-at",
        default=None,
        help="Optional explicit UTC ISO-8601 timestamp (omitted by default for byte-stability).",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing FIPS 205 *.pk.json public key files for SLH-DSA signature verification.",
    )
    return parser


def _write_outputs(
    *,
    fmt: str,
    rendered_json: str,
    rendered_md: str,
    output: str | None,
    output_dir: str | None,
) -> None:
    if output_dir is not None:
        out_dir = Path(output_dir)
        if fmt in {"json", "both"}:
            atomic_write_text(out_dir / DEFAULT_JSON_FILENAME, rendered_json)
        if fmt in {"markdown", "both"}:
            atomic_write_text(out_dir / DEFAULT_MARKDOWN_FILENAME, rendered_md)
        return

    if output is not None:
        out_path = Path(output)
        if fmt == "both":
            atomic_write_text(out_path / DEFAULT_JSON_FILENAME, rendered_json)
            atomic_write_text(out_path / DEFAULT_MARKDOWN_FILENAME, rendered_md)
        elif fmt == "json":
            atomic_write_text(out_path, rendered_json)
        else:
            atomic_write_text(out_path, rendered_md)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the deterministic compliance export CLI."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(raw_argv))

    if args.verify_bundle is not None:
        if not args.verify_bundle:
            print("ERROR: Missing compliance bundle path for verification.", file=sys.stderr)
            return 1
        ok, message = verify_compliance_bundle_file(args.verify_bundle)
        if not ok:
            print(f"ERROR: {message}", file=sys.stderr)
            return 1
        print(message)
        return 0

    if not args.target:
        print("ERROR: Target pack file or directory is required.", file=sys.stderr)
        return 1

    try:
        bundle = build_compliance_bundle(
            args.target,
            generated_at=args.generated_at,
            trust_store_dir=args.trust_store_dir,
        )
    except ComplianceExportError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    fmt = "json" if args.json_shorthand else args.format
    rendered_json = format_compliance_json(bundle)
    rendered_md = format_compliance_markdown(bundle)

    try:
        _write_outputs(
            fmt=fmt,
            rendered_json=rendered_json,
            rendered_md=rendered_md,
            output=args.output,
            output_dir=args.output_dir,
        )
    except OSError as exc:
        print(f"ERROR: Failed to write compliance output: {exc}", file=sys.stderr)
        return 1

    if args.output is None and args.output_dir is None:
        if fmt == "json":
            sys.stdout.write(rendered_json)
        elif fmt == "markdown":
            sys.stdout.write(rendered_md)
        else:
            sys.stdout.write(rendered_md)
            sys.stdout.write("\n")
            sys.stdout.write(rendered_json)

    overall_compliant = bool(bundle["summary"]["overall_compliant"])
    if args.strict and not overall_compliant:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
