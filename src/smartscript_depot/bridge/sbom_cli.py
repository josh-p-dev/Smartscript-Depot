"""Deterministic CycloneDX pack SBOM & provenance emitter CLI.

Pure Python 3.11+ stdlib CLI that inspects a single SmartScript pack JSON file
or a directory of packs, validates SPDX license expressions via
``smartscript_depot.security.spdx_license_auditor``, inspects detached or
embedded ``PackEnvelopeV2`` provenance metadata, and emits byte-stable
CycloneDX-compatible SBOM JSON with SHA-384 component digests and a
deterministic SHA-384-derived ``serialNumber``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.security.spdx_license_auditor import (
    SPDXAuditReceipt,
    SPDXLicensePolicy,
    audit_pack_spdx_licenses,
    validate_spdx_expression,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEPRECATED_ALGS,
    PackEnvelopeV2,
    compute_payload_digest,
)

CYCLONEDX_BOM_FORMAT = "CycloneDX"
CYCLONEDX_SPEC_VERSION = "1.6"
SBOM_TOOL_NAME = "smartscript-depot-sbom"
SBOM_TOOL_VERSION = "1.0.0"
SBOM_DIGEST_ALG = "SHA-384"

_ENVELOPE_FIELD_NAMES: tuple[str, ...] = ("envelope", "pqc_envelope", "signature_envelope")
_SIDECAR_SUFFIXES: tuple[str, ...] = (".envelope.json", ".sig.json")

__all__ = [
    "CYCLONEDX_BOM_FORMAT",
    "CYCLONEDX_SPEC_VERSION",
    "SBOM_DIGEST_ALG",
    "SBOM_TOOL_NAME",
    "SBOM_TOOL_VERSION",
    "PackComponentRecord",
    "PackSBOMError",
    "build_pack_sbom",
    "format_sbom_json",
    "format_sbom_summary",
    "load_spdx_policy_file",
    "main",
]


class PackSBOMError(ValueError):
    """Raised when SBOM generation fails closed on invalid input or policy."""


@dataclass(frozen=True)
class PackComponentRecord:
    """Internal normalized record for a single scanned pack artifact."""

    name: str
    version: str
    bom_ref: str
    rel_path: str
    sha384: str
    spdx_raw: str
    spdx_normalized: str
    spdx_valid: bool
    spdx_error: str
    spdx_ids: tuple[str, ...]
    provenance_status: str
    envelope_alg: str = ""
    envelope_digest_alg: str = ""
    envelope_key_id: str = ""
    envelope_schema_version: str = ""
    envelope_created_utc: str = ""
    policy_compliant: bool | None = None
    policy_reason: str = ""


def _deterministic_serial_number(seed_bytes: bytes) -> str:
    """Derive a deterministic UUID-formatted URN from SHA-384 of ``seed_bytes``."""
    digest = hashlib.sha384(seed_bytes).hexdigest()
    return (
        f"urn:uuid:{digest[0:8]}-{digest[8:12]}-5{digest[13:16]}"
        f"-a{digest[17:20]}-{digest[20:32]}"
    )


def _extract_pack_name(mapping: Mapping[str, Any], fallback: str) -> str:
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


def _extract_spdx_raw(mapping: Mapping[str, Any]) -> tuple[bool, str, str]:
    """Return ``(found, raw_text, error)`` for top-level or metadata SPDX license."""
    for key in ("license", "spdx_license"):
        if key in mapping:
            return _coerce_spdx_value(mapping[key])
    metadata = mapping.get("metadata")
    if isinstance(metadata, Mapping):
        for key in ("license", "spdx_license"):
            if key in metadata:
                return _coerce_spdx_value(metadata[key])
    return False, "", "missing SPDX license declaration"


def _coerce_spdx_value(value: Any) -> tuple[bool, str, str]:
    if value is None:
        return True, "", "missing SPDX license declaration"
    if not isinstance(value, str):
        return True, "", f"SPDX license declaration must be a string, got {type(value).__name__}"
    stripped = value.strip()
    if not stripped:
        return True, "", "empty or whitespace SPDX license declaration"
    return True, stripped, ""


def _safe_purl(name: str, version: str) -> str:
    cleaned = name.strip().replace(" ", "-").replace("\\", "/")
    return f"pkg:smartscript/{cleaned}@{version}"


def _find_sidecar_envelope(pack_path: Path) -> Path | None:
    """Locate a detached envelope JSON sidecar for ``pack_path``, if present."""
    candidates = [
        pack_path.with_name(f"{pack_path.name}.envelope.json"),
        pack_path.with_name(f"{pack_path.stem}.envelope.json"),
        pack_path.with_name(f"{pack_path.name}.sig.json"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _is_sidecar_file(path: Path) -> bool:
    lower_name = path.name.lower()
    return any(lower_name.endswith(suffix) for suffix in _SIDECAR_SUFFIXES)


def _inspect_envelope(
    pack_path: Path,
    pack_mapping: Mapping[str, Any],
    raw_bytes: bytes,
) -> tuple[str, PackEnvelopeV2 | None]:
    """Inspect embedded or sidecar ``PackEnvelopeV2`` provenance metadata."""
    env_mapping: Mapping[str, Any] | None = None
    embedded_key: str | None = None

    for key in _ENVELOPE_FIELD_NAMES:
        val = pack_mapping.get(key)
        if val is not None:
            if not isinstance(val, Mapping):
                return "envelope-malformed", None
            env_mapping = val
            embedded_key = key
            break

    if env_mapping is None:
        sidecar = _find_sidecar_envelope(pack_path)
        if sidecar is None:
            return "unsigned", None
        try:
            loaded = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return "envelope-malformed", None
        if not isinstance(loaded, Mapping):
            return "envelope-malformed", None
        env_mapping = loaded

    envelope = PackEnvelopeV2.from_dict(env_mapping)
    norm_alg = envelope.alg.strip().lower()
    norm_digest = (envelope.digest_alg or DEFAULT_DIGEST_ALG).strip().lower()
    if not norm_alg or not envelope.payload_digest:
        return "envelope-malformed", envelope
    if norm_alg in DEPRECATED_ALGS:
        return "envelope-deprecated-alg", envelope

    expected_digest = envelope.payload_digest.strip().lower()
    candidates: list[str] = []
    try:
        candidates.append(compute_payload_digest(raw_bytes, digest_alg=norm_digest))
        if embedded_key is not None:
            stripped = {k: v for k, v in pack_mapping.items() if k != embedded_key}
            candidates.append(compute_payload_digest(stripped, digest_alg=norm_digest))
        else:
            candidates.append(compute_payload_digest(pack_mapping, digest_alg=norm_digest))
    except (TypeError, ValueError):
        return "envelope-malformed", envelope

    if any(hmac.compare_digest(candidate, expected_digest) for candidate in candidates):
        return "envelope-digest-matched", envelope
    return "envelope-digest-mismatch", envelope


def _collect_pack_files(target: Path) -> tuple[Path, list[Path]]:
    """Collect pack JSON files deterministically from a file or directory target."""
    if not target.exists():
        raise PackSBOMError(f"Path not found: {target}")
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
            raise PackSBOMError(f"No pack JSON files found in directory: {target}")
        return target, files
    raise PackSBOMError(f"Unsupported target path: {target}")


def load_spdx_policy_file(path: str | Path) -> SPDXLicensePolicy:
    """Load an ``SPDXLicensePolicy`` from a JSON file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PackSBOMError(f"SPDX policy file not found: {policy_path}")
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackSBOMError(f"Invalid SPDX policy JSON '{policy_path}': {exc}") from exc
    if not isinstance(data, Mapping):
        raise PackSBOMError(f"SPDX policy JSON root must be an object: {policy_path}")

    def _str_set(raw: Any, label: str) -> frozenset[str]:
        if raw is None:
            return frozenset()
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
            raise PackSBOMError(f"Policy field '{label}' must be a list of strings.")
        return frozenset(str(item).strip() for item in raw if str(item).strip())

    def _org_map(raw: Any, label: str) -> dict[str, frozenset[str]]:
        if raw is None:
            return {}
        if not isinstance(raw, Mapping):
            raise PackSBOMError(f"Policy field '{label}' must be an object mapping org -> list.")
        return {str(k): _str_set(v, f"{label}.{k}") for k, v in raw.items()}

    return SPDXLicensePolicy(
        allowed_licenses=_str_set(data.get("allowed_licenses"), "allowed_licenses"),
        denied_licenses=_str_set(data.get("denied_licenses"), "denied_licenses"),
        org_allowed_licenses=_org_map(data.get("org_allowed_licenses"), "org_allowed_licenses"),
        org_denied_licenses=_org_map(data.get("org_denied_licenses"), "org_denied_licenses"),
    )


def _component_to_cyclonedx(record: PackComponentRecord) -> dict[str, Any]:
    properties: list[dict[str, str]] = [
        {"name": "smartscript:path", "value": record.rel_path},
        {"name": "smartscript:provenance:status", "value": record.provenance_status},
        {"name": "smartscript:spdx:valid", "value": "true" if record.spdx_valid else "false"},
    ]
    if record.spdx_raw:
        properties.append({"name": "smartscript:spdx:expression", "value": record.spdx_raw})
    if record.spdx_ids:
        properties.append({"name": "smartscript:spdx:ids", "value": ",".join(record.spdx_ids)})
    if record.spdx_error:
        properties.append({"name": "smartscript:spdx:error", "value": record.spdx_error})
    if record.envelope_alg:
        properties.append({"name": "smartscript:provenance:alg", "value": record.envelope_alg})
    if record.envelope_digest_alg:
        properties.append(
            {"name": "smartscript:provenance:digest-alg", "value": record.envelope_digest_alg}
        )
    if record.envelope_key_id:
        properties.append({"name": "smartscript:provenance:key-id", "value": record.envelope_key_id})
    if record.envelope_schema_version:
        properties.append(
            {
                "name": "smartscript:provenance:schema-version",
                "value": record.envelope_schema_version,
            }
        )
    if record.policy_compliant is not None:
        properties.append(
            {
                "name": "smartscript:policy:compliant",
                "value": "true" if record.policy_compliant else "false",
            }
        )
    if record.policy_reason:
        properties.append({"name": "smartscript:policy:reason", "value": record.policy_reason})

    properties.sort(key=lambda item: (item["name"], item["value"]))

    component: dict[str, Any] = {
        "type": "application",
        "bom-ref": record.bom_ref,
        "name": record.name,
        "version": record.version,
        "purl": _safe_purl(record.name, record.version),
        "hashes": [{"alg": SBOM_DIGEST_ALG, "content": record.sha384}],
        "properties": properties,
    }
    if record.spdx_valid and record.spdx_normalized:
        component["licenses"] = [{"expression": record.spdx_normalized}]
    return component


def build_pack_sbom(
    target: str | Path,
    *,
    policy: SPDXLicensePolicy | None = None,
    org_id: str | None = None,
    strict_spdx: bool = False,
    include_timestamp: bool = False,
) -> tuple[dict[str, Any], SPDXAuditReceipt | None]:
    """Build a deterministic CycloneDX SBOM dictionary for a pack file or directory."""
    target_path = Path(target)
    root_dir, pack_files = _collect_pack_files(target_path)

    loaded_packs: list[tuple[Path, str, bytes, Mapping[str, Any]]] = []
    for pack_file in pack_files:
        rel_path = pack_file.relative_to(root_dir).as_posix()
        try:
            raw_bytes = pack_file.read_bytes()
            decoded = raw_bytes.decode("utf-8-sig")
            parsed = json.loads(decoded)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PackSBOMError(f"Failed to read/parse pack JSON '{pack_file}': {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise PackSBOMError(f"Pack JSON root must be an object: {pack_file}")
        loaded_packs.append((pack_file, rel_path, raw_bytes, parsed))

    policy_receipt: SPDXAuditReceipt | None = None
    policy_by_id: dict[str, tuple[bool, str]] = {}
    if policy is not None:
        audit_inputs: dict[str, Mapping[str, Any]] = {}
        for pack_file, rel_path, _raw_bytes, parsed in loaded_packs:
            pack_name = _extract_pack_name(parsed, pack_file.stem or rel_path)
            audit_inputs[rel_path] = dict(parsed) | {"pack_id": pack_name}
        policy_receipt = audit_pack_spdx_licenses(audit_inputs, policy, org_id=org_id)
        for finding in policy_receipt.findings:
            policy_by_id[finding.pack_id] = (finding.compliant, finding.reason)

    records: list[PackComponentRecord] = []
    invalid_spdx_errors: list[str] = []

    for pack_file, rel_path, raw_bytes, parsed in loaded_packs:
        name = _extract_pack_name(parsed, pack_file.stem or rel_path)
        version = _extract_pack_version(parsed)
        sha384 = hashlib.sha384(raw_bytes).hexdigest()
        bom_ref = f"smartscript:{name}@{version}:{sha384[:16]}"

        found, raw_spdx, coerce_err = _extract_spdx_raw(parsed)
        if not found or coerce_err:
            spdx_valid = False
            spdx_normalized = ""
            spdx_error = coerce_err
            spdx_ids: tuple[str, ...] = ()
        else:
            spdx_valid, detail, spdx_ids = validate_spdx_expression(raw_spdx)
            spdx_normalized = detail if spdx_valid else ""
            spdx_error = "" if spdx_valid else detail

        if not spdx_valid:
            invalid_spdx_errors.append(f"{name}: {spdx_error}")

        prov_status, envelope = _inspect_envelope(pack_file, parsed, raw_bytes)
        pol_entry = policy_by_id.get(name)

        records.append(
            PackComponentRecord(
                name=name,
                version=version,
                bom_ref=bom_ref,
                rel_path=rel_path,
                sha384=sha384,
                spdx_raw=raw_spdx,
                spdx_normalized=spdx_normalized,
                spdx_valid=spdx_valid,
                spdx_error=spdx_error,
                spdx_ids=spdx_ids,
                provenance_status=prov_status,
                envelope_alg=envelope.alg if envelope is not None else "",
                envelope_digest_alg=envelope.digest_alg if envelope is not None else "",
                envelope_key_id=envelope.key_id if envelope is not None else "",
                envelope_schema_version=envelope.schema_version if envelope is not None else "",
                envelope_created_utc=envelope.created_utc if envelope is not None else "",
                policy_compliant=pol_entry[0] if pol_entry is not None else None,
                policy_reason=pol_entry[1] if pol_entry is not None else "",
            )
        )

    if strict_spdx and invalid_spdx_errors:
        raise PackSBOMError(
            "Invalid or missing SPDX license expression(s): " + "; ".join(invalid_spdx_errors)
        )

    records.sort(key=lambda r: (r.name, r.version, r.rel_path, r.sha384))
    components = [_component_to_cyclonedx(record) for record in records]

    all_spdx_valid = all(r.spdx_valid for r in records)
    signed_count = sum(1 for r in records if r.provenance_status != "unsigned")
    unsigned_count = len(records) - signed_count
    matched_count = sum(1 for r in records if r.provenance_status == "envelope-digest-matched")

    content_seed = json.dumps(
        {
            "specVersion": CYCLONEDX_SPEC_VERSION,
            "components": components,
            "policy_sha384": policy_receipt.policy_sha384 if policy_receipt is not None else "",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    content_sha384 = hashlib.sha384(content_seed).hexdigest()
    serial_number = _deterministic_serial_number(content_seed)

    meta_props: list[dict[str, str]] = [
        {"name": "smartscript:component-count", "value": str(len(components))},
        {"name": "smartscript:content-sha384", "value": content_sha384},
        {"name": "smartscript:digest-algorithm", "value": SBOM_DIGEST_ALG},
        {"name": "smartscript:provenance:matched-count", "value": str(matched_count)},
        {"name": "smartscript:provenance:signed-count", "value": str(signed_count)},
        {"name": "smartscript:provenance:unsigned-count", "value": str(unsigned_count)},
        {"name": "smartscript:spdx:all-valid", "value": "true" if all_spdx_valid else "false"},
    ]
    if policy_receipt is not None:
        meta_props.append(
            {"name": "smartscript:policy:compliant", "value": "true" if policy_receipt.compliant else "false"}
        )
        meta_props.append({"name": "smartscript:policy:sha384", "value": policy_receipt.policy_sha384})
    meta_props.sort(key=lambda item: (item["name"], item["value"]))

    root_name = target_path.name or "smartscript-packs"
    metadata: dict[str, Any] = {
        "tools": [{"name": SBOM_TOOL_NAME, "version": SBOM_TOOL_VERSION}],
        "component": {
            "type": "application",
            "bom-ref": f"smartscript:sbom-root:{root_name}",
            "name": root_name,
        },
        "properties": meta_props,
    }
    if include_timestamp:
        metadata["timestamp"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    sbom: dict[str, Any] = {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial_number,
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    return sbom, policy_receipt


def format_sbom_json(sbom: Mapping[str, Any]) -> str:
    """Serialize a CycloneDX SBOM mapping deterministically as JSON text."""
    return json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _prop_map(obj: Mapping[str, Any]) -> dict[str, str]:
    props = obj.get("properties")
    if not isinstance(props, Sequence) or isinstance(props, (str, bytes)):
        return {}
    out: dict[str, str] = {}
    for entry in props:
        if isinstance(entry, Mapping):
            name = entry.get("name")
            value = entry.get("value")
            if isinstance(name, str) and isinstance(value, str):
                out[name] = value
    return out


def format_sbom_summary(
    sbom: Mapping[str, Any],
    *,
    policy_receipt: SPDXAuditReceipt | None = None,
) -> str:
    """Render a plain-English summary of a generated CycloneDX pack SBOM."""
    metadata = sbom.get("metadata") if isinstance(sbom.get("metadata"), Mapping) else {}
    meta_props = _prop_map(metadata)
    components = sbom.get("components") if isinstance(sbom.get("components"), Sequence) else []

    lines = [
        f"Pack SBOM Summary ({sbom.get('bomFormat', '')} {sbom.get('specVersion', '')})",
        f"  Serial Number:  {sbom.get('serialNumber', '')}",
        f"  Content SHA384: {meta_props.get('smartscript:content-sha384', '')}",
        f"  Components:     {len(components)}",
        f"  SPDX All Valid: {meta_props.get('smartscript:spdx:all-valid', 'unknown')}",
        (
            f"  Provenance:     signed={meta_props.get('smartscript:provenance:signed-count', '0')} "
            f"matched={meta_props.get('smartscript:provenance:matched-count', '0')} "
            f"unsigned={meta_props.get('smartscript:provenance:unsigned-count', '0')}"
        ),
    ]
    if policy_receipt is not None:
        status = "PASS" if policy_receipt.compliant else "FAIL"
        lines.append(f"  License Policy: {status} (policy_sha384={policy_receipt.policy_sha384[:16]}...)")

    lines.append("")
    lines.append("Components:")
    for comp in components:
        if not isinstance(comp, Mapping):
            continue
        c_props = _prop_map(comp)
        hashes = comp.get("hashes") if isinstance(comp.get("hashes"), Sequence) else []
        sha_val = ""
        for h in hashes:
            if isinstance(h, Mapping) and h.get("alg") == SBOM_DIGEST_ALG:
                sha_val = str(h.get("content", ""))
                break
        spdx_expr = c_props.get("smartscript:spdx:expression", "(none)")
        spdx_valid = c_props.get("smartscript:spdx:valid", "false")
        prov = c_props.get("smartscript:provenance:status", "unsigned")
        key_id = c_props.get("smartscript:provenance:key-id", "")
        prov_detail = f"{prov} (key_id={key_id})" if key_id else prov
        lines.append(
            f"  - {comp.get('name', '?')}@{comp.get('version', '0.0.0')}\n"
            f"      SHA-384:    {sha_val}\n"
            f"      SPDX:       {spdx_expr} [valid={spdx_valid}]\n"
            f"      Provenance: {prov_detail}"
        )
    return "\n".join(lines)


def _build_policy_from_args(args: argparse.Namespace) -> SPDXLicensePolicy | None:
    has_inline = bool(args.allow_license or args.deny_license)
    if args.policy is None and not has_inline:
        return None
    if args.policy is not None:
        base = load_spdx_policy_file(args.policy)
    else:
        base = SPDXLicensePolicy()
    if not has_inline:
        return base
    extra_allow = frozenset(item.strip() for item in (args.allow_license or ()) if item.strip())
    extra_deny = frozenset(item.strip() for item in (args.deny_license or ()) if item.strip())
    return SPDXLicensePolicy(
        allowed_licenses=base.allowed_licenses | extra_allow,
        denied_licenses=base.denied_licenses | extra_deny,
        org_allowed_licenses=base.org_allowed_licenses,
        org_denied_licenses=base.org_denied_licenses,
        org_policies=base.org_policies,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-sbom",
        description="Deterministic CycloneDX pack SBOM & provenance emitter.",
    )
    parser.add_argument(
        "target",
        help="Path to a SmartScript pack JSON file or a directory containing pack JSON files.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic CycloneDX SBOM JSON to stdout.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Emit a plain-English summary of components, SHA-384 digests, SPDX validity, and provenance.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write deterministic CycloneDX SBOM JSON to the given file path.",
    )
    parser.add_argument(
        "--strict",
        "--strict-spdx",
        dest="strict_spdx",
        action="store_true",
        help="Fail closed if any pack has a missing or invalid SPDX license expression.",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Path to a JSON SPDX license policy file.",
    )
    parser.add_argument(
        "--org",
        default=None,
        help="Organization identifier for multi-org SPDX license policy evaluation.",
    )
    parser.add_argument(
        "--allow-license",
        action="append",
        default=None,
        help="Allow an SPDX license identifier (repeatable).",
    )
    parser.add_argument(
        "--deny-license",
        action="append",
        default=None,
        help="Deny an SPDX license identifier (repeatable).",
    )
    parser.add_argument(
        "--include-timestamp",
        action="store_true",
        help="Include UTC metadata.timestamp (omitted by default for byte-for-byte determinism).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the deterministic CycloneDX pack SBOM emitter CLI."""
    parser = _build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    try:
        policy = _build_policy_from_args(args)
        sbom, policy_receipt = build_pack_sbom(
            args.target,
            policy=policy,
            org_id=args.org,
            strict_spdx=bool(args.strict_spdx),
            include_timestamp=bool(args.include_timestamp),
        )
    except PackSBOMError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered_json = format_sbom_json(sbom)
    if args.output is not None:
        out_path = Path(args.output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered_json, encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Failed to write SBOM output '{out_path}': {exc}", file=sys.stderr)
            return 1

    if (args.summary or args.output is not None) and not args.json:
        print(format_sbom_summary(sbom, policy_receipt=policy_receipt))
    else:
        sys.stdout.write(rendered_json)

    if policy_receipt is not None and not policy_receipt.compliant:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
