"""Deterministic CycloneDX pack SBOM & provenance emitter CLI.

Pure Python 3.11+ stdlib CLI that inspects a single SmartScript pack JSON file
or a directory of packs, validates SPDX license expressions, inspects detached
or embedded ``PackEnvelopeV2`` provenance metadata, and emits byte-stable
CycloneDX-compatible SBOM JSON with SHA-384 component digests and a
deterministic SHA-384-derived ``serialNumber``.
"""

from __future__ import annotations

import argparse
import hmac
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    atomic_write_text,
    canonical_json_bytes,
    emit_error,
    find_envelope_sidecar,
    is_envelope_sidecar,
    is_skipped_json,
    load_json_object,
    run_cli_main,
    sha384_bytes,
    sha384_file,
    utc_now_iso,
)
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
    d = sha384_bytes(seed_bytes)
    return f"urn:uuid:{d[0:8]}-{d[8:12]}-5{d[13:16]}-a{d[17:20]}-{d[20:32]}"


def _extract_str(mapping: Mapping[str, Any], *keys: str, default: str = "") -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return default


def _extract_pack_version(mapping: Mapping[str, Any]) -> str:
    meta = mapping.get("metadata")
    return _extract_str(mapping, "version") or (
        _extract_str(meta, "version") if isinstance(meta, Mapping) else ""
    ) or "0.0.0"


def _coerce_spdx_value(value: Any) -> tuple[bool, str, str]:
    if value is None:
        return True, "", "missing SPDX license declaration"
    if not isinstance(value, str):
        return True, "", f"SPDX license declaration must be a string, got {type(value).__name__}"
    stripped = value.strip()
    return (True, stripped, "") if stripped else (True, "", "empty or whitespace SPDX license declaration")


def _extract_spdx_raw(mapping: Mapping[str, Any]) -> tuple[bool, str, str]:
    for source in (mapping, mapping.get("metadata")):
        if isinstance(source, Mapping):
            for key in ("license", "spdx_license"):
                if key in source:
                    return _coerce_spdx_value(source[key])
    return False, "", "missing SPDX license declaration"


def _inspect_envelope(
    pack_path: Path, pack_mapping: Mapping[str, Any], raw_bytes: bytes
) -> tuple[str, PackEnvelopeV2 | None]:
    env_mapping: Mapping[str, Any] | None = None
    embedded_key: str | None = None
    for key in _ENVELOPE_FIELD_NAMES:
        val = pack_mapping.get(key)
        if val is not None:
            if not isinstance(val, Mapping):
                return "envelope-malformed", None
            env_mapping, embedded_key = val, key
            break

    if env_mapping is None:
        sidecar = find_envelope_sidecar(pack_path)
        if sidecar is None:
            return "unsigned", None
        try:
            env_mapping = load_json_object(sidecar, label=sidecar.name)
        except (OSError, ValueError, TypeError):
            return "envelope-malformed", None

    envelope = PackEnvelopeV2.from_dict(env_mapping)
    norm_alg = envelope.alg.strip().lower()
    norm_digest = (envelope.digest_alg or DEFAULT_DIGEST_ALG).strip().lower()
    if not norm_alg or not envelope.payload_digest:
        return "envelope-malformed", envelope
    if norm_alg in DEPRECATED_ALGS:
        return "envelope-deprecated-alg", envelope

    expected = envelope.payload_digest.strip().lower()
    alt = {k: v for k, v in pack_mapping.items() if k != embedded_key} if embedded_key else pack_mapping
    try:
        candidates = (
            compute_payload_digest(raw_bytes, digest_alg=norm_digest),
            compute_payload_digest(alt, digest_alg=norm_digest),
        )
    except (TypeError, ValueError):
        return "envelope-malformed", envelope

    status = "envelope-digest-matched" if any(hmac.compare_digest(c, expected) for c in candidates) else "envelope-digest-mismatch"
    return status, envelope


def _collect_pack_files(target: Path) -> tuple[Path, list[Path]]:
    if not target.exists():
        raise PackSBOMError(f"Path not found: {target}")
    if target.is_file():
        return target.parent, [target]
    if target.is_dir():
        files = sorted(
            (p for p in target.rglob("*.json") if p.is_file() and not is_envelope_sidecar(p) and not is_skipped_json(p)),
            key=lambda p: p.relative_to(target).as_posix(),
        )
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
        data = load_json_object(policy_path, label=str(policy_path))
    except (OSError, ValueError, TypeError) as exc:
        raise PackSBOMError(f"Invalid SPDX policy JSON '{policy_path}': {exc}") from exc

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


def _sorted_props(pairs: Sequence[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in sorted((k, v) for k, v in pairs if v)]


def _component_to_cyclonedx(record: PackComponentRecord) -> dict[str, Any]:
    pairs = [
        ("smartscript:path", record.rel_path),
        ("smartscript:provenance:status", record.provenance_status),
        ("smartscript:spdx:valid", "true" if record.spdx_valid else "false"),
        ("smartscript:spdx:expression", record.spdx_raw),
        ("smartscript:spdx:ids", ",".join(record.spdx_ids)),
        ("smartscript:spdx:error", record.spdx_error),
        ("smartscript:provenance:alg", record.envelope_alg),
        ("smartscript:provenance:digest-alg", record.envelope_digest_alg),
        ("smartscript:provenance:key-id", record.envelope_key_id),
        ("smartscript:provenance:schema-version", record.envelope_schema_version),
        ("smartscript:policy:reason", record.policy_reason),
    ]
    if record.policy_compliant is not None:
        pairs.append(("smartscript:policy:compliant", "true" if record.policy_compliant else "false"))
    cleaned_name = record.name.strip().replace(" ", "-").replace("\\", "/")
    component: dict[str, Any] = {
        "type": "application",
        "bom-ref": record.bom_ref,
        "name": record.name,
        "version": record.version,
        "purl": f"pkg:smartscript/{cleaned_name}@{record.version}",
        "hashes": [{"alg": SBOM_DIGEST_ALG, "content": record.sha384}],
        "properties": _sorted_props(pairs),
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
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PackSBOMError(f"Failed to read/parse pack JSON '{pack_file}': {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise PackSBOMError(f"Pack JSON root must be an object: {pack_file}")
        loaded_packs.append((pack_file, rel_path, raw_bytes, parsed))

    policy_receipt: SPDXAuditReceipt | None = None
    policy_by_id: dict[str, tuple[bool, str]] = {}
    if policy is not None:
        audit_inputs = {
            rel: dict(parsed) | {"pack_id": _extract_str(parsed, "pack_id", "id", "name", default=pf.stem or rel)}
            for pf, rel, _rb, parsed in loaded_packs
        }
        policy_receipt = audit_pack_spdx_licenses(audit_inputs, policy, org_id=org_id)
        policy_by_id = {f.pack_id: (f.compliant, f.reason) for f in policy_receipt.findings}

    records: list[PackComponentRecord] = []
    invalid_spdx_errors: list[str] = []
    for pack_file, rel_path, raw_bytes, parsed in loaded_packs:
        name = _extract_str(parsed, "pack_id", "id", "name", default=pack_file.stem or rel_path)
        version = _extract_pack_version(parsed)
        sha384 = sha384_file(pack_file)
        found, raw_spdx, coerce_err = _extract_spdx_raw(parsed)
        if not found or coerce_err:
            spdx_valid, spdx_norm, spdx_err, spdx_ids = False, "", coerce_err, ()
        else:
            spdx_valid, detail, spdx_ids = validate_spdx_expression(raw_spdx)
            spdx_norm, spdx_err = (detail, "") if spdx_valid else ("", detail)
        if not spdx_valid:
            invalid_spdx_errors.append(f"{name}: {spdx_err}")

        prov_status, env = _inspect_envelope(pack_file, parsed, raw_bytes)
        pol = policy_by_id.get(name)
        records.append(
            PackComponentRecord(
                name=name,
                version=version,
                bom_ref=f"smartscript:{name}@{version}:{sha384[:16]}",
                rel_path=rel_path,
                sha384=sha384,
                spdx_raw=raw_spdx,
                spdx_normalized=spdx_norm,
                spdx_valid=spdx_valid,
                spdx_error=spdx_err,
                spdx_ids=spdx_ids,
                provenance_status=prov_status,
                envelope_alg=env.alg if env is not None else "",
                envelope_digest_alg=env.digest_alg if env is not None else "",
                envelope_key_id=env.key_id if env is not None else "",
                envelope_schema_version=env.schema_version if env is not None else "",
                envelope_created_utc=env.created_utc if env is not None else "",
                policy_compliant=pol[0] if pol is not None else None,
                policy_reason=pol[1] if pol is not None else "",
            )
        )

    if strict_spdx and invalid_spdx_errors:
        raise PackSBOMError("Invalid or missing SPDX license expression(s): " + "; ".join(invalid_spdx_errors))

    records.sort(key=lambda r: (r.name, r.version, r.rel_path, r.sha384))
    components = [_component_to_cyclonedx(r) for r in records]
    signed = sum(1 for r in records if r.provenance_status != "unsigned")
    matched = sum(1 for r in records if r.provenance_status == "envelope-digest-matched")
    seed = canonical_json_bytes(
        {
            "specVersion": CYCLONEDX_SPEC_VERSION,
            "components": components,
            "policy_sha384": policy_receipt.policy_sha384 if policy_receipt is not None else "",
        }
    )
    meta_pairs = [
        ("smartscript:component-count", str(len(components))),
        ("smartscript:content-sha384", sha384_bytes(seed)),
        ("smartscript:digest-algorithm", SBOM_DIGEST_ALG),
        ("smartscript:provenance:matched-count", str(matched)),
        ("smartscript:provenance:signed-count", str(signed)),
        ("smartscript:provenance:unsigned-count", str(len(records) - signed)),
        ("smartscript:spdx:all-valid", "true" if all(r.spdx_valid for r in records) else "false"),
    ]
    if policy_receipt is not None:
        meta_pairs.extend([
            ("smartscript:policy:compliant", "true" if policy_receipt.compliant else "false"),
            ("smartscript:policy:sha384", policy_receipt.policy_sha384),
        ])

    root_name = target_path.name or "smartscript-packs"
    metadata: dict[str, Any] = {
        "tools": [{"name": SBOM_TOOL_NAME, "version": SBOM_TOOL_VERSION}],
        "component": {"type": "application", "bom-ref": f"smartscript:sbom-root:{root_name}", "name": root_name},
        "properties": _sorted_props(meta_pairs),
    }
    if include_timestamp:
        metadata["timestamp"] = utc_now_iso()

    sbom: dict[str, Any] = {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": _deterministic_serial_number(seed),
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
    return {
        e["name"]: e["value"]
        for e in props
        if isinstance(e, Mapping) and isinstance(e.get("name"), str) and isinstance(e.get("value"), str)
    }


def format_sbom_summary(sbom: Mapping[str, Any], *, policy_receipt: SPDXAuditReceipt | None = None) -> str:
    """Render a plain-English summary of a generated CycloneDX pack SBOM."""
    meta = _prop_map(sbom["metadata"]) if isinstance(sbom.get("metadata"), Mapping) else {}
    components = sbom.get("components") if isinstance(sbom.get("components"), Sequence) else []
    lines = [
        f"Pack SBOM Summary ({sbom.get('bomFormat', '')} {sbom.get('specVersion', '')})",
        f"  Serial Number:  {sbom.get('serialNumber', '')}",
        f"  Content SHA384: {meta.get('smartscript:content-sha384', '')}",
        f"  Components:     {len(components)}",
        f"  SPDX All Valid: {meta.get('smartscript:spdx:all-valid', 'unknown')}",
        (
            f"  Provenance:     signed={meta.get('smartscript:provenance:signed-count', '0')} "
            f"matched={meta.get('smartscript:provenance:matched-count', '0')} "
            f"unsigned={meta.get('smartscript:provenance:unsigned-count', '0')}"
        ),
    ]
    if policy_receipt is not None:
        status = "PASS" if policy_receipt.compliant else "FAIL"
        lines.append(f"  License Policy: {status} (policy_sha384={policy_receipt.policy_sha384[:16]}...)")

    lines.extend(["", "Components:"])
    for comp in components:
        if not isinstance(comp, Mapping):
            continue
        cp = _prop_map(comp)
        hashes = comp.get("hashes") if isinstance(comp.get("hashes"), Sequence) else []
        sha_val = next(
            (str(h.get("content", "")) for h in hashes if isinstance(h, Mapping) and h.get("alg") == SBOM_DIGEST_ALG),
            "",
        )
        prov = cp.get("smartscript:provenance:status", "unsigned")
        key_id = cp.get("smartscript:provenance:key-id", "")
        lines.append(
            f"  - {comp.get('name', '?')}@{comp.get('version', '0.0.0')}\n"
            f"      SHA-384:    {sha_val}\n"
            f"      SPDX:       {cp.get('smartscript:spdx:expression', '(none)')} [valid={cp.get('smartscript:spdx:valid', 'false')}]\n"
            f"      Provenance: {f'{prov} (key_id={key_id})' if key_id else prov}"
        )
    return "\n".join(lines)


def _build_policy_from_args(args: argparse.Namespace) -> SPDXLicensePolicy | None:
    has_inline = bool(args.allow_license or args.deny_license)
    if args.policy is None and not has_inline:
        return None
    base = load_spdx_policy_file(args.policy) if args.policy is not None else SPDXLicensePolicy()
    if not has_inline:
        return base
    return SPDXLicensePolicy(
        allowed_licenses=base.allowed_licenses | frozenset(i.strip() for i in (args.allow_license or ()) if i.strip()),
        denied_licenses=base.denied_licenses | frozenset(i.strip() for i in (args.deny_license or ()) if i.strip()),
        org_allowed_licenses=base.org_allowed_licenses,
        org_denied_licenses=base.org_denied_licenses,
        org_policies=base.org_policies,
    )


def _handle_cli(args: argparse.Namespace) -> int:
    sbom, policy_receipt = build_pack_sbom(
        args.target,
        policy=_build_policy_from_args(args),
        org_id=args.org,
        strict_spdx=bool(args.strict_spdx),
        include_timestamp=bool(args.include_timestamp),
    )
    rendered_json = format_sbom_json(sbom)
    if args.output is not None:
        try:
            atomic_write_text(Path(args.output), rendered_json)
        except OSError as exc:
            return emit_error("io_error", f"Failed to write SBOM output '{args.output}': {exc}", as_json=False)
    if (args.summary or args.output is not None) and not args.json:
        print(format_sbom_summary(sbom, policy_receipt=policy_receipt))
    else:
        sys.stdout.write(rendered_json)
    return 1 if policy_receipt is not None and not policy_receipt.compliant else 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-sbom",
    description="Deterministic CycloneDX pack SBOM & provenance emitter.",
    handler=_handle_cli,
    add_json=True,
    json_help="Emit deterministic CycloneDX SBOM JSON to stdout.",
    error_types=(PackSBOMError,),
    args=(
        (("target",), {"help": "Path to a SmartScript pack JSON file or a directory containing pack JSON files."}),
        (("--summary",), {"action": "store_true", "help": "Emit a plain-English summary of components, SHA-384 digests, SPDX validity, and provenance."}),
        (("-o", "--output"), {"default": None, "help": "Write deterministic CycloneDX SBOM JSON to the given file path."}),
        (("--strict", "--strict-spdx"), {"dest": "strict_spdx", "action": "store_true", "help": "Fail closed if any pack has a missing or invalid SPDX license expression."}),
        (("--policy",), {"default": None, "help": "Path to a JSON SPDX license policy file."}),
        (("--org",), {"default": None, "help": "Organization identifier for multi-org SPDX license policy evaluation."}),
        (("--allow-license",), {"action": "append", "default": None, "help": "Allow an SPDX license identifier (repeatable)."}),
        (("--deny-license",), {"action": "append", "default": None, "help": "Deny an SPDX license identifier (repeatable)."}),
        (("--include-timestamp",), {"action": "store_true", "help": "Include UTC metadata.timestamp (omitted by default for byte-for-byte determinism)."}),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the deterministic CycloneDX pack SBOM emitter CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
