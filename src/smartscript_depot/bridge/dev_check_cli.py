"""Fast (<500ms) pack-author pre-flight CLI for Smartscript-Depot.

Runs four local read-only checks on a SmartScript pack directory or manifest:
  1. Manifest Schema Validation (JSON validity, required fields, version/type/IDs)
  2. Bucket-A Hygiene Scanning (secrets, tokens, machine-local host paths)
  3. PQC Trust Check (PackEnvelopeV2 presence, SHA-384 digest, FIPS 205 signature)
  4. Dry-Run Plan Verification (step schema, dangling refs, cycles, SHA-384 digest)

Supports both ``dev-check <pack_dir>`` and direct ``<pack_dir>`` invocation:
    python -m smartscript_depot.bridge.dev_check_cli dev-check <pack_dir> [--json]
    python -m smartscript_depot.bridge.dev_check_cli <pack_dir> [--json]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    add_common_cli_args,
    emit_json_or_text,
    extract_envelope_data,
    find_envelope_sidecar,
    load_trusted_keys,
    locate_manifest_in_dir,
    normalize_argv,
    sha384_bytes,
    sha384_canonical_json,
    utc_now_iso,
)
from smartscript_depot.bridge.scaffold_cli import scan_text_for_hygiene_violations
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    validate_entry_point_path,
)
from smartscript_depot.explain import build_dry_run_plan
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    PackEnvelopeV2,
    canonicalize_pack_payload,
    compute_payload_digest,
    verify_pack_envelope,
)

SCHEMA_VERSION = "depot.bridge.dev_check.v1"

_ENTRY_POINT_KEYS: tuple[str, ...] = ("entrypoint", "entry_point", "script", "path")
_SKIP_DIR_NAMES: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache"})
_BINARY_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".whl",
    ".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".wav",
})
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
_VALID_SCHEMA_PREFIX = "smartscript."
_STATUS_TAG = {
    "pass": "[PASS]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
}

__all__ = [
    "SCHEMA_VERSION",
    "main",
    "run_dev_check",
]


def _elapsed_ms(start_ns: int) -> float:
    return round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)


def _locate_manifest(target: Path) -> tuple[Path | None, Path, str | None]:
    """Return ``(manifest_path, pack_root, error_message)`` for *target*."""
    if not target.exists():
        return None, target, f"Target path does not exist: {target.name}"
    if target.is_file():
        return target, target.parent, None
    if not target.is_dir():
        return None, target, f"Target path is neither a file nor a directory: {target.name}"
    found = locate_manifest_in_dir(target)
    if found is not None:
        return found, target, None
    return None, target, f"No SmartScript JSON manifest found in directory '{target.name}'."


def _make_check(
    check_id: str,
    title: str,
    status: str,
    message: str,
    fix_hint: str,
    elapsed_ms: float,
    sha384: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "message": message,
        "fix_hint": fix_hint if status != "pass" else "",
        "elapsed_ms": elapsed_ms,
        "sha384": sha384,
        "evidence": evidence,
    }


def _check_manifest_schema(
    manifest_path: Path | None,
    locate_error: str | None,
) -> tuple[dict[str, Any], bytes | None, dict[str, Any] | None, DagManifest | None]:
    start_ns = time.perf_counter_ns()

    def _res(status: str, message: str, fix_hint: str, sha: str, evidence: dict[str, Any]) -> dict[str, Any]:
        return _make_check("manifest_schema", "Manifest Schema Validation", status, message, fix_hint, _elapsed_ms(start_ns), sha, evidence)

    if manifest_path is None:
        return (
            _res(
                "fail",
                locate_error or "Manifest file could not be located.",
                "Provide a pack directory containing a *.smartscript.json or manifest.json file.",
                "",
                {"manifest_found": False},
            ),
            None,
            None,
            None,
        )

    try:
        raw_bytes = manifest_path.read_bytes()
    except OSError as exc:
        return (
            _res(
                "fail",
                f"Could not read manifest '{manifest_path.name}': {exc}",
                "Ensure the manifest file exists and has read permissions.",
                "",
                {"manifest_found": True, "manifest_name": manifest_path.name},
            ),
            None,
            None,
            None,
        )

    raw_digest = sha384_bytes(raw_bytes)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return (
            _res(
                "fail",
                f"Invalid JSON in '{manifest_path.name}': {exc}",
                "Fix JSON syntax and ensure the manifest is UTF-8 encoded.",
                raw_digest,
                {"manifest_name": manifest_path.name, "json_valid": False},
            ),
            raw_bytes,
            None,
            None,
        )

    if not isinstance(parsed, dict):
        return (
            _res(
                "fail",
                "Manifest root must be a JSON object.",
                "Wrap the manifest fields in a top-level JSON object ({...}).",
                raw_digest,
                {"manifest_name": manifest_path.name, "json_valid": True},
            ),
            raw_bytes,
            None,
            None,
        )

    canonical_digest = sha384_canonical_json(parsed)
    errors: list[str] = []

    schema_version = parsed.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip().startswith(_VALID_SCHEMA_PREFIX):
        errors.append(f"schema_version must start with '{_VALID_SCHEMA_PREFIX}'")

    pack_id = parsed.get("id")
    if not isinstance(pack_id, str) or not pack_id.strip():
        errors.append("missing non-empty 'id'")

    pack_name = parsed.get("name")
    if not isinstance(pack_name, str) or not pack_name.strip():
        errors.append("missing non-empty 'name'")

    version = parsed.get("version")
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version.strip()):
        errors.append("'version' must be a valid semver string (e.g. 0.1.0)")

    steps = parsed.get("steps")
    if not isinstance(steps, list):
        errors.append("'steps' must be a JSON array")

    manifest_obj: DagManifest | None = None
    if not errors:
        try:
            manifest_obj = DagManifest.from_dict(parsed)
        except DagValidationError as exc:
            errors.append(str(exc))

    if errors:
        return (
            _res(
                "fail",
                f"Manifest validation failed: {'; '.join(errors)}.",
                "Add valid schema_version ('smartscript.v2.1'), id, name, semver version, and steps list.",
                canonical_digest,
                {
                    "manifest_name": manifest_path.name,
                    "errors": errors,
                    "schema_version": str(schema_version) if schema_version is not None else "",
                },
            ),
            raw_bytes,
            parsed,
            None,
        )

    assert manifest_obj is not None
    return (
        _res(
            "pass",
            (
                f"Manifest '{manifest_obj.id}' v{manifest_obj.version} "
                f"({manifest_obj.schema_version}, {len(manifest_obj.steps)} step(s)) is valid."
            ),
            "",
            canonical_digest,
            {
                "manifest_name": manifest_path.name,
                "id": manifest_obj.id,
                "version": manifest_obj.version,
                "schema_version": manifest_obj.schema_version,
                "step_count": len(manifest_obj.steps),
            },
        ),
        raw_bytes,
        parsed,
        manifest_obj,
    )


def _iter_scannable_files(target: Path, pack_root: Path) -> list[Path]:
    if target.is_file():
        files = [target]
        sidecar = find_envelope_sidecar(target)
        if sidecar is not None:
            files.append(sidecar)
        return files
    if not pack_root.is_dir():
        return []

    collected: list[Path] = []
    for path in sorted(pack_root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in _BINARY_EXTENSIONS:
            continue
        collected.append(path)
    return collected


def _check_bucket_a_hygiene(target: Path, pack_root: Path) -> dict[str, Any]:
    start_ns = time.perf_counter_ns()
    files = _iter_scannable_files(target, pack_root)
    if not files:
        return _make_check(
            check_id="bucket_a_hygiene",
            title="Bucket-A Hygiene Scanning",
            status="fail",
            message="No pack files found to scan for hygiene violations.",
            fix_hint="Verify the pack path exists and contains readable manifest or source files.",
            elapsed_ms=_elapsed_ms(start_ns),
            sha384="",
            evidence={"files_scanned": 0, "violations": []},
        )

    violations: list[str] = []
    digest_hasher = hashlib.sha384()
    scanned_count = 0

    for file_path in files:
        try:
            rel_label = file_path.relative_to(pack_root).as_posix()
        except ValueError:
            rel_label = file_path.name
        try:
            raw_bytes = file_path.read_bytes()
            text = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned_count += 1
        digest_hasher.update(rel_label.encode("utf-8"))
        digest_hasher.update(b"\x00")
        digest_hasher.update(hashlib.sha384(raw_bytes).digest())
        violations.extend(scan_text_for_hygiene_violations(text, label=rel_label))

    scan_digest = digest_hasher.hexdigest()
    if violations:
        preview = "; ".join(violations[:3])
        extra = f" (+{len(violations) - 3} more)" if len(violations) > 3 else ""
        return _make_check(
            check_id="bucket_a_hygiene",
            title="Bucket-A Hygiene Scanning",
            status="fail",
            message=f"Found {len(violations)} Bucket-A hygiene violation(s): {preview}{extra}.",
            fix_hint="Remove hardcoded local host paths and secret tokens from pack files before publishing.",
            elapsed_ms=_elapsed_ms(start_ns),
            sha384=scan_digest,
            evidence={
                "files_scanned": scanned_count,
                "violation_count": len(violations),
                "violations": violations,
            },
        )

    return _make_check(
        check_id="bucket_a_hygiene",
        title="Bucket-A Hygiene Scanning",
        status="pass",
        message=f"Scanned {scanned_count} file(s) with 0 secret or host-path hygiene hits.",
        fix_hint="",
        elapsed_ms=_elapsed_ms(start_ns),
        sha384=scan_digest,
        evidence={"files_scanned": scanned_count, "violation_count": 0, "violations": []},
    )


def _extract_envelope(
    manifest_path: Path,
    raw_bytes: bytes,
    parsed: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bytes | dict[str, Any], Path | None, str | None]:
    env_data, sidecar, env_err = extract_envelope_data(manifest_path, parsed)
    if env_err is not None or env_data is None:
        return None, raw_bytes, sidecar, env_err
    if sidecar is not None:
        return env_data, raw_bytes, sidecar, None
    payload = {k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}}
    return env_data, payload, None, None


def _payload_matches_digest(payload: bytes | dict[str, Any], expected_digest: str, digest_alg: str) -> bool:
    if not expected_digest:
        return False
    alg = digest_alg or DEFAULT_DIGEST_ALG
    try:
        actual = compute_payload_digest(payload, digest_alg=alg)
    except ValueError:
        return False
    if actual == expected_digest:
        return True
    if isinstance(payload, bytes):
        try:
            parsed_alt = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        if isinstance(parsed_alt, dict):
            try:
                return compute_payload_digest(parsed_alt, digest_alg=alg) == expected_digest
            except ValueError:
                return False
    return False


def _check_pqc_trust(
    manifest_path: Path | None,
    raw_bytes: bytes | None,
    parsed: Mapping[str, Any] | None,
    *,
    trust_store_dir: str | Path | None,
    strict_pqc: bool,
) -> dict[str, Any]:
    start_ns = time.perf_counter_ns()
    payload_sha384 = sha384_bytes(canonicalize_pack_payload(raw_bytes)) if raw_bytes is not None else ""

    def _res(status: str, message: str, fix_hint: str, evidence: dict[str, Any], sha: str = payload_sha384) -> dict[str, Any]:
        return _make_check("pqc_trust", "PQC Trust Check", status, message, fix_hint, _elapsed_ms(start_ns), sha, evidence)

    if manifest_path is None or raw_bytes is None or parsed is None:
        return _res(
            "fail",
            "Cannot check PQC trust without a valid manifest.",
            "Fix the manifest schema errors first, then re-run dev-check.",
            {"envelope_present": False},
            sha=sha384_bytes(raw_bytes) if raw_bytes is not None else "",
        )

    trusted_keys, trust_err = load_trusted_keys(trust_store_dir)
    if trust_err is not None:
        return _res(
            "fail",
            trust_err,
            "Pass a valid --trust-store-dir containing well-formed *.pk.json files.",
            {"envelope_present": False, "trust_store_error": trust_err},
        )

    env_data, payload, sidecar, env_err = _extract_envelope(manifest_path, raw_bytes, parsed)
    if env_err is not None:
        return _res(
            "fail",
            env_err,
            "Regenerate the detached PackEnvelopeV2 sidecar with valid JSON.",
            {"envelope_present": False, "envelope_source": sidecar.name if sidecar is not None else None},
        )

    if env_data is None:
        return _res(
            "fail" if strict_pqc else "warn",
            "No PackEnvelopeV2 signature found (unsigned pack).",
            "Sign the pack with FIPS 205 SLH-DSA and save its *.envelope.json sidecar.",
            {"envelope_present": False, "strict_pqc": strict_pqc},
        )

    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (ValueError, TypeError, KeyError) as exc:
        return _res(
            "fail",
            f"Invalid PackEnvelopeV2 structure: {exc}",
            "Re-sign the pack using sign_pack_envelope() to emit a valid v2.0 envelope.",
            {"envelope_present": True},
        )

    if envelope.schema_version != "2.0":
        return _res(
            "fail",
            f"Unsupported envelope schema_version '{envelope.schema_version}' (expected '2.0').",
            "Re-sign the pack with PackEnvelopeV2 (schema_version '2.0', alg 'slh-dsa-shake-256f').",
            {"envelope_present": True, "envelope_schema_version": envelope.schema_version},
        )

    if not _payload_matches_digest(payload, envelope.payload_digest, envelope.digest_alg):
        return _res(
            "fail",
            "Pack payload digest does not match PackEnvelopeV2.payload_digest.",
            "Re-sign the modified pack so the SHA-384 envelope digest matches the current bytes.",
            {
                "envelope_present": True,
                "digest_alg": envelope.digest_alg,
                "expected_digest": envelope.payload_digest,
                "actual_digest": payload_sha384,
                "key_id": envelope.key_id,
            },
        )

    key_id = envelope.key_id.strip()
    if not key_id:
        return _res(
            "fail",
            "PackEnvelopeV2 is missing required 'key_id'.",
            "Sign the pack with a non-empty key_id matching a pinned public key.",
            {"envelope_present": True, "alg": envelope.alg},
        )

    sig_b64 = envelope.signature_b64.strip()
    if not sig_b64:
        return _res(
            "fail",
            "PackEnvelopeV2 is missing required 'signature_b64'.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )
    try:
        decoded_sig = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        return _res(
            "fail",
            "PackEnvelopeV2 contains malformed base64 in 'signature_b64'.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )
    if not decoded_sig:
        return _res(
            "fail",
            "PackEnvelopeV2 'signature_b64' decoded to empty bytes.",
            "Re-sign the pack with a valid FIPS 205 SLH-DSA signature.",
            {"envelope_present": True, "alg": envelope.alg, "key_id": key_id},
        )

    base_ev: dict[str, Any] = {
        "envelope_present": True,
        "alg": envelope.alg,
        "digest_alg": envelope.digest_alg,
        "key_id": key_id,
        "digest_verified": True,
        "signature_verified": False,
    }
    public_key = trusted_keys.get(key_id)
    if public_key is None:
        if trust_store_dir is not None:
            return _res(
                "fail",
                f"Signer key_id '{key_id}' is not present in --trust-store-dir.",
                f"Pin the '{key_id}' *.pk.json public key in your trust store directory.",
                base_ev,
            )
        if strict_pqc:
            return _res(
                "fail",
                (
                    f"PackEnvelopeV2 ({envelope.alg}/{envelope.digest_alg}) signature for '{key_id}' "
                    "cannot be verified without --trust-store-dir under --strict-pqc."
                ),
                "Re-run with --trust-store-dir <dir> containing the pinned *.pk.json public key.",
                {**base_ev, "strict_pqc": True},
            )
        return _res(
            "warn",
            (
                f"PackEnvelopeV2 ({envelope.alg}/{envelope.digest_alg}) digest verified for '{key_id}', "
                "but no --trust-store-dir was supplied to verify the signature."
            ),
            "Re-run with --trust-store-dir <dir> to verify the FIPS 205 SLH-DSA signature.",
            base_ev,
        )

    verify_result = verify_pack_envelope(payload, envelope, public_key=public_key, pqc_strict=True)
    if not verify_result.ok and verify_result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed_alt = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_alt = None
        if isinstance(parsed_alt, dict):
            verify_result = verify_pack_envelope(parsed_alt, envelope, public_key=public_key, pqc_strict=True)

    if not verify_result.ok:
        return _res(
            "fail",
            f"FIPS 205 PQC verification failed ({verify_result.error or 'SIGNATURE_INVALID'}).",
            "Re-sign the pack with the matching SLH-DSA private key and verify the envelope.",
            {**base_ev, "error": verify_result.error},
        )

    return _res(
        "pass",
        f"Verified {envelope.alg} + {envelope.digest_alg} signature for signer '{key_id}'.",
        "",
        {**base_ev, "signature_verified": True},
    )


def _check_dry_run_plan(
    manifest: DagManifest | None,
    parsed: Mapping[str, Any] | None,
    pack_root: Path,
) -> dict[str, Any]:
    start_ns = time.perf_counter_ns()

    def _res(status: str, message: str, fix_hint: str, sha: str, evidence: dict[str, Any]) -> dict[str, Any]:
        return _make_check("dry_run_plan", "Dry-Run Plan Verification", status, message, fix_hint, _elapsed_ms(start_ns), sha, evidence)

    if manifest is None or parsed is None:
        return _res(
            "fail",
            "Cannot build dry-run plan because manifest validation failed.",
            "Fix the manifest schema errors first, then re-run dev-check.",
            "",
            {"step_count": 0},
        )

    seen_ids: set[str] = set()
    duplicates: list[str] = []
    dangling_refs: list[str] = []
    airlock_errors: list[str] = []

    for step in manifest.steps:
        if step.id in seen_ids:
            duplicates.append(step.id)
        seen_ids.add(step.id)

    for step in manifest.steps:
        for dep in step.depends_on:
            if dep not in seen_ids:
                dangling_refs.append(f"{step.id} -> {dep}")
        for key in _ENTRY_POINT_KEYS:
            value = step.params.get(key)
            if isinstance(value, str) and value.strip():
                try:
                    validate_entry_point_path(value, pack_root=pack_root)
                except EntryPointAirlockError as exc:
                    airlock_errors.append(f"{step.id}.{key}: {exc}")

    issues: list[str] = []
    if duplicates:
        issues.append(f"duplicate step id(s): {', '.join(sorted(set(duplicates)))}")
    if dangling_refs:
        issues.append(f"dangling depends_on ref(s): {', '.join(dangling_refs)}")
    if airlock_errors:
        issues.append(f"entry-point airlock violation(s): {'; '.join(airlock_errors)}")

    if issues:
        return _res(
            "fail",
            f"Dry-run plan failed: {'; '.join(issues)}.",
            "Fix duplicate step IDs, dangling depends_on references, or escaping entry-point paths.",
            "",
            {
                "step_count": len(manifest.steps),
                "duplicates": duplicates,
                "dangling_refs": dangling_refs,
                "airlock_errors": airlock_errors,
            },
        )

    try:
        ordered_nodes = topological_sort_steps(manifest.steps)
    except DagValidationError as exc:
        return _res(
            "fail",
            f"DAG topological sort failed: {exc}",
            "Break the dependency cycle in step 'depends_on' links.",
            "",
            {"step_count": len(manifest.steps), "cycle_error": str(exc)},
        )

    ordered_steps = [node.to_dict() for node in ordered_nodes]
    plan_manifest = manifest.to_dict()
    for field in ("uri", "description", "input_schema", "output_schema", "abilities", "effect_row", "effects"):
        if field in parsed and parsed[field] is not None:
            plan_manifest[field] = parsed[field]

    plan = build_dry_run_plan(plan_manifest, ordered_steps, source_path=str(pack_root))
    plan_digest = sha384_canonical_json(plan)
    return _res(
        "pass",
        f"Dry-run plan verified ({len(ordered_steps)} step(s), sha384={plan_digest[:12]}...).",
        "",
        plan_digest,
        {
            "step_count": len(ordered_steps),
            "execution_order": [node.id for node in ordered_nodes],
            "plan_sha384": plan_digest,
        },
    )


def run_dev_check(
    target: str | Path,
    *,
    trust_store_dir: str | Path | None = None,
    strict: bool = False,
    strict_pqc: bool = False,
) -> dict[str, Any]:
    """Run all 4 fast pack-author pre-flight checks and return a structured receipt."""
    total_start_ns = time.perf_counter_ns()
    target_path = Path(target)
    manifest_path, pack_root, locate_error = _locate_manifest(target_path)

    schema_check, raw_bytes, parsed, manifest = _check_manifest_schema(manifest_path, locate_error)
    hygiene_check = _check_bucket_a_hygiene(target_path, pack_root)
    pqc_check = _check_pqc_trust(
        manifest_path,
        raw_bytes,
        parsed,
        trust_store_dir=trust_store_dir,
        strict_pqc=strict_pqc,
    )
    plan_check = _check_dry_run_plan(manifest, parsed, pack_root)

    checks = [schema_check, hygiene_check, pqc_check, plan_check]
    summary = {"pass": 0, "warn": 0, "fail": 0, "total": len(checks)}
    for check in checks:
        summary[check["status"]] += 1

    if summary["fail"] > 0:
        overall_status = "fail"
    elif summary["warn"] > 0:
        overall_status = "warn"
    else:
        overall_status = "pass"

    passed = overall_status == "pass" or (overall_status == "warn" and not strict)
    overall_sha384 = schema_check["sha384"] or plan_check["sha384"] or hygiene_check["sha384"]
    total_ms = _elapsed_ms(total_start_ns)

    return {
        "schema_version": SCHEMA_VERSION,
        "checked_utc": utc_now_iso(),
        "target": str(target_path),
        "manifest_path": str(manifest_path) if manifest_path is not None else None,
        "passed": passed,
        "overall_status": overall_status,
        "elapsed_ms": total_ms,
        "sha384": overall_sha384,
        "summary": summary,
        "checks": checks,
    }


def _format_plain_english(receipt: Mapping[str, Any]) -> str:
    tag = _STATUS_TAG[receipt["overall_status"]]
    summary = receipt["summary"]
    lines: list[str] = [
        f"Smartscript-Depot Dev Check ({receipt['schema_version']})",
        f"Overall: {tag} (pass={summary['pass']}, warn={summary['warn']}, fail={summary['fail']}) in {receipt['elapsed_ms']:.2f} ms",
    ]
    if receipt.get("sha384"):
        lines.append(f"SHA-384: {receipt['sha384']}")
    lines.append("")
    for check in receipt["checks"]:
        c_tag = _STATUS_TAG[check["status"]]
        lines.append(f"{c_tag} {check['title']} ({check['elapsed_ms']:.2f} ms): {check['message']}")
        if check["fix_hint"]:
            lines.append(f"       Fix: {check['fix_hint']}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-dev-check",
        description="Fast (<500ms) pack-author pre-flight CLI for Smartscript-Depot.",
    )
    parser.add_argument("pack_path", help="Path to a local SmartScript pack directory or manifest JSON file.")
    add_common_cli_args(parser, json_help="Emit structured JSON receipt.")
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing FIPS 205 *.pk.json public key files.",
    )
    parser.add_argument("--strict", action="store_true", help="Treat warnings as failures (exit code 1).")
    parser.add_argument("--strict-pqc", action="store_true", help="Fail on unsigned packs instead of warning.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone fast pack-author pre-flight CLI."""
    parser = _build_parser()
    args = parser.parse_args(normalize_argv(argv, "dev-check"))
    receipt = run_dev_check(
        args.pack_path,
        trust_store_dir=args.trust_store_dir,
        strict=args.strict,
        strict_pqc=args.strict_pqc,
    )
    emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=_format_plain_english)
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
