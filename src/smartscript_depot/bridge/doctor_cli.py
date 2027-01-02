"""One-command standalone Pack Doctor CLI for Smartscript-Depot.

Runs five read-safe self-check probes with pure Python 3.11+ stdlib:
  1. Python 3.11+ & Pure Stdlib Health
  2. PQC Trust Store & Revocation Readiness
  3. Installed Pack Signatures & Airlock Health
  4. Temp Directory & Loopback Socket Readiness
  5. Offline Library & Registry Lookup Speed

Supports both ``doctor`` subcommand and direct flag invocation:
    python -m smartscript_depot.bridge.doctor_cli [--json] [flags]
    python -m smartscript_depot.bridge.doctor_cli doctor [--json] [flags]
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import socket
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    build_cli_parser,
    canonical_json_bytes,
    emit_json_or_text,
    find_envelope_sidecar,
    is_envelope_sidecar,
    normalize_argv,
    sha384_bytes,
    utc_now_iso,
)
from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    DEFAULT_TRUST_STORE_PATH,
    TrustStoreError,
    load_revocation_state,
    load_trust_store,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    validate_entry_point_path,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)
from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2, verify_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import load_public_key

SCHEMA_VERSION = "depot.bridge.pack_doctor.v1"
_MIN_PYTHON = (3, 11)
_REQUIRED_STDLIB_MODULES: tuple[str, ...] = ("hashlib", "json", "socket", "sqlite3", "tempfile", "ssl", "hmac")
_ENTRY_POINT_KEYS: tuple[str, ...] = ("entrypoint", "entry_point", "script", "path")
_STATUS_TAG = {"pass": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]"}
_CLI_ARGS: tuple[ArgDef, ...] = (
    (("--trust-store",), {"default": None, "help": "Path to a trust_cli SHA-384 trust store JSON file."}),
    (("--trust-store-dir",), {"default": None, "help": "Directory containing FIPS 205 *.pk.json public key files."}),
    (("--packs-dir",), {"action": "append", "default": None, "help": "Additional directory of SmartScript pack manifests to inspect (repeatable)."}),
    (("--temp-dir",), {"default": None, "help": "Directory to probe for atomic create/fsync/replace/cleanup."}),
    (("--strict",), {"action": "store_true", "help": "Treat warnings as failures (exit code 1)."}),
    (("--strict-pqc",), {"action": "store_true", "help": "Fail on unsigned packs instead of warning."}),
)

__all__ = ["SCHEMA_VERSION", "main", "run_doctor"]


@dataclass(frozen=True, slots=True)
class _TrustContext:
    store_keys: dict[str, dict[str, Any]]
    pk_keys: dict[str, bytes]
    revoked_key_ids: frozenset[str]
    has_trust_config: bool


def _make_check(check_id: str, title: str, status: str, message: str, remediation: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return {"id": check_id, "title": title, "status": status, "message": message, "remediation": remediation, "evidence": evidence}


def _probe_runtime_stdlib() -> dict[str, Any]:
    version_tuple = tuple(sys.version_info[:3])
    version_str = ".".join(map(str, version_tuple))
    version_ok = sys.version_info >= _MIN_PYTHON
    missing_modules: list[str] = []
    for mod_name in _REQUIRED_STDLIB_MODULES:
        try:
            importlib.import_module(mod_name)
        except ImportError:
            missing_modules.append(mod_name)
    sha384_ok = "sha384" in hashlib.algorithms_available

    issues: list[str] = []
    remediations: list[str] = []
    if not version_ok:
        issues.append(f"Python {version_str} is below required 3.11+.")
        remediations.append("Upgrade the runtime to Python 3.11 or newer.")
    if missing_modules:
        issues.append(f"Missing required stdlib modules: {', '.join(missing_modules)}.")
        remediations.append("Use a complete Python 3.11+ standard library installation.")
    if not sha384_ok:
        issues.append("hashlib does not advertise sha384 support.")
        remediations.append("Rebuild or install Python with OpenSSL SHA-384 support.")

    status = "fail" if issues else "pass"
    message = f"Python {version_str} with pure stdlib runtime ready." if status == "pass" else " ".join(issues)
    return _make_check(
        "runtime_stdlib",
        "Python 3.11+ & Pure Stdlib Health",
        status,
        message,
        " ".join(remediations),
        {"python_version": version_str, "version_ok": version_ok, "sha384_available": sha384_ok, "missing_modules": missing_modules},
    )


def _load_trust_dir_keys(trust_store_dir: Path) -> tuple[dict[str, bytes], str | None]:
    if not trust_store_dir.is_dir():
        return {}, f"Trust store directory not found: {trust_store_dir}"
    pk_keys: dict[str, bytes] = {}
    for pk_file in sorted(trust_store_dir.glob("*.pk.json")):
        try:
            pk_bytes, key_id, _alg = load_public_key(pk_file)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return {}, f"Failed to load public key {pk_file.name}: {exc}"
        pk_keys[key_id] = pk_bytes
    return pk_keys, None


def _probe_pqc_trust_store(
    trust_store_path: str | Path | None,
    trust_store_dir: str | Path | None,
    *,
    strict: bool,
) -> tuple[dict[str, Any], _TrustContext]:
    explicit_store = trust_store_path is not None
    store_path = Path(trust_store_path) if explicit_store else DEFAULT_TRUST_STORE_PATH
    dir_path = Path(trust_store_dir) if trust_store_dir is not None else None
    store_keys: dict[str, dict[str, Any]] = {}
    pk_keys: dict[str, bytes] = {}
    revoked_ids: set[str] = set()
    failures: list[str] = []
    warnings: list[str] = []
    remediations: list[str] = []

    store_present = store_path.exists()
    revocation_tree_size = 0
    checkpoint_id = ""
    store_epoch: int | None = None

    if store_present:
        try:
            store = load_trust_store(store_path)
            store_epoch = int(store["epoch"])
            for entry in store["keys"]:
                if kid := str(entry.get("key_id", "")).strip():
                    store_keys[kid] = dict(entry)
                    if entry.get("status") == "revoked":
                        revoked_ids.add(kid)
            entries, log, checkpoint = load_revocation_state(
                store_path.parent / "revocation_log.json",
                store_path.parent / "revocation_checkpoint.json",
                registry_id=str(store.get("registry_id", DEFAULT_REGISTRY_ID)),
            )
            revocation_tree_size = log.tree_size
            checkpoint_id = checkpoint.checkpoint_id if checkpoint is not None else ""
            revoked_ids.update(kid for entry in entries if (kid := str(entry.get("key_id", "")).strip()))
        except (TrustStoreError, TransparencyLogError, CheckpointIntegrityError, ValueError) as exc:
            failures.append(f"Trust store verification failed: {exc}")
            remediations.append("Restore a valid SHA-384 verified trust store and revocation checkpoint.")
    elif explicit_store or dir_path is None:
        (failures if strict else warnings).append(
            f"Trust store not found: {store_path}" if strict else f"Trust store not found at {store_path}; running without pinned trust store."
        )
        remediations.append("Initialize a trust store with 'smartscript-depot-trust pin' or pass --trust-store-dir.")

    dir_loaded_count = 0
    if dir_path is not None:
        loaded_keys, dir_error = _load_trust_dir_keys(dir_path)
        if dir_error is not None:
            failures.append(dir_error)
            remediations.append("Provide a valid --trust-store-dir containing well-formed *.pk.json files.")
        else:
            pk_keys.update(loaded_keys)
            dir_loaded_count = len(loaded_keys)

    if failures:
        status, message = "fail", " ".join(failures)
    elif warnings:
        status, message = "warn", " ".join(warnings)
    else:
        status = "pass"
        message = f"Trust store ready (store_keys={len(store_keys)}, pk_dir_keys={dir_loaded_count}, revoked={len(revoked_ids)})."

    evidence: dict[str, Any] = {
        "trust_store_path": str(store_path),
        "trust_store_present": store_present,
        "trust_store_epoch": store_epoch,
        "trust_store_key_count": len(store_keys),
        "trust_store_dir": str(dir_path) if dir_path is not None else None,
        "pk_dir_key_count": dir_loaded_count,
        "revoked_key_count": len(revoked_ids),
        "revocation_tree_size": revocation_tree_size,
        "checkpoint_id": checkpoint_id,
    }
    check = _make_check("pqc_trust_store", "PQC Trust Store & Revocation Readiness", status, message, " ".join(dict.fromkeys(remediations)), evidence)
    ctx = _TrustContext(store_keys, pk_keys, frozenset(revoked_ids), store_present or bool(pk_keys) or dir_path is not None)
    return check, ctx


def _discover_packs(packs_dirs: Sequence[str | Path], *, include_builtin: bool) -> list[tuple[Path, Path | None, str]]:
    discovered: list[tuple[Path, Path | None, str]] = []
    seen: set[Path] = set()

    def _add(path: Path, root: Path | None, label: str) -> None:
        if is_envelope_sidecar(path):
            return
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            discovered.append((path, root, label))

    if include_builtin:
        for entry in PackRegistry(include_defaults=True, discover_plugins=False).list_packs():
            _add(Path(entry["path"]), None, str(entry["uri"]))
    for raw_dir in packs_dirs:
        root = Path(raw_dir)
        if not root.is_dir():
            discovered.append((root, root, str(root)))
            continue
        for candidate in sorted(root.rglob("*.json")):
            _add(candidate, root, candidate.name)
    return discovered


def _validate_step_entry_points(parsed: Mapping[str, Any], pack_root: Path) -> str | None:
    steps = parsed.get("steps")
    if not isinstance(steps, list):
        return None
    for step in steps:
        params = step.get("params") if isinstance(step, Mapping) else None
        if not isinstance(params, Mapping):
            continue
        for key in _ENTRY_POINT_KEYS:
            value = params.get(key)
            if isinstance(value, str) and value.strip():
                try:
                    validate_entry_point_path(value, pack_root=pack_root)
                except EntryPointAirlockError as exc:
                    return str(exc)
    return None


def _extract_envelope(
    path: Path,
    raw_bytes: bytes,
    parsed: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, bytes | dict[str, Any] | None, str | None]:
    if (sidecar := find_envelope_sidecar(path)) is not None:
        try:
            env_data = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, None, f"Malformed envelope sidecar {sidecar.name}: {exc}"
        if not isinstance(env_data, dict):
            return None, None, f"Envelope sidecar {sidecar.name} must be a JSON object"
        return env_data, raw_bytes, None
    embedded = parsed.get("pqc_envelope") or parsed.get("envelope")
    if isinstance(embedded, dict):
        return embedded, {k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}}, None
    return None, None, None


def _verify_pack_envelope_entry(
    label: str,
    env_data: dict[str, Any],
    payload: bytes | dict[str, Any],
    trust_ctx: _TrustContext,
) -> tuple[str, str]:
    try:
        envelope = PackEnvelopeV2.from_dict(env_data)
    except (ValueError, KeyError, TypeError) as exc:
        return "fail", f"{label}: invalid PQC envelope ({exc})"
    key_id = envelope.key_id.strip()
    if not key_id:
        return "fail", f"{label}: PQC envelope missing key_id"
    if key_id in trust_ctx.revoked_key_ids:
        return "fail", f"{label}: signer key_id {key_id!r} is revoked"
    public_key = trust_ctx.pk_keys.get(key_id)
    if public_key is None:
        if key_id in trust_ctx.store_keys:
            return "warn", f"{label}: signer {key_id!r} pinned by digest only; pass --trust-store-dir for full FIPS 205 verification"
        if trust_ctx.has_trust_config:
            return "fail", f"{label}: signer key_id {key_id!r} is not trusted"
        return "warn", f"{label}: no trust key loaded to verify signer {key_id!r}"

    result = verify_pack_envelope(payload, envelope, public_key=public_key, pqc_strict=True)
    if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
        try:
            parsed_alt = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_alt = None
        if isinstance(parsed_alt, dict):
            result = verify_pack_envelope(parsed_alt, envelope, public_key=public_key, pqc_strict=True)
    return ("pass", "") if result.ok else ("fail", f"{label}: FIPS 205 verification failed ({result.error or 'SIGNATURE_INVALID'})")


def _inspect_single_pack(
    path: Path,
    pack_root: Path | None,
    label: str,
    trust_ctx: _TrustContext,
    *,
    strict_pqc: bool,
) -> tuple[str, str, str]:
    if not path.is_file():
        return "fail", f"{label}: packs directory or manifest not found", ""
    try:
        validate_entry_point_path(path, pack_root=pack_root)
    except EntryPointAirlockError as exc:
        return "fail", f"{label}: {exc}", ""
    try:
        raw_bytes = path.read_bytes()
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return "fail", f"{label}: malformed manifest JSON ({exc})", ""
    if not isinstance(parsed, dict):
        return "fail", f"{label}: manifest root must be a JSON object", ""

    digest = sha384_bytes(canonical_json_bytes(parsed))
    if (airlock_err := _validate_step_entry_points(parsed, path.parent)) is not None:
        return "fail", f"{label}: {airlock_err}", digest
    env_data, payload, env_err = _extract_envelope(path, raw_bytes, parsed)
    if env_err is not None:
        return "fail", f"{label}: {env_err}", digest
    if env_data is None or payload is None:
        return (
            ("fail", f"{label}: unsigned pack rejected under --strict-pqc", digest)
            if strict_pqc
            else ("warn", f"{label}: unsigned pack (no PackEnvelopeV2 found)", digest)
        )
    sig_status, sig_msg = _verify_pack_envelope_entry(label, env_data, payload, trust_ctx)
    return sig_status, sig_msg, digest


def _probe_packs_and_airlock(
    packs_dirs: Sequence[str | Path],
    *,
    include_builtin: bool,
    trust_ctx: _TrustContext,
    strict_pqc: bool,
) -> dict[str, Any]:
    packs = _discover_packs(packs_dirs, include_builtin=include_builtin)
    counts = {"pass": 0, "warn": 0, "fail": 0}
    findings: list[str] = []
    digests_sampled: dict[str, str] = {}
    for path, root, label in packs:
        p_status, p_msg, digest = _inspect_single_pack(path, root, label, trust_ctx, strict_pqc=strict_pqc)
        counts[p_status] += 1
        if digest:
            digests_sampled[label] = digest
        if p_msg:
            findings.append(p_msg)

    if counts["fail"] > 0:
        status, message = "fail", f"{counts['fail']} pack check(s) failed out of {len(packs)} inspected."
        remediation = "Fix malformed manifests, airlock violations, revoked signers, or invalid FIPS 205 signatures."
    elif counts["warn"] > 0:
        status, message = "warn", f"{counts['warn']} pack check(s) warned out of {len(packs)} inspected (unsigned or digest-only)."
        remediation = "Sign packs with FIPS 205 SLH-DSA and provide --trust-store-dir for full verification."
    else:
        status, message, remediation = "pass", f"All {len(packs)} inspected pack(s) passed airlock and signature verification.", ""

    return _make_check(
        "pack_signatures_airlock",
        "Installed Pack Signatures & Airlock Health",
        status,
        message,
        remediation,
        {
            "packs_inspected": len(packs),
            "passed": counts["pass"],
            "warned": counts["warn"],
            "failed": counts["fail"],
            "findings": findings,
            "sha384_digests": digests_sampled,
        },
    )


def _probe_temp_dir(temp_dir: str | Path | None) -> tuple[bool, dict[str, Any], str]:
    target_dir = Path(temp_dir) if temp_dir is not None else Path(tempfile.gettempdir())
    if not target_dir.is_dir():
        return False, {"temp_dir": str(target_dir), "writable": False}, f"Temp directory does not exist or is not a directory: {target_dir}"
    probe_path: Path | None = None
    dest_path: Path | None = None
    token = b"depot-pack-doctor-atomic-probe"
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=target_dir, prefix=".depot_doctor_", suffix=".tmp", delete=False) as fh:
            probe_path = Path(fh.name)
            fh.write(token)
            fh.flush()
            os.fsync(fh.fileno())
        dest_path = probe_path.with_suffix(".ok")
        os.replace(probe_path, dest_path)
        probe_path = None
        if dest_path.read_bytes() != token:
            return False, {"temp_dir": str(target_dir), "writable": False}, f"Atomic temp file verification mismatch in {target_dir}"
    except OSError as exc:
        return False, {"temp_dir": str(target_dir), "writable": False, "error": str(exc)}, f"Temp directory atomic write probe failed for {target_dir}: {exc}"
    finally:
        if probe_path is not None:
            probe_path.unlink(missing_ok=True)
        if dest_path is not None:
            dest_path.unlink(missing_ok=True)
    return True, {"temp_dir": str(target_dir), "writable": True}, ""


def _probe_loopback_socket() -> tuple[bool, dict[str, Any], str]:
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        host, port = sock.getsockname()[:2]
    except OSError as exc:
        return False, {"loopback_ok": False, "error": str(exc)}, f"TCP loopback socket probe failed on 127.0.0.1: {exc}"
    finally:
        if sock is not None:
            sock.close()
    if port <= 0:
        return False, {"loopback_ok": False, "host": host, "port": port}, "Loopback socket bound to invalid ephemeral port."
    return True, {"loopback_ok": True, "host": host, "port": port}, ""


def _probe_temp_and_loopback(temp_dir: str | Path | None) -> dict[str, Any]:
    _temp_ok, temp_ev, temp_err = _probe_temp_dir(temp_dir)
    _loop_ok, loop_ev, loop_err = _probe_loopback_socket()
    errors = [msg for msg in (temp_err, loop_err) if msg]
    if errors:
        return _make_check(
            "temp_loopback",
            "Temp Directory & Loopback Socket Readiness",
            "fail",
            " ".join(errors),
            "Ensure the temp directory exists and is writable, and that 127.0.0.1 loopback sockets are permitted.",
            {**temp_ev, **loop_ev},
        )
    return _make_check(
        "temp_loopback",
        "Temp Directory & Loopback Socket Readiness",
        "pass",
        f"Atomic temp write and loopback bind succeeded ({loop_ev['host']}:{loop_ev['port']}).",
        "",
        {**temp_ev, **loop_ev},
    )


def _probe_offline_library_and_registry_speed() -> dict[str, Any]:
    """Verify bundled depot://library/* resolution offline and time cold vs warm lookups."""
    try:
        enum_registry = PackRegistry(include_defaults=True, discover_plugins=False)
        library_uris = sorted(
            {
                str(entry["uri"])
                for entry in enum_registry.list_packs()
                if str(entry.get("uri", "")).startswith("depot://library/")
            }
        )
    except (OSError, ValueError) as exc:
        return _make_check(
            "offline_library_and_registry_speed",
            "Offline Library & Registry Lookup Speed",
            "fail",
            f"Failed to enumerate bundled library packs: {exc}",
            "Verify bundled library packs are installed and readable offline.",
            {
                "ok": False,
                "bundled_library_count": 0,
                "resolved_count": 0,
                "cold_ms": 0.0,
                "warm_ms": 0.0,
                "failed_uris": [],
                "errors": [str(exc)],
            },
        )

    if not library_uris:
        return _make_check(
            "offline_library_and_registry_speed",
            "Offline Library & Registry Lookup Speed",
            "fail",
            "No bundled depot://library/* packs were discovered.",
            "Reinstall Smartscript-Depot so bundled packs/library assets are present.",
            {
                "ok": False,
                "bundled_library_count": 0,
                "resolved_count": 0,
                "cold_ms": 0.0,
                "warm_ms": 0.0,
                "failed_uris": [],
                "errors": ["No bundled depot://library/* packs discovered."],
            },
        )

    probe_registry = PackRegistry(include_defaults=True, discover_plugins=False)
    resolved_paths: dict[str, Path] = {}
    failed_uris: list[str] = []
    failed_set: set[str] = set()
    errors: list[str] = []

    def _record_failure(uri: str, reason: str) -> None:
        if uri not in failed_set:
            failed_set.add(uri)
            failed_uris.append(uri)
        errors.append(f"{uri}: {reason}")

    cold_started = time.perf_counter()
    for uri in library_uris:
        try:
            resolved_paths[uri] = probe_registry.resolve_uri(uri)
        except (PackNotFoundError, EntryPointAirlockError, OSError, ValueError) as exc:
            _record_failure(uri, f"cold resolve failed ({exc})")
    cold_ms = max(0.0, (time.perf_counter() - cold_started) * 1000.0)

    warm_started = time.perf_counter()
    for uri in resolved_paths:
        try:
            probe_registry.resolve_uri(uri)
        except (PackNotFoundError, EntryPointAirlockError, OSError, ValueError) as exc:
            _record_failure(uri, f"warm resolve failed ({exc})")
    warm_ms = max(0.0, (time.perf_counter() - warm_started) * 1000.0)

    for uri, path in resolved_paths.items():
        if not path.is_file():
            _record_failure(uri, f"resolved path is not a file ({path.name})")
            continue
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            _record_failure(uri, f"corrupt library pack JSON ({exc})")
            continue
        if not isinstance(parsed, dict):
            _record_failure(uri, "library pack JSON root must be an object")

    bundled_count = len(library_uris)
    resolved_count = sum(1 for uri in library_uris if uri not in failed_set)
    ok = not failed_uris and resolved_count == bundled_count
    cold_rounded = round(cold_ms, 6)
    warm_rounded = round(warm_ms, 6)
    evidence: dict[str, Any] = {
        "ok": ok,
        "bundled_library_count": bundled_count,
        "resolved_count": resolved_count,
        "cold_ms": cold_rounded,
        "warm_ms": warm_rounded,
        "failed_uris": failed_uris,
        "errors": errors,
        "cache_telemetry": probe_registry.discovery_telemetry(),
    }
    if ok:
        return _make_check(
            "offline_library_and_registry_speed",
            "Offline Library & Registry Lookup Speed",
            "pass",
            f"Resolved {resolved_count}/{bundled_count} bundled library pack(s) offline (cold={cold_rounded:.3f}ms, warm={warm_rounded:.3f}ms).",
            "",
            evidence,
        )
    return _make_check(
        "offline_library_and_registry_speed",
        "Offline Library & Registry Lookup Speed",
        "fail",
        f"{len(failed_uris)} of {bundled_count} bundled library pack(s) failed offline verification.",
        "Restore or repair the failing depot://library/* pack manifest(s) and re-run doctor.",
        evidence,
    )


def run_doctor(
    *,
    trust_store: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    packs_dirs: Sequence[str | Path] | None = None,
    include_builtin: bool = True,
    temp_dir: str | Path | None = None,
    strict: bool = False,
    strict_pqc: bool = False,
) -> dict[str, Any]:
    """Execute all five Pack Doctor self-check probes and return a structured receipt."""
    trust_check, trust_ctx = _probe_pqc_trust_store(trust_store, trust_store_dir, strict=strict)
    checks = [
        _probe_runtime_stdlib(),
        trust_check,
        _probe_packs_and_airlock(packs_dirs or (), include_builtin=include_builtin, trust_ctx=trust_ctx, strict_pqc=strict_pqc),
        _probe_temp_and_loopback(temp_dir),
        _probe_offline_library_and_registry_speed(),
    ]
    summary = {"pass": 0, "warn": 0, "fail": 0, "total": len(checks)}
    for check in checks:
        summary[check["status"]] += 1
    overall_status = "fail" if summary["fail"] > 0 else "warn" if summary["warn"] > 0 else "pass"
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_utc": utc_now_iso(),
        "overall_status": overall_status,
        "summary": summary,
        "checks": checks,
    }


def _format_plain_english(receipt: Mapping[str, Any]) -> str:
    s = receipt["summary"]
    lines = [
        f"Smartscript-Depot Pack Doctor ({receipt['schema_version']})",
        f"Checked: {receipt['checked_utc']}",
        f"Overall: {_STATUS_TAG[receipt['overall_status']]} (pass={s['pass']}, warn={s['warn']}, fail={s['fail']})",
        "",
    ]
    for check in receipt["checks"]:
        lines.append(f"{_STATUS_TAG[check['status']]} {check['title']}: {check['message']}")
        if check["remediation"]:
            lines.append(f"       Remediation: {check['remediation']}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone Pack Doctor CLI."""
    spec = CliSpec(
        prog="smartscript-depot-doctor",
        description="Run standalone Pack Doctor self-check probes (pure Python stdlib).",
        handler=lambda _a: 0,
        subcommand="doctor",
        args=_CLI_ARGS,
        add_json=True,
        json_help="Emit deterministic JSON receipt.",
    )
    parser = build_cli_parser(spec)
    builtin_group = parser.add_mutually_exclusive_group()
    builtin_group.add_argument("--include-builtin", dest="include_builtin", action="store_true", default=True, help="Include built-in SmartScript packs (default).")
    builtin_group.add_argument("--no-builtin", dest="include_builtin", action="store_false", help="Skip built-in SmartScript packs.")
    args = parser.parse_args(normalize_argv(argv, "doctor"))
    receipt = run_doctor(
        trust_store=args.trust_store,
        trust_store_dir=args.trust_store_dir,
        packs_dirs=args.packs_dir,
        include_builtin=args.include_builtin,
        temp_dir=args.temp_dir,
        strict=args.strict,
        strict_pqc=args.strict_pqc,
    )
    emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=_format_plain_english)
    overall = receipt["overall_status"]
    return 1 if (overall == "fail" or (args.strict and overall == "warn")) else 0


if __name__ == "__main__":
    raise SystemExit(main())
