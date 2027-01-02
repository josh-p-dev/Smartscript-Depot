"""One-command standalone Pack Doctor CLI for Smartscript-Depot.

Runs four read-safe self-check probes with pure Python 3.11+ stdlib:
  1. Python 3.11+ & Pure Stdlib Health
  2. PQC Trust Store & Revocation Readiness
  3. Installed Pack Signatures & Airlock Health
  4. Temp Directory & Loopback Socket Readiness

Supports both ``doctor`` subcommand and direct flag invocation:
    python -m smartscript_depot.bridge.doctor_cli [--json] [flags]
    python -m smartscript_depot.bridge.doctor_cli doctor [--json] [flags]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import socket
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    DEFAULT_TRUST_STORE_PATH,
    TrustStoreError,
    load_revocation_state,
    load_trust_store,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackRegistry,
    validate_entry_point_path,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)
from smartscript_depot.verification.pqc_envelope import (
    PackEnvelopeV2,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import load_public_key

SCHEMA_VERSION = "depot.bridge.pack_doctor.v1"
_MIN_PYTHON = (3, 11)
_REQUIRED_STDLIB_MODULES: tuple[str, ...] = (
    "hashlib",
    "json",
    "socket",
    "sqlite3",
    "tempfile",
    "ssl",
    "hmac",
)
_ENVELOPE_SIDECAR_SUFFIXES: tuple[str, ...] = (
    ".envelope.json",
    ".sig.json",
)
_ENTRY_POINT_KEYS: tuple[str, ...] = ("entrypoint", "entry_point", "script", "path")
_STATUS_TAG = {
    "pass": "[PASS]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
}

__all__ = [
    "SCHEMA_VERSION",
    "main",
    "run_doctor",
]


@dataclass(frozen=True, slots=True)
class _TrustContext:
    store_keys: dict[str, dict[str, Any]]
    pk_keys: dict[str, bytes]
    revoked_key_ids: frozenset[str]
    has_trust_config: bool


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _make_check(
    check_id: str,
    title: str,
    status: str,
    message: str,
    remediation: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "message": message,
        "remediation": remediation,
        "evidence": evidence,
    }


def _probe_runtime_stdlib() -> dict[str, Any]:
    version_tuple = tuple(sys.version_info[:3])
    version_ok = sys.version_info >= _MIN_PYTHON
    missing_modules: list[str] = []
    for mod_name in _REQUIRED_STDLIB_MODULES:
        try:
            importlib.import_module(mod_name)
        except ImportError:
            missing_modules.append(mod_name)

    sha384_ok = "sha384" in hashlib.algorithms_available
    fractalpus_loaded = sorted(
        name for name in sys.modules if name == "fractalpus" or name.startswith("fractalpus.")
    )

    issues: list[str] = []
    remediations: list[str] = []
    status = "pass"

    if not version_ok:
        status = "fail"
        issues.append(f"Python {'.'.join(map(str, version_tuple))} is below required 3.11+.")
        remediations.append("Upgrade the runtime to Python 3.11 or newer.")
    if missing_modules:
        status = "fail"
        issues.append(f"Missing required stdlib modules: {', '.join(missing_modules)}.")
        remediations.append("Use a complete Python 3.11+ standard library installation.")
    if not sha384_ok:
        status = "fail"
        issues.append("hashlib does not advertise sha384 support.")
        remediations.append("Rebuild or install Python with OpenSSL SHA-384 support.")
    if fractalpus_loaded and status == "pass":
        status = "warn"
        issues.append("External runtime module 'fractalpus' is loaded in sys.modules.")
        remediations.append("Run smartscript_depot in an isolated environment without fractalpus.")

    message = (
        f"Python {'.'.join(map(str, version_tuple))} with pure stdlib runtime ready."
        if status == "pass"
        else " ".join(issues)
    )
    return _make_check(
        check_id="runtime_stdlib",
        title="Python 3.11+ & Pure Stdlib Health",
        status=status,
        message=message,
        remediation=" ".join(remediations),
        evidence={
            "python_version": ".".join(map(str, version_tuple)),
            "version_ok": version_ok,
            "sha384_available": sha384_ok,
            "missing_modules": missing_modules,
            "fractalpus_loaded": bool(fractalpus_loaded),
        },
    )


def _load_trust_dir_keys(
    trust_store_dir: Path,
) -> tuple[dict[str, bytes], str | None]:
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
                kid = str(entry.get("key_id", "")).strip()
                if not kid:
                    continue
                store_keys[kid] = dict(entry)
                if entry.get("status") == "revoked":
                    revoked_ids.add(kid)
            log_path = store_path.parent / "revocation_log.json"
            ckpt_path = store_path.parent / "revocation_checkpoint.json"
            entries, log, checkpoint = load_revocation_state(
                log_path,
                ckpt_path,
                registry_id=str(store.get("registry_id", DEFAULT_REGISTRY_ID)),
            )
            revocation_tree_size = log.tree_size
            checkpoint_id = checkpoint.checkpoint_id if checkpoint is not None else ""
            for entry in entries:
                kid = str(entry.get("key_id", "")).strip()
                if kid:
                    revoked_ids.add(kid)
        except (TrustStoreError, TransparencyLogError, CheckpointIntegrityError, ValueError) as exc:
            failures.append(f"Trust store verification failed: {exc}")
            remediations.append("Restore a valid SHA-384 verified trust store and revocation checkpoint.")
    elif explicit_store or dir_path is None:
        if strict:
            failures.append(f"Trust store not found: {store_path}")
        else:
            warnings.append(f"Trust store not found at {store_path}; running without pinned trust store.")
        remediations.append(
            "Initialize a trust store with 'smartscript-depot-trust pin' or pass --trust-store-dir."
        )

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
        status = "fail"
        message = " ".join(failures)
    elif warnings:
        status = "warn"
        message = " ".join(warnings)
    else:
        status = "pass"
        message = (
            f"Trust store ready (store_keys={len(store_keys)}, "
            f"pk_dir_keys={dir_loaded_count}, revoked={len(revoked_ids)})."
        )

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
    check = _make_check(
        check_id="pqc_trust_store",
        title="PQC Trust Store & Revocation Readiness",
        status=status,
        message=message,
        remediation=" ".join(dict.fromkeys(remediations)),
        evidence=evidence,
    )
    ctx = _TrustContext(
        store_keys=store_keys,
        pk_keys=pk_keys,
        revoked_key_ids=frozenset(revoked_ids),
        has_trust_config=store_present or bool(pk_keys) or dir_path is not None,
    )
    return check, ctx


def _is_envelope_sidecar(path: Path) -> bool:
    name = path.name.lower()
    return name == "envelope.json" or name.endswith(_ENVELOPE_SIDECAR_SUFFIXES)


def _find_envelope_sidecar(path: Path) -> Path | None:
    candidates: list[Path] = []
    for suf in _ENVELOPE_SIDECAR_SUFFIXES:
        candidates.append(path.with_suffix(path.suffix + suf))
        candidates.append(path.with_suffix(suf))
    candidates.append(path.parent / "envelope.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _discover_packs(
    packs_dirs: Sequence[str | Path],
    *,
    include_builtin: bool,
) -> list[tuple[Path, Path | None, str]]:
    discovered: list[tuple[Path, Path | None, str]] = []
    seen: set[Path] = set()

    if include_builtin:
        registry = PackRegistry(include_defaults=True, discover_plugins=False)
        for entry in registry.list_packs():
            pack_path = Path(entry["path"])
            if _is_envelope_sidecar(pack_path):
                continue
            resolved = pack_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            discovered.append((pack_path, None, str(entry["uri"])))

    for raw_dir in packs_dirs:
        root = Path(raw_dir)
        if not root.is_dir():
            discovered.append((root, root, str(root)))
            continue
        for candidate in sorted(root.rglob("*.json")):
            if _is_envelope_sidecar(candidate):
                continue
            resolved = candidate.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            discovered.append((candidate, root, candidate.name))

    return discovered


def _validate_step_entry_points(parsed: Mapping[str, Any], pack_root: Path) -> str | None:
    steps = parsed.get("steps")
    if not isinstance(steps, list):
        return None
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        params = step.get("params")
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
    sidecar = _find_envelope_sidecar(path)
    if sidecar is not None:
        try:
            env_data = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, None, f"Malformed envelope sidecar {sidecar.name}: {exc}"
        if not isinstance(env_data, dict):
            return None, None, f"Envelope sidecar {sidecar.name} must be a JSON object"
        return env_data, raw_bytes, None

    embedded = parsed.get("pqc_envelope") or parsed.get("envelope")
    if isinstance(embedded, dict):
        payload = {k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}}
        return embedded, payload, None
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
            result = verify_pack_envelope(
                parsed_alt,
                envelope,
                public_key=public_key,
                pqc_strict=True,
            )

    if not result.ok:
        return "fail", f"{label}: FIPS 205 verification failed ({result.error or 'SIGNATURE_INVALID'})"
    return "pass", ""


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

    digest = _sha384_hex(_canonical_json_bytes(parsed))
    airlock_err = _validate_step_entry_points(parsed, path.parent)
    if airlock_err is not None:
        return "fail", f"{label}: {airlock_err}", digest

    env_data, payload, env_err = _extract_envelope(path, raw_bytes, parsed)
    if env_err is not None:
        return "fail", f"{label}: {env_err}", digest

    if env_data is None or payload is None:
        if strict_pqc:
            return "fail", f"{label}: unsigned pack rejected under --strict-pqc", digest
        return "warn", f"{label}: unsigned pack (no PackEnvelopeV2 found)", digest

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
        p_status, p_msg, digest = _inspect_single_pack(
            path,
            root,
            label,
            trust_ctx,
            strict_pqc=strict_pqc,
        )
        counts[p_status] += 1
        if digest:
            digests_sampled[label] = digest
        if p_msg:
            findings.append(p_msg)

    remediation = ""
    if counts["fail"] > 0:
        status = "fail"
        message = f"{counts['fail']} pack check(s) failed out of {len(packs)} inspected."
        remediation = "Fix malformed manifests, airlock violations, revoked signers, or invalid FIPS 205 signatures."
    elif counts["warn"] > 0:
        status = "warn"
        message = f"{counts['warn']} pack check(s) warned out of {len(packs)} inspected (unsigned or digest-only)."
        remediation = "Sign packs with FIPS 205 SLH-DSA and provide --trust-store-dir for full verification."
    else:
        status = "pass"
        message = f"All {len(packs)} inspected pack(s) passed airlock and signature verification."

    return _make_check(
        check_id="pack_signatures_airlock",
        title="Installed Pack Signatures & Airlock Health",
        status=status,
        message=message,
        remediation=remediation,
        evidence={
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
        return False, {"temp_dir": str(target_dir), "writable": False}, (
            f"Temp directory does not exist or is not a directory: {target_dir}"
        )

    probe_path: Path | None = None
    dest_path: Path | None = None
    token = b"depot-pack-doctor-atomic-probe"
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_dir,
            prefix=".depot_doctor_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            probe_path = Path(fh.name)
            fh.write(token)
            fh.flush()
            os.fsync(fh.fileno())
        dest_path = probe_path.with_suffix(".ok")
        os.replace(probe_path, dest_path)
        probe_path = None
        if dest_path.read_bytes() != token:
            return False, {"temp_dir": str(target_dir), "writable": False}, (
                f"Atomic temp file verification mismatch in {target_dir}"
            )
    except OSError as exc:
        return False, {"temp_dir": str(target_dir), "writable": False, "error": str(exc)}, (
            f"Temp directory atomic write probe failed for {target_dir}: {exc}"
        )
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
        return False, {"loopback_ok": False, "error": str(exc)}, (
            f"TCP loopback socket probe failed on 127.0.0.1: {exc}"
        )
    finally:
        if sock is not None:
            sock.close()

    if port <= 0:
        return False, {"loopback_ok": False, "host": host, "port": port}, (
            "Loopback socket bound to invalid ephemeral port."
        )
    return True, {"loopback_ok": True, "host": host, "port": port}, ""


def _probe_temp_and_loopback(temp_dir: str | Path | None) -> dict[str, Any]:
    _temp_ok, temp_ev, temp_err = _probe_temp_dir(temp_dir)
    _loop_ok, loop_ev, loop_err = _probe_loopback_socket()

    errors = [msg for msg in (temp_err, loop_err) if msg]
    if errors:
        return _make_check(
            check_id="temp_loopback",
            title="Temp Directory & Loopback Socket Readiness",
            status="fail",
            message=" ".join(errors),
            remediation="Ensure the temp directory exists and is writable, and that 127.0.0.1 loopback sockets are permitted.",
            evidence={**temp_ev, **loop_ev},
        )
    return _make_check(
        check_id="temp_loopback",
        title="Temp Directory & Loopback Socket Readiness",
        status="pass",
        message=f"Atomic temp write and loopback bind succeeded ({loop_ev['host']}:{loop_ev['port']}).",
        remediation="",
        evidence={**temp_ev, **loop_ev},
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
    """Execute all four Pack Doctor self-check probes and return a structured receipt."""
    runtime_check = _probe_runtime_stdlib()
    trust_check, trust_ctx = _probe_pqc_trust_store(
        trust_store,
        trust_store_dir,
        strict=strict,
    )
    packs_check = _probe_packs_and_airlock(
        packs_dirs or (),
        include_builtin=include_builtin,
        trust_ctx=trust_ctx,
        strict_pqc=strict_pqc,
    )
    io_check = _probe_temp_and_loopback(temp_dir)

    checks = [runtime_check, trust_check, packs_check, io_check]
    summary = {"pass": 0, "warn": 0, "fail": 0, "total": len(checks)}
    for check in checks:
        summary[check["status"]] += 1

    if summary["fail"] > 0:
        overall_status = "fail"
    elif summary["warn"] > 0:
        overall_status = "warn"
    else:
        overall_status = "pass"

    return {
        "schema_version": SCHEMA_VERSION,
        "checked_utc": _utc_now_iso(),
        "overall_status": overall_status,
        "summary": summary,
        "checks": checks,
    }


def _format_plain_english(receipt: Mapping[str, Any]) -> str:
    lines: list[str] = [
        f"Smartscript-Depot Pack Doctor ({receipt['schema_version']})",
        f"Checked: {receipt['checked_utc']}",
        (
            f"Overall: {_STATUS_TAG[receipt['overall_status']]} "
            f"(pass={receipt['summary']['pass']}, "
            f"warn={receipt['summary']['warn']}, "
            f"fail={receipt['summary']['fail']})"
        ),
        "",
    ]
    for check in receipt["checks"]:
        tag = _STATUS_TAG[check["status"]]
        lines.append(f"{tag} {check['title']}: {check['message']}")
        if check["remediation"]:
            lines.append(f"       Remediation: {check['remediation']}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-doctor",
        description="Run standalone Pack Doctor self-check probes (pure Python stdlib).",
    )
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON receipt.")
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Path to a trust_cli SHA-384 trust store JSON file.",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing FIPS 205 *.pk.json public key files.",
    )
    parser.add_argument(
        "--packs-dir",
        action="append",
        default=None,
        help="Additional directory of SmartScript pack manifests to inspect (repeatable).",
    )
    builtin_group = parser.add_mutually_exclusive_group()
    builtin_group.add_argument(
        "--include-builtin",
        dest="include_builtin",
        action="store_true",
        default=True,
        help="Include built-in SmartScript packs (default).",
    )
    builtin_group.add_argument(
        "--no-builtin",
        dest="include_builtin",
        action="store_false",
        help="Skip built-in SmartScript packs.",
    )
    parser.add_argument(
        "--temp-dir",
        default=None,
        help="Directory to probe for atomic create/fsync/replace/cleanup.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 1).",
    )
    parser.add_argument(
        "--strict-pqc",
        action="store_true",
        help="Fail on unsigned packs instead of warning.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone Pack Doctor CLI."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "doctor":
        raw_argv = raw_argv[1:]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    receipt = run_doctor(
        trust_store=args.trust_store,
        trust_store_dir=args.trust_store_dir,
        packs_dirs=args.packs_dir,
        include_builtin=args.include_builtin,
        temp_dir=args.temp_dir,
        strict=args.strict,
        strict_pqc=args.strict_pqc,
    )

    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(_format_plain_english(receipt))

    overall = receipt["overall_status"]
    if overall == "fail" or (args.strict and overall == "warn"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
