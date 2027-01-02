"""Standalone live end-to-end FIPS 205 SLH-DSA sign-verify audit CLI.

Pure Python 3.11+ stdlib CLI backed by ``smartscript_depot.verification.pqc_slh_dsa``
and ``smartscript_depot.verification.pqc_envelope``. Runs a 3-stage audit against a
single pack manifest file, a pack directory, or a ``depot://`` URI without mutating
the source pack or leaking secret key material:

  1. Sign: generate an ephemeral (or operator-supplied) FIPS 205 SLH-DSA keypair and
     sign the canonicalized payload into a ``PackEnvelopeV2``.
  2. Verify: immediately verify the detached envelope against the untouched payload
     with ``pqc_strict=True`` and confirm the SHA-384 payload digest matches.
  3. Tamper Check: verify mutated payload bytes, mutated signature bytes, and a
     deprecated ``ed25519`` envelope under ``pqc_strict=True`` and confirm each
     fails closed.

Usage:
    sign-verify <pack_path_or_uri> [--alg <alg>] [--json] [--output-envelope <path>]
    <pack_path_or_uri> [--alg <alg>] [--json] [--output-envelope <path>]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    validate_entry_point_path,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    DEPRECATED_ALGS,
    PACK_ENVELOPE_SCHEMA_VERSION,
    SUPPORTED_DIGEST_ALGS,
    PackEnvelopeV2,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    SUPPORTED_SLH_DSA_PARAMS,
    compute_public_key_fingerprint_sha384,
    generate_keypair,
    resolve_slh_dsa_params,
)

SIGN_VERIFY_SCHEMA_VERSION = "depot.sign_verify.v1"

__all__ = [
    "SIGN_VERIFY_SCHEMA_VERSION",
    "SignVerifyError",
    "audit_pack_sign_verify",
    "canonicalize_target_payload",
    "compute_receipt_sha384",
    "format_sign_verify_report",
    "main",
]


class SignVerifyError(Exception):
    """Structured fail-closed error raised during sign-verify auditing."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


@dataclass(frozen=True, slots=True)
class _TargetPayload:
    source_path: Path
    target_kind: str  # "file" or "directory"
    file_count: int
    payload_bytes: bytes
    payload_sha384: str


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise ValueError(f"Invalid --registry-root value {spec!r}; expected namespace=dir")
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        raise ValueError(f"Invalid --registry-root value {spec!r}; expected namespace=dir")
    return ns, Path(root_dir)


def _build_registry(registry_roots: Sequence[str] | None = None) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
    )
    for spec in registry_roots or ():
        namespace, root_dir = _parse_registry_root(spec)
        registry.register_root(namespace, root_dir)
    return registry


def _resolve_target_path(target: str, registry_roots: Sequence[str] | None = None) -> Path:
    if not isinstance(target, str) or not target.strip():
        raise SignVerifyError("missing_target", "Pack target path or URI must be non-empty.")

    if target.startswith("depot://"):
        registry = _build_registry(registry_roots=registry_roots)
        registry._airlock_uri_input(target)
        resolved = registry.resolve_uri(target)
        registry._airlock_resolved_path(target, resolved)
        return resolved

    candidate = Path(target)
    if ".." in candidate.parts:
        raise EntryPointAirlockError(f"ENTRY_POINT_AIRLOCK: path traversal rejected for {target!r}")
    if not candidate.exists():
        raise SignVerifyError("target_not_found", f"Pack target does not exist: {target}")
    if candidate.is_dir():
        return candidate.resolve()

    validate_entry_point_path(target)
    return candidate.resolve()


def canonicalize_target_payload(target_path: Path) -> _TargetPayload:
    """Read and deterministically canonicalize a file or pack directory without mutation."""
    resolved = target_path.resolve()
    if not resolved.exists():
        raise SignVerifyError("target_not_found", f"Pack target does not exist: {target_path}")

    if resolved.is_file():
        raw_bytes = resolved.read_bytes()
        return _TargetPayload(
            source_path=resolved,
            target_kind="file",
            file_count=1,
            payload_bytes=raw_bytes,
            payload_sha384=hashlib.sha384(raw_bytes).hexdigest(),
        )

    if not resolved.is_dir():
        raise SignVerifyError("invalid_target", f"Target is neither a file nor directory: {target_path}")

    entries: list[dict[str, Any]] = []
    for item in resolved.rglob("*"):
        if item.is_symlink():
            linked = item.resolve()
            if not linked.is_relative_to(resolved):
                raise SignVerifyError(
                    "entry_point_airlock",
                    f"Symlink escapes pack directory: {item.relative_to(resolved).as_posix()}",
                )
        if not item.is_file():
            continue
        rel_posix = item.relative_to(resolved).as_posix()
        file_bytes = item.read_bytes()
        entries.append(
            {
                "path": rel_posix,
                "sha384": hashlib.sha384(file_bytes).hexdigest(),
                "size_bytes": len(file_bytes),
            }
        )

    if not entries:
        raise SignVerifyError("empty_directory", f"Pack directory contains no files: {target_path}")

    entries.sort(key=lambda row: row["path"])
    canonical_obj = {"files": entries, "kind": "directory"}
    payload_bytes = json.dumps(
        canonical_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return _TargetPayload(
        source_path=resolved,
        target_kind="directory",
        file_count=len(entries),
        payload_bytes=payload_bytes,
        payload_sha384=hashlib.sha384(payload_bytes).hexdigest(),
    )


def _validate_algorithms(alg: str, digest_alg: str) -> tuple[str, str]:
    norm_alg = (alg or "").strip().lower()
    if norm_alg in DEPRECATED_ALGS:
        raise SignVerifyError(
            "DEPRECATED_ALG_BLOCKED",
            f"Deprecated signature algorithm {norm_alg!r} is blocked under PQC-strict audit.",
        )
    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS:
        supported = ", ".join(sorted(SUPPORTED_SLH_DSA_PARAMS))
        raise SignVerifyError(
            "UNSUPPORTED_ALG",
            f"Unsupported signature algorithm {alg!r}; supported FIPS 205 sets: {supported}.",
        )

    norm_digest = (digest_alg or "").strip().lower()
    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        supported_digests = ", ".join(sorted(SUPPORTED_DIGEST_ALGS))
        raise SignVerifyError(
            "UNSUPPORTED_DIGEST_ALG",
            f"Unsupported digest algorithm {digest_alg!r}; supported: {supported_digests}.",
        )
    return norm_alg, norm_digest


def _decode_key_bytes(data: Mapping[str, Any], b64_key: str, hex_key: str, label: str) -> bytes:
    if data.get(b64_key):
        raw = str(data[b64_key]).strip()
        try:
            return base64.b64decode(raw.encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise SignVerifyError("invalid_key_file", f"Malformed base64 for {label}: {exc}") from exc
    if data.get(hex_key):
        raw = str(data[hex_key]).strip()
        try:
            return bytes.fromhex(raw)
        except ValueError as exc:
            raise SignVerifyError("invalid_key_file", f"Malformed hex for {label}: {exc}") from exc
    raise SignVerifyError("invalid_key_file", f"Key file missing required {b64_key} or {hex_key} field.")


def _load_key_file(
    key_file: str | Path,
    *,
    expected_alg: str,
) -> tuple[bytes, bytes, str | None]:
    path = Path(key_file)
    if not path.is_file():
        raise SignVerifyError("key_file_not_found", f"Key file not found: {key_file}")

    try:
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SignVerifyError("invalid_key_file", f"Failed to parse key file: {exc}") from exc

    if not isinstance(parsed, Mapping):
        raise SignVerifyError("invalid_key_file", "Key file must contain a JSON object.")

    file_alg = str(parsed.get("alg") or "").strip().lower()
    if file_alg and file_alg != expected_alg:
        raise SignVerifyError(
            "key_alg_mismatch",
            f"Key file algorithm {file_alg!r} does not match requested algorithm {expected_alg!r}.",
        )

    params = resolve_slh_dsa_params(expected_alg)
    public_key = _decode_key_bytes(parsed, "public_key_b64", "public_key_hex", "public_key")
    secret_key = _decode_key_bytes(parsed, "secret_key_b64", "secret_key_hex", "secret_key")

    if len(public_key) != params.pk_bytes:
        raise SignVerifyError(
            "invalid_key_file",
            f"Invalid public key length for {expected_alg}: expected {params.pk_bytes}, got {len(public_key)}.",
        )
    if len(secret_key) != params.sk_bytes:
        raise SignVerifyError(
            "invalid_key_file",
            f"Invalid secret key length for {expected_alg}: expected {params.sk_bytes}, got {len(secret_key)}.",
        )

    raw_key_id = parsed.get("key_id")
    key_id = str(raw_key_id).strip() if isinstance(raw_key_id, str) and raw_key_id.strip() else None
    return public_key, secret_key, key_id


def _atomic_write_json(destination: Path, payload: Mapping[str, Any]) -> Path:
    resolved = destination.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{resolved.name}.",
        suffix=".tmp",
        dir=str(resolved.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
        tmp_path.replace(resolved)
    except OSError:
        tmp_path.unlink(missing_ok=True)
        raise
    return resolved


def _mutate_bytes(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    buf = bytearray(data)
    buf[-1] ^= 0x01
    return bytes(buf)


def _tamper_signature_b64(signature_b64: str) -> str:
    raw = bytearray(base64.b64decode(signature_b64.encode("ascii"), validate=True))
    if not raw:
        return base64.b64encode(b"\x01").decode("ascii")
    raw[-1] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _run_tamper_checks(
    payload_bytes: bytes,
    envelope: PackEnvelopeV2,
    public_key: bytes,
) -> dict[str, Any]:
    tampered_payload = _mutate_bytes(payload_bytes)
    payload_res = verify_pack_envelope(
        tampered_payload,
        envelope,
        public_key=public_key,
        pqc_strict=True,
    )
    payload_rejected = (not payload_res.ok) and payload_res.error == "SIGNATURE_INVALID"

    bad_sig_env = PackEnvelopeV2(
        schema_version=envelope.schema_version,
        alg=envelope.alg,
        digest_alg=envelope.digest_alg,
        payload_digest=envelope.payload_digest,
        key_id=envelope.key_id,
        signature_b64=_tamper_signature_b64(envelope.signature_b64),
        created_utc=envelope.created_utc,
    )
    sig_res = verify_pack_envelope(
        payload_bytes,
        bad_sig_env,
        public_key=public_key,
        pqc_strict=True,
    )
    sig_rejected = (not sig_res.ok) and sig_res.error == "SIGNATURE_INVALID"

    deprecated_env = PackEnvelopeV2(
        schema_version=envelope.schema_version,
        alg="ed25519",
        digest_alg=envelope.digest_alg,
        payload_digest=envelope.payload_digest,
        key_id=envelope.key_id,
        signature_b64=envelope.signature_b64,
        created_utc=envelope.created_utc,
    )
    dep_res = verify_pack_envelope(
        payload_bytes,
        deprecated_env,
        public_key=public_key,
        pqc_strict=True,
    )
    dep_rejected = (not dep_res.ok) and dep_res.error == "DEPRECATED_ALG_BLOCKED"

    all_ok = payload_rejected and sig_rejected and dep_rejected
    return {
        "ok": all_ok,
        "source_mutated": False,
        "payload_tamper": {
            "ok": payload_rejected,
            "rejected": not payload_res.ok,
            "error": payload_res.error,
        },
        "signature_tamper": {
            "ok": sig_rejected,
            "rejected": not sig_res.ok,
            "error": sig_res.error,
        },
        "deprecated_alg_check": {
            "ok": dep_rejected,
            "alg": "ed25519",
            "rejected": not dep_res.ok,
            "error": dep_res.error,
        },
    }


def compute_receipt_sha384(receipt: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-384 digest of a sign-verify receipt (excluding ``receipt_sha384``)."""
    body = {k: v for k, v in receipt.items() if k != "receipt_sha384"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _resolve_signing_keys(
    *,
    norm_alg: str,
    key_id: str | None,
    key_file: str | Path | None,
    keypair: tuple[bytes, bytes] | None,
) -> tuple[bytes, bytes, str, str]:
    if key_file is not None:
        pk, sk, file_key_id = _load_key_file(key_file, expected_alg=norm_alg)
        pk_sha384 = compute_public_key_fingerprint_sha384(pk)
        resolved_id = (key_id or file_key_id or f"keyfile-{pk_sha384[:16]}").strip()
        return pk, sk, pk_sha384, resolved_id

    if keypair is not None:
        pk, sk = keypair
        params = resolve_slh_dsa_params(norm_alg)
        if len(pk) != params.pk_bytes or len(sk) != params.sk_bytes:
            raise SignVerifyError("invalid_keypair", f"Keypair byte lengths do not match {norm_alg}.")
        pk_sha384 = compute_public_key_fingerprint_sha384(pk)
        resolved_id = (key_id or f"ephemeral-{pk_sha384[:16]}").strip()
        return pk, sk, pk_sha384, resolved_id

    pk, sk = generate_keypair(norm_alg)
    pk_sha384 = compute_public_key_fingerprint_sha384(pk)
    resolved_id = (key_id or f"ephemeral-{pk_sha384[:16]}").strip()
    return pk, sk, pk_sha384, resolved_id


def audit_pack_sign_verify(
    target: str | Path,
    *,
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    key_id: str | None = None,
    key_file: str | Path | None = None,
    keypair: tuple[bytes, bytes] | None = None,
    deterministic: bool = False,
    output_envelope: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run the 3-stage live FIPS 205 SLH-DSA sign-verify-tamper audit on *target*."""
    norm_alg, norm_digest = _validate_algorithms(alg, digest_alg)
    target_str = str(target)
    source_path = _resolve_target_path(target_str, registry_roots=registry_roots)
    payload_info = canonicalize_target_payload(source_path)

    public_key, secret_key, pk_sha384, resolved_key_id = _resolve_signing_keys(
        norm_alg=norm_alg,
        key_id=key_id,
        key_file=key_file,
        keypair=keypair,
    )

    checked_utc = _utc_now_iso()

    # Stage 1: Sign
    envelope = sign_pack_envelope(
        payload_info.payload_bytes,
        secret_key=secret_key,
        key_id=resolved_key_id,
        alg=norm_alg,
        digest_alg=norm_digest,
        created_utc=checked_utc,
        deterministic=deterministic,
    )
    sig_bytes = base64.b64decode(envelope.signature_b64.encode("ascii"), validate=True)
    sig_sha384 = hashlib.sha384(sig_bytes).hexdigest()

    output_path_str: str | None = None
    if output_envelope is not None:
        written = _atomic_write_json(Path(output_envelope), envelope.to_dict())
        output_path_str = str(written)

    sign_ok = (
        envelope.schema_version == PACK_ENVELOPE_SCHEMA_VERSION
        and envelope.alg == norm_alg
        and envelope.digest_alg == norm_digest
        and len(sig_bytes) > 0
    )
    stage_sign: dict[str, Any] = {
        "ok": sign_ok,
        "schema_version": envelope.schema_version,
        "alg": envelope.alg,
        "digest_alg": envelope.digest_alg,
        "signature_bytes": len(sig_bytes),
        "signature_sha384": sig_sha384,
    }

    # Stage 2: Immediate verify on untouched payload
    verify_res = verify_pack_envelope(
        payload_info.payload_bytes,
        envelope,
        public_key=public_key,
        pqc_strict=True,
    )
    expected_digest = (
        payload_info.payload_sha384
        if norm_digest == DEFAULT_DIGEST_ALG
        else hashlib.new(norm_digest, payload_info.payload_bytes).hexdigest()
    )
    digest_match = hmac.compare_digest(verify_res.payload_digest, expected_digest)
    stage_verify: dict[str, Any] = {
        "ok": bool(verify_res.ok and digest_match),
        "error": verify_res.error,
        "digest_match": digest_match,
        "pqc_strict": True,
        "payload_digest": verify_res.payload_digest,
    }

    # Stage 3: Tampered-copy fail-closed rejection (never mutates source pack)
    stage_tamper = _run_tamper_checks(payload_info.payload_bytes, envelope, public_key)

    overall_ok = bool(stage_sign["ok"] and stage_verify["ok"] and stage_tamper["ok"])

    envelope_meta: dict[str, Any] = {
        "schema_version": envelope.schema_version,
        "alg": envelope.alg,
        "digest_alg": envelope.digest_alg,
        "payload_digest": envelope.payload_digest,
        "key_id": envelope.key_id,
        "created_utc": envelope.created_utc,
        "signature_bytes": len(sig_bytes),
        "signature_sha384": sig_sha384,
    }
    if output_path_str is not None:
        envelope_meta["output_path"] = output_path_str

    receipt: dict[str, Any] = {
        "schema_version": SIGN_VERIFY_SCHEMA_VERSION,
        "checked_utc": checked_utc,
        "ok": overall_ok,
        "verdict": "PASS" if overall_ok else "FAIL",
        "target": target_str,
        "source_path": str(payload_info.source_path),
        "target_kind": payload_info.target_kind,
        "file_count": payload_info.file_count,
        "alg": norm_alg,
        "digest_alg": norm_digest,
        "key_id": resolved_key_id,
        "public_key_sha384": pk_sha384,
        "payload_sha384": payload_info.payload_sha384,
        "envelope": envelope_meta,
        "stages": {
            "sign": stage_sign,
            "verify": stage_verify,
            "tamper_check": stage_tamper,
        },
    }
    receipt["receipt_sha384"] = compute_receipt_sha384(receipt)
    return receipt


def format_sign_verify_report(receipt: Mapping[str, Any]) -> str:
    """Render a concise plain-English summary of the FIPS 205 sign-verify audit."""
    stages = receipt["stages"]
    s1 = "PASS" if stages["sign"]["ok"] else "FAIL"
    s2 = "PASS" if stages["verify"]["ok"] else "FAIL"
    s3 = "PASS" if stages["tamper_check"]["ok"] else "FAIL"

    lines = [
        f"FIPS 205 Sign-Verify Audit: {receipt['verdict']} ({receipt['schema_version']})",
        f"  Checked (UTC):    {receipt['checked_utc']}",
        f"  Target:           {receipt['target']} ({receipt['target_kind']}, {receipt['file_count']} file(s))",
        f"  Algorithm:        {receipt['alg']} / {receipt['digest_alg']}",
        f"  Key ID:           {receipt['key_id']}",
        f"  Public Key SHA384:{receipt['public_key_sha384']}",
        f"  Payload SHA384:   {receipt['payload_sha384']}",
        f"  Stage 1 Sign:     {s1} ({stages['sign']['signature_bytes']} bytes)",
        f"  Stage 2 Verify:   {s2} (pqc_strict=True, digest_match={stages['verify']['digest_match']})",
        f"  Stage 3 Tamper:   {s3} (payload/sig/deprecated-alg rejected fail-closed)",
        f"  Receipt SHA384:   {receipt['receipt_sha384']}",
    ]
    out_path = receipt.get("envelope", {}).get("output_path")
    if out_path:
        lines.append(f"  Envelope Written: {out_path}")
    return "\n".join(lines)


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    """Allow both ``sign-verify <target>`` and direct ``<target>`` invocations."""
    raw = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(raw):
        if token.startswith("-"):
            continue
        if token == "sign-verify":
            return [*raw[:idx], *raw[idx + 1 :]]
        break
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-sign-verify",
        description="Live end-to-end FIPS 205 SLH-DSA sign-verify-tamper audit CLI.",
    )
    parser.add_argument(
        "target",
        help="Pack manifest file path, pack directory path, or depot:// URI.",
    )
    parser.add_argument(
        "--alg",
        default=DEFAULT_PQC_ALG,
        help=f"Approved FIPS 205 SLH-DSA parameter set (default: {DEFAULT_PQC_ALG}).",
    )
    parser.add_argument(
        "--digest-alg",
        default=DEFAULT_DIGEST_ALG,
        help=f"Payload digest algorithm (default: {DEFAULT_DIGEST_ALG}).",
    )
    parser.add_argument(
        "--key-id",
        default=None,
        help="Optional key identifier recorded in the PackEnvelopeV2.",
    )
    parser.add_argument(
        "--key-file",
        default=None,
        help="Optional JSON keypair file (secret key material is never emitted in receipts).",
    )
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="Use deterministic FIPS 205 signing (opt_rand = pk_seed).",
    )
    parser.add_argument(
        "--output-envelope",
        default=None,
        help="Atomically write the detached PackEnvelopeV2 JSON to this path.",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Register an additional filesystem root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON audit receipt.",
    )
    return parser


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {
            "schema_version": SIGN_VERIFY_SCHEMA_VERSION,
            "checked_utc": _utc_now_iso(),
            "ok": False,
            "verdict": "FAIL",
            "error_code": error_code,
            "error": message,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone FIPS 205 sign-verify audit CLI."""
    parser = _build_parser()
    args = parser.parse_args(_normalize_argv(argv))
    as_json = bool(args.json)

    try:
        receipt = audit_pack_sign_verify(
            args.target,
            alg=args.alg,
            digest_alg=args.digest_alg,
            key_id=args.key_id,
            key_file=args.key_file,
            deterministic=bool(args.deterministic),
            output_envelope=args.output_envelope,
            registry_roots=args.registry_root,
        )
    except SignVerifyError as exc:
        return _emit_error(exc.error_code, exc.message, as_json=as_json)
    except EntryPointAirlockError as exc:
        return _emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return _emit_error("pack_not_found", str(exc), as_json=as_json)
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _emit_error("sign_verify_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(format_sign_verify_report(receipt))
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
