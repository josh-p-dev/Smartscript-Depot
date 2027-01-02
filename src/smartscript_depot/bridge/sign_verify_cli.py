"""Standalone live end-to-end FIPS 205 SLH-DSA sign-verify audit CLI."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    airlock_and_resolve,
    atomic_write_json,
    build_registry,
    canonical_json_bytes,
    emit_json_or_text,
    has_traversal_segments,
    run_cli_main,
    sha384_bytes,
    sha384_canonical_json,
    utc_now_iso,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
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
BATCH_SIGN_VERIFY_SCHEMA_VERSION = "depot.sign_verify_batch.v1"
_DETERMINISTIC_UTC = "1970-01-01T00:00:00Z"

__all__ = [
    "BATCH_SIGN_VERIFY_SCHEMA_VERSION",
    "SIGN_VERIFY_SCHEMA_VERSION",
    "SignVerifyError",
    "audit_batch_sign_verify",
    "audit_pack_sign_verify",
    "canonicalize_target_payload",
    "compute_batch_receipt_sha384",
    "compute_receipt_sha384",
    "format_batch_sign_verify_report",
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
    target_kind: str
    file_count: int
    payload_bytes: bytes
    payload_sha384: str


@dataclass(frozen=True, slots=True)
class _EnvelopeCheckResult:
    ok: bool
    payload_sha384: str
    payload_digest: str = ""
    envelope_sha384: str | None = None
    signature_sha384: str | None = None
    key_id: str | None = None
    error_code: str | None = None
    error: str | None = None


def _resolve_target_path(target: str, registry_roots: Sequence[str] | None = None) -> Path:
    if not isinstance(target, str) or not target.strip():
        raise SignVerifyError("missing_target", "Pack target path or URI must be non-empty.")
    if target.startswith("depot://"):
        return airlock_and_resolve(target, build_registry(registry_roots=registry_roots))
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
        return _TargetPayload(resolved, "file", 1, raw_bytes, sha384_bytes(raw_bytes))
    if not resolved.is_dir():
        raise SignVerifyError("invalid_target", f"Target is neither a file nor directory: {target_path}")

    entries: list[dict[str, Any]] = []
    for item in resolved.rglob("*"):
        if item.is_symlink() and not item.resolve().is_relative_to(resolved):
            raise SignVerifyError("entry_point_airlock", f"Symlink escapes pack directory: {item.relative_to(resolved).as_posix()}")
        if not item.is_file():
            continue
        file_bytes = item.read_bytes()
        entries.append({"path": item.relative_to(resolved).as_posix(), "sha384": sha384_bytes(file_bytes), "size_bytes": len(file_bytes)})
    if not entries:
        raise SignVerifyError("empty_directory", f"Pack directory contains no files: {target_path}")
    entries.sort(key=lambda row: row["path"])
    payload_bytes = canonical_json_bytes({"files": entries, "kind": "directory"})
    return _TargetPayload(resolved, "directory", len(entries), payload_bytes, sha384_bytes(payload_bytes))


def _validate_algorithms(alg: str, digest_alg: str) -> tuple[str, str]:
    norm_alg = (alg or "").strip().lower()
    if norm_alg in DEPRECATED_ALGS:
        raise SignVerifyError("DEPRECATED_ALG_BLOCKED", f"Deprecated signature algorithm {norm_alg!r} is blocked under PQC-strict audit.")
    if norm_alg not in SUPPORTED_SLH_DSA_PARAMS:
        raise SignVerifyError("UNSUPPORTED_ALG", f"Unsupported signature algorithm {alg!r}; supported FIPS 205 sets: {', '.join(sorted(SUPPORTED_SLH_DSA_PARAMS))}.")
    norm_digest = (digest_alg or "").strip().lower()
    if norm_digest not in SUPPORTED_DIGEST_ALGS:
        raise SignVerifyError("UNSUPPORTED_DIGEST_ALG", f"Unsupported digest algorithm {digest_alg!r}; supported: {', '.join(sorted(SUPPORTED_DIGEST_ALGS))}.")
    return norm_alg, norm_digest


def _decode_key_bytes(data: Mapping[str, Any], b64_key: str, hex_key: str, label: str) -> bytes:
    if data.get(b64_key):
        try:
            return base64.b64decode(str(data[b64_key]).strip().encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise SignVerifyError("invalid_key_file", f"Malformed base64 for {label}: {exc}") from exc
    if data.get(hex_key):
        try:
            return bytes.fromhex(str(data[hex_key]).strip())
        except ValueError as exc:
            raise SignVerifyError("invalid_key_file", f"Malformed hex for {label}: {exc}") from exc
    raise SignVerifyError("invalid_key_file", f"Key file missing required {b64_key} or {hex_key} field.")


def _load_key_file(
    key_file: str | Path,
    *,
    expected_alg: str,
    require_secret: bool = True,
) -> tuple[bytes, bytes | None, str | None]:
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
        raise SignVerifyError("key_alg_mismatch", f"Key file algorithm {file_alg!r} does not match requested algorithm {expected_alg!r}.")
    params = resolve_slh_dsa_params(expected_alg)
    public_key = _decode_key_bytes(parsed, "public_key_b64", "public_key_hex", "public_key")
    if len(public_key) != params.pk_bytes:
        raise SignVerifyError("invalid_key_file", f"Invalid public key length for {expected_alg}: expected {params.pk_bytes}, got {len(public_key)}.")
    secret_key: bytes | None = None
    if require_secret or parsed.get("secret_key_b64") or parsed.get("secret_key_hex"):
        secret_key = _decode_key_bytes(parsed, "secret_key_b64", "secret_key_hex", "secret_key")
        if len(secret_key) != params.sk_bytes:
            raise SignVerifyError("invalid_key_file", f"Invalid secret key length for {expected_alg}: expected {params.sk_bytes}, got {len(secret_key)}.")
    raw_key_id = parsed.get("key_id")
    key_id = str(raw_key_id).strip() if isinstance(raw_key_id, str) and raw_key_id.strip() else None
    return public_key, secret_key, key_id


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


def _run_tamper_checks(payload_bytes: bytes, envelope: PackEnvelopeV2, public_key: bytes) -> dict[str, Any]:
    payload_res = verify_pack_envelope(_mutate_bytes(payload_bytes), envelope, public_key=public_key, pqc_strict=True)
    payload_ok = (not payload_res.ok) and payload_res.error == "SIGNATURE_INVALID"
    bad_sig_env = PackEnvelopeV2(
        schema_version=envelope.schema_version, alg=envelope.alg, digest_alg=envelope.digest_alg,
        payload_digest=envelope.payload_digest, key_id=envelope.key_id,
        signature_b64=_tamper_signature_b64(envelope.signature_b64), created_utc=envelope.created_utc,
    )
    sig_res = verify_pack_envelope(payload_bytes, bad_sig_env, public_key=public_key, pqc_strict=True)
    sig_ok = (not sig_res.ok) and sig_res.error == "SIGNATURE_INVALID"
    deprecated_env = PackEnvelopeV2(
        schema_version=envelope.schema_version, alg="ed25519", digest_alg=envelope.digest_alg,
        payload_digest=envelope.payload_digest, key_id=envelope.key_id,
        signature_b64=envelope.signature_b64, created_utc=envelope.created_utc,
    )
    dep_res = verify_pack_envelope(payload_bytes, deprecated_env, public_key=public_key, pqc_strict=True)
    dep_ok = (not dep_res.ok) and dep_res.error == "DEPRECATED_ALG_BLOCKED"
    return {
        "ok": payload_ok and sig_ok and dep_ok,
        "source_mutated": False,
        "payload_tamper": {"ok": payload_ok, "rejected": not payload_res.ok, "error": payload_res.error},
        "signature_tamper": {"ok": sig_ok, "rejected": not sig_res.ok, "error": sig_res.error},
        "deprecated_alg_check": {"ok": dep_ok, "alg": "ed25519", "rejected": not dep_res.ok, "error": dep_res.error},
    }


def compute_receipt_sha384(receipt: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-384 digest of a sign-verify receipt (excluding ``receipt_sha384``)."""
    return sha384_canonical_json({k: v for k, v in receipt.items() if k != "receipt_sha384"})


def compute_batch_receipt_sha384(receipt: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-384 digest over sorted pack paths, envelope digests, and outcomes."""
    canonical_packs = [
        {
            "rel_path": row["rel_path"],
            "ok": row["ok"],
            "signed": row["signed"],
            "verified": row["verified"],
            "payload_sha384": row["payload_sha384"],
            "envelope_sha384": row.get("envelope_sha384"),
            "signature_sha384": row.get("signature_sha384"),
            "error_code": row.get("error_code"),
        }
        for row in sorted(receipt.get("packs", ()), key=lambda item: item["rel_path"])
    ]
    return sha384_canonical_json({
        "alg": receipt.get("alg"),
        "digest_alg": receipt.get("digest_alg"),
        "mode": receipt.get("mode"),
        "ok": receipt.get("ok"),
        "pack_count": receipt.get("pack_count"),
        "signed_count": receipt.get("signed_count"),
        "verified_count": receipt.get("verified_count"),
        "failed_count": receipt.get("failed_count"),
        "packs": canonical_packs,
    })


def _reread_and_verify_envelope(
    source_path: Path,
    envelope_path: Path,
    *,
    public_key: bytes,
    target_kind: str = "file",
    expected_digest: str | None = None,
    expected_alg: str | None = None,
    expected_digest_alg: str | None = None,
    label: str | None = None,
    post_write: bool = False,
) -> _EnvelopeCheckResult:
    """Re-read both pack payload and detached envelope sidecar from disk and verify fail-closed."""
    pack_label = label or source_path.name
    prefix = "Post-write verification failed" if post_write else "Envelope verification failed"
    default_fail_code = "POST_WRITE_VERIFY_FAILED" if post_write else "INVALID_ENVELOPE_JSON"

    try:
        reread_payload = (
            source_path.read_bytes()
            if target_kind == "file"
            else canonicalize_target_payload(source_path).payload_bytes
        )
    except (OSError, SignVerifyError) as exc:
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384="",
            error_code=default_fail_code,
            error=f"{prefix} for '{pack_label}': could not re-read pack payload ({exc}).",
        )

    payload_sha384 = sha384_bytes(reread_payload)
    try:
        env_raw_bytes = envelope_path.read_bytes()
    except OSError as exc:
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            error_code=default_fail_code,
            error=f"{prefix} for '{pack_label}': could not re-read envelope '{envelope_path.name}' ({exc}).",
        )

    env_sha384 = sha384_bytes(env_raw_bytes)
    try:
        parsed = json.loads(env_raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            envelope_sha384=env_sha384,
            error_code=default_fail_code,
            error=f"{prefix} for '{pack_label}': corrupt envelope JSON in '{envelope_path.name}' ({exc}).",
        )

    if not isinstance(parsed, Mapping):
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            envelope_sha384=env_sha384,
            error_code=default_fail_code,
            error=f"{prefix} for '{pack_label}': envelope '{envelope_path.name}' must be a JSON object.",
        )

    env = PackEnvelopeV2.from_dict(parsed)
    norm_env_alg = env.alg.strip().lower()
    norm_env_digest = env.digest_alg.strip().lower()
    if expected_alg is not None and norm_env_alg != expected_alg:
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            envelope_sha384=env_sha384,
            key_id=env.key_id or None,
            error_code="POST_WRITE_VERIFY_FAILED" if post_write else "ALG_MISMATCH",
            error=f"{prefix} for '{pack_label}': envelope algorithm {norm_env_alg!r} != expected {expected_alg!r}.",
        )
    if expected_digest_alg is not None and norm_env_digest != expected_digest_alg:
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            envelope_sha384=env_sha384,
            key_id=env.key_id or None,
            error_code="POST_WRITE_VERIFY_FAILED" if post_write else "DIGEST_ALG_MISMATCH",
            error=f"{prefix} for '{pack_label}': envelope digest algorithm {norm_env_digest!r} != expected {expected_digest_alg!r}.",
        )

    verify_res = verify_pack_envelope(reread_payload, env, public_key=public_key, pqc_strict=True)
    if not verify_res.ok:
        err_code = "POST_WRITE_VERIFY_FAILED" if post_write else (verify_res.error or "SIGNATURE_INVALID")
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            payload_digest=verify_res.payload_digest,
            envelope_sha384=env_sha384,
            key_id=env.key_id or None,
            error_code=err_code,
            error=f"{prefix} for '{pack_label}': {verify_res.error or 'verification failed'}.",
        )

    if expected_digest is not None and not hmac.compare_digest(verify_res.payload_digest, expected_digest):
        return _EnvelopeCheckResult(
            ok=False,
            payload_sha384=payload_sha384,
            payload_digest=verify_res.payload_digest,
            envelope_sha384=env_sha384,
            key_id=env.key_id or None,
            error_code="POST_WRITE_VERIFY_FAILED" if post_write else "PAYLOAD_DIGEST_MISMATCH",
            error=f"{prefix} for '{pack_label}': re-read payload digest does not match signed digest.",
        )

    sig_bytes = base64.b64decode(env.signature_b64.encode("ascii"), validate=True)
    return _EnvelopeCheckResult(
        ok=True,
        payload_sha384=payload_sha384,
        payload_digest=verify_res.payload_digest,
        envelope_sha384=env_sha384,
        signature_sha384=sha384_bytes(sig_bytes),
        key_id=env.key_id or None,
    )


def _resolve_batch_dir(batch_dir: str | Path) -> Path:
    raw = str(batch_dir).strip()
    if not raw:
        raise SignVerifyError("missing_batch_dir", "Batch directory path must be non-empty.")
    if has_traversal_segments(raw):
        raise EntryPointAirlockError(f"ENTRY_POINT_AIRLOCK: path traversal rejected for {raw!r}")
    candidate = Path(raw)
    if not candidate.exists():
        raise SignVerifyError("target_not_found", f"Batch directory does not exist: {raw}")
    if not candidate.is_dir():
        raise SignVerifyError("invalid_batch_dir", f"Batch path is not a directory: {raw}")
    return candidate.resolve()


def _sidecar_path_for_sign(pack_path: Path) -> Path:
    return pack_path.with_suffix(pack_path.suffix + ".envelope.json")


def _find_batch_sidecar(pack_path: Path) -> Path | None:
    candidates = (
        pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        pack_path.with_suffix(".envelope.json"),
    )
    return next((c for c in candidates if c.exists() or c.is_symlink()), None)


def _resolve_signing_keys(
    *,
    norm_alg: str,
    key_id: str | None,
    key_file: str | Path | None,
    keypair: tuple[bytes, bytes] | None,
) -> tuple[bytes, bytes, str, str]:
    if key_file is not None:
        pk, sk, file_key_id = _load_key_file(key_file, expected_alg=norm_alg, require_secret=True)
        if sk is None:
            raise SignVerifyError("invalid_key_file", "Key file is missing required secret key material.")
        pk_sha384 = compute_public_key_fingerprint_sha384(pk)
        return pk, sk, pk_sha384, (key_id or file_key_id or f"keyfile-{pk_sha384[:16]}").strip()
    if keypair is not None:
        pk, sk = keypair
        params = resolve_slh_dsa_params(norm_alg)
        if len(pk) != params.pk_bytes or len(sk) != params.sk_bytes:
            raise SignVerifyError("invalid_keypair", f"Keypair byte lengths do not match {norm_alg}.")
    else:
        pk, sk = generate_keypair(norm_alg)
    pk_sha384 = compute_public_key_fingerprint_sha384(pk)
    return pk, sk, pk_sha384, (key_id or f"ephemeral-{pk_sha384[:16]}").strip()


def _resolve_verification_key(
    *,
    norm_alg: str,
    key_id: str | None,
    key_file: str | Path | None,
    keypair: tuple[bytes, bytes] | None,
    public_key: bytes | None,
) -> tuple[bytes, str, str]:
    params = resolve_slh_dsa_params(norm_alg)
    resolved_file_kid: str | None = None
    if public_key is not None:
        pk = public_key
    elif keypair is not None:
        pk = keypair[0]
    elif key_file is not None:
        pk, _sk, resolved_file_kid = _load_key_file(key_file, expected_alg=norm_alg, require_secret=False)
    else:
        raise SignVerifyError("missing_public_key", "Batch --verify-only requires --key-file (or public_key/keypair).")
    if len(pk) != params.pk_bytes:
        raise SignVerifyError("invalid_key_file", f"Invalid public key length for {norm_alg}: expected {params.pk_bytes}, got {len(pk)}.")
    pk_sha384 = compute_public_key_fingerprint_sha384(pk)
    return pk, pk_sha384, (key_id or resolved_file_kid or f"verify-{pk_sha384[:16]}").strip()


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
    payload_info = canonicalize_target_payload(_resolve_target_path(target_str, registry_roots=registry_roots))
    public_key, secret_key, pk_sha384, resolved_key_id = _resolve_signing_keys(
        norm_alg=norm_alg, key_id=key_id, key_file=key_file, keypair=keypair,
    )
    checked_utc = utc_now_iso()

    envelope = sign_pack_envelope(
        payload_info.payload_bytes, secret_key=secret_key, key_id=resolved_key_id,
        alg=norm_alg, digest_alg=norm_digest, created_utc=checked_utc, deterministic=deterministic,
    )
    sig_bytes = base64.b64decode(envelope.signature_b64.encode("ascii"), validate=True)
    sig_sha384 = sha384_bytes(sig_bytes)
    expected_digest = (
        payload_info.payload_sha384
        if norm_digest == DEFAULT_DIGEST_ALG
        else hashlib.new(norm_digest, payload_info.payload_bytes).hexdigest()
    )
    output_path_str: str | None = None
    post_write_verified = False
    if output_envelope is not None:
        written_path = Path(atomic_write_json(Path(output_envelope).resolve(), envelope.to_dict()))
        output_path_str = str(written_path)
        pw_check = _reread_and_verify_envelope(
            payload_info.source_path,
            written_path,
            public_key=public_key,
            target_kind=payload_info.target_kind,
            expected_digest=expected_digest,
            expected_alg=norm_alg,
            expected_digest_alg=norm_digest,
            label=payload_info.source_path.name,
            post_write=True,
        )
        if not pw_check.ok:
            raise SignVerifyError(
                pw_check.error_code or "POST_WRITE_VERIFY_FAILED",
                pw_check.error or f"Post-write verification failed for '{payload_info.source_path.name}'.",
            )
        post_write_verified = True

    stage_sign: dict[str, Any] = {
        "ok": envelope.schema_version == PACK_ENVELOPE_SCHEMA_VERSION and envelope.alg == norm_alg and envelope.digest_alg == norm_digest and len(sig_bytes) > 0,
        "schema_version": envelope.schema_version, "alg": envelope.alg, "digest_alg": envelope.digest_alg,
        "signature_bytes": len(sig_bytes), "signature_sha384": sig_sha384,
    }
    verify_res = verify_pack_envelope(payload_info.payload_bytes, envelope, public_key=public_key, pqc_strict=True)
    digest_match = hmac.compare_digest(verify_res.payload_digest, expected_digest)
    stage_verify: dict[str, Any] = {"ok": bool(verify_res.ok and digest_match), "error": verify_res.error, "digest_match": digest_match, "pqc_strict": True, "payload_digest": verify_res.payload_digest}
    if output_path_str is not None:
        stage_verify["post_write_verified"] = post_write_verified
    stage_tamper = _run_tamper_checks(payload_info.payload_bytes, envelope, public_key)
    overall_ok = bool(stage_sign["ok"] and stage_verify["ok"] and stage_tamper["ok"])

    envelope_meta: dict[str, Any] = {
        "schema_version": envelope.schema_version, "alg": envelope.alg, "digest_alg": envelope.digest_alg,
        "payload_digest": envelope.payload_digest, "key_id": envelope.key_id, "created_utc": envelope.created_utc,
        "signature_bytes": len(sig_bytes), "signature_sha384": sig_sha384,
    }
    if output_path_str is not None:
        envelope_meta["output_path"] = output_path_str
        envelope_meta["post_write_verified"] = post_write_verified

    receipt: dict[str, Any] = {
        "schema_version": SIGN_VERIFY_SCHEMA_VERSION, "checked_utc": checked_utc, "ok": overall_ok,
        "verdict": "PASS" if overall_ok else "FAIL", "target": target_str, "source_path": str(payload_info.source_path),
        "target_kind": payload_info.target_kind, "file_count": payload_info.file_count, "alg": norm_alg,
        "digest_alg": norm_digest, "key_id": resolved_key_id, "public_key_sha384": pk_sha384,
        "payload_sha384": payload_info.payload_sha384, "envelope": envelope_meta,
        "stages": {"sign": stage_sign, "verify": stage_verify, "tamper_check": stage_tamper},
    }
    receipt["receipt_sha384"] = compute_receipt_sha384(receipt)
    return receipt


def audit_batch_sign_verify(
    batch_dir: str | Path,
    *,
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    key_id: str | None = None,
    key_file: str | Path | None = None,
    keypair: tuple[bytes, bytes] | None = None,
    public_key: bytes | None = None,
    deterministic: bool = False,
    verify_only: bool = False,
    created_utc: str | None = None,
) -> dict[str, Any]:
    """Deterministically sign (with zero-TOCTOU post-write re-read check) or verify all ``*.smartscript.json`` packs."""
    norm_alg, norm_digest = _validate_algorithms(alg, digest_alg)
    resolved_dir = _resolve_batch_dir(batch_dir)
    raw_matches = sorted(
        resolved_dir.rglob("*.smartscript.json"),
        key=lambda item: item.relative_to(resolved_dir).as_posix(),
    )
    pack_candidates: list[Path] = []
    for candidate in raw_matches:
        if candidate.is_dir() and not candidate.is_symlink():
            continue
        validate_entry_point_path(candidate, pack_root=resolved_dir)
        pack_candidates.append(candidate)
    if not pack_candidates:
        raise SignVerifyError("empty_batch_dir", f"Batch directory contains no *.smartscript.json packs: {batch_dir}")

    mode = "verify_only" if verify_only else "sign_and_verify"
    if verify_only:
        resolved_pk, pk_sha384, resolved_key_id = _resolve_verification_key(
            norm_alg=norm_alg, key_id=key_id, key_file=key_file, keypair=keypair, public_key=public_key,
        )
        resolved_sk: bytes | None = None
    else:
        resolved_pk, resolved_sk, pk_sha384, resolved_key_id = _resolve_signing_keys(
            norm_alg=norm_alg, key_id=key_id, key_file=key_file, keypair=keypair,
        )

    effective_utc = created_utc or (_DETERMINISTIC_UTC if deterministic else utc_now_iso())
    signed_count = 0
    verified_count = 0
    results: list[dict[str, Any]] = []

    for pack_path in pack_candidates:
        rel_path = pack_path.relative_to(resolved_dir).as_posix()
        resolved_pack = validate_entry_point_path(pack_path, pack_root=resolved_dir)
        if not verify_only:
            if resolved_sk is None:
                raise SignVerifyError("missing_secret_key", "Signing key is required for batch signing.")
            raw_bytes = resolved_pack.read_bytes()
            payload_sha384 = sha384_bytes(raw_bytes)
            expected_digest = (
                payload_sha384
                if norm_digest == DEFAULT_DIGEST_ALG
                else hashlib.new(norm_digest, raw_bytes).hexdigest()
            )
            sidecar_path = _sidecar_path_for_sign(pack_path)
            resolved_sidecar = validate_entry_point_path(sidecar_path, pack_root=resolved_dir)
            envelope = sign_pack_envelope(
                raw_bytes,
                secret_key=resolved_sk,
                key_id=resolved_key_id,
                alg=norm_alg,
                digest_alg=norm_digest,
                created_utc=effective_utc,
                deterministic=deterministic,
            )
            written_sidecar = Path(atomic_write_json(resolved_sidecar, envelope.to_dict()))
            signed_count += 1
            check = _reread_and_verify_envelope(
                resolved_pack,
                written_sidecar,
                public_key=resolved_pk,
                target_kind="file",
                expected_digest=expected_digest,
                expected_alg=norm_alg,
                expected_digest_alg=norm_digest,
                label=rel_path,
                post_write=True,
            )
            if check.ok:
                verified_count += 1
            results.append({
                "rel_path": rel_path,
                "pack_path": str(resolved_pack),
                "sidecar_path": str(written_sidecar),
                "ok": check.ok,
                "signed": True,
                "verified": check.ok,
                "post_write_verified": check.ok,
                "payload_sha384": check.payload_sha384 or payload_sha384,
                "envelope_sha384": check.envelope_sha384,
                "signature_sha384": check.signature_sha384,
                "key_id": check.key_id or resolved_key_id,
                "error_code": check.error_code,
                "error": check.error,
            })
        else:
            sidecar = _find_batch_sidecar(pack_path)
            if sidecar is None:
                payload_sha384 = sha384_bytes(resolved_pack.read_bytes())
                results.append({
                    "rel_path": rel_path,
                    "pack_path": str(resolved_pack),
                    "sidecar_path": None,
                    "ok": False,
                    "signed": False,
                    "verified": False,
                    "post_write_verified": False,
                    "payload_sha384": payload_sha384,
                    "envelope_sha384": None,
                    "signature_sha384": None,
                    "key_id": None,
                    "error_code": "MISSING_ENVELOPE",
                    "error": f"Missing envelope sidecar for '{rel_path}'.",
                })
                continue
            resolved_sidecar = validate_entry_point_path(sidecar, pack_root=resolved_dir)
            check = _reread_and_verify_envelope(
                resolved_pack,
                resolved_sidecar,
                public_key=resolved_pk,
                target_kind="file",
                label=rel_path,
                post_write=False,
            )
            if check.ok:
                verified_count += 1
            results.append({
                "rel_path": rel_path,
                "pack_path": str(resolved_pack),
                "sidecar_path": str(resolved_sidecar),
                "ok": check.ok,
                "signed": False,
                "verified": check.ok,
                "post_write_verified": False,
                "payload_sha384": check.payload_sha384,
                "envelope_sha384": check.envelope_sha384,
                "signature_sha384": check.signature_sha384,
                "key_id": check.key_id,
                "error_code": check.error_code,
                "error": check.error,
            })

    failed_packs = [row["rel_path"] for row in results if not row["ok"]]
    overall_ok = (len(failed_packs) == 0) and (verified_count == len(results))
    receipt: dict[str, Any] = {
        "schema_version": BATCH_SIGN_VERIFY_SCHEMA_VERSION,
        "checked_utc": effective_utc,
        "mode": mode,
        "ok": overall_ok,
        "verdict": "PASS" if overall_ok else "FAIL",
        "batch_dir": str(resolved_dir),
        "alg": norm_alg,
        "digest_alg": norm_digest,
        "key_id": resolved_key_id,
        "public_key_sha384": pk_sha384,
        "pack_count": len(results),
        "signed_count": signed_count,
        "verified_count": verified_count,
        "failed_count": len(failed_packs),
        "failed_packs": failed_packs,
        "packs": results,
    }
    receipt["batch_receipt_sha384"] = compute_batch_receipt_sha384(receipt)
    receipt["receipt_sha384"] = compute_receipt_sha384(receipt)
    return receipt


def format_sign_verify_report(receipt: Mapping[str, Any]) -> str:
    """Render a concise plain-English summary of the FIPS 205 sign-verify audit."""
    stages = receipt["stages"]
    lines = [
        f"FIPS 205 Sign-Verify Audit: {receipt['verdict']} ({receipt['schema_version']})",
        f"  Checked (UTC):    {receipt['checked_utc']}",
        f"  Target:           {receipt['target']} ({receipt['target_kind']}, {receipt['file_count']} file(s))",
        f"  Algorithm:        {receipt['alg']} / {receipt['digest_alg']}",
        f"  Key ID:           {receipt['key_id']}",
        f"  Public Key SHA384:{receipt['public_key_sha384']}",
        f"  Payload SHA384:   {receipt['payload_sha384']}",
        f"  Stage 1 Sign:     {'PASS' if stages['sign']['ok'] else 'FAIL'} ({stages['sign']['signature_bytes']} bytes)",
        f"  Stage 2 Verify:   {'PASS' if stages['verify']['ok'] else 'FAIL'} (pqc_strict=True, digest_match={stages['verify']['digest_match']})",
        f"  Stage 3 Tamper:   {'PASS' if stages['tamper_check']['ok'] else 'FAIL'} (payload/sig/deprecated-alg rejected fail-closed)",
        f"  Receipt SHA384:   {receipt['receipt_sha384']}",
    ]
    out_path = receipt.get("envelope", {}).get("output_path")
    if out_path:
        lines.append(f"  Envelope Written: {out_path} (post_write_verified={receipt['envelope'].get('post_write_verified', False)})")
    return "\n".join(lines)


def format_batch_sign_verify_report(receipt: Mapping[str, Any]) -> str:
    """Render a concise plain-English summary of a FIPS 205 batch sign-verify run."""
    lines = [
        f"FIPS 205 Batch Sign-Verify: {receipt['verdict']} ({receipt['schema_version']})",
        f"  Checked (UTC):    {receipt['checked_utc']}",
        f"  Mode:             {receipt['mode']}",
        f"  Batch Dir:        {receipt['batch_dir']}",
        f"  Algorithm:        {receipt['alg']} / {receipt['digest_alg']}",
        f"  Key ID:           {receipt['key_id']}",
        f"  Counts:           packs={receipt['pack_count']} signed={receipt['signed_count']} verified={receipt['verified_count']} failed={receipt['failed_count']}",
        f"  Batch SHA384:     {receipt['batch_receipt_sha384']}",
    ]
    for row in receipt["packs"]:
        status = "PASS" if row["ok"] else f"FAIL [{row['error_code']}]"
        detail = f" - {row['error']}" if row.get("error") else ""
        lines.append(f"  - {row['rel_path']}: {status}{detail}")
    return "\n".join(lines)


_CLI_ARGS: tuple[ArgDef, ...] = (
    (("target",), {"nargs": "?", "default": None, "help": "Pack manifest file path, pack directory path, or depot:// URI."}),
    (("--batch-dir",), {"default": None, "help": "Batch-sign and post-write verify all *.smartscript.json packs under this directory."}),
    (("--verify-only",), {"action": "store_true", "help": "With --batch-dir, verify existing .envelope.json sidecars without re-signing."}),
    (("--alg",), {"default": DEFAULT_PQC_ALG, "help": f"Approved FIPS 205 SLH-DSA parameter set (default: {DEFAULT_PQC_ALG})."}),
    (("--digest-alg",), {"default": DEFAULT_DIGEST_ALG, "help": f"Payload digest algorithm (default: {DEFAULT_DIGEST_ALG})."}),
    (("--key-id",), {"default": None, "help": "Optional key identifier recorded in the PackEnvelopeV2."}),
    (("--key-file",), {"default": None, "help": "Optional JSON keypair file (secret key material is never emitted in receipts)."}),
    (("--deterministic",), {"action": "store_true", "help": "Use deterministic FIPS 205 signing (opt_rand = pk_seed)."}),
    (("--output-envelope",), {"default": None, "help": "Atomically write the detached PackEnvelopeV2 JSON to this path."}),
)


def _handle_sign_verify(args: argparse.Namespace) -> int:
    if args.batch_dir is not None:
        if args.target is not None:
            raise SignVerifyError("conflicting_arguments", "Specify either a positional target or --batch-dir, not both.")
        receipt = audit_batch_sign_verify(
            args.batch_dir,
            alg=args.alg,
            digest_alg=args.digest_alg,
            key_id=args.key_id,
            key_file=args.key_file,
            deterministic=bool(args.deterministic),
            verify_only=bool(args.verify_only),
        )
        emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=format_batch_sign_verify_report)
        return 0 if receipt["ok"] else 1
    if args.verify_only:
        raise SignVerifyError("invalid_flag", "--verify-only requires --batch-dir.")
    if args.target is None:
        raise SignVerifyError("missing_target", "Either a pack target or --batch-dir is required.")
    receipt = audit_pack_sign_verify(
        args.target, alg=args.alg, digest_alg=args.digest_alg, key_id=args.key_id,
        key_file=args.key_file, deterministic=bool(args.deterministic),
        output_envelope=args.output_envelope, registry_roots=args.registry_root,
    )
    emit_json_or_text(receipt, as_json=bool(args.json), plain_formatter=format_sign_verify_report)
    return 0 if receipt["ok"] else 1


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-sign-verify",
    description="Live end-to-end FIPS 205 SLH-DSA sign-verify-tamper audit CLI.",
    handler=_handle_sign_verify,
    subcommand="sign-verify",
    args=_CLI_ARGS,
    add_registry_root=True,
    add_json=True,
    json_help="Emit deterministic machine-readable JSON audit receipt.",
    error_types=(SignVerifyError, EntryPointAirlockError, PackNotFoundError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError),
    default_error_code="sign_verify_error",
    schema_version=SIGN_VERIFY_SCHEMA_VERSION,
    error_extra_fields={"verdict": "FAIL"},
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone FIPS 205 sign-verify audit CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
