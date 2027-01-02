"""PQC verification, install, signing, rotation, revocation, and attestation CLI handlers."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

    from smartscript_depot.core.registry import PackRegistry


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve ``name`` through ``smartscript_depot.bridge.cli`` if present in its ``__dict__``."""
    cli_mod = sys.modules.get("smartscript_depot.bridge.cli")
    if cli_mod is not None and name in cli_mod.__dict__:
        return cli_mod.__dict__[name]
    return default


def _get_emit(emit_fn: Callable[..., None] | None) -> Callable[..., None]:
    if emit_fn is not None:
        return emit_fn
    from smartscript_depot.bridge.cli import _emit

    return _emit


def _get_split_tokens(split_tokens_fn: Callable[[list[str] | None], tuple[str, ...]] | None) -> Callable[[list[str] | None], tuple[str, ...]]:
    if split_tokens_fn is not None:
        return split_tokens_fn
    from smartscript_depot.bridge.cli import _split_tokens

    return _split_tokens


def _load_pack_bytes_for_pqc(target: str, manifest: Any) -> bytes:
    target_path = Path(target)
    if target_path.is_file():
        return target_path.read_bytes()
    manifest_dict = manifest.to_dict() if hasattr(manifest, "to_dict") else manifest
    return json.dumps(manifest_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _verify_pack_pqc(
    *,
    pack_bytes: bytes,
    envelope_path: str | None,
    public_key_path: str | None,
    pqc_strict: bool,
) -> dict[str, Any]:
    from smartscript_depot.verification.pqc_envelope import verify_pack_envelope
    from smartscript_depot.verification.pqc_key_rotation import load_public_key

    if not envelope_path:
        return {
            "ok": False,
            "error": "MISSING_PQC_ENVELOPE",
            "pqc_strict": pqc_strict,
        }
    if not public_key_path:
        return {
            "ok": False,
            "error": "MISSING_PUBLIC_KEY",
            "pqc_strict": pqc_strict,
        }
    env_data = json.loads(Path(envelope_path).read_text(encoding="utf-8-sig"))
    if not isinstance(env_data, dict):
        return {
            "ok": False,
            "error": "INVALID_ENVELOPE_FORMAT",
            "pqc_strict": pqc_strict,
        }
    public_key, _key_id, _alg = load_public_key(public_key_path)
    result = verify_pack_envelope(
        pack_bytes,
        env_data,
        public_key=public_key,
        pqc_strict=pqc_strict,
    )
    payload = result.to_dict()
    payload["pqc_strict"] = pqc_strict
    return payload


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".install-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _cmd_verify(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
    split_tokens_fn: Callable[[list[str] | None], tuple[str, ...]] | None = None,
) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static
    from smartscript_depot.verification.pqc_key_rotation import load_public_key

    emit = _get_emit(emit_fn)
    split_tokens = _get_split_tokens(split_tokens_fn)

    manifest = registry.load_manifest(args.target)
    raw_bytes: bytes | None = None
    raw_manifest: dict[str, Any] | None = None
    target_path = Path(args.target)
    source_path = target_path if target_path.is_file() else getattr(manifest, "_source_path", None)
    if source_path is not None:
        sp = Path(source_path)
        if sp.is_file():
            raw_bytes = sp.read_bytes()
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
            if isinstance(parsed, dict):
                raw_manifest = parsed

    env_data: dict[str, Any] | None = None
    if args.envelope:
        loaded_env = json.loads(Path(args.envelope).read_text(encoding="utf-8-sig"))
        env_data = loaded_env if isinstance(loaded_env, dict) else {"_invalid": loaded_env}

    pub_key_bytes: bytes | None = None
    if args.public_key:
        pub_key_bytes, _, _ = load_public_key(args.public_key)

    require_sig = bool(args.require_signature or args.pqc_strict)
    allowed_tokens = split_tokens(args.allowed_effects)
    policy = VerificationPolicy(
        allowed_effects=allowed_tokens or None,
        max_cost_usd=args.max_cost,
        max_depth=args.max_depth,
        require_signature=require_sig,
        public_key=pub_key_bytes,
        envelope=env_data,
        pqc_strict=True,
    )
    report = verify_manifest_static(
        manifest,
        policy=policy,
        manifest_loader=registry.load_manifest,
        raw_manifest=raw_manifest,
        raw_bytes=raw_bytes,
    )

    pqc_requested = bool(args.pqc_strict or args.envelope or args.public_key)
    pqc_result: dict[str, Any] | None = None
    if pqc_requested:
        sig_res = report.signature_result
        pqc_result = {
            "ok": bool(sig_res.ok and sig_res.signature_verified) if sig_res is not None else False,
            "error": (sig_res.reason if sig_res is not None and not sig_res.signature_verified else None),
            "alg": sig_res.alg if sig_res is not None else "",
            "digest_alg": sig_res.digest_alg if sig_res is not None else "",
            "key_id": sig_res.key_id if sig_res is not None else "",
            "pqc_strict": bool(args.pqc_strict),
        }
        if args.pqc_strict and not args.envelope and not (sig_res and sig_res.signature_present):
            pqc_result["error"] = "MISSING_PQC_ENVELOPE"

    overall_ok = bool(report.ok and (pqc_result["ok"] if pqc_result is not None else True))
    if args.json:
        payload = report.to_dict()
        payload["ok"] = overall_ok
        if pqc_result is not None:
            payload["pqc"] = pqc_result
    else:
        payload = {
            "ok": overall_ok,
            "manifest_id": report.manifest_id,
            "static_policy_ok": report.static_policy_ok,
            "signature_verified": report.signature_verified,
            "signature_reason": report.signature_reason,
            "effect_ok": report.effect_result.ok,
            "taint_ok": report.taint_result.ok,
            "bounds_ok": report.bounds_result.ok,
            "elapsed_ms": round(report.elapsed_ms, 3),
        }
        if pqc_result is not None:
            payload["pqc_ok"] = pqc_result["ok"]
            if pqc_result.get("error"):
                payload["pqc_error"] = pqc_result["error"]
            if pqc_result.get("alg"):
                payload["pqc_alg"] = pqc_result["alg"]
    emit(payload, as_json=bool(args.json), out=args.out)
    return 0 if overall_ok else 1


def _cmd_install(
    args: argparse.Namespace,
    registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static

    emit = _get_emit(emit_fn)
    manifest = registry.load_manifest(args.target)
    report = verify_manifest_static(
        manifest,
        policy=VerificationPolicy(),
        manifest_loader=registry.load_manifest,
    )
    if not report.ok:
        payload: dict[str, Any] = {
            "ok": False,
            "error": "STATIC_VERIFICATION_FAILED",
            "manifest_id": report.manifest_id,
        }
        emit(payload, as_json=bool(args.json))
        return 1

    load_pack_bytes = _facade_attr("_load_pack_bytes_for_pqc", _load_pack_bytes_for_pqc)
    verify_pack_pqc = _facade_attr("_verify_pack_pqc", _verify_pack_pqc)
    atomic_write_bytes = _facade_attr("_atomic_write_bytes", _atomic_write_bytes)

    pack_bytes = load_pack_bytes(args.target, manifest)
    pqc_requested = bool(args.pqc_strict or args.envelope or args.public_key)
    pqc_result: dict[str, Any] | None = None
    if pqc_requested:
        pqc_result = verify_pack_pqc(
            pack_bytes=pack_bytes,
            envelope_path=args.envelope,
            public_key_path=args.public_key,
            pqc_strict=bool(args.pqc_strict),
        )
        if not pqc_result["ok"]:
            fail_payload: dict[str, Any] = {
                "ok": False,
                "error": pqc_result.get("error") or "PQC_VERIFICATION_FAILED",
                "manifest_id": report.manifest_id,
                "pqc": pqc_result,
            }
            emit(fail_payload, as_json=bool(args.json))
            return 1

    dest_dir = Path(args.dest) if args.dest else Path.home() / ".smartscript-depot" / "packs"
    target_path = Path(args.target)
    if target_path.is_file():
        filename = target_path.name
    else:
        raw_name = str(manifest.name or manifest.id or "pack").replace("/", "_")
        filename = raw_name if raw_name.endswith(".json") else f"{raw_name}.smartscript.json"
    install_path = dest_dir / filename
    if install_path.exists() and not args.force:
        print(
            f"Error: Target file already exists: {install_path}. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    atomic_write_bytes(install_path, pack_bytes)
    success_payload: dict[str, Any] = {
        "ok": True,
        "manifest_id": report.manifest_id,
        "installed_path": str(install_path),
        "pqc_verified": bool(pqc_result is not None and pqc_result["ok"]),
        "pqc_strict": bool(args.pqc_strict),
    }
    if pqc_result is not None:
        success_payload["pqc"] = pqc_result
    emit(success_payload, as_json=bool(args.json))
    return 0


def _cmd_attestation(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.feed.attestation import verify_bundle_attestation

    emit = _get_emit(emit_fn)
    bundle_data = json.loads(Path(args.bundle_path).read_text(encoding="utf-8-sig"))
    if not isinstance(bundle_data, dict):
        msg = "Bundle attestation file must contain a JSON object"
        raise TypeError(msg)

    manifest_data: dict[str, Any] | None = None
    if args.manifest is not None:
        loaded_manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8-sig"))
        if not isinstance(loaded_manifest, dict):
            msg = "Manifest file must contain a JSON object"
            raise TypeError(msg)
        manifest_data = loaded_manifest

    hmac_key: str | None = None
    if args.secret_env is not None:
        raw_secret = os.environ.get(args.secret_env)
        if not raw_secret or not raw_secret.strip():
            print(
                f"Error: Missing or empty secret environment variable '{args.secret_env}'.",
                file=sys.stderr,
            )
            return 1
        hmac_key = raw_secret

    report = verify_bundle_attestation(
        bundle_data,
        manifest=manifest_data,
        hmac_key=hmac_key,
        require_signature=bool(args.require_signature),
        now_utc=args.now_utc,
    )
    emit(report.to_dict(), as_json=bool(args.json))
    return 0 if report.ok else 1


def _cmd_rotate_key(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch

    emit = _get_emit(emit_fn)
    receipt = rotate_signing_epoch(
        args.key_dir,
        current_epoch=args.current_epoch,
        alg=args.alg,
        key_id=args.key_id,
    )
    emit(receipt, as_json=bool(args.json))
    return 0


def _cmd_sign(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.verification.pqc_key_rotation import sign_pack_file

    emit = _get_emit(emit_fn)
    receipt = sign_pack_file(
        args.pack_path,
        secret_key_path=args.key,
        out_path=args.out,
        key_id=args.key_id,
        alg=args.alg,
        digest_alg=args.digest_alg,
        deterministic=bool(args.deterministic),
    )
    emit(receipt, as_json=bool(args.json))
    return 0


def _cmd_revoke_key(
    args: argparse.Namespace,
    _registry: PackRegistry,
    *,
    emit_fn: Callable[..., None] | None = None,
) -> int:
    from smartscript_depot.verification.pqc_key_rotation import append_krl_revocation

    emit = _get_emit(emit_fn)
    receipt = append_krl_revocation(
        args.krl,
        key_id=args.key_id,
        reason=args.reason,
        epoch=args.epoch,
    )
    emit(receipt, as_json=bool(args.json))
    return 0


__all__ = [
    "_atomic_write_bytes",
    "_cmd_attestation",
    "_cmd_install",
    "_cmd_revoke_key",
    "_cmd_rotate_key",
    "_cmd_sign",
    "_cmd_verify",
    "_load_pack_bytes_for_pqc",
    "_verify_pack_pqc",
]
