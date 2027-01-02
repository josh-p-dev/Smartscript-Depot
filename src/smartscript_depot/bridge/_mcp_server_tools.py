"""Tool handler implementations for the SmartScript Depot MCP stdio server."""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any

from smartscript_depot import do as depot_do_fn
from smartscript_depot.bridge._mcp_server_airlock import _json_safe, _safe_error_text
from smartscript_depot.bridge._mcp_server_schema import (
    _normalize_still_questions,
    _require_first_str_arg,
    _require_str_arg,
    _require_str_list,
)
from smartscript_depot.config.loader import run_doctor
from smartscript_depot.config.secrets import ConfigSecretLeakError
from smartscript_depot.constitution.kernel import AirlockViolationError
from smartscript_depot.core.registry import PackRegistry, PackTrustError
from smartscript_depot.explain import explain_pack
from smartscript_depot.multimodal.still_gate import (
    StillImageValidationError,
    evaluate_still_gate,
)
from smartscript_depot.multimodal.video_judge import (
    ModalityMismatchError,
    VideoBackendConfigError,
    VideoBackendDescriptor,
    evaluate_video_judge,
)


def resolve_manifest_arg(
    registry: PackRegistry,
    pqc_strict: bool,
    args: dict[str, Any],
    *,
    tool_name: str,
) -> dict[str, Any]:
    """Resolve a pack URI/target or inline manifest dictionary."""
    uri = args.get("uri") or args.get("target")
    manifest = args.get("manifest")
    if isinstance(uri, str) and uri.strip():
        uri_str = uri.strip()
        if pqc_strict:
            return registry.load_manifest(
                uri_str,
                resolve_inheritance=True,
                pqc_strict=True,
            ).to_dict()
        if uri_str.startswith("depot://"):
            return registry.load_manifest(uri_str, resolve_inheritance=True).to_dict()
        path = registry.resolve_uri(uri_str)
        parsed = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(parsed, dict):
            msg = f"Pack '{uri_str}' did not resolve to a JSON object"
            raise TypeError(msg)
        return parsed
    if isinstance(manifest, dict):
        if pqc_strict:
            msg = "PQC_UNSIGNED_PACK: inline manifest rejected under pqc_strict=True"
            raise PackTrustError(msg)
        return manifest
    msg = f"{tool_name} requires 'uri', 'target', or 'manifest'"
    raise ValueError(msg)


def tool_depot_do(args: dict[str, Any]) -> dict[str, Any]:
    """Execute the ``depot_do`` MCP tool."""
    intent = _require_str_arg(args, "intent")
    context = args.get("context")
    if context is not None and not isinstance(context, dict):
        msg = "Tool argument 'context' must be an object"
        raise ValueError(msg)
    read_only_leaf = bool(args.get("read_only_leaf", False))
    return depot_do_fn(intent, context=context, read_only_leaf=read_only_leaf)


def tool_depot_explain(
    registry: PackRegistry,
    pqc_strict: bool,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Execute the ``depot_explain`` MCP tool."""
    uri = _require_first_str_arg(args, ("uri", "target"))
    if pqc_strict:
        registry.load_manifest(uri, resolve_inheritance=True, pqc_strict=True)
    tree = explain_pack(uri, registry=registry)
    return {"uri": uri, "explanation": tree}


def tool_depot_still_gate(args: dict[str, Any]) -> dict[str, Any]:
    """Execute the ``depot_still_gate`` MCP tool."""
    image_b64 = args.get("image_base64")
    image_path = args.get("image_path")
    if isinstance(image_b64, str) and image_b64.strip():
        try:
            image_bytes = base64.b64decode(image_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            msg = f"Invalid base64 image payload: {exc}"
            raise ValueError(msg) from exc
    elif isinstance(image_path, str) and image_path.strip():
        image_bytes = Path(image_path.strip()).read_bytes()
    else:
        msg = "Tool argument 'image_base64' or 'image_path' must be a non-empty string"
        raise ValueError(msg)

    questions = _normalize_still_questions(args)

    try:
        result = evaluate_still_gate(
            image_bytes,
            questions,
            mime_type=args.get("mime_type"),
            context=args.get("context"),
            offline=bool(args.get("offline", False)),
            model=str(args.get("model", "jev-1.16.0")),
            api_key_env=str(args.get("api_key_env", "JEV_API_KEY")),
        )
    except StillImageValidationError as exc:
        raise ValueError(str(exc)) from exc

    return _json_safe(result)


def tool_depot_video_judge(args: dict[str, Any]) -> dict[str, Any]:
    """Execute the ``depot_video_judge`` MCP tool."""
    media_ref = _require_first_str_arg(args, ("media_ref", "video_path"))
    prompt = _require_first_str_arg(args, ("prompt", "question"))
    backend_kind = str(args.get("backend_kind", "http"))
    backend_name = str(args.get("backend_name", "openrouter_video"))
    model = str(args.get("model", "google/gemini-2.5-flash"))
    endpoint = args.get("endpoint")
    if backend_kind == "http" and not endpoint:
        endpoint = "https://openrouter.ai/api/v1/chat/completions"
    api_key_env = args.get("api_key_env", "OPENROUTER_API_KEY") if backend_kind == "http" else None
    argv = args.get("argv") if backend_kind == "process" else None

    try:
        backend = VideoBackendDescriptor(
            kind=backend_kind,  # type: ignore[arg-type]
            name=backend_name,
            model=model,
            endpoint=endpoint,
            api_key_env=api_key_env,
            argv=argv,
        )
        result = evaluate_video_judge(
            backend,
            media_ref,
            prompt,
            offline=bool(args.get("offline", False)),
        )
    except (ModalityMismatchError, VideoBackendConfigError) as exc:
        raise ValueError(str(exc)) from exc

    return _json_safe(result)


def tool_depot_doctor(args: dict[str, Any]) -> dict[str, Any]:
    """Execute the ``depot_doctor`` MCP tool."""
    live = bool(args.get("live", args.get("verbose", False)))
    return run_doctor(live=live)


def tool_depot_verify(
    registry: PackRegistry,
    pqc_strict: bool,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Execute the ``depot_verify`` MCP tool."""
    from smartscript_depot.verification import (
        VerificationPolicy,
        verify_manifest_static,
    )

    def _loader(uri: str) -> Any:
        return registry.load_manifest(
            uri,
            resolve_inheritance=True,
            pqc_strict=pqc_strict,
        )

    try:
        source = resolve_manifest_arg(registry, pqc_strict, args, tool_name="depot_verify")
        raw_effects = args.get("allowed_effects")
        allowed_effects = (
            tuple(_require_str_list(raw_effects, "allowed_effects"))
            if raw_effects is not None
            else None
        )
        raw_cost = args.get("max_cost_usd")
        max_cost_usd = float(raw_cost) if raw_cost is not None else None
        max_depth = int(args.get("max_depth", 32))

        policy = VerificationPolicy(
            allowed_effects=allowed_effects,
            max_cost_usd=max_cost_usd,
            max_depth=max_depth,
            allow_insecure_default_key=True,
        )
        report = verify_manifest_static(
            source,
            policy=policy,
            manifest_loader=_loader,
        )
    except (AirlockViolationError, ConfigSecretLeakError, PackTrustError):
        raise
    except (ValueError, TypeError, OSError) as exc:
        return {"ok": False, "error": _safe_error_text(exc)}
    return report.to_dict()


def tool_depot_verify_attestation(
    pqc_strict: bool,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Execute the ``depot_verify_attestation`` MCP tool."""
    from smartscript_depot.feed.attestation import verify_bundle_attestation

    raw_attestation = args.get("attestation")
    attestation_path = args.get("attestation_path")
    if isinstance(raw_attestation, dict):
        attestation: dict[str, Any] = raw_attestation
    elif isinstance(attestation_path, str) and attestation_path.strip():
        loaded_att = json.loads(Path(attestation_path.strip()).read_text(encoding="utf-8-sig"))
        if not isinstance(loaded_att, dict):
            msg = "Attestation file must contain a JSON object"
            raise TypeError(msg)
        attestation = loaded_att
    else:
        msg = "Tool argument 'attestation' (object) or 'attestation_path' (non-empty string) is required"
        raise ValueError(msg)

    manifest: dict[str, Any] | None = None
    raw_manifest = args.get("manifest")
    manifest_path = args.get("manifest_path")
    if isinstance(raw_manifest, dict):
        manifest = raw_manifest
    elif isinstance(manifest_path, str) and manifest_path.strip():
        loaded_manifest = json.loads(Path(manifest_path.strip()).read_text(encoding="utf-8-sig"))
        if not isinstance(loaded_manifest, dict):
            msg = "Manifest file must contain a JSON object"
            raise TypeError(msg)
        manifest = loaded_manifest

    hmac_key = args.get("hmac_key")
    require_signature = bool(args.get("require_signature", False)) or pqc_strict
    now_utc = args.get("now_utc")

    report = verify_bundle_attestation(
        attestation,
        manifest=manifest,
        hmac_key=hmac_key,
        require_signature=require_signature,
        now_utc=now_utc,
    )
    return report.to_dict()
