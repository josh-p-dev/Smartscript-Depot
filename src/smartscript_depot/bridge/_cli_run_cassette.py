"""Run, dry-run, cassette adapter, and PQC runtime helpers for ``bridge.cli``."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

_logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    import argparse

    from smartscript_depot.core.registry import PackRegistry


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve ``name`` through ``smartscript_depot.bridge.cli`` if present in its ``__dict__``."""
    cli_mod = sys.modules.get("smartscript_depot.bridge.cli")
    if cli_mod is not None and name in cli_mod.__dict__:
        return cli_mod.__dict__[name]
    return default


def _strip_volatile_context(context: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(context, dict):
        return {}
    return {k: v for k, v in context.items() if k != "run_id"}


def _try_default_router() -> Any:
    try:
        from smartscript_depot.config.router import CapabilityRouter  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return CapabilityRouter()
    except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        _logger.debug(
            "Default CapabilityRouter unavailable: %s",
            type(exc).__name__,
        )
        return None


def _step_to_dict(step: Any) -> Any:
    if hasattr(step, "to_dict") and callable(step.to_dict):
        return step.to_dict()
    return step


class _CassetteRouterAdapter:
    """Router adapter intercepting S1/S2/HTTP calls through CassetteHarness."""

    def __init__(self, harness: Any, base_router: Any = None, *, cassette_path: str = "") -> None:
        self._harness = harness
        self._base_router = base_router
        self._cassette_path = cassette_path
        self.misses: list[str] = []
        self.airlock_errors: list[str] = []

    def _dispatch(
        self,
        *,
        kind: str,
        target: str,
        request_payload: Any,
        live_fn: Callable[[], Any],
    ) -> Any:
        from smartscript_depot.testing.cassette import CassetteAirlockError, CassetteMissError

        def _guarded_live() -> Any:
            if self._harness.mode == "replay":
                msg = (
                    f"Replay miss for kind={kind!r} target={target!r} "
                    f"in cassette {self._cassette_path}"
                )
                raise CassetteMissError(msg)
            return live_fn()

        try:
            return self._harness.execute(
                kind=kind,
                target=target,
                request_payload=request_payload,
                live_fn=_guarded_live,
            )
        except CassetteMissError as exc:
            self.misses.append(str(exc))
            raise
        except CassetteAirlockError as exc:
            self.airlock_errors.append(str(exc))
            raise

    def _call_base(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        if self._base_router is None:
            msg = f"No live router available to handle {method_name}()"
            raise RuntimeError(msg)
        method = getattr(self._base_router, method_name, None)
        if method is None:
            msg = f"Live router does not implement {method_name}()"
            raise AttributeError(msg)
        return method(*args, **kwargs)

    def gate_s1(
        self,
        step: Any = None,
        context: dict[str, Any] | None = None,
        step_outputs: dict[str, Any] | None = None,
    ) -> Any:
        step_id = str(getattr(step, "id", "s1"))
        req = {
            "method": "gate_s1",
            "step": _step_to_dict(step),
            "context": _strip_volatile_context(context),
            "step_outputs": dict(step_outputs) if isinstance(step_outputs, dict) else {},
        }
        return self._dispatch(
            kind="jev_s1",
            target=f"gate_s1:{step_id}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "gate_s1", step=step, context=context, step_outputs=step_outputs
            ),
        )

    def reason_s2(
        self,
        step: Any = None,
        context: dict[str, Any] | None = None,
        step_outputs: dict[str, Any] | None = None,
    ) -> Any:
        step_id = str(getattr(step, "id", "s2"))
        req = {
            "method": "reason_s2",
            "step": _step_to_dict(step),
            "context": _strip_volatile_context(context),
            "step_outputs": dict(step_outputs) if isinstance(step_outputs, dict) else {},
        }
        return self._dispatch(
            kind="openrouter",
            target=f"reason_s2:{step_id}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "reason_s2", step=step, context=context, step_outputs=step_outputs
            ),
        )

    def invoke_s1(
        self,
        primitive: Any,
        prompt: Any,
        options: dict[str, Any] | None = None,
        **extra: Any,
    ) -> Any:
        req = {
            "method": "invoke_s1",
            "primitive": primitive,
            "prompt": prompt,
            "options": options,
            "extra": extra,
        }
        return self._dispatch(
            kind="jev_s1",
            target=f"invoke_s1:{primitive}",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "invoke_s1", primitive, prompt, options=options, **extra
            ),
        )

    def invoke_s2(
        self,
        messages: Any,
        need: str = "reasoning",
        **extra: Any,
    ) -> Any:
        req = {
            "method": "invoke_s2",
            "messages": messages,
            "need": need,
            "extra": extra,
        }
        return self._dispatch(
            kind="openrouter",
            target=f"invoke_s2:{need}",
            request_payload=req,
            live_fn=lambda: self._call_base("invoke_s2", messages, need=need, **extra),
        )

    def invoke_http(
        self,
        *,
        url: str = "",
        route: str = "",
        payload: Any = None,
        prompt: str = "",
        **extra: Any,
    ) -> Any:
        target = route or url or "http"
        req = {
            "method": "invoke_http",
            "url": url,
            "route": route,
            "payload": payload,
            "prompt": prompt,
            "extra": extra,
        }
        return self._dispatch(
            kind="http",
            target=target,
            request_payload=req,
            live_fn=lambda: self._call_base(
                "invoke_http",
                url=url,
                route=route,
                payload=payload,
                prompt=prompt,
                **extra,
            ),
        )

    def reason(
        self,
        context: dict[str, Any] | None = None,
        s0_out: Any = None,
        s1_out: Any = None,
    ) -> Any:
        req = {
            "method": "reason",
            "context": _strip_volatile_context(context),
            "s0_out": s0_out,
            "s1_out": s1_out,
        }
        return self._dispatch(
            kind="openrouter",
            target="reason",
            request_payload=req,
            live_fn=lambda: self._call_base(
                "reason", context=context, s0_out=s0_out, s1_out=s1_out
            ),
        )


def _run_dry_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.bridge.cli import _emit
    from smartscript_depot.core.dag import topological_sort_steps
    from smartscript_depot.core.effects import join_effects, order_effects
    from smartscript_depot.explain import format_dry_run_plan, infer_effects

    manifest = registry.load_manifest(args.target, resolve_inheritance=True)
    sorted_steps = topological_sort_steps(manifest.steps)
    steps_info: list[dict[str, Any]] = []
    collected_effects: list[tuple[str, ...]] = []
    for step in sorted_steps:
        step_dict = step.to_dict()
        effects = infer_effects(step_dict)
        collected_effects.append(effects)
        steps_info.append(
            {
                "id": step.id,
                "kind": step.kind,
                "ref": step.ref,
                "depends_on": list(step.depends_on),
                "effects": list(effects),
            }
        )
    aggregate_effects = list(order_effects(join_effects(*collected_effects)))
    manifest_dict = manifest.to_dict()
    script_id = manifest.id or manifest.name or "unnamed"
    uri = str(manifest_dict.get("uri") or f"depot://{script_id}")
    has_expr = manifest.expr is not None
    payload: dict[str, Any] = {
        "status": "ok",
        "dry_run": True,
        "steps_executed": 0,
        "script_id": script_id,
        "uri": uri,
        "uses": list(manifest.uses),
        "has_expr": has_expr,
        "steps": steps_info,
        "plan": {
            "steps": steps_info,
            "uses": list(manifest.uses),
            "has_expr": has_expr,
            "aggregate_effects": aggregate_effects,
        },
        "aggregate_effects": aggregate_effects,
    }
    if args.json:
        _emit(payload, as_json=True)
    else:
        print(format_dry_run_plan(manifest_dict, steps_info))
    return 0


def _report_cassette_errors(
    adapter: _CassetteRouterAdapter,
    cassette_path: str,
) -> bool:
    if adapter.misses:
        print(
            f"Error: Cassette replay miss ({cassette_path}): {adapter.misses[0]}",
            file=sys.stderr,
        )
        return True
    if adapter.airlock_errors:
        print(
            f"Error: Cassette airlock violation ({cassette_path}): {adapter.airlock_errors[0]}",
            file=sys.stderr,
        )
        return True
    return False


def _validate_envelope_signature_b64(signature_b64: str) -> None:
    import base64
    import binascii

    from smartscript_depot.core.registry import PackTrustError

    sig_str = signature_b64.strip()
    if not sig_str:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 is missing required 'signature_b64'"
        raise PackTrustError(msg)
    try:
        decoded = base64.b64decode(sig_str, validate=True)
    except (binascii.Error, ValueError) as exc:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 contains malformed base64 in 'signature_b64'"
        raise PackTrustError(msg) from exc
    if not decoded:
        msg = "PQC_ENVELOPE_INVALID: PackEnvelopeV2 'signature_b64' decoded to empty bytes"
        raise PackTrustError(msg)


def _bind_explicit_envelope(
    registry: PackRegistry,
    target_path: Path,
    envelope_path: str,
) -> None:
    from smartscript_depot.core.registry import PackTrustError
    from smartscript_depot.verification.pqc_envelope import PackEnvelopeV2

    env_file = Path(envelope_path)
    try:
        env_data = json.loads(env_file.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"PQC_ENVELOPE_INVALID: failed to read envelope {env_file.name!r}: {exc}"
        raise PackTrustError(msg) from exc
    if not isinstance(env_data, dict):
        msg = f"PQC_ENVELOPE_INVALID: envelope {env_file.name!r} must be a JSON object"
        raise PackTrustError(msg)

    envelope = PackEnvelopeV2.from_dict(env_data)
    _facade_attr("_validate_envelope_signature_b64", _validate_envelope_signature_b64)(
        envelope.signature_b64
    )

    resolved_target = target_path.resolve()
    orig_loader = registry._load_envelope_for_pack

    def _explicit_loader(path: Path, raw_bytes: bytes) -> tuple[dict[str, Any], bytes | dict[str, Any]]:
        if path.resolve() == resolved_target:
            return env_data, raw_bytes
        return orig_loader(path, raw_bytes)

    registry._load_envelope_for_pack = _explicit_loader  # type: ignore[method-assign]


def _prepare_run_registry(
    args: argparse.Namespace,
    registry: PackRegistry,
) -> tuple[PackRegistry, bool]:
    pqc_strict = bool(getattr(args, "pqc_strict", False))
    envelope_path = getattr(args, "envelope", None)
    public_key_path = getattr(args, "public_key", None)
    trust_store_dir = getattr(args, "trust_store_dir", None)
    if not pqc_strict:
        return registry, False

    from smartscript_depot.core.registry import PackRegistry

    strict_registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=True,
        trust_store_dir=trust_store_dir,
    )
    for ns, roots in getattr(registry, "_roots", {}).items():
        for root_dir in roots:
            strict_registry.register_root(ns, root_dir)

    if public_key_path is not None:
        from smartscript_depot.verification.pqc_key_rotation import load_public_key

        pk_bytes, key_id, _alg = load_public_key(public_key_path)
        strict_registry.register_trusted_key(key_id, pk_bytes)

    if envelope_path is not None:
        strict_registry._airlock_uri_input(args.target)
        resolved = strict_registry.resolve_uri(args.target)
        strict_registry._airlock_resolved_path(args.target, resolved)
        _facade_attr("_bind_explicit_envelope", _bind_explicit_envelope)(
            strict_registry, resolved, envelope_path
        )

    strict_registry.verify_pack_path(args.target)
    return strict_registry, True


def _execute_with_optional_cassette(
    args: argparse.Namespace,
    registry: PackRegistry,
    ctx: dict[str, Any],
) -> tuple[dict[str, Any] | None, int | None]:
    from smartscript_depot.core.registry import PackTrustError
    from smartscript_depot.testing.cassette import (
        CassetteAirlockError,
        CassetteHarness,
        CassetteMissError,
    )

    prepare_registry = _facade_attr("_prepare_run_registry", _prepare_run_registry)
    try:
        run_registry, pqc_strict = prepare_registry(args, registry)
    except PackTrustError as exc:
        print(f"Error: PQC trust verification failed ({exc})", file=sys.stderr)
        return None, 1

    router_factory = _facade_attr("_try_default_router", _try_default_router)
    cli_mod = sys.modules.get("smartscript_depot.bridge.cli")
    if cli_mod is not None and "DagExecutor" in cli_mod.__dict__:
        executor_cls: Any = cli_mod.__dict__["DagExecutor"]
    else:
        from smartscript_depot.core.executor import DagExecutor

        executor_cls = DagExecutor

    adapter_cls = _facade_attr("_CassetteRouterAdapter", _CassetteRouterAdapter)
    report_errors = _facade_attr("_report_cassette_errors", _report_cassette_errors)

    adapter: Any = None
    if args.cassette:
        is_offline = bool(getattr(args, "offline", False))
        harness = CassetteHarness(
            args.cassette,
            mode=args.cassette_mode,
            miss_policy="strict",
        )
        if args.cassette_mode == "replay":
            base_router = None
            adapter = adapter_cls(
                harness,
                base_router=base_router,
                cassette_path=str(args.cassette),
            )
            executor = executor_cls(
                registry=run_registry,
                router=adapter,
                offline=True,
                pqc_strict=pqc_strict,
            )
        else:
            base_router = None if is_offline else router_factory()
            adapter = adapter_cls(
                harness,
                base_router=base_router,
                cassette_path=str(args.cassette),
            )
            executor = executor_cls(
                registry=run_registry,
                router=adapter,
                offline=is_offline,
                pqc_strict=pqc_strict,
            )
    elif getattr(args, "offline", False):
        executor = executor_cls(registry=run_registry, offline=True, pqc_strict=pqc_strict)
    else:
        default_router = router_factory()
        executor = executor_cls(
            registry=run_registry,
            router=default_router,
            offline=False,
            pqc_strict=pqc_strict,
        )

    try:
        receipt = executor.execute(args.target, context=ctx)
    except PackTrustError as exc:
        print(f"Error: PQC trust verification failed ({exc})", file=sys.stderr)
        return None, 1
    except CassetteMissError as exc:
        print(
            f"Error: Cassette replay miss ({args.cassette}): {exc}",
            file=sys.stderr,
        )
        return None, 1
    except CassetteAirlockError as exc:
        print(
            f"Error: Cassette airlock violation ({args.cassette}): {exc}",
            file=sys.stderr,
        )
        return None, 1

    if adapter is not None and report_errors(adapter, str(args.cassette)):
        return None, 1

    payload = receipt.to_dict() if hasattr(receipt, "to_dict") else receipt
    return payload, None


__all__ = [
    "_CassetteRouterAdapter",
    "_bind_explicit_envelope",
    "_execute_with_optional_cassette",
    "_prepare_run_registry",
    "_report_cassette_errors",
    "_run_dry_run",
    "_step_to_dict",
    "_strip_volatile_context",
    "_try_default_router",
    "_validate_envelope_signature_b64",
]
