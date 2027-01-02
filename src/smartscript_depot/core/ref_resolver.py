"""Layered step-reference resolver for SmartScript-Depot algebraic expressions."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core._ref_library_handlers import (
    BUILTIN_S0_PRIMITIVES,
    LIBRARY_S1_REFS,
    extract_suffix,
    extract_text,
    resolve_library_s0_handler,
    run_security_checks,
)
from smartscript_depot.core._ref_library_handlers import extract_jev_call_id as _extract_jev_call_id
from smartscript_depot.core._ref_library_handlers import extract_s1_options as _extract_s1_options
from smartscript_depot.core._ref_library_handlers import is_self_manifest_uri as _is_self_manifest_uri
from smartscript_depot.core._ref_library_handlers import is_unavailable_response as _is_unavailable_response
from smartscript_depot.core._ref_library_handlers import load_raw_manifest_json as _load_raw_manifest_json
from smartscript_depot.core._ref_library_handlers import manifest_has_step_kind as _manifest_has_step_kind
from smartscript_depot.core._ref_library_handlers import match_manifest_step as _match_manifest_step
from smartscript_depot.core._ref_library_handlers import pack_declares_gear as _pack_declares_gear
from smartscript_depot.core._ref_library_handlers import unavailable_msg as _unavailable_msg
from smartscript_depot.core._ref_library_handlers import unavailable_result as _unavailable_result
from smartscript_depot.core._ref_library_handlers import wrap_receipt_as_result as _wrap_receipt_as_result
from smartscript_depot.core._ref_workflow_pack_handlers import resolve_workflow_library_s0_handler
from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, compile_expr
from smartscript_depot.core.dag import DagManifest, DagNode, NestedUseCycleError
from smartscript_depot.core.dependency_resolver import (
    PackSpec,
    ResolutionResult,
    pack_spec_from_manifest,
    resolve_dependencies,
)
from smartscript_depot.core.registry import PackNotFoundError
from smartscript_depot.native.blood_bridge import BloodS0Accelerator
from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedPackNotFoundError,
    ResolvedPack,
    parse_depot_uri,
)

__all__ = ["BUILTIN_S0_PRIMITIVES", "StepRefResolver"]

_BLOOD_S0_ACTIONS: frozenset[str] = frozenset(
    {"json_codec", "hash_check", "hash", "extract", "echo"}
)
_S0_KINDS: frozenset[str] = frozenset({"det", "s0"})
_S1_KINDS: frozenset[str] = frozenset({"jev_s1", "s1"})
_S2_KINDS: frozenset[str] = frozenset({"embedded_s2", "agentic_explore", "escalate_s2", "s2"})
_S2_5_KINDS: frozenset[str] = frozenset({"harness_s2_5", "s2_5", "s2_5_harness"})
_S1_HINT_SUFFIXES: frozenset[str] = frozenset({"classify_failure", "triage_gate_s1"})


class StepRefResolver:
    """Layered resolver for step references in SmartScript algebraic expressions."""

    def __init__(
        self,
        *,
        registry: Any = None,
        router: Any = None,
        blood_accelerator: Any = None,
        manifest: Any = None,
        bindings: Mapping[str, Any] | None = None,
        execute_manifest_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        federated_resolver: Any = None,
    ) -> None:
        self.registry = registry
        self.router = router
        self.blood_accelerator = blood_accelerator
        self.manifest = manifest
        self.bindings: dict[str, Any] = dict(bindings) if bindings is not None else {}
        self.execute_manifest_fn = execute_manifest_fn
        self.federated_resolver = federated_resolver

    def resolve_federated_uri(
        self,
        uri: str,
        *,
        extra_constraints: Sequence[str] = (),
        allow_external_override: bool = False,
    ) -> ResolvedPack | None:
        """Resolve a federated ``depot://`` URI if a federated resolver is attached."""
        if self.federated_resolver is None:
            return None
        return self.federated_resolver.resolve(
            uri, extra_constraints=extra_constraints, allow_external_override=allow_external_override
        )

    def get(self, ref: str, default: Any = None) -> Any:
        """Resolve *ref* without execution context, returning *default* if unresolved."""
        resolved = self.resolve(ref)
        return default if resolved is None else resolved

    def resolve_dependencies(
        self,
        packs: Sequence[PackSpec | DagManifest],
        *,
        roots: Mapping[str, str] | Sequence[str] | None = None,
    ) -> ResolutionResult:
        """Resolve SemVer pack dependencies deterministically, failing closed on cycles/conflicts."""
        specs = [p if isinstance(p, PackSpec) else pack_spec_from_manifest(p) for p in packs]
        return resolve_dependencies(specs, roots=roots)

    def resolve(
        self,
        ref: str,
        *,
        ctx: ExecContext | None = None,
        stage: str | None = None,
        label: str | None = None,
        fallback_ref: str | None = None,
    ) -> Any | None:
        """Resolve *ref* strictly through bindings -> S0 -> library S0 -> pack gears -> depot:// -> None."""
        del label, fallback_ref
        if not isinstance(ref, str) or not ref:
            return None
        bound = self._resolve_bindings(ref, ctx)
        if bound is not None:
            return bound
        s0_fn = self._resolve_builtin_s0(ref)
        if s0_fn is not None:
            return s0_fn
        lib_fn = resolve_library_s0_handler(ref) or resolve_workflow_library_s0_handler(ref)
        if lib_fn is not None:
            return lib_fn
        pack_fn = self._resolve_pack_step_or_gear(ref, ctx=ctx, stage=stage)
        if pack_fn is not None:
            return pack_fn
        return self._resolve_depot_uri(ref, ctx=ctx) if ref.startswith("depot://") else None

    def index_bindings(self, entries: Mapping[str, Any]) -> int:
        """Index *entries* into ``self.bindings`` and return the count indexed."""
        self.bindings.update(entries)
        return len(entries)

    def resolve_batch(
        self,
        refs: Sequence[str],
        *,
        ctx: ExecContext | None = None,
    ) -> dict[str, Any | None]:
        """Resolve each reference in *refs* through :meth:`resolve` in order."""
        return {ref: self.resolve(ref, ctx=ctx) for ref in refs}

    def _resolve_bindings(self, ref: str, ctx: ExecContext | None) -> Any | None:
        if ctx is not None and isinstance(ctx.bindings, Mapping) and ref in ctx.bindings:
            return ctx.bindings[ref]
        return self.bindings.get(ref)

    def _get_blood_accelerator(self) -> Any:
        if self.blood_accelerator is None:
            self.blood_accelerator = BloodS0Accelerator()
        return self.blood_accelerator

    def _resolve_builtin_s0(self, ref: str) -> Callable[..., Any] | None:
        suffix = extract_suffix(ref)
        key = ref if ref in BUILTIN_S0_PRIMITIVES else (suffix if suffix in BUILTIN_S0_PRIMITIVES else "")
        if not key:
            return None
        if key in ("validate_contracts_s0", "check_defensive_invariants_s0"):
            return lambda inp, _ctx=None: run_security_checks(inp, ref, defensive_only=True)
        if key in ("airlock_check", "security_fence"):
            return lambda inp, _ctx=None: run_security_checks(inp, ref, defensive_only=False)
        if key in _BLOOD_S0_ACTIONS:
            return self._make_blood_s0_adapter(key)
        return BUILTIN_S0_PRIMITIVES[key]

    def _make_blood_s0_adapter(self, action: str) -> Callable[..., Any]:
        fallback_fn = BUILTIN_S0_PRIMITIVES[action]

        def _run(inp: Any, ctx: ExecContext | None = None) -> Any:
            payload = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
            try:
                res = self._get_blood_accelerator().run_s0(action, payload)
            except Exception:  # noqa: BLE001
                return fallback_fn(inp, ctx)
            if isinstance(res, Mapping) and res.get("ok") is True:
                out = dict(res)
                out.setdefault("provenance", "s0_deterministic")
                return out
            return fallback_fn(inp, ctx)

        return _run

    def _resolve_federated_if_needed(self, ref: str) -> Any | None:
        if self.federated_resolver is None:
            return None
        parsed = parse_depot_uri(ref)
        if not (parsed.is_federated or parsed.constraint is not None):
            return None
        try:
            resolved = self.federated_resolver.resolve(ref)
        except FederatedPackNotFoundError:
            return None
        return resolved.target if resolved.target is not None else resolved

    def _resolve_pack_step_or_gear(
        self,
        ref: str,
        *,
        ctx: ExecContext | None,
        stage: str | None,
    ) -> Callable[..., Any] | None:
        manifest = getattr(ctx, "manifest", None) or self.manifest
        if manifest is None:
            return self._make_s1_adapter(ref, None, {}) if ref in LIBRARY_S1_REFS else None

        suffix = extract_suffix(ref)
        step = _match_manifest_step(manifest, ref, suffix)
        if self.federated_resolver is not None:
            parsed = parse_depot_uri(ref)
            if parsed.is_federated or parsed.constraint is not None:
                return self._resolve_federated_if_needed(ref)

        active_registry = getattr(ctx, "registry", None) or self.registry
        raw_json = _load_raw_manifest_json(manifest, registry=active_registry)
        step_kind = str(getattr(step, "kind", "")).lower() if step is not None else ""
        stage_norm = (stage or "").upper()

        if step is not None and step_kind in _S0_KINDS:
            for candidate in (step.ref, step.params.get("action"), step.id):
                if isinstance(candidate, str) and candidate:
                    builtin = (
                        self._resolve_builtin_s0(candidate)
                        or resolve_library_s0_handler(candidate)
                        or resolve_workflow_library_s0_handler(candidate)
                    )
                    if builtin is not None:
                        return builtin
            return None
        if ref in LIBRARY_S1_REFS or self._is_s1_target(manifest, step_kind, stage_norm, suffix, raw_json):
            return self._make_s1_adapter(ref, step, raw_json)
        if self._is_s2_target(manifest, step_kind, stage_norm, raw_json):
            return self._make_s2_adapter(ref, step)
        if self._is_s2_5_target(manifest, step_kind, stage_norm, raw_json):
            return self._make_s2_5_adapter(ref, step)
        return None

    def _is_s1_target(self, manifest: Any, step_kind: str, stage_norm: str, suffix: str, raw_json: Mapping[str, Any]) -> bool:
        if step_kind in _S1_KINDS:
            return True
        has_s1 = _pack_declares_gear(raw_json, {"s1", "s1_gate", "jev_s1"}) or _manifest_has_step_kind(manifest, _S1_KINDS)
        return has_s1 and (stage_norm == "S1" or suffix.endswith("_s1") or suffix in _S1_HINT_SUFFIXES)

    def _is_s2_target(self, manifest: Any, step_kind: str, stage_norm: str, raw_json: Mapping[str, Any]) -> bool:
        if step_kind in _S2_KINDS:
            return True
        has_s2 = _pack_declares_gear(raw_json, {"s2", "s2_router", "embedded_s2", "escalate_s2"}) or _manifest_has_step_kind(manifest, _S2_KINDS)
        return stage_norm == "S2" and has_s2

    def _is_s2_5_target(self, manifest: Any, step_kind: str, stage_norm: str, raw_json: Mapping[str, Any]) -> bool:
        if step_kind in _S2_5_KINDS:
            return True
        has_s2_5 = _pack_declares_gear(raw_json, {"s2_5", "s2.5", "harness_s2_5", "s2_5_harness"}) or _manifest_has_step_kind(manifest, _S2_5_KINDS)
        return stage_norm in ("S2.5", "S2_5") and has_s2_5

    def _make_gear_adapter(
        self,
        *,
        status_key: str,
        missing_msg: str,
        unavail_msg: str,
        dispatch_fn: Callable[[Any, Any, ExecContext], tuple[Any, str | None]],
        format_fn: Callable[[Any], AlgebraicResult[Any]],
    ) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            active_router = getattr(ctx, "router", None) or self.router
            if active_router is None:
                return _unavailable_result(status_key, missing_msg)
            out, err = dispatch_fn(active_router, inp, ctx)
            if err is not None or _is_unavailable_response(out):
                return _unavailable_result(status_key, err or _unavailable_msg(out, unavail_msg), value=out)
            return format_fn(out)

        return _run

    def _make_s1_adapter(self, ref: str, step: DagNode | None, raw_json: Mapping[str, Any]) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        options = _extract_s1_options(step, raw_json)
        node = step if step is not None else DagNode(id=ref, kind="jev_s1", ref=ref)

        def _dispatch(router: Any, inp: Any, ctx: ExecContext) -> tuple[Any, str | None]:
            prompt = str(node.params.get("prompt") or extract_text(inp))
            try:
                if options is not None and hasattr(router, "invoke_s1"):
                    return router.invoke_s1("choice", prompt, options=options), None
                if hasattr(router, "gate_s1"):
                    return router.gate_s1(step=node, context=ctx.inputs, step_outputs=dict(inp) if isinstance(inp, Mapping) else {"input": inp}), None
                if hasattr(router, "invoke_s1"):
                    primitive = str(node.params.get("primitive") or node.params.get("action") or "choice")
                    return router.invoke_s1(primitive, prompt, options=options), None
            except Exception as exc:  # noqa: BLE001
                return None, f"{type(exc).__name__}: {exc}"
            return None, "Router does not implement invoke_s1 or gate_s1"

        return self._make_gear_adapter(
            status_key="s1_status",
            missing_msg="No intelligence router attached for S1 step",
            unavail_msg="S1 intelligence unavailable",
            dispatch_fn=_dispatch,
            format_fn=lambda out: self._format_s1_success(ref, out),
        )

    def _format_s1_success(self, ref: str, out: Mapping[str, Any]) -> AlgebraicResult[Any]:
        jev_call_id = _extract_jev_call_id(out)
        payload = {**out, "gear_used": "s1_gate", **({"jev_call_id": jev_call_id} if jev_call_id else {})}
        return AlgebraicResult(
            value=payload,
            ok=True,
            provenance="s1_jev_live" if jev_call_id else "s1_gate",  # type: ignore[arg-type]
            verdict=str(out.get("verdict") or "ALIGNED"),
            evidence_refs=(f"jev:{jev_call_id}",) if jev_call_id else (f"s1:{ref}",),
            cost_usd=float(out.get("cost_usd", 0.0) or 0.0),
            latency_ms=float(out.get("latency_ms", 0.0) or 0.0),
        )

    def _make_s2_adapter(self, ref: str, step: DagNode | None) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        node = step if step is not None else DagNode(id=ref, kind="embedded_s2", ref=ref)

        def _dispatch(router: Any, inp: Any, ctx: ExecContext) -> tuple[Any, str | None]:
            try:
                if hasattr(router, "reason_s2"):
                    return router.reason_s2(step=node, context=ctx.inputs, step_outputs=dict(inp) if isinstance(inp, Mapping) else {"input": inp}), None
                if hasattr(router, "invoke_s2"):
                    raw_msgs = node.params.get("messages")
                    msgs = raw_msgs if isinstance(raw_msgs, list) else [{"role": "user", "content": str(node.params.get("prompt") or extract_text(inp) or ref)}]
                    return router.invoke_s2(msgs, need=str(node.params.get("need") or "reasoning")), None
            except Exception as exc:  # noqa: BLE001
                return None, f"{type(exc).__name__}: {exc}"
            return None, "Router does not implement reason_s2 or invoke_s2"

        return self._make_gear_adapter(
            status_key="s2_status",
            missing_msg="No intelligence router attached for S2 step",
            unavail_msg="S2 intelligence unavailable",
            dispatch_fn=_dispatch,
            format_fn=lambda out: AlgebraicResult(
                value=dict(out),
                ok=True,
                provenance="s2_openrouter_live" if out.get("model") else "s2_router",  # type: ignore[arg-type]
                verdict=str(out.get("verdict") or "ALIGNED"),
                evidence_refs=(f"s2:{ref}",),
                cost_usd=float(out.get("cost_usd", 0.0) or 0.0),
                latency_ms=float(out.get("latency_ms", 0.0) or 0.0),
            ),
        )

    def _make_s2_5_adapter(self, ref: str, step: DagNode | None) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        node = step if step is not None else DagNode(id=ref, kind="harness_s2_5", ref=ref)

        def _dispatch(router: Any, inp: Any, ctx: ExecContext) -> tuple[Any, str | None]:
            payload = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
            try:
                if hasattr(router, "invoke_harness"):
                    return router.invoke_harness(step=node, payload=payload, ctx=ctx), None
                if hasattr(router, "invoke_process"):
                    return router.invoke_process(step=node, payload=payload, ctx=ctx), None
            except Exception as exc:  # noqa: BLE001
                return None, f"{type(exc).__name__}: {exc}"
            return None, "Router does not implement invoke_harness or invoke_process"

        return self._make_gear_adapter(
            status_key="s2_5_status",
            missing_msg="No intelligence router attached for S2.5 step",
            unavail_msg="S2.5 harness unavailable",
            dispatch_fn=_dispatch,
            format_fn=lambda out: AlgebraicResult(
                value=dict(out),
                ok=True,
                provenance="s2_5_harness_live",  # type: ignore[arg-type]
                verdict=str(out.get("verdict") or "ALIGNED"),
                evidence_refs=(f"s2_5:{ref}",),
                cost_usd=float(out.get("cost_usd", 0.0) or 0.0),
                latency_ms=float(out.get("latency_ms", 0.0) or 0.0),
            ),
        )

    def _resolve_depot_uri(self, ref: str, *, ctx: ExecContext | None) -> Any | None:
        if "#" in ref:
            base_uri, fragment = ref.split("#", 1)
            active_manifest = getattr(ctx, "manifest", None) or self.manifest
            if active_manifest is not None and _is_self_manifest_uri(base_uri, active_manifest):
                if not fragment:
                    return None
                return (
                    self._resolve_builtin_s0(fragment)
                    or resolve_library_s0_handler(fragment)
                    or resolve_workflow_library_s0_handler(fragment)
                    or self._resolve_pack_step_or_gear(fragment, ctx=ctx, stage=None)
                )

        fed = self._resolve_federated_if_needed(ref)
        if fed is not None:
            return fed
        active_registry = getattr(ctx, "registry", None) or self.registry
        if active_registry is None:
            return None
        if self.execute_manifest_fn is not None:
            return self._wrap_exec_fn(ref, self.execute_manifest_fn)
        try:
            sub_manifest = active_registry.load_manifest(ref, resolve_inheritance=True)
        except PackNotFoundError:
            return None
        if getattr(sub_manifest, "expr", None) is None:
            return None
        return self._wrap_sub_manifest(ref, sub_manifest, active_registry)

    def _wrap_exec_fn(self, ref: str, exec_fn: Callable[[str, dict[str, Any]], Any]) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        def _run_via_executor(inp: Any, call_ctx: ExecContext) -> AlgebraicResult[Any]:
            child_ctx = {**call_ctx.inputs, **(inp if isinstance(inp, Mapping) else {})}
            try:
                receipt = exec_fn(ref, child_ctx)
            except NestedUseCycleError as exc:
                return AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="VIOLATION",
                    error=f"Compose cycle detected: {exc}",
                    evidence_refs=(f"compose:cycle:{ref}",),
                )
            return _wrap_receipt_as_result(receipt, ref)

        return _run_via_executor

    def _wrap_sub_manifest(self, ref: str, sub_manifest: Any, active_registry: Any) -> Comb[Any, Any]:
        compiled = compile_expr(sub_manifest.expr)

        def _run_sub_manifest(inp: Any, call_ctx: ExecContext) -> AlgebraicResult[Any]:
            child_bindings = dict(getattr(sub_manifest, "params", {}) or {})
            if "_compose_stack" in call_ctx.bindings:
                child_bindings["_compose_stack"] = call_ctx.bindings["_compose_stack"]
            child_inputs = {**call_ctx.inputs, **(inp if isinstance(inp, Mapping) else {})}
            child_ctx = ExecContext(
                inputs=child_inputs,
                bindings=child_bindings,
                budget_remaining_usd=call_ctx.budget_remaining_usd,
                privacy=call_ctx.privacy,
                depth=call_ctx.depth + 1,
                max_depth=call_ctx.max_depth,
                router=getattr(call_ctx, "router", None) or self.router,
                registry=active_registry,
                store=call_ctx.store,
                merkle_state=call_ctx.merkle_state,
            )
            child_ctx.resolver = StepRefResolver(  # type: ignore[attr-defined]
                registry=active_registry,
                router=child_ctx.router,
                blood_accelerator=self.blood_accelerator,
                manifest=sub_manifest,
                bindings=self.bindings,
                execute_manifest_fn=self.execute_manifest_fn,
            )
            child_ctx.manifest = sub_manifest  # type: ignore[attr-defined]
            return compiled(inp, child_ctx)

        return Comb(_run_sub_manifest, op=f"depot:{ref}")
