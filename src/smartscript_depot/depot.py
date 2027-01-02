"""Iconic progressive-disclosure facade for SmartScript-Depot."""

from __future__ import annotations

import copy
import logging
import types
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

_logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from smartscript_depot.core.dag import DagManifest
    from smartscript_depot.core.registry import PackRegistry
    from smartscript_depot.core.verdicts import SmartScriptRunReceipt
    from smartscript_depot.runtime_async import StreamEventV1
    from smartscript_depot.verification import StaticVerificationReport

__all__ = ["Depot"]


def _try_build_router() -> Any:
    """Lazily construct CapabilityRouter; fail open to None if unavailable."""
    try:
        from smartscript_depot.config.router import CapabilityRouter

        return CapabilityRouter()
    except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        _logger.debug(
            "Default CapabilityRouter unavailable: %s",
            type(exc).__name__,
        )
        return None


def _extract_manifest_id(target: Any) -> str:
    """Resolve a human-readable script identifier for receipts."""
    if isinstance(target, str):
        return target
    if isinstance(target, Path):
        return target.stem or str(target)
    if isinstance(target, Mapping):
        for key in ("id", "uri", "name"):
            val = target.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return "anonymous"
    for attr in ("id", "name", "op"):
        val = getattr(target, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return type(target).__name__


class Depot:
    """Progressive-disclosure facade unifying SmartScript-Depot core capabilities."""

    def __init__(
        self,
        *,
        registry: PackRegistry | None = None,
        router: Any | None = None,
        verify: bool = False,
        native_s0: str = "auto",
        discover_plugins: bool = True,
    ) -> None:
        self._registry = registry
        self._discover_plugins = bool(discover_plugins)
        self._router = router
        self._router_initialized = router is not None
        self._verify_default = bool(verify)
        self._native_s0 = native_s0

    @property
    def registry(self) -> PackRegistry:
        """Return the shared PackRegistry, constructing it lazily on first access."""
        if self._registry is None:
            from smartscript_depot.core.registry import PackRegistry

            self._registry = PackRegistry(discover_plugins=self._discover_plugins)
        return self._registry

    @property
    def router(self) -> Any:
        """Return the CapabilityRouter (lazily constructed, failing open to None)."""
        if not self._router_initialized:
            self._router = _try_build_router()
            self._router_initialized = True
        return self._router

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Release any resources held by this Depot instance."""

    # ------------------------------------------------------------------
    # Internal resolution helpers
    # ------------------------------------------------------------------

    def _resolve_manifest(self, target: Any) -> DagManifest:
        from smartscript_depot.core.dag import DagManifest

        if isinstance(target, DagManifest):
            return target
        if isinstance(target, Mapping):
            return DagManifest.from_dict(dict(target))
        if isinstance(target, Path):
            return self.registry.load_manifest(str(target), resolve_inheritance=True)
        if isinstance(target, str):
            return self.registry.load_manifest(target, resolve_inheritance=True)
        msg = f"Cannot resolve manifest from {type(target).__name__}"
        raise TypeError(msg)

    def _is_comb(self, target: Any) -> bool:
        from smartscript_depot.core.algebra import Comb

        return isinstance(target, Comb)

    def _make_violation_receipt(
        self,
        script_id: str,
        report: StaticVerificationReport,
    ) -> SmartScriptRunReceipt:
        from smartscript_depot.core.verdicts import (
            AlignmentVerdict,
            ConstitutionalVerdictV1,
            SmartScriptRunReceipt,
        )

        verdict = ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="halt",
            provenance="static_verification_failed",
        )
        receipt = SmartScriptRunReceipt(
            script_id=script_id,
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            status="halted",
            provenance="static_verification_failed",
            verdict=verdict,
            step_receipts=[],
            outputs={"verification": report.to_dict()},
        )
        receipt.sign()
        return receipt

    def _run_comb(self, comb: Any, context: dict[str, Any] | None) -> SmartScriptRunReceipt:
        from smartscript_depot.core.algebra import ExecContext
        from smartscript_depot.core.verdicts import (
            ALIGNMENT_VERDICTS,
            AlignmentVerdict,
            ConstitutionalVerdictV1,
            SmartScriptRunReceipt,
        )

        payload = dict(context or {})
        exec_ctx = ExecContext(router=self.router)
        res = comb(payload, exec_ctx)
        raw_verdict = str(getattr(res, "verdict", AlignmentVerdict.ALIGNED.value))
        verdict_val = (
            raw_verdict
            if raw_verdict in ALIGNMENT_VERDICTS
            else AlignmentVerdict.ALIGNED.value
        )
        g8_action = "halt" if verdict_val == AlignmentVerdict.VIOLATION.value else "proceed"
        verdict = ConstitutionalVerdictV1(
            verdict=verdict_val,
            g8_action=g8_action,
            provenance=str(getattr(res, "provenance", "s0_deterministic")),
        )
        step_id = str(getattr(comb, "op", "comb"))
        receipt = SmartScriptRunReceipt(
            script_id=step_id,
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            status="ok" if getattr(res, "ok", True) else "error",
            provenance=str(getattr(res, "provenance", "s0_deterministic")),
            verdict=verdict,
            step_receipts=[
                {
                    "step_id": step_id,
                    "status": "ok" if getattr(res, "ok", True) else "error",
                    "verdict": verdict_val,
                    "latency_ms": float(getattr(res, "latency_ms", 0.0)),
                    "cost_usd": float(getattr(res, "cost_usd", 0.0)),
                    "error": getattr(res, "error", None),
                }
            ],
            outputs={"result": getattr(res, "value", None)},
        )
        receipt.sign()
        return receipt

    # ------------------------------------------------------------------
    # Progressive-Disclosure Methods
    # ------------------------------------------------------------------

    def do(
        self,
        intent: str,
        *,
        context: dict[str, Any] | None = None,
        read_only_leaf: bool = False,
    ) -> dict[str, Any]:
        """Route a natural-language or pack intent through DoRouter."""
        from smartscript_depot.meta.do_router import DoRouter

        do_router = DoRouter(registry=self.registry)
        return do_router.dispatch(
            intent,
            context=context,
            read_only_leaf=read_only_leaf,
        )

    def run(
        self,
        target: Any,
        context: dict[str, Any] | None = None,
        *,
        verify: bool | None = None,
    ) -> SmartScriptRunReceipt:
        """Execute a URI, path, DagManifest, mapping, or Comb with optional static verify."""
        effective_verify = self._verify_default if verify is None else bool(verify)

        if effective_verify:
            report = self.verify(target)
            if not report.ok:
                return self._make_violation_receipt(_extract_manifest_id(target), report)

        if self._is_comb(target):
            return self._run_comb(target, context)

        from smartscript_depot.core.executor import DagExecutor

        manifest = self._resolve_manifest(target)
        executor = DagExecutor(registry=self.registry, router=self.router)
        return executor.execute(manifest, context=context)

    async def stream(
        self,
        target: Any,
        payload: Any = None,
        *,
        context: Any | None = None,
        governor: Any | None = None,
    ) -> AsyncIterator[StreamEventV1]:
        """Stream StreamEventV1 events from an AsyncComb, sync Comb, or manifest target."""
        from smartscript_depot.core.algebra import Comb, ExecContext, compile_expr
        from smartscript_depot.runtime_async import (
            AdaptiveBackpressureGovernor,
            AsyncComb,
            AsyncExecContext,
            lift_sync_comb,
        )

        if isinstance(target, AsyncComb):
            async_comb: AsyncComb[Any, Any] = target
        elif isinstance(target, Comb):
            async_comb = lift_sync_comb(target)
        else:
            manifest = self._resolve_manifest(target)
            if isinstance(manifest.expr, Mapping):
                sync_comb = compile_expr(manifest.expr)
                async_comb = lift_sync_comb(sync_comb)
            else:
                def _run_manifest(inp: Any) -> Any:
                    ctx_dict = inp if isinstance(inp, dict) else {"payload": inp}
                    return self.run(manifest, context=ctx_dict).to_dict()

                async_comb = AsyncComb(
                    _run_manifest,
                    op=manifest.id or manifest.name or "manifest",
                    node_id=manifest.id or manifest.name or "manifest",
                )

        if isinstance(context, AsyncExecContext):
            async_ctx = context
        else:
            exec_ctx = (
                context
                if isinstance(context, ExecContext)
                else ExecContext(router=self.router)
            )
            effective_governor = (
                governor if governor is not None else AdaptiveBackpressureGovernor()
            )
            async_ctx = AsyncExecContext(exec_ctx=exec_ctx, governor=effective_governor)

        async for event in async_comb.astream(payload, async_ctx):
            yield event

    def verify(
        self,
        target: Any,
        *,
        allowed_effects: Sequence[str] | None = None,
        max_cost_usd: float | None = None,
        max_depth: int = 32,
        max_s2_calls: int | None = None,
        initial_taint: Sequence[str] | None = None,
        hmac_key: str | bytes | None = None,
        allow_insecure_default_key: bool = True,
    ) -> StaticVerificationReport:
        """Run static effect, taint, and bounds verification on a target."""
        from smartscript_depot.verification import (
            TAINT_UNTRUSTED_EXTERNAL,
            VerificationPolicy,
            verify_manifest_static,
        )

        policy = VerificationPolicy(
            allowed_effects=tuple(allowed_effects) if allowed_effects is not None else None,
            initial_taint=(
                tuple(initial_taint)
                if initial_taint is not None
                else (TAINT_UNTRUSTED_EXTERNAL,)
            ),
            max_depth=max_depth,
            max_cost_usd=max_cost_usd,
            max_s2_calls=max_s2_calls,
            hmac_key=hmac_key,
            allow_insecure_default_key=allow_insecure_default_key,
        )

        if self._is_comb(target):
            expr_dict = getattr(target, "_expr_dict", None)
            manifest_obj: Any = {
                "id": getattr(target, "op", "comb"),
                "expr": copy.deepcopy(dict(expr_dict))
                if isinstance(expr_dict, Mapping)
                else {"op": "invoke", "ref": getattr(target, "op", "comb")},
            }
        elif isinstance(target, str) and target.startswith("depot://"):
            manifest_obj = self.registry.load_manifest(target, resolve_inheritance=True)
        else:
            manifest_obj = target

        def _loader(uri: str) -> Any:
            return self.registry.load_manifest(uri, resolve_inheritance=True)

        return verify_manifest_static(
            manifest_obj,
            policy=policy,
            manifest_loader=_loader,
        )
