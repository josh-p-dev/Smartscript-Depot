from __future__ import annotations

import logging
import uuid
from typing import Any

from smartscript_depot.core._executor_cells import (
    RunState as _RunState,
)
from smartscript_depot.core._executor_cells import (
    assemble_signed_receipt,
    build_step_ref_resolver,
    call_s1_router,
    call_s2_router,
    execute_expr_manifest,
    execute_s0_node,
    execute_s1_node,
    execute_s2_node,
    finalize_verdict_and_status,
    propagate_sub_receipt_failure,
    run_s0_step,
    run_s1_step,
    run_s2_step,
)
from smartscript_depot.core._executor_cells import (
    g8_action_for_verdict as _g8_action_for_verdict,  # noqa: F401
)
from smartscript_depot.core._executor_cells import (
    needs_work_verdict as _needs_work_verdict,  # noqa: F401
)
from smartscript_depot.core._executor_cells import (
    s1_unavailable as _s1_unavailable,  # noqa: F401
)
from smartscript_depot.core._executor_cells import (
    s2_unavailable as _s2_unavailable,  # noqa: F401
)
from smartscript_depot.core._executor_cells import (
    step_receipt_status as _step_receipt_status,  # noqa: F401
)
from smartscript_depot.core._executor_cells import (
    verdict_name as _verdict_name,  # noqa: F401
)
from smartscript_depot.core.algebra import compile_expr
from smartscript_depot.core.dag import (
    DagManifest,
    DagNode,
    NestedUseCycleError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import PackRegistry, PackTrustError
from smartscript_depot.core.verdicts import SmartScriptRunReceipt

_logger = logging.getLogger(__name__)

_DEFAULT_ROUTER_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    ImportError,
)


def __getattr__(name: str) -> Any:
    """Lazily expose BloodS0Accelerator for callers and test monkeypatching."""
    if name == "BloodS0Accelerator":
        from smartscript_depot.native.blood_bridge import BloodS0Accelerator

        globals()["BloodS0Accelerator"] = BloodS0Accelerator
        return BloodS0Accelerator
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _default_blood_accelerator() -> Any:
    accel_cls = globals().get("BloodS0Accelerator")
    if accel_cls is None:
        from smartscript_depot.native.blood_bridge import BloodS0Accelerator

        accel_cls = BloodS0Accelerator
    return accel_cls()


def _try_create_default_router() -> Any:
    """Lazily construct CapabilityRouter when available, else return None."""
    try:
        from smartscript_depot.config.router import (
            CapabilityRouter,  # type: ignore[import-not-found]
        )
    except ImportError as exc:
        _logger.warning(
            "default_router_unavailable stage=import error_type=%s detail=%s",
            type(exc).__name__,
            exc,
            extra={
                "event": "default_router_unavailable",
                "stage": "import",
                "error_type": type(exc).__name__,
            },
        )
        return None
    try:
        return CapabilityRouter()
    except _DEFAULT_ROUTER_ERRORS as exc:
        _logger.warning(
            "default_router_unavailable stage=init error_type=%s detail=%s",
            type(exc).__name__,
            exc,
            extra={
                "event": "default_router_unavailable",
                "stage": "init",
                "error_type": type(exc).__name__,
            },
        )
        return None


class DagExecutor:
    """Executes composable SmartScript DAG manifests in topological 3-gear order."""

    def __init__(
        self,
        registry: PackRegistry | None = None,
        router: Any = None,
        blood_accelerator: Any = None,
        *,
        offline: bool = False,
        pqc_strict: bool = False,
    ) -> None:
        self.registry = registry if registry is not None else PackRegistry(pqc_strict=pqc_strict)
        self.router = router
        self._blood_accelerator: Any = blood_accelerator
        self.offline = bool(offline)
        self.pqc_strict = bool(pqc_strict)

    @property
    def blood_accelerator(self) -> Any:
        if self._blood_accelerator is None:
            self._blood_accelerator = _default_blood_accelerator()
        return self._blood_accelerator

    @blood_accelerator.setter
    def blood_accelerator(self, value: Any) -> None:
        self._blood_accelerator = value

    def _resolve_manifest(
        self,
        uri_or_path_or_manifest: str | DagManifest,
        *,
        pqc_strict: bool | None = None,
    ) -> DagManifest:
        strict = (
            (self.pqc_strict or bool(getattr(self.registry, "pqc_strict", False)))
            if pqc_strict is None
            else bool(pqc_strict)
        )
        if isinstance(uri_or_path_or_manifest, DagManifest):
            if strict:
                msg = "PQC_UNSIGNED_PACK: inline DagManifest cannot be verified under pqc_strict=True"
                raise PackTrustError(msg)
            return uri_or_path_or_manifest
        return self.registry.load_manifest(
            uri_or_path_or_manifest,
            resolve_inheritance=True,
            pqc_strict=strict,
        )

    def _run_s0(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        return run_s0_step(step, context, step_outputs, self.blood_accelerator)

    def _run_s1(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
        *,
        is_offline: bool = False,
    ) -> dict[str, Any]:
        return run_s1_step(
            step,
            context,
            step_outputs,
            active_router,
            is_offline=is_offline,
            call_router_fn=self._call_s1_router,
        )

    def _call_s1_router(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> tuple[Any, bool, str | None]:
        return call_s1_router(step, context, step_outputs, active_router)

    def _run_s2(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
        *,
        is_offline: bool = False,
    ) -> dict[str, Any]:
        return run_s2_step(
            step,
            context,
            step_outputs,
            active_router,
            is_offline=is_offline,
            call_router_fn=self._call_s2_router,
        )

    def _call_s2_router(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> tuple[Any, str | None]:
        return call_s2_router(step, context, step_outputs, active_router)

    def _build_step_ref_resolver(
        self,
        manifest: DagManifest,
        state: _RunState,
    ) -> Any:
        return build_step_ref_resolver(
            registry=self.registry,
            blood_accelerator=self.blood_accelerator,
            manifest=manifest,
            state=state,
            execute_fn=self.execute,
        )

    def _execute_expr(
        self,
        manifest: DagManifest,
        state: _RunState,
    ) -> SmartScriptRunReceipt:
        return execute_expr_manifest(
            manifest,
            state,
            registry=self.registry,
            compile_expr_fn=compile_expr,
            build_resolver_fn=self._build_step_ref_resolver,
        )

    def _propagate_sub_receipt_failure(
        self,
        sub_receipt: SmartScriptRunReceipt,
        state: _RunState,
        *,
        on_error: str | None = None,
    ) -> None:
        propagate_sub_receipt_failure(sub_receipt, state, on_error=on_error)

    def _execute_s0_step(self, step: DagNode, state: _RunState) -> None:
        execute_s0_node(step, state, self._run_s0)

    def _execute_s1_step(self, step: DagNode, state: _RunState) -> None:
        execute_s1_node(step, state, self._run_s1)

    def _execute_s2_step(self, step: DagNode, state: _RunState) -> None:
        execute_s2_node(step, state, self._run_s2)

    def _execute_call_step(self, step: DagNode, state: _RunState) -> None:
        if not step.ref:
            msg = f"Step {step.id!r} with kind='call' requires 'ref'"
            raise ValueError(msg)
        if step.ref in state.next_seen:
            cycle = " -> ".join((*state.next_seen, step.ref))
            msg = f"Nested call cycle detected: {cycle}"
            raise NestedUseCycleError(msg)
        sub_ctx = dict(state.ctx)
        sub_ctx.update(step.params)
        sub_receipt = self.execute(
            step.ref,
            context=sub_ctx,
            router=state.explicit_router,
            _seen=state.next_seen,
            offline=state.offline,
        )
        state.last_provenance = sub_receipt.provenance
        self._propagate_sub_receipt_failure(sub_receipt, state, on_error=step.on_error)
        state.step_receipts.append(
            {
                "step": step.id,
                "kind": step.kind,
                "ref": step.ref,
                "status": sub_receipt.status,
                "sub_receipt": sub_receipt.to_dict(),
            }
        )
        state.outputs[step.id] = sub_receipt.outputs

    def _execute_step(self, step: DagNode, state: _RunState) -> None:
        kind = step.kind.lower()
        if kind in {"det", "s0"}:
            self._execute_s0_step(step, state)
        elif kind in {"jev_s1", "s1"}:
            self._execute_s1_step(step, state)
        elif kind in {"embedded_s2", "agentic_explore", "escalate_s2", "s2"}:
            self._execute_s2_step(step, state)
        elif kind == "call":
            self._execute_call_step(step, state)
        else:
            self._execute_s0_step(step, state)

    def _finalize_verdict_and_status(self, state: _RunState) -> str:
        return finalize_verdict_and_status(state)

    def execute(
        self,
        uri_or_path_or_manifest: str | DagManifest,
        context: dict[str, Any] | None = None,
        router: Any = None,
        _seen: tuple[str, ...] | None = None,
        *,
        offline: bool | None = None,
    ) -> SmartScriptRunReceipt:
        """Execute a manifest or pack URI and return a signed SmartScriptRunReceipt."""
        manifest = self._resolve_manifest(uri_or_path_or_manifest)
        script_id = manifest.id or manifest.name or "unnamed"
        seen = _seen if _seen is not None else ()
        if script_id in seen:
            cycle = " -> ".join((*seen, script_id))
            msg = f"Nested execution cycle detected: {cycle}"
            raise NestedUseCycleError(msg)

        is_offline = self.offline if offline is None else bool(offline)
        explicit_router = router if router is not None else self.router
        if is_offline:
            active_router = explicit_router
        else:
            active_router = (
                explicit_router if explicit_router is not None else _try_create_default_router()
            )
        ctx: dict[str, Any] = dict(context) if context is not None else {}
        state = _RunState(
            script_id=script_id,
            run_id=str(ctx.get("run_id") or uuid.uuid4().hex),
            ctx=ctx,
            active_router=active_router,
            explicit_router=explicit_router,
            has_explicit_router=explicit_router is not None,
            next_seen=(*seen, script_id),
            offline=is_offline,
        )

        # Execute manifest-level nested `uses` first
        for use_ref in manifest.uses:
            if use_ref in state.next_seen:
                cycle = " -> ".join((*state.next_seen, use_ref))
                msg = f"Nested use cycle detected: {cycle}"
                raise NestedUseCycleError(msg)
            sub_receipt = self.execute(
                use_ref,
                context=state.ctx,
                router=state.explicit_router,
                _seen=state.next_seen,
                offline=state.offline,
            )
            self._propagate_sub_receipt_failure(sub_receipt, state)
            state.step_receipts.append(
                {
                    "step": f"use:{use_ref}",
                    "kind": "use",
                    "ref": use_ref,
                    "status": sub_receipt.status,
                    "sub_receipt": sub_receipt.to_dict(),
                }
            )
            state.outputs[f"use:{use_ref}"] = sub_receipt.outputs
            state.last_provenance = sub_receipt.provenance

        # Execute v2.1 algebraic expression when present
        if manifest.expr is not None:
            return self._execute_expr(manifest, state)

        # Execute DAG steps in topological order
        for step in topological_sort_steps(manifest.steps):
            try:
                self._execute_step(step, state)
            except NestedUseCycleError:
                raise
            except Exception as exc:
                if step.on_error == "continue":
                    err_out = {"ok": False, "error": str(exc)}
                    state.outputs[step.id] = err_out
                    state.step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "error", "error": str(exc)}
                    )
                else:
                    raise

        status = self._finalize_verdict_and_status(state)
        return assemble_signed_receipt(
            state,
            status=status,
            provenance=state.last_provenance,
            verdict=state.final_verdict,
        )

    def execute_federated_crucible(
        self,
        manifest: DagManifest,
        **kwargs: Any,
    ) -> Any:
        """Run the federated execution crucible wired to this executor."""
        from smartscript_depot.benchmarks.federated_execution_crucible import (
            run_federated_execution_crucible,
        )

        return run_federated_execution_crucible(manifest, executor=self, **kwargs)
