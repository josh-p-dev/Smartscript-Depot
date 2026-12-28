from __future__ import annotations

import uuid
from typing import Any

from smartscript_depot.core.algebra import ExecContext, compile_expr
from smartscript_depot.core.dag import (
    DagManifest,
    DagNode,
    NestedUseCycleError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)
from smartscript_depot.native.blood_bridge import BloodS0Accelerator


def _try_create_default_router() -> Any:
    """Lazily construct CapabilityRouter when available, else return None."""
    try:
        from smartscript_depot.config.router import CapabilityRouter  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return CapabilityRouter()
    except Exception:  # noqa: BLE001
        return None


class DagExecutor:
    """Executes composable SmartScript DAG manifests in topological 3-gear order."""

    def __init__(
        self,
        registry: PackRegistry | None = None,
        router: Any = None,
        blood_accelerator: BloodS0Accelerator | None = None,
    ) -> None:
        self.registry = registry if registry is not None else PackRegistry()
        self.router = router
        self.blood_accelerator = (
            blood_accelerator if blood_accelerator is not None else BloodS0Accelerator()
        )

    def _resolve_manifest(
        self,
        uri_or_path_or_manifest: str | DagManifest,
    ) -> DagManifest:
        if isinstance(uri_or_path_or_manifest, DagManifest):
            return uri_or_path_or_manifest
        return self.registry.load_manifest(uri_or_path_or_manifest, resolve_inheritance=True)

    def _run_s0(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        action = str(step.params.get("action") or step.id)
        payload = {
            "step_id": step.id,
            "params": step.params,
            "context_keys": sorted(context.keys()),
            "deps": {dep: step_outputs.get(dep) for dep in step.depends_on},
        }
        return self.blood_accelerator.run_s0(action, payload)

    def _run_s1(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> dict[str, Any]:
        if active_router is not None and hasattr(active_router, "gate_s1"):
            out = active_router.gate_s1(step=step, context=context, step_outputs=step_outputs)
            if isinstance(out, dict):
                return out
        return {
            "ok": True,
            "verdict": AlignmentVerdict.ALIGNED.value,
            "escalate": False,
            "provenance": "s1_deterministic_fallback",
            "step_id": step.id,
        }

    def _run_s2(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> dict[str, Any]:
        if active_router is not None and hasattr(active_router, "reason_s2"):
            out = active_router.reason_s2(step=step, context=context, step_outputs=step_outputs)
            if isinstance(out, dict):
                return out
        return {
            "ok": True,
            "kind": step.kind,
            "step_id": step.id,
            "summary": f"Completed {step.kind} step '{step.id}'",
            "provenance": "s2_deterministic_fallback",
        }

    def execute(
        self,
        uri_or_path_or_manifest: str | DagManifest,
        context: dict[str, Any] | None = None,
        router: Any = None,
        _seen: tuple[str, ...] | None = None,
    ) -> SmartScriptRunReceipt:
        """Execute a manifest or pack URI and return a signed SmartScriptRunReceipt."""
        manifest = self._resolve_manifest(uri_or_path_or_manifest)
        script_id = manifest.id or manifest.name or "unnamed"
        seen = _seen if _seen is not None else ()
        if script_id in seen:
            cycle = " -> ".join((*seen, script_id))
            raise NestedUseCycleError(f"Nested execution cycle detected: {cycle}")
        next_seen = (*seen, script_id)

        active_router = router if router is not None else self.router
        if active_router is None:
            active_router = _try_create_default_router()

        ctx: dict[str, Any] = dict(context) if context is not None else {}
        run_id = str(ctx.get("run_id") or uuid.uuid4().hex)
        step_receipts: list[dict[str, Any]] = []
        outputs: dict[str, Any] = {}
        final_verdict: ConstitutionalVerdictV1 | None = None
        last_provenance = "s0_deterministic"

        # Execute manifest-level nested `uses` first
        for use_ref in manifest.uses:
            if use_ref in next_seen:
                cycle = " -> ".join((*next_seen, use_ref))
                raise NestedUseCycleError(f"Nested use cycle detected: {cycle}")
            sub_receipt = self.execute(use_ref, context=ctx, router=active_router, _seen=next_seen)
            step_receipts.append(
                {
                    "step": f"use:{use_ref}",
                    "kind": "use",
                    "ref": use_ref,
                    "status": sub_receipt.status,
                    "sub_receipt": sub_receipt.to_dict(),
                }
            )
            outputs[f"use:{use_ref}"] = sub_receipt.outputs
            last_provenance = sub_receipt.provenance

        # Execute v2.1 algebraic expression when present
        if manifest.expr is not None:
            comb = compile_expr(manifest.expr)
            exec_ctx = ExecContext(
                inputs=dict(ctx),
                bindings=dict(manifest.params),
                budget_remaining_usd=ctx.get("budget_remaining_usd"),
                router=active_router,
                registry=self.registry,
            )
            res = comb(ctx, exec_ctx)
            raw_verdict = (
                res.verdict if res.verdict in ALIGNMENT_VERDICTS else AlignmentVerdict.ALIGNED.value
            )
            if raw_verdict == AlignmentVerdict.VIOLATION.value:
                status = "violation"
                g8_action = "halt"
            elif raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
                status = "degraded"
                g8_action = "escalate"
            elif raw_verdict.startswith("ESCALATE"):
                status = "ok" if res.ok else "error"
                g8_action = "escalate"
            elif not res.ok:
                status = "error"
                g8_action = "proceed"
            else:
                status = "ok"
                g8_action = "proceed"

            final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action=g8_action,
                provenance=res.provenance,
                evidence_refs=list(res.evidence_refs),
            )
            step_receipts.append(
                {
                    "step": "expr",
                    "kind": "expr",
                    "op": manifest.expr.get("op"),
                    "status": status,
                    "ok": res.ok,
                    "verdict": raw_verdict,
                    "provenance": res.provenance,
                    "cost_usd": res.cost_usd,
                    "latency_ms": res.latency_ms,
                    "evidence_refs": list(res.evidence_refs),
                    "error": res.error,
                    "trace": list(exec_ctx.trace),
                }
            )
            outputs["value"] = res.value
            outputs["error"] = res.error
            receipt = SmartScriptRunReceipt(
                script_id=script_id,
                run_id=run_id,
                status=status,
                provenance=res.provenance,
                verdict=final_verdict,
                step_receipts=step_receipts,
                outputs=outputs,
            )
            receipt.sign()
            return receipt

        # Execute DAG steps in topological order
        ordered_steps = topological_sort_steps(manifest.steps)
        for step in ordered_steps:
            kind = step.kind.lower()
            try:
                if kind in {"det", "s0"}:
                    result = self._run_s0(step, ctx, outputs)
                    last_provenance = str(result.get("backend") or "s0_deterministic")
                    step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "ok", "output": result}
                    )
                elif kind in {"jev_s1", "s1"}:
                    result = self._run_s1(step, ctx, outputs, active_router)
                    last_provenance = str(result.get("provenance") or "s1_gate")
                    raw_verdict = result.get("verdict")
                    if isinstance(raw_verdict, ConstitutionalVerdictV1):
                        final_verdict = raw_verdict
                    elif isinstance(raw_verdict, str) and raw_verdict in ALIGNMENT_VERDICTS:
                        final_verdict = ConstitutionalVerdictV1(
                            verdict=raw_verdict,
                            g8_action=(
                                "halt"
                                if raw_verdict == AlignmentVerdict.VIOLATION.value
                                else ("escalate" if raw_verdict.startswith("ESCALATE") else "proceed")
                            ),
                            provenance=last_provenance,
                        )
                    step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "ok", "output": result}
                    )
                elif kind in {"embedded_s2", "agentic_explore", "escalate_s2", "s2"}:
                    result = self._run_s2(step, ctx, outputs, active_router)
                    last_provenance = str(result.get("provenance") or "s2_deterministic_fallback")
                    step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "ok", "output": result}
                    )
                elif kind == "call":
                    if not step.ref:
                        raise ValueError(f"Step {step.id!r} with kind='call' requires 'ref'")
                    if step.ref in next_seen:
                        cycle = " -> ".join((*next_seen, step.ref))
                        raise NestedUseCycleError(f"Nested call cycle detected: {cycle}")
                    sub_ctx = dict(ctx)
                    sub_ctx.update(step.params)
                    sub_receipt = self.execute(
                        step.ref,
                        context=sub_ctx,
                        router=active_router,
                        _seen=next_seen,
                    )
                    result = sub_receipt.outputs
                    last_provenance = sub_receipt.provenance
                    step_receipts.append(
                        {
                            "step": step.id,
                            "kind": step.kind,
                            "ref": step.ref,
                            "status": sub_receipt.status,
                            "sub_receipt": sub_receipt.to_dict(),
                        }
                    )
                else:
                    result = self._run_s0(step, ctx, outputs)
                    step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "ok", "output": result}
                    )
                outputs[step.id] = result
            except NestedUseCycleError:
                raise
            except Exception as exc:
                if step.on_error == "continue":
                    err_out = {"ok": False, "error": str(exc)}
                    outputs[step.id] = err_out
                    step_receipts.append(
                        {"step": step.id, "kind": step.kind, "status": "error", "error": str(exc)}
                    )
                else:
                    raise

        if final_verdict is None:
            final_verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.ALIGNED.value,
                g8_action="proceed",
                provenance=last_provenance,
            )

        status = "ok"
        if final_verdict.verdict == AlignmentVerdict.VIOLATION.value:
            status = "violation"
        elif final_verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            status = "degraded"

        receipt = SmartScriptRunReceipt(
            script_id=script_id,
            run_id=run_id,
            status=status,
            provenance=last_provenance,
            verdict=final_verdict,
            step_receipts=step_receipts,
            outputs=outputs,
        )
        receipt.sign()
        return receipt
