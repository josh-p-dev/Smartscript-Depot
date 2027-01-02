from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.algebra import ExecContext, compile_expr
from smartscript_depot.core.dag import (
    DagManifest,
    DagNode,
    NestedUseCycleError,
    topological_sort_steps,
)
from smartscript_depot.core.registry import PackRegistry, PackTrustError
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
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
        from smartscript_depot.config.router import CapabilityRouter  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        return CapabilityRouter()
    except Exception:  # noqa: BLE001
        return None


def _s1_unavailable(step_id: str, error: str) -> dict[str, Any]:
    return {
        "ok": False,
        "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
        "escalate": True,
        "provenance": "intelligence_unavailable",
        "error": error,
        "step_id": step_id,
    }


def _s2_unavailable(step: DagNode, error: str) -> dict[str, Any]:
    return {
        "ok": False,
        "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
        "kind": step.kind,
        "step_id": step.id,
        "provenance": "intelligence_unavailable",
        "error": error,
    }


def _step_receipt_status(result: dict[str, Any]) -> str:
    if result.get("verdict") == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        return "degraded"
    if result.get("ok") is False:
        return "error"
    return "ok"


def _g8_action_for_verdict(raw_verdict: str) -> str:
    if raw_verdict == AlignmentVerdict.VIOLATION.value:
        return "halt"
    if raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value or raw_verdict.startswith(
        "ESCALATE"
    ):
        return "escalate"
    return "proceed"


def _needs_work_verdict(
    provenance: str,
    evidence_refs: list[str] | None = None,
) -> ConstitutionalVerdictV1 | dict[str, Any]:
    refs = list(evidence_refs) if evidence_refs else []
    if "NEEDS_WORK" in ALIGNMENT_VERDICTS:
        return ConstitutionalVerdictV1(
            verdict="NEEDS_WORK",
            g8_action="escalate",
            provenance=provenance,
            evidence_refs=refs,
        )
    return {
        "verdict": "NEEDS_WORK",
        "g8_action": "escalate",
        "provenance": provenance,
        "evidence_refs": refs,
    }


def _verdict_name(verdict: ConstitutionalVerdictV1 | dict[str, Any] | None) -> str:
    if isinstance(verdict, ConstitutionalVerdictV1):
        return verdict.verdict
    if isinstance(verdict, dict):
        return str(verdict.get("verdict", ""))
    return ""


@dataclass
class _RunState:
    script_id: str
    run_id: str
    ctx: dict[str, Any]
    active_router: Any
    explicit_router: Any
    has_explicit_router: bool
    next_seen: tuple[str, ...]
    step_receipts: list[dict[str, Any]] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    final_verdict: ConstitutionalVerdictV1 | dict[str, Any] | None = None
    last_provenance: str = "s0_deterministic"
    has_error: bool = False
    offline: bool = False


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
        *,
        is_offline: bool = False,
    ) -> dict[str, Any]:
        if active_router is None:
            reason = "Offline mode enabled" if is_offline else "No intelligence router attached"
            return _s1_unavailable(step.id, reason)

        out, used_invoke, err = self._call_s1_router(step, context, step_outputs, active_router)
        if err is not None:
            return _s1_unavailable(step.id, err)
        if not isinstance(out, dict):
            return _s1_unavailable(step.id, f"Invalid S1 response type: {type(out).__name__}")
        if (
            out.get("ok") is False
            or str(out.get("status", "")).lower() == "intelligence_unavailable"
            or str(out.get("verdict", "")).upper()
            == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
        ):
            err_msg = str(out.get("error") or out.get("reason") or "S1 intelligence unavailable")
            return _s1_unavailable(step.id, err_msg)

        out = dict(out)
        jev_call_id = out.get("jev_call_id")
        if not jev_call_id and isinstance(out.get("raw"), dict):
            jev_call_id = out["raw"].get("jev_call_id")
        if jev_call_id:
            out["jev_call_id"] = jev_call_id
        if used_invoke:
            out.setdefault("ok", True)
            out.setdefault("verdict", AlignmentVerdict.ALIGNED.value)
            out.setdefault("escalate", False)
            out.setdefault("provenance", "s1_jev_live" if jev_call_id else "s1_invoke")
            out.setdefault("step_id", step.id)
        elif jev_call_id and out.get("provenance") in (None, "", "s1_invoke", "s1_gate"):
            out["provenance"] = "s1_jev_live"
        return out

    def _call_s1_router(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> tuple[Any, bool, str | None]:
        try:
            if hasattr(active_router, "gate_s1"):
                out = active_router.gate_s1(step=step, context=context, step_outputs=step_outputs)
                return out, False, None
            if hasattr(active_router, "invoke_s1"):
                primitive = str(step.params.get("primitive") or step.params.get("action") or step.id)
                prompt = str(step.params.get("prompt") or step.params.get("text") or "")
                raw_options = step.params.get("options")
                options = raw_options if isinstance(raw_options, dict) else None
                out = active_router.invoke_s1(primitive, prompt, options=options)
                return out, True, None
        except Exception as err:  # noqa: BLE001
            return None, False, str(err)
        return None, False, "Router does not implement gate_s1 or invoke_s1"

    def _run_s2(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
        *,
        is_offline: bool = False,
    ) -> dict[str, Any]:
        if active_router is None:
            reason = "Offline mode enabled" if is_offline else "No intelligence router attached"
            return _s2_unavailable(step, reason)

        out, err = self._call_s2_router(step, context, step_outputs, active_router)
        if err is not None:
            return _s2_unavailable(step, err)
        if not isinstance(out, dict):
            return _s2_unavailable(step, f"Invalid S2 response type: {type(out).__name__}")
        if (
            out.get("ok") is False
            or str(out.get("status", "")).lower() in ("intelligence_unavailable", "error")
            or str(out.get("verdict", "")).upper()
            == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
        ):
            err_msg = str(out.get("error") or out.get("reason") or "S2 intelligence unavailable")
            return _s2_unavailable(step, err_msg)
        return out

    def _call_s2_router(
        self,
        step: DagNode,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
        active_router: Any,
    ) -> tuple[Any, str | None]:
        try:
            if hasattr(active_router, "reason_s2"):
                return active_router.reason_s2(
                    step=step, context=context, step_outputs=step_outputs
                ), None
            if hasattr(active_router, "invoke_s2"):
                raw_messages = step.params.get("messages")
                if isinstance(raw_messages, list):
                    messages = raw_messages
                else:
                    prompt = str(step.params.get("prompt") or step.params.get("task") or step.id)
                    messages = [{"role": "user", "content": prompt}]
                need = str(step.params.get("need") or "reasoning")
                return active_router.invoke_s2(messages, need=need), None
        except Exception as err:  # noqa: BLE001
            return None, str(err)
        return None, "Router does not implement reason_s2 or invoke_s2"

    def _build_step_ref_resolver(
        self,
        manifest: DagManifest,
        state: _RunState,
    ) -> Any:
        try:
            from smartscript_depot.core.ref_resolver import StepRefResolver  # type: ignore[import-not-found]
        except ImportError:
            return None
        return StepRefResolver(
            registry=self.registry,
            router=state.active_router,
            blood_accelerator=self.blood_accelerator,
            manifest=manifest,
            bindings=dict(manifest.params),
            execute_manifest_fn=lambda sub_ref, sub_ctx: self.execute(
                sub_ref,
                context=sub_ctx,
                router=state.active_router,
                _seen=state.next_seen,
                offline=state.offline,
            ),
        )

    def _execute_expr(
        self,
        manifest: DagManifest,
        state: _RunState,
    ) -> SmartScriptRunReceipt:
        if manifest.expr is None:
            msg = f"Manifest {state.script_id!r} has no expr to execute"
            raise ValueError(msg)
        comb = compile_expr(manifest.expr)
        exec_ctx = ExecContext(
            inputs=dict(state.ctx),
            bindings=dict(manifest.params),
            budget_remaining_usd=state.ctx.get("budget_remaining_usd"),
            router=state.active_router,
            registry=self.registry,
        )
        resolver = self._build_step_ref_resolver(manifest, state)
        setattr(exec_ctx, "resolver", resolver)  # noqa: B010
        setattr(exec_ctx, "manifest", manifest)  # noqa: B010
        res = comb(state.ctx, exec_ctx)
        raw_verdict = (
            res.verdict
            if res.verdict in ALIGNMENT_VERDICTS or res.verdict == "UNRESOLVED_REF"
            else AlignmentVerdict.ALIGNED.value
        )
        error_code: str | None = None
        final_verdict: ConstitutionalVerdictV1 | dict[str, Any]
        if raw_verdict == "UNRESOLVED_REF":
            status = "error"
            error_code = "UNRESOLVED_REF"
            state.outputs["error_code"] = "UNRESOLVED_REF"
            final_verdict = _needs_work_verdict(res.provenance, list(res.evidence_refs))
        elif raw_verdict == AlignmentVerdict.VIOLATION.value:
            status = "violation"
            final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action="halt",
                provenance=res.provenance,
                evidence_refs=list(res.evidence_refs),
            )
        elif raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            status = "degraded"
            final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action="escalate",
                provenance=res.provenance,
                evidence_refs=list(res.evidence_refs),
            )
        elif raw_verdict.startswith("ESCALATE"):
            status = "ok" if res.ok and not state.has_error else "error"
            final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action="escalate",
                provenance=res.provenance,
                evidence_refs=list(res.evidence_refs),
            )
        elif not res.ok or state.has_error:
            status = "error"
            raw_verdict = "NEEDS_WORK"
            final_verdict = _needs_work_verdict(res.provenance, list(res.evidence_refs))
        else:
            status = "ok"
            final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action="proceed",
                provenance=res.provenance,
                evidence_refs=list(res.evidence_refs),
            )

        jev_call_id: Any = None
        if isinstance(res.value, dict) and res.value.get("jev_call_id"):
            jev_call_id = res.value["jev_call_id"]
        else:
            for entry in exec_ctx.trace:
                if isinstance(entry, dict) and entry.get("jev_call_id"):
                    jev_call_id = entry["jev_call_id"]
                    break

        step_receipt: dict[str, Any] = {
            "step": "expr",
            "kind": "expr",
            "op": manifest.expr.get("op") or manifest.expr.get("engine"),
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
        if error_code is not None:
            step_receipt["error_code"] = error_code
        if jev_call_id:
            step_receipt["jev_call_id"] = jev_call_id
            state.outputs["jev_call_id"] = jev_call_id

        state.step_receipts.append(step_receipt)
        state.outputs["value"] = res.value
        state.outputs["error"] = res.error
        receipt = SmartScriptRunReceipt(
            script_id=state.script_id,
            run_id=state.run_id,
            status=status,
            provenance=res.provenance,
            verdict=final_verdict,
            step_receipts=state.step_receipts,
            outputs=state.outputs,
        )
        receipt.sign()
        return receipt

    def _propagate_sub_receipt_failure(
        self,
        sub_receipt: SmartScriptRunReceipt,
        state: _RunState,
        *,
        on_error: str | None = None,
    ) -> None:
        if on_error == "continue":
            return
        if sub_receipt.status == "violation":
            state.final_verdict = (
                sub_receipt.verdict
                if sub_receipt.verdict is not None
                else ConstitutionalVerdictV1(
                    verdict=AlignmentVerdict.VIOLATION.value,
                    g8_action="halt",
                    provenance=sub_receipt.provenance,
                )
            )
            return
        if sub_receipt.status == "degraded":
            if _verdict_name(state.final_verdict) != AlignmentVerdict.VIOLATION.value:
                state.final_verdict = (
                    sub_receipt.verdict
                    if sub_receipt.verdict is not None
                    else ConstitutionalVerdictV1(
                        verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                        g8_action="escalate",
                        provenance=sub_receipt.provenance,
                    )
                )
            return
        if sub_receipt.status == "error":
            state.has_error = True

    def _execute_s0_step(self, step: DagNode, state: _RunState) -> None:
        result = self._run_s0(step, state.ctx, state.outputs)
        state.last_provenance = str(result.get("backend") or "s0_deterministic")
        step_status = _step_receipt_status(result)
        if step_status == "error":
            if step.on_error == "continue":
                step_status = "ok"
            else:
                state.has_error = True
        state.step_receipts.append(
            {"step": step.id, "kind": step.kind, "status": step_status, "output": result}
        )
        state.outputs[step.id] = result

    def _execute_s1_step(self, step: DagNode, state: _RunState) -> None:
        result = self._run_s1(
            step,
            state.ctx,
            state.outputs,
            state.active_router,
            is_offline=state.offline,
        )
        state.last_provenance = str(result.get("provenance") or "s1_gate")
        raw_verdict = result.get("verdict")
        if isinstance(raw_verdict, ConstitutionalVerdictV1):
            state.final_verdict = raw_verdict
        elif isinstance(raw_verdict, str) and raw_verdict in ALIGNMENT_VERDICTS:
            state.final_verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action=_g8_action_for_verdict(raw_verdict),
                provenance=state.last_provenance,
            )
        step_status = _step_receipt_status(result)
        if step_status == "error" and step.on_error != "continue":
            state.has_error = True
        state.step_receipts.append(
            {
                "step": step.id,
                "kind": step.kind,
                "status": step_status,
                "output": result,
            }
        )
        state.outputs[step.id] = result

    def _execute_s2_step(self, step: DagNode, state: _RunState) -> None:
        result = self._run_s2(
            step,
            state.ctx,
            state.outputs,
            state.active_router,
            is_offline=state.offline,
        )
        default_prov = (
            "s2_openrouter_live"
            if result.get("model") or result.get("usage") or result.get("cache_hit") is not None
            else "s2_router"
        )
        state.last_provenance = str(result.get("provenance") or default_prov)
        raw_verdict = result.get("verdict")
        if raw_verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            state.final_verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                g8_action="escalate",
                provenance=state.last_provenance,
            )
        elif raw_verdict == AlignmentVerdict.VIOLATION.value:
            state.final_verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.VIOLATION.value,
                g8_action="halt",
                provenance=state.last_provenance,
            )
        step_status = _step_receipt_status(result)
        if step_status == "error" and step.on_error != "continue":
            state.has_error = True
        state.step_receipts.append(
            {
                "step": step.id,
                "kind": step.kind,
                "status": step_status,
                "output": result,
            }
        )
        state.outputs[step.id] = result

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
        verdict_name = _verdict_name(state.final_verdict)
        if state.has_error and verdict_name not in {
            AlignmentVerdict.VIOLATION.value,
            AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
        }:
            state.final_verdict = _needs_work_verdict(state.last_provenance)
            verdict_name = "NEEDS_WORK"
        elif state.final_verdict is None:
            state.final_verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.ALIGNED.value,
                g8_action="proceed",
                provenance=state.last_provenance,
            )
            verdict_name = AlignmentVerdict.ALIGNED.value

        if verdict_name == AlignmentVerdict.VIOLATION.value:
            return "violation"
        if verdict_name == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            return "degraded"
        if state.has_error or verdict_name == "NEEDS_WORK":
            return "error"
        return "ok"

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

        receipt = SmartScriptRunReceipt(
            script_id=state.script_id,
            run_id=state.run_id,
            status=status,
            provenance=state.last_provenance,
            verdict=state.final_verdict,
            step_receipts=state.step_receipts,
            outputs=state.outputs,
        )
        receipt.sign()
        return receipt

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
