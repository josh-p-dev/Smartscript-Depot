"""Pure stdlib factory for specializing, composing, and deriving SmartScripts."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar

from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, MaturityMeta, Stage
from smartscript_depot.core.base import SmartScript
from smartscript_depot.core.mixins import PrivacyMixin, ReceiptingMixin, StageRatchetMixin
from smartscript_depot.core.protocol_contract_verifier import (
    ContractConformanceReceipt,
    verify_factory_protocol_conformance,
)
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)

_IDENT_RE = re.compile(r"[^0-9A-Za-z_]+")
_VALID_STAGES: tuple[int, ...] = (0, 1, 2, 3)


def _class_name(name: str) -> str:
    """Convert an arbitrary script name into a valid Python class identifier."""
    cleaned = _IDENT_RE.sub("_", name).strip("_")
    if not cleaned:
        return "DynamicSmartScript"
    if cleaned[0].isdigit():
        cleaned = f"Script_{cleaned}"
    return cleaned


def _dedupe_bases(bases: tuple[type, ...]) -> tuple[type, ...]:
    """Build a cooperative base tuple without duplicating classes."""
    result: list[type] = []
    for base in bases:
        if base not in result:
            result.append(base)
    return tuple(result)


def _coerce_meta(raw: Any) -> MaturityMeta:
    """Extract or construct a MaturityMeta instance from an existing class attribute."""
    if isinstance(raw, MaturityMeta):
        return raw
    if isinstance(raw, dict):
        return MaturityMeta.from_dict(raw)
    return MaturityMeta()


def _map_algebraic_result(
    result: AlgebraicResult[Any],
) -> tuple[str, ConstitutionalVerdictV1]:
    """Map an AlgebraicResult into (receipt_status, ConstitutionalVerdictV1)."""
    raw_verdict = str(result.verdict or "")
    if raw_verdict in ALIGNMENT_VERDICTS:
        verdict_str = raw_verdict
    elif not result.ok:
        verdict_str = AlignmentVerdict.VIOLATION.value
    else:
        verdict_str = AlignmentVerdict.ALIGNED.value

    if verdict_str == AlignmentVerdict.VIOLATION.value:
        status = "violation"
        g8_action = "halt"
        escalation_stage = "none"
    elif verdict_str == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
        status = "degraded"
        g8_action = "escalate"
        escalation_stage = "none"
    elif verdict_str.startswith("ESCALATE"):
        status = "ok" if result.ok else "error"
        g8_action = "escalate"
        if verdict_str == AlignmentVerdict.ESCALATE_TO_CURIOUS_S2.value:
            escalation_stage = "curious_s2"
        elif verdict_str == AlignmentVerdict.ESCALATE_TO_S2B.value:
            escalation_stage = "s2b"
        else:
            escalation_stage = "none"
    elif verdict_str == AlignmentVerdict.ALIGNED.value and result.ok:
        status = "ok"
        g8_action = "proceed"
        escalation_stage = "none"
    else:
        status = "error"
        g8_action = "proceed"
        escalation_stage = "none"

    verdict = ConstitutionalVerdictV1(
        verdict=verdict_str,
        g8_action=g8_action,
        provenance=str(result.provenance),
        evidence_refs=list(result.evidence_refs),
        escalation_stage=escalation_stage,
    )
    return status, verdict


class SmartScriptFactory:
    """Factory producing specialized, composed, and derived SmartScript subclasses."""

    @staticmethod
    def verify_conformance(
        target: Any = None,
        *,
        protocol: type[Any] | None = None,
        required_members: Sequence[str] | None = None,
        required_signatures: Mapping[str, Any] | None = None,
        factory_callable: Callable[..., Any] | None = None,
        factory_args: tuple[Any, ...] = (),
        factory_kwargs: Mapping[str, Any] | None = None,
        determinism_runs: int = 2,
        protocol_name: str | None = None,
    ) -> ContractConformanceReceipt:
        """Verify runtime protocol conformance and deterministic factory instantiation."""
        return verify_factory_protocol_conformance(
            target,
            protocol=protocol,
            required_members=required_members,
            required_signatures=required_signatures,
            factory_callable=factory_callable,
            factory_args=factory_args,
            factory_kwargs=factory_kwargs,
            determinism_runs=determinism_runs,
            protocol_name=protocol_name,
        )

    @staticmethod
    def specialize(
        base: type[SmartScript] | str,
        *,
        name: str,
        ability: str | None = None,
        mixins: tuple[type, ...] = (),
        bindings: dict[str, Any] | None = None,
        meta: MaturityMeta | None = None,
        verify: bool = False,
    ) -> type[SmartScript]:
        """Specialize a SmartScript subclass or string base ref with mixins, bindings, and metadata."""
        if isinstance(base, str):
            resolved_base: type[SmartScript] = SmartScript
            extends_ref: str | list[str] | None = base
        elif isinstance(base, type) and issubclass(base, SmartScript):
            resolved_base = base
            extends_ref = getattr(base, "extends", None)
        else:
            raise TypeError(
                f"base must be a SmartScript subclass or str ref, got {base!r}"
            )

        base_bindings = getattr(resolved_base, "bindings", None)
        merged_bindings: dict[str, Any] = (
            dict(base_bindings) if isinstance(base_bindings, dict) else {}
        )
        if bindings:
            merged_bindings.update(bindings)

        resolved_ability = (
            ability if ability is not None else str(getattr(resolved_base, "ability", ""))
        )
        resolved_meta = (
            meta
            if meta is not None
            else _coerce_meta(getattr(resolved_base, "maturity_meta", None))
        )

        bases = _dedupe_bases((*mixins, resolved_base))
        namespace: dict[str, Any] = {
            "name": name,
            "ability": resolved_ability,
            "extends": extends_ref,
            "bindings": merged_bindings,
            "maturity_meta": resolved_meta,
            "__doc__": f"Specialized SmartScript '{name}'.",
        }
        cls = type(_class_name(name), bases, namespace)
        if verify:
            receipt = verify_factory_protocol_conformance(cls)
            if not receipt.conformant:
                raise ValueError(
                    f"Specialized SmartScript '{name}' failed contract conformance: "
                    f"{'; '.join(receipt.failure_reasons)}"
                )
        return cls  # type: ignore[return-value]

    @staticmethod
    def compose(
        name: str,
        graph: Comb[Any, Any],
        *,
        mixins: tuple[type, ...] = (ReceiptingMixin, PrivacyMixin, StageRatchetMixin),
        meta: MaturityMeta | None = None,
        ability: str = "",
        version: str = "0.2.0",
        verify: bool = False,
    ) -> type[SmartScript]:
        """Lift an algebraic Comb DAG into an executable SmartScript subclass."""
        if not isinstance(graph, Comb):
            raise TypeError(f"graph must be a Comb instance, got {type(graph).__name__}")

        resolved_meta = meta if meta is not None else _coerce_meta(graph.meta)

        class _ComposedSmartScript(SmartScript):
            bindings: ClassVar[dict[str, Any]] = {}
            maturity_meta: MaturityMeta = resolved_meta

            def execute(
                self,
                context: dict[str, Any] | None = None,
                router: Any = None,
            ) -> SmartScriptRunReceipt:
                ctx: dict[str, Any] = dict(context) if context is not None else {}
                run_id = str(ctx.get("run_id") or uuid.uuid4().hex)

                self.before_run(ctx)

                exec_ctx = ExecContext(
                    inputs=dict(ctx),
                    bindings=dict(getattr(self, "bindings", {})),
                    budget_remaining_usd=ctx.get("budget_remaining_usd"),
                    router=router,
                )
                result = self.graph(ctx, exec_ctx)
                status, verdict = _map_algebraic_result(result)

                receipt = SmartScriptRunReceipt(
                    script_id=f"{self.name}@{self.version}",
                    run_id=run_id,
                    status=status,
                    provenance=str(result.provenance),
                    verdict=verdict,
                    step_receipts=list(exec_ctx.trace),
                    outputs={
                        "value": result.value,
                        "ok": result.ok,
                        "error": result.error,
                        "cost_usd": result.cost_usd,
                        "latency_ms": result.latency_ms,
                        "evidence_refs": list(result.evidence_refs),
                    },
                )
                receipt.sign()
                return receipt

        bases = _dedupe_bases((*mixins, _ComposedSmartScript))
        namespace: dict[str, Any] = {
            "name": name,
            "version": version,
            "ability": ability,
            "graph": graph,
            "bindings": {},
            "maturity_meta": resolved_meta,
            "__doc__": f"Composed SmartScript '{name}' backed by {graph!r}.",
        }
        cls = type(_class_name(name), bases, namespace)
        if verify:
            receipt = verify_factory_protocol_conformance(cls)
            if not receipt.conformant:
                raise ValueError(
                    f"Composed SmartScript '{name}' failed contract conformance: "
                    f"{'; '.join(receipt.failure_reasons)}"
                )
        return cls  # type: ignore[return-value]

    @staticmethod
    def derive(
        parent: type[SmartScript],
        *,
        name: str,
        patch_bindings: dict[str, Any] | None = None,
        promote_stage: Stage | None = None,
        fallback_ref: str | None = None,
        reason: str = "",
        verify: bool = False,
    ) -> type[SmartScript]:
        """Create a versioned derivative subclass inheriting from parent."""
        if not (isinstance(parent, type) and issubclass(parent, SmartScript)):
            raise TypeError(f"parent must be a SmartScript subclass, got {parent!r}")

        if promote_stage is not None and (
            isinstance(promote_stage, bool) or promote_stage not in _VALID_STAGES
        ):
            raise ValueError(
                f"promote_stage must be one of {_VALID_STAGES}, got {promote_stage!r}"
            )

        parent_bindings = getattr(parent, "bindings", None)
        merged_bindings: dict[str, Any] = (
            dict(parent_bindings) if isinstance(parent_bindings, dict) else {}
        )
        if patch_bindings:
            merged_bindings.update(patch_bindings)

        parent_meta = _coerce_meta(getattr(parent, "maturity_meta", None))
        new_stage: Stage = (
            promote_stage if promote_stage is not None else parent_meta.stage
        )
        resolved_fallback = (
            fallback_ref
            if fallback_ref is not None
            else str(getattr(parent, "name", "") or "")
        )
        derived_meta = MaturityMeta(
            stage=new_stage,
            provenance=parent_meta.provenance,
            fallback_ref=resolved_fallback or None,
            usage_count=parent_meta.usage_count,
            expiry=parent_meta.expiry,
            reason=reason if reason else parent_meta.reason,
        )

        namespace: dict[str, Any] = {
            "name": name,
            "bindings": merged_bindings,
            "maturity_meta": derived_meta,
            "extends": str(getattr(parent, "name", "") or None),
            "__doc__": f"Derived SmartScript '{name}' from '{getattr(parent, 'name', '')}'.",
        }
        cls = type(_class_name(name), (parent,), namespace)
        if verify:
            receipt = verify_factory_protocol_conformance(cls)
            if not receipt.conformant:
                raise ValueError(
                    f"Derived SmartScript '{name}' failed contract conformance: "
                    f"{'; '.join(receipt.failure_reasons)}"
                )
        return cls  # type: ignore[return-value]
