from __future__ import annotations

import uuid
from typing import Any

from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
)


class SmartScript:
    """Base 3-gear SmartScript (S0 deterministic -> S1 gate -> S2 reasoning)."""

    name: str = "unnamed"
    version: str = "0.1.0"
    ability: str = ""
    extends: str | list[str] | None = None
    uses: tuple[str, ...] | list[str] = ()

    def before_run(self, context: dict[str, Any]) -> None:
        """Hook invoked before S0 extraction begins."""

    def after_step(self, step_name: str, result: Any, context: dict[str, Any]) -> None:
        """Hook invoked after each gear step completes."""

    def s0_extract(self, context: dict[str, Any]) -> dict[str, Any]:
        """Gear 0: deterministic extraction / preprocessing."""
        return {"ok": True, "context_keys": sorted(context.keys()), "provenance": "s0_deterministic"}

    def s1_gate(self, context: dict[str, Any], s0_out: dict[str, Any]) -> dict[str, Any]:
        """Gear 1: fast alignment / triage gate."""
        return {
            "ok": True,
            "verdict": AlignmentVerdict.ALIGNED.value,
            "escalate": False,
            "provenance": "s1_gate",
        }

    def s2_reason(
        self,
        context: dict[str, Any],
        s0_out: dict[str, Any],
        s1_out: dict[str, Any],
        router: Any = None,
    ) -> dict[str, Any]:
        """Gear 2: deeper reasoning / agentic execution."""
        if router is not None:
            result: Any = None
            try:
                if hasattr(router, "reason"):
                    result = router.reason(context=context, s0_out=s0_out, s1_out=s1_out)
                elif hasattr(router, "reason_s2"):
                    result = router.reason_s2(
                        step={"id": "s2", "kind": "embedded_s2", "params": {}},
                        context=context,
                        step_outputs={"s0": s0_out, "s1": s1_out},
                    )
                elif hasattr(router, "invoke_s2"):
                    prompt = (
                        f"SmartScript {self.name}: "
                        f"context={context!r} s0={s0_out!r} s1={s1_out!r}"
                    )
                    result = router.invoke_s2(
                        [{"role": "user", "content": prompt}],
                        need=context.get("need") or "s2_fast",
                    )
            except Exception as err:  # noqa: BLE001
                return {
                    "ok": False,
                    "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                    "provenance": "intelligence_unavailable",
                    "error": str(err),
                }
            if isinstance(result, dict):
                if (
                    result.get("ok") is False
                    or str(result.get("status", "")).lower()
                    in ("intelligence_unavailable", "error")
                    or str(result.get("verdict", "")).upper()
                    == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
                ):
                    err_msg = str(
                        result.get("error")
                        or result.get("reason")
                        or result.get("status")
                        or "intelligence_unavailable"
                    )
                    return {
                        "ok": False,
                        "verdict": AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                        "provenance": "intelligence_unavailable",
                        "error": err_msg,
                    }
                return result
        return {
            "ok": True,
            "summary": f"{self.name} completed 3-gear run",
            "escalated": bool(s1_out.get("escalate")),
            "provenance": "s2_deterministic_fallback",
        }

    def run(
        self,
        context: dict[str, Any] | None = None,
        router: Any = None,
    ) -> SmartScriptRunReceipt:
        """Alias for execute()."""
        return self.execute(context=context, router=router)

    def execute(
        self,
        context: dict[str, Any] | None = None,
        router: Any = None,
    ) -> SmartScriptRunReceipt:
        """Execute the 3-gear pipeline and return a signed SmartScriptRunReceipt."""
        ctx: dict[str, Any] = dict(context) if context is not None else {}
        run_id = str(ctx.get("run_id") or uuid.uuid4().hex)
        step_receipts: list[dict[str, Any]] = []

        self.before_run(ctx)

        s0_out = self.s0_extract(ctx)
        self.after_step("s0", s0_out, ctx)
        step_receipts.append({"step": "s0", "kind": "det", "status": "ok", "output": s0_out})

        s1_out = self.s1_gate(ctx, s0_out)
        self.after_step("s1", s1_out, ctx)
        step_receipts.append({"step": "s1", "kind": "jev_s1", "status": "ok", "output": s1_out})

        s2_out = self.s2_reason(ctx, s0_out, s1_out, router=router)
        self.after_step("s2", s2_out, ctx)
        if s2_out.get("verdict") == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            s2_status = "degraded"
        elif s2_out.get("ok") is False:
            s2_status = "error"
        else:
            s2_status = "ok"
        step_receipts.append(
            {"step": "s2", "kind": "embedded_s2", "status": s2_status, "output": s2_out}
        )

        raw_verdict = s1_out.get("verdict")
        if isinstance(raw_verdict, ConstitutionalVerdictV1):
            verdict: ConstitutionalVerdictV1 = raw_verdict
        elif isinstance(raw_verdict, dict) and raw_verdict.get("verdict") in ALIGNMENT_VERDICTS:
            verdict = ConstitutionalVerdictV1.from_dict(raw_verdict)
        elif isinstance(raw_verdict, str) and raw_verdict in ALIGNMENT_VERDICTS:
            verdict = ConstitutionalVerdictV1(
                verdict=raw_verdict,
                g8_action=(
                    "escalate"
                    if raw_verdict.startswith("ESCALATE")
                    else ("halt" if raw_verdict == "VIOLATION" else "proceed")
                ),
                provenance=str(s1_out.get("provenance", "s1_gate")),
            )
        else:
            verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.ALIGNED.value,
                g8_action="proceed",
                provenance=str(s1_out.get("provenance", "s0_deterministic")),
            )

        if (
            s2_out.get("verdict") == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value
            and verdict.verdict == AlignmentVerdict.ALIGNED.value
        ):
            verdict = ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value,
                g8_action="escalate",
                provenance=str(s2_out.get("provenance", "intelligence_unavailable")),
            )

        status = "ok"
        if verdict.verdict == AlignmentVerdict.VIOLATION.value:
            status = "violation"
        elif verdict.verdict == AlignmentVerdict.INTELLIGENCE_UNAVAILABLE.value:
            status = "degraded"

        receipt = SmartScriptRunReceipt(
            script_id=f"{self.name}@{self.version}",
            run_id=run_id,
            status=status,
            provenance=str(
                s2_out.get("provenance") or s1_out.get("provenance") or "s0_deterministic"
            ),
            verdict=verdict,
            step_receipts=step_receipts,
            outputs={"s0": s0_out, "s1": s1_out, "s2": s2_out},
        )
        receipt.sign()
        return receipt
