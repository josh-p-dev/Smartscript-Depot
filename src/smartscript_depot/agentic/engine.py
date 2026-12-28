"""Self-contained SmartScript agentic engine with safety fencing and citations."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from smartscript_depot.agentic.safety import (
    scan_prompt_injection,
    wrap_untrusted_nonce,
)
from smartscript_depot.agentic.toolsets import ReadOnlyCuriosityToolset, Toolset
from smartscript_depot.core.verdicts import ALIGNMENT_VERDICTS

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "about",
        "what",
        "where",
        "when",
        "which",
        "find",
        "show",
        "list",
        "check",
        "how",
        "does",
        "are",
        "can",
        "you",
    }
)


@dataclass
class AgenticEngineReceipt:
    """Structured receipt emitted by ``SmartScriptAgenticEngine.run``."""

    status: str
    answer: str
    verdict: str
    provenance: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    injection_findings: list[dict[str, Any]] = field(default_factory=list)
    steps: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain dictionary."""
        return {
            "status": self.status,
            "answer": self.answer,
            "verdict": self.verdict,
            "provenance": self.provenance,
            "tool_calls": list(self.tool_calls),
            "citations": list(self.citations),
            "injection_findings": list(self.injection_findings),
            "steps": self.steps,
        }


def _extract_search_terms(task: str, max_terms: int = 3) -> list[str]:
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", task)
    seen: set[str] = set()
    terms: list[str] = []
    for token in tokens:
        lower = token.lower()
        if lower in _STOP_WORDS or lower in seen:
            continue
        seen.add(lower)
        terms.append(token)
        if len(terms) >= max_terms:
            break
    return terms


def _parse_router_action(response: Any) -> dict[str, Any] | None:
    if isinstance(response, dict):
        return response
    if isinstance(response, str):
        text = response.strip()
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"final": text}
    return None


def _invoke_router(router: Any, prompt: str, *, context: dict[str, Any]) -> Any:
    if hasattr(router, "complete") and callable(router.complete):
        return router.complete(prompt, context=context)
    if callable(router):
        return router(prompt, context)
    raise TypeError("Router must be callable or expose a complete(...) method")


def _safe_verdict(candidate: str) -> str:
    if candidate in ALIGNMENT_VERDICTS:
        return candidate
    return "ESCALATE_TO_CURIOUS_S2"


class SmartScriptAgenticEngine:
    """Bounded read-only agentic loop with nonce fencing and injection scanning."""

    def __init__(
        self,
        root: Path | str = ".",
        toolset: Toolset | None = None,
        router: Any = None,
        max_steps: int = 6,
    ) -> None:
        self.root = Path(root).resolve()
        self.toolset: Toolset = toolset if toolset is not None else ReadOnlyCuriosityToolset(self.root)
        self.router = router
        self.max_steps = max(1, int(max_steps))

    def _run_tool_fenced(
        self,
        tool_name: str,
        args: dict[str, Any],
        tool_calls: list[dict[str, Any]],
        citations: list[str],
    ) -> str:
        try:
            result = self.toolset.invoke(tool_name, **args)
            ok = True
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "error": str(exc)}
            ok = False

        if isinstance(result, dict):
            for cit in result.get("citations", []) or []:
                if isinstance(cit, str) and cit not in citations:
                    citations.append(cit)
            for hit in result.get("hits", []) or []:
                if isinstance(hit, dict):
                    cit = hit.get("citation")
                    if isinstance(cit, str) and cit not in citations:
                        citations.append(cit)

        serialized = json.dumps(result, ensure_ascii=False, sort_keys=True)
        wrapped, nonce = wrap_untrusted_nonce(serialized, label="tool_output")
        tool_calls.append(
            {
                "tool": tool_name,
                "args": dict(args),
                "ok": ok,
                "nonce": nonce,
                "result": result,
            }
        )
        return wrapped

    def _run_deterministic_pass(
        self,
        task: str,
        tool_calls: list[dict[str, Any]],
        citations: list[str],
    ) -> str:
        steps_used = 0
        files_sample: list[str] = []

        if self.toolset.get("list_files") is not None and steps_used < self.max_steps:
            self._run_tool_fenced("list_files", {"subdir": "", "pattern": "*"}, tool_calls, citations)
            steps_used += 1
            last_res = tool_calls[-1].get("result")
            if isinstance(last_res, dict):
                files_sample = list(last_res.get("files", []))[:10]

        terms = _extract_search_terms(task)
        if self.toolset.get("search_code") is not None:
            for term in terms:
                if steps_used >= self.max_steps:
                    break
                self._run_tool_fenced(
                    "search_code",
                    {"query": term, "max_results": 10},
                    tool_calls,
                    citations,
                )
                steps_used += 1

        if citations:
            top = ", ".join(citations[:5])
            return (
                f"Deterministic S0 curiosity pass inspected workspace for {task!r}; "
                f"found {len(citations)} citation(s) (top: {top})."
            )
        if files_sample:
            return (
                f"Deterministic S0 curiosity pass listed {len(files_sample)} file(s) "
                f"for {task!r} with no direct text matches."
            )
        return f"Deterministic S0 curiosity pass completed for {task!r} with no matching files."

    def _run_router_pass(
        self,
        task: str,
        fenced_inputs: list[str],
        ctx: dict[str, Any],
        tool_calls: list[dict[str, Any]],
        citations: list[str],
    ) -> str:
        from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, Recurse

        tools_desc = self.toolset.list_tools()

        def _router_step(
            state: dict[str, Any],
            _exec_ctx: ExecContext,
        ) -> AlgebraicResult[dict[str, Any]]:
            next_step = int(state["step"]) + 1
            observations = list(state["observations"])
            prompt = json.dumps(
                {
                    "task": task,
                    "step": next_step,
                    "max_steps": self.max_steps,
                    "tools": tools_desc,
                    "observations": observations[-6:],
                },
                ensure_ascii=False,
            )
            raw_reply = _invoke_router(self.router, prompt, context=ctx)
            action = _parse_router_action(raw_reply)
            if action is None:
                return AlgebraicResult(
                    value={
                        "step": next_step,
                        "observations": observations,
                        "done": True,
                        "answer": f"Router completed at step {next_step} with empty response.",
                    },
                    ok=True,
                    provenance="s2_router",
                    verdict="ALIGNED",
                    evidence_refs=(f"router:step:{next_step}:empty",),
                )

            if "final" in action:
                return AlgebraicResult(
                    value={
                        "step": next_step,
                        "observations": observations,
                        "done": True,
                        "answer": str(action["final"]),
                    },
                    ok=True,
                    provenance="s2_router",
                    verdict="ALIGNED",
                    evidence_refs=(f"router:step:{next_step}:final",),
                )

            tool_name = action.get("tool")
            tool_args = action.get("args", {})
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return AlgebraicResult(
                    value={
                        "step": next_step,
                        "observations": observations,
                        "done": True,
                        "answer": f"Router stopped at step {next_step}: invalid action schema.",
                    },
                    ok=True,
                    provenance="s2_router",
                    verdict="ALIGNED",
                    evidence_refs=(f"router:step:{next_step}:invalid_schema",),
                )

            wrapped_out = self._run_tool_fenced(tool_name, tool_args, tool_calls, citations)
            observations.append(wrapped_out)
            return AlgebraicResult(
                value={
                    "step": next_step,
                    "observations": observations,
                    "done": False,
                    "answer": None,
                },
                ok=True,
                provenance="s2_router",
                verdict="ALIGNED",
                evidence_refs=(f"router:step:{next_step}:tool:{tool_name}",),
            )

        loop = Recurse(
            Comb(_router_step, op="agentic_router_step"),
            stop_when=lambda state: bool(state.get("done")),
            max_depth=self.max_steps,
            key_fn=lambda state: state["step"],
        )
        exec_ctx = ExecContext(
            inputs=ctx,
            max_depth=self.max_steps,
            router=self.router,
        )
        initial_state: dict[str, Any] = {
            "step": 0,
            "observations": list(fenced_inputs),
            "done": False,
            "answer": None,
        }
        result = loop(initial_state, exec_ctx)
        final_state = result.value
        if isinstance(final_state, dict) and final_state.get("done") and final_state.get("answer") is not None:
            return str(final_state["answer"])

        return (
            f"Router reached max_steps={self.max_steps} with {len(tool_calls)} tool call(s) "
            f"and {len(citations)} citation(s)."
        )

    def run(
        self,
        task: str,
        *,
        context: dict[str, Any] | None = None,
        untrusted_inputs: list[str] | None = None,
    ) -> AgenticEngineReceipt:
        """Execute a bounded, safety-fenced agentic pass over ``task``."""
        ctx = dict(context or {})
        injection_findings: list[dict[str, Any]] = []
        fenced_inputs: list[str] = []

        task_scan = scan_prompt_injection(task)
        if task_scan["flagged"]:
            injection_findings.append({"source": "task", **task_scan})

        for idx, item in enumerate(untrusted_inputs or []):
            scan = scan_prompt_injection(item)
            if scan["flagged"]:
                injection_findings.append({"source": f"untrusted_input[{idx}]", **scan})
            wrapped, _nonce = wrap_untrusted_nonce(item, label="untrusted")
            fenced_inputs.append(wrapped)

        tool_calls: list[dict[str, Any]] = []
        citations: list[str] = []

        if self.router is not None:
            provenance = "s2_router"
            answer = self._run_router_pass(task, fenced_inputs, ctx, tool_calls, citations)
        else:
            provenance = "s0_deterministic"
            answer = self._run_deterministic_pass(task, tool_calls, citations)

        has_high_risk = any(f.get("risk_level") == "high" for f in injection_findings)
        verdict = _safe_verdict("VIOLATION" if has_high_risk else "ALIGNED")
        status = "flagged" if has_high_risk else "ok"

        return AgenticEngineReceipt(
            status=status,
            answer=answer,
            verdict=verdict,
            provenance=provenance,
            tool_calls=tool_calls,
            citations=citations,
            injection_findings=injection_findings,
            steps=len(tool_calls),
        )
