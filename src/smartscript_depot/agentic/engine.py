"""Self-contained SmartScript agentic engine with safety fencing and citations."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from smartscript_depot.agentic.safety import scan_prompt_injection, wrap_untrusted_nonce
from smartscript_depot.agentic.toolsets import ReadOnlyCuriosityToolset, Toolset
from smartscript_depot.config.secrets import scrub_secrets
from smartscript_depot.core.verdicts import ALIGNMENT_VERDICTS

_logger = logging.getLogger(__name__)

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "about",
        "what", "where", "when", "which", "find", "show", "list", "check",
        "how", "does", "are", "can", "you",
    }
)
_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)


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
    step_provenance: list[dict[str, Any]] = field(default_factory=list)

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
            "step_provenance": list(self.step_provenance),
        }


def _extract_search_terms(task: str, max_terms: int = 3) -> list[str]:
    seen: set[str] = set()
    terms: list[str] = []
    for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", task):
        lower = token.lower()
        if lower in _STOP_WORDS or lower in seen:
            continue
        seen.add(lower)
        terms.append(token)
        if len(terms) >= max_terms:
            break
    return terms


def _is_unavailable_reply(reply: Any) -> bool:
    if not isinstance(reply, dict):
        return False
    status = str(reply.get("status", "")).strip().lower()
    verdict = str(reply.get("verdict", "")).strip().upper()
    if verdict == "VIOLATION" and status not in ("intelligence_unavailable", "error"):
        return False
    return (
        reply.get("ok") is False
        or status in ("intelligence_unavailable", "error")
        or verdict == "INTELLIGENCE_UNAVAILABLE"
    )


def _extract_reply_text(response: dict[str, Any]) -> str | None:
    for key in ("content", "text", "summary", "stdout"):
        val = response.get(key)
        if isinstance(val, str) and val.strip():
            return val
    choices = response.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        msg = choices[0].get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            return msg["content"]
    if any(k in response for k in ("verdict", "decision", "label", "score")):
        return json.dumps(response, ensure_ascii=False, sort_keys=True)
    return None


def _parse_json_text(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    match = _FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"final": cleaned}


def _parse_router_action(response: Any) -> dict[str, Any] | None:
    if isinstance(response, dict):
        if "tool" in response or "final" in response:
            return response
        extracted = _extract_reply_text(response)
        return _parse_json_text(extracted) if extracted is not None else response
    if isinstance(response, str):
        return _parse_json_text(response)
    return None


def _is_process_route(router: Any, need: str, route: dict[str, Any]) -> bool:
    prov_name = str(route.get("provider", ""))
    providers = getattr(getattr(router, "config", None), "providers", None)
    if isinstance(providers, dict):
        prov = providers.get(prov_name)
        if prov is not None and getattr(prov, "kind", None) == "process":
            return True
    if hasattr(router, "resolve") and callable(router.resolve):
        try:
            resolved = router.resolve(need)
            return getattr(getattr(resolved, "provider", None), "kind", None) == "process"
        except (
            AttributeError,
            KeyError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ) as exc:
            _logger.debug(
                "Could not resolve route %r to detect process kind: %s",
                need,
                type(exc).__name__,
            )
            return False
    return False


def _classify_step_provenance(router: Any, need: str, raw_reply: Any) -> tuple[str, str]:
    if _is_unavailable_reply(raw_reply):
        return "unavailable", "intelligence_unavailable"
    route = raw_reply.get("route") if isinstance(raw_reply, dict) else None
    route_dict = route if isinstance(route, dict) else {}
    route_ability = str(route_dict.get("ability", "")).lower()
    route_provider = str(route_dict.get("provider", "")).lower()
    reply_prov = str(raw_reply.get("provenance", "")).strip() if isinstance(raw_reply, dict) else ""
    need_l = need.lower()
    if need_l.startswith("s1") or route_ability.startswith("s1") or route_provider == "jev" or reply_prov.startswith("s1"):
        return "s1", (reply_prov if reply_prov.startswith("s1") else "s1_gate")
    if (
        "s2_5" in need_l or "harness" in need_l
        or "s2_5" in route_ability or "harness" in route_ability
        or reply_prov.startswith("s2_5") or _is_process_route(router, need, route_dict)
    ):
        return "s2_5", (reply_prov if reply_prov.startswith("s2_5") else "s2_5_harness_live")
    return "s2", (reply_prov or "s2_router")


def _invoke_s1(router: Any, prompt: str, *, context: dict[str, Any], gate_cfg: Any = None) -> Any:
    cfg = gate_cfg if isinstance(gate_cfg, dict) else {}
    primitive = str(cfg.get("primitive") or context.get("s1_primitive") or "noul")
    s1_prompt = str(cfg.get("prompt") or prompt)
    options = cfg.get("options") if "options" in cfg else context.get("s1_options")
    if hasattr(router, "gate_s1") and callable(router.gate_s1):
        step = {"id": "agentic_s1", "kind": "s1_gate", "params": {"primitive": primitive, "prompt": s1_prompt, "options": options}}
        return router.gate_s1(step=step, context=context, step_outputs={})
    if hasattr(router, "invoke_s1") and callable(router.invoke_s1):
        return router.invoke_s1(primitive, s1_prompt, options=options)
    raise TypeError("Router does not support S1 invocation")


def _invoke_router(router: Any, prompt: str, *, context: dict[str, Any], ability: str = "s2_fast") -> Any:
    if hasattr(router, "complete") and callable(router.complete):
        return router.complete(prompt, context=context)
    if callable(router):
        return router(prompt, context)
    need_l = ability.lower()
    if need_l.startswith("s1"):
        return _invoke_s1(router, prompt, context=context)
    messages = [{"role": "user", "content": prompt}]
    if "s2_5" in need_l or "harness" in need_l or _is_process_route(router, ability, {}):
        if hasattr(router, "invoke_s2") and callable(router.invoke_s2):
            return router.invoke_s2(messages, need=ability)
        if hasattr(router, "invoke_process") and callable(router.invoke_process):
            return router.invoke_process(ability, stdin_text=prompt)
    if hasattr(router, "invoke_s2") and callable(router.invoke_s2):
        kwargs: dict[str, Any] = {"need": ability}
        if "escalate_if_complex" in context:
            kwargs["escalate_if_complex"] = bool(context["escalate_if_complex"])
        return router.invoke_s2(messages, **kwargs)
    if hasattr(router, "reason_s2") and callable(router.reason_s2):
        step = {"id": "agentic_s2", "kind": "s2_reason", "params": {"prompt": prompt, "need": ability}}
        return router.reason_s2(step=step, context=context, step_outputs={})
    raise TypeError("Router must be callable or expose CapabilityRouter/complete methods")


def _unavailable_step(step_num: int, ability: str, err: str) -> dict[str, Any]:
    return {
        "step": step_num,
        "kind": "unavailable",
        "provenance": "intelligence_unavailable",
        "tier": "unavailable",
        "ability": ability,
        "tool": None,
        "error": err,
    }


def _safe_verdict(candidate: str) -> str:
    return candidate if candidate in ALIGNMENT_VERDICTS else "ESCALATE_TO_CURIOUS_S2"


class SmartScriptAgenticEngine:
    """Bounded read-only agentic loop with nonce fencing and injection scanning."""

    def __init__(
        self,
        root: Path | str = ".",
        toolset: Toolset | None = None,
        router: Any = None,
        max_steps: int = 6,
        *,
        offline: bool = False,
        ability: str = "s2_fast",
    ) -> None:
        self.root = Path(root).resolve()
        self.toolset: Toolset = toolset if toolset is not None else ReadOnlyCuriosityToolset(self.root)
        self.max_steps = max(1, int(max_steps))
        self.offline = bool(offline)
        self.ability = ability
        self._router_init_error: str | None = None
        if router is not None:
            self.router: Any = router
        elif self.offline:
            self.router = None
        else:
            try:
                from smartscript_depot.config.router import CapabilityRouter

                self.router = CapabilityRouter()
            except Exception as exc:  # noqa: BLE001
                self.router = None
                self._router_init_error = scrub_secrets(str(exc))

    def _run_tool_fenced(
        self,
        tool_name: str,
        args: dict[str, Any],
        tool_calls: list[dict[str, Any]],
        citations: list[str],
        *,
        provenance: str = "s2_router",
        tier: str = "s2",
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
                cit = hit.get("citation") if isinstance(hit, dict) else None
                if isinstance(cit, str) and cit not in citations:
                    citations.append(cit)
        wrapped, nonce = wrap_untrusted_nonce(json.dumps(result, ensure_ascii=False, sort_keys=True), label="tool_output")
        tool_calls.append({"tool": tool_name, "args": dict(args), "ok": ok, "nonce": nonce, "result": result, "provenance": provenance, "tier": tier})
        return wrapped

    def _run_deterministic_pass(
        self,
        task: str,
        tool_calls: list[dict[str, Any]],
        citations: list[str],
        step_provenance: list[dict[str, Any]],
    ) -> str:
        steps_used = 0
        files_sample: list[str] = []
        if self.toolset.get("list_files") is not None and steps_used < self.max_steps:
            self._run_tool_fenced("list_files", {"subdir": "", "pattern": "*"}, tool_calls, citations, provenance="s0_deterministic", tier="s0")
            steps_used += 1
            step_provenance.append({"step": steps_used, "kind": "tool", "provenance": "s0_deterministic", "tier": "s0", "ability": "s0_deterministic", "tool": "list_files"})
            last_res = tool_calls[-1].get("result")
            if isinstance(last_res, dict):
                files_sample = list(last_res.get("files", []))[:10]
        if self.toolset.get("search_code") is not None:
            for term in _extract_search_terms(task):
                if steps_used >= self.max_steps:
                    break
                self._run_tool_fenced("search_code", {"query": term, "max_results": 10}, tool_calls, citations, provenance="s0_deterministic", tier="s0")
                steps_used += 1
                step_provenance.append({"step": steps_used, "kind": "tool", "provenance": "s0_deterministic", "tier": "s0", "ability": "s0_deterministic", "tool": "search_code"})
        if not step_provenance:
            step_provenance.append({"step": 1, "kind": "final", "provenance": "s0_deterministic", "tier": "s0", "ability": "s0_deterministic", "tool": None})
        if citations:
            return f"Deterministic S0 curiosity pass inspected workspace for {task!r}; found {len(citations)} citation(s) (top: {', '.join(citations[:5])})."
        if files_sample:
            return f"Deterministic S0 curiosity pass listed {len(files_sample)} file(s) for {task!r} with no direct text matches."
        return f"Deterministic S0 curiosity pass completed for {task!r} with no matching files."

    def _run_s1_pre_gate(
        self,
        task: str,
        ctx: dict[str, Any],
        observations: list[str],
        step_provenance: list[dict[str, Any]],
    ) -> tuple[str | None, str | None, bool]:
        gate_cfg = ctx.get("s1_gate")
        if not gate_cfg or not (
            (hasattr(self.router, "gate_s1") and callable(self.router.gate_s1))
            or (hasattr(self.router, "invoke_s1") and callable(self.router.invoke_s1))
        ):
            return None, None, False
        try:
            s1_reply = _invoke_s1(self.router, task, context=ctx, gate_cfg=gate_cfg)
        except Exception as exc:  # noqa: BLE001
            err = scrub_secrets(str(exc))
            step_provenance.append(_unavailable_step(1, "s1_gate", err))
            return f"Intelligence router unavailable during S1 pre-gate: {err}", "intelligence_unavailable", True
        if _is_unavailable_reply(s1_reply):
            err = scrub_secrets(str(s1_reply.get("error") or s1_reply.get("status") or "intelligence_unavailable"))
            step_provenance.append(_unavailable_step(1, "s1_gate", err))
            return f"Intelligence router unavailable during S1 pre-gate: {err}", "intelligence_unavailable", True
        tier, prov = _classify_step_provenance(self.router, "s1_gate", s1_reply)
        verdict = str(s1_reply.get("verdict", "ALIGNED")).upper() if isinstance(s1_reply, dict) else "ALIGNED"
        step_provenance.append({"step": 1, "kind": "s1_gate", "provenance": prov, "tier": tier, "ability": "s1_gate", "tool": None, "verdict": verdict})
        if verdict == "VIOLATION":
            return "S1 pre-gate flagged a constitutional VIOLATION.", prov, False
        observations.append(json.dumps({"s1_gate": s1_reply}, ensure_ascii=False, sort_keys=True))
        ctx["s1_gate_result"] = s1_reply
        return None, None, False

    def _run_router_pass(
        self,
        task: str,
        fenced_inputs: list[str],
        ctx: dict[str, Any],
        tool_calls: list[dict[str, Any]],
        citations: list[str],
        step_provenance: list[dict[str, Any]],
    ) -> tuple[str, str, bool, bool]:
        from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, Recurse

        tools_desc = self.toolset.list_tools()
        initial_observations = list(fenced_inputs)
        s1_answer, s1_prov, s1_unavail = self._run_s1_pre_gate(task, ctx, initial_observations, step_provenance)
        if s1_answer is not None:
            return s1_answer, (s1_prov or "intelligence_unavailable"), s1_unavail, (not s1_unavail)
        active_ability = str(ctx.get("ability") or ctx.get("need") or self.ability)
        step_offset = len(step_provenance)

        def _unavail(state: dict[str, Any], next_step: int, step_num: int, cur_ability: str, err: str) -> AlgebraicResult[dict[str, Any]]:
            step_provenance.append(_unavailable_step(step_num, cur_ability, err))
            return AlgebraicResult(
                value={**state, "step": next_step, "done": True, "degraded": True, "provenance": "intelligence_unavailable", "answer": f"Intelligence router unavailable: {err}"},
                ok=False, provenance="intelligence_unavailable", verdict="INTELLIGENCE_UNAVAILABLE", evidence_refs=(f"router:step:{step_num}:unavailable",),
            )

        def _done(state: dict[str, Any], next_step: int, step_num: int, cur_ability: str, prov: str, tier: str, answer: str, tag: str) -> AlgebraicResult[dict[str, Any]]:
            step_provenance.append({"step": step_num, "kind": "final", "provenance": prov, "tier": tier, "ability": cur_ability, "tool": None})
            return AlgebraicResult(
                value={**state, "step": next_step, "done": True, "provenance": prov, "answer": answer},
                ok=True, provenance=prov, verdict="ALIGNED", evidence_refs=(f"router:step:{step_num}:{tag}",),
            )

        def _router_step(state: dict[str, Any], _exec_ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
            next_step = int(state["step"]) + 1
            step_num = step_offset + next_step
            observations = list(state["observations"])
            cur_ability = str(state["ability"])
            prompt = json.dumps({"task": task, "step": step_num, "max_steps": self.max_steps, "tools": tools_desc, "observations": observations[-6:]}, ensure_ascii=False)
            try:
                raw_reply = _invoke_router(self.router, prompt, context=ctx, ability=cur_ability)
            except Exception as exc:  # noqa: BLE001
                return _unavail(state, next_step, step_num, cur_ability, scrub_secrets(str(exc)))
            if _is_unavailable_reply(raw_reply):
                return _unavail(state, next_step, step_num, cur_ability, scrub_secrets(str(raw_reply.get("error") or raw_reply.get("status") or "intelligence_unavailable")))
            tier, prov = _classify_step_provenance(self.router, cur_ability, raw_reply)
            action = _parse_router_action(raw_reply)
            if action is None:
                return _done(state, next_step, step_num, cur_ability, prov, tier, f"Router completed at step {step_num} with empty response.", "empty")
            next_ability = str(action.get("next_ability") or action.get("ability") or action.get("need") or cur_ability)
            if "final" in action:
                return _done(state, next_step, step_num, cur_ability, prov, tier, str(action["final"]), "final")
            tool_name, tool_args = action.get("tool"), action.get("args", {})
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return _done(state, next_step, step_num, cur_ability, prov, tier, f"Router stopped at step {step_num}: invalid action schema.", "invalid_schema")
            observations.append(self._run_tool_fenced(tool_name, tool_args, tool_calls, citations, provenance=prov, tier=tier))
            step_provenance.append({"step": step_num, "kind": "tool", "provenance": prov, "tier": tier, "ability": cur_ability, "tool": tool_name})
            return AlgebraicResult(
                value={"step": next_step, "observations": observations, "done": False, "degraded": False, "ability": next_ability, "provenance": prov, "answer": None},
                ok=True, provenance=prov, verdict="ALIGNED", evidence_refs=(f"router:step:{step_num}:tool:{tool_name}",),
            )

        loop = Recurse(Comb(_router_step, op="agentic_router_step"), stop_when=lambda s: bool(s.get("done")), max_depth=self.max_steps, key_fn=lambda s: s["step"])
        result = loop({"step": 0, "observations": initial_observations, "done": False, "degraded": False, "ability": active_ability, "provenance": "s2_router", "answer": None}, ExecContext(inputs=ctx, max_depth=self.max_steps, router=self.router))
        final_state = result.value
        if isinstance(final_state, dict):
            final_prov = str(final_state.get("provenance") or "s2_router")
            degraded = bool(final_state.get("degraded"))
            if final_state.get("done") and final_state.get("answer") is not None:
                return str(final_state["answer"]), final_prov, degraded, False
            return f"Router reached max_steps={self.max_steps} with {len(tool_calls)} tool call(s) and {len(citations)} citation(s).", final_prov, degraded, False
        return f"Router reached max_steps={self.max_steps} with {len(tool_calls)} tool call(s) and {len(citations)} citation(s).", "s2_router", False, False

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

        has_high_risk = any(f.get("risk_level") == "high" for f in injection_findings)
        tool_calls: list[dict[str, Any]] = []
        citations: list[str] = []
        step_provenance: list[dict[str, Any]] = []
        active_ability = str(ctx.get("ability") or ctx.get("need") or self.ability)

        if self.router is not None:
            answer, provenance, degraded, s1_violation = self._run_router_pass(task, fenced_inputs, ctx, tool_calls, citations, step_provenance)
            if degraded:
                verdict, status = _safe_verdict("VIOLATION" if has_high_risk else "INTELLIGENCE_UNAVAILABLE"), ("flagged" if has_high_risk else "degraded")
            elif has_high_risk or s1_violation:
                verdict, status = _safe_verdict("VIOLATION"), "flagged"
            else:
                verdict, status = _safe_verdict("ALIGNED"), "ok"
        elif self.offline:
            provenance = "s0_deterministic"
            answer = self._run_deterministic_pass(task, tool_calls, citations, step_provenance)
            verdict, status = _safe_verdict("VIOLATION" if has_high_risk else "ALIGNED"), ("flagged" if has_high_risk else "ok")
        else:
            err = scrub_secrets(self._router_init_error or "CapabilityRouter is unavailable")
            provenance = "intelligence_unavailable"
            step_provenance.append(_unavailable_step(1, active_ability, err))
            answer = f"Intelligence router unavailable: {err}"
            verdict, status = _safe_verdict("VIOLATION" if has_high_risk else "INTELLIGENCE_UNAVAILABLE"), ("flagged" if has_high_risk else "degraded")

        return AgenticEngineReceipt(
            status=status,
            answer=answer,
            verdict=verdict,
            provenance=provenance,
            tool_calls=tool_calls,
            citations=citations,
            injection_findings=injection_findings,
            steps=len(tool_calls),
            step_provenance=step_provenance,
        )
