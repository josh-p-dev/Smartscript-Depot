"""Judge and Structurize atomic algebraic primitives for SmartScript-Depot."""

from __future__ import annotations

import inspect
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core.algebra import (
    _VERDICT_SEVERITY,
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _call_with_optional_ctx,
    _charge_budget,
    _record_trace,
)

_DEFAULT_META = MaturityMeta()
_DEFAULT_S1_META = MaturityMeta(stage=1, provenance="s1_gate")

_VALID_WIRE_TYPES: frozenset[str] = frozenset({"noul", "choice", "score", "box"})

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)

_SCHEMA_TYPE_MAP: dict[str, type[Any] | tuple[type[Any], ...]] = {
    "str": str,
    "string": str,
    "int": int,
    "integer": int,
    "float": (int, float),
    "number": (int, float),
    "bool": bool,
    "boolean": bool,
    "dict": dict,
    "object": dict,
    "list": list,
    "array": list,
    "any": object,
}


def Judge(
    wire_type: str = "choice",
    *,
    prompt: str = "",
    options: Sequence[str] | None = None,
    require_intelligence: bool = False,
    fallback_fn: Callable[..., Any] | None = None,
    meta: MaturityMeta = _DEFAULT_S1_META,
) -> Comb[Any, Any]:
    """Atomic Judge primitive delegating to S1 intelligence router with honest unavailability."""
    if wire_type not in _VALID_WIRE_TYPES:
        raise AlgebraCompileError(
            f"Invalid Judge wire_type {wire_type!r}; expected one of {sorted(_VALID_WIRE_TYPES)}"
        )

    op_name = f"judge:{wire_type}"
    opts = list(options) if options is not None else None

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        if ctx.router is not None and hasattr(ctx.router, "invoke_s1"):
            try:
                invoke_s1 = ctx.router.invoke_s1
                try:
                    sig_params = inspect.signature(invoke_s1).parameters
                except (TypeError, ValueError):
                    sig_params = {}
                accepts_positional = any(
                    p.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.VAR_POSITIONAL,
                    )
                    for p in sig_params.values()
                )
                has_var_keyword = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in sig_params.values()
                )
                if "wire_type" in sig_params or (not accepts_positional and has_var_keyword):
                    call_kwargs: dict[str, Any] = {"wire_type": wire_type, "prompt": prompt}
                    if "payload" in sig_params or has_var_keyword:
                        call_kwargs["payload"] = inp
                    if "options" in sig_params or has_var_keyword:
                        call_kwargs["options"] = opts
                    if "ctx" in sig_params or has_var_keyword:
                        call_kwargs["ctx"] = ctx
                    raw = invoke_s1(**call_kwargs)
                else:
                    raw = invoke_s1(wire_type, prompt, options=opts)
            except Exception as exc:  # noqa: BLE001
                if fallback_fn is not None and not require_intelligence:
                    fb_val = _call_with_optional_ctx(fallback_fn, inp, ctx)
                    res = AlgebraicResult(
                        value=fb_val,
                        ok=True,
                        provenance="s0_deterministic",
                        verdict="ALIGNED",
                        evidence_refs=(f"judge:{wire_type}:fallback",),
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                    _record_trace(ctx, op_name, res)
                    return res
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=f"S1 router error: {type(exc).__name__}: {exc}",
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if isinstance(raw, AlgebraicResult):
                _charge_budget(ctx, raw.cost_usd)
                _record_trace(ctx, op_name, raw)
                return raw

            if raw == "INTELLIGENCE_UNAVAILABLE" or (
                isinstance(raw, Mapping)
                and (
                    str(raw.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
                    or str(raw.get("status", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
                    or (
                        raw.get("ok") is False
                        and str(raw.get("status", "")).upper() != "OK"
                        and str(raw.get("verdict", "")).upper() != "VIOLATION"
                    )
                )
            ):
                err = (
                    raw.get("error") or raw.get("reason")
                    if isinstance(raw, Mapping)
                    else "Intelligence unavailable"
                )
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=str(err or "Intelligence unavailable"),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if isinstance(raw, Mapping):
                decision = raw.get("decision")
                raw_verdict = raw.get("verdict")
                if raw_verdict is not None:
                    verdict = str(raw_verdict)
                elif decision is not None and str(decision).upper() in _VERDICT_SEVERITY:
                    verdict = str(decision).upper()
                else:
                    verdict = "ALIGNED"
                cost = float(raw.get("cost_usd", 0.0) or 0.0)
                if "value" in raw:
                    value = raw["value"]
                elif decision is not None:
                    value = decision
                elif "score" in raw:
                    value = raw["score"]
                else:
                    value = raw
                jev_call_id = raw.get("jev_call_id")
                default_refs = (
                    (f"jev:{jev_call_id}",) if jev_call_id else (f"judge:{wire_type}",)
                )
                refs = tuple(raw.get("evidence_refs", ())) or default_refs
                ok = (
                    raw.get("ok", True) is not False
                    and verdict != "VIOLATION"
                    and verdict != "INTELLIGENCE_UNAVAILABLE"
                )
                _charge_budget(ctx, cost)
                res = AlgebraicResult(
                    value=value,
                    ok=ok,
                    provenance="s1_gate",
                    verdict=verdict,
                    evidence_refs=refs,
                    cost_usd=cost,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    error=raw.get("error") or raw.get("reason"),
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            res = AlgebraicResult(
                value=raw,
                ok=True,
                provenance="s1_gate",
                verdict="ALIGNED",
                evidence_refs=(f"judge:{wire_type}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        # No router attached
        if fallback_fn is not None:
            raw_fb = _call_with_optional_ctx(fallback_fn, inp, ctx)
            if isinstance(raw_fb, AlgebraicResult):
                _record_trace(ctx, op_name, raw_fb)
                return raw_fb
            res = AlgebraicResult(
                value=raw_fb,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"judge:fallback:{wire_type}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if require_intelligence:
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="intelligence_unavailable",
                verdict="INTELLIGENCE_UNAVAILABLE",
                error="No intelligence router attached",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if wire_type == "choice" and opts:
            default_val: Any = opts[0]
        elif wire_type == "score":
            default_val = 0.0
        elif wire_type == "box":
            default_val = None
        else:
            default_val = inp
        res = AlgebraicResult(
            value=default_val,
            ok=True,
            provenance="s0_deterministic",
            verdict="ALIGNED",
            evidence_refs=(f"judge:s0:{wire_type}",),
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    judge_expr: dict[str, Any] = {"op": "judge", "wire_type": wire_type, "prompt": prompt}
    if opts is not None:
        judge_expr["options"] = opts
    if require_intelligence:
        judge_expr["require_intelligence"] = True
    return Comb(_run, op=op_name, meta=meta, expr_dict=judge_expr)


def _matches_expected_type(val: Any, expected: Any) -> bool:
    if expected is None or expected is object or expected == "any":
        return True
    if isinstance(expected, type):
        if expected is int and isinstance(val, bool):
            return False
        return isinstance(val, expected)
    if isinstance(expected, tuple):
        return isinstance(val, expected)
    if isinstance(expected, str):
        mapped = _SCHEMA_TYPE_MAP.get(expected.lower())
        if mapped is None:
            return True
        if mapped is int and isinstance(val, bool):
            return False
        return isinstance(val, mapped)
    if isinstance(expected, Mapping) and "type" in expected:
        return _matches_expected_type(val, expected["type"])
    return True


def _validate_dict_against_schema(
    obj: Mapping[str, Any],
    schema: Mapping[str, Any] | str,
    *,
    strict: bool,
) -> list[str]:
    if not isinstance(schema, Mapping):
        return []
    errors: list[str] = []
    if "required" in schema or "properties" in schema:
        required = schema.get("required") or []
        properties = schema.get("properties") or {}
        for key in required:
            if key not in obj:
                errors.append(f"missing required field: {key!r}")
        if strict and isinstance(properties, Mapping):
            for key, spec in properties.items():
                if key in obj and not _matches_expected_type(obj[key], spec):
                    errors.append(f"invalid type for field {key!r}: got {type(obj[key]).__name__}")
        return errors

    for key, spec in schema.items():
        if key not in obj:
            errors.append(f"missing required field: {key!r}")
        elif strict and not _matches_expected_type(obj[key], spec):
            errors.append(f"invalid type for field {key!r}: got {type(obj[key]).__name__}")
    return errors


def _extract_json_object(text: str) -> Any:
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty input string")
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    match = _JSON_FENCE_RE.search(stripped)
    if match:
        return json.loads(match.group(1).strip())
    raise ValueError("unable to parse JSON from string output")


def Structurize(
    schema: dict[str, Any] | None = None,
    *,
    strict: bool = True,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Structurize primitive extracting and validating structured JSON outputs."""
    op_name = "structurize"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        parsed: Any = inp
        if isinstance(inp, str):
            try:
                parsed = _extract_json_object(inp)
            except Exception as exc:  # noqa: BLE001
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=f"Structurize parse failed: {exc}",
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

        if schema:
            if not isinstance(parsed, Mapping):
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=f"Expected mapping matching schema, got {type(parsed).__name__}",
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            errors = _validate_dict_against_schema(parsed, schema, strict=strict)
            if errors:
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error="; ".join(errors),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

        res = AlgebraicResult(
            value=parsed,
            ok=True,
            provenance=meta.provenance,
            verdict="ALIGNED",
            evidence_refs=("structurize:ok",),
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    struct_expr: dict[str, Any] = {"op": "structurize", "strict": strict}
    if schema is not None:
        struct_expr["schema"] = schema
    return Comb(_run, op=op_name, meta=meta, expr_dict=struct_expr)


__all__ = [
    "Judge",
    "Structurize",
    "_extract_json_object",
    "_matches_expected_type",
    "_validate_dict_against_schema",
]
