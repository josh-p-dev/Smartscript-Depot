"""Atomic algebraic primitives for SmartScript-Depot."""

from __future__ import annotations

import base64
import inspect
import json
import re
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
    fence_untrusted_content,
)
from smartscript_depot.core.algebra import (
    _VERDICT_SEVERITY,
    VALID_EFFECT_ROWS,
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _call_with_optional_ctx,
    _charge_budget,
    _merkle_digest,
    _record_trace,
    _windows_subprocess_kwargs,
)
from smartscript_depot.core.mixins import AirgapSafeMixin

_DEFAULT_META = MaturityMeta()
_DEFAULT_S1_META = MaturityMeta(stage=1, provenance="s1_gate")

_VALID_INVOKE_KINDS: frozenset[str] = frozenset({"http", "process", "local"})
_VALID_RESOLVE_VARIANTS: frozenset[str] = frozenset({"ability", "context"})
_VALID_WIRE_TYPES: frozenset[str] = frozenset({"noul", "choice", "score", "box"})
_VALID_STORE_OPS: frozenset[str] = frozenset({"get", "put", "cas", "pin", "receipt", "memory"})
_VALID_FENCE_VARIANTS: frozenset[str] = frozenset(
    {"airlock", "redact", "nonce", "inject_scan", "local_only"}
)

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

def _validate_opaque_s0_leaf(
    opaque_s0_leaf: bool,
    effect_row: str | None,
    io_schema: dict[str, Any] | None,
) -> None:
    """Enforce GEN3-FM-07 compile-time contract for opaque S0 leaves."""
    if not opaque_s0_leaf:
        return
    if effect_row not in VALID_EFFECT_ROWS:
        raise AlgebraCompileError(
            f"GEN3-FM-07: opaque_s0_leaf requires effect_row in {sorted(VALID_EFFECT_ROWS)}, "
            f"got {effect_row!r}"
        )
    if not isinstance(io_schema, dict) or not io_schema:
        raise AlgebraCompileError(
            "GEN3-FM-07: opaque_s0_leaf requires a non-empty dict io_schema"
        )


def _lookup_toolset_callable(
    toolset: Any,
    route: str | None,
    inp: Any,
    ctx: ExecContext,
) -> Callable[..., Any] | None:
    """Resolve a local callable from toolset or ctx.bindings."""
    if callable(toolset):
        return toolset
    if isinstance(toolset, str):
        target = ctx.bindings.get(toolset)
        if callable(target):
            return target
        if isinstance(target, Mapping) and route and callable(target.get(route)):
            return target[route]
        if target is not None and route and callable(getattr(target, route, None)):
            return getattr(target, route)
    elif isinstance(toolset, Mapping) and route and callable(toolset.get(route)):
        return toolset[route]
    elif toolset is not None and route and callable(getattr(toolset, route, None)):
        return getattr(toolset, route)

    if route:
        bound = ctx.bindings.get(route)
        if callable(bound):
            return bound
    if isinstance(inp, Mapping) and callable(inp.get("fn")):
        return inp["fn"]
    return None


def Invoke(
    kind: str = "local",
    *,
    fn: Callable[..., Any] | None = None,
    argv: Sequence[str] | None = None,
    url: str | None = None,
    route: str | None = None,
    from_route: bool = False,
    toolset: Any = None,
    prompt: str | None = None,
    opaque_s0_leaf: bool = False,
    effect_row: str | None = None,
    io_schema: dict[str, Any] | None = None,
    idempotent: bool = False,
    shell: bool = False,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Invoke primitive for local, process, and HTTP execution."""
    if kind not in _VALID_INVOKE_KINDS:
        raise AlgebraCompileError(
            f"Invalid Invoke kind {kind!r}; expected one of {sorted(_VALID_INVOKE_KINDS)}"
        )

    _validate_opaque_s0_leaf(opaque_s0_leaf, effect_row, io_schema)

    normalized_argv: list[str] | None = None
    if kind == "process":
        if shell:
            raise AlgebraCompileError("Invoke(kind='process') forbids shell=True")
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)) or not argv:
            raise AlgebraCompileError(
                "Invoke(kind='process') requires argv to be a non-empty list or tuple of strings"
            )
        if not all(isinstance(part, str) and part for part in argv):
            raise AlgebraCompileError(
                "Invoke(kind='process') requires every argv element to be a non-empty string"
            )
        normalized_argv = list(argv)

    op_name = f"invoke:{kind}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        target_route = route
        if from_route and isinstance(inp, Mapping):
            target_route = str(inp.get("route") or inp.get("ref") or target_route or "")

        try:
            if kind == "local":
                callable_fn = fn or _lookup_toolset_callable(toolset, target_route, inp, ctx)
                if callable_fn is None:
                    res: AlgebraicResult[Any] = AlgebraicResult(
                        value=None,
                        ok=False,
                        provenance=meta.provenance,
                        verdict="VIOLATION",
                        error=f"No local callable found for route={target_route!r}",
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                    _record_trace(ctx, op_name, res)
                    return res

                raw_out = _call_with_optional_ctx(callable_fn, inp, ctx)
                if isinstance(raw_out, AlgebraicResult):
                    _record_trace(ctx, op_name, raw_out)
                    return raw_out
                res = AlgebraicResult(
                    value=raw_out,
                    ok=True,
                    provenance=meta.provenance,
                    verdict="ALIGNED",
                    evidence_refs=(f"invoke:local:{target_route or getattr(callable_fn, '__name__', 'fn')}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if kind == "process":
                assert normalized_argv is not None
                completed = subprocess.run(
                    normalized_argv,
                    shell=False,
                    capture_output=True,
                    text=False,
                    check=False,
                    **_windows_subprocess_kwargs(),
                )
                stdout_text = (completed.stdout or b"").decode("utf-8", errors="strict")
                stderr_text = (completed.stderr or b"").decode("utf-8", errors="replace")
                ok = completed.returncode == 0
                payload = {
                    "returncode": completed.returncode,
                    "stdout": stdout_text,
                    "stderr": stderr_text,
                    "argv": normalized_argv,
                    "idempotent": idempotent,
                }
                res = AlgebraicResult(
                    value=payload,
                    ok=ok,
                    provenance="live_execution",
                    verdict="ALIGNED" if ok else "VIOLATION",
                    evidence_refs=(f"invoke:process:{normalized_argv[0]}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    error=None if ok else (stderr_text.strip() or f"exit_code={completed.returncode}"),
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            # kind == "http"
            target_url = url
            if target_url is None and isinstance(inp, Mapping):
                target_url = inp.get("url")
            if ctx.router is not None and hasattr(ctx.router, "invoke_http"):
                raw_out = ctx.router.invoke_http(
                    url=target_url,
                    route=target_route,
                    payload=inp,
                    prompt=prompt,
                    idempotent=idempotent,
                    ctx=ctx,
                )
                if isinstance(raw_out, AlgebraicResult):
                    _record_trace(ctx, op_name, raw_out)
                    return raw_out
                if isinstance(raw_out, Mapping) and (
                    raw_out.get("ok") is False
                    or str(raw_out.get("status", "")).lower() == "intelligence_unavailable"
                    or str(raw_out.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
                ):
                    res = AlgebraicResult(
                        value=raw_out,
                        ok=False,
                        provenance="intelligence_unavailable",
                        verdict="INTELLIGENCE_UNAVAILABLE",
                        error=str(
                            raw_out.get("error")
                            or raw_out.get("reason")
                            or "HTTP intelligence unavailable"
                        ),
                        evidence_refs=(f"invoke:http:{target_url or target_route or 'router'}",),
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                    _record_trace(ctx, op_name, res)
                    return res
                res = AlgebraicResult(
                    value=raw_out,
                    ok=True,
                    provenance="live_execution",
                    verdict="ALIGNED",
                    evidence_refs=(f"invoke:http:{target_url or target_route or 'router'}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if ctx.router is not None and hasattr(ctx.router, "invoke"):
                raw_out = ctx.router.invoke(
                    kind="http",
                    url=target_url,
                    route=target_route,
                    payload=inp,
                    prompt=prompt,
                    ctx=ctx,
                )
                if isinstance(raw_out, AlgebraicResult):
                    _record_trace(ctx, op_name, raw_out)
                    return raw_out
                if isinstance(raw_out, Mapping) and (
                    raw_out.get("ok") is False
                    or str(raw_out.get("status", "")).lower() == "intelligence_unavailable"
                    or str(raw_out.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
                ):
                    res = AlgebraicResult(
                        value=raw_out,
                        ok=False,
                        provenance="intelligence_unavailable",
                        verdict="INTELLIGENCE_UNAVAILABLE",
                        error=str(
                            raw_out.get("error")
                            or raw_out.get("reason")
                            or "HTTP intelligence unavailable"
                        ),
                        evidence_refs=(f"invoke:http:{target_url or target_route or 'router'}",),
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                    _record_trace(ctx, op_name, res)
                    return res
                res = AlgebraicResult(
                    value=raw_out,
                    ok=True,
                    provenance="live_execution",
                    verdict="ALIGNED",
                    evidence_refs=(f"invoke:http:{target_url or target_route or 'router'}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            res = AlgebraicResult(
                value={"url": target_url, "route": target_route, "executed": False},
                ok=False,
                provenance="intelligence_unavailable",
                verdict="INTELLIGENCE_UNAVAILABLE",
                error="No HTTP router attached to ExecContext",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res
        except Exception as exc:  # noqa: BLE001
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance=meta.provenance,
                verdict="VIOLATION",
                error=f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

    invoke_expr: dict[str, Any] = {"op": "invoke", "kind": kind}
    if normalized_argv is not None:
        invoke_expr["argv"] = list(normalized_argv)
    elif argv is not None and isinstance(argv, (list, tuple)):
        invoke_expr["argv"] = [str(part) for part in argv]
    if url is not None:
        invoke_expr["url"] = url
    if route is not None:
        invoke_expr["route"] = route
    if from_route:
        invoke_expr["from_route"] = True
    if prompt is not None:
        invoke_expr["prompt"] = prompt
    if opaque_s0_leaf:
        invoke_expr["opaque_s0_leaf"] = True
    if effect_row is not None:
        invoke_expr["effect_row"] = effect_row
    if io_schema is not None:
        invoke_expr["io_schema"] = io_schema
    if idempotent:
        invoke_expr["idempotent"] = True
    return Comb(_run, op=op_name, meta=meta, expr_dict=invoke_expr)


def Resolve(
    variant: str = "ability",
    *,
    need: str | None = None,
    ref: str | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Resolve primitive for ability routing and context lookups."""
    if variant not in _VALID_RESOLVE_VARIANTS:
        raise AlgebraCompileError(
            f"Invalid Resolve variant {variant!r}; expected one of {sorted(_VALID_RESOLVE_VARIANTS)}"
        )

    op_name = f"resolve:{variant}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        query = need or ref or inp

        if variant == "ability":
            if ctx.router is not None and hasattr(ctx.router, "resolve"):
                resolved = ctx.router.resolve(query)
                res = AlgebraicResult(
                    value=resolved,
                    ok=True,
                    provenance="s2_router",
                    verdict="ALIGNED",
                    evidence_refs=(f"resolve:ability:{query}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            res = AlgebraicResult(
                value={"need": need or (query if isinstance(query, str) else None), "ref": ref, "resolved": False},
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"resolve:ability:unresolved:{query}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        # variant == "context"
        key = str(query) if query is not None else ""
        if key in ctx.bindings:
            val: Any = ctx.bindings[key]
            found = True
        elif key in ctx.inputs:
            val = ctx.inputs[key]
            found = True
        elif ctx.registry is not None:
            if isinstance(ctx.registry, Mapping) and key in ctx.registry:
                val = ctx.registry[key]
                found = True
            elif hasattr(ctx.registry, "get"):
                val = ctx.registry.get(key)
                found = val is not None
            else:
                val = getattr(ctx.registry, key, None)
                found = val is not None
        else:
            val = None
            found = False

        res = AlgebraicResult(
            value=val,
            ok=found,
            provenance="s0_deterministic",
            verdict="ALIGNED" if found else "VIOLATION",
            evidence_refs=(f"resolve:context:{key}",),
            error=None if found else f"Context key not found: {key!r}",
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    resolve_expr: dict[str, Any] = {"op": "resolve", "variant": variant}
    if need is not None:
        resolve_expr["need"] = need
    if ref is not None:
        resolve_expr["ref"] = ref
    return Comb(_run, op=op_name, meta=meta, expr_dict=resolve_expr)


def Encode(
    codec: str = "json",
    *,
    schema: dict[str, Any] | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Encode primitive supporting json, b64/image_b64, query_norm, and passthrough."""
    op_name = f"encode:{codec}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        try:
            if codec == "json":
                value: Any = json.dumps(inp, sort_keys=True, ensure_ascii=False, default=str)
            elif codec in ("b64", "image_b64"):
                raw = inp if isinstance(inp, (bytes, bytearray)) else str(inp).encode("utf-8")
                value = base64.b64encode(bytes(raw)).decode("ascii")
            elif codec == "query_norm":
                value = " ".join(str(inp).strip().lower().split())
            elif codec == "passthrough":
                value = inp
            else:
                raise AlgebraCompileError(f"Unsupported Encode codec {codec!r}")

            res = AlgebraicResult(
                value=value,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"encode:{codec}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
        except Exception as exc:  # noqa: BLE001
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
        _record_trace(ctx, op_name, res)
        return res

    encode_expr: dict[str, Any] = {"op": "encode", "codec": codec}
    if schema is not None:
        encode_expr["schema"] = schema
    return Comb(_run, op=op_name, meta=meta, expr_dict=encode_expr)


def Decode(
    codec: str = "json",
    *,
    schema: dict[str, Any] | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Decode primitive supporting json, b64/image_b64, query_norm, and passthrough."""
    op_name = f"decode:{codec}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        try:
            if codec == "json":
                value: Any = json.loads(inp) if isinstance(inp, (str, bytes, bytearray)) else inp
            elif codec == "b64":
                raw = inp if isinstance(inp, (bytes, bytearray)) else str(inp).encode("ascii")
                value = base64.b64decode(bytes(raw)).decode("utf-8")
            elif codec == "image_b64":
                raw = inp if isinstance(inp, (bytes, bytearray)) else str(inp).encode("ascii")
                value = base64.b64decode(bytes(raw))
            elif codec == "query_norm":
                value = " ".join(str(inp).strip().lower().split())
            elif codec == "passthrough":
                value = inp
            else:
                raise AlgebraCompileError(f"Unsupported Decode codec {codec!r}")

            res = AlgebraicResult(
                value=value,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"decode:{codec}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
        except Exception as exc:  # noqa: BLE001
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
        _record_trace(ctx, op_name, res)
        return res

    decode_expr: dict[str, Any] = {"op": "decode", "codec": codec}
    if schema is not None:
        decode_expr["schema"] = schema
    return Comb(_run, op=op_name, meta=meta, expr_dict=decode_expr)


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


def Store(
    op: str = "get",
    *,
    key: str | None = None,
    ttl_s: float | None = None,
    invalidation_hook: Callable[[str, Any, ExecContext], bool] | None = None,
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Store primitive with TTL, invalidation hook, and Merkle digest check (GEN3-FM-08)."""
    if op not in _VALID_STORE_OPS:
        raise AlgebraCompileError(
            f"Invalid Store op {op!r}; expected one of {sorted(_VALID_STORE_OPS)}"
        )

    op_name = f"store:{op}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        backing = ctx.store if ctx.store is not None else ctx.bindings.setdefault("_store", {})
        entry_key = key
        if entry_key is None:
            if isinstance(inp, Mapping) and "key" in inp:
                entry_key = str(inp["key"])
            elif isinstance(inp, str):
                entry_key = inp
            else:
                entry_key = "_default"

        now = time.time()
        current_digest = _merkle_digest(ctx.merkle_state)

        if op == "get":
            entry = backing.get(entry_key)
            if entry is None:
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"store:get:miss:{entry_key}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            is_wrapped = isinstance(entry, Mapping) and "_algebra_entry" in entry
            stored_val = entry["value"] if is_wrapped else entry
            stored_exp = entry.get("expires_at") if is_wrapped else None
            stored_digest = entry.get("merkle_digest") if is_wrapped else None

            if stored_exp is not None and now > float(stored_exp):
                backing.pop(entry_key, None)
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"store:get:expired:{entry_key}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if current_digest is not None and stored_digest is not None and stored_digest != current_digest:
                backing.pop(entry_key, None)
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"store:get:merkle_stale:{entry_key}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            if invalidation_hook is not None and invalidation_hook(entry_key, stored_val, ctx):
                backing.pop(entry_key, None)
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"store:get:invalidated:{entry_key}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res

            res = AlgebraicResult(
                value=stored_val,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"store:get:hit:{entry_key}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if op in ("put", "pin", "receipt", "memory"):
            expires_at = (now + ttl_s) if ttl_s is not None else None
            backing[entry_key] = {
                "_algebra_entry": True,
                "op": op,
                "value": inp,
                "stored_at": now,
                "expires_at": expires_at,
                "merkle_digest": current_digest,
            }
            res = AlgebraicResult(
                value=inp,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"store:{op}:{entry_key}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        # op == "cas"
        expected = inp.get("expected") if isinstance(inp, Mapping) else None
        new_value = inp.get("value") if isinstance(inp, Mapping) else inp
        existing = backing.get(entry_key)
        existing_val = (
            existing["value"]
            if isinstance(existing, Mapping) and "_algebra_entry" in existing
            else existing
        )
        if existing_val != expected:
            res = AlgebraicResult(
                value=existing_val,
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"CAS mismatch for key {entry_key!r}",
                evidence_refs=(f"store:cas:mismatch:{entry_key}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        backing[entry_key] = {
            "_algebra_entry": True,
            "op": "cas",
            "value": new_value,
            "stored_at": now,
            "expires_at": (now + ttl_s) if ttl_s is not None else None,
            "merkle_digest": current_digest,
        }
        res = AlgebraicResult(
            value=new_value,
            ok=True,
            provenance="s0_deterministic",
            verdict="ALIGNED",
            evidence_refs=(f"store:cas:ok:{entry_key}",),
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    store_expr: dict[str, Any] = {"op": "store", "store_op": op}
    if key is not None:
        store_expr["key"] = key
    if ttl_s is not None:
        store_expr["ttl_s"] = ttl_s
    return Comb(_run, op=op_name, meta=meta, expr_dict=store_expr)


def Fence(
    variant: str = "airlock",
    *,
    label: str = "untrusted",
    meta: MaturityMeta = _DEFAULT_META,
) -> Comb[Any, Any]:
    """Atomic Fence primitive enforcing airlock, redaction, nonce fencing, and injection scans."""
    if variant not in _VALID_FENCE_VARIANTS:
        raise AlgebraCompileError(
            f"Invalid Fence variant {variant!r}; expected one of {sorted(_VALID_FENCE_VARIANTS)}"
        )

    op_name = f"fence:{variant}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        if variant == "airlock":
            text = inp if isinstance(inp, str) else json.dumps(inp, sort_keys=True, default=str)
            try:
                check_airlock(text)
            except AirlockViolationError as exc:
                res = AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="s0_deterministic",
                    verdict="VIOLATION",
                    error=str(exc),
                    evidence_refs=("fence:airlock:blocked",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
                _record_trace(ctx, op_name, res)
                return res
            res = AlgebraicResult(
                value=inp,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=("fence:airlock:ok",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if variant == "redact":
            redacted = AirgapSafeMixin.redact_value(inp)
            res = AlgebraicResult(
                value=redacted,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=("fence:redact:ok",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if variant == "nonce":
            from smartscript_depot.agentic.safety import wrap_untrusted_nonce

            text = inp if isinstance(inp, str) else json.dumps(inp, sort_keys=True, default=str)
            wrapped, nonce = wrap_untrusted_nonce(text, label=label)
            res = AlgebraicResult(
                value={"wrapped": wrapped, "nonce": nonce, "label": label},
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=(f"fence:nonce:{label}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        if variant == "local_only":
            ctx.privacy = "local_only"
            res = AlgebraicResult(
                value=inp,
                ok=True,
                provenance="s0_deterministic",
                verdict="ALIGNED",
                evidence_refs=("fence:local_only:ok",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        # variant == "inject_scan"
        text = inp if isinstance(inp, str) else json.dumps(inp, sort_keys=True, default=str)
        hits = detect_prompt_injection(text)
        if hits:
            res = AlgebraicResult(
                value={"flagged": True, "hits": hits},
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"Prompt injection patterns detected: {', '.join(hits)}",
                evidence_refs=tuple(f"fence:inject_scan:{h}" for h in hits),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        fenced = fence_untrusted_content(text, label=label)
        res = AlgebraicResult(
            value=fenced,
            ok=True,
            provenance="s0_deterministic",
            verdict="ALIGNED",
            evidence_refs=("fence:inject_scan:clean",),
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    fence_expr: dict[str, Any] = {"op": "fence", "variant": variant, "label": label}
    return Comb(_run, op=op_name, meta=meta, expr_dict=fence_expr)
