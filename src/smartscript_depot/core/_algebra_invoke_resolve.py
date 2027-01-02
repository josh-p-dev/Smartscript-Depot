"""Invoke and Resolve atomic algebraic primitives for SmartScript-Depot."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core.algebra import (
    VALID_EFFECT_ROWS,
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _call_with_optional_ctx,
    _record_trace,
    _windows_subprocess_kwargs,
)

_DEFAULT_META = MaturityMeta()

_VALID_INVOKE_KINDS: frozenset[str] = frozenset({"http", "process", "local"})
_VALID_RESOLVE_VARIANTS: frozenset[str] = frozenset({"ability", "context"})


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


__all__ = [
    "Invoke",
    "Resolve",
    "_lookup_toolset_callable",
    "_validate_opaque_s0_leaf",
]
