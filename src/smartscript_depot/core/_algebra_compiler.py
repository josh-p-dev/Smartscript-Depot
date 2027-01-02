"""Expression compiler (v2.1 expr dicts -> live Comb graph) for SmartScript-Depot."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from smartscript_depot.core._algebra_combinators import (
    Branch,
    Compose,
    Fallback,
    FanOut,
    Filter,
    Map,
    Partial,
    Pipe,
    Recurse,
)
from smartscript_depot.core._algebra_primitives import (
    Decode,
    Encode,
    Fence,
    Invoke,
    Judge,
    Resolve,
    Store,
    Structurize,
)
from smartscript_depot.core.algebra import (
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _call_with_optional_ctx,
    _record_trace,
)


def _compile_meta(node: Mapping[str, Any]) -> MaturityMeta:
    raw = node.get("meta")
    if isinstance(raw, MaturityMeta):
        return raw
    if isinstance(raw, Mapping):
        return MaturityMeta.from_dict(raw)
    return MaturityMeta()


def _make_predicate(spec: Any) -> Comb[Any, Any] | Callable[..., Any]:
    if callable(spec):
        return spec
    if isinstance(spec, str) and spec.strip():
        key = spec.strip()
        return lambda inp: bool(inp.get(key)) if isinstance(inp, Mapping) else bool(getattr(inp, key, False))
    if isinstance(spec, Mapping):
        if "op" in spec:
            return compile_expr(dict(spec))
        if "key" in spec:
            key = str(spec["key"])
            if "equals" in spec:
                expected = spec["equals"]
                return lambda inp: (inp.get(key) if isinstance(inp, Mapping) else getattr(inp, key, None)) == expected
            return lambda inp: bool(inp.get(key) if isinstance(inp, Mapping) else getattr(inp, key, None))
    return lambda inp: bool(inp)


_EXPR_V1_CLAUSE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*(==|!=)\s*(.+?)\s*$"
)


def _parse_v1_literal(raw: str) -> Any:
    token = raw.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    lowered = token.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "none"):
        return None
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def _eval_v1_clause(clause: str, inp: Any) -> bool:
    match = _EXPR_V1_CLAUSE_RE.match(clause)
    if match:
        field_name, comparator, raw_rhs = match.groups()
        actual = (
            inp.get(field_name)
            if isinstance(inp, Mapping)
            else getattr(inp, field_name, None)
        )
        expected = _parse_v1_literal(raw_rhs)
        return actual == expected if comparator == "==" else actual != expected
    key = clause.strip()
    if not key:
        return True
    return bool(inp.get(key) if isinstance(inp, Mapping) else getattr(inp, key, False))


def _compile_expr_v1_guard(expr_dict: Mapping[str, Any], meta: MaturityMeta) -> Comb[Any, Any]:
    allow_raw = expr_dict.get("allow")
    allow_clauses = (
        [str(c) for c in allow_raw if isinstance(c, str) and c.strip()]
        if isinstance(allow_raw, Sequence) and not isinstance(allow_raw, (str, bytes))
        else []
    )
    op_name = "expr_guard:smartscript.expr.v1"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        passed = True if not allow_clauses else any(_eval_v1_clause(c, inp) for c in allow_clauses)
        res = AlgebraicResult(
            value=inp,
            ok=passed,
            provenance="s0_deterministic",
            verdict="ALIGNED" if passed else "VIOLATION",
            evidence_refs=(op_name,),
            latency_ms=(time.perf_counter() - start) * 1000.0,
            error=None if passed else f"Guard rejected input under {allow_clauses!r}",
            meta=meta,
        )
        _record_trace(ctx, op_name, res)
        return res

    return Comb(_run, op=op_name, meta=meta, expr_dict=dict(expr_dict))


def compile_expr(expr_dict: dict[str, Any]) -> Comb[Any, Any]:
    """Compile a v2.1 algebraic expression dictionary into a live Comb graph."""
    if not isinstance(expr_dict, Mapping):
        raise AlgebraCompileError(f"expr_dict must be a mapping, got {type(expr_dict).__name__}")

    op = str(expr_dict.get("op", "")).strip().lower()
    meta = _compile_meta(expr_dict)

    if not op and str(expr_dict.get("engine", "")).strip().lower() == "smartscript.expr.v1":
        return _compile_expr_v1_guard(expr_dict, meta)

    if op == "pipe":
        steps = expr_dict.get("steps") or expr_dict.get("children") or expr_dict.get("args")
        if isinstance(steps, list) and steps:
            compiled = compile_expr(steps[0])
            for step_spec in steps[1:]:
                compiled = Pipe(compiled, compile_expr(step_spec), meta=meta)
            return compiled
        if "left" in expr_dict and "right" in expr_dict:
            return Pipe(compile_expr(expr_dict["left"]), compile_expr(expr_dict["right"]), meta=meta)
        raise AlgebraCompileError(
            "pipe expression requires 'steps', 'children', 'args', or 'left'/'right'"
        )

    if op == "fanout":
        if "left" in expr_dict and "right" in expr_dict:
            return FanOut(compile_expr(expr_dict["left"]), compile_expr(expr_dict["right"]), meta=meta)
        branches = expr_dict.get("branches") or expr_dict.get("children") or expr_dict.get("args")
        if isinstance(branches, list) and len(branches) >= 2:
            compiled = FanOut(compile_expr(branches[0]), compile_expr(branches[1]), meta=meta)
            for branch in branches[2:]:
                compiled = FanOut(compiled, compile_expr(branch), meta=meta)
            return compiled
        raise AlgebraCompileError(
            "fanout expression requires 'left'/'right' or >=2 'branches'/'children'/'args'"
        )

    if op == "map":
        inner_spec = expr_dict.get("inner") or expr_dict.get("body") or expr_dict.get("fn")
        if not isinstance(inner_spec, Mapping):
            raise AlgebraCompileError("map expression requires 'inner', 'body', or 'fn' mapping")
        return Map(compile_expr(dict(inner_spec)), max_workers=expr_dict.get("max_workers"), meta=meta)

    if op == "filter":
        pred_spec = expr_dict.get("pred") or expr_dict.get("predicate")
        if pred_spec is None:
            raise AlgebraCompileError("filter expression requires 'pred' or 'predicate'")
        return Filter(_make_predicate(pred_spec), meta=meta)

    if op == "branch":
        pred_spec = expr_dict.get("pred") or expr_dict.get("predicate") or expr_dict.get("condition")
        on_true_spec = expr_dict.get("on_true") or expr_dict.get("then")
        on_false_spec = expr_dict.get("on_false") or expr_dict.get("else")
        if pred_spec is None or not isinstance(on_true_spec, Mapping):
            raise AlgebraCompileError("branch expression requires 'pred'/'condition' and 'on_true'/'then'")
        on_false_comb = compile_expr(dict(on_false_spec)) if isinstance(on_false_spec, Mapping) else None
        return Branch(_make_predicate(pred_spec), compile_expr(dict(on_true_spec)), on_false_comb, meta=meta)

    if op == "recurse":
        step_spec = expr_dict.get("step") or expr_dict.get("body")
        stop_spec = expr_dict.get("stop_when")
        if not isinstance(step_spec, Mapping):
            raise AlgebraCompileError("recurse expression requires 'step' or 'body' mapping")
        return Recurse(
            compile_expr(dict(step_spec)),
            stop_when=_make_predicate(stop_spec) if stop_spec is not None else None,
            max_depth=int(expr_dict.get("max_depth", 16)),
            max_budget_usd=expr_dict.get("max_budget_usd"),
            deadline_s=expr_dict.get("deadline_s"),
            meta=meta,
        )

    if op == "invoke":
        fn = expr_dict.get("fn")
        target_name = expr_dict.get("target")
        if fn is None and isinstance(target_name, str) and target_name.strip() and not expr_dict.get("route"):
            _target = target_name.strip()

            def _declarative_local(inp: Any, ctx: ExecContext, *, _t: str = _target) -> Any:
                bound = ctx.bindings.get(_t)
                if callable(bound):
                    return _call_with_optional_ctx(bound, inp, ctx)
                return {"target": _t, "input": inp, "ok": True}

            fn = _declarative_local
        return Invoke(
            kind=str(expr_dict.get("kind", "local")).strip().lower(),
            fn=fn,
            argv=expr_dict.get("argv"),
            url=expr_dict.get("url"),
            route=expr_dict.get("route"),
            from_route=bool(expr_dict.get("from_route", False)),
            toolset=expr_dict.get("toolset"),
            prompt=expr_dict.get("prompt"),
            opaque_s0_leaf=bool(expr_dict.get("opaque_s0_leaf", False)),
            effect_row=expr_dict.get("effect_row"),
            io_schema=expr_dict.get("io_schema"),
            idempotent=bool(expr_dict.get("idempotent", False)),
            shell=bool(expr_dict.get("shell", False)),
            meta=meta,
        )

    if op == "resolve":
        return Resolve(
            variant=str(expr_dict.get("variant", "ability")).strip().lower(),
            need=expr_dict.get("need"),
            ref=expr_dict.get("ref"),
            meta=meta,
        )

    if op == "encode":
        return Encode(
            codec=str(expr_dict.get("codec", "json")).strip().lower(),
            schema=expr_dict.get("schema"),
            meta=meta,
        )

    if op == "decode":
        return Decode(
            codec=str(expr_dict.get("codec", "json")).strip().lower(),
            schema=expr_dict.get("schema"),
            meta=meta,
        )

    if op == "judge":
        schema_name = expr_dict.get("schema")
        fallback_fn = expr_dict.get("fallback_fn")
        require_intel = bool(expr_dict.get("require_intelligence", False))
        if fallback_fn is None and schema_name is not None and not require_intel:

            def _default_judge_fallback(inp: Any, _s: Any = schema_name) -> dict[str, Any]:
                return {"schema": _s, "input": inp, "ok": True}

            fallback_fn = _default_judge_fallback
        return Judge(
            wire_type=str(expr_dict.get("wire_type", "choice")).strip().lower(),
            prompt=str(expr_dict.get("prompt") or schema_name or ""),
            options=expr_dict.get("options"),
            require_intelligence=require_intel,
            fallback_fn=fallback_fn,
            meta=meta,
        )

    if op == "structurize":
        return Structurize(
            schema=expr_dict.get("schema"),
            strict=bool(expr_dict.get("strict", True)),
            meta=meta,
        )

    if op == "store":
        key_val = expr_dict.get("key")
        if "receipt" in str(expr_dict.get("label", "")).lower() or (
            isinstance(key_val, str) and ":last_" in key_val
        ):
            default_store_op = "receipt"
        elif "target" in expr_dict and "key" not in expr_dict:
            default_store_op = "put"
        else:
            default_store_op = "get"
        return Store(
            op=str(expr_dict.get("store_op") or expr_dict.get("variant") or default_store_op)
            .strip()
            .lower(),
            key=key_val or expr_dict.get("target"),
            ttl_s=expr_dict.get("ttl_s"),
            invalidation_hook=expr_dict.get("invalidation_hook"),
            meta=meta,
        )

    if op == "fence":
        fence_comb = Fence(
            variant=str(
                expr_dict.get("variant")
                or expr_dict.get("mode")
                or expr_dict.get("guard")
                or "airlock"
            )
            .strip()
            .lower(),
            label=str(expr_dict.get("label") or expr_dict.get("name") or "untrusted"),
            meta=meta,
        )
        body = expr_dict.get("body")
        if isinstance(body, Mapping) and "op" in body:
            return Pipe(fence_comb, compile_expr(dict(body)), meta=meta)
        return fence_comb

    if op == "ref":
        ref = expr_dict.get("ref") or expr_dict.get("uri")
        if not isinstance(ref, str) or not ref.strip():
            raise AlgebraCompileError("ref expression requires a non-empty 'ref' or 'uri'")
        return Compose(
            variant="call",
            ref=ref.strip(),
            stage=expr_dict.get("stage"),
            label=expr_dict.get("label"),
            fallback_ref=expr_dict.get("fallback_ref"),
            meta=meta,
        )

    if op == "call":
        ref = expr_dict.get("ref") or expr_dict.get("uri")
        if isinstance(ref, str) and ref.startswith("depot://"):
            return Compose(variant="call", ref=ref, meta=meta)
        target_name = expr_dict.get("step_op") or expr_dict.get("target") or ref
        fn = expr_dict.get("fn")
        if fn is None and isinstance(target_name, str) and target_name.strip():
            _target = target_name.strip()

            def _declarative_call(inp: Any, ctx: ExecContext, *, _t: str = _target) -> Any:
                bound = ctx.bindings.get(_t)
                if callable(bound):
                    return _call_with_optional_ctx(bound, inp, ctx)
                return {"target": _t, "input": inp, "ok": True}

            fn = _declarative_call
        return Invoke(
            kind="local",
            fn=fn,
            route=expr_dict.get("route"),
            meta=meta,
        )

    if op == "fallback":
        primary_spec = expr_dict.get("primary") or expr_dict.get("left")
        fallback_spec = expr_dict.get("fallback") or expr_dict.get("right")
        if not isinstance(primary_spec, Mapping) or not isinstance(fallback_spec, Mapping):
            raise AlgebraCompileError(
                "fallback expression requires 'primary'/'left' and 'fallback'/'right' mappings"
            )
        return Fallback(
            compile_expr(dict(primary_spec)),
            compile_expr(dict(fallback_spec)),
            meta=meta,
        )

    if op == "partial":
        target_spec = expr_dict.get("fn") or expr_dict.get("target") or expr_dict.get("body")
        bound_raw = expr_dict.get("kwargs") or expr_dict.get("params") or {}
        bound = dict(bound_raw) if isinstance(bound_raw, Mapping) else {}
        if isinstance(target_spec, Mapping) and "op" in target_spec:
            inner = compile_expr(dict(target_spec))
        else:
            inner = Compose(
                variant="call",
                ref=expr_dict.get("ref"),
                target=target_spec,
                meta=meta,
            )
        return Partial(inner, **bound)

    if op == "compose":
        target_spec = expr_dict.get("target")
        target: Any = compile_expr(dict(target_spec)) if isinstance(target_spec, Mapping) and "op" in target_spec else target_spec
        return Compose(
            variant=str(expr_dict.get("variant", "call")).strip().lower(),
            ref=expr_dict.get("ref"),
            target=target,
            stage=expr_dict.get("stage"),
            label=expr_dict.get("label"),
            fallback_ref=expr_dict.get("fallback_ref"),
            meta=meta,
        )

    raise AlgebraCompileError(f"Unsupported expression op {op!r}")
