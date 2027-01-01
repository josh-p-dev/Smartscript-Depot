"""Pure stdlib fractal algebraic core for SmartScript-Depot."""

from __future__ import annotations

import base64
import concurrent.futures
import copy
import hashlib
import heapq
import inspect
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, Literal, Protocol, TypeVar, runtime_checkable

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
    fence_untrusted_content,
)
from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.core.composition_algebra_gate import (
    AlgebraLawReceipt,
    CompositionAlgebraLawError,
    verify_pack_composition_algebra,
)
from smartscript_depot.core.mixins import AirgapSafeMixin

Stage = Literal[0, 1, 2, 3]
Provenance = Literal[
    "s0_deterministic",
    "s1_gate",
    "s1_jev_live",
    "s2_router",
    "s2_openrouter_live",
    "s2_5_harness_live",
    "live_execution",
    "intelligence_unavailable",
]
try:
    from smartscript_depot.core.effects import (
        CANONICAL_EFFECTS,
        VALID_EFFECT_ROWS,
        EffectRow,
    )
except ImportError:
    CANONICAL_EFFECTS: frozenset[str] = frozenset(
        {"read_only", "fs_write", "net", "process", "secret_access"}
    )
    VALID_EFFECT_ROWS: frozenset[str] = CANONICAL_EFFECTS
    EffectRow = Literal["read_only", "fs_write", "net", "process", "secret_access"]

_VALID_INVOKE_KINDS: frozenset[str] = frozenset({"http", "process", "local"})
_VALID_RESOLVE_VARIANTS: frozenset[str] = frozenset({"ability", "context"})
_VALID_WIRE_TYPES: frozenset[str] = frozenset({"noul", "choice", "score", "box"})
_VALID_STORE_OPS: frozenset[str] = frozenset({"get", "put", "cas", "pin", "receipt", "memory"})
_VALID_FENCE_VARIANTS: frozenset[str] = frozenset(
    {"airlock", "redact", "nonce", "inject_scan", "local_only"}
)
_VALID_COMPOSE_VARIANTS: frozenset[str] = frozenset({"call", "extend", "mixin"})

_VERDICT_SEVERITY: dict[str, int] = {
    "ALIGNED": 0,
    "ESCALATE_TO_CURIOUS_S2": 1,
    "NEEDS_WORK": 2,
    "ESCALATE_TO_S2B": 2,
    "UNRESOLVED_REF": 3,
    "INTELLIGENCE_UNAVAILABLE": 3,
    "VIOLATION": 4,
}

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

TIn = TypeVar("TIn")
TOut = TypeVar("TOut")
P = TypeVar("P")
I_contra = TypeVar("I_contra", contravariant=True)
O_co = TypeVar("O_co", covariant=True)


class AlgebraCompileError(ValueError):
    """Raised when an algebraic primitive or expression fails compile-time gates."""


def _worst_verdict(left: str, right: str) -> str:
    """Reduce two alignment verdicts using G8 severity ordering."""
    left_rank = _VERDICT_SEVERITY.get(left, 3)
    right_rank = _VERDICT_SEVERITY.get(right, 3)
    return left if left_rank >= right_rank else right


def _merge_evidence(left: tuple[str, ...], right: tuple[str, ...]) -> tuple[str, ...]:
    """Merge evidence reference tuples while preserving order and uniqueness."""
    seen: set[str] = set()
    merged: list[str] = []
    for ref in (*left, *right):
        if ref and ref not in seen:
            seen.add(ref)
            merged.append(ref)
    return tuple(merged)


def _merkle_digest(merkle_state: Any) -> str | None:
    """Extract a stable digest string from ctx.merkle_state if present."""
    if merkle_state is None:
        return None
    if isinstance(merkle_state, str):
        return merkle_state
    for attr in ("root", "digest", "root_hash", "sha256"):
        val = getattr(merkle_state, attr, None)
        if isinstance(val, str) and val:
            return val
    if isinstance(merkle_state, Mapping):
        for key in ("root", "digest", "root_hash", "sha256"):
            val = merkle_state.get(key)
            if isinstance(val, str) and val:
                return val
    digest_fn = getattr(merkle_state, "compute_root", None)
    if callable(digest_fn):
        res = digest_fn()
        if isinstance(res, str):
            return res
    try:
        raw = canonical_json_bytes(merkle_state)
    except (TypeError, ValueError):
        raw = repr(merkle_state).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _windows_subprocess_kwargs() -> dict[str, Any]:
    """Return silent subprocess kwargs on Windows to prevent console window flashing."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _call_with_optional_ctx(fn: Callable[..., Any], inp: Any, ctx: ExecContext) -> Any:
    """Invoke a callable as fn(inp, ctx) if it accepts two positional args, else fn(inp)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        try:
            return fn(inp, ctx)
        except TypeError:
            return fn(inp)

    params = list(sig.parameters.values())
    has_varargs = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if has_varargs or len(pos_params) >= 2:
        return fn(inp, ctx)
    if len(pos_params) == 1:
        return fn(inp)
    return fn()


def _record_trace(ctx: ExecContext, op: str, res: AlgebraicResult[Any]) -> None:
    """Append a compact structured trace entry to ExecContext."""
    ctx.trace.append(
        {
            "op": op,
            "ok": res.ok,
            "verdict": res.verdict,
            "provenance": res.provenance,
            "cost_usd": res.cost_usd,
            "latency_ms": round(res.latency_ms, 3),
            "evidence_count": len(res.evidence_refs),
            "error": res.error,
        }
    )


def _charge_budget(ctx: ExecContext, cost_usd: float) -> None:
    if ctx.budget_remaining_usd is not None and cost_usd:
        ctx.budget_remaining_usd = max(0.0, ctx.budget_remaining_usd - cost_usd)


@dataclass(frozen=True)
class MaturityMeta:
    """Lifecycle and provenance metadata attached to primitives and results."""

    stage: Stage = 0
    provenance: Provenance = "s0_deterministic"
    fallback_ref: str | None = None
    usage_count: int = 0
    expiry: str | None = None
    reason: str = ""
    created_utc: str = ""
    expiry_utc: str | None = None
    gc_policy: str = ""

    def __post_init__(self) -> None:
        if self.expiry is None and self.expiry_utc is not None:
            object.__setattr__(self, "expiry", self.expiry_utc)
        if self.expiry_utc is None and self.expiry is not None:
            object.__setattr__(self, "expiry_utc", self.expiry)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "stage": self.stage,
            "provenance": self.provenance,
            "fallback_ref": self.fallback_ref,
            "usage_count": self.usage_count,
            "expiry": self.expiry,
            "reason": self.reason,
        }
        if self.created_utc:
            data["created_utc"] = self.created_utc
        if self.expiry_utc is not None:
            data["expiry_utc"] = self.expiry_utc
        if self.gc_policy:
            data["gc_policy"] = self.gc_policy
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MaturityMeta:
        raw_stage = data.get("stage", 0)
        stage_val = int(raw_stage) if raw_stage in (0, 1, 2, 3, "0", "1", "2", "3") else 0
        raw_prov = str(data.get("provenance", "s0_deterministic"))
        valid_provs = {
            "s0_deterministic",
            "s1_gate",
            "s1_jev_live",
            "s2_router",
            "s2_openrouter_live",
            "s2_5_harness_live",
            "live_execution",
            "intelligence_unavailable",
        }
        prov_val: Provenance = raw_prov if raw_prov in valid_provs else "s0_deterministic"  # type: ignore[assignment]
        fallback = data.get("fallback_ref")
        expiry = data.get("expiry")
        expiry_utc = data.get("expiry_utc")
        return cls(
            stage=stage_val,  # type: ignore[arg-type]
            provenance=prov_val,
            fallback_ref=str(fallback) if fallback is not None else None,
            usage_count=int(data.get("usage_count", 0)),
            expiry=str(expiry) if expiry is not None else None,
            reason=str(data.get("reason", "")),
            created_utc=str(data.get("created_utc", "")),
            expiry_utc=str(expiry_utc) if expiry_utc is not None else None,
            gc_policy=str(data.get("gc_policy", "")),
        )


@dataclass(frozen=True)
class AlgebraicResult(Generic[TOut]):
    """Immutable result envelope returned by every algebraic primitive and combinator."""

    value: TOut
    ok: bool = True
    provenance: Provenance = "s0_deterministic"
    verdict: str = "ALIGNED"
    evidence_refs: tuple[str, ...] = ()
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    error: str | None = None
    meta: MaturityMeta = field(default_factory=MaturityMeta)


@dataclass
class ExecContext:
    """Mutable execution context threaded through algebraic combinator runs."""

    inputs: dict[str, Any] = field(default_factory=dict)
    bindings: dict[str, Any] = field(default_factory=dict)
    trace: list[dict[str, Any]] = field(default_factory=list)
    budget_remaining_usd: float | None = None
    privacy: str = "cloud_ok"
    depth: int = 0
    max_depth: int = 16
    router: Any = None
    registry: Any = None
    store: Any = None
    merkle_state: Any = None
    resolver: Any = None
    manifest: Any = None


@runtime_checkable
class Primitive(Protocol[I_contra, O_co]):
    """Structural protocol for an algebraic primitive."""

    op: str
    meta: MaturityMeta

    def __call__(self, inp: I_contra, ctx: ExecContext) -> AlgebraicResult[O_co]: ...


class Comb(Generic[TIn, TOut]):
    """Composable wrapper around a Primitive callable supporting >> and | operators."""

    def __init__(
        self,
        fn: Callable[[TIn, ExecContext], AlgebraicResult[TOut]],
        op: str = "comb",
        meta: MaturityMeta = MaturityMeta(),
        expr_dict: dict[str, Any] | None = None,
    ) -> None:
        self.fn = fn
        self.op = op
        self.meta = meta
        self._expr_dict: dict[str, Any] | None = (
            copy.deepcopy(expr_dict) if expr_dict is not None else None
        )

    def to_expr(self) -> dict[str, Any]:
        if self._expr_dict is not None:
            return copy.deepcopy(self._expr_dict)
        return {"op": self.op}

    def or_else(self, fallback: Comb[TIn, Any]) -> Comb[TIn, Any]:
        return Fallback(self, fallback)

    def __call__(self, inp: TIn, ctx: ExecContext | None = None) -> AlgebraicResult[TOut]:
        active_ctx = ctx if ctx is not None else ExecContext()
        result = self.fn(inp, active_ctx)
        if not isinstance(result, AlgebraicResult):
            result = AlgebraicResult(value=result, meta=self.meta, provenance=self.meta.provenance)
        return result

    def __rshift__(self, other: Comb[TOut, P]) -> Comb[TIn, P]:
        return Pipe(self, other)

    def __or__(self, other: Comb[TIn, P]) -> Comb[TIn, tuple[TOut, P]]:
        return FanOut(self, other)

    def __repr__(self) -> str:
        return f"Comb(op={self.op!r}, stage={self.meta.stage})"


def ctx_var(key: str, default: Any = None) -> Comb[Any, Any]:
    """Return a combinator that reads a key from ctx.inputs or ctx.bindings."""

    def _run(_inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        if key in ctx.bindings:
            return AlgebraicResult(value=ctx.bindings[key])
        if key in ctx.inputs:
            return AlgebraicResult(value=ctx.inputs[key])
        return AlgebraicResult(value=default)

    return Comb(_run, op=f"ctx_var:{key}")


def from_output(key: str, default: Any = None) -> Comb[Any, Any]:
    """Return a combinator that reads a key from a mapping input (or object attribute)."""

    def _run(inp: Any, _ctx: ExecContext) -> AlgebraicResult[Any]:
        if isinstance(inp, Mapping):
            return AlgebraicResult(value=inp.get(key, default))
        return AlgebraicResult(value=getattr(inp, key, default))

    return Comb(_run, op=f"from_output:{key}")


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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(stage=1, provenance="s1_gate"),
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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(),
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
    meta: MaturityMeta = MaturityMeta(),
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


def Compose(
    variant: str = "call",
    *,
    ref: str | None = None,
    target: Comb[Any, Any] | Callable[..., Any] | None = None,
    stage: str | None = None,
    label: str | None = None,
    fallback_ref: str | None = None,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[Any, Any]:
    """Atomic Compose primitive with cycle detection over ctx.bindings['_compose_stack']."""
    if variant not in _VALID_COMPOSE_VARIANTS:
        raise AlgebraCompileError(
            f"Invalid Compose variant {variant!r}; expected one of {sorted(_VALID_COMPOSE_VARIANTS)}"
        )

    op_name = f"compose:{variant}"

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start = time.perf_counter()
        frame_id = ref or getattr(target, "op", None) or getattr(target, "__name__", None) or "anonymous"
        stack: tuple[str, ...] = tuple(ctx.bindings.get("_compose_stack", ()))

        if frame_id in stack:
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="VIOLATION",
                error=f"Compose cycle detected for ref={frame_id!r}",
                evidence_refs=(f"compose:cycle:{frame_id}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        resolved_target = target
        if resolved_target is None and ref is not None:
            if ref in ctx.bindings:
                resolved_target = ctx.bindings[ref]
            elif ctx.resolver is not None:
                resolved_target = ctx.resolver.resolve(
                    ref,
                    ctx=ctx,
                    stage=stage,
                    label=label,
                    fallback_ref=fallback_ref,
                )
            elif ctx.registry is not None:
                if isinstance(ctx.registry, Mapping) and ref in ctx.registry:
                    resolved_target = ctx.registry[ref]
                elif hasattr(ctx.registry, "get"):
                    resolved_target = ctx.registry.get(ref)
                if resolved_target is None:
                    from smartscript_depot.core.ref_resolver import StepRefResolver

                    resolver = StepRefResolver(
                        registry=ctx.registry,
                        router=ctx.router,
                        manifest=ctx.manifest,
                        bindings=ctx.bindings,
                    )
                    resolved_target = resolver.resolve(
                        ref,
                        ctx=ctx,
                        stage=stage,
                        label=label,
                        fallback_ref=fallback_ref,
                    )

        if resolved_target is None:
            res = AlgebraicResult(
                value=None,
                ok=False,
                provenance="s0_deterministic",
                verdict="UNRESOLVED_REF",
                error=f"UNRESOLVED_REF: Compose target not found for ref={frame_id!r}",
                evidence_refs=(f"compose:unresolved_ref:{frame_id}",),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                meta=meta,
            )
            _record_trace(ctx, op_name, res)
            return res

        prev_stack = ctx.bindings.get("_compose_stack", ())
        ctx.bindings["_compose_stack"] = (*stack, frame_id)
        try:
            if isinstance(resolved_target, Comb):
                inner = resolved_target(inp, ctx)
            elif callable(resolved_target):
                raw = _call_with_optional_ctx(resolved_target, inp, ctx)
                inner = (
                    raw
                    if isinstance(raw, AlgebraicResult)
                    else AlgebraicResult(
                        value=raw,
                        ok=True,
                        provenance=meta.provenance,
                        verdict="ALIGNED",
                        evidence_refs=(f"compose:{variant}:{frame_id}",),
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        meta=meta,
                    )
                )
            elif isinstance(resolved_target, Mapping) and isinstance(inp, Mapping):
                merged = {**resolved_target, **inp} if variant == "mixin" else {**inp, **resolved_target}
                inner = AlgebraicResult(
                    value=merged,
                    ok=True,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"compose:{variant}:{frame_id}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
            else:
                inner = AlgebraicResult(
                    value=resolved_target,
                    ok=True,
                    provenance="s0_deterministic",
                    verdict="ALIGNED",
                    evidence_refs=(f"compose:{variant}:{frame_id}",),
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    meta=meta,
                )
        finally:
            ctx.bindings["_compose_stack"] = prev_stack

        _record_trace(ctx, op_name, inner)
        return inner

    compose_expr: dict[str, Any] = {"op": "compose", "variant": variant}
    if ref is not None:
        compose_expr["ref"] = ref
    if stage is not None:
        compose_expr["stage"] = stage
    if label is not None:
        compose_expr["label"] = label
    if fallback_ref is not None:
        compose_expr["fallback_ref"] = fallback_ref
    if isinstance(target, Comb):
        compose_expr["target"] = target.to_expr()
    return Comb(_run, op=op_name, meta=meta, expr_dict=compose_expr)


# ---------------------------------------------------------------------------
# 6 Functional-Programming Combinators
# ---------------------------------------------------------------------------


def Pipe(
    left: Comb[TIn, TOut],
    right: Comb[TOut, P],
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[TIn, P]:
    """Sequential composition with short-circuiting on failure or VIOLATION."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[P]:
        l_res = left(inp, ctx)
        if not l_res.ok or l_res.verdict == "VIOLATION":
            return l_res  # type: ignore[return-value]
        r_res = right(l_res.value, ctx)
        return AlgebraicResult(
            value=r_res.value,
            ok=l_res.ok and r_res.ok,
            provenance=r_res.provenance,
            verdict=_worst_verdict(l_res.verdict, r_res.verdict),
            evidence_refs=_merge_evidence(l_res.evidence_refs, r_res.evidence_refs),
            cost_usd=l_res.cost_usd + r_res.cost_usd,
            latency_ms=l_res.latency_ms + r_res.latency_ms,
            error=r_res.error or l_res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"pipe({left.op},{right.op})",
        meta=meta,
        expr_dict={"op": "pipe", "steps": [left.to_expr(), right.to_expr()]},
    )


def FanOut(
    left: Comb[TIn, TOut],
    right: Comb[TIn, P],
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[TIn, tuple[TOut, P]]:
    """Parallel-semantics product returning (left_val, right_val) with G8 verdict reduction."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[tuple[TOut, P]]:
        l_res = left(inp, ctx)
        r_res = right(inp, ctx)
        err = l_res.error or r_res.error
        return AlgebraicResult(
            value=(l_res.value, r_res.value),
            ok=l_res.ok and r_res.ok,
            provenance=r_res.provenance if _VERDICT_SEVERITY.get(r_res.verdict, 0) > _VERDICT_SEVERITY.get(l_res.verdict, 0) else l_res.provenance,
            verdict=_worst_verdict(l_res.verdict, r_res.verdict),
            evidence_refs=_merge_evidence(l_res.evidence_refs, r_res.evidence_refs),
            cost_usd=l_res.cost_usd + r_res.cost_usd,
            latency_ms=l_res.latency_ms + r_res.latency_ms,
            error=err,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"fanout({left.op},{right.op})",
        meta=meta,
        expr_dict={"op": "fanout", "branches": [left.to_expr(), right.to_expr()]},
    )


def Fallback(
    primary: Comb[TIn, TOut],
    fallback: Comb[TIn, Any],
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[TIn, Any]:
    """Try primary; on failure or VIOLATION, run fallback and combine telemetry."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[Any]:
        p_res = primary(inp, ctx)
        if p_res.ok and p_res.verdict != "VIOLATION":
            return p_res
        f_res = fallback(inp, ctx)
        return AlgebraicResult(
            value=f_res.value,
            ok=f_res.ok,
            provenance=f_res.provenance,
            verdict=f_res.verdict,
            evidence_refs=_merge_evidence(p_res.evidence_refs, f_res.evidence_refs),
            cost_usd=p_res.cost_usd + f_res.cost_usd,
            latency_ms=p_res.latency_ms + f_res.latency_ms,
            error=f_res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"fallback({primary.op},{fallback.op})",
        meta=meta,
        expr_dict={
            "op": "fallback",
            "primary": primary.to_expr(),
            "fallback": fallback.to_expr(),
        },
    )


def Map(
    inner: Comb[TIn, TOut],
    *,
    max_workers: int | None = None,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[Sequence[TIn], list[TOut]]:
    """Element-wise lift over a sequence with zero invented concurrency caps."""

    def _run(inp: Sequence[TIn], ctx: ExecContext) -> AlgebraicResult[list[TOut]]:
        start = time.perf_counter()
        items = list(inp)
        if not items:
            return AlgebraicResult(
                value=[],
                ok=True,
                provenance=meta.provenance,
                verdict="ALIGNED",
                meta=meta,
            )

        if len(items) == 1 or max_workers == 1:
            results = [inner(item, ctx) for item in items]
        else:
            workers = len(items) if max_workers is None else max(1, int(max_workers))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(lambda item: inner(item, ctx), items))

        verdict = "ALIGNED"
        evidence: tuple[str, ...] = ()
        total_cost = 0.0
        errors: list[str] = []
        all_ok = True
        values: list[TOut] = []
        for idx, item_res in enumerate(results):
            values.append(item_res.value)
            verdict = _worst_verdict(verdict, item_res.verdict)
            evidence = _merge_evidence(evidence, item_res.evidence_refs)
            total_cost += item_res.cost_usd
            if not item_res.ok:
                all_ok = False
                if item_res.error:
                    errors.append(f"[{idx}] {item_res.error}")

        return AlgebraicResult(
            value=values,
            ok=all_ok,
            provenance=results[-1].provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            error="; ".join(errors) if errors else None,
            meta=meta,
        )

    map_expr: dict[str, Any] = {"op": "map", "inner": inner.to_expr()}
    if max_workers is not None:
        map_expr["max_workers"] = max_workers
    return Comb(_run, op=f"map({inner.op})", meta=meta, expr_dict=map_expr)


def Filter(
    pred: Comb[TIn, Any] | Callable[..., Any],
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[Sequence[TIn], list[TIn]]:
    """Keep elements of a sequence for which pred evaluates truthy."""

    def _run(inp: Sequence[TIn], ctx: ExecContext) -> AlgebraicResult[list[TIn]]:
        start = time.perf_counter()
        kept: list[TIn] = []
        evidence: tuple[str, ...] = ()
        total_cost = 0.0
        verdict = "ALIGNED"

        for item in inp:
            if isinstance(pred, Comb):
                p_res = pred(item, ctx)
                evidence = _merge_evidence(evidence, p_res.evidence_refs)
                total_cost += p_res.cost_usd
                verdict = _worst_verdict(verdict, p_res.verdict)
                if not p_res.ok or p_res.verdict == "VIOLATION":
                    return AlgebraicResult(
                        value=kept,
                        ok=False,
                        provenance=p_res.provenance,
                        verdict=verdict,
                        evidence_refs=evidence,
                        cost_usd=total_cost,
                        latency_ms=(time.perf_counter() - start) * 1000.0,
                        error=p_res.error,
                        meta=meta,
                    )
                if p_res.value:
                    kept.append(item)
            else:
                if _call_with_optional_ctx(pred, item, ctx):
                    kept.append(item)

        return AlgebraicResult(
            value=kept,
            ok=True,
            provenance=meta.provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            meta=meta,
        )

    filter_expr: dict[str, Any] = {"op": "filter"}
    if isinstance(pred, Comb):
        filter_expr["pred"] = pred.to_expr()
    return Comb(_run, op="filter", meta=meta, expr_dict=filter_expr)


def Branch(
    pred: Comb[TIn, Any] | Callable[..., Any],
    on_true: Comb[TIn, TOut],
    on_false: Comb[TIn, TOut] | None = None,
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[TIn, TOut | TIn]:
    """Conditional routing between on_true and on_false (or identity when omitted)."""

    def _run(inp: TIn, ctx: ExecContext) -> AlgebraicResult[TOut | TIn]:
        if isinstance(pred, Comb):
            p_res = pred(inp, ctx)
            if not p_res.ok or p_res.verdict == "VIOLATION":
                return p_res  # type: ignore[return-value]
            take_true = bool(p_res.value)
            prefix_refs = p_res.evidence_refs
            prefix_cost = p_res.cost_usd
            prefix_latency = p_res.latency_ms
            prefix_verdict = p_res.verdict
        else:
            take_true = bool(_call_with_optional_ctx(pred, inp, ctx))
            prefix_refs = ()
            prefix_cost = 0.0
            prefix_latency = 0.0
            prefix_verdict = "ALIGNED"

        chosen = on_true if take_true else on_false
        if chosen is None:
            return AlgebraicResult(
                value=inp,
                ok=True,
                provenance=meta.provenance,
                verdict=prefix_verdict,
                evidence_refs=prefix_refs,
                cost_usd=prefix_cost,
                latency_ms=prefix_latency,
                meta=meta,
            )

        res = chosen(inp, ctx)
        return AlgebraicResult(
            value=res.value,
            ok=res.ok,
            provenance=res.provenance,
            verdict=_worst_verdict(prefix_verdict, res.verdict),
            evidence_refs=_merge_evidence(prefix_refs, res.evidence_refs),
            cost_usd=prefix_cost + res.cost_usd,
            latency_ms=prefix_latency + res.latency_ms,
            error=res.error,
            meta=meta,
        )

    branch_expr: dict[str, Any] = {"op": "branch", "on_true": on_true.to_expr()}
    if isinstance(pred, Comb):
        branch_expr["pred"] = pred.to_expr()
    if on_false is not None:
        branch_expr["on_false"] = on_false.to_expr()
    return Comb(_run, op="branch", meta=meta, expr_dict=branch_expr)


def Recurse(
    step: Comb[Any, Any],
    *,
    stop_when: Callable[[Any, ExecContext], bool] | Comb[Any, Any] | None = None,
    max_depth: int = 16,
    max_budget_usd: float | None = None,
    deadline_s: float | None = None,
    key_fn: Callable[[Any], Any] | None = None,
    priority_fn: Callable[[Any], float] | None = None,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[Any, Any]:
    """Host-owned bounded heapq fixed-point loop with visited set, budget, and deadline guards."""

    def _should_stop(state: Any, ctx: ExecContext) -> bool:
        if stop_when is None:
            return False
        if isinstance(stop_when, Comb):
            return bool(stop_when(state, ctx).value)
        return bool(_call_with_optional_ctx(stop_when, state, ctx))

    def _state_key(state: Any) -> Any:
        if key_fn is not None:
            return key_fn(state)
        try:
            hash(state)
            return state
        except TypeError:
            return json.dumps(state, sort_keys=True, default=str)

    def _priority(state: Any) -> float:
        if priority_fn is not None:
            return float(priority_fn(state))
        return 0.0

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        start_mono = time.monotonic()
        start_perf = time.perf_counter()
        effective_max_depth = min(max_depth, ctx.max_depth) if ctx.max_depth is not None else max_depth

        seq = 0
        heap: list[tuple[float, int, int, Any]] = [(_priority(inp), seq, ctx.depth, inp)]
        visited: set[Any] = set()
        total_cost = 0.0
        evidence: tuple[str, ...] = ()
        verdict = "ALIGNED"
        last_state: Any = inp
        last_error: str | None = None

        while heap:
            if deadline_s is not None and (time.monotonic() - start_mono) > deadline_s:
                return AlgebraicResult(
                    value=last_state,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse deadline exceeded ({deadline_s}s)",
                    meta=meta,
                )

            if max_budget_usd is not None and total_cost >= max_budget_usd:
                return AlgebraicResult(
                    value=last_state,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse budget exceeded (${total_cost:.4f} >= ${max_budget_usd:.4f})",
                    meta=meta,
                )

            _prio, _order, depth, current = heapq.heappop(heap)
            last_state = current

            if _should_stop(current, ctx):
                return AlgebraicResult(
                    value=current,
                    ok=True,
                    provenance=meta.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    meta=meta,
                )

            if depth >= effective_max_depth:
                return AlgebraicResult(
                    value=current,
                    ok=False,
                    provenance=meta.provenance,
                    verdict=_worst_verdict(verdict, "ESCALATE_TO_S2B"),
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=f"Recurse max_depth exceeded ({effective_max_depth})",
                    meta=meta,
                )

            state_key = _state_key(current)
            if state_key in visited:
                continue
            visited.add(state_key)

            prev_depth = ctx.depth
            ctx.depth = depth + 1
            try:
                step_res = step(current, ctx)
            finally:
                ctx.depth = prev_depth

            total_cost += step_res.cost_usd
            evidence = _merge_evidence(evidence, step_res.evidence_refs)
            verdict = _worst_verdict(verdict, step_res.verdict)

            if not step_res.ok or step_res.verdict == "VIOLATION":
                return AlgebraicResult(
                    value=step_res.value,
                    ok=False,
                    provenance=step_res.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    error=step_res.error,
                    meta=meta,
                )

            last_state = step_res.value
            last_error = step_res.error
            if _should_stop(last_state, ctx):
                return AlgebraicResult(
                    value=last_state,
                    ok=True,
                    provenance=step_res.provenance,
                    verdict=verdict,
                    evidence_refs=evidence,
                    cost_usd=total_cost,
                    latency_ms=(time.perf_counter() - start_perf) * 1000.0,
                    meta=meta,
                )

            next_key = _state_key(last_state)
            if next_key not in visited:
                seq += 1
                heapq.heappush(heap, (_priority(last_state), seq, depth + 1, last_state))

        return AlgebraicResult(
            value=last_state,
            ok=True,
            provenance=meta.provenance,
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=total_cost,
            latency_ms=(time.perf_counter() - start_perf) * 1000.0,
            error=last_error,
            meta=meta,
        )

    recurse_expr: dict[str, Any] = {
        "op": "recurse",
        "step": step.to_expr(),
        "max_depth": max_depth,
    }
    if max_budget_usd is not None:
        recurse_expr["max_budget_usd"] = max_budget_usd
    if deadline_s is not None:
        recurse_expr["deadline_s"] = deadline_s
    if isinstance(stop_when, Comb):
        recurse_expr["stop_when"] = stop_when.to_expr()
    return Comb(_run, op=f"recurse({step.op})", meta=meta, expr_dict=recurse_expr)


def _json_safe_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    try:
        json.dumps(val)
    except (TypeError, ValueError):
        return repr(val)
    return val


def Partial(comb: Comb[Any, TOut], **bound: Any) -> Comb[Any, TOut]:
    """Bind default mapping arguments into a combinator invocation."""

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[TOut]:
        merged = {**bound, **inp} if isinstance(inp, Mapping) else dict(bound)
        return comb(merged, ctx)

    safe_kwargs = {k: _json_safe_value(v) for k, v in bound.items()}
    return Comb(
        _run,
        op=f"partial({comb.op})",
        meta=comb.meta,
        expr_dict={"op": "partial", "fn": comb.to_expr(), "kwargs": safe_kwargs},
    )


def Adapt(
    comb: Comb[Any, Any],
    inp_fn: Callable[[Any], Any] | None = None,
    out_fn: Callable[[Any], Any] | None = None,
    *,
    meta: MaturityMeta = MaturityMeta(),
) -> Comb[Any, Any]:
    """Transform input before and/or output value after invoking a combinator."""

    def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
        adapted_inp = inp_fn(inp) if inp_fn is not None else inp
        res = comb(adapted_inp, ctx)
        if not res.ok or out_fn is None:
            return res
        return AlgebraicResult(
            value=out_fn(res.value),
            ok=res.ok,
            provenance=res.provenance,
            verdict=res.verdict,
            evidence_refs=res.evidence_refs,
            cost_usd=res.cost_usd,
            latency_ms=res.latency_ms,
            error=res.error,
            meta=meta,
        )

    return Comb(
        _run,
        op=f"adapt({comb.op})",
        meta=meta,
        expr_dict={"op": "adapt", "inner": comb.to_expr()},
    )


# ---------------------------------------------------------------------------
# Expression Compiler (v2.1 expr dicts -> live Comb graph)
# ---------------------------------------------------------------------------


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


__all__ = [
    "CANONICAL_EFFECTS",
    "VALID_EFFECT_ROWS",
    "Adapt",
    "AlgebraCompileError",
    "AlgebraLawReceipt",
    "AlgebraicResult",
    "Branch",
    "Comb",
    "Compose",
    "CompositionAlgebraLawError",
    "Decode",
    "EffectRow",
    "Encode",
    "ExecContext",
    "Fallback",
    "FanOut",
    "Fence",
    "Filter",
    "Invoke",
    "Judge",
    "Map",
    "MaturityMeta",
    "Partial",
    "Pipe",
    "Primitive",
    "Provenance",
    "Recurse",
    "Resolve",
    "Stage",
    "Store",
    "Structurize",
    "compile_expr",
    "ctx_var",
    "from_output",
    "verify_pack_composition_algebra",
]
