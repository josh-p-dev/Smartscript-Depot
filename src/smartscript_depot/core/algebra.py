"""Pure stdlib fractal algebraic core for SmartScript-Depot."""

from __future__ import annotations

import copy
import hashlib
import importlib
import inspect
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Generic, Literal, Protocol, TypeVar, runtime_checkable

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.core.composition_algebra_gate import (
    AlgebraLawReceipt,
    CompositionAlgebraLawError,
    verify_pack_composition_algebra,
)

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


_VERDICT_SEVERITY: dict[str, int] = {
    "ALIGNED": 0,
    "ESCALATE_TO_CURIOUS_S2": 1,
    "NEEDS_WORK": 2,
    "ESCALATE_TO_S2B": 2,
    "UNRESOLVED_REF": 3,
    "INTELLIGENCE_UNAVAILABLE": 3,
    "VIOLATION": 4,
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
        return sys.modules[__name__].Fallback(self, fallback)

    def __call__(self, inp: TIn, ctx: ExecContext | None = None) -> AlgebraicResult[TOut]:
        active_ctx = ctx if ctx is not None else ExecContext()
        result = self.fn(inp, active_ctx)
        if not isinstance(result, AlgebraicResult):
            result = AlgebraicResult(value=result, meta=self.meta, provenance=self.meta.provenance)
        return result

    def __rshift__(self, other: Comb[TOut, P]) -> Comb[TIn, P]:
        return sys.modules[__name__].Pipe(self, other)

    def __or__(self, other: Comb[TIn, P]) -> Comb[TIn, tuple[TOut, P]]:
        return sys.modules[__name__].FanOut(self, other)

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

_FACADE_EXPORTS: dict[str, str] = {
    **dict.fromkeys(
        (
            "Decode", "Encode", "Fence", "Invoke", "Judge", "Resolve", "Store", "Structurize",
            "_extract_json_object", "_lookup_toolset_callable", "_matches_expected_type",
            "_validate_dict_against_schema", "_validate_opaque_s0_leaf",
        ),
        "smartscript_depot.core._algebra_primitives",
    ),
    **dict.fromkeys(
        (
            "Adapt", "Branch", "Compose", "Fallback", "FanOut", "Filter",
            "Map", "Partial", "Pipe", "Recurse", "_json_safe_value",
        ),
        "smartscript_depot.core._algebra_combinators",
    ),
    **dict.fromkeys(
        (
            "_EXPR_V1_CLAUSE_RE", "_compile_expr_v1_guard", "_compile_meta",
            "_eval_v1_clause", "_make_predicate", "_parse_v1_literal", "compile_expr",
        ),
        "smartscript_depot.core._algebra_compiler",
    ),
}


def __getattr__(name: str) -> Any:
    mod_name = _FACADE_EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__, *_FACADE_EXPORTS})

__all__ = [
    "CANONICAL_EFFECTS",
    "VALID_EFFECT_ROWS",
    "AlgebraCompileError",
    "AlgebraLawReceipt",
    "AlgebraicResult",
    "Comb",
    "CompositionAlgebraLawError",
    "EffectRow",
    "ExecContext",
    "MaturityMeta",
    "Primitive",
    "Provenance",
    "Stage",
    "ctx_var",
    "from_output",
    "verify_pack_composition_algebra",
]
__all__.extend(name for name in _FACADE_EXPORTS if not name.startswith("_"))
