"""Store and Fence atomic algebraic primitives for SmartScript-Depot."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
    fence_untrusted_content,
)
from smartscript_depot.core.algebra import (
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _merkle_digest,
    _record_trace,
)
from smartscript_depot.core.mixins import AirgapSafeMixin

_DEFAULT_META = MaturityMeta()

_VALID_STORE_OPS: frozenset[str] = frozenset({"get", "put", "cas", "pin", "receipt", "memory"})
_VALID_FENCE_VARIANTS: frozenset[str] = frozenset(
    {"airlock", "redact", "nonce", "inject_scan", "local_only"}
)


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


__all__ = [
    "Fence",
    "Store",
]
