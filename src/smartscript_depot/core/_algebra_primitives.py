"""Atomic algebraic primitives for SmartScript-Depot (Strangler-Fig facade)."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from smartscript_depot.core._algebra_invoke_resolve import (
    Invoke,
    Resolve,
    _lookup_toolset_callable,
    _validate_opaque_s0_leaf,
)
from smartscript_depot.core._algebra_judge_structurize import (
    Judge,
    Structurize,
    _extract_json_object,
    _matches_expected_type,
    _validate_dict_against_schema,
)
from smartscript_depot.core._algebra_store_fence import (
    Fence,
    Store,
)
from smartscript_depot.core.algebra import (
    AlgebraCompileError,
    AlgebraicResult,
    Comb,
    ExecContext,
    MaturityMeta,
    _record_trace,
)

_DEFAULT_META = MaturityMeta()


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


__all__ = [
    "Decode",
    "Encode",
    "Fence",
    "Invoke",
    "Judge",
    "Resolve",
    "Store",
    "Structurize",
    "_extract_json_object",
    "_lookup_toolset_callable",
    "_matches_expected_type",
    "_validate_dict_against_schema",
    "_validate_opaque_s0_leaf",
]
