"""Pure-stdlib Strangler-Fig Differential Equivalence Gate (GEN3-FM-07)."""

from __future__ import annotations

import dataclasses
import difflib
import inspect
import json
import math
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import smartscript_depot
from smartscript_depot.core.algebra import AlgebraicResult, Comb

_EPS = 1e-9
_MAX_SUMMARY_LEN = 160
_MAX_DIFF_LEN = 600


class _CombFailureError(Exception):
    """Sentinel exception type representing a failed AlgebraicResult with no value."""


@dataclass
class DifferentialCaseResult:
    """Per-case execution telemetry and equivalence verdict."""

    case_id: str
    case_input: Any
    legacy_output: Any
    candidate_output: Any
    legacy_exception: str | None
    candidate_exception: str | None
    legacy_exit_code: int | None
    candidate_exit_code: int | None
    legacy_latency_ms: float
    candidate_latency_ms: float
    legacy_cost_usd: float
    candidate_cost_usd: float
    equivalent: bool
    diff_summary: str


@dataclass
class DifferentialMismatch:
    """Structured mismatch record for a failing differential case."""

    case_id: str
    case_input: Any
    legacy_summary: str
    candidate_summary: str
    reason: str
    diff: str


def _to_json_safe(value: Any, *, _depth: int = 0) -> Any:
    """Recursively convert arbitrary Python objects into JSON-serializable values."""
    if _depth > 16:
        return repr(value)
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return repr(value)
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _to_json_safe(getattr(value, f.name), _depth=_depth + 1)
            for f in dataclasses.fields(value)
        }
    if isinstance(value, Mapping):
        return {
            str(k): _to_json_safe(v, _depth=_depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(item, _depth=_depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_to_json_safe(item, _depth=_depth + 1) for item in value]
        return sorted(items, key=lambda x: repr(x))
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return repr(value)


@dataclass
class DifferentialReceiptV1:
    """Schema v1 receipt summarizing a differential equivalence run."""

    schema_version: str = "1.0"
    total_cases: int = 0
    equivalent_cases: int = 0
    equivalence_rate: float = 0.0
    passed: bool = False
    mismatches: list[DifferentialMismatch] = field(default_factory=list)
    case_results: list[DifferentialCaseResult] = field(default_factory=list)
    legacy_p50_ms: float = 0.0
    candidate_p50_ms: float = 0.0
    legacy_p95_ms: float = 0.0
    candidate_p95_ms: float = 0.0
    p50_speedup_ratio: float = 1.0
    p95_speedup_ratio: float = 1.0
    legacy_total_cost_usd: float = 0.0
    candidate_total_cost_usd: float = 0.0
    cost_delta_usd: float = 0.0
    max_latency_ratio: float | None = None
    latency_gate_passed: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return _to_json_safe(self)


def _truncate(text: str, limit: int = _MAX_SUMMARY_LEN) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def _summarize_value(value: Any, *, exception: str | None = None) -> str:
    if exception is not None:
        return _truncate(f"EXCEPTION({exception})")
    try:
        rendered = json.dumps(_to_json_safe(value), sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        rendered = repr(value)
    return _truncate(rendered)


def _format_error_message(receipt: DifferentialReceiptV1) -> str:
    parts: list[str] = [
        (
            f"Differential equivalence check failed: "
            f"equivalence_rate={receipt.equivalence_rate:.4f} "
            f"({receipt.equivalent_cases}/{receipt.total_cases}), "
            f"mismatches={len(receipt.mismatches)}"
        )
    ]
    if receipt.mismatches:
        first = receipt.mismatches[0]
        input_summary = _summarize_value(first.case_input)
        parts.append(
            f"First mismatch [{first.case_id}] reason={first.reason} "
            f"input={input_summary} "
            f"legacy={first.legacy_summary} vs candidate={first.candidate_summary}"
        )
        if first.diff:
            parts.append(f"diff: {_truncate(first.diff, _MAX_DIFF_LEN)}")
    if not receipt.latency_gate_passed:
        observed_ratio = (
            0.0
            if receipt.candidate_p95_ms == 0.0
            else receipt.candidate_p95_ms / max(receipt.legacy_p95_ms, _EPS)
        )
        parts.append(
            f"Latency regression gate failed: "
            f"candidate_p95_ms={receipt.candidate_p95_ms:.4f}, "
            f"legacy_p95_ms={receipt.legacy_p95_ms:.4f}, "
            f"observed_ratio={observed_ratio:.4f} > max_latency_ratio={receipt.max_latency_ratio}"
        )
    return " | ".join(parts)


class DifferentialEquivalenceError(AssertionError):
    """Raised when a differential equivalence gate fails."""

    def __init__(self, receipt: DifferentialReceiptV1) -> None:
        self.receipt = receipt
        super().__init__(_format_error_message(receipt))


def _percentile(values: list[float], pct: float) -> float:
    """Compute a percentile (0..100) using linear interpolation over pure stdlib."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    weight = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * weight


def _speedup_ratio(legacy_ms: float, candidate_ms: float) -> float:
    if legacy_ms < _EPS and candidate_ms < _EPS:
        return 1.0
    return legacy_ms / max(candidate_ms, _EPS)


def _is_int_not_bool(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number_not_bool(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _extract_exit_code(output: Any) -> int | None:
    if output is None:
        return None
    if isinstance(output, Mapping):
        for key in ("exit_code", "returncode"):
            val = output.get(key)
            if _is_int_not_bool(val):
                return int(val)
        return None
    for attr in ("exit_code", "returncode"):
        val = getattr(output, attr, None)
        if _is_int_not_bool(val):
            return int(val)
    return None


def _extract_cost_usd(output: Any) -> float:
    if output is None:
        return 0.0
    if isinstance(output, Mapping):
        for key in ("cost_usd", "total_cost_usd"):
            val = output.get(key)
            if _is_number_not_bool(val):
                return float(val)
        return 0.0
    for attr in ("cost_usd", "total_cost_usd"):
        val = getattr(output, attr, None)
        if _is_number_not_bool(val):
            return float(val)
    return 0.0


def _is_do_router_fn(fn: Any) -> bool:
    if fn is smartscript_depot.do:
        return True
    if not callable(fn):
        return False
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    if "intent" not in params or "context" not in params or "read_only_leaf" not in params:
        return False
    return (
        params["intent"].kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and params["context"].kind is inspect.Parameter.KEYWORD_ONLY
        and params["read_only_leaf"].kind is inspect.Parameter.KEYWORD_ONLY
    )


def _invoke_case_id_fn(case_id_fn: Callable[..., Any], idx: int, payload: Any) -> str:
    try:
        sig = inspect.signature(case_id_fn)
    except (TypeError, ValueError):
        return str(case_id_fn(idx, payload))
    params = list(sig.parameters.values())
    has_varargs = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if has_varargs or len(pos_params) >= 2:
        return str(case_id_fn(idx, payload))
    return str(case_id_fn(payload))


def _normalize_case(
    idx: int,
    raw_case: Any,
    case_id_fn: Callable[..., Any] | None,
) -> tuple[str, Any]:
    explicit_id: str | None = None
    payload: Any = raw_case

    if isinstance(raw_case, tuple) and len(raw_case) == 2 and isinstance(raw_case[0], str):
        explicit_id, payload = raw_case
    elif isinstance(raw_case, dict):
        id_key: str | None = None
        if "id" in raw_case:
            id_key = "id"
        elif "case_id" in raw_case:
            id_key = "case_id"

        if id_key is not None:
            explicit_id = str(raw_case[id_key])
            if "input" in raw_case and len(raw_case) == 2:
                payload = raw_case["input"]
            else:
                payload = dict(raw_case)

    if case_id_fn is not None:
        case_id = _invoke_case_id_fn(case_id_fn, idx, payload)
    elif explicit_id is not None:
        case_id = explicit_id
    else:
        case_id = f"case_{idx}"

    return case_id, payload


@dataclass
class _ExecutionCapture:
    output: Any
    exception: str | None
    exception_type: type[BaseException] | None
    exit_code: int | None
    latency_ms: float
    cost_usd: float


def _execute_target(fn: Callable[..., Any], payload: Any) -> _ExecutionCapture:
    is_comb = isinstance(fn, Comb)
    is_do = False if is_comb else _is_do_router_fn(fn)

    start = time.perf_counter()
    try:
        if is_comb:
            raw = fn(payload)
        elif is_do:
            if isinstance(payload, str):
                raw = fn(payload)
            elif isinstance(payload, Mapping) and "intent" in payload:
                kwargs = {k: v for k, v in payload.items() if k in ("context", "read_only_leaf")}
                raw = fn(payload["intent"], **kwargs)
            else:
                raw = fn(payload)
        else:
            raw = fn(payload)
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return _ExecutionCapture(
            output=None,
            exception=f"{type(exc).__name__}: {exc}",
            exception_type=type(exc),
            exit_code=None,
            latency_ms=elapsed_ms,
            cost_usd=0.0,
        )

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if isinstance(raw, AlgebraicResult):
        cost = float(raw.cost_usd) if _is_number_not_bool(raw.cost_usd) else 0.0
        if not raw.ok and raw.error and raw.value is None:
            return _ExecutionCapture(
                output=None,
                exception=f"CombError: {raw.error}",
                exception_type=_CombFailureError,
                exit_code=None,
                latency_ms=elapsed_ms,
                cost_usd=cost,
            )
        output = raw.value
        exit_code = _extract_exit_code(output)
        return _ExecutionCapture(
            output=output,
            exception=None,
            exception_type=None,
            exit_code=exit_code,
            latency_ms=elapsed_ms,
            cost_usd=cost,
        )

    return _ExecutionCapture(
        output=raw,
        exception=None,
        exception_type=None,
        exit_code=_extract_exit_code(raw),
        latency_ms=elapsed_ms,
        cost_usd=_extract_cost_usd(raw),
    )


def _normalize_relaxed(value: Any) -> Any:
    """Normalize a value for type-relaxed structural comparison."""
    safe = _to_json_safe(value)
    if isinstance(safe, str):
        return " ".join(safe.strip().split())
    return safe


def _build_diff(legacy_output: Any, candidate_output: Any) -> str:
    if isinstance(legacy_output, Mapping) and isinstance(candidate_output, Mapping):
        all_keys = sorted(set(legacy_output.keys()) | set(candidate_output.keys()), key=repr)
        parts: list[str] = []
        for key in all_keys:
            in_leg = key in legacy_output
            in_cand = key in candidate_output
            if not in_leg:
                parts.append(f"+{key!r}: {_truncate(repr(candidate_output[key]), 80)}")
            elif not in_cand:
                parts.append(f"-{key!r}: {_truncate(repr(legacy_output[key]), 80)}")
            elif legacy_output[key] != candidate_output[key]:
                parts.append(
                    f"~{key!r}: {_truncate(repr(legacy_output[key]), 60)} "
                    f"-> {_truncate(repr(candidate_output[key]), 60)}"
                )
        if parts:
            return _truncate("; ".join(parts), _MAX_DIFF_LEN)

    if isinstance(legacy_output, str) and isinstance(candidate_output, str):
        diff_lines = list(
            difflib.unified_diff(
                legacy_output.splitlines(),
                candidate_output.splitlines(),
                fromfile="legacy",
                tofile="candidate",
                lineterm="",
            )
        )
        if diff_lines:
            return _truncate("\n".join(diff_lines), _MAX_DIFF_LEN)

    return _truncate(f"legacy={legacy_output!r} != candidate={candidate_output!r}", _MAX_DIFF_LEN)


def run_differential_equivalence(
    legacy_fn: Callable[..., Any],
    candidate_fn: Callable[..., Any],
    corpus: Iterable[Any],
    *,
    comparator: Callable[[Any, Any], bool] | None = None,
    max_latency_ratio: float | None = None,
    require_exact: bool = True,
    case_id_fn: Callable[..., Any] | None = None,
) -> DifferentialReceiptV1:
    """Run legacy_fn and candidate_fn over corpus and return a DifferentialReceiptV1."""
    cases = list(corpus)
    if not cases:
        raise ValueError("corpus must be non-empty")

    case_results: list[DifferentialCaseResult] = []
    mismatches: list[DifferentialMismatch] = []
    legacy_latencies: list[float] = []
    candidate_latencies: list[float] = []
    legacy_total_cost = 0.0
    candidate_total_cost = 0.0
    equivalent_cases = 0

    for idx, raw_case in enumerate(cases):
        case_id, payload = _normalize_case(idx, raw_case, case_id_fn)
        legacy_run = _execute_target(legacy_fn, payload)
        candidate_run = _execute_target(candidate_fn, payload)

        legacy_latencies.append(legacy_run.latency_ms)
        candidate_latencies.append(candidate_run.latency_ms)
        legacy_total_cost += legacy_run.cost_usd
        candidate_total_cost += candidate_run.cost_usd

        legacy_summary = _summarize_value(legacy_run.output, exception=legacy_run.exception)
        candidate_summary = _summarize_value(candidate_run.output, exception=candidate_run.exception)

        equivalent = True
        reason = ""
        diff = ""

        # 1. Exception equivalence
        if legacy_run.exception_type is not None or candidate_run.exception_type is not None:
            if legacy_run.exception_type is candidate_run.exception_type:
                equivalent = True
            else:
                equivalent = False
                reason = "exception_mismatch"
                diff = f"legacy_exc={legacy_run.exception!r} vs candidate_exc={candidate_run.exception!r}"
        # 2. Exit-code equivalence
        elif legacy_run.exit_code != candidate_run.exit_code:
            equivalent = False
            reason = "exit_code_mismatch"
            diff = (
                f"legacy_exit_code={legacy_run.exit_code!r} "
                f"!= candidate_exit_code={candidate_run.exit_code!r}"
            )
        # 3. Output equivalence
        elif comparator is not None:
            if not bool(comparator(legacy_run.output, candidate_run.output)):
                equivalent = False
                reason = "comparator_mismatch"
                diff = _build_diff(legacy_run.output, candidate_run.output)
        elif require_exact:
            if legacy_run.output != candidate_run.output:
                equivalent = False
                reason = "output_mismatch"
                diff = _build_diff(legacy_run.output, candidate_run.output)
        else:
            if _normalize_relaxed(legacy_run.output) != _normalize_relaxed(candidate_run.output):
                equivalent = False
                reason = "output_mismatch"
                diff = _build_diff(legacy_run.output, candidate_run.output)

        if equivalent:
            equivalent_cases += 1
        else:
            mismatches.append(
                DifferentialMismatch(
                    case_id=case_id,
                    case_input=payload,
                    legacy_summary=legacy_summary,
                    candidate_summary=candidate_summary,
                    reason=reason,
                    diff=diff,
                )
            )

        case_results.append(
            DifferentialCaseResult(
                case_id=case_id,
                case_input=payload,
                legacy_output=legacy_run.output,
                candidate_output=candidate_run.output,
                legacy_exception=legacy_run.exception,
                candidate_exception=candidate_run.exception,
                legacy_exit_code=legacy_run.exit_code,
                candidate_exit_code=candidate_run.exit_code,
                legacy_latency_ms=legacy_run.latency_ms,
                candidate_latency_ms=candidate_run.latency_ms,
                legacy_cost_usd=legacy_run.cost_usd,
                candidate_cost_usd=candidate_run.cost_usd,
                equivalent=equivalent,
                diff_summary=diff,
            )
        )

    total_cases = len(cases)
    equivalence_rate = equivalent_cases / total_cases

    legacy_p50_ms = _percentile(legacy_latencies, 50.0)
    candidate_p50_ms = _percentile(candidate_latencies, 50.0)
    legacy_p95_ms = _percentile(legacy_latencies, 95.0)
    candidate_p95_ms = _percentile(candidate_latencies, 95.0)

    p50_speedup_ratio = _speedup_ratio(legacy_p50_ms, candidate_p50_ms)
    p95_speedup_ratio = _speedup_ratio(legacy_p95_ms, candidate_p95_ms)

    if max_latency_ratio is not None:
        observed_ratio = (
            0.0 if candidate_p95_ms == 0.0 else candidate_p95_ms / max(legacy_p95_ms, _EPS)
        )
        latency_gate_passed = observed_ratio <= max_latency_ratio
    else:
        latency_gate_passed = True

    passed = (len(mismatches) == 0) and latency_gate_passed

    return DifferentialReceiptV1(
        schema_version="1.0",
        total_cases=total_cases,
        equivalent_cases=equivalent_cases,
        equivalence_rate=equivalence_rate,
        passed=passed,
        mismatches=mismatches,
        case_results=case_results,
        legacy_p50_ms=legacy_p50_ms,
        candidate_p50_ms=candidate_p50_ms,
        legacy_p95_ms=legacy_p95_ms,
        candidate_p95_ms=candidate_p95_ms,
        p50_speedup_ratio=p50_speedup_ratio,
        p95_speedup_ratio=p95_speedup_ratio,
        legacy_total_cost_usd=legacy_total_cost,
        candidate_total_cost_usd=candidate_total_cost,
        cost_delta_usd=candidate_total_cost - legacy_total_cost,
        max_latency_ratio=max_latency_ratio,
        latency_gate_passed=latency_gate_passed,
    )


def assert_differential_equivalence(
    legacy_fn: Callable[..., Any],
    candidate_fn: Callable[..., Any],
    corpus: Iterable[Any],
    *,
    comparator: Callable[[Any, Any], bool] | None = None,
    max_latency_ratio: float | None = None,
    require_exact: bool = True,
    case_id_fn: Callable[..., Any] | None = None,
) -> DifferentialReceiptV1:
    """Run differential equivalence and raise DifferentialEquivalenceError on failure."""
    receipt = run_differential_equivalence(
        legacy_fn,
        candidate_fn,
        corpus,
        comparator=comparator,
        max_latency_ratio=max_latency_ratio,
        require_exact=require_exact,
        case_id_fn=case_id_fn,
    )
    if not receipt.passed:
        raise DifferentialEquivalenceError(receipt)
    return receipt


__all__ = [
    "DifferentialCaseResult",
    "DifferentialEquivalenceError",
    "DifferentialMismatch",
    "DifferentialReceiptV1",
    "assert_differential_equivalence",
    "run_differential_equivalence",
]
