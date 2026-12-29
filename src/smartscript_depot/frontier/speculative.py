"""Speculative execution and hedged racing combinators for SmartScript Depot.

Stdlib-only implementation providing:
- ``VERDICT_RANK`` and ``verdict_rank``
- ``compute_receipt_digest``
- ``ArmOutcome`` and ``TournamentReceiptV1``
- ``Race`` (quorum racing with cancellation of slow losers)
- ``Speculate`` (fast-arm speculation with deep-arm verification/fallback)
"""

from __future__ import annotations

import hashlib
import inspect
import json
import queue
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

try:
    from smartscript_depot.core import algebra as _core_algebra

    HAS_CORE_ALGEBRA: bool = True
except ImportError:
    _core_algebra = None  # type: ignore[assignment]
    HAS_CORE_ALGEBRA = False

try:
    from smartscript_depot.core.canonical import sha256_canonical as _sha256_canonical
except ImportError:
    _sha256_canonical = None  # type: ignore[assignment]

VERDICT_RANK: dict[str, int] = {
    "VERIFIED": 90,
    "PASS": 80,
    "ALIGNED": 75,
    "OK": 70,
    "WARN": 50,
    "UNKNOWN": 30,
    "REJECTED": 20,
    "VIOLATION": 10,
    "TIMEOUT": 5,
    "ERROR": 0,
}

_REJECTED_VERDICTS: frozenset[str] = frozenset({"VIOLATION", "REJECTED", "ERROR", "TIMEOUT"})
_OUTCOME_DICT_MARKERS: frozenset[str] = frozenset({"ok", "verdict", "confidence"})

ArmFn = Callable[..., Any]
JudgeFn = Callable[["ArmOutcome"], bool]


def verdict_rank(verdict: str) -> int:
    """Return the numeric rank for a verdict string (higher is better)."""
    if not isinstance(verdict, str):
        return VERDICT_RANK["UNKNOWN"]
    return VERDICT_RANK.get(verdict.strip().upper(), VERDICT_RANK["UNKNOWN"])


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_receipt_digest(data: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 hex digest over ``data``, excluding ``sha256_digest``."""
    filtered = {k: v for k, v in data.items() if k != "sha256_digest"}
    if _sha256_canonical is not None:
        return _sha256_canonical(filtered)
    canonical = json.dumps(
        filtered,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class ArmOutcome:
    """Normalized execution outcome for a single racing or speculative arm."""

    arm_id: str
    ok: bool
    value: Any = None
    verdict: str = "OK"
    confidence: float = 1.0
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    accepted: bool = False
    cancelled: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm_id": self.arm_id,
            "ok": self.ok,
            "value": self.value,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "latency_ms": self.latency_ms,
            "cost_usd": self.cost_usd,
            "accepted": self.accepted,
            "cancelled": self.cancelled,
            "error": self.error,
        }


@dataclass
class TournamentReceiptV1:
    """Content-addressed receipt emitted by ``Race`` and ``Speculate``."""

    schema_version: str = "tournament_receipt.v1"
    combinator: str = "Race"
    ok: bool = False
    winner_id: str | None = None
    winner_value: Any = None
    verdict: str = "UNKNOWN"
    confidence: float = 0.0
    quorum_target: int = 1
    quorum_met: int = 0
    latency_ms: float = 0.0
    latency_saved_ms: float = 0.0
    cost_usd: float = 0.0
    cost_delta_usd: float = 0.0
    disagreement_detected: bool = False
    disagreement_details: list[dict[str, Any]] = field(default_factory=list)
    arms: list[dict[str, Any]] = field(default_factory=list)
    sha256_digest: str = ""

    def __post_init__(self) -> None:
        if not self.sha256_digest:
            self.sha256_digest = compute_receipt_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "combinator": self.combinator,
            "ok": self.ok,
            "winner_id": self.winner_id,
            "winner_value": self.winner_value,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "quorum_target": self.quorum_target,
            "quorum_met": self.quorum_met,
            "latency_ms": self.latency_ms,
            "latency_saved_ms": self.latency_saved_ms,
            "cost_usd": self.cost_usd,
            "cost_delta_usd": self.cost_delta_usd,
            "disagreement_detected": self.disagreement_detected,
            "disagreement_details": self.disagreement_details,
            "arms": self.arms,
            "sha256_digest": self.sha256_digest,
        }


def _default_judge(outcome: ArmOutcome) -> bool:
    return bool(outcome.ok and str(outcome.verdict).strip().upper() not in _REJECTED_VERDICTS)


def _evaluate_judge(judge: JudgeFn | None, outcome: ArmOutcome) -> bool:
    if judge is None:
        return _default_judge(outcome)
    try:
        return bool(judge(outcome))
    except Exception:  # noqa: BLE001
        return False


def _invoke_arm(
    arm: ArmFn,
    payload: Any,
    ctx: Any,
    cancel_event: threading.Event,
) -> Any:
    """Invoke ``arm`` using signature inspection for payload, ctx, and cancel_event."""
    if HAS_CORE_ALGEBRA and isinstance(arm, _core_algebra.Comb):
        return arm(payload, ctx)
    try:
        sig = inspect.signature(arm)
    except (ValueError, TypeError):
        return arm(payload)

    params = list(sig.parameters.values())
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    kw_only = {p.name: p for p in params if p.kind is inspect.Parameter.KEYWORD_ONLY}
    has_var_pos = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params)

    kwargs: dict[str, Any] = {}
    if "ctx" in kw_only:
        kwargs["ctx"] = ctx
    if "cancel_event" in kw_only:
        kwargs["cancel_event"] = cancel_event

    if len(pos_params) >= 3:
        return arm(payload, ctx, cancel_event, **kwargs)
    if len(pos_params) == 2:
        second_name = pos_params[1].name
        if second_name == "ctx":
            return arm(payload, ctx, **kwargs)
        if second_name == "cancel_event":
            return arm(payload, cancel_event, **kwargs)
        if "cancel_event" in kw_only:
            return arm(payload, ctx, **kwargs)
        return arm(payload, cancel_event, **kwargs)
    if len(pos_params) == 1:
        return arm(payload, **kwargs)
    if has_var_pos:
        return arm(payload, **kwargs)
    if has_var_kw:
        kwargs.setdefault("cancel_event", cancel_event)
        kwargs.setdefault("ctx", ctx)
        return arm(**kwargs)
    return arm(**kwargs)


def _normalize_outcome(arm_id: str, raw: Any, elapsed_ms: float) -> ArmOutcome:
    if HAS_CORE_ALGEBRA and isinstance(raw, _core_algebra.AlgebraicResult):
        return ArmOutcome(
            arm_id=arm_id,
            ok=bool(raw.ok),
            value=raw.value,
            verdict=str(raw.verdict).upper(),
            confidence=1.0 if raw.ok else 0.0,
            latency_ms=float(raw.latency_ms) if raw.latency_ms > 0.0 else elapsed_ms,
            cost_usd=float(raw.cost_usd),
            error=raw.error,
        )

    if isinstance(raw, ArmOutcome):
        return ArmOutcome(
            arm_id=raw.arm_id or arm_id,
            ok=bool(raw.ok),
            value=raw.value,
            verdict=str(raw.verdict).upper() if raw.verdict else "OK",
            confidence=float(raw.confidence),
            latency_ms=float(raw.latency_ms) if raw.latency_ms > 0.0 else elapsed_ms,
            cost_usd=float(raw.cost_usd),
            accepted=bool(raw.accepted),
            cancelled=bool(raw.cancelled),
            error=raw.error,
        )

    if isinstance(raw, dict) and (_OUTCOME_DICT_MARKERS & raw.keys()):
        verdict = str(raw.get("verdict", "OK")).upper()
        ok_default = verdict not in _REJECTED_VERDICTS and raw.get("error") is None
        ok = bool(raw.get("ok", ok_default))
        confidence = float(raw.get("confidence", 1.0 if ok else 0.0))
        latency = float(raw.get("latency_ms", elapsed_ms))
        if latency <= 0.0:
            latency = elapsed_ms
        cost = float(raw.get("cost_usd", 0.0))
        cancelled = bool(raw.get("cancelled", False))
        error = None if raw.get("error") is None else str(raw.get("error"))
        value = raw.get("value")
        return ArmOutcome(
            arm_id=str(raw.get("arm_id") or arm_id),
            ok=ok,
            value=value,
            verdict=verdict,
            confidence=confidence,
            latency_ms=latency,
            cost_usd=cost,
            accepted=bool(raw.get("accepted", False)),
            cancelled=cancelled,
            error=error,
        )

    return ArmOutcome(
        arm_id=arm_id,
        ok=True,
        value=raw,
        verdict="OK",
        confidence=1.0,
        latency_ms=elapsed_ms,
        cost_usd=0.0,
        accepted=False,
        cancelled=False,
        error=None,
    )


def _execute_arm(
    arm_id: str,
    arm: ArmFn,
    payload: Any,
    ctx: Any,
    cancel_event: threading.Event,
) -> ArmOutcome:
    t0 = time.perf_counter()
    try:
        raw = _invoke_arm(arm, payload, ctx, cancel_event)
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ArmOutcome(
            arm_id=arm_id,
            ok=False,
            value=None,
            verdict="ERROR",
            confidence=0.0,
            latency_ms=elapsed_ms,
            cost_usd=0.0,
            accepted=False,
            cancelled=cancel_event.is_set(),
            error=str(exc),
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    outcome = _normalize_outcome(arm_id, raw, elapsed_ms)
    if cancel_event.is_set() and not outcome.ok:
        outcome.cancelled = True
    return outcome


def _winner_key(arm_index: int, outcome: ArmOutcome) -> tuple[int, float, float, float, int]:
    return (
        verdict_rank(outcome.verdict),
        outcome.confidence,
        -outcome.latency_ms,
        -outcome.cost_usd,
        -arm_index,
    )


def _detect_disagreements(outcomes: Sequence[ArmOutcome]) -> tuple[bool, list[dict[str, Any]]]:
    completed = [o for o in outcomes if not o.cancelled]
    if len(completed) < 2:
        return False, []

    details: list[dict[str, Any]] = []
    verdicts = {o.arm_id: o.verdict.upper() for o in completed}
    if len(set(verdicts.values())) > 1:
        details.append({"kind": "verdict", "verdicts": verdicts})

    canonical_values = {o.arm_id: _canonical_json(o.value) for o in completed}
    if len(set(canonical_values.values())) > 1:
        details.append({"kind": "value", "values": {o.arm_id: o.value for o in completed}})

    return bool(details), details


def _cancel_remaining(
    cancel_events: Sequence[threading.Event],
    completed_indices: set[int],
) -> None:
    for idx, ev in enumerate(cancel_events):
        if idx not in completed_indices:
            ev.set()


class _CombinatorMixin:
    """Provides ``>>`` (pipe) and ``|`` (fallback) operator composition."""

    def run(self, payload: Any, ctx: Any = None) -> Any:
        raise NotImplementedError

    def __call__(self, payload: Any, ctx: Any = None) -> Any:
        return self.run(payload, ctx=ctx)

    def __rshift__(self, other: Callable[..., Any]) -> _PipedCombinator:
        return _PipedCombinator(self, other)

    def __or__(self, other: Callable[..., Any]) -> _FallbackCombinator:
        return _FallbackCombinator(self, other)

    def or_else(self, fallback: Callable[..., Any]) -> _FallbackCombinator:
        return _FallbackCombinator(self, fallback)


class _PipedCombinator(_CombinatorMixin):
    def __init__(self, first: Callable[..., Any], second: Callable[..., Any]) -> None:
        self._first = first
        self._second = second

    def run(self, payload: Any, ctx: Any = None) -> Any:
        result = _call_step(self._first, payload, ctx)
        if isinstance(result, TournamentReceiptV1):
            if not result.ok:
                return result
            return _call_step(self._second, result.winner_value, ctx)
        return _call_step(self._second, result, ctx)


class _FallbackCombinator(_CombinatorMixin):
    def __init__(self, primary: Callable[..., Any], fallback: Callable[..., Any]) -> None:
        self._primary = primary
        self._fallback = fallback

    def run(self, payload: Any, ctx: Any = None) -> Any:
        result = _call_step(self._primary, payload, ctx)
        if isinstance(result, TournamentReceiptV1):
            if result.ok:
                return result
            return _call_step(self._fallback, payload, ctx)
        if result:
            return result
        return _call_step(self._fallback, payload, ctx)


def _call_step(step: Callable[..., Any], value: Any, ctx: Any) -> Any:
    if isinstance(step, _CombinatorMixin):
        return step.run(value, ctx=ctx)
    try:
        sig = inspect.signature(step)
    except (ValueError, TypeError):
        return step(value)
    params = list(sig.parameters.values())
    pos_params = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    kw_only = {p.name for p in params if p.kind is inspect.Parameter.KEYWORD_ONLY}
    if "ctx" in kw_only:
        return step(value, ctx=ctx)
    if len(pos_params) >= 2 and pos_params[1].name == "ctx":
        return step(value, ctx)
    return step(value)


def _normalize_arms(arms: Mapping[str, ArmFn] | Sequence[ArmFn]) -> list[tuple[str, ArmFn]]:
    if isinstance(arms, Mapping):
        items = [(str(k), v) for k, v in arms.items()]
    elif isinstance(arms, Sequence) and not isinstance(arms, (str, bytes)):
        items = [(f"arm_{idx}", fn) for idx, fn in enumerate(arms)]
    else:
        raise TypeError("arms must be a non-empty mapping or sequence of callables")
    if not items:
        raise ValueError("arms must not be empty")
    return items


class Race(_CombinatorMixin):
    """Run arms concurrently and return as soon as ``quorum`` arms are accepted."""

    def __init__(
        self,
        arms: Mapping[str, ArmFn] | Sequence[ArmFn],
        *,
        judge: JudgeFn | None = None,
        quorum: int = 1,
        timeout_s: float | None = None,
        cancel_losers: bool = True,
    ) -> None:
        self._arms: list[tuple[str, ArmFn]] = _normalize_arms(arms)
        if quorum < 1:
            raise ValueError("quorum must be >= 1")
        self.judge = judge
        self.quorum = quorum
        self.timeout_s = timeout_s
        self.cancel_losers = cancel_losers

    def run(self, payload: Any, ctx: Any = None) -> TournamentReceiptV1:
        t0 = time.perf_counter()
        deadline = None if self.timeout_s is None else t0 + self.timeout_s
        num_arms = len(self._arms)

        cancel_events = [threading.Event() for _ in range(num_arms)]
        done_queue: queue.Queue[tuple[int, ArmOutcome]] = queue.Queue()
        outcomes: list[ArmOutcome | None] = [None] * num_arms
        completed_indices: set[int] = set()
        accepted: list[tuple[int, ArmOutcome]] = []
        timed_out = False

        executor = ThreadPoolExecutor(max_workers=max(1, num_arms))
        futures: list[Future[None]] = []
        try:
            def _worker(idx: int, arm_id: str, arm_fn: ArmFn, ev: threading.Event) -> None:
                outcome = _execute_arm(arm_id, arm_fn, payload, ctx, ev)
                done_queue.put((idx, outcome))

            for idx, (arm_id, arm_fn) in enumerate(self._arms):
                futures.append(executor.submit(_worker, idx, arm_id, arm_fn, cancel_events[idx]))

            while len(completed_indices) < num_arms:
                if len(accepted) >= self.quorum:
                    if self.cancel_losers:
                        _cancel_remaining(cancel_events, completed_indices)
                    break

                if deadline is not None:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0.0:
                        timed_out = True
                        _cancel_remaining(cancel_events, completed_indices)
                        break
                else:
                    remaining = None

                try:
                    idx, outcome = done_queue.get(timeout=remaining)
                except queue.Empty:
                    timed_out = True
                    _cancel_remaining(cancel_events, completed_indices)
                    break

                completed_indices.add(idx)
                is_accepted = _evaluate_judge(self.judge, outcome)
                outcome.accepted = is_accepted
                outcomes[idx] = outcome
                if is_accepted:
                    accepted.append((idx, outcome))
        finally:
            if self.cancel_losers or timed_out:
                _cancel_remaining(cancel_events, completed_indices)
            executor.shutdown(wait=False, cancel_futures=True)

        total_ms = (time.perf_counter() - t0) * 1000.0

        final_outcomes: list[ArmOutcome] = []
        for idx, (arm_id, _arm_fn) in enumerate(self._arms):
            outcome = outcomes[idx]
            if outcome is not None:
                final_outcomes.append(outcome)
            elif timed_out:
                final_outcomes.append(
                    ArmOutcome(
                        arm_id=arm_id,
                        ok=False,
                        value=None,
                        verdict="TIMEOUT",
                        confidence=0.0,
                        latency_ms=total_ms,
                        cost_usd=0.0,
                        accepted=False,
                        cancelled=True,
                        error="Timed out waiting for quorum",
                    )
                )
            else:
                final_outcomes.append(
                    ArmOutcome(
                        arm_id=arm_id,
                        ok=False,
                        value=None,
                        verdict="UNKNOWN",
                        confidence=0.0,
                        latency_ms=total_ms,
                        cost_usd=0.0,
                        accepted=False,
                        cancelled=True,
                        error="Cancelled after quorum met",
                    )
                )

        disagreement_detected, disagreement_details = _detect_disagreements(final_outcomes)
        total_cost = sum(o.cost_usd for o in final_outcomes)

        if len(accepted) >= self.quorum:
            winner_idx, winner = max(accepted, key=lambda pair: _winner_key(pair[0], pair[1]))
            if self.timeout_s is not None and len(completed_indices) < num_arms:
                latency_saved_ms = max(0.0, self.timeout_s * 1000.0 - total_ms)
            else:
                max_other = max(
                    (o.latency_ms for i, o in enumerate(final_outcomes) if i != winner_idx and not o.cancelled),
                    default=total_ms,
                )
                latency_saved_ms = max(0.0, max_other - winner.latency_ms)
            return TournamentReceiptV1(
                combinator="Race",
                ok=True,
                winner_id=winner.arm_id,
                winner_value=winner.value,
                verdict=winner.verdict,
                confidence=winner.confidence,
                quorum_target=self.quorum,
                quorum_met=len(accepted),
                latency_ms=total_ms,
                latency_saved_ms=latency_saved_ms,
                cost_usd=total_cost,
                cost_delta_usd=max(0.0, total_cost - winner.cost_usd),
                disagreement_detected=disagreement_detected,
                disagreement_details=disagreement_details,
                arms=[o.to_dict() for o in final_outcomes],
            )

        if timed_out:
            return TournamentReceiptV1(
                combinator="Race",
                ok=False,
                winner_id=None,
                winner_value=None,
                verdict="TIMEOUT",
                confidence=0.0,
                quorum_target=self.quorum,
                quorum_met=len(accepted),
                latency_ms=total_ms,
                latency_saved_ms=0.0,
                cost_usd=total_cost,
                cost_delta_usd=0.0,
                disagreement_detected=disagreement_detected,
                disagreement_details=disagreement_details,
                arms=[o.to_dict() for o in final_outcomes],
            )

        completed_outcomes = [o for o in final_outcomes if not o.cancelled]
        if completed_outcomes:
            best_rejected = max(
                completed_outcomes,
                key=lambda o: (verdict_rank(o.verdict), o.confidence, -o.latency_ms),
            )
            fallback_verdict = best_rejected.verdict
        else:
            fallback_verdict = "REJECTED"

        return TournamentReceiptV1(
            combinator="Race",
            ok=False,
            winner_id=None,
            winner_value=None,
            verdict=fallback_verdict,
            confidence=0.0,
            quorum_target=self.quorum,
            quorum_met=len(accepted),
            latency_ms=total_ms,
            latency_saved_ms=0.0,
            cost_usd=total_cost,
            cost_delta_usd=0.0,
            disagreement_detected=disagreement_detected,
            disagreement_details=disagreement_details,
            arms=[o.to_dict() for o in final_outcomes],
        )

    def to_comb(self, *, meta: Any = None) -> Any:
        """Lift this ``Race`` into a ``smartscript_depot.core.algebra.Comb``."""
        if not HAS_CORE_ALGEBRA:
            msg = "smartscript_depot.core.algebra is required for Race.to_comb()"
            raise ImportError(msg)

        race_self = self

        def _fn(inp: Any, ctx: Any) -> Any:
            receipt = race_self.run(inp, ctx)
            return _core_algebra.AlgebraicResult(
                value=receipt.winner_value,
                ok=receipt.ok,
                verdict="ALIGNED" if receipt.ok else "VIOLATION",
                cost_usd=receipt.cost_usd,
                latency_ms=receipt.latency_ms,
                evidence_refs=(
                    f"{receipt.combinator.lower()}:{receipt.winner_id or 'none'}:{receipt.sha256_digest[:12]}",
                ),
                error=None if receipt.ok else f"{receipt.combinator} failed: {receipt.verdict}",
            )

        comb = _core_algebra.Comb(_fn, meta=meta)
        comb._expr_dict = {
            "op": "race",
            "quorum": self.quorum,
            "timeout_s": self.timeout_s,
            "cancel_losers": self.cancel_losers,
            "arms": [arm_id for arm_id, _ in self._arms],
        }
        return comb


class Speculate(_CombinatorMixin):
    """Speculatively run ``fast_arm`` alongside (or before) ``deep_arm``."""

    def __init__(
        self,
        fast_arm: ArmFn,
        deep_arm: ArmFn,
        *,
        confidence_threshold: float = 0.85,
        judge: JudgeFn | None = None,
        timeout_s: float | None = None,
        parallel_launch: bool = True,
    ) -> None:
        self.fast_arm = fast_arm
        self.deep_arm = deep_arm
        self.confidence_threshold = confidence_threshold
        self.judge = judge
        self.timeout_s = timeout_s
        self.parallel_launch = parallel_launch

    def run(self, payload: Any, ctx: Any = None) -> TournamentReceiptV1:
        t0 = time.perf_counter()
        deadline = None if self.timeout_s is None else t0 + self.timeout_s

        fast_event = threading.Event()
        deep_event = threading.Event()
        done_queue: queue.Queue[tuple[str, ArmOutcome]] = queue.Queue()

        fast_outcome: ArmOutcome | None = None
        deep_outcome: ArmOutcome | None = None
        deep_launched = False
        timed_out = False

        executor = ThreadPoolExecutor(max_workers=2)
        try:
            def _worker(arm_id: str, arm_fn: ArmFn, ev: threading.Event) -> None:
                outcome = _execute_arm(arm_id, arm_fn, payload, ctx, ev)
                done_queue.put((arm_id, outcome))

            executor.submit(_worker, "fast", self.fast_arm, fast_event)
            if self.parallel_launch:
                executor.submit(_worker, "deep", self.deep_arm, deep_event)
                deep_launched = True

            while True:
                if fast_outcome is not None:
                    fast_qualified = fast_outcome.accepted and fast_outcome.confidence >= self.confidence_threshold
                    if fast_qualified:
                        deep_event.set()
                        break
                    if not deep_launched:
                        executor.submit(_worker, "deep", self.deep_arm, deep_event)
                        deep_launched = True
                    if deep_outcome is not None:
                        break
                elif not self.parallel_launch and fast_outcome is None:
                    pass
                elif fast_outcome is not None and deep_outcome is not None:
                    break

                if deadline is not None:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0.0:
                        timed_out = True
                        fast_event.set()
                        deep_event.set()
                        break
                else:
                    remaining = None

                try:
                    arm_id, outcome = done_queue.get(timeout=remaining)
                except queue.Empty:
                    timed_out = True
                    fast_event.set()
                    deep_event.set()
                    break

                outcome.accepted = _evaluate_judge(self.judge, outcome)
                if arm_id == "fast":
                    fast_outcome = outcome
                    if outcome.accepted and outcome.confidence >= self.confidence_threshold:
                        deep_event.set()
                        break
                    if not deep_launched:
                        executor.submit(_worker, "deep", self.deep_arm, deep_event)
                        deep_launched = True
                else:
                    deep_outcome = outcome
                    if fast_outcome is not None and not (
                        fast_outcome.accepted and fast_outcome.confidence >= self.confidence_threshold
                    ):
                        break
        finally:
            if deep_outcome is None:
                deep_event.set()
            if fast_outcome is None:
                fast_event.set()
            executor.shutdown(wait=False, cancel_futures=True)

        total_ms = (time.perf_counter() - t0) * 1000.0

        fast_qualified = (
            fast_outcome is not None
            and fast_outcome.accepted
            and fast_outcome.confidence >= self.confidence_threshold
        )

        final_outcomes: list[ArmOutcome] = []
        if fast_outcome is not None:
            final_outcomes.append(fast_outcome)
        elif timed_out:
            final_outcomes.append(
                ArmOutcome(
                    arm_id="fast",
                    ok=False,
                    value=None,
                    verdict="TIMEOUT",
                    confidence=0.0,
                    latency_ms=total_ms,
                    cost_usd=0.0,
                    accepted=False,
                    cancelled=True,
                    error="Timed out",
                )
            )
        else:
            final_outcomes.append(
                ArmOutcome(
                    arm_id="fast",
                    ok=False,
                    value=None,
                    verdict="UNKNOWN",
                    confidence=0.0,
                    latency_ms=total_ms,
                    cost_usd=0.0,
                    accepted=False,
                    cancelled=True,
                    error="Cancelled",
                )
            )

        if deep_outcome is not None:
            final_outcomes.append(deep_outcome)
        elif timed_out and not fast_qualified:
            final_outcomes.append(
                ArmOutcome(
                    arm_id="deep",
                    ok=False,
                    value=None,
                    verdict="TIMEOUT",
                    confidence=0.0,
                    latency_ms=total_ms,
                    cost_usd=0.0,
                    accepted=False,
                    cancelled=True,
                    error="Timed out",
                )
            )
        else:
            final_outcomes.append(
                ArmOutcome(
                    arm_id="deep",
                    ok=False,
                    value=None,
                    verdict="UNKNOWN",
                    confidence=0.0,
                    latency_ms=total_ms,
                    cost_usd=0.0,
                    accepted=False,
                    cancelled=True,
                    error="Cancelled after fast arm met confidence threshold",
                )
            )

        disagreement_detected, disagreement_details = _detect_disagreements(final_outcomes)
        total_cost = sum(o.cost_usd for o in final_outcomes)

        if fast_qualified and fast_outcome is not None:
            if deep_outcome is not None:
                latency_saved_ms = max(0.0, deep_outcome.latency_ms - fast_outcome.latency_ms)
                cost_delta_usd = max(0.0, total_cost - fast_outcome.cost_usd)
            elif self.timeout_s is not None and self.timeout_s * 1000.0 > total_ms:
                latency_saved_ms = max(0.0, self.timeout_s * 1000.0 - total_ms)
                cost_delta_usd = 0.0
            else:
                latency_saved_ms = max(fast_outcome.latency_ms, 0.001)
                cost_delta_usd = 0.0
            return TournamentReceiptV1(
                combinator="Speculate",
                ok=True,
                winner_id=fast_outcome.arm_id,
                winner_value=fast_outcome.value,
                verdict=fast_outcome.verdict,
                confidence=fast_outcome.confidence,
                quorum_target=1,
                quorum_met=1,
                latency_ms=total_ms,
                latency_saved_ms=latency_saved_ms,
                cost_usd=total_cost,
                cost_delta_usd=cost_delta_usd,
                disagreement_detected=disagreement_detected,
                disagreement_details=disagreement_details,
                arms=[o.to_dict() for o in final_outcomes],
            )

        if deep_outcome is not None and deep_outcome.accepted:
            return TournamentReceiptV1(
                combinator="Speculate",
                ok=True,
                winner_id=deep_outcome.arm_id,
                winner_value=deep_outcome.value,
                verdict=deep_outcome.verdict,
                confidence=deep_outcome.confidence,
                quorum_target=1,
                quorum_met=1,
                latency_ms=total_ms,
                latency_saved_ms=0.0,
                cost_usd=total_cost,
                cost_delta_usd=max(0.0, total_cost - deep_outcome.cost_usd),
                disagreement_detected=disagreement_detected,
                disagreement_details=disagreement_details,
                arms=[o.to_dict() for o in final_outcomes],
            )

        if timed_out:
            return TournamentReceiptV1(
                combinator="Speculate",
                ok=False,
                winner_id=None,
                winner_value=None,
                verdict="TIMEOUT",
                confidence=0.0,
                quorum_target=1,
                quorum_met=0,
                latency_ms=total_ms,
                latency_saved_ms=0.0,
                cost_usd=total_cost,
                cost_delta_usd=0.0,
                disagreement_detected=disagreement_detected,
                disagreement_details=disagreement_details,
                arms=[o.to_dict() for o in final_outcomes],
            )

        completed_outcomes = [o for o in final_outcomes if not o.cancelled]
        if completed_outcomes:
            best_rejected = max(
                completed_outcomes,
                key=lambda o: (verdict_rank(o.verdict), o.confidence, -o.latency_ms),
            )
            fallback_verdict = best_rejected.verdict
        else:
            fallback_verdict = "REJECTED"

        return TournamentReceiptV1(
            combinator="Speculate",
            ok=False,
            winner_id=None,
            winner_value=None,
            verdict=fallback_verdict,
            confidence=0.0,
            quorum_target=1,
            quorum_met=0,
            latency_ms=total_ms,
            latency_saved_ms=0.0,
            cost_usd=total_cost,
            cost_delta_usd=0.0,
            disagreement_detected=disagreement_detected,
            disagreement_details=disagreement_details,
            arms=[o.to_dict() for o in final_outcomes],
        )

    def to_comb(self, *, meta: Any = None) -> Any:
        """Lift this ``Speculate`` into a ``smartscript_depot.core.algebra.Comb``."""
        if not HAS_CORE_ALGEBRA:
            msg = "smartscript_depot.core.algebra is required for Speculate.to_comb()"
            raise ImportError(msg)

        spec_self = self

        def _fn(inp: Any, ctx: Any) -> Any:
            receipt = spec_self.run(inp, ctx)
            return _core_algebra.AlgebraicResult(
                value=receipt.winner_value,
                ok=receipt.ok,
                verdict="ALIGNED" if receipt.ok else "VIOLATION",
                cost_usd=receipt.cost_usd,
                latency_ms=receipt.latency_ms,
                evidence_refs=(
                    f"{receipt.combinator.lower()}:{receipt.winner_id or 'none'}:{receipt.sha256_digest[:12]}",
                ),
                error=None if receipt.ok else f"{receipt.combinator} failed: {receipt.verdict}",
            )

        comb = _core_algebra.Comb(_fn, meta=meta)
        comb._expr_dict = {
            "op": "speculate",
            "confidence_threshold": self.confidence_threshold,
            "timeout_s": self.timeout_s,
            "parallel_launch": self.parallel_launch,
        }
        return comb


def RaceComb(
    arms: Mapping[str, ArmFn] | Sequence[ArmFn],
    *,
    judge: JudgeFn | None = None,
    quorum: int = 1,
    timeout_s: float | None = None,
    cancel_losers: bool = True,
    meta: Any = None,
) -> Any:
    """Construct a ``Race`` and lift it into a ``Comb``."""
    return Race(
        arms,
        judge=judge,
        quorum=quorum,
        timeout_s=timeout_s,
        cancel_losers=cancel_losers,
    ).to_comb(meta=meta)


def SpeculateComb(
    fast_arm: ArmFn,
    deep_arm: ArmFn,
    *,
    confidence_threshold: float = 0.85,
    judge: JudgeFn | None = None,
    timeout_s: float | None = None,
    parallel_launch: bool = True,
    meta: Any = None,
) -> Any:
    """Construct a ``Speculate`` and lift it into a ``Comb``."""
    return Speculate(
        fast_arm,
        deep_arm,
        confidence_threshold=confidence_threshold,
        judge=judge,
        timeout_s=timeout_s,
        parallel_launch=parallel_launch,
    ).to_comb(meta=meta)


def Fallback(primary: Callable[..., Any], fallback: Callable[..., Any]) -> Any:
    """Return a fallback combinator, delegating to ``core.algebra.Fallback`` for ``Comb`` operands."""
    if (
        HAS_CORE_ALGEBRA
        and hasattr(_core_algebra, "Fallback")
        and isinstance(primary, _core_algebra.Comb)
        and isinstance(fallback, _core_algebra.Comb)
    ):
        return _core_algebra.Fallback(primary, fallback)
    return _FallbackCombinator(primary, fallback)


__all__ = [
    "HAS_CORE_ALGEBRA",
    "VERDICT_RANK",
    "ArmOutcome",
    "Fallback",
    "Race",
    "RaceComb",
    "Speculate",
    "SpeculateComb",
    "TournamentReceiptV1",
    "compute_receipt_digest",
    "verdict_rank",
]
