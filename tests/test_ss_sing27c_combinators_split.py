"""Parity and behavioral tests for the SS-SING-27C combinators Strangler-Fig split."""

from __future__ import annotations

import asyncio
from pathlib import Path

from smartscript_depot import runtime_async
from smartscript_depot.core.algebra import AlgebraicResult, Comb
from smartscript_depot.runtime_async import (
    _combinators_fanout,
    _combinators_gate,
    _combinators_helpers,
    _combinators_race,
    combinators,
)
from smartscript_depot.runtime_async.combinators import (
    AsyncComb,
    AsyncFanOut,
    AsyncGate,
    AsyncPipe,
    AsyncRace,
    AsyncSpeculate,
    lift_sync_comb,
)
from smartscript_depot.runtime_async.governor import RateLimitError
from smartscript_depot.runtime_async.streaming import ensure_async_context

EXPECTED_EXPORTS = {
    "AsyncComb",
    "AsyncFanOut",
    "AsyncGate",
    "AsyncPipe",
    "AsyncRace",
    "AsyncSpeculate",
    "lift_sync_comb",
}


def test_combinators_reexport_parity_and_identity() -> None:
    """Facade preserves all public exports and exact identity with sibling cells."""
    assert set(combinators.__all__) == EXPECTED_EXPORTS
    for name in EXPECTED_EXPORTS:
        assert hasattr(combinators, name)
        assert getattr(runtime_async, name) is getattr(combinators, name)

    assert combinators.AsyncFanOut is _combinators_fanout.AsyncFanOut
    assert combinators.AsyncRace is _combinators_race.AsyncRace
    assert combinators.AsyncSpeculate is _combinators_race.AsyncSpeculate
    assert combinators.AsyncGate is _combinators_gate.AsyncGate
    assert combinators.AsyncComb.__module__ == "smartscript_depot.runtime_async.combinators"


def test_combinators_facade_loc_budget_and_no_fractalpus_import() -> None:
    """combinators.py stays within the Strangler-Fig LOC ceiling with zero fractalpus imports."""
    runtime_dir = Path(combinators.__file__).parent
    facade_lines = (runtime_dir / "combinators.py").read_text(encoding="utf-8").splitlines()
    assert len(facade_lines) <= 550

    for py_file in sorted(runtime_dir.glob("*combinators*.py")):
        src = py_file.read_text(encoding="utf-8")
        assert "fractalpus" not in src


def test_pipe_lift_and_operators_behavior() -> None:
    """AsyncComb >>, |, lift_sync_comb, and AsyncPipe G8 short-circuit behave identically."""

    async def _run() -> None:
        sync_double = Comb(lambda x, _ctx: AlgebraicResult(value=x * 2), op="double")
        lifted = lift_sync_comb(sync_double)

        async def _add_one(x: int) -> int:
            await asyncio.sleep(0)
            return x + 1

        chain = lifted >> AsyncComb(_add_one, op="add_one")
        res = await chain.arun(4)
        assert res.ok is True
        assert res.value == 9

        paired = lifted | AsyncComb(_add_one, op="add_one")
        pair_res = await paired.arun(4)
        assert pair_res.ok is True
        assert pair_res.value == (8, 5)

        async def _violate(x: int) -> AlgebraicResult[int]:
            return AlgebraicResult(value=x, ok=True, verdict="VIOLATION", error="blocked")

        ran_after = False

        async def _after(x: int) -> int:
            nonlocal ran_after
            ran_after = True
            return x + 100

        short_pipe = AsyncPipe(_violate, _after)
        short_res = await short_pipe.arun(7)
        assert short_res.ok is False
        assert short_res.verdict == "VIOLATION"
        assert ran_after is False

    asyncio.run(_run())


def test_fanout_map_branches_and_rate_limit_helpers() -> None:
    """AsyncFanOut supports map mode, empty input, multi-branch list mode, and 429 helpers."""

    async def _run() -> None:
        async def _scale(x: int) -> int:
            return x * 10

        fan = AsyncFanOut.over(_scale)
        res = await fan.arun([1, 2, 3])
        assert res.ok is True
        assert res.value == [10, 20, 30]

        empty_res = await fan.arun([])
        assert empty_res.ok is True
        assert empty_res.value == []

        branch_fan = AsyncFanOut([lambda x: x + 1, lambda x: x + 2])
        branch_res = await branch_fan.arun(10)
        assert branch_res.ok is True
        assert branch_res.value == [11, 12]

    asyncio.run(_run())

    err = RateLimitError("slow down", retry_after="0.25")
    assert _combinators_helpers._is_rate_limit_error(err) is True
    assert _combinators_helpers._extract_retry_after_s(err) == 0.25
    assert _combinators_helpers._is_rate_limit_error(ValueError("nope")) is False


def test_race_cancels_loser_and_speculate_routes_by_confidence() -> None:
    """AsyncRace cancels slow losers on quorum and AsyncSpeculate respects confidence."""

    async def _run() -> None:
        ctx = ensure_async_context(None)
        loser_cancelled = False

        async def _fast(x: str) -> str:
            await asyncio.sleep(0.01)
            return f"fast:{x}"

        async def _slow(x: str) -> str:
            nonlocal loser_cancelled
            try:
                await asyncio.sleep(2.0)
                return f"slow:{x}"
            except asyncio.CancelledError:
                loser_cancelled = True
                raise

        race = AsyncRace({"fast": _fast, "slow": _slow}, quorum=1, cancel_losers=True)
        race_res = await race.arun("ok", ctx)
        assert race_res.ok is True
        assert race_res.value == "fast:ok"
        assert "race_winner:fast" in race_res.evidence_refs
        assert loser_cancelled is True

        spec_fast_wins = AsyncSpeculate(
            lambda _x: {"answer": "quick", "confidence": 0.95},
            lambda _x: {"answer": "deep", "confidence": 0.99},
            confidence_threshold=0.85,
            parallel_launch=False,
        )
        spec_res1 = await spec_fast_wins.arun("q")
        assert spec_res1.ok is True
        assert spec_res1.value["answer"] == "quick"
        assert "race_winner:fast" in spec_res1.evidence_refs

        spec_deep_wins = AsyncSpeculate(
            lambda _x: {"answer": "unsure", "confidence": 0.2},
            lambda _x: {"answer": "deep", "confidence": 0.99},
            confidence_threshold=0.85,
            parallel_launch=False,
        )
        spec_res2 = await spec_deep_wins.arun("q")
        assert spec_res2.ok is True
        assert spec_res2.value["answer"] == "deep"
        assert "race_winner:deep" in spec_res2.evidence_refs

    asyncio.run(_run())


def test_gate_routes_act_escalate_and_fails_closed() -> None:
    """AsyncGate routes act/escalate and fails closed to hold on unknown decisions."""

    async def _run() -> None:
        gate = AsyncGate(
            lambda x: x,
            on_act=lambda _x: "acted",
            on_escalate=lambda _x: "escalated",
            on_hold=lambda _x: "held",
        )
        assert (await gate.arun("act")).value == "acted"
        assert (await gate.arun("escalate")).value == "escalated"
        assert (await gate.arun("unexpected")).value == "held"

        default_hold = AsyncGate(lambda _x: "unknown")
        res = await default_hold.arun("payload")
        assert res.ok is False
        assert res.verdict == "ESCALATE_TO_S2B"

    asyncio.run(_run())
