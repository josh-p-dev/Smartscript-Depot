from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.frontier.speculative import (
    HAS_CORE_ALGEBRA,
    ArmOutcome,
    Race,
    Speculate,
    TournamentReceiptV1,
    compute_receipt_digest,
)

PACK_PATH = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "smartscript_depot"
    / "packs"
    / "frontier"
    / "speculative-race.smartscript.json"
)

FORBIDDEN_SLUG_PATTERNS = (
    re.compile(r"gpt-", re.IGNORECASE),
    re.compile(r"claude-", re.IGNORECASE),
    re.compile(r"gemini-", re.IGNORECASE),
    re.compile(r"deepseek-", re.IGNORECASE),
    re.compile(r"llama-", re.IGNORECASE),
    re.compile(r"jev-", re.IGNORECASE),
    re.compile(r"\banthropic\b", re.IGNORECASE),
    re.compile(r"\bopenai\b", re.IGNORECASE),
    re.compile(r":floor", re.IGNORECASE),
)

FORBIDDEN_PATH_PATTERNS = (
    re.compile("C:" + r"\\Users\\", re.IGNORECASE),
    re.compile("/" + "Users" + "/", re.IGNORECASE),
    re.compile("D:" + r"\\", re.IGNORECASE),
)


def _wait_or_cancel(cancel_event: threading.Event, seconds: float) -> bool:
    """Wait up to ``seconds`` returning True if cancelled."""
    return cancel_event.wait(timeout=seconds)


def test_race_fast_winner_cancels_slow_loser() -> None:
    slow_started = threading.Event()
    slow_cancelled = threading.Event()

    def fast_arm(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        assert not cancel_event.is_set()
        time.sleep(0.02)
        return ArmOutcome(
            arm_id="fast",
            ok=True,
            value={"answer": payload["q"], "source": "fast"},
            verdict="VERIFIED",
            confidence=0.95,
            latency_ms=20.0,
            cost_usd=0.001,
        )

    def slow_arm(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        slow_started.set()
        if _wait_or_cancel(cancel_event, 5.0):
            slow_cancelled.set()
            return ArmOutcome(
                arm_id="slow",
                ok=False,
                verdict="TIMEOUT",
                confidence=0.0,
                cancelled=True,
            )
        return ArmOutcome(
            arm_id="slow",
            ok=True,
            value={"answer": "late"},
            verdict="OK",
            confidence=0.8,
            latency_ms=5000.0,
            cost_usd=0.05,
        )

    t0 = time.monotonic()
    receipt = Race({"fast": fast_arm, "slow": slow_arm}, quorum=1, cancel_losers=True).run({"q": 42})
    elapsed = time.monotonic() - t0

    assert isinstance(receipt, TournamentReceiptV1)
    assert receipt.ok is True
    assert receipt.combinator == "Race"
    assert receipt.winner_id == "fast"
    assert receipt.winner_value == {"answer": 42, "source": "fast"}
    assert receipt.quorum_met == 1
    assert receipt.quorum_target == 1
    assert elapsed < 0.5, f"Race waited on slow arm ({elapsed:.3f}s)"
    assert slow_started.wait(timeout=0.5)
    assert slow_cancelled.wait(timeout=0.5), "Slow arm cancel_event was not set"


def test_race_judge_rejects_fast_wrong_arm_and_records_disagreement() -> None:
    def fast_wrong(payload: Any) -> ArmOutcome:
        time.sleep(0.01)
        return ArmOutcome(
            arm_id="fast_wrong",
            ok=True,
            value={"answer": "wrong"},
            verdict="OK",
            confidence=0.99,
            latency_ms=10.0,
            cost_usd=0.001,
        )

    def slow_accurate(payload: Any) -> ArmOutcome:
        time.sleep(0.05)
        return ArmOutcome(
            arm_id="slow_accurate",
            ok=True,
            value={"answer": "right"},
            verdict="VERIFIED",
            confidence=0.92,
            latency_ms=50.0,
            cost_usd=0.01,
        )

    def judge(outcome: ArmOutcome) -> bool:
        return isinstance(outcome.value, dict) and outcome.value.get("answer") == "right"

    receipt = Race(
        {"fast_wrong": fast_wrong, "slow_accurate": slow_accurate},
        judge=judge,
        quorum=1,
    ).run({"q": "verify"})

    assert receipt.ok is True
    assert receipt.winner_id == "slow_accurate"
    assert receipt.winner_value == {"answer": "right"}
    assert receipt.disagreement_detected is True
    assert len(receipt.disagreement_details) > 0


def test_race_quorum_two_cancels_slowest_loser() -> None:
    slow_started = threading.Event()
    slow_cancelled = threading.Event()

    def arm_a(payload: Any) -> ArmOutcome:
        time.sleep(0.01)
        return ArmOutcome(arm_id="a", ok=True, value="consensus", verdict="PASS", confidence=0.9, latency_ms=10.0)

    def arm_b(payload: Any) -> ArmOutcome:
        time.sleep(0.04)
        return ArmOutcome(arm_id="b", ok=True, value="consensus", verdict="VERIFIED", confidence=0.95, latency_ms=40.0)

    def arm_slow(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        slow_started.set()
        if _wait_or_cancel(cancel_event, 5.0):
            slow_cancelled.set()
            return ArmOutcome(arm_id="slow", ok=False, verdict="TIMEOUT", confidence=0.0, cancelled=True)
        return ArmOutcome(arm_id="slow", ok=True, value="late", verdict="OK", confidence=0.5, latency_ms=5000.0)

    t0 = time.monotonic()
    receipt = Race({"a": arm_a, "b": arm_b, "slow": arm_slow}, quorum=2, cancel_losers=True).run({})
    elapsed = time.monotonic() - t0

    assert receipt.ok is True
    assert receipt.quorum_target == 2
    assert receipt.quorum_met == 2
    assert receipt.winner_id == "b"
    assert elapsed < 0.5, f"Quorum race waited on slowest arm ({elapsed:.3f}s)"
    assert slow_started.wait(timeout=0.5)
    assert slow_cancelled.wait(timeout=0.5), "Slowest arm should be cancelled once quorum=2 is reached"


def test_speculate_high_confidence_short_circuits_and_cancels_deep() -> None:
    deep_cancelled = threading.Event()
    deep_started = threading.Event()

    def fast_arm(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        time.sleep(0.02)
        return ArmOutcome(
            arm_id="fast",
            ok=True,
            value={"result": "fast-ok"},
            verdict="VERIFIED",
            confidence=0.95,
            latency_ms=20.0,
            cost_usd=0.001,
        )

    def deep_arm(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        deep_started.set()
        if _wait_or_cancel(cancel_event, 5.0):
            deep_cancelled.set()
            return ArmOutcome(arm_id="deep", ok=False, verdict="TIMEOUT", confidence=0.0, cancelled=True)
        return ArmOutcome(
            arm_id="deep",
            ok=True,
            value={"result": "deep-ok"},
            verdict="VERIFIED",
            confidence=0.99,
            latency_ms=5000.0,
            cost_usd=0.05,
        )

    t0 = time.monotonic()
    receipt = Speculate(fast_arm, deep_arm, confidence_threshold=0.85, parallel_launch=True).run({"task": "t1"})
    elapsed = time.monotonic() - t0

    assert receipt.ok is True
    assert receipt.combinator == "Speculate"
    assert receipt.winner_id == "fast"
    assert receipt.winner_value == {"result": "fast-ok"}
    assert receipt.latency_saved_ms >= 0.0
    assert receipt.cost_delta_usd >= 0.0
    assert elapsed < 0.5, f"Speculate waited on deep arm ({elapsed:.3f}s)"
    assert deep_started.wait(timeout=0.5)
    assert deep_cancelled.wait(timeout=0.5), "Deep arm cancel_event was not set on high-confidence short-circuit"


@pytest.mark.parametrize("parallel_launch", [True, False])
def test_speculate_low_confidence_falls_back_to_deep(parallel_launch: bool) -> None:
    def fast_arm(payload: Any) -> ArmOutcome:
        time.sleep(0.01)
        return ArmOutcome(
            arm_id="fast",
            ok=True,
            value={"result": "uncertain"},
            verdict="WARN",
            confidence=0.45,
            latency_ms=10.0,
            cost_usd=0.001,
        )

    def deep_arm(payload: Any) -> ArmOutcome:
        time.sleep(0.04)
        return ArmOutcome(
            arm_id="deep",
            ok=True,
            value={"result": "verified-deep"},
            verdict="VERIFIED",
            confidence=0.97,
            latency_ms=40.0,
            cost_usd=0.02,
        )

    receipt = Speculate(
        fast_arm,
        deep_arm,
        confidence_threshold=0.85,
        parallel_launch=parallel_launch,
    ).run({"task": "t2"})

    assert receipt.ok is True
    assert receipt.combinator == "Speculate"
    assert receipt.winner_id == "deep"
    assert receipt.winner_value == {"result": "verified-deep"}
    assert receipt.disagreement_detected is True
    assert len(receipt.disagreement_details) > 0


def test_race_timeout_fails_closed_and_signals_cancel() -> None:
    arm_cancelled = [threading.Event(), threading.Event()]

    def hang_0(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        if _wait_or_cancel(cancel_event, 5.0):
            arm_cancelled[0].set()
        return ArmOutcome(arm_id="hang_0", ok=True, value="too_late", verdict="OK")

    def hang_1(payload: Any, cancel_event: threading.Event) -> ArmOutcome:
        if _wait_or_cancel(cancel_event, 5.0):
            arm_cancelled[1].set()
        return ArmOutcome(arm_id="hang_1", ok=True, value="too_late", verdict="OK")

    t0 = time.monotonic()
    receipt = Race({"hang_0": hang_0, "hang_1": hang_1}, timeout_s=0.1).run({})
    elapsed = time.monotonic() - t0

    assert receipt.ok is False
    assert receipt.verdict == "TIMEOUT"
    assert receipt.winner_id is None
    assert receipt.winner_value is None
    assert elapsed < 1.0
    assert arm_cancelled[0].wait(timeout=0.5)
    assert arm_cancelled[1].wait(timeout=0.5)


def test_deterministic_tie_break_and_sha256_digest() -> None:
    def make_arm(
        arm_id: str,
        verdict: str,
        confidence: float,
        latency_ms: float,
        cost_usd: float,
    ) -> Any:
        def _fn(payload: Any) -> ArmOutcome:
            return ArmOutcome(
                arm_id=arm_id,
                ok=True,
                value=arm_id,
                verdict=verdict,
                confidence=confidence,
                latency_ms=latency_ms,
                cost_usd=cost_usd,
            )

        return _fn

    # Higher verdict_rank wins over higher confidence.
    r1 = Race(
        {
            "pass_high_conf": make_arm("pass_high_conf", "PASS", 0.99, 5.0, 0.001),
            "verified_lower_conf": make_arm("verified_lower_conf", "VERIFIED", 0.80, 50.0, 0.05),
        },
        quorum=2,
    ).run({})
    assert r1.winner_id == "verified_lower_conf"

    # Same verdict -> higher confidence wins.
    r2 = Race(
        {
            "low_conf": make_arm("low_conf", "VERIFIED", 0.85, 5.0, 0.001),
            "high_conf": make_arm("high_conf", "VERIFIED", 0.95, 50.0, 0.05),
        },
        quorum=2,
    ).run({})
    assert r2.winner_id == "high_conf"

    # Same verdict & confidence -> lower latency wins.
    r3 = Race(
        {
            "slow": make_arm("slow", "VERIFIED", 0.90, 80.0, 0.001),
            "fast": make_arm("fast", "VERIFIED", 0.90, 20.0, 0.05),
        },
        quorum=2,
    ).run({})
    assert r3.winner_id == "fast"

    # Same verdict, confidence & latency -> lower cost wins.
    r4 = Race(
        {
            "expensive": make_arm("expensive", "VERIFIED", 0.90, 20.0, 0.05),
            "cheap": make_arm("cheap", "VERIFIED", 0.90, 20.0, 0.002),
        },
        quorum=2,
    ).run({})
    assert r4.winner_id == "cheap"

    # Canonical SHA-256 digest matches recomputed digest for every receipt.
    for receipt in (r1, r2, r3, r4):
        as_dict = receipt.to_dict()
        assert len(receipt.sha256_digest) == 64
        assert compute_receipt_digest(as_dict) == receipt.sha256_digest
        # Mutating a single field must change the digest.
        mutated = dict(as_dict)
        mutated["winner_id"] = "tampered"
        assert compute_receipt_digest(mutated) != receipt.sha256_digest


def test_pack_manifest_valid_and_clean() -> None:
    raw = PACK_PATH.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert data["schema_version"] == "smartscript.v2.1"
    assert data["id"] == "frontier/speculative-race"
    assert data["uri"] == "depot://frontier/speculative-race"
    assert data["name"] == "Speculative Race"
    assert data["version"] == "1.0.0"
    assert isinstance(data["description"], str) and len(data["description"]) > 10
    assert data["fallback_ref"] == "depot://bases/3gear-core"

    assert data["maturity_meta"] == {
        "tier": "frontier",
        "stability": "experimental",
        "determinism": "receipt_sha256",
    }

    assert isinstance(data["effect_row"], list) and len(data["effect_row"]) > 0
    assert "expr" in data and data["expr"]["op"] == "speculate"
    assert "confidence_threshold" in data["expr"]
    assert "cancel_losers" in data["expr"]
    assert data["expr"]["fast_arm"]["op"] == "race"
    assert "quorum" in data["expr"]["fast_arm"]

    assert "input" in data["io_schema"]
    assert "output" in data["io_schema"]
    output_required = set(data["io_schema"]["output"]["required"])
    assert {"schema_version", "combinator", "ok", "verdict", "sha256_digest"}.issubset(output_required)

    for pattern in FORBIDDEN_SLUG_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden model slug matched {pattern.pattern}"
    for pattern in FORBIDDEN_PATH_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden local path matched {pattern.pattern}"


def test_optional_core_algebra_and_composition() -> None:
    assert isinstance(HAS_CORE_ALGEBRA, bool)

    def ok_arm(payload: Any) -> ArmOutcome:
        return ArmOutcome(arm_id="ok_arm", ok=True, value=payload["x"] + 1, verdict="PASS", confidence=0.9)

    def fail_arm(payload: Any) -> ArmOutcome:
        return ArmOutcome(arm_id="fail_arm", ok=False, value=None, verdict="ERROR", confidence=0.0, error="boom")

    def fallback_arm(payload: Any) -> ArmOutcome:
        return ArmOutcome(arm_id="fallback", ok=True, value=payload["x"] * 10, verdict="VERIFIED", confidence=0.95)

    # Sequential composition with >>
    piped = Race({"ok": ok_arm}) >> (lambda val: val * 2)
    assert piped({"x": 4}) == 10

    # Fallback composition with |
    with_fallback = Race({"fail": fail_arm}) | Race({"fallback": fallback_arm})
    fb_receipt = with_fallback({"x": 3})
    assert isinstance(fb_receipt, TournamentReceiptV1)
    assert fb_receipt.ok is True
    assert fb_receipt.winner_id == "fallback"
    assert fb_receipt.winner_value == 30
