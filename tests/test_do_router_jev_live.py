"""Behavioral tests for live JevS1Client integration in DoRouter (SSD-B3 #102)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.config.providers import JevS1Client
from smartscript_depot.meta import do_router as do_router_mod
from smartscript_depot.meta.composer import SmartScriptComposer
from smartscript_depot.meta.do_router import DoBudgetError, DoCostLedger, DoRouter

_SYNTHETIC_JEV_KEY = "jev-" + "test-" + "key"


def _make_recording_transport(
    choice: str,
    jev_call_id: str,
    calls: list[dict[str, Any]],
) -> Any:
    def _transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        calls.append(
            {
                "url": url,
                "payload": payload,
                "headers": headers,
                "timeout_s": timeout_s,
            }
        )
        return {
            "jev_call_id": jev_call_id,
            "answers": {
                "q0": {
                    "choice": choice,
                    "confidence": 0.91,
                }
            },
        }

    return _transport


def test_do_cost_ledger_defaults_and_explicit_caps() -> None:
    ledger = DoCostLedger(root_trace_id="trace-default")
    assert ledger.max_s2_calls is None
    assert ledger.max_cost_usd is None

    for _ in range(20):
        ledger.charge(cost_usd=0.05, s2_calls=1)
    assert ledger.s2_calls == 20
    assert ledger.spent_usd == pytest.approx(1.0)

    s2_capped = DoCostLedger(root_trace_id="trace-s2-cap", max_s2_calls=3)
    s2_capped.charge(s2_calls=3)
    with pytest.raises(DoBudgetError):
        s2_capped.charge(s2_calls=1)

    cost_capped = DoCostLedger(root_trace_id="trace-cost-cap", max_cost_usd=0.05)
    cost_capped.charge(cost_usd=0.03)
    with pytest.raises(DoBudgetError):
        cost_capped.charge(cost_usd=0.03)


@pytest.mark.parametrize(
    ("choice", "expected_route", "expected_status"),
    [
        ("ROUTE_TO_EXISTING", "ROUTE_TO_EXISTING", "ok"),
        ("AUTO_COMPOSE_NOW", "AUTO_COMPOSE_NOW", "ok"),
        ("PASS_THROUGH", "PASS_THROUGH", "fallback"),
        ("HOLD", "HOLD", "held"),
    ],
)
def test_do_router_dispatch_invokes_jev_s1_live(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    choice: str,
    expected_route: str,
    expected_status: str,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", _SYNTHETIC_JEV_KEY)
    calls: list[dict[str, Any]] = []
    call_id = f"jev-test-{choice.lower()}"
    client = JevS1Client(transport=_make_recording_transport(choice, call_id, calls))
    router = DoRouter(
        jev_client=client,
        composer=SmartScriptComposer(store_dir=tmp_path),
    )

    receipt = router.dispatch("summarize recent telemetry", s1_scores=None)
    decision = receipt["outputs"]["decision"]

    assert len(calls) == 1
    assert decision["provenance"] == "s1_jev_live"
    assert decision["jev_call_id"] == call_id
    assert receipt["route"] == expected_route
    assert receipt["status"] == expected_status
    if choice == "AUTO_COMPOSE_NOW":
        assert "composed" in receipt["outputs"]


def test_do_router_dispatch_missing_jev_credential_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    calls: list[dict[str, Any]] = []
    client = JevS1Client(transport=_make_recording_transport("ROUTE_TO_EXISTING", "jev-unused", calls))
    router = DoRouter(
        jev_client=client,
        composer=SmartScriptComposer(store_dir=tmp_path),
    )

    receipt = router.dispatch("summarize recent telemetry", s1_scores=None)
    decision = receipt["outputs"]["decision"]

    assert calls == []
    assert decision["provenance"] == "intelligence_unavailable"
    assert decision["jev_call_id"] is None


def test_do_router_dispatch_failing_transport_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", _SYNTHETIC_JEV_KEY)

    def _failing_transport(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> dict[str, Any]:
        del url, payload, headers, timeout_s
        raise RuntimeError("transport down")

    client = JevS1Client(transport=_failing_transport)
    router = DoRouter(
        jev_client=client,
        composer=SmartScriptComposer(store_dir=tmp_path),
    )

    receipt = router.dispatch("summarize recent telemetry", s1_scores=None)
    decision = receipt["outputs"]["decision"]

    assert decision["provenance"] == "intelligence_unavailable"
    assert decision["jev_call_id"] is None


def test_do_router_dispatch_read_only_leaf_bypasses_jev(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("JEV_API_KEY", _SYNTHETIC_JEV_KEY)
    calls: list[dict[str, Any]] = []
    client = JevS1Client(transport=_make_recording_transport("HOLD", "jev-should-not-call", calls))
    router = DoRouter(
        jev_client=client,
        composer=SmartScriptComposer(store_dir=tmp_path),
    )

    receipt = router.dispatch("verify/slice", read_only_leaf=True, s1_scores=None)

    assert calls == []
    assert receipt["route"] == "S0_PRECISION_LEAF"
    assert receipt["status"] == "ok"
    assert receipt["outputs"]["s1_calls"] == 0


def test_do_router_source_hygiene_and_loc_ceiling() -> None:
    source_path = Path(do_router_mod.__file__)
    source = source_path.read_text(encoding="utf-8")
    lines = source.splitlines()

    assert len(lines) < 250

    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("fractalpus")
        elif isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("fractalpus")

    for forbidden in ("HARDCODED_VERBS", "VERB_LIST", "KNOWN_VERBS"):
        assert forbidden not in source
