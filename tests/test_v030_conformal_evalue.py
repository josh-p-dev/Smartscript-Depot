"""Statistical, algebraic, and live-router tests for v0.3.0 conformal + E-value gating."""

from __future__ import annotations

import math
import os
import random
import statistics
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.calibration import (
    CONFORMAL_RECEIPT_SCHEMA_VERSION,
    ConformalGateComb,
    ConformalGateReceiptV1,
    EValueDriftMonitor,
    OnlineAdaptiveConformalCalibrator,
    SplitConformalCalibrator,
    binary_nonconformity_score,
    compute_conformal_receipt_digest,
    conformal_quantile,
    decision_from_binary_set,
    multiclass_nonconformity_score,
)
from smartscript_depot.calibration.conformal import (
    DEFAULT_DTACI_GAMMAS,
    DtACICalibrator,
)
from smartscript_depot.config.router import CapabilityRouter
from smartscript_depot.constitution.calibration import PairedLabelCalibrationLedger
from smartscript_depot.core.algebra import (
    AlgebraicResult,
    Comb,
    ExecContext,
    FanOut,
    Fence,
    Judge,
)
from smartscript_depot.core.dag import load_manifest_from_file

_REPO_ROOT = Path(__file__).resolve().parent.parent
_MANIFEST_PATH = (
    _REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "frontier"
    / "conformal-gate.smartscript.json"
)


# ---------------------------------------------------------------------------
# 1. Finite-sample conformal coverage, exact quantile, multiclass, 3-way map
# ---------------------------------------------------------------------------


def test_finite_sample_conformal_quantile_exact() -> None:
    scores = [0.05, 0.12, 0.18, 0.25, 0.33, 0.41, 0.55, 0.67, 0.80, 0.92]
    n = len(scores)
    alpha = 0.20
    k = math.ceil((n + 1) * (1.0 - alpha))
    assert k == 9
    assert conformal_quantile(scores, alpha) == pytest.approx(scores[k - 1])

    # Unsorted input must produce identical finite-sample quantile
    shuffled = list(reversed(scores))
    assert conformal_quantile(shuffled, alpha) == pytest.approx(scores[k - 1])

    # Edge cases: empty scores or k > n -> 1.0; k <= 0 -> -1.0
    assert conformal_quantile([], 0.10) == 1.0
    assert conformal_quantile([0.1, 0.2], 0.10) == 1.0
    assert conformal_quantile(scores, 1.0) == -1.0


def test_split_conformal_iid_1000_trial_coverage() -> None:
    rng = random.Random(20260301)
    alpha = 0.10
    n_cal = 250
    n_trials = 1000

    def sample_pair() -> tuple[float, int]:
        p = rng.uniform(0.05, 0.95)
        y = 1 if rng.random() < p else 0
        return p, y

    cal_pairs = [sample_pair() for _ in range(n_cal)]
    cal = SplitConformalCalibrator(alpha=alpha).fit(
        [p for p, _ in cal_pairs],
        [y for _, y in cal_pairs],
    )
    assert cal.n_calibration == n_cal

    test_pairs = [sample_pair() for _ in range(n_trials)]
    empirical_cov = cal.evaluate_coverage(
        [p for p, _ in test_pairs],
        [y for _, y in test_pairs],
    )
    assert empirical_cov >= (1.0 - alpha - 0.015), (
        f"Expected finite-sample coverage >= {1.0 - alpha - 0.015:.3f}, got {empirical_cov:.4f}"
    )


def test_multiclass_conformal_sets_and_three_way_mapping() -> None:
    assert decision_from_binary_set({1}) == "ACT"
    assert decision_from_binary_set({0}) == "HOLD"
    assert decision_from_binary_set({0, 1}) == "ESCALATE"
    assert decision_from_binary_set(set()) == "ESCALATE"

    cal = SplitConformalCalibrator(alpha=0.10).fit_scores(
        [0.05 + 0.01 * i for i in range(20)]
    )
    # q_hat is 19th smallest = 0.23
    res_act = cal.decide(0.95)
    assert res_act.prediction_set == frozenset({1})
    assert res_act.decision == "ACT"

    res_hold = cal.decide(0.05)
    assert res_hold.prediction_set == frozenset({0})
    assert res_hold.decision == "HOLD"

    res_esc = cal.decide(0.50)
    assert res_esc.decision == "ESCALATE"

    # Multiclass conformal sets
    rng = random.Random(42)
    labels = ("cat", "dog", "bird")
    probs_list: list[dict[str, float]] = []
    y_trues: list[str] = []
    for _ in range(120):
        raw = [rng.uniform(0.1, 1.0) for _ in labels]
        total = sum(raw)
        probs = {lbl: v / total for lbl, v in zip(labels, raw, strict=True)}
        u = rng.random()
        cum = 0.0
        chosen = labels[-1]
        for lbl in labels:
            cum += probs[lbl]
            if u <= cum:
                chosen = lbl
                break
        probs_list.append(probs)
        y_trues.append(chosen)

    assert multiclass_nonconformity_score({"a": 0.7, "b": 0.3}, "a") == pytest.approx(0.3)
    mc = SplitConformalCalibrator(alpha=0.10).fit_multiclass(probs_list, y_trues)
    pred = mc.predict_multiclass_set({"cat": 0.92, "dog": 0.05, "bird": 0.03})
    assert "cat" in pred
    assert isinstance(pred, frozenset)


# ---------------------------------------------------------------------------
# 2. Online ACI recovery under sudden +0.30 probability shift
# ---------------------------------------------------------------------------


def test_online_aci_recovers_under_plus_030_shift() -> None:
    rng = random.Random(20260302)
    alpha = 0.10
    n_pre = 150
    n_post = 350

    # Well-calibrated confident pre-shift regime (tight nonconformity scores)
    pre_data: list[tuple[float, int]] = []
    for _ in range(n_pre):
        p_true = rng.uniform(0.05, 0.20) if rng.random() < 0.5 else rng.uniform(0.80, 0.95)
        y = 1 if rng.random() < p_true else 0
        pre_data.append((p_true, y))

    # Sudden +0.30 overconfidence shift: model reports p_hat = min(0.99, p_true + 0.30)
    post_data: list[tuple[float, int]] = []
    for _ in range(n_post):
        p_true = rng.uniform(0.45, 0.65)
        y = 1 if rng.random() < p_true else 0
        p_hat = min(0.99, p_true + 0.30)
        post_data.append((p_hat, y))

    static_cal = SplitConformalCalibrator(alpha=alpha).fit(
        [p for p, _ in pre_data],
        [y for _, y in pre_data],
    )
    aci_cal = OnlineAdaptiveConformalCalibrator(
        alpha=alpha,
        gamma=0.05,
        window_size=150,
        min_calibration=10,
    )

    for p, y in pre_data:
        aci_cal.update(p, y)
    alpha_before_shift = aci_cal.alpha_t

    aci_post_covered: list[int] = []
    min_alpha_post = alpha_before_shift
    for p, y in post_data:
        step = aci_cal.update(p, y)
        aci_post_covered.append(1 if step["covered"] else 0)
        min_alpha_post = min(min_alpha_post, step["alpha_t"])

    static_post_cov = static_cal.evaluate_coverage(
        [p for p, _ in post_data],
        [y for _, y in post_data],
    )
    aci_late_cov = sum(aci_post_covered[-200:]) / 200.0
    aci_overall_post_cov = sum(aci_post_covered) / len(aci_post_covered)

    assert min_alpha_post < alpha_before_shift, "ACI must adapt alpha_t downward under shift"
    assert aci_late_cov >= (1.0 - alpha - 0.03), (
        f"ACI post-shift rolling coverage {aci_late_cov:.3f} did not recover near {1.0 - alpha:.2f}"
    )
    assert aci_overall_post_cov > static_post_cov + 0.08, (
        f"ACI ({aci_overall_post_cov:.3f}) should significantly beat static ({static_post_cov:.3f})"
    )


# ---------------------------------------------------------------------------
# 3. Ville's inequality anytime-valid false-alarm bound under H0
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("strategy", "side"),
    [
        ("ons", "upper"),
        ("plugin", "upper"),
        ("ons", "two_sided"),
        ("plugin", "two_sided"),
    ],
)
def test_evalue_villes_inequality_h0_false_alarm_bound(
    strategy: str,
    side: str,
) -> None:
    mu_0 = 0.10
    alpha = 0.05
    n_trajectories = 200
    n_steps = 250
    rng = random.Random(1000 + hash((strategy, side)) % 10000)

    alarms = 0
    for _ in range(n_trajectories):
        monitor = EValueDriftMonitor(
            mu_0=mu_0,
            alpha=alpha,
            side=side,  # type: ignore[arg-type]
            strategy=strategy,  # type: ignore[arg-type]
        )
        assert monitor.threshold == pytest.approx(20.0)
        for _ in range(n_steps):
            x_t = 1.0 if rng.random() < mu_0 else 0.0
            monitor.update(x_t)
        if monitor.drift_alarm:
            alarms += 1

    false_alarm_rate = alarms / n_trajectories
    assert false_alarm_rate <= alpha, (
        f"Anytime false-alarm rate {false_alarm_rate:.3f} exceeded alpha={alpha} "
        f"for strategy={strategy}, side={side}"
    )


# ---------------------------------------------------------------------------
# 4. Rapid drift detection under H1 + reset_after_recalibration()
# ---------------------------------------------------------------------------


def test_evalue_rapid_h1_detection_and_reset() -> None:
    rng = random.Random(20260304)
    mu_0 = 0.10
    p_h1 = 0.35
    alpha = 0.05
    n_trials = 50
    max_steps = 250

    delays: list[int] = []
    for _ in range(n_trials):
        monitor = EValueDriftMonitor(mu_0=mu_0, alpha=alpha, side="upper", strategy="ons")
        detected_at: int | None = None
        for step in range(1, max_steps + 1):
            x_t = 1.0 if rng.random() < p_h1 else 0.0
            res = monitor.update(x_t)
            if res.drift_alarm and detected_at is None:
                detected_at = step
                break
        assert detected_at is not None, "Monitor failed to detect strong H1 shift"
        delays.append(detected_at)

    median_delay = statistics.median(delays)
    assert median_delay < 100, f"Expected median detection delay < 100, got {median_delay}"

    # Brier-score shift detection + clean recalibration reset
    brier_monitor = EValueDriftMonitor(mu_0=0.10, alpha=0.05, side="upper", strategy="ons")
    assert brier_monitor.epoch == 0
    for _ in range(120):
        # Strongly miscalibrated predictions (p_hat=0.90, y_true=0 -> brier=0.81)
        brier_monitor.update_brier(0.90, 0)
        if brier_monitor.drift_alarm:
            break
    assert brier_monitor.drift_alarm is True

    new_epoch = brier_monitor.reset_after_recalibration(new_mu_0=0.12)
    assert new_epoch == 1
    assert brier_monitor.epoch == 1
    assert brier_monitor.mu_0 == pytest.approx(0.12)
    assert brier_monitor.e_value == pytest.approx(1.0)
    assert brier_monitor.max_e_value == pytest.approx(1.0)
    assert brier_monitor.drift_alarm is False
    assert brier_monitor.n_observations == 0


# ---------------------------------------------------------------------------
# 5. Signed ConformalGateReceiptV1 integrity
# ---------------------------------------------------------------------------


def test_conformal_gate_receipt_signing_tamper_and_roundtrip() -> None:
    receipt_a = ConformalGateReceiptV1(
        decision="ACT",
        prediction_set=(1,),
        alpha_target=0.10,
        alpha_t=0.095,
        quantile_q_hat=0.22,
        e_value=1.45,
        max_e_value=2.10,
        drift_alarm=False,
        empirical_coverage=0.91,
        n_observations=120,
        provenance="s1_gate",
        p_hat=0.93,
        e_value_threshold=20.0,
        epoch=1,
        timestamp_utc="2026-03-01T00:00:00Z",
    )
    receipt_b = ConformalGateReceiptV1(
        decision="ACT",
        prediction_set=(1,),
        alpha_target=0.10,
        alpha_t=0.095,
        quantile_q_hat=0.22,
        e_value=1.45,
        max_e_value=2.10,
        drift_alarm=False,
        empirical_coverage=0.91,
        n_observations=120,
        provenance="s1_gate",
        p_hat=0.93,
        e_value_threshold=20.0,
        epoch=1,
        timestamp_utc="2026-03-01T00:00:00Z",
    )

    assert receipt_a.schema_version == CONFORMAL_RECEIPT_SCHEMA_VERSION
    assert len(receipt_a.sha256_digest) == 64
    assert receipt_a.sha256_digest == receipt_b.sha256_digest
    assert receipt_a.verify_digest() is True

    # Lossless round-trip
    as_dict = receipt_a.to_dict()
    restored = ConformalGateReceiptV1.from_dict(as_dict)
    assert restored == receipt_a
    assert restored.verify_digest() is True
    assert compute_conformal_receipt_digest(as_dict) == receipt_a.sha256_digest

    # Tampering any field must invalidate verify_digest()
    for field_name, tampered_val in [
        ("decision", "HOLD"),
        ("e_value", 99.9),
        ("drift_alarm", True),
        ("p_hat", 0.10),
        ("epoch", 99),
    ]:
        tampered = dict(as_dict)
        tampered[field_name] = tampered_val
        tampered_receipt = ConformalGateReceiptV1.from_dict(tampered)
        assert tampered_receipt.verify_digest() is False, f"Tampering {field_name} was not detected"


# ---------------------------------------------------------------------------
# 6. Algebra composition (>> and |), drift override, and calibration ledger
# ---------------------------------------------------------------------------


def test_conformal_gate_algebra_composition_and_drift_override() -> None:
    # Seed calibrator with tight scores so q_hat ~= 0.15
    tight_scores = [0.02 + 0.005 * i for i in range(30)]
    gate = ConformalGateComb(
        alpha=0.10,
        initial_scores=tight_scores,
        min_calibration=5,
        drift_alpha=0.05,
        drift_mu_0=0.10,
        on_drift="ESCALATE",
    )
    assert isinstance(gate, Comb)

    downstream_calls: list[Any] = []

    def _downstream(val: Any, _ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
        downstream_calls.append(val)
        return AlgebraicResult(value={"forwarded": val["decision"]}, ok=True, verdict="ALIGNED")

    downstream = Comb(_downstream, op="downstream_action")
    pipeline = Fence("airlock") >> gate >> downstream

    # ACT -> passes downstream
    res_act = pipeline({"p_hat": 0.96}, ExecContext())
    assert res_act.ok is True
    assert res_act.verdict == "ALIGNED"
    assert res_act.value == {"forwarded": "ACT"}
    assert len(downstream_calls) == 1
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True

    # HOLD -> short-circuits downstream (ok=False, verdict=VIOLATION)
    res_hold = pipeline({"p_hat": 0.02}, ExecContext())
    assert res_hold.ok is False
    assert res_hold.verdict == "VIOLATION"
    assert len(downstream_calls) == 1  # downstream was NOT called

    # ESCALATE -> propagates ESCALATE_TO_CURIOUS_S2
    res_esc = pipeline({"p_hat": 0.50}, ExecContext())
    assert res_esc.verdict == "ESCALATE_TO_CURIOUS_S2"

    # Parallel FanOut composition (|)
    gate_a = ConformalGateComb(alpha=0.10, initial_scores=tight_scores, op="gate_a")
    gate_b = ConformalGateComb(alpha=0.10, initial_scores=tight_scores, op="gate_b")
    fanout = gate_a | gate_b
    assert isinstance(fanout, Comb)
    assert isinstance(FanOut(gate_a, gate_b), Comb)
    res_par = fanout({"p_hat": 0.95}, ExecContext())
    assert res_par.ok is True
    assert res_par.verdict == "ALIGNED"
    assert len(res_par.value) == 2

    # Drift alarm overrides ACT -> ESCALATE (or HOLD) and updates PairedLabelCalibrationLedger
    ledger = PairedLabelCalibrationLedger()
    drift_gate = ConformalGateComb(
        alpha=0.10,
        initial_scores=tight_scores,
        drift_alpha=0.05,
        drift_mu_0=0.10,
        drift_mode="brier",
        on_drift="HOLD",
        ledger=ledger,
    )
    for _ in range(80):
        obs = drift_gate.observe_outcome(0.95, 0)
        if obs["drift_alarm"]:
            break
    assert drift_gate.drift_monitor.drift_alarm is True
    assert len(ledger) > 0
    assert ledger.brier_score() > 0.5
    assert ledger.ece() > 0.5

    # Even with p_hat=0.99 (would normally ACT), drift alarm forces fail-closed HOLD
    res_drifted = drift_gate({"p_hat": 0.99}, ExecContext())
    assert res_drifted.value["decision"] == "HOLD"
    assert res_drifted.value["drift_alarm"] is True
    assert res_drifted.ok is False
    assert res_drifted.verdict == "VIOLATION"

    # Recalibration reset clears alarm and increments epoch
    new_epoch = drift_gate.reset_after_recalibration(initial_scores=tight_scores)
    assert new_epoch == 1
    assert drift_gate.drift_monitor.drift_alarm is False
    assert binary_nonconformity_score(0.95, 1) == pytest.approx(0.05)


# ---------------------------------------------------------------------------
# 7. Manifest validation
# ---------------------------------------------------------------------------


def test_conformal_gate_manifest_loads_v21() -> None:
    manifest = load_manifest_from_file(_MANIFEST_PATH)
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.id == "frontier/conformal-gate"
    assert manifest.expr is not None
    assert manifest.expr.get("op") == "conformal_gate"


# ---------------------------------------------------------------------------
# 8. Live jev-1.16.0 integration (fail-closed without key + live with key)
# ---------------------------------------------------------------------------


def test_conformal_gate_jev_fail_closed_without_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    judge = Judge("noul", prompt="Is 2 + 2 equal to 4?")
    gate = ConformalGateComb(judge, alpha=0.10, initial_scores=[0.05] * 20)
    ctx = ExecContext(router=CapabilityRouter())

    res = gate({"text": "2 + 2 = 4"}, ctx)
    assert res.verdict == "INTELLIGENCE_UNAVAILABLE"
    assert res.value["decision"] == "ESCALATE"
    assert res.ok is False
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True


@pytest.mark.skipif(
    not os.environ.get("JEV_API_KEY"),
    reason="JEV_API_KEY not set",
)
def test_conformal_gate_live_jev_1160() -> None:
    judge = Judge("noul", prompt="Is 2 + 2 equal to 4?")
    gate = ConformalGateComb(judge, alpha=0.10, initial_scores=[0.05 + 0.01 * i for i in range(20)])
    ctx = ExecContext(router=CapabilityRouter())

    res = gate({"text": "2 + 2 = 4"}, ctx)
    assert res.value["decision"] in ("ACT", "HOLD", "ESCALATE")
    assert any(ref.startswith("jev:") for ref in res.evidence_refs), (
        f"Expected jev: evidence_ref in {res.evidence_refs!r}"
    )
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True


# ---------------------------------------------------------------------------
# 9. Parameter-free JMLR 2024 DtACI multi-gamma expert aggregation
# ---------------------------------------------------------------------------


def test_dtaci_multi_gamma_stationary_and_shift_recovery() -> None:
    assert DEFAULT_DTACI_GAMMAS == (0.005, 0.01, 0.05, 0.1, 0.2)

    alpha = 0.10
    sigma = 0.05
    k_experts = len(DEFAULT_DTACI_GAMMAS)
    weight_floor = sigma / k_experts - 1e-12

    # 1. Stationary IID regime
    rng_iid = random.Random(20260310)
    dtaci_iid = DtACICalibrator(
        alpha=alpha,
        gammas=DEFAULT_DTACI_GAMMAS,
        eta=2.0,
        sigma=sigma,
        window_size=150,
        min_calibration=10,
    )
    iid_covered: list[int] = []
    for _ in range(300):
        p_true = rng_iid.uniform(0.05, 0.95)
        y = 1 if rng_iid.random() < p_true else 0
        step = dtaci_iid.update(p_true, y)
        iid_covered.append(1 if step["covered"] else 0)

        weights = dtaci_iid.expert_weights
        assert len(weights) == k_experts
        assert sum(weights) == pytest.approx(1.0, abs=1e-9)
        assert all(w >= weight_floor for w in weights)

    iid_late_cov = sum(iid_covered[-200:]) / 200.0
    assert iid_late_cov >= (1.0 - alpha - 0.04), (
        f"DtACI stationary IID coverage {iid_late_cov:.3f} dropped below target"
    )
    assert dtaci_iid.dominant_gamma in DEFAULT_DTACI_GAMMAS
    assert len(dtaci_iid.expert_alphas) == k_experts

    # 2. Sudden +0.30 overconfidence shift regime
    rng_shift = random.Random(20260311)
    n_pre = 150
    n_post = 350

    pre_data: list[tuple[float, int]] = []
    for _ in range(n_pre):
        p_true = (
            rng_shift.uniform(0.05, 0.20)
            if rng_shift.random() < 0.5
            else rng_shift.uniform(0.80, 0.95)
        )
        y = 1 if rng_shift.random() < p_true else 0
        pre_data.append((p_true, y))

    post_data: list[tuple[float, int]] = []
    for _ in range(n_post):
        p_true = rng_shift.uniform(0.45, 0.65)
        y = 1 if rng_shift.random() < p_true else 0
        p_hat = min(0.99, p_true + 0.30)
        post_data.append((p_hat, y))

    static_cal = SplitConformalCalibrator(alpha=alpha).fit(
        [p for p, _ in pre_data],
        [y for _, y in pre_data],
    )
    dtaci_shift = DtACICalibrator(
        alpha=alpha,
        gammas=DEFAULT_DTACI_GAMMAS,
        eta=2.0,
        sigma=sigma,
        window_size=150,
        min_calibration=10,
    )
    for p, y in pre_data:
        dtaci_shift.update(p, y)

    dtaci_post_covered: list[int] = []
    for p, y in post_data:
        step = dtaci_shift.update(p, y)
        dtaci_post_covered.append(1 if step["covered"] else 0)
        weights = dtaci_shift.expert_weights
        assert sum(weights) == pytest.approx(1.0, abs=1e-9)
        assert all(w >= weight_floor for w in weights)

    static_post_cov = static_cal.evaluate_coverage(
        [p for p, _ in post_data],
        [y for _, y in post_data],
    )
    dtaci_late_cov = sum(dtaci_post_covered[-200:]) / 200.0
    dtaci_overall_post_cov = sum(dtaci_post_covered) / len(dtaci_post_covered)

    assert dtaci_late_cov >= (1.0 - alpha - 0.04), (
        f"DtACI post-shift late coverage {dtaci_late_cov:.3f} did not recover near {1.0 - alpha:.2f}"
    )
    assert dtaci_overall_post_cov > static_post_cov + 0.08, (
        f"DtACI ({dtaci_overall_post_cov:.3f}) should significantly beat static ({static_post_cov:.3f})"
    )

    # 3. End-to-end ConformalGateComb(adaptive_mode="dtaci") + reset_after_recalibration
    tight_scores = [0.02 + 0.005 * i for i in range(30)]
    gate = ConformalGateComb(
        alpha=alpha,
        adaptive_mode="dtaci",
        initial_scores=tight_scores,
        min_calibration=5,
        drift_alpha=0.05,
        drift_mu_0=0.10,
    )
    assert isinstance(gate.calibrator, DtACICalibrator)

    res_act = gate({"p_hat": 0.96}, ExecContext())
    assert res_act.ok is True
    assert res_act.value["decision"] == "ACT"
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True

    obs = gate.observe_outcome(0.96, 1)
    assert obs["covered"] is True
    assert sum(gate.calibrator.expert_weights) == pytest.approx(1.0, abs=1e-9)

    new_epoch = gate.reset_after_recalibration(initial_scores=tight_scores)
    assert new_epoch == 1
    assert isinstance(gate.calibrator, DtACICalibrator)
    res_after_reset = gate({"p_hat": 0.96}, ExecContext())
    assert res_after_reset.value["decision"] == "ACT"
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True


# ---------------------------------------------------------------------------
# 10. Label-coverage guard: UNLABELED_ABSTAIN streak & ratio thresholds
# ---------------------------------------------------------------------------


def test_label_coverage_guard_unlabeled_abstain_streak_and_recovery() -> None:
    tight_scores = [0.02 + 0.005 * i for i in range(30)]
    gate = ConformalGateComb(
        alpha=0.10,
        initial_scores=tight_scores,
        min_calibration=5,
        max_unlabeled_streak=3,
    )

    # Decisions 1..3 with high p_hat=0.96 return ACT
    for expected_n in (1, 2, 3):
        res = gate({"p_hat": 0.96}, ExecContext())
        assert res.ok is True
        assert res.value["decision"] == "ACT"
        assert res.value["unlabeled_abstain"] is False
        assert not res.value["abstain_reason"]
        assert res.value["n_decisions"] == expected_n
        assert res.value["unlabeled_streak"] == expected_n
        assert gate.n_decisions == expected_n
        assert gate.unlabeled_streak == expected_n
        assert gate.last_receipt is not None
        assert gate.last_receipt.verify_digest() is True
        assert gate.last_receipt.unlabeled_abstain is False

    # Decision 4 exceeds max_unlabeled_streak=3 -> automatic UNLABELED_ABSTAIN
    res_abstain = gate({"p_hat": 0.96}, ExecContext())
    assert res_abstain.value["decision"] == "ESCALATE"
    assert res_abstain.value["prediction_set"] == [0, 1]
    assert res_abstain.value["unlabeled_abstain"] is True
    assert res_abstain.value["abstain_reason"] == "UNLABELED_ABSTAIN"
    assert res_abstain.value["n_decisions"] == 4
    assert res_abstain.value["unlabeled_streak"] == 4
    assert res_abstain.verdict == "ESCALATE_TO_CURIOUS_S2"

    receipt = gate.last_receipt
    assert receipt is not None
    assert receipt.verify_digest() is True
    assert receipt.decision == "ESCALATE"
    assert list(receipt.prediction_set) == [0, 1]
    assert receipt.unlabeled_abstain is True
    assert receipt.abstain_reason == "UNLABELED_ABSTAIN"

    # Observing a ground-truth label clears unlabeled_streak so decision 5 resumes ACT
    gate.observe_outcome(0.96, 1)
    assert gate.unlabeled_streak == 0

    res_recovered = gate({"p_hat": 0.96}, ExecContext())
    assert res_recovered.ok is True
    assert res_recovered.value["decision"] == "ACT"
    assert res_recovered.value["unlabeled_abstain"] is False
    assert not res_recovered.value["abstain_reason"]
    assert res_recovered.value["unlabeled_streak"] == 1
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True


def test_label_coverage_guard_ratio_threshold() -> None:
    tight_scores = [0.02 + 0.005 * i for i in range(30)]
    gate = ConformalGateComb(
        alpha=0.10,
        initial_scores=tight_scores,
        min_calibration=5,
        min_label_coverage_ratio=0.5,
        min_decisions_for_label_guard=4,
    )

    # Decision 1 + 1 observed label
    res1 = gate({"p_hat": 0.96}, ExecContext())
    assert res1.value["decision"] == "ACT"
    assert res1.value["unlabeled_abstain"] is False
    gate.observe_outcome(0.96, 1)

    # Decisions 2 and 3 (below min_decisions_for_label_guard=4) still ACT
    for _ in range(2):
        res = gate({"p_hat": 0.96}, ExecContext())
        assert res.value["decision"] == "ACT"
        assert res.value["unlabeled_abstain"] is False

    # Decision 4: 1 label over 4 decisions -> ratio 0.25 < 0.5 -> UNLABELED_ABSTAIN
    res4 = gate({"p_hat": 0.96}, ExecContext())
    assert res4.value["decision"] == "ESCALATE"
    assert res4.value["prediction_set"] == [0, 1]
    assert res4.value["unlabeled_abstain"] is True
    assert res4.value["abstain_reason"] == "UNLABELED_ABSTAIN"
    assert res4.value["label_coverage_ratio"] == pytest.approx(0.25)
    assert gate.label_coverage_ratio == pytest.approx(0.25)
    assert gate.last_receipt is not None
    assert gate.last_receipt.verify_digest() is True
    assert gate.last_receipt.unlabeled_abstain is True
    assert gate.last_receipt.abstain_reason == "UNLABELED_ABSTAIN"
