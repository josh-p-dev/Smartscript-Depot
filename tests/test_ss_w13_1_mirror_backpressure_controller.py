"""Deterministic behavioral tests for multi-tenant mirror backpressure controller."""

from __future__ import annotations

import ast
import math
import re
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import pytest

# Pre-load feed.index_manifest before smartscript_depot.mirror to match
# test_ss_w8_1_cdn_shard_verifier.py and avoid the pre-existing mirror/feed
# package-init import cycle outside #214's owned files.
from smartscript_depot.feed import index_manifest as _index_manifest  # noqa: F401
from smartscript_depot.mirror.cdn_shard_verifier import (
    generate_cdn_shard_range_proof,
    verify_cdn_shard_range_proof,
)
from smartscript_depot.mirror.mirror_backpressure_controller import (
    DEFAULT_ADDITIVE_INCREASE,
    DEFAULT_BASE_BACKOFF_SECONDS,
    DEFAULT_DECREASE_FACTOR,
    DEFAULT_HIGH_LATENCY_THRESHOLD_MS,
    DEFAULT_INITIAL_RATE,
    DEFAULT_MIN_RATE,
    BackpressureDecision,
    MirrorBackpressureController,
    TenantQuotaWindow,
    evaluate_mirror_backpressure,
    parse_retry_after_header,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "mirror"
    / "mirror_backpressure_controller.py"
)
BASE_EPOCH = 1_750_000_000.0


@pytest.mark.parametrize("retry_after_value", [12, "12", " 12.0 "])
def test_http_429_numeric_retry_after_backs_off_tenant(
    retry_after_value: int | str,
) -> None:
    windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    decision = evaluate_mirror_backpressure(
        "tenant-alpha",
        "mirror-us",
        windows,
        status_code=429,
        retry_after=retry_after_value,
        now_epoch=BASE_EPOCH,
    )

    assert decision.allow is False
    assert decision.retry_after_seconds == pytest.approx(12.0)
    assert decision.wait_seconds >= 12.0
    assert decision.reason == "HTTP_429_RETRY_AFTER"
    assert decision.tenant_id == "tenant-alpha"
    assert decision.mirror_id == "mirror-us"

    window = windows[("tenant-alpha", "mirror-us")]
    assert window.retry_until_epoch >= BASE_EPOCH + 12.0
    assert window.consecutive_429_count == 1
    assert window.consecutive_ok_count == 0
    assert window.last_status_code == 429

    # Subsequent call before Retry-After elapses stays denied.
    still_blocked = evaluate_mirror_backpressure(
        "tenant-alpha",
        "mirror-us",
        windows,
        now_epoch=BASE_EPOCH + 5.0,
    )
    assert still_blocked.allow is False
    assert still_blocked.reason == "BACKOFF_ACTIVE"
    assert still_blocked.wait_seconds == pytest.approx(7.0)


def test_http_429_http_date_retry_after_exact_and_past_clamps_to_zero() -> None:
    now_dt = datetime.fromtimestamp(BASE_EPOCH, tz=UTC)
    future_header = format_datetime(now_dt + timedelta(seconds=45), usegmt=True)
    past_header = format_datetime(now_dt - timedelta(seconds=30), usegmt=True)

    assert parse_retry_after_header(future_header, now_epoch=BASE_EPOCH) == pytest.approx(45.0)
    assert parse_retry_after_header(past_header, now_epoch=BASE_EPOCH) == pytest.approx(0.0)

    windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    decision_future = evaluate_mirror_backpressure(
        "tenant-date",
        "mirror-eu",
        windows,
        status_code=429,
        retry_after=future_header,
        now_epoch=BASE_EPOCH,
    )
    assert decision_future.allow is False
    assert decision_future.reason == "HTTP_429_RETRY_AFTER"
    assert decision_future.retry_after_seconds == pytest.approx(45.0)
    assert decision_future.wait_seconds == pytest.approx(45.0)

    past_windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    decision_past = evaluate_mirror_backpressure(
        "tenant-past",
        "mirror-eu",
        past_windows,
        status_code=429,
        retry_after=past_header,
        now_epoch=BASE_EPOCH,
    )
    assert decision_past.allow is False
    assert decision_past.reason == "HTTP_429_RETRY_AFTER"
    assert decision_past.retry_after_seconds == pytest.approx(0.0)
    assert decision_past.wait_seconds == pytest.approx(DEFAULT_BASE_BACKOFF_SECONDS)


def test_per_tenant_and_per_mirror_isolation() -> None:
    windows: dict[tuple[str, str], TenantQuotaWindow] = {}

    noisy = evaluate_mirror_backpressure(
        "tenant-noisy",
        "mirror-us",
        windows,
        status_code=429,
        retry_after=30,
        now_epoch=BASE_EPOCH,
    )
    healthy = evaluate_mirror_backpressure(
        "tenant-healthy",
        "mirror-us",
        windows,
        status_code=200,
        latency_ms=42.0,
        now_epoch=BASE_EPOCH,
    )
    same_tenant_other_mirror = evaluate_mirror_backpressure(
        "tenant-noisy",
        "mirror-apac",
        windows,
        status_code=200,
        latency_ms=50.0,
        now_epoch=BASE_EPOCH,
    )

    assert noisy.allow is False
    assert healthy.allow is True
    assert healthy.reason == "OK_AIMD_RECOVERY"
    assert same_tenant_other_mirror.allow is True
    assert same_tenant_other_mirror.reason == "OK_AIMD_RECOVERY"

    assert set(windows.keys()) == {
        ("tenant-noisy", "mirror-us"),
        ("tenant-healthy", "mirror-us"),
        ("tenant-noisy", "mirror-apac"),
    }
    assert windows[("tenant-noisy", "mirror-us")].consecutive_429_count == 1
    assert windows[("tenant-healthy", "mirror-us")].consecutive_429_count == 0
    assert windows[("tenant-noisy", "mirror-apac")].consecutive_429_count == 0


def test_http_2xx_recovers_via_aimd_and_resets_429_count() -> None:
    windows: dict[tuple[str, str], TenantQuotaWindow] = {}

    backed_off = evaluate_mirror_backpressure(
        "tenant-recover",
        "mirror-1",
        windows,
        status_code=429,
        retry_after=10,
        now_epoch=BASE_EPOCH,
    )
    assert backed_off.allow is False
    assert backed_off.recommended_rate == pytest.approx(
        DEFAULT_INITIAL_RATE * DEFAULT_DECREASE_FACTOR
    )

    # Still in backoff window at t+9.
    assert (
        evaluate_mirror_backpressure(
            "tenant-recover",
            "mirror-1",
            windows,
            status_code=200,
            now_epoch=BASE_EPOCH + 9.0,
        ).allow
        is False
    )

    # After retry_until_epoch elapses, 200 and 204 recover smoothly.
    rate_after_429 = windows[("tenant-recover", "mirror-1")].current_rate
    rec_1 = evaluate_mirror_backpressure(
        "tenant-recover",
        "mirror-1",
        windows,
        status_code=200,
        latency_ms=25.0,
        now_epoch=BASE_EPOCH + 10.0,
    )
    assert rec_1.allow is True
    assert rec_1.reason == "OK_AIMD_RECOVERY"
    assert rec_1.recommended_rate == pytest.approx(rate_after_429 + DEFAULT_ADDITIVE_INCREASE)
    assert windows[("tenant-recover", "mirror-1")].consecutive_429_count == 0
    assert windows[("tenant-recover", "mirror-1")].consecutive_ok_count == 1

    rec_2 = evaluate_mirror_backpressure(
        "tenant-recover",
        "mirror-1",
        windows,
        status_code=204,
        latency_ms=30.0,
        now_epoch=BASE_EPOCH + 11.0,
    )
    assert rec_2.allow is True
    assert rec_2.recommended_rate == pytest.approx(
        rate_after_429 + 2.0 * DEFAULT_ADDITIVE_INCREASE
    )
    assert windows[("tenant-recover", "mirror-1")].consecutive_ok_count == 2


def test_multiplicative_decrease_on_429_timeout_and_high_latency() -> None:
    # 1. HTTP 429
    w_429: dict[tuple[str, str], TenantQuotaWindow] = {}
    d_429 = evaluate_mirror_backpressure(
        "t1", "m1", w_429, status_code=429, now_epoch=BASE_EPOCH
    )
    assert d_429.allow is False
    assert d_429.recommended_rate == pytest.approx(
        DEFAULT_INITIAL_RATE * DEFAULT_DECREASE_FACTOR
    )

    # 2. Timeout
    w_to: dict[tuple[str, str], TenantQuotaWindow] = {}
    d_to = evaluate_mirror_backpressure(
        "t2", "m1", w_to, timed_out=True, latency_ms=500.0, now_epoch=BASE_EPOCH
    )
    assert d_to.allow is False
    assert d_to.reason == "MIRROR_TIMEOUT_BACKOFF"
    assert d_to.recommended_rate == pytest.approx(
        DEFAULT_INITIAL_RATE * DEFAULT_DECREASE_FACTOR
    )
    assert d_to.wait_seconds == pytest.approx(DEFAULT_BASE_BACKOFF_SECONDS)

    # 3. High latency
    w_lat: dict[tuple[str, str], TenantQuotaWindow] = {}
    d_lat = evaluate_mirror_backpressure(
        "t3",
        "m1",
        w_lat,
        status_code=200,
        latency_ms=DEFAULT_HIGH_LATENCY_THRESHOLD_MS + 250.0,
        now_epoch=BASE_EPOCH,
    )
    assert d_lat.allow is True
    assert d_lat.reason == "HIGH_LATENCY_SLOWDOWN"
    expected_rate = DEFAULT_INITIAL_RATE * DEFAULT_DECREASE_FACTOR
    assert d_lat.recommended_rate == pytest.approx(expected_rate)
    assert d_lat.wait_seconds == pytest.approx(1.0 / expected_rate)
    assert w_lat[("t3", "m1")].consecutive_ok_count == 0

    # Rate floors cleanly at min_rate.
    for step in range(10):
        evaluate_mirror_backpressure(
            "t3",
            "m1",
            w_lat,
            status_code=200,
            latency_ms=DEFAULT_HIGH_LATENCY_THRESHOLD_MS + 500.0,
            now_epoch=BASE_EPOCH + step + 1,
        )
    assert w_lat[("t3", "m1")].current_rate == pytest.approx(DEFAULT_MIN_RATE)


def test_consecutive_429_without_retry_after_uses_exponential_backoff() -> None:
    windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    expected_delays = [1.0, 2.0, 4.0, 8.0]
    now = BASE_EPOCH

    for idx, expected_delay in enumerate(expected_delays, start=1):
        decision = evaluate_mirror_backpressure(
            "tenant-exp",
            "mirror-core",
            windows,
            status_code=429,
            now_epoch=now,
        )
        assert decision.allow is False
        assert decision.reason == "HTTP_429_BACKOFF"
        assert decision.retry_after_seconds == pytest.approx(0.0)
        assert decision.wait_seconds == pytest.approx(expected_delay)
        assert windows[("tenant-exp", "mirror-core")].consecutive_429_count == idx
        now += expected_delay


@pytest.mark.parametrize(
    "bad_value",
    [
        None,
        "",
        "   ",
        "not-a-date",
        -1,
        -0.5,
        "-10",
        math.nan,
        "NaN",
        math.inf,
        "inf",
        -math.inf,
        "-inf",
        True,
        False,
    ],
)
def test_malformed_retry_after_values_are_safe_and_preserve_429_backoff(
    bad_value: object,
) -> None:
    assert parse_retry_after_header(bad_value, now_epoch=BASE_EPOCH) is None  # type: ignore[arg-type]

    windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    decision = evaluate_mirror_backpressure(
        "tenant-bad-hdr",
        "mirror-1",
        windows,
        status_code=429,
        retry_after=bad_value,  # type: ignore[arg-type]
        now_epoch=BASE_EPOCH,
    )
    assert decision.allow is False
    assert decision.reason == "HTTP_429_BACKOFF"
    assert decision.retry_after_seconds == pytest.approx(0.0)
    assert decision.wait_seconds == pytest.approx(DEFAULT_BASE_BACKOFF_SECONDS)


@pytest.mark.parametrize(
    ("tenant_id", "mirror_id"),
    [
        ("", "mirror-ok"),
        ("   ", "mirror-ok"),
        ("tenant-ok", ""),
        ("tenant-ok", "\t\n"),
        (None, "mirror-ok"),
        ("tenant-ok", 123),
    ],
)
def test_invalid_identifiers_fail_closed_without_mutating_healthy_windows(
    tenant_id: object,
    mirror_id: object,
) -> None:
    windows: dict[tuple[str, str], TenantQuotaWindow] = {}
    healthy = evaluate_mirror_backpressure(
        "tenant-ok",
        "mirror-ok",
        windows,
        status_code=200,
        now_epoch=BASE_EPOCH,
    )
    snapshot = windows[("tenant-ok", "mirror-ok")].to_dict()

    decision = evaluate_mirror_backpressure(
        tenant_id,  # type: ignore[arg-type]
        mirror_id,  # type: ignore[arg-type]
        windows,
        status_code=429,
        retry_after=99,
        now_epoch=BASE_EPOCH + 1.0,
    )

    assert healthy.allow is True
    assert decision.allow is False
    assert decision.reason == "INVALID_TENANT_OR_MIRROR_ID"
    assert set(windows.keys()) == {("tenant-ok", "mirror-ok")}
    assert windows[("tenant-ok", "mirror-ok")].to_dict() == snapshot


def test_single_window_mismatch_fails_closed() -> None:
    other_window = TenantQuotaWindow(tenant_id="tenant-a", mirror_id="mirror-a")
    before = other_window.to_dict()

    decision = evaluate_mirror_backpressure(
        "tenant-b",
        "mirror-a",
        other_window,
        status_code=429,
        retry_after=25,
        now_epoch=BASE_EPOCH,
    )

    assert decision.allow is False
    assert decision.reason == "TENANT_WINDOW_MISMATCH"
    assert other_window.to_dict() == before


def test_controller_delegation_and_dict_round_trip_fields() -> None:
    controller = MirrorBackpressureController(
        initial_rate=5.0,
        additive_increase=1.0,
        decrease_factor=0.5,
        min_rate=0.5,
        base_backoff_seconds=2.0,
        high_latency_threshold_ms=250.0,
    )

    d_ok = controller.evaluate(
        "tenant-ctrl",
        "mirror-ctrl",
        status_code=200,
        latency_ms=40.0,
        now_epoch=BASE_EPOCH,
    )
    assert d_ok.allow is True
    assert d_ok.recommended_rate == pytest.approx(6.0)

    d_429 = controller.evaluate(
        "tenant-ctrl",
        "mirror-ctrl",
        status_code=429,
        retry_after=15,
        now_epoch=BASE_EPOCH + 1.0,
    )
    assert d_429.allow is False
    assert d_429.recommended_rate == pytest.approx(3.0)
    assert d_429.retry_after_seconds == pytest.approx(15.0)

    decision_dict = d_429.to_dict()
    assert set(decision_dict.keys()) == {
        "allow",
        "wait_seconds",
        "recommended_rate",
        "retry_after_seconds",
        "reason",
        "tenant_id",
        "mirror_id",
        "timestamp_utc",
    }
    assert BackpressureDecision(**decision_dict) == d_429

    window = controller.windows[("tenant-ctrl", "mirror-ctrl")]
    window_dict = window.to_dict()
    assert set(window_dict.keys()) == {
        "tenant_id",
        "mirror_id",
        "current_rate",
        "min_delay_seconds",
        "retry_until_epoch",
        "consecutive_ok_count",
        "consecutive_429_count",
        "last_status_code",
        "last_latency_ms",
        "updated_at_utc",
    }
    assert TenantQuotaWindow(**window_dict) == window


def test_cdn_shard_verifier_respects_backpressure_decision() -> None:
    entries = [{"id": f"pack-{idx}", "version": "1.0.0"} for idx in range(4)]
    proof = generate_cdn_shard_range_proof(entries, start_index=1, end_index=3)
    slice_entries = entries[1:3]

    denied = evaluate_mirror_backpressure(
        "tenant-throttled",
        "mirror-cdn",
        status_code=429,
        retry_after=20,
        now_epoch=BASE_EPOCH,
    )
    allowed = evaluate_mirror_backpressure(
        "tenant-ok",
        "mirror-cdn",
        status_code=200,
        now_epoch=BASE_EPOCH,
    )

    receipt_denied = verify_cdn_shard_range_proof(
        proof.root_sha384,
        len(entries),
        1,
        slice_entries,
        proof,
        backpressure_decision=denied,
    )
    assert receipt_denied.valid is False
    assert receipt_denied.verified_entry_count == 0
    assert len(receipt_denied.errors) == 1
    assert receipt_denied.errors[0].startswith("MIRROR_BACKPRESSURE_ACTIVE:")
    assert receipt_denied.errors[0] == f"MIRROR_BACKPRESSURE_ACTIVE:{denied.reason}"

    receipt_none = verify_cdn_shard_range_proof(
        proof.root_sha384,
        len(entries),
        1,
        slice_entries,
        proof,
        backpressure_decision=None,
    )
    assert receipt_none.valid is True
    assert receipt_none.verified_entry_count == 2

    receipt_allowed = verify_cdn_shard_range_proof(
        proof.root_sha384,
        len(entries),
        1,
        slice_entries,
        proof,
        backpressure_decision=allowed,
    )
    assert receipt_allowed.valid is True
    assert receipt_allowed.verified_entry_count == 2


def test_ast_and_source_hygiene_no_invented_caps_or_fractalpus_imports() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))

    forbidden_name_patterns = (
        re.compile(r"^HARD_CAP_"),
        re.compile(r"^MAX_WORKERS$"),
        re.compile(r"^MAX_TABS$"),
        re.compile(r"^clamp_.*_concurrency$"),
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "fractalpus" not in alias.name.lower()
        elif isinstance(node, ast.ImportFrom):
            module_name = node.module or ""
            assert "fractalpus" not in module_name.lower()
        elif isinstance(node, ast.Name):
            for pattern in forbidden_name_patterns:
                assert not pattern.search(node.id), f"Forbidden identifier: {node.id}"
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for pattern in forbidden_name_patterns:
                assert not pattern.search(node.name), f"Forbidden function: {node.name}"
