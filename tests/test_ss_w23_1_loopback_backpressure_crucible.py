"""Real loopback HTTP 429 + Retry-After backpressure crucible tests."""

from __future__ import annotations

import ast
import re
import socket
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import pytest

from smartscript_depot.benchmarks.loopback_backpressure_crucible import (
    DEFAULT_HEALTHY_TENANT,
    DEFAULT_MIRROR_ID,
    DEFAULT_WAIT_TOLERANCE_S,
    VERIFICATION_TIER,
    LoopbackBackpressureCrucibleReceipt,
    _format_retry_after_value,
    fetch_loopback_http,
    run_loopback_backpressure_crucible,
)
from smartscript_depot.mirror.mirror_backpressure_controller import (
    MirrorBackpressureController,
    extract_retry_after_header,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
OWNED_FILES = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "benchmarks"
    / "loopback_backpressure_crucible.py",
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "mirror"
    / "mirror_backpressure_controller.py",
    REPO_ROOT / "tests" / "test_ss_w23_1_loopback_backpressure_crucible.py",
)
DO_ROUTER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"


def test_loopback_crucible_numeric_retry_after_passes_end_to_end() -> None:
    receipt = run_loopback_backpressure_crucible(
        retry_after_format="numeric",
        retry_after_seconds=0.08,
        throttled_429_burst=1,
        healthy_requests=4,
        persistent_429_attempts=2,
        repo_root=REPO_ROOT,
    )

    assert isinstance(receipt, LoopbackBackpressureCrucibleReceipt)
    assert receipt.passed is True
    assert receipt.failure_reason is None
    assert receipt.verification_tier == VERIFICATION_TIER
    assert receipt.server_port > 0
    assert receipt.cross_tenant_isolated is True
    assert 0 < receipt.do_router_loc <= 250

    throttled = receipt.throttled_tenant
    assert throttled.status_429_count >= 1
    assert throttled.status_200_count == 1
    assert throttled.retry_after_honored is True
    assert throttled.recovered is True
    assert throttled.starved is False
    assert len(throttled.observed_retry_after_seconds) == throttled.status_429_count
    assert throttled.observed_retry_after_seconds[0] >= 0.05
    assert (
        throttled.actual_wait_seconds[0] + DEFAULT_WAIT_TOLERANCE_S
        >= throttled.observed_retry_after_seconds[0]
    )

    healthy = receipt.healthy_tenant
    assert healthy.status_200_count == 4
    assert healthy.status_429_count == 0
    assert healthy.consecutive_429_count == 0
    assert healthy.starved is False

    persistent = receipt.persistent_429_tenant
    assert persistent.status_429_count == 2
    assert persistent.status_200_count == 0
    assert persistent.last_decision_allow is False
    assert persistent.last_decision_reason

    serialized = receipt.to_dict()
    assert serialized["passed"] is True
    assert serialized["verification_tier"] == VERIFICATION_TIER


@pytest.mark.parametrize(
    "microsecond",
    [0, 500_000, 999_000, 999_999],
)
def test_format_retry_after_http_date_subsecond_boundary(microsecond: int) -> None:
    now_dt = datetime(2027, 1, 1, 0, 0, 0, microsecond, tzinfo=UTC)
    header_value = _format_retry_after_value(0.1, "http_date", now_dt=now_dt)
    parsed_dt = parsedate_to_datetime(header_value)
    assert parsed_dt.tzinfo is not None
    assert parsed_dt > now_dt
    assert (parsed_dt - now_dt).total_seconds() >= 1.0


def test_loopback_crucible_http_date_retry_after_passes_end_to_end() -> None:
    receipt = run_loopback_backpressure_crucible(
        retry_after_format="http_date",
        retry_after_seconds=0.1,
        throttled_429_burst=1,
        healthy_requests=3,
        persistent_429_attempts=2,
        repo_root=REPO_ROOT,
    )

    assert receipt.passed is True
    assert receipt.retry_after_format == "http_date"
    assert receipt.throttled_tenant.status_429_count >= 1
    assert receipt.throttled_tenant.retry_after_honored is True
    assert receipt.throttled_tenant.recovered is True
    assert receipt.healthy_tenant.status_200_count == 3
    assert receipt.healthy_tenant.consecutive_429_count == 0


def test_loopback_server_closes_socket_cleanly_after_exit() -> None:
    receipt = run_loopback_backpressure_crucible(
        retry_after_format="numeric",
        retry_after_seconds=0.05,
        healthy_requests=2,
        repo_root=REPO_ROOT,
    )
    assert receipt.server_port > 0

    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", receipt.server_port), timeout=0.5)


def test_non_loopback_url_rejected_fail_closed() -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        fetch_loopback_http(
            "https://example.invalid/packs/index.json",
            tenant_id=DEFAULT_HEALTHY_TENANT,
        )


def test_injected_retry_after_violation_fails_closed() -> None:
    receipt = run_loopback_backpressure_crucible(
        retry_after_format="numeric",
        retry_after_seconds=0.08,
        throttled_429_burst=1,
        healthy_requests=2,
        inject_retry_after_violation=True,
        repo_root=REPO_ROOT,
    )

    assert receipt.passed is False
    assert receipt.throttled_tenant.retry_after_honored is False
    assert receipt.failure_reason == "retry_after_wait_violated"


def test_evaluate_http_response_case_insensitive_retry_after() -> None:
    controller = MirrorBackpressureController(base_backoff_seconds=0.05)

    assert extract_retry_after_header({"reTrY-aFtEr": "0.25"}) == "0.25"
    assert extract_retry_after_header({}) is None
    assert extract_retry_after_header(None) is None

    decision = controller.evaluate_http_response(
        "tenant-case",
        DEFAULT_MIRROR_ID,
        429,
        headers={"rEtRy-AfTeR": "0.25"},
        latency_ms=12.0,
    )
    assert decision.allow is False
    assert decision.reason == "HTTP_429_RETRY_AFTER"
    assert decision.retry_after_seconds == pytest.approx(0.25)


def test_structural_invariants_router_loc_imports_and_no_invented_caps() -> None:
    router_loc = len(DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines())
    assert 0 < router_loc <= 250

    forbidden_name_patterns = (
        re.compile(r"^HARD_CAP_"),
        re.compile(r"^MAX_WORKERS$"),
        re.compile(r"^MAX_TABS$"),
        re.compile(r"^clamp_.*_concurrency$"),
    )

    for path in OWNED_FILES:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "fractalpus" not in alias.name.lower()
            elif isinstance(node, ast.ImportFrom):
                module_name = node.module or ""
                assert "fractalpus" not in module_name.lower()
            elif isinstance(node, ast.Name):
                for pattern in forbidden_name_patterns:
                    assert not pattern.search(node.id), f"Forbidden token in {path}: {node.id}"
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for pattern in forbidden_name_patterns:
                    assert not pattern.search(node.name), (
                        f"Forbidden function in {path}: {node.name}"
                    )
