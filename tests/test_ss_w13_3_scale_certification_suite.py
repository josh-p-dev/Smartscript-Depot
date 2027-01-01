"""Behavioral tests for the scale readiness certification suite (pure stdlib + pytest)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from smartscript_depot.benchmarks import scale_benchmark_harness, scale_certification_suite
from smartscript_depot.benchmarks.scale_certification_suite import (
    ScaleCertificationReceipt,
    compute_receipt_sha384,
    run_scale_certification_suite,
)

EXPECTED_GATE_COUNT = 7
SHA384_HEX_LEN = 96
SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
ETA_PATTERN = re.compile(r"\bETA\b|eta_|remaining_seconds", re.IGNORECASE)
FORBIDDEN_PKG = "fractal" + "pus"


def test_fast_profile_certifies_with_valid_sha384_and_canonical_json() -> None:
    """Fast profile passes all 7 gates and emits a deterministic SHA-384 receipt."""
    receipt = run_scale_certification_suite(profile="fast")

    assert isinstance(receipt, ScaleCertificationReceipt)
    assert receipt.certified is True
    assert receipt.profile == "fast"
    assert len(receipt.gates) == EXPECTED_GATE_COUNT
    assert all(gate.passed for gate in receipt.gates)

    assert len(receipt.receipt_sha384) == SHA384_HEX_LEN
    assert SHA384_HEX_RE.fullmatch(receipt.receipt_sha384) is not None

    recomputed = compute_receipt_sha384(
        schema_version=receipt.schema_version,
        profile=receipt.profile,
        certified=receipt.certified,
        gates=receipt.gates,
    )
    assert receipt.receipt_sha384 == recomputed

    canonical = receipt.to_canonical_json()
    assert json.loads(canonical) == receipt.to_dict()

    parsed_ts = datetime.fromisoformat(receipt.generated_at_utc)
    assert parsed_ts.tzinfo is not None
    assert parsed_ts.utcoffset() == UTC.utcoffset(parsed_ts)


def test_invalid_profile_raises_value_error() -> None:
    """Unknown certification profile fails fast with ValueError."""
    with pytest.raises(ValueError, match="profile"):
        run_scale_certification_suite(profile="nonexistent")


@pytest.mark.parametrize(
    ("override_kwargs", "expected_gate"),
    [
        ({"max_resolve_p99_ms": 0.0}, "resolve_p99_latency"),
        ({"max_peak_memory_kb": 0.001}, "peak_memory_bound"),
        ({"max_verify_ms": 0.0001}, "verify_latency"),
        ({"min_throughput_packs_per_sec": 1e12}, "throughput_packs_per_sec"),
    ],
)
def test_budget_breach_fails_closed(
    override_kwargs: dict[str, float],
    expected_gate: str,
) -> None:
    """Tightening any performance budget flips certified to False and fails the gate."""
    receipt = run_scale_certification_suite(profile="fast", **override_kwargs)

    assert receipt.certified is False
    gates_by_name = {gate.gate_name: gate for gate in receipt.gates}
    assert expected_gate in gates_by_name
    assert gates_by_name[expected_gate].passed is False

    with pytest.raises(RuntimeError):
        run_scale_certification_suite(profile="fast", fail_closed=True, **override_kwargs)


def test_zero_eta_strings_in_source_and_receipt() -> None:
    """Neither the suite source nor its emitted canonical JSON contains ETA markers."""
    source_path = Path(scale_certification_suite.__file__)
    source_text = source_path.read_text(encoding="utf-8")
    assert ETA_PATTERN.search(source_text) is None

    receipt = run_scale_certification_suite(profile="fast")
    assert ETA_PATTERN.search(receipt.to_canonical_json()) is None


def test_do_router_loc_gate_live_and_synthetic(tmp_path: Path) -> None:
    """do_router LOC gate passes on the live repo and fails closed above 250 lines."""
    live_receipt = run_scale_certification_suite(profile="fast")
    live_gates = {gate.gate_name: gate for gate in live_receipt.gates}
    assert live_gates["do_router_max_loc"].passed is True

    oversized_router = tmp_path / "do_router.py"
    oversized_router.write_text("\n".join(["x = 1"] * 251) + "\n", encoding="utf-8")

    synthetic_receipt = run_scale_certification_suite(
        profile="fast",
        router_path=oversized_router,
    )
    synthetic_gates = {gate.gate_name: gate for gate in synthetic_receipt.gates}
    assert synthetic_receipt.certified is False
    assert synthetic_gates["do_router_max_loc"].passed is False


@pytest.mark.parametrize(
    "import_line",
    [
        "import " + FORBIDDEN_PKG,
        "from " + FORBIDDEN_PKG + ".core import something",
    ],
)
def test_zero_external_runtime_coupling_gate(tmp_path: Path, import_line: str) -> None:
    """External runtime coupling gate passes live and fails closed on forbidden imports."""
    live_receipt = run_scale_certification_suite(profile="fast")
    live_gates = {gate.gate_name: gate for gate in live_receipt.gates}
    assert live_gates["zero_external_runtime_coupling"].passed is True

    pkg_root = tmp_path / "synthetic_pkg"
    pkg_root.mkdir()
    (pkg_root / "bad_mod.py").write_text(f"{import_line}\n", encoding="utf-8")

    synthetic_receipt = run_scale_certification_suite(
        profile="fast",
        package_root=pkg_root,
    )
    synthetic_gates = {gate.gate_name: gate for gate in synthetic_receipt.gates}
    assert synthetic_receipt.certified is False
    assert synthetic_gates["zero_external_runtime_coupling"].passed is False


def test_harness_cli_certify_wiring(capsys: pytest.CaptureFixture[str]) -> None:
    """scale_benchmark_harness --certify exits 0 and emits a valid certified receipt."""
    exit_code = scale_benchmark_harness.main(["--certify", "--certify-profile", "fast"])
    assert exit_code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["certified"] is True
    assert payload["profile"] == "fast"
    assert len(payload["receipt_sha384"]) == SHA384_HEX_LEN
    assert SHA384_HEX_RE.fullmatch(payload["receipt_sha384"]) is not None


def test_suite_cli_pass_and_fail_closed(capsys: pytest.CaptureFixture[str]) -> None:
    """Direct suite CLI exits 0 on pass and 1 when a budget is breached."""
    pass_code = scale_certification_suite.main(["--profile", "fast"])
    assert pass_code == 0
    pass_payload = json.loads(capsys.readouterr().out)
    assert pass_payload["certified"] is True
    assert len(pass_payload["receipt_sha384"]) == SHA384_HEX_LEN

    fail_code = scale_certification_suite.main(
        ["--profile", "fast", "--max-peak-memory-kb", "0.001"]
    )
    assert fail_code == 1
    fail_payload = json.loads(capsys.readouterr().out)
    assert fail_payload["certified"] is False
