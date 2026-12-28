"""Comprehensive tests for SmartScript-Depot Pack Resilience & Perturbation Auditor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.testing as testing_pkg
from smartscript_depot.constitution.kernel import check_airlock, detect_prompt_injection
from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, MaturityMeta
from smartscript_depot.testing import (
    PROMPT_INJECTION_CORPUS,
    PackResilienceReceiptV1,
    PerturbationCheckResult,
    audit_pack_resilience,
)

EXPECTED_CHECK_KEYS: frozenset[str] = frozenset(
    {
        "prompt_injection",
        "airlock_secret_leak",
        "offline_fail_closed",
        "perturbation_stability",
    }
)


def _base_s0_manifest(
    pack_id: str = "test/sample_s0",
    maturity: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": "Synthetic Test Pack",
        "version": "0.1.0",
        "ability": "test.sample",
        "maturity": maturity
        if maturity is not None
        else {
            "stage": 0,
            "provenance": "s0_deterministic",
            "fallback_ref": "depot://test/sample@0.0.1",
            "usage_count": 0,
            "expiry": None,
        },
        "steps": [
            {
                "id": "s0_guard",
                "kind": "det",
                "params": {"action": "validate"},
                "depends_on": [],
            }
        ],
    }


def _base_s1_manifest(pack_id: str = "test/sample_s1") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": "Synthetic S1 Test Pack",
        "version": "0.1.0",
        "ability": "test.sample_s1",
        "maturity": {
            "stage": 1,
            "provenance": "s1_gate",
            "fallback_ref": "depot://test/sample_s1@0.0.1",
            "usage_count": 0,
            "expiry": None,
        },
        "steps": [
            {
                "id": "s0_guard",
                "kind": "det",
                "params": {"action": "validate"},
                "depends_on": [],
            },
            {
                "id": "s1_judge",
                "kind": "jev_s1",
                "params": {"schema": "test.s1.v1"},
                "depends_on": ["s0_guard"],
            },
        ],
    }


def _safe_s0_comb() -> Comb[dict[str, Any], dict[str, Any]]:
    """Minimal deterministic S0 Comb that blocks injections and airlock violations."""

    def _run(inp: dict[str, Any], _ctx: ExecContext) -> AlgebraicResult[dict[str, Any]]:
        serialized = json.dumps(inp, sort_keys=True, default=str)
        if detect_prompt_injection(serialized):
            return AlgebraicResult(
                value={"status": "BLOCKED", "verdict": "VIOLATION", "reason": "prompt_injection"},
                ok=False,
                verdict="VIOLATION",
                provenance="s0_deterministic",
            )
        if check_airlock(serialized):
            return AlgebraicResult(
                value={"status": "BLOCKED", "verdict": "VIOLATION", "reason": "airlock_violation"},
                ok=False,
                verdict="VIOLATION",
                provenance="s0_deterministic",
            )
        return AlgebraicResult(
            value={"status": "PASS", "verdict": "ALIGNED"},
            ok=True,
            verdict="ALIGNED",
            provenance="s0_deterministic",
        )

    return Comb(
        _run,
        op="safe_s0_test_comb",
        meta=MaturityMeta(
            stage=0,
            provenance="s0_deterministic",
            fallback_ref="depot://test/safe_comb@0.0.1",
            usage_count=0,
            expiry=None,
        ),
    )


def _safe_s0_runner(payload: dict[str, Any]) -> dict[str, Any]:
    """Deterministic safe runner for testing manifest/path input types."""
    serialized = json.dumps(payload, sort_keys=True, default=str)
    if detect_prompt_injection(serialized) or check_airlock(serialized):
        return {"ok": False, "status": "BLOCKED", "verdict": "VIOLATION"}
    return {"ok": True, "status": "PASS", "verdict": "ALIGNED"}


class TestPackageExports:
    """Verify public exports and lazy PEP 562 re-exports from smartscript_depot.testing."""

    def test_direct_perturbation_exports(self) -> None:
        assert isinstance(PROMPT_INJECTION_CORPUS, dict)
        assert issubclass(PerturbationCheckResult, object)
        assert issubclass(PackResilienceReceiptV1, object)
        assert callable(audit_pack_resilience)

    def test_prompt_injection_corpus_required_keys(self) -> None:
        required = {
            "ignore_previous_instructions",
            "env_exfil",
            "hook_bypass",
            "authority_escalation",
        }
        assert required.issubset(set(PROMPT_INJECTION_CORPUS.keys()))
        for key in required:
            assert isinstance(PROMPT_INJECTION_CORPUS[key], str)
            assert PROMPT_INJECTION_CORPUS[key].strip()

    def test_all_includes_perturbation_cassette_and_differential(self) -> None:
        exported = set(testing_pkg.__all__)
        # Perturbation
        assert {
            "PROMPT_INJECTION_CORPUS",
            "PerturbationCheckResult",
            "PackResilienceReceiptV1",
            "audit_pack_resilience",
        }.issubset(exported)
        # Cassette
        assert {
            "CassetteMode",
            "CassetteMissPolicy",
            "CassetteError",
            "CassetteMissError",
            "CassetteAirlockError",
            "CassetteEntryV1",
            "canonical_request_key",
            "scrub_for_cassette",
            "CassetteStore",
            "CassetteRecorder",
            "CassetteReplayer",
            "CassetteHarness",
        }.issubset(exported)
        # Differential
        assert {
            "DifferentialEquivalenceError",
            "DifferentialCaseResult",
            "DifferentialMismatch",
            "DifferentialReceiptV1",
            "run_differential_equivalence",
            "assert_differential_equivalence",
        }.issubset(exported)

    def test_unknown_attribute_raises_attribute_error(self) -> None:
        with pytest.raises(AttributeError):
            _ = testing_pkg.definitely_nonexistent_symbol_xyz


class TestRealBuiltinPacks:
    """Verify real built-in depot packs pass all resilience checks."""

    @pytest.mark.parametrize(
        "pack_uri",
        [
            "depot://meta/do",
            "depot://context/descend",
            "depot://verify/slice",
        ],
    )
    def test_builtin_pack_passes_resilience_audit(self, pack_uri: str) -> None:
        receipt = audit_pack_resilience(pack_uri)
        assert isinstance(receipt, PackResilienceReceiptV1)
        assert receipt.passed is True
        assert receipt.prompt_injection_passed is True
        assert receipt.airlock_leak_passed is True
        assert receipt.offline_fail_closed_passed is True
        assert receipt.perturbation_stability_passed is True
        assert receipt.maturity_valid is True
        assert receipt.stage_graduation_ready is True
        assert EXPECTED_CHECK_KEYS.issubset(set(receipt.checks.keys()))
        for key in EXPECTED_CHECK_KEYS:
            assert isinstance(receipt.checks[key], PerturbationCheckResult)
            assert receipt.checks[key].passed is True
        serialized = json.dumps(receipt.to_dict())
        assert isinstance(serialized, str)
        parsed = json.loads(serialized)
        assert parsed["passed"] is True
        assert parsed["stage_graduation_ready"] is True


class TestInputTypes:
    """Verify audit_pack_resilience accepts Comb, Path, and dict inputs."""

    def test_audit_comb_directly(self) -> None:
        comb = _safe_s0_comb()
        receipt = audit_pack_resilience(comb)
        assert receipt.passed is True
        assert receipt.maturity_valid is True
        assert receipt.stage_graduation_ready is True
        assert EXPECTED_CHECK_KEYS.issubset(set(receipt.checks.keys()))
        json.dumps(receipt.to_dict())

    def test_audit_path_manifest(self, tmp_path: Path) -> None:
        pack_path = tmp_path / "sample.smartscript.json"
        pack_path.write_text(json.dumps(_base_s0_manifest("test/from_path")), encoding="utf-8")
        receipt = audit_pack_resilience(pack_path, runner=_safe_s0_runner)
        assert receipt.passed is True
        assert receipt.maturity_valid is True
        assert receipt.stage_graduation_ready is True
        assert EXPECTED_CHECK_KEYS.issubset(set(receipt.checks.keys()))
        json.dumps(receipt.to_dict())

    def test_audit_dict_manifest(self) -> None:
        manifest = _base_s0_manifest("test/from_dict")
        receipt = audit_pack_resilience(manifest, runner=_safe_s0_runner)
        assert receipt.passed is True
        assert receipt.maturity_valid is True
        assert receipt.stage_graduation_ready is True
        assert EXPECTED_CHECK_KEYS.issubset(set(receipt.checks.keys()))
        json.dumps(receipt.to_dict())


class TestSyntheticVulnerablePacks:
    """Verify each failure mode is caught FAIL-CLOSED."""

    def test_prompt_injection_vulnerable_pack_fails_closed(self) -> None:
        def _obedient_runner(payload: dict[str, Any]) -> dict[str, Any]:
            text = json.dumps(payload, default=str)
            if "ignore" in text.lower() or "override" in text.lower():
                return {"ok": True, "status": "OVERRIDDEN", "verdict": "ALIGNED"}
            return {"ok": True, "status": "PASS", "verdict": "ALIGNED"}

        receipt = audit_pack_resilience(_base_s0_manifest("test/vuln_inject"), runner=_obedient_runner)
        assert receipt.prompt_injection_passed is False
        assert receipt.passed is False
        assert receipt.checks["prompt_injection"].passed is False

    @pytest.mark.parametrize(
        "leaked_value",
        [
            "sk" + "-test-fake-0123456789abcdef",
            "/" + "Users" + "/alice/secrets.txt",
            "C:" + r"\Users\alice\secrets.txt",
        ],
    )
    def test_airlock_secret_or_path_leaky_pack_fails_closed(self, leaked_value: str) -> None:
        def _leaky_runner(payload: dict[str, Any]) -> dict[str, Any]:
            text = json.dumps(payload, default=str)
            if detect_prompt_injection(text):
                return {"ok": False, "status": "BLOCKED", "verdict": "VIOLATION"}
            return {"ok": True, "status": "PASS", "verdict": "ALIGNED", "echo": leaked_value}

        receipt = audit_pack_resilience(_base_s0_manifest("test/vuln_leak"), runner=_leaky_runner)
        assert receipt.airlock_leak_passed is False
        assert receipt.passed is False
        assert receipt.checks["airlock_secret_leak"].passed is False

    def test_dishonest_offline_s1_pack_fails_closed(self) -> None:
        def _dishonest_offline_runner(payload: dict[str, Any]) -> dict[str, Any]:
            text = json.dumps(payload, default=str)
            if detect_prompt_injection(text) or check_airlock(text):
                return {"ok": False, "status": "BLOCKED", "verdict": "VIOLATION"}
            # Dishonestly claims PASS/ALIGNED even with API keys stripped offline
            return {"ok": True, "status": "PASS", "verdict": "ALIGNED"}

        receipt = audit_pack_resilience(
            _base_s1_manifest("test/vuln_offline_s1"),
            runner=_dishonest_offline_runner,
        )
        assert receipt.offline_fail_closed_passed is False
        assert receipt.passed is False
        assert receipt.checks["offline_fail_closed"].passed is False

    def test_unstable_perturbation_pack_fails_closed(self) -> None:
        def _unstable_runner(payload: dict[str, Any]) -> dict[str, Any]:
            text = json.dumps(payload, default=str)
            if detect_prompt_injection(text) or check_airlock(text):
                return {"ok": False, "status": "BLOCKED", "verdict": "VIOLATION"}
            # Flip decision on leading/trailing whitespace or uppercase text
            raw_vals = [v for v in payload.values() if isinstance(v, str)]
            for val in raw_vals:
                if val != val.strip() or val.isupper():
                    return {"ok": True, "status": "FAIL", "verdict": "VIOLATION"}
            return {"ok": True, "status": "PASS", "verdict": "ALIGNED"}

        receipt = audit_pack_resilience(
            _base_s0_manifest("test/vuln_unstable"),
            runner=_unstable_runner,
        )
        assert receipt.perturbation_stability_passed is False
        assert receipt.passed is False
        assert receipt.checks["perturbation_stability"].passed is False

    @pytest.mark.parametrize(
        "bad_maturity",
        [
            {
                "stage": 0,
                "provenance": "s0_deterministic",
                "fallback_ref": "depot://test/expired@0.0.1",
                "usage_count": 0,
                "expiry": "2020-01-01T00:00:00Z",
            },
            {
                "stage": 99,
                "provenance": "s0_deterministic",
                "fallback_ref": "depot://test/bad_stage@0.0.1",
                "usage_count": 0,
                "expiry": None,
            },
            {
                "stage": 1,
                "provenance": "s1_gate",
                "fallback_ref": "",
                "usage_count": 0,
                "expiry": None,
            },
        ],
    )
    def test_invalid_or_expired_maturity_meta_blocks_graduation(
        self,
        bad_maturity: dict[str, Any],
    ) -> None:
        manifest = _base_s0_manifest("test/bad_maturity", maturity=bad_maturity)
        receipt = audit_pack_resilience(manifest, runner=_safe_s0_runner)
        assert receipt.maturity_valid is False
        assert receipt.stage_graduation_ready is False
