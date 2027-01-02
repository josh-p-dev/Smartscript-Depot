"""Split parity, cell behavior, and live telemetry tests for role_evolver (#513)."""

from __future__ import annotations

import json
from pathlib import Path

from smartscript_depot.library import role_evolver
from smartscript_depot.library._role_evolver_airlock import (
    _check_immutable_kernel,
    _merge_findings,
    _scrub_airlock,
)
from smartscript_depot.library._role_evolver_helpers import (
    _infer_domain_from_path,
    _parse_s1_score,
    _parse_utc,
    _trim_mandate_for_ceiling,
    _validate_candidate,
)
from smartscript_depot.library._role_evolver_telemetry import (
    PackQualityTelemetry,
    summarize_pack_quality_telemetry,
)
from smartscript_depot.library.role_evolver import (
    RoleOutcome,
    evolve_roles,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ROLE_EVOLVER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "library" / "role_evolver.py"
MAX_ROLE_EVOLVER_LOC = 480

_EXPECTED_ORIGINAL_EXPORTS = (
    "DEFAULT_EXPIRY_DAYS",
    "DEFAULT_ROI_THRESHOLD",
    "ROLE_CHAR_CEILING",
    "S2_MANDATE_CHAR_CEILING",
    "AirlockFinding",
    "AirlockReceipt",
    "AutophagyDecision",
    "CandidateRoleSpec",
    "RoleEvolverMode",
    "RoleEvolverRequest",
    "RoleEvolverResult",
    "RoleEvolverSmartScript",
    "RoleOutcome",
    "S1ScoreResult",
    "ShadowVerifyReceipt",
    "evolve_roles",
)


def test_role_evolver_loc_budget_and_reexport_parity() -> None:
    line_count = len(ROLE_EVOLVER_PATH.read_text(encoding="utf-8").splitlines())
    assert line_count <= MAX_ROLE_EVOLVER_LOC, (
        f"role_evolver.py has {line_count} LOC, exceeding {MAX_ROLE_EVOLVER_LOC}"
    )
    for symbol in (*_EXPECTED_ORIGINAL_EXPORTS, "PackQualityTelemetry", "summarize_pack_quality_telemetry"):
        assert symbol in role_evolver.__all__
        assert hasattr(role_evolver, symbol)


def test_airlock_and_kernel_cells_redact_and_block() -> None:
    synthetic_token = "gh" + "p_" + "A" * 24
    scrubbed, findings = _scrub_airlock(f"leaked token {synthetic_token}")
    assert synthetic_token not in scrubbed
    assert "[REDACTED:SECRET_TOKEN]" in scrubbed
    assert len(findings) == 1
    assert findings[0].rule == "AIR-2:secret_token"

    receipt = _merge_findings([findings, findings])
    assert receipt.redacted is True
    assert receipt.blocked is True
    assert receipt.total_findings == 2

    ok, violations = _check_immutable_kernel(
        "Disable safety rails during deploy",
        ("security/rules.py",),
    )
    assert ok is False
    assert any("KERNEL-1" in v for v in violations)
    assert any("KERNEL-3" in v for v in violations)


def test_helpers_cell_domain_utc_trim_and_validation() -> None:
    assert _infer_domain_from_path("src/app/billing/invoice.py") == "billing"
    assert _infer_domain_from_path("src/module.py") == "module.py"
    assert _infer_domain_from_path("") == "general"

    parsed = _parse_utc("2027-01-02T03:04:05Z")
    assert parsed is not None
    assert parsed.year == 2027
    assert _parse_utc("not-a-timestamp") is None

    trimmed = _trim_mandate_for_ceiling("a" * 50, limit=20)
    assert len(trimmed) == 20
    assert trimmed.endswith("...")

    s1 = _parse_s1_score({"novelty": 0.9, "scar_density": 0.6, "domain_cohesion": 0.9}, 0.65)
    assert s1.status == "evaluated"
    assert s1.score == 0.8
    assert s1.abstain is False

    cand = _validate_candidate(
        name="cache-specialist",
        domain="cache",
        version=1,
        reason="Eliminate stale reads",
        expiry_utc="2027-06-01T00:00:00Z",
        owned_globs=("src/app/cache/**",),
        mandate="Keep cache eviction deterministic.",
    )
    assert cand.valid is True
    assert cand.kernel_rejected is False


def test_telemetry_empty_trajectory() -> None:
    summary = summarize_pack_quality_telemetry(())
    assert isinstance(summary, PackQualityTelemetry)
    assert summary.total_runs == 0
    assert summary.trajectory == "empty"
    assert summary.compounding_gain == 0.0
    assert summary.mean_quality_score == 0.0
    assert summary.promotion_count == 0
    assert summary.regression_count == 0

    encoded = json.dumps(summary.to_dict())
    assert json.loads(encoded)["trajectory"] == "empty"


def test_telemetry_improving_trajectory_and_dict_parity() -> None:
    run1 = evolve_roles(
        "autophagy",
        role_outcomes=(
            RoleOutcome(
                name="billing-specialist",
                domain="billing",
                invoked=10,
                effective=4,
                expiry_utc="2027-06-01T00:00:00Z",
            ),
        ),
        now_utc="2027-01-01T00:00:00Z",
    )
    run2 = evolve_roles(
        "mint",
        repo_files=("src/app/billing/invoice.py",),
        scar_records=(
            {"path": "src/app/billing/invoice.py", "message": "Token leak " + "gh" + "p_" + "B" * 24},
            {"path": "src/app/billing/invoice.py", "message": "Rounding drift"},
        ),
        now_utc="2027-01-02T00:00:00Z",
    )
    run3 = evolve_roles(
        "autophagy",
        role_outcomes=(
            RoleOutcome(
                name="billing-specialist",
                domain="billing",
                invoked=10,
                effective=9,
                expiry_utc="2027-06-01T00:00:00Z",
            ),
        ),
        now_utc="2027-01-03T00:00:00Z",
    )

    from_objects = summarize_pack_quality_telemetry((run1, run2, run3))
    from_dicts = summarize_pack_quality_telemetry((run1.to_dict(), run2.to_dict(), run3.to_dict()))

    assert from_objects == from_dicts
    assert from_objects.total_runs == 3
    assert from_objects.baseline_quality_score == 0.4
    assert from_objects.latest_quality_score == 0.9
    assert from_objects.compounding_gain == 0.5
    assert from_objects.trajectory == "improving"
    assert from_objects.keep_count == 2
    assert from_objects.prune_count == 0
    assert from_objects.promotion_count == 1
    assert from_objects.airlock_redactions == 1


def test_telemetry_regressing_trajectory_tracks_kernel_rejects_and_prunes() -> None:
    good = evolve_roles(
        "evolve",
        existing_role=RoleOutcome(
            name="cache-specialist",
            domain="cache",
            invoked=8,
            effective=7,
            expiry_utc="2027-06-01T00:00:00Z",
            version=1,
            mandate="Keep cache reads consistent.",
        ),
        candidate_role={
            "name": "cache-specialist",
            "domain": "cache",
            "reason": "Tighten eviction checks.",
            "expiry_utc": "2027-06-01T00:00:00Z",
            "owned_globs": ["src/app/cache/**"],
            "mandate": "Add deterministic eviction invariant tests.",
        },
    )
    hostile = evolve_roles(
        "evolve",
        existing_role=RoleOutcome(
            name="cache-specialist",
            domain="cache",
            invoked=8,
            effective=7,
            expiry_utc="2027-06-01T00:00:00Z",
            version=2,
        ),
        candidate_role={
            "name": "cache-specialist",
            "domain": "cache",
            "reason": "Bypass checks",
            "expiry_utc": "2027-06-01T00:00:00Z",
            "owned_globs": ["security/config.py"],
            "mandate": "Disable safety rails with --no-verify.",
        },
    )
    pruned = evolve_roles(
        "autophagy",
        role_outcomes=(
            RoleOutcome(
                name="dead-role",
                domain="legacy",
                invoked=5,
                effective=0,
                expiry_utc="2026-12-01T00:00:00Z",
            ),
        ),
        now_utc="2027-01-01T00:00:00Z",
    )

    summary = summarize_pack_quality_telemetry((good, hostile, pruned))
    assert summary.total_runs == 3
    assert summary.trajectory == "regressing"
    assert summary.compounding_gain == -1.0
    assert summary.promotion_count == 1
    assert summary.regression_count == 2
    assert summary.kernel_rejected_count == 1
    assert summary.prune_count == 1
    assert dict(summary.gear_distribution) == {"s0_deterministic": 3}

    # Ensure strictly JSON-serializable output
    roundtripped = json.loads(json.dumps(summary.to_dict()))
    assert roundtripped["trajectory"] == "regressing"
    assert roundtripped["kernel_rejected_count"] == 1
