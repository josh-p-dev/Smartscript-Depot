"""Behavioral and adversarial tests for the deprecation advisory engine (SS-W11-1 #203)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from smartscript_depot.registry.deprecation_advisory_engine import (
    AdvisoryEvaluation,
    AdvisorySeverity,
    DeprecationAdvisory,
    PackLifecycleState,
    evaluate_pack_advisories,
)
from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedNamespaceError,
    FederatedNamespaceResolver,
    PackAdvisoryBlockedError,
    PackRecord,
)

FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


def _sample_packs() -> list[PackRecord]:
    return [
        PackRecord(org="acme", namespace="core", pack="active-pack", version="1.0.0", target="t-active"),
        PackRecord(org="acme", namespace="core", pack="legacy-pack", version="1.2.0", target="t-legacy"),
        PackRecord(org="acme", namespace="core", pack="new-pack", version="2.0.0", target="t-new"),
        PackRecord(org="acme", namespace="core", pack="presunset-pack", version="1.0.0", target="t-presunset"),
        PackRecord(org="acme", namespace="core", pack="pastsunset-pack", version="1.0.0", target="t-pastsunset"),
        PackRecord(org="acme", namespace="core", pack="yanked-pack", version="1.0.0", target="t-yanked"),
        PackRecord(org="acme", namespace="core", pack="cyclic-a", version="1.0.0", target="t-cyclic-a"),
        PackRecord(org="acme", namespace="core", pack="cyclic-b", version="1.0.0", target="t-cyclic-b"),
        PackRecord(org="beta", namespace="core", pack="legacy-pack", version="1.5.0", target="t-beta-legacy"),
    ]


# ---------------------------------------------------------------------------
# 1. Active packs (explicit active advisory and no advisory)
# ---------------------------------------------------------------------------


def test_no_advisory_returns_active_and_allowed() -> None:
    uri = "depot://acme/core/active-pack"
    result = evaluate_pack_advisories(uri, [], now=FIXED_NOW)

    assert isinstance(result, AdvisoryEvaluation)
    assert result.pack_uri == uri
    assert result.state == PackLifecycleState.ACTIVE
    assert result.allowed is True
    assert result.severity == AdvisorySeverity.NONE
    assert result.cycle_detected is False
    assert result.cycle_path == ()
    assert result.is_past_sunset is False
    assert result.warnings == ()
    assert result.advisory is None


def test_explicit_active_advisory_returns_allowed_and_none_severity() -> None:
    uri = "depot://acme/core/active-pack"
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.ACTIVE,
        advisory_id="ADV-0001",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.ACTIVE
    assert result.allowed is True
    assert result.severity == AdvisorySeverity.NONE
    assert result.cycle_detected is False
    assert result.is_past_sunset is False
    assert result.advisory == advisory


# ---------------------------------------------------------------------------
# 2. Deprecated packs with replacement_uri and migration_guide
# ---------------------------------------------------------------------------


def test_deprecated_pack_surfaces_replacement_and_warnings() -> None:
    old_uri = "depot://acme/core/legacy-pack"
    new_uri = "depot://acme/core/new-pack"
    advisory = DeprecationAdvisory(
        pack_uri=old_uri,
        state=PackLifecycleState.DEPRECATED,
        replacement_uri=new_uri,
        reason="Superseded by v2 architecture",
        migration_guide="https://docs.example.test/migrate/legacy-to-new",
        advisory_id="ADV-DEP-1",
        org="acme",
    )
    result = evaluate_pack_advisories(old_uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.DEPRECATED
    assert result.allowed is True
    assert result.severity == AdvisorySeverity.WARNING
    assert result.replacement_uri == new_uri
    assert result.resolved_replacement_uri == new_uri
    assert result.replacement_chain == (old_uri, new_uri)
    assert result.is_past_sunset is False
    assert result.cycle_detected is False
    assert len(result.warnings) >= 1
    assert result.advisory == advisory


# ---------------------------------------------------------------------------
# 3. Pre-sunset (future sunset_at: ISO-8601 string and datetime)
# ---------------------------------------------------------------------------


def test_presunset_with_iso8601_string_is_allowed_with_warning() -> None:
    uri = "depot://acme/core/presunset-pack"
    future_iso = (FIXED_NOW + timedelta(days=30)).isoformat()
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.SUNSET,
        replacement_uri="depot://acme/core/new-pack",
        sunset_at=future_iso,
        reason="Scheduled retirement",
        advisory_id="ADV-SUN-ISO",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.SUNSET
    assert result.allowed is True
    assert result.severity == AdvisorySeverity.WARNING
    assert result.is_past_sunset is False
    assert result.sunset_at is not None
    assert len(result.warnings) >= 1


def test_presunset_with_datetime_is_allowed_with_warning() -> None:
    uri = "depot://acme/core/presunset-pack"
    future_dt = FIXED_NOW + timedelta(hours=1)
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.SUNSET,
        sunset_at=future_dt,
        reason="Retiring soon",
        advisory_id="ADV-SUN-DT",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.SUNSET
    assert result.allowed is True
    assert result.severity == AdvisorySeverity.WARNING
    assert result.is_past_sunset is False


# ---------------------------------------------------------------------------
# 4. Past-sunset (sunset_at <= now, exact boundary, and missing sunset_at)
# ---------------------------------------------------------------------------


def test_past_sunset_fails_closed() -> None:
    uri = "depot://acme/core/pastsunset-pack"
    past_dt = FIXED_NOW - timedelta(seconds=1)
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.SUNSET,
        sunset_at=past_dt,
        reason="End of life reached",
        advisory_id="ADV-PAST-1",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.SUNSET
    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.is_past_sunset is True


def test_sunset_exact_boundary_equals_now_fails_closed() -> None:
    uri = "depot://acme/core/pastsunset-pack"
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.SUNSET,
        sunset_at=FIXED_NOW,
        reason="Exact sunset boundary",
        advisory_id="ADV-BOUNDARY",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.SUNSET
    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.is_past_sunset is True


def test_sunset_without_sunset_at_fails_closed() -> None:
    uri = "depot://acme/core/pastsunset-pack"
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.SUNSET,
        sunset_at=None,
        reason="Sunset with no grace timestamp",
        advisory_id="ADV-SUN-NONE",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.SUNSET
    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.is_past_sunset is True


# ---------------------------------------------------------------------------
# 5. Yanked packs
# ---------------------------------------------------------------------------


def test_yanked_pack_fails_closed() -> None:
    uri = "depot://acme/core/yanked-pack"
    advisory = DeprecationAdvisory(
        pack_uri=uri,
        state=PackLifecycleState.YANKED,
        reason="Critical security vulnerability",
        advisory_id="ADV-YANK-1",
        org="acme",
    )
    result = evaluate_pack_advisories(uri, [advisory], now=FIXED_NOW)

    assert result.state == PackLifecycleState.YANKED
    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.cycle_detected is False
    assert result.advisory == advisory


# ---------------------------------------------------------------------------
# 6. Cyclic replacement pointers (self-referential and multi-hop)
# ---------------------------------------------------------------------------


def test_self_referential_replacement_cycle_fails_closed() -> None:
    uri_a = "depot://acme/core/cyclic-a"
    advisory = DeprecationAdvisory(
        pack_uri=uri_a,
        state=PackLifecycleState.DEPRECATED,
        replacement_uri=uri_a,
        reason="Self pointer",
    )
    result = evaluate_pack_advisories(uri_a, [advisory], now=FIXED_NOW)

    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.cycle_detected is True
    assert len(result.cycle_path) >= 2
    assert result.cycle_path[0] == uri_a
    assert result.cycle_path[-1] == uri_a


def test_two_hop_replacement_cycle_fails_closed() -> None:
    uri_a = "depot://acme/core/cyclic-a"
    uri_b = "depot://acme/core/cyclic-b"
    advisories = [
        DeprecationAdvisory(pack_uri=uri_a, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_b),
        DeprecationAdvisory(pack_uri=uri_b, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_a),
    ]
    result = evaluate_pack_advisories(uri_a, advisories, now=FIXED_NOW)

    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.cycle_detected is True
    assert len(result.cycle_path) >= 3
    assert uri_a in result.cycle_path
    assert uri_b in result.cycle_path


def test_three_hop_lasso_replacement_cycle_fails_closed() -> None:
    uri_a = "depot://acme/core/pack-a"
    uri_b = "depot://acme/core/pack-b"
    uri_c = "depot://acme/core/pack-c"
    advisories = [
        DeprecationAdvisory(pack_uri=uri_a, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_b),
        DeprecationAdvisory(pack_uri=uri_b, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_c),
        DeprecationAdvisory(pack_uri=uri_c, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_b),
    ]
    result = evaluate_pack_advisories(uri_a, advisories, now=FIXED_NOW)

    assert result.allowed is False
    assert result.severity == AdvisorySeverity.ERROR
    assert result.cycle_detected is True
    assert len(result.cycle_path) >= 3
    assert uri_b in result.cycle_path
    assert uri_c in result.cycle_path


# ---------------------------------------------------------------------------
# 7. Valid multi-hop replacement chains (A -> B -> C)
# ---------------------------------------------------------------------------


def test_valid_multi_hop_replacement_chain_resolves_terminal_target() -> None:
    uri_a = "depot://acme/core/v1-pack"
    uri_b = "depot://acme/core/v2-pack"
    uri_c = "depot://acme/core/v3-pack"
    advisories = [
        DeprecationAdvisory(pack_uri=uri_a, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_b),
        DeprecationAdvisory(pack_uri=uri_b, state=PackLifecycleState.DEPRECATED, replacement_uri=uri_c),
    ]
    result = evaluate_pack_advisories(uri_a, advisories, now=FIXED_NOW)

    assert result.allowed is True
    assert result.severity == AdvisorySeverity.WARNING
    assert result.cycle_detected is False
    assert result.cycle_path == ()
    assert result.replacement_uri == uri_b
    assert result.resolved_replacement_uri == uri_c
    assert result.replacement_chain == (uri_a, uri_b, uri_c)


# ---------------------------------------------------------------------------
# 8. Multi-org namespaces and versioned URIs
# ---------------------------------------------------------------------------


def test_multi_org_isolation_and_versioned_uri_matching() -> None:
    acme_uri = "depot://acme/core/legacy-pack"
    beta_uri = "depot://beta/core/legacy-pack"
    advisories = [
        DeprecationAdvisory(
            pack_uri=acme_uri,
            state=PackLifecycleState.YANKED,
            reason="Acme pack yanked",
            org="acme",
        ),
        DeprecationAdvisory(
            pack_uri=beta_uri,
            state=PackLifecycleState.DEPRECATED,
            replacement_uri="depot://beta/core/new-pack",
            reason="Beta pack deprecated",
            org="beta",
        ),
    ]

    acme_res = evaluate_pack_advisories(f"{acme_uri}@>=1.0.0", advisories, now=FIXED_NOW)
    beta_res = evaluate_pack_advisories(f"{beta_uri}@>=1.0.0", advisories, now=FIXED_NOW)

    assert acme_res.state == PackLifecycleState.YANKED
    assert acme_res.allowed is False
    assert acme_res.severity == AdvisorySeverity.ERROR

    assert beta_res.state == PackLifecycleState.DEPRECATED
    assert beta_res.allowed is True
    assert beta_res.severity == AdvisorySeverity.WARNING
    assert beta_res.resolved_replacement_uri == "depot://beta/core/new-pack"


# ---------------------------------------------------------------------------
# 9. FederatedNamespaceResolver integration
# ---------------------------------------------------------------------------


def test_resolver_backwards_compatibility_no_advisories() -> None:
    resolver = FederatedNamespaceResolver(packs=_sample_packs())
    resolved = resolver.resolve("depot://acme/core/active-pack@>=1.0.0")

    assert resolved.org == "acme"
    assert resolved.pack == "active-pack"
    assert resolved.advisory is None


def test_resolver_attaches_advisory_for_deprecated_and_presunset_packs() -> None:
    future_sunset = datetime.now(UTC) + timedelta(days=365)
    advisories = [
        DeprecationAdvisory(
            pack_uri="depot://acme/core/legacy-pack",
            state=PackLifecycleState.DEPRECATED,
            replacement_uri="depot://acme/core/new-pack",
            reason="Use new-pack",
        ),
        DeprecationAdvisory(
            pack_uri="depot://acme/core/presunset-pack",
            state=PackLifecycleState.SUNSET,
            sunset_at=future_sunset,
            reason="Retiring next year",
        ),
    ]
    resolver = FederatedNamespaceResolver(packs=_sample_packs(), advisories=advisories, enforce_advisories=True)

    dep_resolved = resolver.resolve("depot://acme/core/legacy-pack@>=1.0.0")
    assert dep_resolved.advisory is not None
    assert dep_resolved.advisory.allowed is True
    assert dep_resolved.advisory.state == PackLifecycleState.DEPRECATED
    assert dep_resolved.advisory.resolved_replacement_uri == "depot://acme/core/new-pack"

    pre_resolved = resolver.resolve("depot://acme/core/presunset-pack@>=1.0.0")
    assert pre_resolved.advisory is not None
    assert pre_resolved.advisory.allowed is True
    assert pre_resolved.advisory.state == PackLifecycleState.SUNSET
    assert pre_resolved.advisory.is_past_sunset is False


def test_resolver_blocks_yanked_past_sunset_and_cyclic_packs() -> None:
    past_sunset = datetime.now(UTC) - timedelta(days=1)
    advisories = [
        DeprecationAdvisory(
            pack_uri="depot://acme/core/yanked-pack",
            state=PackLifecycleState.YANKED,
            reason="Yanked for CVE",
        ),
        DeprecationAdvisory(
            pack_uri="depot://acme/core/pastsunset-pack",
            state=PackLifecycleState.SUNSET,
            sunset_at=past_sunset,
            reason="Past sunset",
        ),
        DeprecationAdvisory(
            pack_uri="depot://acme/core/cyclic-a",
            state=PackLifecycleState.DEPRECATED,
            replacement_uri="depot://acme/core/cyclic-b",
        ),
        DeprecationAdvisory(
            pack_uri="depot://acme/core/cyclic-b",
            state=PackLifecycleState.DEPRECATED,
            replacement_uri="depot://acme/core/cyclic-a",
        ),
    ]
    resolver = FederatedNamespaceResolver(packs=_sample_packs(), advisories=advisories, enforce_advisories=True)

    for blocked_uri in (
        "depot://acme/core/yanked-pack@>=1.0.0",
        "depot://acme/core/pastsunset-pack@>=1.0.0",
        "depot://acme/core/cyclic-a@>=1.0.0",
    ):
        with pytest.raises(PackAdvisoryBlockedError) as exc_info:
            resolver.resolve(blocked_uri)
        assert isinstance(exc_info.value, FederatedNamespaceError)
        assert exc_info.value.evaluation.allowed is False
        assert exc_info.value.evaluation.severity == AdvisorySeverity.ERROR


def test_resolver_enforce_advisories_false_returns_resolved_pack_without_raising() -> None:
    advisories = [
        DeprecationAdvisory(
            pack_uri="depot://acme/core/yanked-pack",
            state=PackLifecycleState.YANKED,
            reason="Yanked for audit",
        ),
    ]
    resolver = FederatedNamespaceResolver(packs=_sample_packs(), advisories=advisories, enforce_advisories=False)
    resolved = resolver.resolve("depot://acme/core/yanked-pack@>=1.0.0")

    assert resolved.pack == "yanked-pack"
    assert resolved.advisory is not None
    assert resolved.advisory.allowed is False
    assert resolved.advisory.state == PackLifecycleState.YANKED
    assert resolved.advisory.severity == AdvisorySeverity.ERROR
