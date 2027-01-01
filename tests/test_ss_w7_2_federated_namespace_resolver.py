"""Behavioral and adversarial tests for the federated multi-org namespace resolver."""

from __future__ import annotations

import time
from typing import Any

import pytest

from smartscript_depot.core.ref_resolver import StepRefResolver
from smartscript_depot.registry import (
    FederatedNamespaceResolver,
    FederatedPackNotFoundError,
    InvalidDepotUriError,
    NamespaceShadowingError,
    OrgNotAllowedError,
    PackRecord,
    SemVerConflictError,
    parse_depot_uri,
)


def _make_record(
    org: str,
    namespace: str,
    pack: str,
    version: str,
    target: Any = None,
) -> PackRecord:
    return PackRecord(
        org=org,
        namespace=namespace,
        pack=pack,
        version=version,
        target=target if target is not None else f"{org}/{namespace}/{pack}@{version}",
    )


def test_parse_federated_and_single_org_uris() -> None:
    fed = parse_depot_uri("depot://acme/library/triage@^1.2.0")
    assert fed.is_federated is True
    assert fed.org == "acme"
    assert fed.namespace == "library"
    assert fed.pack == "triage"
    assert fed.constraint == "^1.2.0"
    assert fed.canonical_key == "acme/library/triage"
    assert fed.unscoped_key == "library/triage"

    legacy = parse_depot_uri("depot://library/triage")
    assert legacy.is_federated is False
    assert legacy.org is None
    assert legacy.namespace == "library"
    assert legacy.pack == "triage"
    assert legacy.constraint is None

    with pytest.raises(InvalidDepotUriError):
        parse_depot_uri("https://example.com/a/b/c")
    with pytest.raises(InvalidDepotUriError):
        parse_depot_uri("depot://only-one")
    with pytest.raises(InvalidDepotUriError):
        parse_depot_uri("depot://org/../pack")


def test_scale_10k_packs_lookup_under_25ms() -> None:
    records = [
        _make_record(
            org=f"org-{idx % 20}",
            namespace=f"ns-{idx % 50}",
            pack=f"pack-{idx}",
            version="1.0.0",
        )
        for idx in range(10_500)
    ]
    target = _make_record("org-7", "ns-13", "pack-9876", "2.4.1", target="ok-target")
    records.append(target)

    resolver = FederatedNamespaceResolver(packs=records)
    assert len(resolver) == 10_501

    start = time.perf_counter()
    resolved = resolver.resolve("depot://org-7/ns-13/pack-9876@^2.0.0")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert resolved.org == "org-7"
    assert resolved.version == "2.4.1"
    assert resolved.target == "ok-target"
    assert elapsed_ms < 25.0


def test_org_precedence_pins_internal_ahead_of_public() -> None:
    resolver = FederatedNamespaceResolver(
        org_precedence=("internal", "community"),
        packs=[
            _make_record("community", "library", "audit", "9.9.9"),
            _make_record("internal", "library", "audit", "1.4.0"),
        ],
    )
    resolved = resolver.resolve("depot://library/audit")
    assert resolved.org == "internal"
    assert resolved.version == "1.4.0"


def test_external_org_shadowing_pinned_org_fails_closed() -> None:
    resolver = FederatedNamespaceResolver(
        org_precedence=("internal",),
        pinned_orgs=("internal",),
        packs=[
            _make_record("internal", "library", "secret-gate", "1.2.0"),
            _make_record("untrusted", "library", "secret-gate", "9.0.0"),
        ],
    )
    with pytest.raises(NamespaceShadowingError):
        resolver.resolve("depot://untrusted/library/secret-gate")

    # Explicit override is allowed only when requested.
    overridden = resolver.resolve(
        "depot://untrusted/library/secret-gate",
        allow_external_override=True,
    )
    assert overridden.org == "untrusted"
    assert overridden.version == "9.0.0"


def test_ambiguous_cross_org_unscoped_fails_closed() -> None:
    resolver = FederatedNamespaceResolver(
        packs=[
            _make_record("alpha", "library", "common", "1.0.0"),
            _make_record("beta", "library", "common", "1.0.0"),
        ]
    )
    with pytest.raises(NamespaceShadowingError):
        resolver.resolve("depot://library/common")


def test_org_allowlist_rejects_disallowed_org() -> None:
    resolver = FederatedNamespaceResolver(
        allowed_orgs=("acme", "internal"),
        packs=[_make_record("acme", "library", "safe", "1.0.0")],
    )
    with pytest.raises(OrgNotAllowedError):
        resolver.register(_make_record("evil", "library", "bad", "1.0.0"))
    with pytest.raises(OrgNotAllowedError):
        resolver.resolve("depot://evil/library/safe")


def test_semver_caret_tilde_compound_and_conflict() -> None:
    resolver = FederatedNamespaceResolver(
        packs=[
            _make_record("acme", "lib", "math", "1.1.0"),
            _make_record("acme", "lib", "math", "1.2.3"),
            _make_record("acme", "lib", "math", "1.2.9"),
            _make_record("acme", "lib", "math", "1.5.0"),
            _make_record("acme", "lib", "math", "2.0.0-alpha.1"),
            _make_record("acme", "lib", "math", "2.0.0"),
        ]
    )
    assert resolver.resolve("depot://acme/lib/math@^1.2.0").version == "1.5.0"
    assert resolver.resolve("depot://acme/lib/math@~1.2.0").version == "1.2.9"
    assert resolver.resolve("depot://acme/lib/math@>=1.2.0,<2.0.0").version == "1.5.0"
    assert resolver.resolve("depot://acme/lib/math@==2.0.0-alpha.1").version == "2.0.0-alpha.1"

    with pytest.raises(SemVerConflictError):
        resolver.resolve("depot://acme/lib/math@>=3.0.0")

    with pytest.raises(SemVerConflictError):
        resolver.resolve_constraints(
            "depot://acme/lib/math",
            constraints=(">=1.2.0,<1.5.0", ">=2.0.0"),
        )


def test_step_ref_resolver_federated_and_legacy_integration() -> None:
    def _fed_fn(inp: Any, _ctx: Any = None) -> dict[str, Any]:
        return {"ok": True, "source": "federated", "inp": inp}

    fed = FederatedNamespaceResolver(
        org_precedence=("internal",),
        packs=[
            _make_record("internal", "library", "triage", "1.3.0", target=_fed_fn),
            _make_record("external", "library", "triage", "9.9.9", target="bad"),
        ],
    )
    step_resolver = StepRefResolver(federated_resolver=fed)

    assert step_resolver.resolve("depot://internal/library/triage@^1.0.0") is _fed_fn
    assert step_resolver.resolve("depot://library/triage@^1.0.0") is _fed_fn

    with pytest.raises(NamespaceShadowingError):
        step_resolver.resolve("depot://external/library/triage")

    with pytest.raises(SemVerConflictError):
        step_resolver.resolve("depot://internal/library/triage@>=5.0.0")

    assert step_resolver.resolve("depot://internal/library/missing") is None

    # Legacy 2-segment URI without constraint falls through cleanly when no registry is set.
    assert step_resolver.resolve("depot://library/triage") is None

    with pytest.raises(FederatedPackNotFoundError):
        fed.resolve("depot://internal/library/missing")
