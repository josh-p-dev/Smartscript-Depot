"""Behavioral and adversarial verification for `depot://library/selective-context-router` (#133)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.selective_context_router import (
    DEFAULT_CHAR_BUDGET,
    ContextItem,
    SelectiveContextRequest,
    SelectiveContextRouterSmartScript,
    route_selective_context,
)
from smartscript_depot.verification import verify_manifest_static

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "selective-context-router.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "selective-context-router.smartscript.consent.json"
)


def _build_ten_mixed_items() -> tuple[ContextItem, ...]:
    """Ten mixed role cards and living issue memory items across domains."""
    return (
        ContextItem(
            item_id="role-builder-router",
            kind="role_card",
            title="Router Builder",
            content="Keep routing pure stdlib, deterministic, and strictly bounded under budget.",
            role_ids=("builder",),
            task_families=("context_routing",),
            owned_globs=("src/smartscript_depot/library/selective_context_router.py",),
            priority=5,
        ),
        ContextItem(
            item_id="issue-133-budget",
            kind="issue_memory",
            title="Budget Ceiling",
            content=(
                "Enforce default 600 char budget with honest offline reporting "
                "and boundary-safe compaction across sections and JSON payloads."
            ),
            role_ids=("builder", "verifier"),
            task_families=("context_routing",),
            owned_globs=("src/smartscript_depot/library/*.py",),
            priority=4,
        ),
        ContextItem(
            item_id="issue-133-tests",
            kind="issue_memory",
            title="Verification Scope",
            content="Test PackRegistry resolution, consent sha256 parity, and tight budgets.",
            role_ids=("builder",),
            task_families=("context_routing", "verification"),
            owned_globs=("tests/test_selective_context_router.py",),
            priority=3,
        ),
        ContextItem(
            item_id="role-billing-ops",
            kind="role_card",
            title="Billing Specialist",
            content="Own invoice ledger rounding and idempotency checks across billing services.",
            role_ids=("billing",),
            task_families=("payments",),
            owned_globs=("src/billing/**",),
            priority=10,
        ),
        ContextItem(
            item_id="issue-201-invoice",
            kind="issue_memory",
            title="Invoice Rounding",
            content="Integer-cents arithmetic required for split tax line items in billing.",
            role_ids=("billing",),
            task_families=("payments",),
            owned_globs=("src/billing/invoice.py",),
            priority=9,
        ),
        ContextItem(
            item_id="role-ui-theme",
            kind="role_card",
            title="UI Theme Specialist",
            content="Maintain CSS color tokens, spacing scales, and keyboard focus rings.",
            role_ids=("designer",),
            task_families=("ui_styling",),
            owned_globs=("web/styles/**",),
            priority=8,
        ),
        ContextItem(
            item_id="issue-202-darkmode",
            kind="issue_memory",
            title="Dark Mode Contrast",
            content="Raise secondary button text contrast ratio above WCAG AA thresholds.",
            role_ids=("designer",),
            task_families=("ui_styling",),
            owned_globs=("web/styles/theme.css",),
            priority=7,
        ),
        ContextItem(
            item_id="role-db-migrator",
            kind="role_card",
            title="DB Migrator",
            content="Validate reversible SQL migrations and index build safety on staging.",
            role_ids=("dba",),
            task_families=("database_migration",),
            owned_globs=("db/migrations/**",),
            priority=6,
        ),
        ContextItem(
            item_id="issue-203-wildcard-noise",
            kind="issue_memory",
            title="Generic Noise",
            content="Unscoped reminder that should not displace direct role/task matches.",
            role_ids=("*",),
            task_families=("*",),
            owned_globs=("docs/misc/**",),
            priority=100,
        ),
        ContextItem(
            item_id="issue-204-extra-context",
            kind="issue_memory",
            title="Extended Routing Notes",
            content=(
                "Additional historical context explaining why compaction must never "
                "split words midway through a token or emit malformed JSON objects "
                "when callers supply aggressive character limits during orchestration."
            ),
            role_ids=("builder",),
            task_families=("context_routing",),
            owned_globs=("src/smartscript_depot/library/selective_context_router.py",),
            priority=2,
        ),
    )


def _walk_expr_ops(node: dict[str, Any]) -> list[str]:
    ops: list[str] = []
    op = node.get("op")
    if isinstance(op, str):
        ops.append(op.lower())
    for step in node.get("steps", ()) or ():
        if isinstance(step, dict):
            ops.extend(_walk_expr_ops(step))
    for branch in node.get("branches", ()) or ():
        if isinstance(branch, dict):
            ops.extend(_walk_expr_ops(branch))
    body = node.get("body")
    if isinstance(body, dict):
        ops.extend(_walk_expr_ops(body))
    return ops


def test_registry_resolution_static_verify_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    resolved_path = registry.resolve_uri("depot://library/selective-context-router")
    manifest = registry.load_manifest("depot://library/selective-context-router")
    raw = json.loads(resolved_path.read_text(encoding="utf-8"))
    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))

    assert resolved_path.resolve() == PACK_PATH.resolve()
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw["uri"] == "depot://library/selective-context-router"
    assert raw["effect_row"] == ["read_only"]

    ops = _walk_expr_ops(raw["expr"])
    assert "pipe" in ops
    assert "fence" in ops
    assert "fanout" in ops
    assert "store" in ops

    static_result = verify_manifest_static(raw)
    assert static_result.ok, f"verify_manifest_static failed: {static_result}"

    expected_sha = sha256_canonical(raw)
    assert consent["pack_sha256"] == expected_sha
    assert consent["source_repo_name"] == "josh-p-dev/Smartscript-Depot"
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_offline_run_filters_ten_mixed_items_within_default_600_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        msg = "Outbound network access must never occur in offline S0 mode"
        raise AssertionError(msg)

    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    items = _build_ten_mixed_items()
    result = route_selective_context(
        role_id="builder",
        task_family="context_routing",
        touched_globs=("src/smartscript_depot/library/selective_context_router.py",),
        items=items,
    )

    assert result.gear_used == "s0_deterministic"
    assert result.provenance == "s0_deterministic"
    assert result.s1_status == "skipped_no_key"
    assert result.s2_status == "skipped_no_key"
    assert result.char_budget == DEFAULT_CHAR_BUDGET
    assert result.char_count == len(result.routed_text)
    assert result.char_count <= DEFAULT_CHAR_BUDGET
    assert "role-builder-router" in result.included_item_ids
    assert "issue-133-budget" in result.included_item_ids
    assert "role-billing-ops" not in result.included_item_ids
    assert "issue-201-invoice" not in result.included_item_ids
    assert "issue-203-wildcard-noise" not in result.included_item_ids
    assert len(result.routed_text) <= DEFAULT_CHAR_BUDGET


def test_section_boundary_compaction_never_cuts_mid_word() -> None:
    long_sentence = (
        "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu "
        "nu xi omicron pi rho sigma tau upsilon phi chi psi omega"
    )
    source_words = set(long_sentence.split())
    item = ContextItem(
        item_id="i1",
        kind="issue_memory",
        title="Seq",
        content=long_sentence,
        role_ids=("builder",),
        task_families=("context_routing",),
        owned_globs=("src/a.py",),
    )

    for budget in (35, 45, 55, 65, 80, 100):
        res = route_selective_context(
            role_id="builder",
            task_family="context_routing",
            items=(item,),
            char_budget=budget,
            output_format="sections",
        )
        assert len(res.routed_text) <= budget
        assert res.char_count == len(res.routed_text)
        if res.routed_text:
            body = res.routed_text.split(": ", 1)[1].rstrip(".")
            for token in body.split():
                assert token in source_words, (
                    f"Mid-word cut detected at budget={budget}: token={token!r} in {res.routed_text!r}"
                )


def test_json_mode_compaction_always_valid_json_and_word_safe() -> None:
    long_sentence = (
        "deterministic routing enforces strict boundaries without breaking tokens "
        "or emitting malformed serialized JSON payloads under pressure"
    )
    source_words = set(long_sentence.split())
    items = (
        *_build_ten_mixed_items(),
        ContextItem(
            item_id="long-extra",
            kind="issue_memory",
            title="Long Note",
            content=long_sentence,
            role_ids=("builder",),
            task_families=("context_routing",),
            owned_globs=("src/smartscript_depot/library/selective_context_router.py",),
            priority=1,
        ),
    )

    for budget in (20, 45, 90, 160, 260, 400, 600):
        res = route_selective_context(
            role_id="builder",
            task_family="context_routing",
            touched_globs=("src/smartscript_depot/library/selective_context_router.py",),
            items=items,
            char_budget=budget,
            output_format="json",
        )
        assert len(res.routed_text) <= budget
        parsed = json.loads(res.routed_text)
        assert isinstance(parsed, dict)
        assert "items" in parsed
        for entry in parsed["items"]:
            if entry["id"] == "long-extra" and entry["content"]:
                for token in entry["content"].rstrip(".").split():
                    assert token in source_words


def test_optional_s1_and_s2_hooks_and_error_fallback() -> None:
    items = _build_ten_mixed_items()
    script = SelectiveContextRouterSmartScript()
    req = SelectiveContextRequest(
        role_id="builder",
        task_family="context_routing",
        touched_globs=("src/smartscript_depot/library/selective_context_router.py",),
        items=items,
        char_budget=600,
    )

    reranked = script.run(
        req,
        s1_ranker=lambda _p: ["issue-133-tests", "issue-133-budget", "role-builder-router"],
        s2_compactor=lambda _p: "[role:role-builder-router] Compacted cleanly.",
    )
    assert reranked.s1_status == "evaluated"
    assert reranked.s2_status == "completed"
    assert reranked.gear_used == "s2_fast"
    assert reranked.provenance == "s2_fast"
    assert reranked.included_item_ids[0] == "issue-133-tests"
    assert reranked.routed_text == "[role:role-builder-router] Compacted cleanly."

    # Invalid S1/S2 callables fall back honestly to S0 output.
    def _boom(_p: dict[str, Any]) -> Any:
        msg = "simulated outage"
        raise RuntimeError(msg)

    degraded = script.run(req, s1_ranker=_boom, s2_compactor=_boom)
    assert degraded.s1_status == "error"
    assert degraded.s2_status == "error"
    assert degraded.gear_used == "s0_deterministic"
    assert degraded.char_count <= 600
