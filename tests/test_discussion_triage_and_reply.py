"""Behavioral and adversarial verification for depot://library/discussion-triage-and-reply."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.discussion_triage_and_reply import (
    DEFAULT_MARKER_PREFIX,
    PACK_URI,
    DiscussionTriageAndReplySmartScript,
    build_idempotency_marker,
    compute_content_sha256,
    triage_and_plan_discussion_reply,
)
from smartscript_depot.verification import verify_manifest_static

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "discussion-triage-and-reply.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "discussion-triage-and-reply.smartscript.consent.json"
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


def test_post_new_then_skip_duplicate_then_update_in_place() -> None:
    prose_v1 = "Tracked in Epic #122 and ready for implementation."
    res_new = triage_and_plan_discussion_reply(
        discussion_number=42,
        discussion_title="Add idempotent discussion triage",
        discussion_body="Please automate discussion triage safely.",
        kind="triage",
        reply_prose=prose_v1,
        tracking_ref="Epic #122",
    )

    assert res_new.blocked is False
    assert res_new.action == "post_new"
    assert res_new.target_comment_id is None
    assert res_new.triage_decision == "act"
    assert res_new.idempotency_key == "42:triage"
    assert res_new.origin_discussion == "Origin-Discussion: #42"
    assert res_new.gear_used == "s0_deterministic"
    assert res_new.provenance == "s0_deterministic"
    assert res_new.s1_status == "skipped_no_key"
    assert res_new.s2_status == "skipped_no_key"
    assert res_new.reply_body is not None
    assert "Origin-Discussion: #42" in res_new.reply_body
    assert f"<!-- {DEFAULT_MARKER_PREFIX}:v1 key=42:triage content_sha256=" in res_new.marker

    existing = [{"comment_id": "DC_kwDO_101", "body": res_new.reply_body}]

    # Identical key + content_sha256 -> skip_duplicate
    res_dup = triage_and_plan_discussion_reply(
        discussion_number=42,
        discussion_title="Add idempotent discussion triage",
        discussion_body="Please automate discussion triage safely.",
        kind="triage",
        reply_prose=prose_v1,
        existing_comments=existing,
    )
    assert res_dup.blocked is False
    assert res_dup.action == "skip_duplicate"
    assert res_dup.target_comment_id == "DC_kwDO_101"
    assert res_dup.content_sha256 == res_new.content_sha256

    # Same key + changed content_sha256 -> update_in_place targeting existing comment_id
    res_upd = triage_and_plan_discussion_reply(
        discussion_number=42,
        discussion_title="Add idempotent discussion triage",
        discussion_body="Please automate discussion triage safely.",
        kind="triage",
        reply_prose="Updated: shipped in PR #125 and verified green.",
        existing_comments=existing,
    )
    assert res_upd.blocked is False
    assert res_upd.action == "update_in_place"
    assert res_upd.target_comment_id == "DC_kwDO_101"
    assert res_upd.content_sha256 != res_new.content_sha256


def test_recognizes_custom_auto_comment_marker_prefix() -> None:
    prose = "Already tracked in Issue #124."
    sha = compute_content_sha256(prose)
    custom_marker = build_idempotency_marker(
        discussion_number=77,
        kind="closeout",
        content_sha256=sha,
        marker_prefix="custom-bot-auto-comment",
    )
    existing = [{"id": "DC_kwDO_777", "body": f"{custom_marker}\n{prose}\n"}]

    result = triage_and_plan_discussion_reply(
        discussion_number=77,
        discussion_title="Closeout check",
        discussion_body="Checking custom marker compatibility.",
        kind="closeout",
        reply_prose=prose,
        existing_comments=existing,
    )
    assert result.blocked is False
    assert result.action == "skip_duplicate"
    assert result.target_comment_id == "DC_kwDO_777"


@pytest.mark.parametrize(
    ("label", "payload", "expected_rule", "denylist"),
    [
        (
            "synthetic_secret",
            "api_key=" + "superSecretTokenValue12345",
            "AIR-1",
            (),
        ),
        (
            "windows_local_path",
            "C:\\" + "Users\\" + "dev_example\\project\\notes.txt",
            "AIR-2",
            (),
        ),
        (
            "file_uri",
            "See " + "file" + ":///tmp/private/report.md",
            "AIR-2",
            (),
        ),
        (
            "url_encoded_local_path",
            "Encoded: %2f" + "users%2fdev_example%2fsecret.txt",
            "AIR-2",
            (),
        ),
        (
            "rfc1918_url",
            "Internal dashboard at http://" + "192.168.1.42:8080/admin",
            "AIR-3",
            (),
        ),
        (
            "loopback_url",
            "Dev server http://" + "local" + "host:3000/debug",
            "AIR-3",
            (),
        ),
        (
            "private_repo_denylist",
            "Cross-ref org/internal-secret-core for details.",
            "AIR-6",
            ("org/internal-secret-core",),
        ),
    ],
)
def test_airlock_fails_closed_with_zero_echo(
    label: str,
    payload: str,
    expected_rule: str,
    denylist: tuple[str, ...],
) -> None:
    result = triage_and_plan_discussion_reply(
        discussion_number=88,
        discussion_title=f"Adversarial case {label}",
        discussion_body=payload,
        private_repo_denylist=denylist,
    )

    assert result.blocked is True
    assert result.action == "blocked"
    assert result.reply_body is None
    assert any(finding.rule_id == expected_rule for finding in result.airlock_findings)
    serialized = json.dumps(result.to_dict())
    assert payload not in serialized


def test_s1_s2_escalation_and_s2_airlock_rescan() -> None:
    def s1_ok(payload: dict[str, Any]) -> dict[str, Any]:
        assert payload["discussion_number"] == 99
        return {"triage_decision": "split", "confidence": 0.65, "escalate_s2": True}

    def s2_clean(_payload: dict[str, Any]) -> dict[str, Any]:
        return {"reply_prose": "We are splitting this into two focused sub-issues."}

    script_ok = DiscussionTriageAndReplySmartScript(
        s1_classifier=s1_ok,
        s2_drafter=s2_clean,
    )
    res_ok = script_ok.triage_and_plan_reply(
        discussion_number=99,
        discussion_title="Split request",
        discussion_body="Two independent ideas in one thread.",
    )
    assert res_ok.blocked is False
    assert res_ok.triage_decision == "split"
    assert res_ok.gear_used == "s2_fast"
    assert res_ok.s1_status == "ok"
    assert res_ok.s2_status == "ok"
    assert res_ok.reply_body is not None
    assert "Origin-Discussion: #99" in res_ok.reply_body

    # S2 output containing a denylisted private repo must still fail closed.
    def s2_leaky(_payload: dict[str, Any]) -> dict[str, Any]:
        return {"reply_prose": "Tracked in acme/private-vault-repo."}

    script_leaky = DiscussionTriageAndReplySmartScript(
        s1_classifier=s1_ok,
        s2_drafter=s2_leaky,
    )
    res_blocked = script_leaky.triage_and_plan_reply(
        discussion_number=99,
        discussion_title="Split request",
        discussion_body="Clean discussion body.",
        private_repo_denylist=("acme/private-vault-repo",),
    )
    assert res_blocked.blocked is True
    assert res_blocked.action == "blocked"
    assert res_blocked.reply_body is None
    assert any(f.rule_id == "AIR-6" for f in res_blocked.airlock_findings)
    assert "acme/private-vault-repo" not in json.dumps(res_blocked.to_dict())


def test_pack_registry_static_verify_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    resolved = registry.resolve_uri(PACK_URI)
    assert resolved.resolve() == PACK_PATH.resolve()

    manifest = registry.load_manifest(PACK_URI)
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"

    report = verify_manifest_static(manifest)
    assert report.ok is True, f"Static verification failed: {report}"

    raw = json.loads(PACK_PATH.read_text(encoding="utf-8"))
    assert raw["uri"] == PACK_URI
    assert raw["effect_row"] == ["read_only"]
    ops = _walk_expr_ops(raw["expr"])
    assert "pipe" in ops
    assert "fence" in ops
    assert "fanout" in ops
    assert "store" in ops

    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))
    assert consent["pack_sha256"] == sha256_canonical(raw)
    assert "fractalpus" not in PACK_PATH.read_text(encoding="utf-8").lower()
    assert "fractalpus" not in (
        REPO_ROOT / "src" / "smartscript_depot" / "library" / "discussion_triage_and_reply.py"
    ).read_text(encoding="utf-8").lower()
