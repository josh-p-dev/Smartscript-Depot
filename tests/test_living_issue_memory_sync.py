"""Behavioral and adversarial verification for depot://library/living-issue-memory-sync."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.library.living_issue_memory_sync import (
    DECISION_LOG_HEADING,
    PACK_URI,
    LivingIssueMemorySyncSmartScript,
    sync_living_issue_memory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-memory-sync.smartscript.json"
)
CONSENT_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "library"
    / "living-issue-memory-sync.smartscript.consent.json"
)

_SAMPLE_ISSUE = """\
# Living Epic #112

## Goal
Keep project decisions append-only and auditable.

## Code Example
```markdown
## Heading Inside Fence Should Not Split
```

## Living Decision & Progress Log
- **Decision:** Keep runtime zero-dependency. (PR: https://github.com/example/repo/pull/101; SHA: `abcdef123456`) [entry:deadbeef0001]

## Open Questions
- Confirm release checklist order.
"""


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


def test_append_updates_only_decision_log_and_preserves_prior_sections() -> None:
    notes = (
        "PR: https://github.com/example/repo/pull/115\n"
        "commit: 1234567890abcdef1234567890abcdef12345678\n"
        "+++ b/src/smartscript_depot/library/living_issue_memory_sync.py\n"
        "Decision: Enforce fail-closed AIR-1..5 checks before emitting any patch.\n"
        "Invariant: Never echo secret text in airlock receipts.\n"
        "Lesson: Respect fenced code blocks when splitting H2 sections.\n"
        "Supersedes: entry:deadbeef0001\n"
    )

    result = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=notes,
    )

    assert result.blocked is False
    assert result.changed is True
    assert result.before_sha256 != result.after_sha256
    assert result.updated_markdown is not None
    assert result.gear_used == "s0_deterministic"
    assert result.provenance == "s0_deterministic"
    assert result.s1_status == "skipped_no_key"
    assert result.s2_status == "skipped_no_key"
    assert len(result.added_entries) == 3

    updated = result.updated_markdown
    # Unrelated sections and fenced code block are preserved verbatim.
    assert "## Goal\nKeep project decisions append-only and auditable.\n" in updated
    assert "## Heading Inside Fence Should Not Split" in updated
    assert "## Open Questions\n- Confirm release checklist order.\n" in updated
    # Prior decision-log entry is preserved verbatim.
    assert "[entry:deadbeef0001]" in updated
    # New entries appear inside Living Decision & Progress Log and carry Supersedes link.
    log_start = updated.index(DECISION_LOG_HEADING)
    open_q_start = updated.index("## Open Questions")
    log_section = updated[log_start:open_q_start]
    assert "Enforce fail-closed AIR-1..5 checks" in log_section
    assert "Supersedes: entry:deadbeef0001" in log_section


def test_rerun_with_same_input_is_strictly_idempotent() -> None:
    notes = (
        "Decision: Use canonical SHA-256 for consent sidecars.\n"
        "Invariant: Stay pure Python stdlib.\n"
    )
    pr_url = "https://github.com/example/repo/pull/200"
    pr_sha = "fedcba9876543210fedcba9876543210fedcba98"
    changed_files = ["src/smartscript_depot/library/living_issue_memory_sync.py"]

    first = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=notes,
        pr_url=pr_url,
        pr_sha=pr_sha,
        changed_files=changed_files,
    )
    assert first.changed is True
    assert first.updated_markdown is not None

    second = sync_living_issue_memory(
        issue_markdown=first.updated_markdown,
        notes_text=notes,
        pr_url=pr_url,
        pr_sha=pr_sha,
        changed_files=changed_files,
    )
    assert second.blocked is False
    assert second.changed is False
    assert second.before_sha256 == second.after_sha256
    assert second.updated_markdown == first.updated_markdown
    assert second.added_entries == ()
    assert second.skipped_duplicates == 2


def test_tainted_secret_and_local_path_fail_closed_without_echo() -> None:
    synthetic_secret = "SYNTH" + "_FAKE_TOKEN_" + "9876543210"
    secret_note = "api" + "_key" + "=" + synthetic_secret

    res_secret = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=f"Decision: {secret_note}\n",
    )
    assert res_secret.blocked is True
    assert res_secret.changed is False
    assert res_secret.updated_markdown is None
    assert res_secret.before_sha256 == res_secret.after_sha256
    assert any(finding.rule_id == "AIR-1" for finding in res_secret.airlock_findings)
    assert synthetic_secret not in json.dumps(res_secret.to_dict())

    synthetic_path = "file://" + "/" + "Users" + "/demo/private.txt"
    res_path = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=f"Lesson: saw {synthetic_path}\n",
    )
    assert res_path.blocked is True
    assert res_path.updated_markdown is None
    assert any(finding.rule_id == "AIR-2" for finding in res_path.airlock_findings)
    assert synthetic_path not in json.dumps(res_path.to_dict())

    encoded_path = "%5C" + "Users" + "%5C" + "demo"
    res_encoded = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=f"Lesson: encoded {encoded_path}\n",
    )
    assert res_encoded.blocked is True
    assert any(finding.rule_id == "AIR-2" for finding in res_encoded.airlock_findings)

    loopback_url = "http://" + "127.0.0.1" + ":8080/internal"
    res_net = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=f"Lesson: hit {loopback_url}\n",
    )
    assert res_net.blocked is True
    assert any(finding.rule_id == "AIR-3" for finding in res_net.airlock_findings)

    ops_dump = ".ops" + "/" + "prompts" + "/dump.md"
    res_ops = sync_living_issue_memory(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text=f"Lesson: pasted from {ops_dump}\n",
    )
    assert res_ops.blocked is True
    assert any(finding.rule_id == "AIR-4" for finding in res_ops.airlock_findings)


def test_registry_resolution_and_consent_sha256_parity() -> None:
    registry = PackRegistry()
    resolved_path = registry.resolve_uri(PACK_URI)
    manifest = registry.load_manifest(PACK_URI)
    raw_pack = json.loads(resolved_path.read_text(encoding="utf-8"))
    consent = json.loads(CONSENT_PATH.read_text(encoding="utf-8"))

    assert resolved_path.resolve() == PACK_PATH.resolve()
    assert manifest.schema_version == "smartscript.v2.1"
    assert manifest.extends == "depot://bases/3gear-core"
    assert raw_pack["uri"] == PACK_URI
    assert raw_pack["effect_row"] == ["read_only"]

    ops = _walk_expr_ops(raw_pack["expr"])
    assert "pipe" in ops
    assert "fence" in ops
    assert "fanout" in ops
    assert "store" in ops

    expected_sha = sha256_canonical(raw_pack)
    assert consent["pack_sha256"] == expected_sha
    assert consent["source_repo_name"] == "josh-p-dev/Smartscript-Depot"
    assert consent["target_repo"] == "josh-p-dev/Smartscript-Depot"


def test_s1_s2_escalation_reports_contradictions_and_synthesized_entry() -> None:
    def fake_s1(payload: dict[str, Any]) -> dict[str, Any]:
        first_id = payload["entries"][0]["entry_id"]
        return {
            "durable_entry_ids": [first_id],
            "confidence": 0.62,
            "escalate_s2": True,
            "contradictions": [
                {
                    "new_entry_id": first_id,
                    "prior_line": payload["prior_entries"][0],
                    "reason": "changes_dependency_policy",
                }
            ],
        }

    def fake_s2(payload: dict[str, Any]) -> dict[str, Any]:
        entry = payload["entries"][0]
        return {
            "entries": [
                {
                    "kind": "Decision",
                    "text": entry["text"],
                    "pr_ref": entry["pr_ref"],
                    "sha": entry["sha"],
                    "files": entry["files"],
                    "supersedes": ["entry:deadbeef0001"],
                }
            ]
        }

    script = LivingIssueMemorySyncSmartScript(
        s1_classifier=fake_s1,
        s2_synthesizer=fake_s2,
    )
    result = script.sync(
        issue_markdown=_SAMPLE_ISSUE,
        notes_text="Decision: Document optional external plugin adapter.\n",
        pr_url="https://github.com/example/repo/pull/301",
    )

    assert result.blocked is False
    assert result.changed is True
    assert result.gear_used == "s2_fast"
    assert result.provenance == "s2_fast"
    assert result.s1_status == "ok"
    assert result.s2_status == "ok"
    assert len(result.contradictions) == 1
    assert result.added_entries[0].supersedes == ("entry:deadbeef0001",)
    assert result.added_entries[0].source == "s2_fast"


def test_appends_new_decision_log_section_when_missing() -> None:
    bare_issue = "# Issue #999\n\n## Summary\nInitial draft.\n"
    result = sync_living_issue_memory(
        issue_markdown=bare_issue,
        notes_text="Decision: Start append-only decision log.\n",
    )
    assert result.changed is True
    assert result.updated_markdown is not None
    assert DECISION_LOG_HEADING in result.updated_markdown
    assert "## Summary\nInitial draft.\n" in result.updated_markdown
