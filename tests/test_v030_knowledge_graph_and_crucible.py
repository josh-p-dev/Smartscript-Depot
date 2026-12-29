"""Deep behavioral tests for v0.3.0 Obsidian Knowledge Graph, Auto-Wikilink Engine,
Knowledge Graph pack manifest, and Live Crucible Runner.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.config.providers import JevS1Client, OpenRouterClient
from smartscript_depot.config.router import CapabilityRouter
from smartscript_depot.constitution.kernel import AirlockViolationError, check_airlock
from smartscript_depot.context.contracts import ContextBudget, ContextGrant
from smartscript_depot.context.knowledge_graph import (
    ScopeGrant,
    VaultKnowledgeGraph,
    parse_wikilink_refs,
)
from smartscript_depot.context.wikilink_engine import AutoWikilinkEngine
from smartscript_depot.core.dag import load_manifest_from_file, topological_sort_steps
from smartscript_depot.frontier import render_ascii_tree, render_mermaid
from smartscript_depot.frontier.live_crucible import (
    COMBINATORS,
    LiveCrucibleRunner,
    sanitize_crucible_value,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
KG_MANIFEST_PATH = (
    REPO_ROOT
    / "src"
    / "smartscript_depot"
    / "packs"
    / "context"
    / "knowledge-graph.smartscript.json"
)


def _synthetic_sk() -> str:
    return "sk-" + "synthetic0000"


def _synthetic_ghp() -> str:
    return "ghp_" + "synthetic0000"


def _synthetic_win_path() -> str:
    return "c:\\" + "users\\example\\secret.txt"


def _synthetic_posix_path() -> str:
    return "/users/" + "example/secret.txt"


def _write_note(vault_root: Path, rel_path: str, content: str) -> Path:
    target = vault_root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _build_rich_vault(vault_root: Path) -> Path:
    """Create a multi-hop synthetic Obsidian vault with hubs, leaves, orphans, and private notes."""
    _write_note(
        vault_root,
        "public/architecture.md",
        """---
title: Architecture Hub
aliases:
  - ArchHub
  - System Blueprint
tags:
  - architecture
  - core
scopes:
  - public
  - engineering
---
# Architecture Hub

This central hub connects [[Retrieval Engine]], [[Airlock Policy|Safety Gate]],
[[Graph Index#Incremental Indexing]], and [[Graph Index#Cone Walk|PPR Walk]].
Inline tags like #graph-core and #ppr-walk apply here.

```markdown
[[Ignored Fenced Link]] #ignored-fence-tag
```

Inline code `[[Ignored Inline Link]] #ignored-inline-tag` must also be ignored.
""",
    )
    _write_note(
        vault_root,
        "public/retrieval_engine.md",
        """---
title: Retrieval Engine
aliases:
  - Cone Retriever
tags:
  - retrieval
scopes:
  - public
  - engineering
---
# Retrieval Engine

Implements multi-hop Personalized PageRank starting from [[Architecture Hub]]
and delegates storage to [[Graph Index]]. Also references [[Ranking Notes]].
""",
    )
    _write_note(
        vault_root,
        "public/graph_index.md",
        """---
title: Graph Index
aliases:
  - Vault Index
tags:
  - indexing
scopes:
  - public
  - engineering
---
# Graph Index

## Incremental Indexing
Caches unchanged files and links back to [[Architecture Hub]].

## Cone Walk
Feeds scored candidates into [[Retrieval Engine]].
""",
    )
    _write_note(
        vault_root,
        "public/airlock_policy.md",
        """---
title: Airlock Policy
aliases:
  - Safety Gate
tags:
  - security
scopes:
  - public
---
# Airlock Policy

Enforces fail-closed scrubbing for [[Architecture Hub]].
""",
    )
    _write_note(
        vault_root,
        "public/ranking_notes.md",
        """---
title: Ranking Notes
tags:
  - ranking
scopes:
  - public
---
# Ranking Notes

Three hops away from Airlock Policy via Retrieval Engine.
Mentions [[Leaf Spec]] for downstream details.
""",
    )
    _write_note(
        vault_root,
        "public/leaf_spec.md",
        """---
title: Leaf Spec
tags:
  - spec
scopes:
  - public
---
# Leaf Spec

Terminal leaf specification with no outgoing links.
""",
    )
    _write_note(
        vault_root,
        "public/orphan_note.md",
        """---
title: Orphan Note
tags:
  - misc
scopes:
  - public
---
# Orphan Note

Completely disconnected from every other note in the vault.
""",
    )
    _write_note(
        vault_root,
        "private/secrets_diary.md",
        """---
title: Private Diary
tags:
  - personal
scopes:
  - private
---
# Private Diary

Confidential personal note referencing [[Architecture Hub]].
""",
    )
    return vault_root


# ---------------------------------------------------------------------------
# 1. VaultKnowledgeGraph tests
# ---------------------------------------------------------------------------


class TestVaultKnowledgeGraph:
    def test_frontmatter_wikilinks_and_code_immunity(self, tmp_path: Path) -> None:
        vault = _build_rich_vault(tmp_path / "vault")
        graph = VaultKnowledgeGraph(vault)
        stats = graph.index(incremental=False)

        assert stats["node_count"] == 8
        arch = graph.get_node("public/architecture")
        assert arch is not None
        assert arch.title == "Architecture Hub"
        assert "ArchHub" in arch.aliases
        assert "System Blueprint" in arch.aliases
        assert {"architecture", "core", "graph-core", "ppr-walk"}.issubset(set(arch.tags))
        assert {"public", "engineering"}.issubset(set(arch.scopes))

        # Verify all 4 wikilink forms parsed and resolved
        raw_links = {ref.raw: ref for ref in arch.outgoing_links}
        assert "[[Retrieval Engine]]" in raw_links
        assert raw_links["[[Retrieval Engine]]"].resolved_note_id == "public/retrieval_engine"

        assert "[[Airlock Policy|Safety Gate]]" in raw_links
        assert raw_links["[[Airlock Policy|Safety Gate]]"].alias == "Safety Gate"
        assert raw_links["[[Airlock Policy|Safety Gate]]"].resolved_note_id == "public/airlock_policy"

        assert "[[Graph Index#Incremental Indexing]]" in raw_links
        assert raw_links["[[Graph Index#Incremental Indexing]]"].heading == "Incremental Indexing"
        assert raw_links["[[Graph Index#Incremental Indexing]]"].resolved_note_id == "public/graph_index"

        assert "[[Graph Index#Cone Walk|PPR Walk]]" in raw_links
        assert raw_links["[[Graph Index#Cone Walk|PPR Walk]]"].heading == "Cone Walk"
        assert raw_links["[[Graph Index#Cone Walk|PPR Walk]]"].alias == "PPR Walk"
        assert raw_links["[[Graph Index#Cone Walk|PPR Walk]]"].resolved_note_id == "public/graph_index"

        # Code-fence and inline-code immunity
        link_targets = {ref.target for ref in arch.outgoing_links}
        assert "Ignored Fenced Link" not in link_targets
        assert "Ignored Inline Link" not in link_targets
        assert "ignored-fence-tag" not in arch.tags
        assert "ignored-inline-tag" not in arch.tags

        # Direct parser check for tilde fences as well
        refs = parse_wikilink_refs("~~~py\n[[InsideTilde]]\n~~~\n`[[InsideInline]]`\n[[RealTarget]]")
        assert [r.target for r in refs] == ["RealTarget"]

    def test_backlinks_orphans_and_hub_centrality(self, tmp_path: Path) -> None:
        vault = _build_rich_vault(tmp_path / "vault")
        graph = VaultKnowledgeGraph(vault)
        graph.index(incremental=False)

        arch_backlinks = graph.backlinks("Architecture Hub")
        assert "public/retrieval_engine" in arch_backlinks
        assert "public/graph_index" in arch_backlinks
        assert "public/airlock_policy" in arch_backlinks

        orphans = graph.orphan_notes()
        assert orphans == ("public/orphan_note",)

        hubs = graph.hub_notes(top_k=8)
        hub_scores = dict(hubs)
        assert hub_scores["public/architecture"] > hub_scores["public/leaf_spec"]
        assert hub_scores["public/architecture"] > hub_scores["public/orphan_note"]
        assert hubs[0][0] == "public/architecture"

    def test_incremental_indexing_caches_reparses_and_removes(self, tmp_path: Path) -> None:
        vault = _build_rich_vault(tmp_path / "vault")
        graph = VaultKnowledgeGraph(vault)

        first = graph.index(incremental=False)
        rev1 = graph.revision
        assert first["parsed_count"] == 8
        assert first["cached_count"] == 0

        # No-op incremental index caches all 8 files
        second = graph.index(incremental=True)
        assert second["parsed_count"] == 0
        assert second["cached_count"] == 8
        assert second["removed_count"] == 0
        assert graph.revision == rev1

        # Modify one note and delete another
        leaf_path = vault / "public/leaf_spec.md"
        time.sleep(0.02)
        leaf_path.write_text(
            "---\ntitle: Leaf Spec\nscopes: [public]\n---\nUpdated body linking [[Architecture Hub]].\n",
            encoding="utf-8",
        )
        (vault / "public/orphan_note.md").unlink()

        third = graph.index(incremental=True)
        assert third["parsed_count"] == 1
        assert third["cached_count"] == 6
        assert third["removed_count"] == 1
        assert third["node_count"] == 7
        assert graph.revision != rev1
        assert graph.get_node("public/orphan_note") is None
        assert "public/leaf_spec" in graph.backlinks("public/architecture")

    def test_scope_grant_and_context_grant_fences(self, tmp_path: Path) -> None:
        vault = _build_rich_vault(tmp_path / "vault")

        # ScopeGrant with allowed_subtrees and denied_subtrees
        subtree_grant = ScopeGrant(
            allowed_scopes=frozenset({"public", "engineering"}),
            allowed_subtrees=("public",),
            denied_subtrees=("private",),
        )
        g1 = VaultKnowledgeGraph(vault, scope_grant=subtree_grant)
        g1.index(incremental=False)

        assert "private/secrets_diary" not in g1.nodes
        assert "private/secrets_diary" not in g1.backlinks("public/architecture")
        cone1 = g1.cone_retrieve("Confidential personal diary", seed_notes=["Architecture Hub"])
        assert all(not e.rel_path.startswith("private/") for e in cone1.entries)

        # ContextGrant adapter
        ctx_grant = ContextGrant(
            app_id="test-app",
            person_id="tester",
            allowed_scopes=frozenset({"engineering"}),
            allowed_fields=frozenset({"notes"}),
            allowed_influences=frozenset({"ranking"}),
            allowed_processing=frozenset({"local_only"}),
            max_budget=ContextBudget(
                max_nodes=20,
                max_depth=3,
                max_model_calls=1,
                max_tokens=4000,
                deadline_ms=5000,
            ),
        )
        g2 = VaultKnowledgeGraph(vault, scope_grant=ctx_grant)
        g2.index(incremental=False)

        # Only notes with 'engineering' scope are visible
        assert set(g2.nodes.keys()) == {
            "public/architecture",
            "public/retrieval_engine",
            "public/graph_index",
        }
        assert "private/secrets_diary" not in g2.nodes

    def test_cone_retrieve_ppr_budget_digest_and_s1_rerank(self, tmp_path: Path) -> None:
        vault = _build_rich_vault(tmp_path / "vault")
        graph = VaultKnowledgeGraph(
            vault,
            scope_grant=ScopeGrant.permissive(denied_subtrees=("private",)),
        )
        graph.index(incremental=False)

        budget = 450
        receipt = graph.cone_retrieve(
            "Personalized PageRank retrieval",
            seed_notes=["Architecture Hub"],
            max_hops=3,
            budget_chars=budget,
        )
        assert receipt.verify_digest() is True
        assert receipt.used_chars <= budget
        assert receipt.s1_reranked is False
        assert receipt.provenance == "s0_deterministic"
        assert len(receipt.entries) >= 2
        assert all("@" in entry.citation for entry in receipt.entries)
        # Multi-hop reachability: at least one entry beyond hop 0
        assert any(entry.hop_distance >= 1 for entry in receipt.entries)

        # Optional S1 salience reranking promotes a specific target
        def fake_s1_salience(query: str, node: Any, body: str) -> dict[str, Any]:
            if node.note_id == "public/airlock_policy":
                return {"status": "ok", "score": 0.99}
            return {"status": "ok", "score": 0.05}

        reranked = graph.cone_retrieve(
            "safety",
            seed_notes=["Architecture Hub"],
            max_hops=2,
            budget_chars=2000,
            s1_salience_fn=fake_s1_salience,
        )
        assert reranked.verify_digest() is True
        assert reranked.s1_reranked is True
        assert reranked.provenance == "s1_gate"
        assert reranked.entries[0].note_id == "public/airlock_policy"
        assert reranked.entries[0].s1_salience == pytest.approx(0.99)

    def test_airlock_redact_and_reject_modes(self, tmp_path: Path) -> None:
        vault = tmp_path / "airlock_vault"
        secret_token = _synthetic_sk()
        host_path = _synthetic_win_path()
        _write_note(
            vault,
            "notes/leaky.md",
            f"---\ntitle: Leaky Note\nscopes: [public]\n---\nToken {secret_token} at {host_path}.\n",
        )

        # Redact mode scrubs secrets & host paths and produces an airlock-clean receipt
        redact_graph = VaultKnowledgeGraph(vault, airlock_mode="redact")
        redact_graph.index(incremental=False)
        receipt = redact_graph.cone_retrieve("Token", seed_notes=["Leaky Note"], budget_chars=1000)

        assert receipt.airlock_scrubbed_count >= 1
        assert receipt.verify_digest() is True
        receipt_json = json.dumps(receipt.to_dict())
        check_airlock(receipt_json)
        assert secret_token not in receipt_json
        assert host_path not in receipt_json

        # Reject mode raises AirlockViolationError
        reject_graph = VaultKnowledgeGraph(vault, airlock_mode="reject")
        reject_graph.index(incremental=False)
        with pytest.raises(AirlockViolationError):
            reject_graph.cone_retrieve("Token", seed_notes=["Leaky Note"], budget_chars=1000)


# ---------------------------------------------------------------------------
# 2. AutoWikilinkEngine & Pack Manifest tests
# ---------------------------------------------------------------------------


class TestAutoWikilinkEngineAndManifest:
    def test_propose_protects_markdown_structures(self, tmp_path: Path) -> None:
        vault = tmp_path / "wiki_vault"
        _write_note(
            vault,
            "concepts/quantum_lattice.md",
            """---
title: Quantum Lattice
aliases:
  - QLattice
scopes:
  - public
---
# Quantum Lattice

Core concept definition.
""",
        )
        source_content = """---
title: Research Log
summary: Quantum Lattice should never be linked in frontmatter
scopes:
  - public
---
# Quantum Lattice Heading Must Stay Plain

Here is an unlinked prose mention of Quantum Lattice and its alias QLattice.

```python
# Fenced backtick code block
name = "Quantum Lattice"
```

~~~text
Tilde fenced block mentioning Quantum Lattice
~~~

Inline code `Quantum Lattice` must stay untouched.
Bare URL https://example.com/QuantumLattice/docs must stay untouched.
Markdown link [Quantum Lattice](https://example.com/ql) must stay untouched.
Existing wikilink [[Quantum Lattice]] must not be double-wrapped.
"""
        _write_note(vault, "logs/research.md", source_content)

        graph = VaultKnowledgeGraph(vault)
        graph.index(incremental=False)
        engine = AutoWikilinkEngine(graph, max_links_per_target_per_note=2)
        proposals = engine.propose(note_ids=["logs/research"])

        # Because logs/research already has [[Quantum Lattice]] in its body,
        # outgoing_note_ids contains concepts/quantum_lattice; test on a fresh note without existing link.
        assert proposals == []

        clean_note_content = """---
title: Fresh Draft
summary: Quantum Lattice in frontmatter
scopes:
  - public
---
# Quantum Lattice Heading

Prose mention of QLattice belongs here.

```python
x = "Quantum Lattice"
```

~~~yaml
topic: Quantum Lattice
~~~

Inline `Quantum Lattice` and [Quantum Lattice](https://example.com) and https://example.com/QLattice.
"""
        _write_note(vault, "logs/fresh.md", clean_note_content)
        graph.index(incremental=True)

        fresh_proposals = engine.propose(note_ids=["logs/fresh"])
        assert len(fresh_proposals) == 1
        prop = fresh_proposals[0]
        assert prop.source_note_id == "logs/fresh"
        assert prop.target_note_id == "concepts/quantum_lattice"
        assert prop.matched_text == "QLattice"
        assert prop.replacement == "[[Quantum Lattice|QLattice]]"

        # Apply dry_run=True: file stays byte-for-byte untouched
        fresh_path = vault / "logs/fresh.md"
        before_bytes = fresh_path.read_bytes()
        dry_receipt = engine.apply(fresh_proposals, dry_run=True)

        assert dry_receipt.dry_run is True
        assert dry_receipt.verify_digest() is True
        assert dry_receipt.applied_files == ()
        assert dry_receipt.proposals_count == 1
        assert len(dry_receipt.previews) == 1
        assert "-[[Quantum Lattice|QLattice]]" not in dry_receipt.previews[0].unified_diff
        assert "+Prose mention of [[Quantum Lattice|QLattice]] belongs here." in (
            dry_receipt.previews[0].unified_diff
        )
        assert fresh_path.read_bytes() == before_bytes

    def test_apply_writes_atomically_and_rollback_restores_exact_bytes(
        self, tmp_path: Path
    ) -> None:
        vault = tmp_path / "apply_vault"
        _write_note(
            vault,
            "alpha.md",
            "---\ntitle: Alpha Node\nscopes: [public]\n---\nAlpha body.\n",
        )
        beta_path = _write_note(
            vault,
            "beta.md",
            "---\ntitle: Beta Node\nscopes: [public]\n---\nBeta references Alpha Node directly.\n",
        )
        original_bytes = beta_path.read_bytes()
        original_sha = hashlib.sha256(original_bytes).hexdigest()

        graph = VaultKnowledgeGraph(vault)
        graph.index(incremental=False)
        assert "beta" not in graph.backlinks("alpha")

        engine = AutoWikilinkEngine(graph)
        receipt = engine.apply(dry_run=False)

        assert receipt.dry_run is False
        assert receipt.verify_digest() is True
        assert receipt.applied_files == ("beta.md",)
        assert "[[Alpha Node]]" in beta_path.read_text(encoding="utf-8")
        # Graph edges updated after apply
        assert "beta" in graph.backlinks("alpha")

        # Rollback restores exact original bytes and SHA-256
        restored = engine.rollback(receipt)
        assert restored == ["beta.md"]
        assert beta_path.read_bytes() == original_bytes
        assert hashlib.sha256(beta_path.read_bytes()).hexdigest() == original_sha
        assert "beta" not in graph.backlinks("alpha")

    def test_apply_airlock_guard_blocks_secret_with_zero_writes(
        self, tmp_path: Path
    ) -> None:
        vault = tmp_path / "airlock_apply_vault"
        _write_note(
            vault,
            "target.md",
            "---\ntitle: Target Hub\nscopes: [public]\n---\nTarget body.\n",
        )
        leaky_token = _synthetic_ghp()
        source_path = _write_note(
            vault,
            "source.md",
            f"---\ntitle: Source Note\nscopes: [public]\n---\nMentions Target Hub with {leaky_token}.\n",
        )
        original_bytes = source_path.read_bytes()

        graph = VaultKnowledgeGraph(vault)
        graph.index(incremental=False)
        engine = AutoWikilinkEngine(graph)

        with pytest.raises(AirlockViolationError):
            engine.apply(dry_run=False, enforce_airlock=True)

        # Zero files modified
        assert source_path.read_bytes() == original_bytes

    def test_knowledge_graph_pack_manifest_loads_sorts_and_renders(self) -> None:
        assert KG_MANIFEST_PATH.is_file()
        manifest = load_manifest_from_file(KG_MANIFEST_PATH)
        assert manifest.schema_version == "smartscript.v2.1"
        assert manifest.id == "context/knowledge-graph"

        ordered_steps = topological_sort_steps(manifest.steps)
        step_ids = [step.id for step in ordered_steps]
        assert step_ids.index("index_vault") < step_ids.index("cone_retrieve")
        assert step_ids.index("cone_retrieve") < step_ids.index("s1_salience_rerank")
        assert step_ids.index("s1_salience_rerank") < step_ids.index("propose_wikilinks")
        assert step_ids.index("propose_wikilinks") < step_ids.index("airlock_apply")

        ascii_tree = render_ascii_tree(manifest)
        mermaid = render_mermaid(manifest)
        assert isinstance(ascii_tree, str) and len(ascii_tree.strip()) > 0
        assert isinstance(mermaid, str) and ("flowchart" in mermaid.lower() or "graph" in mermaid.lower())


# ---------------------------------------------------------------------------
# 3. LiveCrucibleRunner tests
# ---------------------------------------------------------------------------


class TestLiveCrucibleRunner:
    def test_s0_only_exercises_all_8_combinators(self) -> None:
        runner = LiveCrucibleRunner(env={}, load_dotenv_from_home=False)
        report = runner.run(mode="s0_only")

        assert report.mode == "s0_only"
        assert report.all_combinators_exercised is True
        assert set(report.combinators_exercised) == set(COMBINATORS)
        assert len(report.probes) == len(COMBINATORS)
        assert all(probe.ok is True for probe in report.probes)
        assert all(probe.provenance == "s0_unit_verified" for probe in report.probes)
        assert report.live_verified_count == 0
        assert report.s0_unit_verified_count == len(COMBINATORS)
        assert report.failed_count == 0
        assert report.verify_digest() is True
        assert report.airlock_clean is True
        check_airlock(json.dumps(report.to_dict()))

    def test_live_api_offline_never_fabricates_live_verified(self) -> None:
        runner = LiveCrucibleRunner(env={}, load_dotenv_from_home=False)
        assert runner.detect_providers() == {"jev": False, "openrouter": False}

        report = runner.run(mode="live_api")
        assert report.mode == "live_api"
        assert report.all_combinators_exercised is True
        assert report.live_verified_count == 0
        assert report.intelligence_unavailable_count >= 1
        assert report.verify_digest() is True
        assert report.airlock_clean is True
        check_airlock(json.dumps(report.to_dict()))

        for probe in report.probes:
            assert probe.provenance != "live_verified"
            if probe.provenance == "intelligence_unavailable":
                assert probe.ok is False

    def test_live_api_with_injected_router_transports(self, tmp_path: Path) -> None:
        jev_calls: list[dict[str, Any]] = []
        openrouter_calls: list[dict[str, Any]] = []

        def fake_jev_transport(
            url: str,
            payload: dict[str, Any],
            headers: dict[str, str],
            timeout_s: float,
        ) -> dict[str, Any]:
            jev_calls.append({"url": url, "payload": payload})
            return {
                "jev_call_id": "jev-test-live-0001",
                "answers": {
                    "q0": {
                        "noul": 0.91,
                        "decision": "yes",
                        "score": 0.91,
                        "choice": "approve",
                    }
                },
            }

        def fake_openrouter_transport(
            url: str,
            payload: dict[str, Any],
            headers: dict[str, str],
            timeout_s: float,
        ) -> dict[str, Any]:
            openrouter_calls.append({"url": url, "payload": payload})
            return {
                "id": "or-test-live-0001",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "VERIFIED_LIVE_RESPONSE",
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 12,
                    "completion_tokens": 6,
                    "cost": 0.00001,
                },
            }

        router = CapabilityRouter(
            jev_client=JevS1Client(transport=fake_jev_transport),
            openrouter_client=OpenRouterClient(
                cache_dir=str(tmp_path / "or_cache"),
                transport=fake_openrouter_transport,
            ),
        )

        # Dynamically constructed synthetic credentials (no literal secrets)
        fake_env = {
            "JEV_API_KEY": "jev_" + "synthetic_test_key_0001",
            "OPENROUTER_API_KEY": "or_" + "synthetic_test_key_0001",
        }
        prior_jev = os.environ.get("JEV_API_KEY")
        prior_or = os.environ.get("OPENROUTER_API_KEY")

        runner = LiveCrucibleRunner(
            router=router,
            env=fake_env,
            load_dotenv_from_home=False,
        )
        assert runner.detect_providers() == {"jev": True, "openrouter": True}

        report = runner.run(mode="live_api")

        # Global os.environ must not be permanently mutated
        assert os.environ.get("JEV_API_KEY") == prior_jev
        assert os.environ.get("OPENROUTER_API_KEY") == prior_or

        assert len(jev_calls) >= 1
        assert len(openrouter_calls) >= 1
        assert report.all_combinators_exercised is True
        assert report.live_verified_count >= 1
        assert report.intelligence_unavailable_count == 0
        assert report.verify_digest() is True
        assert report.airlock_clean is True
        check_airlock(json.dumps(report.to_dict()))

        live_probes = [p for p in report.probes if p.provenance == "live_verified"]
        assert len(live_probes) >= 1
        assert all(p.ok is True for p in live_probes)

    def test_sanitize_crucible_value_scrubs_secrets_and_host_paths(self) -> None:
        dirty = {
            "secret_a": f"bearer {_synthetic_sk()} leaked",
            "secret_b": [_synthetic_ghp(), {"path": _synthetic_win_path()}],
            "posix": _synthetic_posix_path(),
            "nested": {"ok": 42, "flag": True},
        }
        cleaned = sanitize_crucible_value(dirty)
        serialized = json.dumps(cleaned)

        check_airlock(serialized)
        assert _synthetic_sk() not in serialized
        assert _synthetic_ghp() not in serialized
        assert _synthetic_win_path() not in serialized
        assert _synthetic_posix_path() not in serialized
        assert cleaned["nested"] == {"ok": 42, "flag": True}
