#!/usr/bin/env python3
"""Executable CLI benchmark harness for SmartScript Depot v0.3.0.

Measures real wall-clock timings with ``time.perf_counter()`` across:
- Full and incremental ``VaultKnowledgeGraph`` indexing on a synthetic vault
- ``VaultKnowledgeGraph.cone_retrieve(...)`` over 20 queries
- ``AutoWikilinkEngine.propose()`` and ``apply(dry_run=True)``
- ``LiveCrucibleRunner().run(mode=...)``

Emits an airlock-checked, sanitized JSON receipt
(``schema_version: "ssdepot_live_crucible_bench.v1"``).

Usage:
    python benchmarks/bench_live_crucible.py [--vault-notes 200] [--mode auto|s0_only|live_api] [--out <file>]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.constitution.kernel import check_airlock  # noqa: E402
from smartscript_depot.context.knowledge_graph import VaultKnowledgeGraph  # noqa: E402
from smartscript_depot.context.wikilink_engine import AutoWikilinkEngine  # noqa: E402
from smartscript_depot.frontier.live_crucible import (  # noqa: E402
    LiveCrucibleRunner,
    sanitize_crucible_value,
)

SCHEMA_VERSION = "ssdepot_live_crucible_bench.v1"
_CLUSTERS = ("architecture", "runtime", "security", "context", "frontier")
_QUERY_TEMPLATES = (
    "architecture hub overview",
    "runtime combinator dispatch",
    "security airlock fence",
    "context knowledge graph cone",
    "frontier speculative race",
    "hub cluster synthesis",
    "wikilink alias resolution",
    "incremental vault indexing",
    "personalized pagerank traversal",
    "deterministic receipt digest",
    "architecture pipeline routing",
    "runtime budget enforcement",
    "security prompt injection guard",
    "context backlink centrality",
    "frontier motif distillation",
    "architecture hub links",
    "runtime s0 fast path",
    "security scope grant",
    "context tag index",
    "frontier live crucible",
)


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute percentile via linear interpolation on a non-empty sorted list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def _round_ms(value: float) -> float:
    return round(value, 4)


def _generate_synthetic_vault(vault_root: Path, note_count: int) -> list[str]:
    """Create a deterministic synthetic Obsidian vault with hubs, clusters, aliases, tags,
    code blocks, and unlinked mentions.

    Returns the list of hub note IDs.
    """
    if note_count < 1:
        raise ValueError(f"vault_notes must be >= 1, got {note_count}")

    num_clusters = len(_CLUSTERS)
    hub_count = min(num_clusters, note_count)
    hub_ids: list[str] = []

    # Pre-plan cluster member note IDs so hubs can link into their clusters.
    cluster_members: dict[str, list[tuple[str, str]]] = {c: [] for c in _CLUSTERS}
    for idx in range(hub_count, note_count):
        cluster = _CLUSTERS[idx % num_clusters]
        stem = f"{cluster}_note_{idx:04d}"
        title = f"{cluster.title()} Note {idx:04d}"
        cluster_members[cluster].append((f"{cluster}/{stem}", title))

    # Write hub notes
    for h_idx in range(hub_count):
        cluster = _CLUSTERS[h_idx]
        hub_stem = f"{cluster}_hub"
        hub_rel = f"{cluster}/{hub_stem}.md"
        hub_title = f"{cluster.title()} Hub"
        hub_alias = f"{cluster.title()} Core Index"
        hub_id = f"{cluster}/{hub_stem}"
        hub_ids.append(hub_id)

        member_links = [
            f"- [[{member_id}|{member_title}]]"
            for member_id, member_title in cluster_members[cluster][:12]
        ]
        next_cluster = _CLUSTERS[(h_idx + 1) % hub_count]
        cross_hub_title = f"{next_cluster.title()} Hub"

        content = (
            "---\n"
            f"title: {hub_title}\n"
            f"aliases: [{hub_alias}]\n"
            f"tags: [{cluster}, hub, bench]\n"
            f"scopes: [{cluster}, shared]\n"
            "---\n\n"
            f"# {hub_title}\n\n"
            f"Central hub for the {cluster} cluster. Coordinates with {cross_hub_title} "
            f"and tracks #{cluster} #hub invariants.\n\n"
            "## Cluster Members\n"
            + ("\n".join(member_links) if member_links else "- Standalone hub")
            + "\n\n"
            "```python\n"
            f"# Code block mention should never be auto-linked: {cross_hub_title}\n"
            f"def inspect_{cluster}_hub() -> str:\n"
            f'    return "[[nonexistent_in_code]] #{cluster}_code"\n'
            "```\n"
        )
        note_path = vault_root / hub_rel
        note_path.parent.mkdir(parents=True, exist_ok=True)
        note_path.write_text(content, encoding="utf-8")

    # Write cluster leaf/bridge notes
    for idx in range(hub_count, note_count):
        cluster = _CLUSTERS[idx % num_clusters]
        next_cluster = _CLUSTERS[(idx + 1) % num_clusters]
        stem = f"{cluster}_note_{idx:04d}"
        rel_path = f"{cluster}/{stem}.md"
        title = f"{cluster.title()} Note {idx:04d}"
        alias = f"{cluster.title()} Spec {idx:04d}"
        hub_id = f"{cluster}/{cluster}_hub"
        other_hub_title = f"{next_cluster.title()} Hub"
        other_hub_alias = f"{next_cluster.title()} Core Index"

        # Link back to own cluster hub and occasionally to a neighbor note
        links_section = f"See [[{hub_id}]] for cluster context."
        if idx > hub_count:
            prev_idx = idx - 1
            prev_cluster = _CLUSTERS[prev_idx % num_clusters]
            prev_id = f"{prev_cluster}/{prev_cluster}_note_{prev_idx:04d}"
            links_section += f" Related to [[{prev_id}]]."

        # Include unlinked prose mentions of another hub's title/alias for AutoWikilinkEngine
        unlinked_prose = (
            f"This note documents deterministic {cluster} behavior and references "
            f"{other_hub_title} as well as {other_hub_alias} for cross-cluster routing. "
            f"Inline code `{other_hub_title}` must remain untouched."
        )

        content = (
            "---\n"
            f"title: {title}\n"
            f"aliases: [{alias}]\n"
            f"tags: [{cluster}, note, bench]\n"
            f"scopes: [{cluster}, shared]\n"
            "---\n\n"
            f"# {title}\n\n"
            f"{links_section}\n\n"
            f"{unlinked_prose}\n\n"
            f"Inline tags: #{cluster} #synthesis #tier{idx % 4}\n\n"
            "```python\n"
            f"# Protected fenced code: {other_hub_title} and [[{hub_id}]]\n"
            f"NOTE_INDEX = {idx}\n"
            "```\n"
        )
        note_path = vault_root / rel_path
        note_path.parent.mkdir(parents=True, exist_ok=True)
        note_path.write_text(content, encoding="utf-8")

    return hub_ids


def _bench_knowledge_graph_and_wikilinks(vault_notes: int) -> dict[str, Any]:
    """Benchmark VaultKnowledgeGraph indexing, cone retrieval, and AutoWikilinkEngine."""
    with tempfile.TemporaryDirectory(prefix="ssdepot_v030_bench_") as tmp_dir:
        vault_root = Path(tmp_dir)
        hub_ids = _generate_synthetic_vault(vault_root, vault_notes)
        graph = VaultKnowledgeGraph(vault_root)

        # 1. Full index (incremental=False)
        t0 = time.perf_counter()
        full_stats = graph.index(incremental=False)
        full_ms = (time.perf_counter() - t0) * 1000.0
        node_count = int(full_stats.get("node_count", len(graph.nodes)))
        edge_count = int(full_stats.get("edge_count", 0))
        notes_per_sec = (node_count / (full_ms / 1000.0)) if full_ms > 0.0 else 0.0

        # 2. Incremental no-op index (incremental=True)
        t1 = time.perf_counter()
        inc_stats = graph.index(incremental=True)
        inc_ms = (time.perf_counter() - t1) * 1000.0
        cached_count = int(inc_stats.get("cached_count", 0))

        # 3. cone_retrieve(...) over 20 queries
        cone_samples_ms: list[float] = []
        entry_counts: list[int] = []
        all_digests_verified = True
        for q_idx, query in enumerate(_QUERY_TEMPLATES):
            seed_notes = [hub_ids[q_idx % len(hub_ids)]] if hub_ids else None
            q_start = time.perf_counter()
            receipt = graph.cone_retrieve(
                query,
                seed_notes=seed_notes,
                max_hops=3,
                budget_chars=4000,
            )
            cone_samples_ms.append((time.perf_counter() - q_start) * 1000.0)
            entry_counts.append(len(receipt.entries))
            if not receipt.verify_digest():
                all_digests_verified = False

        cone_samples_ms.sort()
        avg_entries = (sum(entry_counts) / len(entry_counts)) if entry_counts else 0.0

        # 4. AutoWikilinkEngine.propose() + apply(dry_run=True)
        engine = AutoWikilinkEngine(graph)
        w_start = time.perf_counter()
        proposals = engine.propose()
        propose_end = time.perf_counter()
        apply_receipt = engine.apply(proposals, dry_run=True)
        w_end = time.perf_counter()

        propose_ms = (propose_end - w_start) * 1000.0
        apply_dry_run_ms = (w_end - propose_end) * 1000.0
        wikilink_total_ms = (w_end - w_start) * 1000.0

        return {
            "vault_notes": vault_notes,
            "full_index": {
                "ms": _round_ms(full_ms),
                "notes_per_sec": round(notes_per_sec, 2),
                "node_count": node_count,
                "edge_count": edge_count,
            },
            "incremental_index_noop": {
                "ms": _round_ms(inc_ms),
                "cached_count": cached_count,
            },
            "cone_retrieve": {
                "queries": len(_QUERY_TEMPLATES),
                "p50_ms": _round_ms(_percentile(cone_samples_ms, 50.0)),
                "p95_ms": _round_ms(_percentile(cone_samples_ms, 95.0)),
                "avg_entries": round(avg_entries, 2),
                "digest_verified": all_digests_verified,
            },
            "auto_wikilink": {
                "ms": _round_ms(wikilink_total_ms),
                "propose_ms": _round_ms(propose_ms),
                "apply_dry_run_ms": _round_ms(apply_dry_run_ms),
                "proposals_count": int(apply_receipt.proposals_count),
                "digest_verified": bool(apply_receipt.verify_digest()),
            },
        }


def run_benchmarks(vault_notes: int = 200, mode: str = "auto") -> dict[str, Any]:
    """Execute the v0.3.0 knowledge graph, wikilink, and live crucible benchmark suite."""
    notes = int(vault_notes)
    if notes < 1:
        raise ValueError(f"vault_notes must be >= 1, got {notes}")
    if mode not in ("auto", "s0_only", "live_api"):
        raise ValueError(f"mode must be one of 'auto', 's0_only', 'live_api'; got {mode!r}")

    kg_results = _bench_knowledge_graph_and_wikilinks(notes)

    crucible_start = time.perf_counter()
    crucible_report = LiveCrucibleRunner().run(mode=mode)
    crucible_ms = (time.perf_counter() - crucible_start) * 1000.0
    crucible_payload = (
        crucible_report.to_dict()
        if hasattr(crucible_report, "to_dict")
        else crucible_report
    )

    raw_receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "vault_notes": notes,
        "mode": mode,
        "knowledge_graph": kg_results,
        "live_crucible": {
            "elapsed_ms": _round_ms(crucible_ms),
            "report": crucible_payload,
        },
    }

    sanitized = sanitize_crucible_value(raw_receipt)
    rendered = json.dumps(sanitized, indent=2, sort_keys=False)
    check_airlock(rendered)
    return sanitized


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run SmartScript Depot v0.3.0 knowledge graph, wikilink, and live crucible "
            "benchmark suite and emit a sanitized JSON receipt."
        )
    )
    parser.add_argument(
        "--vault-notes",
        type=int,
        default=200,
        help="Number of synthetic Obsidian notes to generate (default: 200).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "s0_only", "live_api"),
        default="auto",
        help="Live crucible execution mode (default: auto).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path to write the sanitized JSON receipt.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    receipt = run_benchmarks(vault_notes=args.vault_notes, mode=args.mode)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)
    check_airlock(rendered)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
