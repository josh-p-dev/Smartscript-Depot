"""Behavioral tests for frontier DAG visualization and v0.2.0 benchmark harness."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import types
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import smartscript_depot.frontier as frontier_pkg
from smartscript_depot.frontier import render_ascii_tree, render_html_report, render_mermaid
from smartscript_depot.frontier.visualize import render_ascii_tree as viz_render_ascii_tree
from smartscript_depot.frontier.visualize import render_html_report as viz_render_html_report
from smartscript_depot.frontier.visualize import render_mermaid as viz_render_mermaid

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_SCRIPT = REPO_ROOT / "benchmarks" / "run_v020_bench.py"


def _nested_frontier_manifest() -> dict[str, Any]:
    """Build a rich v2.1 manifest exercising all combinators, stages, effects, and fallbacks."""
    return {
        "schema_version": "smartscript.v2.1",
        "id": "frontier/demo-pipeline",
        "name": "Demo Frontier Pipeline",
        "version": "0.2.0",
        "expr": {
            "type": "Pipe",
            "id": "root_pipe",
            "maturity": {"stage": "S1", "fallback_ref": "fallback_s2"},
            "effect_row": ["net", "read"],
            "children": [
                {
                    "type": "FanOut",
                    "id": "fan_checks",
                    "maturity": {"stage": "S0"},
                    "effect_row": ["pure"],
                    "children": [
                        {
                            "type": "Fence",
                            "id": "airlock_fence",
                            "maturity": {"stage": "S0", "fallback_ref": "safe_halt"},
                            "effect_row": ["guard"],
                            "child": {
                                "type": "Store",
                                "id": "memo_store",
                                "maturity": {"stage": "S0"},
                                "effect_row": ["store"],
                                "child": {
                                    "type": "Leaf",
                                    "id": "lex_scan",
                                    "label": "Lexical Airlock",
                                    "maturity": {"stage": "S0"},
                                    "effect_row": ["read"],
                                },
                            },
                        },
                        {
                            "type": "Race",
                            "id": "fast_race",
                            "maturity": {"stage": "S2", "fallback_ref": "race_fallback"},
                            "effect_row": ["net"],
                            "children": [
                                {
                                    "type": "Speculate",
                                    "id": "spec_branch",
                                    "maturity": {"stage": "S3", "fallback_ref": "spec_guard"},
                                    "effect_row": ["llm", "net"],
                                    "child": {
                                        "type": "Leaf",
                                        "id": "draft_reply",
                                        "label": "Draft Reply",
                                        "maturity": {"stage": "S3"},
                                        "effect_row": ["llm"],
                                    },
                                },
                                {
                                    "type": "Recurse",
                                    "id": "refine_loop",
                                    "maturity": {"stage": "S2"},
                                    "effect_row": ["read", "llm"],
                                    "child": {
                                        "type": "Leaf",
                                        "id": "verify_step",
                                        "label": "Verify Step",
                                        "maturity": {"stage": "S1"},
                                        "effect_row": ["read"],
                                    },
                                },
                            ],
                        },
                    ],
                },
                {
                    "type": "Leaf",
                    "id": "emit_receipt",
                    "label": "Emit Receipt",
                    "maturity": {"stage": "S0"},
                    "effect_row": ["write"],
                },
            ],
        },
    }


def _legacy_v20_manifest() -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": "legacy/example",
        "name": "Legacy Example",
        "version": "0.1.0",
        "steps": [
            {
                "id": "ingest",
                "kind": "det",
                "ref": "core/ingest",
                "depends_on": [],
                "maturity": {"stage": "S0"},
                "effect_row": ["read"],
            },
            {
                "id": "classify",
                "kind": "s1",
                "ref": "core/classify",
                "depends_on": ["ingest"],
                "maturity": {"stage": "S1", "fallback_ref": "manual_review"},
                "effect_row": ["net"],
            },
        ],
    }


def _sample_receipts() -> list[dict[str, Any]]:
    return [
        {
            "script_id": "frontier/demo-pipeline",
            "run_id": "run-1",
            "status": "ok",
            "stage": "S0",
            "latency_ms": {"s0": 0.42, "s1": 18.5, "s2": 210.0},
            "cost_usd": 0.0012,
            "behavioral_delta": {"pass_rate": 0.99, "regressions": 0, "summary": "stable"},
        },
        {
            "script_id": "legacy/example",
            "run_id": "run-2",
            "status": "ok",
            "stage": "S1",
            "latency_ms": {"s0": 0.85, "s1": 24.1, "s2": 320.4},
            "cost_usd": 0.0045,
            "behavioral_delta": {"pass_rate": 0.97, "regressions": 0, "summary": "improved"},
        },
    ]


def test_frontier_package_exports_visualize_symbols() -> None:
    assert hasattr(frontier_pkg, "__all__")
    for name in ("render_ascii_tree", "render_mermaid", "render_html_report"):
        assert name in frontier_pkg.__all__
        assert hasattr(frontier_pkg, name)

    assert render_ascii_tree is viz_render_ascii_tree
    assert render_mermaid is viz_render_mermaid
    assert render_html_report is viz_render_html_report

    # Optional sibling modules may be absent on standalone branches; verify
    # package import remains clean and __all__ only advertises available names.
    for name in frontier_pkg.__all__:
        assert hasattr(frontier_pkg, name)


def test_render_ascii_tree_all_combinators_maturity_effects_and_fallbacks() -> None:
    manifest = _nested_frontier_manifest()
    tree = render_ascii_tree(manifest)

    assert isinstance(tree, str)
    assert len(tree.strip()) > 0

    for combinator in ("Pipe", "FanOut", "Recurse", "Fence", "Store", "Race", "Speculate"):
        assert combinator in tree, f"missing combinator {combinator!r} in ASCII tree"

    # Operator symbols for Pipe and FanOut
    assert ">>" in tree
    assert "|" in tree

    # MaturityMeta stages S0..S3
    for stage in ("S0", "S1", "S2", "S3"):
        assert stage in tree, f"missing maturity stage {stage!r} in ASCII tree"

    # fallback_ref annotations
    for fb in ("fallback_s2", "safe_halt", "race_fallback", "spec_guard"):
        assert fb in tree, f"missing fallback_ref {fb!r} in ASCII tree"

    # effect_row annotations
    for eff in ("net", "read", "pure", "guard", "store", "llm", "write"):
        assert eff in tree, f"missing effect {eff!r} in ASCII tree"


def test_render_ascii_tree_legacy_v20_and_path_loading(tmp_path: Path) -> None:
    legacy = _legacy_v20_manifest()
    tree_from_dict = render_ascii_tree(legacy)
    assert "ingest" in tree_from_dict
    assert "classify" in tree_from_dict
    assert "manual_review" in tree_from_dict
    assert "S0" in tree_from_dict
    assert "S1" in tree_from_dict

    manifest_file = tmp_path / "legacy.smartscript.json"
    manifest_file.write_text(json.dumps(legacy), encoding="utf-8")

    tree_from_path = render_ascii_tree(manifest_file)
    assert tree_from_path == tree_from_dict

    tree_from_str = render_ascii_tree(str(manifest_file))
    assert tree_from_str == tree_from_dict


def test_render_mermaid_structure_quoting_escaping_and_fallbacks() -> None:
    manifest = _nested_frontier_manifest()
    # Inject special characters, quotes, brackets, and HTML tags into a node label.
    manifest["expr"]["children"][1]["label"] = 'Emit "Receipt" [v2] <b>bold</b> <script>alert(1)</script>'

    mermaid = render_mermaid(manifest)
    lines = [line.strip() for line in mermaid.splitlines() if line.strip()]
    assert lines[0] == "flowchart LR"

    # Every node definition with brackets must have quoted label: n0["..."]
    node_defs = re.findall(r"^\s*([A-Za-z0-9_]+)(\[.*\])$", mermaid, flags=re.MULTILINE)
    assert len(node_defs) >= 5
    for node_id, bracket_part in node_defs:
        assert bracket_part.startswith('["') and bracket_part.endswith('"]'), (
            f"node {node_id} label is not properly quoted: {bracket_part!r}"
        )

    # Raw HTML / script tags must be escaped or stripped from Mermaid labels.
    assert "<script>" not in mermaid.lower()
    assert "<b>bold</b>" not in mermaid.lower()

    # Fallback references render as dashed edges (-.->)
    assert "-.->" in mermaid
    for fb in ("fallback_s2", "safe_halt", "race_fallback", "spec_guard"):
        assert fb in mermaid

    # Combinators and maturity stages present
    for token in ("Pipe", "FanOut", "Race", "Speculate", "Recurse", "Fence", "Store", "S0", "S1", "S2", "S3"):
        assert token in mermaid


def test_render_html_report_self_contained_sections_and_xss_escaping() -> None:
    xss_payload = "<script>alert(1)</script>"
    manifest = _nested_frontier_manifest()
    manifest["name"] = f"Pipeline {xss_payload}"
    manifest["expr"]["children"][1]["label"] = f"Emit {xss_payload}"

    receipts = _sample_receipts()
    receipts[0]["behavioral_delta"]["summary"] = f"delta {xss_payload}"

    html = render_html_report([manifest, _legacy_v20_manifest()], receipts=receipts)

    assert "<!doctype html>" in html.lower() or "<html" in html.lower()
    assert "</html>" in html.lower()

    # Zero external http:// or https:// script or stylesheet URLs.
    external_tags = re.findall(
        r"<(?:script|link)\b[^>]*(?:src|href)\s*=\s*['\"]https?://[^'\"]*['\"]",
        html,
        flags=re.IGNORECASE,
    )
    assert external_tags == [], f"found external CDN tags: {external_tags}"

    # Must contain required dark-mode dashboard sections.
    lower = html.lower()
    for stage_tok in ("s0", "s1", "s2"):
        assert stage_tok in lower
    for ratchet_tok in ("S0", "S1", "S2", "S3"):
        assert ratchet_tok in html
    assert "cost" in lower
    assert "delta" in lower
    assert "latency" in lower

    # Strict XSS safety: raw unescaped payload must NEVER appear anywhere in HTML.
    assert xss_payload not in html
    assert xss_payload.lower() not in lower


def test_render_html_report_accepts_single_manifest_and_none_receipts() -> None:
    html = render_html_report(_legacy_v20_manifest(), receipts=None)
    assert "</html>" in html.lower()
    assert "legacy/example" in html or "Legacy Example" in html


def test_benchmark_dry_run_receipt_schema() -> None:
    assert BENCH_SCRIPT.is_file(), f"missing benchmark script: {BENCH_SCRIPT}"

    proc = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--iterations", "50"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"

    data = json.loads(proc.stdout)
    assert data["schema_version"] == "ssdepot_bench_receipt.v1"
    assert data["iterations"] == 50

    benchmarks = data["benchmarks"]
    for key in (
        "s0_fast_path",
        "constitution_airlock_scan",
        "frontier_speculative",
        "frontier_distill",
        "frontier_visualize",
    ):
        assert key in benchmarks, f"missing benchmark key {key!r}"

    s0 = benchmarks["s0_fast_path"]
    for metric in ("p50_ms", "p95_ms", "p99_ms"):
        assert isinstance(s0[metric], (int, float))
        assert s0[metric] >= 0.0

    airlock = benchmarks["constitution_airlock_scan"]
    for metric in ("p50_ms", "p95_ms", "p99_ms"):
        assert isinstance(airlock[metric], (int, float))
        assert airlock[metric] >= 0.0
    assert isinstance(airlock["blocked_count"], int)
    assert airlock["blocked_count"] > 0

    viz = benchmarks["frontier_visualize"]
    for metric in ("ascii_ms", "mermaid_ms", "html_ms", "total_ms"):
        assert isinstance(viz[metric], (int, float))
        assert viz[metric] >= 0.0

    assert data["live_probe"]["status"] == "skipped"


def test_benchmark_live_probe_without_keys_reports_unavailable(tmp_path: Path) -> None:
    env = dict(os.environ)
    env.pop("JEV_API_KEY", None)
    env.pop("OPENROUTER_API_KEY", None)
    env.pop("JEV_BASE_URL", None)

    out_file = tmp_path / "bench_receipt.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(BENCH_SCRIPT),
            "--iterations",
            "10",
            "--live",
            "--out",
            str(out_file),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"

    data = json.loads(proc.stdout)
    assert data["schema_version"] == "ssdepot_bench_receipt.v1"
    assert data["live_probe"]["status"] == "INTELLIGENCE_UNAVAILABLE"

    assert out_file.is_file()
    file_data = json.loads(out_file.read_text(encoding="utf-8"))
    assert file_data == data


def _load_bench_module() -> Any:
    spec = importlib.util.spec_from_file_location("run_v020_bench_under_test", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_benchmark_frontier_speculative_with_real_signatures(monkeypatch: Any) -> None:
    spec_mod = types.ModuleType("smartscript_depot.frontier.speculative")

    class Race:
        def __init__(
            self,
            arms: Any,
            *,
            judge: Any = None,
            quorum: int = 1,
            timeout_s: float | None = None,
            cancel_losers: bool = True,
        ) -> None:
            self.arms = list(arms)
            self.judge = judge
            self.quorum = quorum
            self.timeout_s = timeout_s
            self.cancel_losers = cancel_losers

        def __call__(self, payload: Any, ctx: Any = None) -> dict[str, Any]:
            cancel_event = threading.Event()
            done_event = threading.Event()
            lock = threading.Lock()
            winners: list[Any] = []

            def _run_arm(arm: Any) -> None:
                res = arm(payload, cancel_event)
                if isinstance(res, dict) and res.get("ok"):
                    with lock:
                        winners.append(res)
                        if len(winners) >= self.quorum:
                            if self.cancel_losers:
                                cancel_event.set()
                            done_event.set()

            threads = [
                threading.Thread(target=_run_arm, args=(arm,), daemon=True)
                for arm in self.arms
            ]
            for thread in threads:
                thread.start()
            done_event.wait(timeout=self.timeout_s if self.timeout_s is not None else 5.0)
            for thread in threads:
                thread.join(timeout=1.0)
            return {
                "ok": len(winners) >= self.quorum,
                "winner": winners[0] if winners else None,
                "ctx": ctx,
            }

    class Speculate:
        def __init__(
            self,
            fast_arm: Any,
            deep_arm: Any,
            *,
            confidence_threshold: float = 0.85,
            judge: Any = None,
            timeout_s: float | None = None,
            parallel_launch: bool = True,
        ) -> None:
            self.fast_arm = fast_arm
            self.deep_arm = deep_arm
            self.confidence_threshold = confidence_threshold
            self.judge = judge
            self.timeout_s = timeout_s
            self.parallel_launch = parallel_launch

        def __call__(self, payload: Any, ctx: Any = None) -> dict[str, Any]:
            fast_cancel = threading.Event()
            deep_cancel = threading.Event()
            fast_done = threading.Event()
            lock = threading.Lock()
            results: dict[str, Any] = {}

            def _run_fast() -> None:
                res = self.fast_arm(payload, fast_cancel)
                with lock:
                    results["fast"] = res
                fast_done.set()

            def _run_deep() -> None:
                res = self.deep_arm(payload, deep_cancel)
                with lock:
                    results["deep"] = res

            t_fast = threading.Thread(target=_run_fast, daemon=True)
            t_deep = threading.Thread(target=_run_deep, daemon=True)
            t_fast.start()
            if self.parallel_launch:
                t_deep.start()
            fast_done.wait(timeout=self.timeout_s if self.timeout_s is not None else 5.0)
            fast_res = results.get("fast")
            confidence = float(fast_res.get("confidence", 0.0)) if isinstance(fast_res, dict) else 0.0
            accepted_fast = (
                isinstance(fast_res, dict)
                and bool(fast_res.get("ok"))
                and confidence >= self.confidence_threshold
            )
            if accepted_fast:
                deep_cancel.set()
            elif not self.parallel_launch:
                t_deep.start()
            t_fast.join(timeout=1.0)
            t_deep.join(timeout=1.0)
            deep_res = results.get("deep")
            return {
                "ok": bool(accepted_fast or (isinstance(deep_res, dict) and deep_res.get("ok"))),
                "source": "fast" if accepted_fast else "deep",
                "deep_cancelled": deep_cancel.is_set(),
                "ctx": ctx,
            }

    spec_mod.Race = Race
    spec_mod.Speculate = Speculate
    monkeypatch.setitem(sys.modules, "smartscript_depot.frontier.speculative", spec_mod)

    bench = _load_bench_module()
    res = bench._bench_frontier_speculative()

    assert res["status"] == "ok"
    assert res["speedup_x"] > 1.0
    assert res["sequential_ms"] > res["speculative_ms"]
    assert "race_ms" in res
    assert "speculate_ms" in res
    assert res["speculate_speedup_x"] > 1.0


def test_benchmark_frontier_distill_with_real_signatures(monkeypatch: Any) -> None:
    distill_mod = types.ModuleType("smartscript_depot.frontier.distill")

    @dataclass(frozen=True)
    class TraceEventV1:
        session_id: str
        step_op: str
        args_template: dict[str, Any]
        effect_row: tuple[str, ...] | list[str]
        latency_ms: float
        cost_usd: float
        ok: bool
        timestamp_utc: str

    def mine_repeated_motifs(
        events: Any,
        *,
        min_occurrences: int = 3,
        min_sessions: int = 2,
        min_ngram: int = 2,
        max_ngram: int = 6,
        expiry_days: int = 7,
        now_utc: str | None = None,
    ) -> list[dict[str, Any]]:
        del expiry_days, now_utc
        by_session: dict[str, list[str]] = {}
        for event in events:
            if not isinstance(event, TraceEventV1):
                raise TypeError(f"Expected TraceEventV1, got {type(event).__name__}")
            by_session.setdefault(event.session_id, []).append(event.step_op)

        counts: Counter[tuple[str, ...]] = Counter()
        sessions_by_ngram: dict[tuple[str, ...], set[str]] = {}
        for session_id, ops in by_session.items():
            max_len = min(max_ngram, len(ops))
            for n in range(min_ngram, max_len + 1):
                for idx in range(len(ops) - n + 1):
                    gram = tuple(ops[idx : idx + n])
                    counts[gram] += 1
                    sessions_by_ngram.setdefault(gram, set()).add(session_id)

        motifs: list[dict[str, Any]] = []
        for gram, occ in counts.items():
            sess = sessions_by_ngram[gram]
            if occ >= min_occurrences and len(sess) >= min_sessions:
                motifs.append({"steps": list(gram), "occurrences": occ, "sessions": sorted(sess)})
        return motifs

    def compile_motif_to_manifest(motif: Any, *, pack_id: str) -> dict[str, Any]:
        assert isinstance(pack_id, str) and pack_id
        return {
            "schema_version": "smartscript.v2.1",
            "id": pack_id,
            "steps": list(motif["steps"]),
        }

    distill_mod.TraceEventV1 = TraceEventV1
    distill_mod.mine_repeated_motifs = mine_repeated_motifs
    distill_mod.compile_motif_to_manifest = compile_motif_to_manifest
    monkeypatch.setitem(sys.modules, "smartscript_depot.frontier.distill", distill_mod)

    bench = _load_bench_module()
    res = bench._bench_frontier_distill()

    assert res["status"] == "ok"
    assert res["events_count"] >= 60
    assert res["motifs_found"] >= 1
    assert res["compiled_count"] >= 1
    assert res["events_per_sec"] > 0
