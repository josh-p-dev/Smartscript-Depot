"""Command-line interface for SmartScript Depot."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from smartscript_depot import __version__
from smartscript_depot.bridge.jsonrpc import JsonRpcServer, _local_doctor, _serialize_manifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry


def _emit(data: Any, *, as_json: bool, out: str | None = None) -> None:
    if as_json:
        rendered = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    elif isinstance(data, dict):
        rendered = "\n".join(f"{key}: {value}" for key, value in data.items())
    elif isinstance(data, list):
        rendered = "\n".join(str(item) for item in data)
    else:
        rendered = str(data)

    if out:
        out_path = Path(out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)


def _split_tokens(values: list[str] | None) -> tuple[str, ...]:
    if not values:
        return ()
    tokens: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)
    return tuple(tokens)


def _add_frontier_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    _add_frontier_analysis_subparsers(sub)
    _add_frontier_runtime_subparsers(sub)


def _add_frontier_analysis_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    verify_p = sub.add_parser("verify", help="Statically verify a SmartScript manifest.")
    verify_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    verify_p.add_argument("--allowed-effects", nargs="+", default=None, help="Allowed effect tags.")
    verify_p.add_argument("--max-cost", type=float, default=None, help="Maximum allowed USD cost.")
    verify_p.add_argument("--max-depth", type=int, default=32, help="Maximum call/recursion depth.")
    verify_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    verify_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    opt_p = sub.add_parser("optimize", help="Optimize a SmartScript expression via E-Graph saturation.")
    opt_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    opt_p.add_argument(
        "--profile",
        choices=("balanced", "min_cost", "min_latency", "fail_closed_security"),
        default="balanced",
        help="Optimization cost profile.",
    )
    opt_p.add_argument("--fuel", type=int, default=1000, help="E-Graph saturation fuel budget.")
    opt_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    opt_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    replay_p = sub.add_parser("replay", help="Fork and replay a recorded Merkle ledger run.")
    replay_p.add_argument("run_id", help="Recorded run ID to fork.")
    replay_p.add_argument("--ledger", required=True, help="Path to SQLite Merkle ledger database.")
    replay_p.add_argument("--fork-step", type=int, required=True, help="Zero-based step index to fork.")
    replay_p.add_argument("--override", default=None, help="Optional JSON counterfactual input override.")
    replay_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    replay_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    blame_p = sub.add_parser("blame", help="Run causal failure attribution on a recorded ledger run.")
    blame_p.add_argument("run_id", help="Recorded run ID to diagnose.")
    blame_p.add_argument("--ledger", required=True, help="Path to SQLite Merkle ledger database.")
    blame_p.add_argument("--exact-threshold", type=int, default=10, help="Max nodes for exact Shapley.")
    blame_p.add_argument("--samples", type=int, default=512, help="Monte Carlo sample count.")
    blame_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    blame_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")


def _add_frontier_runtime_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    evolve_p = sub.add_parser("evolve", help="Run MAP-Elites evolutionary DAG optimization.")
    evolve_p.add_argument("target", help="'default', pack URI (depot://...), or manifest path.")
    evolve_p.add_argument("--generations", type=int, default=5, help="Number of evolution generations.")
    evolve_p.add_argument("--offspring", type=int, default=4, help="Offspring generated per generation.")
    evolve_p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed.")
    evolve_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    evolve_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    graph_p = sub.add_parser("graph", help="Index, query, or wikilink an Obsidian vault knowledge graph.")
    graph_p.add_argument("vault_dir", help="Path to Obsidian vault directory.")
    graph_p.add_argument("--cone", default=None, help="Query string for PPR knowledge cone retrieval.")
    graph_p.add_argument("--allowed-scopes", nargs="+", default=None, help="Allowed scope tags.")
    graph_p.add_argument("--max-hops", type=int, default=3, help="Max graph traversal hops.")
    graph_p.add_argument("--budget-chars", type=int, default=8000, help="Character budget for cone.")
    graph_p.add_argument("--wikilink", action="store_true", help="Run auto-wikilink synthesis.")
    graph_p.add_argument("--dry-run", action="store_true", help="Preview wikilinks without writing.")
    graph_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    graph_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    crucible_p = sub.add_parser("crucible", help="Run the Live Crucible combinator verification harness.")
    crucible_p.add_argument(
        "--mode",
        choices=("s0_only", "live_api", "auto"),
        default="s0_only",
        help="Crucible execution mode.",
    )
    crucible_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    crucible_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    studio_p = sub.add_parser("studio", help="Launch the local SmartScript Depot Studio server.")
    studio_p.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    studio_p.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    studio_p.add_argument("--no-browser", action="store_true", help="Do not open a web browser automatically.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot",
        description="Composable 3-gear SmartScript runtime, DAG composer, and agentic engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute a SmartScript pack URI or file path.")
    run_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    run_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    run_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    list_p = sub.add_parser("list", help="List available SmartScript packs.")
    list_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    inspect_p = sub.add_parser("inspect", help="Inspect a resolved SmartScript manifest.")
    inspect_p.add_argument("uri", help="Pack URI (depot://...) or filesystem path.")
    inspect_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    explain_p = sub.add_parser("explain", help="Explain a SmartScript pack tree and inferred effects.")
    explain_p.add_argument("target", help="Pack URI (depot://...) or filesystem path.")
    explain_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("serve-rpc", help="Run newline-delimited JSON-RPC 2.0 server over stdio.")

    init_p = sub.add_parser("init", help="Initialize global SmartScript Depot configuration.")
    init_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    doctor_p = sub.add_parser("doctor", help="Run SmartScript Depot environment self-check.")
    doctor_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    do_p = sub.add_parser("do", help="Route an intent through the meta /do router.")
    do_p.add_argument("intent", nargs="?", default="", help="Intent string to route.")
    do_p.add_argument("--context", default="{}", help="JSON object passed as execution context.")
    do_p.add_argument("--read-only-leaf", action="store_true", help="Execute via S0 precision leaf bypass.")
    do_p.add_argument("--stage-demote", action="store_true", help="Immediately demote capability stage.")
    do_p.add_argument("--stage-status", action="store_true", help="Show current capability stage status.")
    do_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("mcp", help="Run Model Context Protocol (MCP) server over stdio.")

    viz_p = sub.add_parser("viz", help="Visualize a SmartScript pack as ASCII, Mermaid, or HTML.")
    viz_p.add_argument("pack_uri", help="Pack URI (depot://...) or filesystem path.")
    viz_p.add_argument(
        "--format",
        choices=("ascii", "mermaid", "html"),
        default="ascii",
        help="Output visualization format (default: ascii).",
    )
    viz_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    distill_p = sub.add_parser(
        "distill",
        help="Distill TraceEventV1 JSONL traces into a smartscript.v2.1 manifest.",
    )
    distill_p.add_argument("traces", help="Path to TraceEventV1 JSONL file.")
    distill_p.add_argument("--pack-id", default=None, help="Target pack ID for the distilled manifest.")
    distill_p.add_argument(
        "--min-occurrences",
        type=int,
        default=3,
        help="Minimum motif occurrence count (default: 3).",
    )
    distill_p.add_argument("--out", default=None, help="Optional output file path (UTF-8).")

    _add_frontier_subparsers(sub)

    return parser


def _cmd_verify(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.verification import VerificationPolicy, verify_manifest_static

    manifest = registry.load_manifest(args.target)
    allowed_tokens = _split_tokens(args.allowed_effects)
    policy = VerificationPolicy(
        allowed_effects=allowed_tokens or None,
        max_cost_usd=args.max_cost,
        max_depth=args.max_depth,
    )
    report = verify_manifest_static(
        manifest,
        policy=policy,
        manifest_loader=registry.load_manifest,
    )
    payload: dict[str, Any] = (
        report.to_dict()
        if args.json
        else {
            "ok": report.ok,
            "manifest_id": report.manifest_id,
            "effect_ok": report.effect_result.ok,
            "taint_ok": report.taint_result.ok,
            "bounds_ok": report.bounds_result.ok,
            "elapsed_ms": round(report.elapsed_ms, 3),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0 if report.ok else 1


def _cmd_optimize(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.optimizer import optimize_expr

    manifest = registry.load_manifest(args.target)
    expr: dict[str, Any]
    if isinstance(manifest.expr, dict):
        expr = manifest.expr
    elif len(manifest.steps) == 1:
        expr = {"op": "invoke", "kind": "local", "name": manifest.steps[0].id}
    else:
        expr = {
            "op": "pipe",
            "steps": [{"op": "invoke", "kind": "local", "name": step.id} for step in manifest.steps],
        }

    receipt = optimize_expr(expr, profile=args.profile, fuel=args.fuel)
    payload: dict[str, Any] = (
        receipt.to_dict()
        if args.json
        else {
            "accepted": receipt.accepted,
            "rolled_back": receipt.rolled_back,
            "profile": receipt.profile,
            "saturated": receipt.saturated,
            "saturation_iterations": receipt.saturation_iterations,
            "applied_rewrites": list(receipt.applied_rewrites),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0


def _make_replay_step_fn(step_id: str, orig_input: Any, orig_output: Any) -> Callable[[Any], Any]:
    def _step_fn(step_input: Any) -> Any:
        if step_input == orig_input:
            return orig_output
        return {"step_id": step_id, "input": step_input}

    return _step_fn


def _cmd_replay(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.ledger import (
        MerkleLedgerStore,
        ReplayStepSpec,
        TimeTravelReplayEngine,
    )

    has_override = args.override is not None
    override_val: Any = None
    if has_override:
        try:
            override_val = json.loads(args.override)
        except json.JSONDecodeError as exc:
            print(f"Invalid --override JSON: {exc}", file=sys.stderr)
            return 2

    with MerkleLedgerStore(args.ledger) as store:
        loaded = store.get_run(args.run_id, verify=True)
        if loaded is None:
            print(f"Run not found in ledger: {args.run_id}", file=sys.stderr)
            return 2
        _record, dag, orig_inputs, orig_outputs = loaded
        hash_to_step = {node.node_hash: node.step_id for node in dag.nodes}
        steps = [
            ReplayStepSpec(
                step_id=node.step_id,
                fn=_make_replay_step_fn(
                    node.step_id,
                    orig_inputs.get(node.step_index),
                    orig_outputs.get(node.step_index),
                ),
                op_id=node.step_id,
                effect_row=tuple(node.effect_row),
                idempotent=bool(node.idempotent),
                depends_on=tuple(hash_to_step[h] for h in node.parent_hashes if h in hash_to_step),
                cost_usd=float(node.cost_usd),
                provenance=str(node.provenance),
            )
            for node in dag.nodes
        ]
        engine = TimeTravelReplayEngine(store)
        if has_override:
            _recorded, diff_receipt = engine.fork_and_replay(
                args.run_id,
                args.fork_step,
                steps,
                counterfactual_input=override_val,
            )
        else:
            _recorded, diff_receipt = engine.fork_and_replay(
                args.run_id,
                args.fork_step,
                steps,
            )

    payload: dict[str, Any] = (
        diff_receipt.to_dict()
        if args.json
        else {
            "original_run_id": diff_receipt.original_run_id,
            "counterfactual_run_id": diff_receipt.counterfactual_run_id,
            "fork_step_index": diff_receipt.fork_step_index,
            "reused_step_indices": list(diff_receipt.reused_step_indices),
            "reexecuted_step_indices": list(diff_receipt.reexecuted_step_indices),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0


def _make_causal_step_fn(
    node_id: str,
    recorded_output: Any,
    cost_usd: float,
    latency_ms: float,
) -> Callable[[dict[str, Any], dict[str, Any]], Any]:
    from smartscript_depot.causal import StepOutcome

    failure_verdicts = {"VIOLATION", "ERROR", "TIMEOUT", "REJECTED"}
    failed = False
    verdict = "ALIGNED"
    if isinstance(recorded_output, dict):
        if recorded_output.get("ok") is False or recorded_output.get("failed") is True:
            failed = True
        raw_verdict = str(recorded_output.get("verdict", "")).upper()
        if raw_verdict in failure_verdicts:
            failed = True
            verdict = raw_verdict
        elif failed:
            verdict = "ERROR"

    def _fn(_parents: dict[str, Any], _ctx: dict[str, Any]) -> StepOutcome:
        return StepOutcome(
            node_id=node_id,
            ok=not failed,
            value=recorded_output,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            verdict=verdict,
        )

    return _fn


def _cmd_blame(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.causal import CausalDag, CausalStepNode, diagnose_dag_failure
    from smartscript_depot.ledger import MerkleLedgerStore

    with MerkleLedgerStore(args.ledger) as store:
        loaded = store.get_run(args.run_id, verify=True)
        if loaded is None:
            print(f"Run not found in ledger: {args.run_id}", file=sys.stderr)
            return 2
        record, dag, _orig_inputs, orig_outputs = loaded
        hash_to_step = {node.node_hash: node.step_id for node in dag.nodes}
        causal_steps = [
            CausalStepNode(
                id=node.step_id,
                fn=_make_causal_step_fn(
                    node.step_id,
                    orig_outputs.get(node.step_index),
                    float(node.cost_usd),
                    float(node.latency_ms),
                ),
                depends_on=tuple(hash_to_step[h] for h in node.parent_hashes if h in hash_to_step),
            )
            for node in dag.nodes
        ]

    causal_dag = CausalDag(dag_id=record.script_id or args.run_id, steps=causal_steps)
    receipt = diagnose_dag_failure(
        causal_dag,
        run_id=args.run_id,
        exact_threshold=args.exact_threshold,
        n_samples=args.samples,
    )
    payload: dict[str, Any] = (
        receipt.to_dict()
        if args.json
        else {
            "run_id": receipt.run_id,
            "dag_id": receipt.dag_id,
            "shapley_method": receipt.shapley_method,
            "original_node_count": receipt.original_node_count,
            "minimal_failing_subset": list(receipt.minimal_failing_subset),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0


def _cmd_evolve(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.evolution import (
        DagGenome,
        GeneStep,
        SmartScriptEvolver,
        build_default_seed_genome,
    )

    if args.target == "default":
        seeds = [build_default_seed_genome()]
    else:
        manifest = registry.load_manifest(args.target)
        if manifest.steps:
            gene_steps = tuple(
                GeneStep(
                    step_id=step.id,
                    op="s0_det",
                    effect_row="read_only",
                    params={"action": step.id},
                    depends_on=tuple(step.depends_on),
                )
                for step in manifest.steps
            )
            seeds = [DagGenome(genome_id=manifest.id, steps=gene_steps)]
        else:
            seeds = [build_default_seed_genome(genome_id=manifest.id)]

    evolver = SmartScriptEvolver(seed=args.seed, executor=DagExecutor(registry=registry))
    receipt = evolver.evolve(
        seeds,
        generations=args.generations,
        offspring_per_gen=args.offspring,
    )
    payload: dict[str, Any] = (
        receipt.to_dict()
        if args.json
        else {
            "seed": receipt.seed,
            "generations": receipt.generations,
            "population_evaluated": receipt.population_evaluated,
            "archive_size": receipt.archive_size,
            "qd_score": receipt.qd_score,
            "best_genome_id": receipt.best_genome_id,
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0


def _cmd_graph(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.context.knowledge_graph import ScopeGrant, VaultKnowledgeGraph
    from smartscript_depot.context.wikilink_engine import AutoWikilinkEngine

    allowed_scopes = _split_tokens(args.allowed_scopes)
    grant = (
        ScopeGrant(allowed_scopes=frozenset(allowed_scopes))
        if allowed_scopes
        else ScopeGrant(allow_all_scopes=True)
    )
    graph = VaultKnowledgeGraph(args.vault_dir, scope_grant=grant)
    graph.index()

    if args.cone is not None:
        receipt = graph.cone_retrieve(
            query=args.cone,
            max_hops=args.max_hops,
            budget_chars=args.budget_chars,
        )
        _emit(receipt.to_dict(), as_json=bool(args.json), out=args.out)
        return 0

    if args.wikilink:
        wiki_receipt = AutoWikilinkEngine(graph).apply(dry_run=bool(args.dry_run))
        _emit(wiki_receipt.to_dict(), as_json=bool(args.json), out=args.out)
        return 0

    nodes = graph.nodes
    orphans = [nid for nid, node in nodes.items() if not node.outgoing_note_ids and not node.backlinks]
    ranked_hubs = sorted(
        nodes.items(),
        key=lambda item: (-(len(item[1].outgoing_note_ids) + len(item[1].backlinks)), item[0]),
    )
    summary = {
        "vault_dir": str(graph.vault_root),
        "revision": graph.revision,
        "node_count": len(nodes),
        "orphan_count": len(orphans),
        "hub_notes": [nid for nid, _ in ranked_hubs[:5]],
        "note_ids": sorted(nodes),
    }
    _emit(summary, as_json=bool(args.json), out=args.out)
    return 0


def _cmd_crucible(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.frontier.live_crucible import LiveCrucibleRunner

    report = LiveCrucibleRunner().run(mode=args.mode)
    payload: dict[str, Any] = (
        report.to_dict()
        if args.json
        else {
            "mode": report.mode,
            "all_combinators_exercised": report.all_combinators_exercised,
            "failed_count": report.failed_count,
            "total": len(report.probes),
        }
    )
    _emit(payload, as_json=bool(args.json), out=args.out)
    return 0


def _cmd_studio(args: argparse.Namespace, _registry: PackRegistry) -> int:
    import webbrowser

    from smartscript_depot.studio.server import StudioServer

    server = StudioServer(host=args.host, port=args.port)
    if not args.no_browser:
        webbrowser.open(server.url)
    server.serve_forever()
    return 0


_FRONTIER_HANDLERS: dict[str, Callable[[argparse.Namespace, PackRegistry], int]] = {
    "verify": _cmd_verify,
    "optimize": _cmd_optimize,
    "replay": _cmd_replay,
    "blame": _cmd_blame,
    "evolve": _cmd_evolve,
    "graph": _cmd_graph,
    "crucible": _cmd_crucible,
    "studio": _cmd_studio,
}


def _cmd_run(args: argparse.Namespace, registry: PackRegistry) -> int:
    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2

    executor = DagExecutor(registry=registry)
    receipt = executor.execute(args.target, context=ctx)
    payload = receipt.to_dict() if hasattr(receipt, "to_dict") else receipt
    if args.json:
        _emit(payload, as_json=True)
    else:
        print(f"status: {payload.get('status')}")
        print(f"script_id: {payload.get('script_id')}")
        print(f"provenance: {payload.get('provenance')}")
        verdict = payload.get("verdict")
        if isinstance(verdict, dict):
            print(f"verdict: {verdict.get('verdict')}")
    return 0


def _cmd_list(args: argparse.Namespace, registry: PackRegistry) -> int:
    packs = registry.list_packs()
    if args.json:
        _emit({"packs": packs}, as_json=True)
    else:
        for pack in packs:
            if isinstance(pack, dict):
                print(pack.get("uri") or pack.get("id") or pack)
            else:
                print(pack)
    return 0


def _cmd_inspect(args: argparse.Namespace, registry: PackRegistry) -> int:
    manifest = registry.load_manifest(args.uri)
    payload = _serialize_manifest(manifest)
    _emit(payload, as_json=bool(args.json))
    return 0


def _cmd_explain(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.explain import explain_pack

    rendered = explain_pack(args.target)
    if args.json:
        _emit({"target": args.target, "explanation": rendered}, as_json=True)
    else:
        print(rendered)
    return 0


def _cmd_serve_rpc(_args: argparse.Namespace, registry: PackRegistry) -> int:
    server = JsonRpcServer(registry=registry)
    return server.serve_stdio()


def _cmd_init(args: argparse.Namespace, _registry: PackRegistry) -> int:
    try:
        from smartscript_depot.config.loader import init_global_config  # type: ignore[import-not-found]

        result = init_global_config()
        if isinstance(result, Path):
            if args.json:
                _emit({"ok": True, "path": str(result)}, as_json=True)
            else:
                _emit(str(result), as_json=False)
        else:
            _emit(result, as_json=args.json)
    except ImportError:
        payload = {
            "ok": True,
            "status": "skipped",
            "message": "Config package (smartscript_depot.config) is not installed; skipping global config init.",
        }
        if args.json:
            _emit(payload, as_json=True)
        else:
            print(payload["message"])
    return 0


def _cmd_doctor(args: argparse.Namespace, registry: PackRegistry) -> int:
    try:
        from smartscript_depot.config.loader import run_doctor  # type: ignore[import-not-found]

        report = run_doctor()
    except ImportError:
        report = _local_doctor(registry)
    _emit(report, as_json=args.json)
    return 0


def _cmd_do(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.meta.do_router import DoRouter
    from smartscript_depot.meta.stage_controller import StageController

    controller = StageController()
    if args.stage_status:
        payload = {
            "stage": controller.stage,
            "escape_rate": controller.escape_rate,
            "failure_rate": controller.failure_rate,
            "capability_gaps_logged": controller.capability_gaps_logged,
        }
        _emit(payload, as_json=args.json)
        return 0
    if args.stage_demote:
        payload = controller.demote(reason="cli_stage_demote")
        _emit(payload, as_json=args.json)
        return 0
    try:
        ctx = json.loads(args.context) if args.context else {}
    except json.JSONDecodeError as exc:
        print(f"Invalid --context JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx, dict):
        print("Invalid --context: expected a JSON object", file=sys.stderr)
        return 2
    router = DoRouter(registry=registry, stage_controller=controller)
    receipt = router.dispatch(
        args.intent,
        context=ctx,
        read_only_leaf=bool(args.read_only_leaf),
    )
    _emit(receipt, as_json=args.json)
    return 0


def _cmd_mcp(_args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.bridge.mcp_server import run_stdio_server

    return run_stdio_server()


def _cmd_viz(args: argparse.Namespace, registry: PackRegistry) -> int:
    from smartscript_depot.frontier.visualize import (
        render_ascii_tree,
        render_html_report,
        render_mermaid,
    )

    manifest = registry.load_manifest(args.pack_uri)
    manifest_data = _serialize_manifest(manifest)
    if args.format == "mermaid":
        rendered = render_mermaid(manifest_data)
    elif args.format == "html":
        rendered = render_html_report(manifest_data)
    else:
        rendered = render_ascii_tree(manifest_data)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


def _cmd_distill(args: argparse.Namespace, _registry: PackRegistry) -> int:
    from smartscript_depot.frontier.distill import (
        TraceEventV1,
        compile_motif_to_manifest,
        mine_repeated_motifs,
    )

    traces_path = Path(args.traces)
    if not traces_path.is_file():
        print(f"Trace file not found: {traces_path}", file=sys.stderr)
        return 2

    events: list[TraceEventV1] = []
    try:
        for line_no, raw_line in enumerate(
            traces_path.read_text(encoding="utf-8").splitlines(),
            start=1,
        ):
            stripped = raw_line.strip()
            if not stripped:
                continue
            row = json.loads(stripped)
            if not isinstance(row, dict):
                print(f"Invalid trace row on line {line_no}: expected JSON object", file=sys.stderr)
                return 2
            events.append(TraceEventV1.from_dict(row))
    except (json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
        print(f"Invalid trace input: {exc}", file=sys.stderr)
        return 2

    motifs = mine_repeated_motifs(events, min_occurrences=args.min_occurrences)
    if not motifs:
        print("No repeated motifs met the distillation thresholds.", file=sys.stderr)
        return 1

    top_motif = motifs[0]
    pack_id = args.pack_id or f"depot://distilled/{top_motif.motif_id}"
    result = compile_motif_to_manifest(top_motif, pack_id=pack_id)
    if result.action == "SECURITY_DISTILL_DENIED":
        reasons = "; ".join(result.security_reasons)
        print(f"Distillation denied by security gate: {reasons}", file=sys.stderr)
        return 2

    payload = result.manifest if result.manifest is not None else result.to_dict()
    rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


_COMMAND_HANDLERS: dict[str, Callable[[argparse.Namespace, PackRegistry], int]] = {
    "run": _cmd_run,
    "list": _cmd_list,
    "inspect": _cmd_inspect,
    "explain": _cmd_explain,
    "serve-rpc": _cmd_serve_rpc,
    "init": _cmd_init,
    "doctor": _cmd_doctor,
    "do": _cmd_do,
    "mcp": _cmd_mcp,
    "viz": _cmd_viz,
    "distill": _cmd_distill,
    **_FRONTIER_HANDLERS,
}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``smartscript-depot``."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    registry = PackRegistry()

    handler = _COMMAND_HANDLERS.get(args.command)
    if handler is not None:
        return handler(args, registry)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
