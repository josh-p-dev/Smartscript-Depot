"""Iconic progressive-disclosure facade for SmartScript-Depot."""

from __future__ import annotations

import contextlib
import copy
import json
import types
import uuid
import webbrowser
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self

if TYPE_CHECKING:
    from smartscript_depot.causal import CausalBlameReceiptV1
    from smartscript_depot.context.knowledge_graph import VaultKnowledgeGraph
    from smartscript_depot.core.dag import DagManifest
    from smartscript_depot.core.registry import PackRegistry
    from smartscript_depot.core.verdicts import SmartScriptRunReceipt
    from smartscript_depot.evolution import EvolutionReceiptV1
    from smartscript_depot.frontier.live_crucible import LiveCrucibleReportV1
    from smartscript_depot.ledger import MerkleLedgerStore, TimeTravelDiffReceiptV1
    from smartscript_depot.optimizer import OptimizationReceiptV1
    from smartscript_depot.runtime_async import StreamEventV1
    from smartscript_depot.studio.server import StudioServer
    from smartscript_depot.verification import StaticVerificationReport

_UNSET: Any = object()

__all__ = ["Depot"]


def _try_build_router() -> Any:
    """Lazily construct CapabilityRouter; fail open to None if unavailable."""
    try:
        from smartscript_depot.config.router import CapabilityRouter

        return CapabilityRouter()
    except Exception:  # noqa: BLE001
        return None


def _synthesize_expr_from_manifest(manifest: DagManifest) -> dict[str, Any]:
    """Build a canonical pipe expression when a manifest defines steps without expr."""
    steps_expr: list[dict[str, Any]] = []
    for step in manifest.steps:
        steps_expr.append(
            {
                "op": "invoke",
                "id": step.id,
                "kind": step.kind,
                "ref": step.ref or step.id,
                "params": copy.deepcopy(step.params),
            }
        )
    if not steps_expr:
        return {"op": "identity"}
    if len(steps_expr) == 1:
        return steps_expr[0]
    return {"op": "pipe", "steps": steps_expr}


def _extract_manifest_id(target: Any) -> str:
    """Resolve a human-readable script identifier for receipts."""
    if isinstance(target, str):
        return target
    if isinstance(target, Path):
        return target.stem or str(target)
    if isinstance(target, Mapping):
        for key in ("id", "uri", "name"):
            val = target.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return "anonymous"
    for attr in ("id", "name", "op"):
        val = getattr(target, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return type(target).__name__


class Depot:
    """Progressive-disclosure facade unifying all SmartScript-Depot capabilities."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        registry: PackRegistry | None = None,
        router: Any | None = None,
        ledger: Any | str | Path | None = None,
        verify: bool = False,
        optimize: str | None = None,
        native_s0: str = "auto",
        discover_plugins: bool = True,
    ) -> None:
        self._registry = registry
        self._discover_plugins = bool(discover_plugins)
        self._router = router
        self._router_initialized = router is not None
        self._ledger_arg = ledger
        self._ledger_instance: MerkleLedgerStore | None = None
        self._owns_ledger = False
        self._verify_default = bool(verify)
        self._optimize_default = optimize
        self._native_s0 = native_s0
        self._studio_servers: list[StudioServer] = []

    @property
    def registry(self) -> PackRegistry:
        """Return the shared PackRegistry, constructing it lazily on first access."""
        if self._registry is None:
            from smartscript_depot.core.registry import PackRegistry

            self._registry = PackRegistry(discover_plugins=self._discover_plugins)
        return self._registry

    @property
    def router(self) -> Any:
        """Return the CapabilityRouter (lazily constructed, failing open to None)."""
        if not self._router_initialized:
            self._router = _try_build_router()
            self._router_initialized = True
        return self._router

    @property
    def ledger(self) -> MerkleLedgerStore | None:
        """Return the configured MerkleLedgerStore, if any."""
        if self._ledger_instance is None and self._ledger_arg is not None:
            self._ledger_instance, self._owns_ledger = self._coerce_ledger(self._ledger_arg)
        return self._ledger_instance

    @staticmethod
    def _coerce_ledger(
        ledger: Any | str | Path | None,
    ) -> tuple[MerkleLedgerStore | None, bool]:
        if ledger is None:
            return None, False
        from smartscript_depot.ledger import MerkleLedgerStore

        if isinstance(ledger, MerkleLedgerStore):
            return ledger, False
        if isinstance(ledger, (str, Path)):
            return MerkleLedgerStore(ledger), True
        return ledger, False

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close any owned ledger store and stop any studio servers started by this Depot."""
        for server in self._studio_servers:
            with contextlib.suppress(Exception):
                server.stop()
        self._studio_servers.clear()
        if self._owns_ledger and self._ledger_instance is not None:
            with contextlib.suppress(Exception):
                self._ledger_instance.close()
            self._ledger_instance = None
            self._owns_ledger = False

    # ------------------------------------------------------------------
    # Internal resolution helpers
    # ------------------------------------------------------------------

    def _resolve_manifest(self, target: Any) -> DagManifest:
        from smartscript_depot.core.dag import DagManifest

        if isinstance(target, DagManifest):
            return target
        if isinstance(target, Mapping):
            return DagManifest.from_dict(dict(target))
        if isinstance(target, Path):
            return self.registry.load_manifest(str(target), resolve_inheritance=True)
        if isinstance(target, str):
            return self.registry.load_manifest(target, resolve_inheritance=True)
        msg = f"Cannot resolve manifest from {type(target).__name__}"
        raise TypeError(msg)

    def _is_comb(self, target: Any) -> bool:
        from smartscript_depot.core.algebra import Comb

        return isinstance(target, Comb)

    def _resolve_expr(self, target: Any) -> dict[str, Any]:
        if self._is_comb(target):
            expr_dict = getattr(target, "_expr_dict", None)
            if isinstance(expr_dict, Mapping):
                return copy.deepcopy(dict(expr_dict))
            return {"op": "invoke", "ref": getattr(target, "op", "comb")}
        if isinstance(target, Mapping):
            if isinstance(target.get("expr"), Mapping):
                return copy.deepcopy(dict(target["expr"]))
            if "op" in target and "steps" not in target:
                return copy.deepcopy(dict(target))
        manifest = self._resolve_manifest(target)
        if isinstance(manifest.expr, Mapping):
            return copy.deepcopy(dict(manifest.expr))
        return _synthesize_expr_from_manifest(manifest)

    def _make_violation_receipt(
        self,
        script_id: str,
        report: StaticVerificationReport,
    ) -> SmartScriptRunReceipt:
        from smartscript_depot.core.verdicts import (
            AlignmentVerdict,
            ConstitutionalVerdictV1,
            SmartScriptRunReceipt,
        )

        verdict = ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="halt",
            provenance="static_verification_failed",
        )
        receipt = SmartScriptRunReceipt(
            script_id=script_id,
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            status="halted",
            provenance="static_verification_failed",
            verdict=verdict,
            step_receipts=[],
            outputs={"verification": report.to_dict()},
        )
        receipt.sign()
        return receipt

    def _run_comb(self, comb: Any, context: dict[str, Any] | None) -> SmartScriptRunReceipt:
        from smartscript_depot.core.algebra import ExecContext
        from smartscript_depot.core.verdicts import (
            ALIGNMENT_VERDICTS,
            AlignmentVerdict,
            ConstitutionalVerdictV1,
            SmartScriptRunReceipt,
        )

        payload = dict(context or {})
        exec_ctx = ExecContext(router=self.router)
        res = comb(payload, exec_ctx)
        raw_verdict = str(getattr(res, "verdict", AlignmentVerdict.ALIGNED.value))
        verdict_val = (
            raw_verdict
            if raw_verdict in ALIGNMENT_VERDICTS
            else AlignmentVerdict.ALIGNED.value
        )
        g8_action = "halt" if verdict_val == AlignmentVerdict.VIOLATION.value else "proceed"
        verdict = ConstitutionalVerdictV1(
            verdict=verdict_val,
            g8_action=g8_action,
            provenance=str(getattr(res, "provenance", "s0_deterministic")),
        )
        step_id = str(getattr(comb, "op", "comb"))
        receipt = SmartScriptRunReceipt(
            script_id=step_id,
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            status="ok" if getattr(res, "ok", True) else "error",
            provenance=str(getattr(res, "provenance", "s0_deterministic")),
            verdict=verdict,
            step_receipts=[
                {
                    "step_id": step_id,
                    "status": "ok" if getattr(res, "ok", True) else "error",
                    "verdict": verdict_val,
                    "latency_ms": float(getattr(res, "latency_ms", 0.0)),
                    "cost_usd": float(getattr(res, "cost_usd", 0.0)),
                    "error": getattr(res, "error", None),
                }
            ],
            outputs={"result": getattr(res, "value", None)},
        )
        receipt.sign()
        return receipt

    def _record_receipt_in_ledger(
        self,
        store: MerkleLedgerStore,
        receipt: SmartScriptRunReceipt,
        context: dict[str, Any] | None,
    ) -> None:
        from smartscript_depot.ledger import ExecutionMerkleDAG, MerkleNode, sha256_digest

        dag = ExecutionMerkleDAG(run_id=receipt.run_id)
        step_inputs: dict[int, Any] = {}
        step_outputs: dict[int, Any] = {}
        steps = receipt.step_receipts or [
            {
                "step_id": receipt.script_id or "step_0",
                "status": receipt.status,
                "provenance": receipt.provenance,
            }
        ]
        prev_hash: str | None = None
        prev_output: Any = dict(context or {})

        for idx, step in enumerate(steps):
            step_id = str(step.get("step_id") or step.get("id") or f"step_{idx}")
            step_in = prev_output
            step_out = (
                receipt.outputs.get(step_id)
                if step_id in receipt.outputs
                else dict(step)
            )
            parent_hashes = (prev_hash,) if prev_hash is not None else ()
            node = MerkleNode.create(
                step_index=idx,
                step_id=step_id,
                input_hash=sha256_digest(step_in),
                op_hash=sha256_digest({"step_id": step_id, "script_id": receipt.script_id}),
                effect_row=("read_only",),
                output_hash=sha256_digest(step_out),
                parent_hashes=parent_hashes,
                idempotent=True,
                latency_ms=float(step.get("latency_ms", 0.0)),
                cost_usd=float(step.get("cost_usd", 0.0)),
                provenance=str(step.get("provenance") or receipt.provenance or "s0_deterministic"),
                metadata={"status": str(step.get("status", "ok"))},
            )
            dag.append(node)
            step_inputs[idx] = step_in
            step_outputs[idx] = step_out
            prev_hash = node.node_hash
            prev_output = step_out

        store.put_run(
            dag,
            script_id=receipt.script_id,
            step_inputs=step_inputs,
            step_outputs=step_outputs,
            metadata={"status": receipt.status, "provenance": receipt.provenance},
        )
        receipt.outputs["merkle_root_hash"] = dag.root_hash
        receipt.sign()

    # ------------------------------------------------------------------
    # 12 Progressive-Disclosure Methods
    # ------------------------------------------------------------------

    def do(
        self,
        intent: str,
        *,
        context: dict[str, Any] | None = None,
        read_only_leaf: bool = False,
    ) -> dict[str, Any]:
        """Route a natural-language or pack intent through DoRouter."""
        from smartscript_depot.meta.do_router import DoRouter

        do_router = DoRouter(registry=self.registry)
        return do_router.dispatch(
            intent,
            context=context,
            read_only_leaf=read_only_leaf,
        )

    def run(
        self,
        target: Any,
        context: dict[str, Any] | None = None,
        *,
        verify: bool | None = None,
        optimize: str | None = None,
        record: bool | None = None,
    ) -> SmartScriptRunReceipt:
        """Execute a URI, path, DagManifest, mapping, or Comb with optional verify/optimize/ledger."""
        effective_verify = self._verify_default if verify is None else bool(verify)
        effective_optimize = self._optimize_default if optimize is None else optimize

        if effective_verify:
            report = self.verify(target)
            if not report.ok:
                return self._make_violation_receipt(_extract_manifest_id(target), report)

        if self._is_comb(target):
            receipt = self._run_comb(target, context)
        else:
            from smartscript_depot.core.executor import DagExecutor

            manifest = self._resolve_manifest(target)
            if effective_optimize is not None:
                opt_receipt = self.optimize(manifest, profile=effective_optimize)
                manifest = copy.deepcopy(manifest)
                manifest.expr = copy.deepcopy(opt_receipt.selected_expr)

            executor = DagExecutor(registry=self.registry, router=self.router)
            receipt = executor.execute(manifest, context=context)

        store = self.ledger
        if store is not None and record is not False:
            self._record_receipt_in_ledger(store, receipt, context)
        return receipt

    async def stream(
        self,
        target: Any,
        payload: Any = None,
        *,
        context: Any | None = None,
        governor: Any | None = None,
    ) -> AsyncIterator[StreamEventV1]:
        """Stream StreamEventV1 events from an AsyncComb, sync Comb, or manifest target."""
        from smartscript_depot.core.algebra import Comb, ExecContext, compile_expr
        from smartscript_depot.runtime_async import (
            AdaptiveBackpressureGovernor,
            AsyncComb,
            AsyncExecContext,
            lift_sync_comb,
        )

        if isinstance(target, AsyncComb):
            async_comb: AsyncComb[Any, Any] = target
        elif isinstance(target, Comb):
            async_comb = lift_sync_comb(target)
        else:
            manifest = self._resolve_manifest(target)
            if isinstance(manifest.expr, Mapping):
                sync_comb = compile_expr(manifest.expr)
                async_comb = lift_sync_comb(sync_comb)
            else:
                def _run_manifest(inp: Any) -> Any:
                    ctx_dict = inp if isinstance(inp, dict) else {"payload": inp}
                    return self.run(manifest, context=ctx_dict).to_dict()

                async_comb = AsyncComb(
                    _run_manifest,
                    op=manifest.id or manifest.name or "manifest",
                    node_id=manifest.id or manifest.name or "manifest",
                )

        if isinstance(context, AsyncExecContext):
            async_ctx = context
        else:
            exec_ctx = (
                context
                if isinstance(context, ExecContext)
                else ExecContext(router=self.router)
            )
            effective_governor = (
                governor if governor is not None else AdaptiveBackpressureGovernor()
            )
            async_ctx = AsyncExecContext(exec_ctx=exec_ctx, governor=effective_governor)

        async for event in async_comb.astream(payload, async_ctx):
            yield event

    def verify(  # noqa: PLR0913
        self,
        target: Any,
        *,
        allowed_effects: Sequence[str] | None = None,
        max_cost_usd: float | None = None,
        max_depth: int = 32,
        max_s2_calls: int | None = None,
        initial_taint: Sequence[str] | None = None,
    ) -> StaticVerificationReport:
        """Run static effect, taint, and bounds verification on a target."""
        from smartscript_depot.verification import (
            TAINT_UNTRUSTED_EXTERNAL,
            VerificationPolicy,
            verify_manifest_static,
        )

        policy = VerificationPolicy(
            allowed_effects=tuple(allowed_effects) if allowed_effects is not None else None,
            initial_taint=(
                tuple(initial_taint)
                if initial_taint is not None
                else (TAINT_UNTRUSTED_EXTERNAL,)
            ),
            max_depth=max_depth,
            max_cost_usd=max_cost_usd,
            max_s2_calls=max_s2_calls,
        )

        if self._is_comb(target):
            expr_dict = getattr(target, "_expr_dict", None)
            manifest_obj: Any = {
                "id": getattr(target, "op", "comb"),
                "expr": copy.deepcopy(dict(expr_dict))
                if isinstance(expr_dict, Mapping)
                else {"op": "invoke", "ref": getattr(target, "op", "comb")},
            }
        elif isinstance(target, str) and target.startswith("depot://"):
            manifest_obj = self.registry.load_manifest(target, resolve_inheritance=True)
        else:
            manifest_obj = target

        def _loader(uri: str) -> Any:
            return self.registry.load_manifest(uri, resolve_inheritance=True)

        return verify_manifest_static(
            manifest_obj,
            policy=policy,
            manifest_loader=_loader,
        )

    def optimize(
        self,
        target: Any,
        *,
        profile: str = "balanced",
        test_inputs: Sequence[Any] = (),
        fuel: int | None = 1000,
    ) -> OptimizationReceiptV1:
        """Optimize a target expression via E-Graph equality saturation."""
        from smartscript_depot.optimizer import optimize_expr

        expr = self._resolve_expr(target)
        return optimize_expr(
            expr,
            profile=profile,  # type: ignore[arg-type]
            test_inputs=test_inputs,
            fuel=fuel,
        )

    def distill(  # noqa: PLR0913
        self,
        traces: str | Path | Sequence[Any],
        *,
        pack_id: str | None = None,
        min_occurrences: int = 3,
        min_sessions: int = 2,
        min_ngram: int = 2,
        max_ngram: int = 6,
    ) -> Any:
        """Mine repeated motifs from execution traces and compile the top motif."""
        from smartscript_depot.frontier import (
            compile_motif_to_manifest,
            mine_repeated_motifs,
        )

        events: list[Any]
        if isinstance(traces, (str, Path)):
            path = Path(traces)
            events = [
                json.loads(line)
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        else:
            events = list(traces)

        motifs = mine_repeated_motifs(
            events,
            min_occurrences=min_occurrences,
            min_sessions=min_sessions,
            min_ngram=min_ngram,
            max_ngram=max_ngram,
        )
        if not motifs:
            return None
        resolved_pack_id = pack_id or f"distilled/{motifs[0].motif_id[:12]}"
        return compile_motif_to_manifest(motifs[0], pack_id=resolved_pack_id)

    def replay(  # noqa: PLR0913
        self,
        run_id: str,
        fork_step: int,
        *,
        override: Any = _UNSET,
        steps: Sequence[Any] | None = None,
        override_fn: Callable[[Any], Any] | None = None,
        ledger: Any | str | Path | None = None,
    ) -> TimeTravelDiffReceiptV1:
        """Fork a recorded run at fork_step and return a signed TimeTravelDiffReceiptV1."""
        from smartscript_depot.ledger import ReplayStepSpec, TimeTravelReplayEngine

        store, owned = self._coerce_ledger(ledger) if ledger is not None else (self.ledger, False)
        if store is None:
            msg = "No MerkleLedgerStore configured; pass ledger=... or configure Depot(ledger=...)"
            raise ValueError(msg)

        try:
            replay_steps: list[ReplayStepSpec]
            if steps is not None:
                replay_steps = list(steps)
            else:
                loaded = store.get_run(run_id, verify=True)
                if loaded is None:
                    msg = f"Run not found in ledger: {run_id}"
                    raise KeyError(msg)
                _, dag, _, orig_outputs = loaded
                replay_steps = []
                for idx, node in enumerate(dag.nodes):
                    recorded_out = orig_outputs.get(idx)

                    def _make_step_fn(
                        saved: Any,
                        s_id: str,
                    ) -> Callable[[Any], Any]:
                        def _fn(inp: Any) -> Any:
                            if isinstance(saved, dict) and isinstance(inp, dict):
                                return {**saved, "replayed_input": inp}
                            return inp if inp is not None else saved

                        _fn.__name__ = f"replay_{s_id}"
                        return _fn

                    replay_steps.append(
                        ReplayStepSpec(
                            step_id=node.step_id,
                            fn=_make_step_fn(recorded_out, node.step_id),
                            op_id=node.step_id,
                            effect_row=tuple(node.effect_row),
                            idempotent=bool(node.idempotent),
                            cost_usd=float(node.cost_usd),
                            provenance=node.provenance,
                        )
                    )

            engine = TimeTravelReplayEngine(store)
            _, diff_receipt = engine.fork_and_replay(
                run_id,
                fork_step,
                replay_steps,
                counterfactual_input=override,
                override_fn=override_fn,
            )
            return diff_receipt
        finally:
            if owned:
                store.close()

    def blame(  # noqa: PLR0913
        self,
        run_id: str,
        *,
        dag: Any | None = None,
        ledger: Any | str | Path | None = None,
        context: dict[str, Any] | None = None,
        exact_threshold: int = 10,
        n_samples: int = 256,
        seed: int = 42,
    ) -> CausalBlameReceiptV1:
        """Diagnose a DAG failure via counterfactual interventions and Shapley attribution."""
        from smartscript_depot.causal import (
            CausalDag,
            CausalStepNode,
            diagnose_dag_failure,
        )

        if dag is not None:
            return diagnose_dag_failure(
                dag,
                context=context,
                exact_threshold=exact_threshold,
                n_samples=n_samples,
                seed=seed,
                run_id=run_id,
            )

        store, owned = self._coerce_ledger(ledger) if ledger is not None else (self.ledger, False)
        if store is None:
            msg = "No MerkleLedgerStore configured; pass dag=... or ledger=..."
            raise ValueError(msg)

        try:
            loaded = store.get_run(run_id, verify=True)
            if loaded is None:
                msg = f"Run not found in ledger: {run_id}"
                raise KeyError(msg)
            _, merkle_dag, _, orig_outputs = loaded
            hash_to_id = {n.node_hash: n.step_id for n in merkle_dag.nodes}
            causal_nodes: list[CausalStepNode] = []
            for idx, node in enumerate(merkle_dag.nodes):
                deps = tuple(
                    hash_to_id[p] for p in node.parent_hashes if p in hash_to_id
                )
                step_out = orig_outputs.get(idx)
                status = str(node.metadata.get("status", "ok"))
                step_ok = status not in {"error", "failed", "halted"}
                if isinstance(step_out, Mapping) and step_out.get("ok") is False:
                    step_ok = False

                def _make_causal_fn(
                    ok_val: bool,
                    out_val: Any,
                    cost_val: float,
                    lat_val: float,
                ) -> Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]:
                    def _fn(
                        parent_outputs: dict[str, Any],
                        _ctx: dict[str, Any],
                    ) -> dict[str, Any]:
                        parent_failed = any(
                            not getattr(p, "ok", True) for p in parent_outputs.values()
                        )
                        effective_ok = ok_val and not parent_failed
                        return {
                            "ok": effective_ok,
                            "value": out_val,
                            "cost_usd": cost_val,
                            "latency_ms": lat_val,
                            "verdict": "ALIGNED" if effective_ok else "ERROR",
                        }

                    return _fn

                causal_nodes.append(
                    CausalStepNode(
                        id=node.step_id,
                        fn=_make_causal_fn(
                            step_ok,
                            step_out,
                            float(node.cost_usd),
                            float(node.latency_ms),
                        ),
                        depends_on=deps,
                        healthy_baseline={
                            "ok": True,
                            "value": step_out,
                            "cost_usd": 0.0,
                            "latency_ms": 0.0,
                            "verdict": "ALIGNED",
                        },
                    )
                )

            causal_dag = CausalDag(dag_id=run_id, steps=causal_nodes)
            return diagnose_dag_failure(
                causal_dag,
                context=context,
                exact_threshold=exact_threshold,
                n_samples=n_samples,
                seed=seed,
                run_id=run_id,
            )
        finally:
            if owned:
                store.close()

    def evolve(
        self,
        target: Any = None,
        *,
        generations: int = 10,
        offspring_per_gen: int = 4,
        seed: int = 42,
        blame_receipt: Any = None,
    ) -> EvolutionReceiptV1:
        """Evolve a DAG genome population with MAP-Elites and return EvolutionReceiptV1."""
        from smartscript_depot.core.executor import DagExecutor
        from smartscript_depot.evolution import (
            DagGenome,
            GeneStep,
            SmartScriptEvolver,
            build_default_seed_genome,
        )

        _ = blame_receipt
        seeds: list[DagGenome]
        if target is None:
            seeds = [build_default_seed_genome()]
        elif isinstance(target, DagGenome):
            seeds = [target]
        elif isinstance(target, Sequence) and not isinstance(target, (str, bytes)) and all(
            isinstance(item, DagGenome) for item in target
        ):
            seeds = list(target)
        else:
            manifest = self._resolve_manifest(target)
            if manifest.steps:
                gene_steps = tuple(
                    GeneStep(
                        step_id=s.id,
                        op="s0_det" if s.kind == "det" else s.kind,
                        effect_row="read_only",
                        params=copy.deepcopy(s.params),
                        depends_on=tuple(s.depends_on),
                    )
                    for s in manifest.steps
                )
                seeds = [
                    DagGenome(
                        genome_id=manifest.id or manifest.name or "evolved/seed",
                        steps=gene_steps,
                    )
                ]
            else:
                seeds = [build_default_seed_genome()]

        executor = DagExecutor(registry=self.registry, router=self.router)
        evolver = SmartScriptEvolver(seed=seed, executor=executor)
        return evolver.evolve(
            seeds,
            generations=generations,
            offspring_per_gen=offspring_per_gen,
        )

    def graph(
        self,
        vault_dir: str | Path,
        *,
        allowed_scopes: Sequence[str] | None = None,
        airlock_mode: str = "redact",
        auto_index: bool = True,
    ) -> VaultKnowledgeGraph:
        """Build (and optionally index) a VaultKnowledgeGraph over vault_dir."""
        from smartscript_depot.context.knowledge_graph import (
            ScopeGrant,
            VaultKnowledgeGraph,
        )

        grant = (
            ScopeGrant(allowed_scopes=frozenset(allowed_scopes))
            if allowed_scopes is not None
            else ScopeGrant(allow_all_scopes=True)
        )
        vkg = VaultKnowledgeGraph(
            vault_dir,
            scope_grant=grant,
            airlock_mode=airlock_mode,
        )
        if auto_index and Path(vault_dir).is_dir():
            vkg.index()
        return vkg

    def crucible(
        self,
        *,
        mode: Literal["s0_only", "live_api", "auto"] = "s0_only",
    ) -> LiveCrucibleReportV1:
        """Run the Live Crucible verification harness across all 8 combinators."""
        from smartscript_depot.frontier.live_crucible import LiveCrucibleRunner

        return LiveCrucibleRunner().run(mode=mode)

    def studio(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        open_browser: bool = False,
        start: bool = False,
    ) -> StudioServer:
        """Construct (and optionally start) a loopback StudioServer."""
        from smartscript_depot.core.executor import DagExecutor
        from smartscript_depot.studio.api import StudioAPI
        from smartscript_depot.studio.server import StudioServer

        executor = DagExecutor(registry=self.registry, router=self.router)
        api = StudioAPI(registry=self.registry, executor=executor)
        server = StudioServer(host=host, port=port, api=api)
        self._studio_servers.append(server)
        if start or open_browser:
            server.start_background()
            if open_browser:
                webbrowser.open(server.url)
        return server
