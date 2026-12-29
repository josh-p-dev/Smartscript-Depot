"""Time-Travel Counterfactual Replay Engine for Execution Merkle DAGs.

Pure Python 3.11+ standard-library implementation providing deterministic run
recording, causal-cone counterfactual forking with cryptographic prefix
inclusion proofs, and HMAC-signed :class:`TimeTravelDiffReceiptV1` receipts.
"""

from __future__ import annotations

import dataclasses
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from smartscript_depot.core.verdicts import (
    compute_hmac_signature,
    verify_hmac_signature,
)
from smartscript_depot.ledger.merkle import (
    ExecutionMerkleDAG,
    MerkleIntegrityError,
    MerkleNode,
    normalize_effect_row,
    sha256_digest,
)
from smartscript_depot.ledger.store import (
    MerkleLedgerStore,
    is_memoizable,
)

DIFF_RECEIPT_SCHEMA_VERSION = "time_travel_diff_receipt.v1"

_UNSET: Any = object()

__all__ = [
    "DIFF_RECEIPT_SCHEMA_VERSION",
    "RecordedRun",
    "ReplayStepSpec",
    "StepDiff",
    "TimeTravelDiffReceiptV1",
    "TimeTravelReplayEngine",
]


@dataclass(frozen=True)
class ReplayStepSpec:
    """Declarative specification for a single step in a replayable pipeline or DAG."""

    step_id: str
    fn: Callable[[Any], Any]
    op_id: str = ""
    op_expr: Mapping[str, Any] | None = None
    effect_row: tuple[str, ...] = ("read_only",)
    idempotent: bool = False
    depends_on: tuple[str, ...] = ()
    cost_usd: float = 0.0
    provenance: str = "s0_deterministic"

    def compute_op_hash(self, *, override_tag: str = "") -> str:
        """Compute deterministic SHA-256 operation digest for this step."""
        payload = {
            "op_id": self.op_id or self.step_id,
            "op_expr": self.op_expr,
            "effect_row": list(normalize_effect_row(self.effect_row)),
            "idempotent": bool(self.idempotent),
            "override_tag": override_tag,
        }
        return sha256_digest(payload)


@dataclass(frozen=True)
class RecordedRun:
    """Result of recording or replaying an execution DAG run."""

    run_id: str
    script_id: str
    dag: ExecutionMerkleDAG
    root_hash: str
    step_inputs: dict[int, Any]
    step_outputs: dict[int, Any]
    cache_hits: tuple[int, ...]
    executed_steps: tuple[int, ...]
    total_latency_ms: float
    total_cost_usd: float
    final_output: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "script_id": self.script_id,
            "dag": self.dag.to_dict(),
            "root_hash": self.root_hash,
            "step_inputs": {str(k): v for k, v in self.step_inputs.items()},
            "step_outputs": {str(k): v for k, v in self.step_outputs.items()},
            "cache_hits": list(self.cache_hits),
            "executed_steps": list(self.executed_steps),
            "total_latency_ms": float(self.total_latency_ms),
            "total_cost_usd": float(self.total_cost_usd),
            "final_output": self.final_output,
        }


@dataclass(frozen=True)
class StepDiff:
    """Per-step comparison between an original run and a counterfactual replay."""

    step_index: int
    step_id: str
    reused_from_merkle: bool
    in_causal_cone: bool
    original_node_hash: str
    counterfactual_node_hash: str
    original_output_hash: str
    counterfactual_output_hash: str
    output_changed: bool
    original_output: Any
    counterfactual_output: Any
    latency_delta_ms: float
    cost_delta_usd: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "step_id": self.step_id,
            "reused_from_merkle": self.reused_from_merkle,
            "in_causal_cone": self.in_causal_cone,
            "original_node_hash": self.original_node_hash,
            "counterfactual_node_hash": self.counterfactual_node_hash,
            "original_output_hash": self.original_output_hash,
            "counterfactual_output_hash": self.counterfactual_output_hash,
            "output_changed": self.output_changed,
            "original_output": self.original_output,
            "counterfactual_output": self.counterfactual_output,
            "latency_delta_ms": float(self.latency_delta_ms),
            "cost_delta_usd": float(self.cost_delta_usd),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepDiff:
        return cls(
            step_index=int(data["step_index"]),
            step_id=str(data["step_id"]),
            reused_from_merkle=bool(data["reused_from_merkle"]),
            in_causal_cone=bool(data["in_causal_cone"]),
            original_node_hash=str(data["original_node_hash"]),
            counterfactual_node_hash=str(data["counterfactual_node_hash"]),
            original_output_hash=str(data["original_output_hash"]),
            counterfactual_output_hash=str(data["counterfactual_output_hash"]),
            output_changed=bool(data["output_changed"]),
            original_output=data.get("original_output"),
            counterfactual_output=data.get("counterfactual_output"),
            latency_delta_ms=float(data.get("latency_delta_ms", 0.0)),
            cost_delta_usd=float(data.get("cost_delta_usd", 0.0)),
        )


@dataclass
class TimeTravelDiffReceiptV1:
    """HMAC-signed cryptographic diff receipt for a time-travel counterfactual replay."""

    original_run_id: str = ""
    counterfactual_run_id: str = ""
    script_id: str = ""
    fork_step_index: int = 0
    fork_step_id: str = ""
    original_root_hash: str = ""
    counterfactual_root_hash: str = ""
    reused_step_indices: list[int] = field(default_factory=list)
    reexecuted_step_indices: list[int] = field(default_factory=list)
    causal_cone_step_ids: list[str] = field(default_factory=list)
    prefix_inclusion_proofs: list[dict[str, Any]] = field(default_factory=list)
    step_diffs: list[StepDiff] = field(default_factory=list)
    outcome_changed: bool = False
    original_final_output: Any = None
    counterfactual_final_output: Any = None
    original_latency_ms: float = 0.0
    counterfactual_latency_ms: float = 0.0
    latency_delta_ms: float = 0.0
    latency_saved_ms: float = 0.0
    original_cost_usd: float = 0.0
    counterfactual_cost_usd: float = 0.0
    cost_delta_usd: float = 0.0
    cost_saved_usd: float = 0.0
    schema_version: str = DIFF_RECEIPT_SCHEMA_VERSION
    hmac_signature: str = ""

    def _signing_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("hmac_signature", None)
        return payload

    def sign(self, key: str | bytes | None = None) -> str:
        """Compute and attach an HMAC-SHA256 signature over the canonical receipt."""
        self.hmac_signature = compute_hmac_signature(self._signing_payload(), key=key)
        return self.hmac_signature

    def verify_signature(self, key: str | bytes | None = None) -> bool:
        """Verify the attached HMAC-SHA256 signature in constant time."""
        return verify_hmac_signature(
            self._signing_payload(),
            self.hmac_signature,
            key=key,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "original_run_id": self.original_run_id,
            "counterfactual_run_id": self.counterfactual_run_id,
            "script_id": self.script_id,
            "fork_step_index": self.fork_step_index,
            "fork_step_id": self.fork_step_id,
            "original_root_hash": self.original_root_hash,
            "counterfactual_root_hash": self.counterfactual_root_hash,
            "reused_step_indices": list(self.reused_step_indices),
            "reexecuted_step_indices": list(self.reexecuted_step_indices),
            "causal_cone_step_ids": list(self.causal_cone_step_ids),
            "prefix_inclusion_proofs": list(self.prefix_inclusion_proofs),
            "step_diffs": [diff.to_dict() for diff in self.step_diffs],
            "outcome_changed": self.outcome_changed,
            "original_final_output": self.original_final_output,
            "counterfactual_final_output": self.counterfactual_final_output,
            "original_latency_ms": float(self.original_latency_ms),
            "counterfactual_latency_ms": float(self.counterfactual_latency_ms),
            "latency_delta_ms": float(self.latency_delta_ms),
            "latency_saved_ms": float(self.latency_saved_ms),
            "original_cost_usd": float(self.original_cost_usd),
            "counterfactual_cost_usd": float(self.counterfactual_cost_usd),
            "cost_delta_usd": float(self.cost_delta_usd),
            "cost_saved_usd": float(self.cost_saved_usd),
            "hmac_signature": self.hmac_signature,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TimeTravelDiffReceiptV1:
        raw_diffs = data.get("step_diffs", ())
        step_diffs = [
            diff if isinstance(diff, StepDiff) else StepDiff.from_dict(diff)
            for diff in raw_diffs
        ]
        return cls(
            schema_version=str(data.get("schema_version", DIFF_RECEIPT_SCHEMA_VERSION)),
            original_run_id=str(data.get("original_run_id", "")),
            counterfactual_run_id=str(data.get("counterfactual_run_id", "")),
            script_id=str(data.get("script_id", "")),
            fork_step_index=int(data.get("fork_step_index", 0)),
            fork_step_id=str(data.get("fork_step_id", "")),
            original_root_hash=str(data.get("original_root_hash", "")),
            counterfactual_root_hash=str(data.get("counterfactual_root_hash", "")),
            reused_step_indices=[int(i) for i in data.get("reused_step_indices", ())],
            reexecuted_step_indices=[int(i) for i in data.get("reexecuted_step_indices", ())],
            causal_cone_step_ids=[str(s) for s in data.get("causal_cone_step_ids", ())],
            prefix_inclusion_proofs=[dict(p) for p in data.get("prefix_inclusion_proofs", ())],
            step_diffs=step_diffs,
            outcome_changed=bool(data.get("outcome_changed", False)),
            original_final_output=data.get("original_final_output"),
            counterfactual_final_output=data.get("counterfactual_final_output"),
            original_latency_ms=float(data.get("original_latency_ms", 0.0)),
            counterfactual_latency_ms=float(data.get("counterfactual_latency_ms", 0.0)),
            latency_delta_ms=float(data.get("latency_delta_ms", 0.0)),
            latency_saved_ms=float(data.get("latency_saved_ms", 0.0)),
            original_cost_usd=float(data.get("original_cost_usd", 0.0)),
            counterfactual_cost_usd=float(data.get("counterfactual_cost_usd", 0.0)),
            cost_delta_usd=float(data.get("cost_delta_usd", 0.0)),
            cost_saved_usd=float(data.get("cost_saved_usd", 0.0)),
            hmac_signature=str(data.get("hmac_signature", "")),
        )


def _resolve_step_input_and_parents(
    *,
    step_index: int,
    step: ReplayStepSpec,
    explicit_dag: bool,
    initial_input: Any,
    dag: ExecutionMerkleDAG,
    node_hash_by_step_id: Mapping[str, str],
    outputs_by_step_id: Mapping[str, Any],
    step_outputs: Mapping[int, Any],
) -> tuple[Any, tuple[str, ...]]:
    """Resolve input value and parent node hashes for *step* at *step_index*."""
    if step.depends_on:
        parents = tuple(node_hash_by_step_id[dep] for dep in step.depends_on)
        if len(step.depends_on) == 1:
            step_input = outputs_by_step_id[step.depends_on[0]]
        else:
            step_input = {dep: outputs_by_step_id[dep] for dep in step.depends_on}
        return step_input, parents

    if step_index == 0 or explicit_dag:
        return initial_input, ()

    prev_node = dag.get_by_index(step_index - 1)
    return step_outputs[step_index - 1], (prev_node.node_hash,)


class TimeTravelReplayEngine:
    """Executes, persists, forks, and cryptographically diffs Merkle DAG runs."""

    def __init__(
        self,
        store: MerkleLedgerStore | None = None,
        *,
        signing_key: str | bytes | None = None,
    ) -> None:
        self.store: MerkleLedgerStore = store if store is not None else MerkleLedgerStore(":memory:")
        self._signing_key: str | bytes | None = signing_key

    def record_run(
        self,
        steps: Sequence[ReplayStepSpec],
        initial_input: Any,
        *,
        script_id: str = "unnamed",
        run_id: str | None = None,
        use_memo: bool = True,
        metadata: Mapping[str, Any] | None = None,
    ) -> RecordedRun:
        """Execute *steps* with optional memoization, build a Merkle DAG, and persist."""
        resolved_run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
        dag = ExecutionMerkleDAG(run_id=resolved_run_id)
        explicit_dag = any(s.depends_on for s in steps)

        step_inputs: dict[int, Any] = {}
        step_outputs: dict[int, Any] = {}
        node_hash_by_step_id: dict[str, str] = {}
        outputs_by_step_id: dict[str, Any] = {}
        cache_hits: list[int] = []
        executed_steps: list[int] = []
        total_latency_ms = 0.0
        total_cost_usd = 0.0

        for i, step in enumerate(steps):
            step_input, parent_hashes = _resolve_step_input_and_parents(
                step_index=i,
                step=step,
                explicit_dag=explicit_dag,
                initial_input=initial_input,
                dag=dag,
                node_hash_by_step_id=node_hash_by_step_id,
                outputs_by_step_id=outputs_by_step_id,
                step_outputs=step_outputs,
            )

            input_hash = sha256_digest(step_input)
            op_hash = step.compute_op_hash()

            hit = None
            if use_memo and is_memoizable(step.effect_row, idempotent=step.idempotent):
                hit = self.store.lookup_memo(
                    op_hash,
                    input_hash,
                    effect_row=step.effect_row,
                    idempotent=step.idempotent,
                )

            if hit is not None:
                output = hit.output_value
                output_hash = hit.output_hash
                latency_ms = 0.0
                cost_usd = 0.0
                provenance = hit.provenance
                cache_hits.append(i)
            else:
                t0 = time.perf_counter()
                output = step.fn(step_input)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                output_hash = sha256_digest(output)
                cost_usd = float(step.cost_usd)
                provenance = step.provenance
                executed_steps.append(i)

            node = MerkleNode.create(
                step_id=step.step_id,
                step_index=i,
                input_hash=input_hash,
                op_hash=op_hash,
                effect_row=step.effect_row,
                output_hash=output_hash,
                parent_hashes=parent_hashes,
                idempotent=step.idempotent,
                latency_ms=latency_ms,
                cost_usd=cost_usd,
                provenance=provenance,
            )
            dag.append(node)

            step_inputs[i] = step_input
            step_outputs[i] = output
            node_hash_by_step_id[step.step_id] = node.node_hash
            outputs_by_step_id[step.step_id] = output
            total_latency_ms += latency_ms
            total_cost_usd += cost_usd

        self.store.put_run(
            dag,
            script_id=script_id,
            step_inputs=step_inputs,
            step_outputs=step_outputs,
            metadata=metadata,
        )

        final_output = step_outputs[len(steps) - 1] if steps else initial_input
        return RecordedRun(
            run_id=resolved_run_id,
            script_id=script_id,
            dag=dag,
            root_hash=dag.root_hash,
            step_inputs=step_inputs,
            step_outputs=step_outputs,
            cache_hits=tuple(cache_hits),
            executed_steps=tuple(executed_steps),
            total_latency_ms=total_latency_ms,
            total_cost_usd=total_cost_usd,
            final_output=final_output,
        )

    def fork_and_replay(
        self,
        run_id: str,
        step_index: int,
        steps: Sequence[ReplayStepSpec],
        *,
        counterfactual_input: Any = _UNSET,
        override_fn: Callable[[Any], Any] | None = None,
        updated_expr: Mapping[str, Any] | None = None,
        step_overrides: Mapping[str | int, ReplayStepSpec] | None = None,
        new_run_id: str | None = None,
        use_memo: bool = True,
        signing_key: str | bytes | None = None,
    ) -> tuple[RecordedRun, TimeTravelDiffReceiptV1]:
        """Fork a recorded run at *step_index*, reusing verified non-cone nodes."""
        loaded = self.store.get_run(run_id, verify=True)
        if loaded is None:
            raise KeyError(f"Run not found: {run_id}")

        orig_record, original_dag, orig_inputs, orig_outputs = loaded
        if step_index < 0 or step_index >= len(original_dag):
            raise IndexError(
                f"fork step_index {step_index} out of range for run {run_id!r} "
                f"(length {len(original_dag)})"
            )
        if len(steps) != len(original_dag):
            raise ValueError(
                f"steps length ({len(steps)}) must match original DAG length ({len(original_dag)})"
            )

        cone_nodes = original_dag.causal_cone(step_index)
        cone_indices = {n.step_index for n in cone_nodes}
        causal_cone_step_ids = [n.step_id for n in cone_nodes]

        cf_run_id = new_run_id or f"{run_id}-cf-{step_index}-{uuid.uuid4().hex[:8]}"
        cf_dag = ExecutionMerkleDAG(run_id=cf_run_id)
        explicit_dag = any(s.depends_on for s in steps)
        initial_input = orig_inputs.get(0)

        cf_inputs: dict[int, Any] = {}
        cf_outputs: dict[int, Any] = {}
        node_hash_by_step_id: dict[str, str] = {}
        outputs_by_step_id: dict[str, Any] = {}

        reused_step_indices: list[int] = []
        reexecuted_step_indices: list[int] = []
        prefix_inclusion_proofs: list[dict[str, Any]] = []
        cache_hits: list[int] = []
        executed_steps: list[int] = []

        cf_step_latency: dict[int, float] = {}
        cf_step_cost: dict[int, float] = {}
        total_cf_latency_ms = 0.0
        total_cf_cost_usd = 0.0
        latency_saved_ms = 0.0
        cost_saved_usd = 0.0

        overrides = step_overrides or {}

        for i, base_step in enumerate(steps):
            orig_node = original_dag.get_by_index(i)

            if i not in cone_indices:
                proof = original_dag.build_inclusion_proof(i)
                if not original_dag.verify_inclusion_proof(proof):
                    raise MerkleIntegrityError(
                        f"Prefix inclusion proof failed for run={run_id} step={i}"
                    )
                prefix_inclusion_proofs.append(proof.to_dict())
                cf_dag.append(orig_node)

                cf_inputs[i] = orig_inputs.get(i)
                cf_outputs[i] = orig_outputs.get(i)
                node_hash_by_step_id[orig_node.step_id] = orig_node.node_hash
                outputs_by_step_id[orig_node.step_id] = cf_outputs[i]

                reused_step_indices.append(i)
                cache_hits.append(i)
                cf_step_latency[i] = 0.0
                cf_step_cost[i] = 0.0
                latency_saved_ms += float(orig_node.latency_ms)
                cost_saved_usd += float(orig_node.cost_usd)
                continue

            effective_step = base_step
            if i in overrides:
                effective_step = overrides[i]
            elif base_step.step_id in overrides:
                effective_step = overrides[base_step.step_id]

            effective_fn = effective_step.fn
            override_tag = ""
            if i == step_index:
                if updated_expr is not None:
                    effective_step = dataclasses.replace(effective_step, op_expr=updated_expr)
                if override_fn is not None:
                    effective_fn = override_fn
                    fn_name = getattr(override_fn, "__qualname__", repr(override_fn))
                    override_tag = f"override:{fn_name}:{id(override_fn)}"

            step_input, parent_hashes = _resolve_step_input_and_parents(
                step_index=i,
                step=effective_step,
                explicit_dag=explicit_dag,
                initial_input=initial_input,
                dag=cf_dag,
                node_hash_by_step_id=node_hash_by_step_id,
                outputs_by_step_id=outputs_by_step_id,
                step_outputs=cf_outputs,
            )
            if i == step_index and counterfactual_input is not _UNSET:
                step_input = counterfactual_input

            input_hash = sha256_digest(step_input)
            op_hash = effective_step.compute_op_hash(override_tag=override_tag)

            hit = None
            if (
                use_memo
                and not (i == step_index and override_fn is not None)
                and is_memoizable(effective_step.effect_row, idempotent=effective_step.idempotent)
            ):
                hit = self.store.lookup_memo(
                    op_hash,
                    input_hash,
                    effect_row=effective_step.effect_row,
                    idempotent=effective_step.idempotent,
                )

            if hit is not None:
                output = hit.output_value
                output_hash = hit.output_hash
                latency_ms = 0.0
                cost_usd = 0.0
                provenance = hit.provenance
                cache_hits.append(i)
            else:
                t0 = time.perf_counter()
                output = effective_fn(step_input)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                output_hash = sha256_digest(output)
                cost_usd = float(effective_step.cost_usd)
                provenance = effective_step.provenance
                executed_steps.append(i)

            node = MerkleNode.create(
                step_id=effective_step.step_id,
                step_index=i,
                input_hash=input_hash,
                op_hash=op_hash,
                effect_row=effective_step.effect_row,
                output_hash=output_hash,
                parent_hashes=parent_hashes,
                idempotent=effective_step.idempotent,
                latency_ms=latency_ms,
                cost_usd=cost_usd,
                provenance=provenance,
            )
            cf_dag.append(node)

            cf_inputs[i] = step_input
            cf_outputs[i] = output
            node_hash_by_step_id[effective_step.step_id] = node.node_hash
            outputs_by_step_id[effective_step.step_id] = output
            reexecuted_step_indices.append(i)
            cf_step_latency[i] = latency_ms
            cf_step_cost[i] = cost_usd
            total_cf_latency_ms += latency_ms
            total_cf_cost_usd += cost_usd

        self.store.put_run(
            cf_dag,
            script_id=orig_record.script_id,
            step_inputs=cf_inputs,
            step_outputs=cf_outputs,
            parent_run_id=run_id,
            fork_step_index=step_index,
        )

        step_diffs: list[StepDiff] = []
        for i in range(len(original_dag)):
            orig_node = original_dag.get_by_index(i)
            cf_node = cf_dag.get_by_index(i)
            reused = i not in cone_indices
            step_diffs.append(
                StepDiff(
                    step_index=i,
                    step_id=cf_node.step_id,
                    reused_from_merkle=reused,
                    in_causal_cone=i in cone_indices,
                    original_node_hash=orig_node.node_hash,
                    counterfactual_node_hash=cf_node.node_hash,
                    original_output_hash=orig_node.output_hash,
                    counterfactual_output_hash=cf_node.output_hash,
                    output_changed=orig_node.output_hash != cf_node.output_hash,
                    original_output=orig_outputs.get(i),
                    counterfactual_output=cf_outputs.get(i),
                    latency_delta_ms=cf_step_latency[i] - float(orig_node.latency_ms),
                    cost_delta_usd=cf_step_cost[i] - float(orig_node.cost_usd),
                )
            )

        last_idx = len(original_dag) - 1
        orig_final_output = orig_outputs.get(last_idx)
        cf_final_output = cf_outputs.get(last_idx)
        outcome_changed = (
            original_dag.get_by_index(last_idx).output_hash
            != cf_dag.get_by_index(last_idx).output_hash
        )

        orig_total_latency = sum(float(n.latency_ms) for n in original_dag.nodes)
        orig_total_cost = sum(float(n.cost_usd) for n in original_dag.nodes)

        receipt = TimeTravelDiffReceiptV1(
            original_run_id=run_id,
            counterfactual_run_id=cf_run_id,
            script_id=orig_record.script_id,
            fork_step_index=step_index,
            fork_step_id=original_dag.get_by_index(step_index).step_id,
            original_root_hash=original_dag.root_hash,
            counterfactual_root_hash=cf_dag.root_hash,
            reused_step_indices=reused_step_indices,
            reexecuted_step_indices=reexecuted_step_indices,
            causal_cone_step_ids=causal_cone_step_ids,
            prefix_inclusion_proofs=prefix_inclusion_proofs,
            step_diffs=step_diffs,
            outcome_changed=outcome_changed,
            original_final_output=orig_final_output,
            counterfactual_final_output=cf_final_output,
            original_latency_ms=orig_total_latency,
            counterfactual_latency_ms=total_cf_latency_ms,
            latency_delta_ms=total_cf_latency_ms - orig_total_latency,
            latency_saved_ms=latency_saved_ms,
            original_cost_usd=orig_total_cost,
            counterfactual_cost_usd=total_cf_cost_usd,
            cost_delta_usd=total_cf_cost_usd - orig_total_cost,
            cost_saved_usd=cost_saved_usd,
        )
        key = signing_key if signing_key is not None else self._signing_key
        receipt.sign(key=key)

        cf_run = RecordedRun(
            run_id=cf_run_id,
            script_id=orig_record.script_id,
            dag=cf_dag,
            root_hash=cf_dag.root_hash,
            step_inputs=cf_inputs,
            step_outputs=cf_outputs,
            cache_hits=tuple(cache_hits),
            executed_steps=tuple(executed_steps),
            total_latency_ms=total_cf_latency_ms,
            total_cost_usd=total_cf_cost_usd,
            final_output=cf_final_output,
        )
        return cf_run, receipt

    def diff_runs(
        self,
        original_run_id: str,
        counterfactual_run_id: str,
        *,
        fork_step_index: int = 0,
        signing_key: str | bytes | None = None,
    ) -> TimeTravelDiffReceiptV1:
        """Compute and sign a :class:`TimeTravelDiffReceiptV1` between two persisted runs."""
        orig_loaded = self.store.get_run(original_run_id, verify=True)
        if orig_loaded is None:
            raise KeyError(f"Original run not found: {original_run_id}")
        cf_loaded = self.store.get_run(counterfactual_run_id, verify=True)
        if cf_loaded is None:
            raise KeyError(f"Counterfactual run not found: {counterfactual_run_id}")

        orig_record, orig_dag, _orig_inputs, orig_outputs = orig_loaded
        _cf_record, cf_dag, _cf_inputs, cf_outputs = cf_loaded

        if len(orig_dag) != len(cf_dag):
            raise ValueError(
                f"Cannot diff runs of different lengths: "
                f"{len(orig_dag)} vs {len(cf_dag)}"
            )

        cone_indices: set[int] = set()
        causal_cone_step_ids: list[str] = []
        if len(orig_dag) > 0 and 0 <= fork_step_index < len(orig_dag):
            cone_nodes = orig_dag.causal_cone(fork_step_index)
            cone_indices = {n.step_index for n in cone_nodes}
            causal_cone_step_ids = [n.step_id for n in cone_nodes]

        reused_step_indices: list[int] = []
        reexecuted_step_indices: list[int] = []
        prefix_inclusion_proofs: list[dict[str, Any]] = []
        step_diffs: list[StepDiff] = []
        latency_saved_ms = 0.0
        cost_saved_usd = 0.0

        for i in range(len(orig_dag)):
            orig_node = orig_dag.get_by_index(i)
            cf_node = cf_dag.get_by_index(i)
            reused = orig_node.node_hash == cf_node.node_hash
            if reused:
                reused_step_indices.append(i)
                proof = orig_dag.build_inclusion_proof(i)
                prefix_inclusion_proofs.append(proof.to_dict())
                latency_saved_ms += float(orig_node.latency_ms)
                cost_saved_usd += float(orig_node.cost_usd)
                cf_lat = 0.0
                cf_cost = 0.0
            else:
                reexecuted_step_indices.append(i)
                cf_lat = float(cf_node.latency_ms)
                cf_cost = float(cf_node.cost_usd)

            step_diffs.append(
                StepDiff(
                    step_index=i,
                    step_id=cf_node.step_id,
                    reused_from_merkle=reused,
                    in_causal_cone=i in cone_indices,
                    original_node_hash=orig_node.node_hash,
                    counterfactual_node_hash=cf_node.node_hash,
                    original_output_hash=orig_node.output_hash,
                    counterfactual_output_hash=cf_node.output_hash,
                    output_changed=orig_node.output_hash != cf_node.output_hash,
                    original_output=orig_outputs.get(i),
                    counterfactual_output=cf_outputs.get(i),
                    latency_delta_ms=cf_lat - float(orig_node.latency_ms),
                    cost_delta_usd=cf_cost - float(orig_node.cost_usd),
                )
            )

        orig_total_latency = sum(float(n.latency_ms) for n in orig_dag.nodes)
        orig_total_cost = sum(float(n.cost_usd) for n in orig_dag.nodes)
        cf_total_latency = sum(
            0.0
            if orig_dag.get_by_index(i).node_hash == cf_dag.get_by_index(i).node_hash
            else float(cf_dag.get_by_index(i).latency_ms)
            for i in range(len(cf_dag))
        )
        cf_total_cost = sum(
            0.0
            if orig_dag.get_by_index(i).node_hash == cf_dag.get_by_index(i).node_hash
            else float(cf_dag.get_by_index(i).cost_usd)
            for i in range(len(cf_dag))
        )

        last_idx = len(orig_dag) - 1
        orig_final_output = orig_outputs.get(last_idx) if last_idx >= 0 else None
        cf_final_output = cf_outputs.get(last_idx) if last_idx >= 0 else None
        outcome_changed = (
            orig_dag.get_by_index(last_idx).output_hash
            != cf_dag.get_by_index(last_idx).output_hash
            if last_idx >= 0
            else False
        )
        fork_step_id = (
            orig_dag.get_by_index(fork_step_index).step_id
            if 0 <= fork_step_index < len(orig_dag)
            else ""
        )

        receipt = TimeTravelDiffReceiptV1(
            original_run_id=original_run_id,
            counterfactual_run_id=counterfactual_run_id,
            script_id=orig_record.script_id,
            fork_step_index=fork_step_index,
            fork_step_id=fork_step_id,
            original_root_hash=orig_dag.root_hash,
            counterfactual_root_hash=cf_dag.root_hash,
            reused_step_indices=reused_step_indices,
            reexecuted_step_indices=reexecuted_step_indices,
            causal_cone_step_ids=causal_cone_step_ids,
            prefix_inclusion_proofs=prefix_inclusion_proofs,
            step_diffs=step_diffs,
            outcome_changed=outcome_changed,
            original_final_output=orig_final_output,
            counterfactual_final_output=cf_final_output,
            original_latency_ms=orig_total_latency,
            counterfactual_latency_ms=cf_total_latency,
            latency_delta_ms=cf_total_latency - orig_total_latency,
            latency_saved_ms=latency_saved_ms,
            original_cost_usd=orig_total_cost,
            counterfactual_cost_usd=cf_total_cost,
            cost_delta_usd=cf_total_cost - orig_total_cost,
            cost_saved_usd=cost_saved_usd,
        )
        key = signing_key if signing_key is not None else self._signing_key
        receipt.sign(key=key)
        return receipt
