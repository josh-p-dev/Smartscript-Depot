"""Live multi-pack chain DAG execution runtime with LIFO rollback and SHA-384 provenance."""

from __future__ import annotations

import copy
import hashlib
import heapq
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.meta._chain_checkpoint import (
    CHECKPOINT_SCHEMA_VERSION,
    ChainCheckpoint,
    ReplayParityResult,
    build_chain_checkpoint,
    compare_chain_replay,
    compute_checkpoint_sha384,
    load_chain_checkpoint,
    save_chain_checkpoint,
    validate_checkpoint_for_chain,
)
from smartscript_depot.meta.composer import SmartScriptComposer, validate_opaque_s0_leaf
from smartscript_depot.meta.stage_controller import ActiveDoPinStore, StageController

ADOPTION_RECEIPT_SCHEMA_VERSION = "depot.adoption_receipt.v1"
_GEAR_TIERS: tuple[str, ...] = ("S0", "S1", "S2")
_GEAR_TIER_ALIASES: dict[str, str] = {
    "s0": "S0",
    "s0_local": "S0",
    "s0_deterministic": "S0",
    "det": "S0",
    "local": "S0",
    "s1": "S1",
    "s1_gate": "S1",
    "s1_calibrated": "S1",
    "jev_s1": "S1",
    "s2": "S2",
    "s2_fast": "S2",
    "s2_remediation": "S2",
    "embedded_s2": "S2",
    "agentic_explore": "S2",
    "escalate_s2": "S2",
    "harness_s2_5": "S2",
    "s2_5": "S2",
    "s2_5_harness": "S2",
}


class ChainValidationError(ValueError):
    """Raised when a pack chain DAG fails structural or dependency validation."""

    def __init__(self, message: str, *, code: str = "CHAIN_VALIDATION_ERROR") -> None:
        self.code = code
        super().__init__(message)


class ChainStepError(RuntimeError):
    """Raised or wrapped when an individual chain step fails execution."""

    def __init__(
        self,
        message: str,
        *,
        step_id: str,
        code: str = "CHAIN_STEP_ERROR",
    ) -> None:
        self.step_id = step_id
        self.code = code
        super().__init__(message)


@dataclass
class ChainStepSpec:
    """Declarative specification for one executable step in a multi-pack chain DAG."""

    step_id: str
    runner: Callable[[dict[str, Any]], Any]
    depends_on: tuple[str, ...] = ()
    input_map: dict[str, str] | None = None
    static_inputs: dict[str, Any] = field(default_factory=dict)
    on_rollback: Callable[[dict[str, Any], Any], Any] | None = None
    opaque_leaf_meta: dict[str, Any] | None = None
    safety_source: str = ""
    gear_tier: str | None = None
    pack_uri: str = ""


PackChainStep = ChainStepSpec


@dataclass
class StepExecutionReceipt:
    """Provenance-bound execution receipt for a single chain step."""

    step_id: str
    status: str
    started_utc: str
    completed_utc: str
    input_sha384: str
    output_sha384: str
    prev_provenance_sha384: str
    dep_provenance_sha384s: dict[str, str]
    step_provenance_sha384: str
    error: str | None = None
    output_preview: Any = None
    gear_tier: str | None = None
    pack_uri: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "status": self.status,
            "started_utc": self.started_utc,
            "completed_utc": self.completed_utc,
            "input_sha384": self.input_sha384,
            "output_sha384": self.output_sha384,
            "prev_provenance_sha384": self.prev_provenance_sha384,
            "dep_provenance_sha384s": dict(self.dep_provenance_sha384s),
            "step_provenance_sha384": self.step_provenance_sha384,
            "error": self.error,
            "output_preview": copy.deepcopy(self.output_preview),
            "gear_tier": self.gear_tier,
            "pack_uri": self.pack_uri,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class RollbackReceipt:
    """Audit record for a single step rollback invocation."""

    step_id: str
    status: str
    timestamp_utc: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "status": self.status,
            "timestamp_utc": self.timestamp_utc,
            "error": self.error,
        }


@dataclass
class ChainExecutionReceipt:
    """End-to-end execution, rollback, and SHA-384 provenance receipt for a pack chain."""

    chain_id: str
    status: str
    execution_order: list[str]
    started_utc: str
    completed_utc: str
    failed_step_id: str | None
    error: str | None
    step_receipts: list[StepExecutionReceipt]
    rollback_receipts: list[RollbackReceipt]
    pin_rolled_back: bool
    stage_rolled_back: bool
    chain_provenance_sha384: str
    step_outputs: dict[str, Any]
    tier_counts: dict[str, int] = field(default_factory=lambda: {"S0": 0, "S1": 0, "S2": 0})
    pack_uris: list[str] = field(default_factory=list)
    total_steps: int | None = None
    elapsed_ms: float = 0.0
    receipt_sha384: str = ""
    schema_version: str = ADOPTION_RECEIPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        self.tier_counts = _normalize_tier_counts(self.tier_counts)
        self.pack_uris = [str(uri) for uri in self.pack_uris if str(uri).strip()]
        if self.total_steps is None:
            self.total_steps = len(self.step_receipts)
        self.elapsed_ms = round(max(0.0, float(self.elapsed_ms)), 3)
        if not self.receipt_sha384:
            self.receipt_sha384 = _sha384_canonical(self._adoption_receipt_payload())

    def _adoption_receipt_payload(self) -> dict[str, Any]:
        counts = _normalize_tier_counts(self.tier_counts)
        uris = list(self.pack_uris)
        pack_uri = uris[0] if len(uris) == 1 else ",".join(uris)
        total = len(self.step_receipts) if self.total_steps is None else int(self.total_steps)
        dominant_gear = _dominant_gear_tier(counts)
        return {
            "schema_version": self.schema_version,
            "execution_id": self.chain_id,
            "chain_id": self.chain_id,
            "status": self.status,
            "pack_uri": pack_uri,
            "pack_uris": uris,
            "gear": dominant_gear,
            "tier_counts": counts,
            "total_steps": total,
            "pareto_token_uplift": 0,
            "pareto_usd_uplift": 0.0,
            "elapsed_ms": round(max(0.0, float(self.elapsed_ms)), 3),
            "started_utc": self.started_utc,
            "completed_utc": self.completed_utc,
            "chain_provenance_sha384": self.chain_provenance_sha384,
        }

    def to_adoption_receipt_dict(self) -> dict[str, Any]:
        """Return a canonical JSON-serializable adoption telemetry receipt dict."""
        payload = self._adoption_receipt_payload()
        payload["receipt_sha384"] = self.receipt_sha384 or _sha384_canonical(payload)
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "status": self.status,
            "execution_order": list(self.execution_order),
            "started_utc": self.started_utc,
            "completed_utc": self.completed_utc,
            "failed_step_id": self.failed_step_id,
            "error": self.error,
            "step_receipts": [r.to_dict() for r in self.step_receipts],
            "rollback_receipts": [r.to_dict() for r in self.rollback_receipts],
            "pin_rolled_back": self.pin_rolled_back,
            "stage_rolled_back": self.stage_rolled_back,
            "chain_provenance_sha384": self.chain_provenance_sha384,
            "step_outputs": _normalize_for_json(self.step_outputs),
            "tier_counts": dict(self.tier_counts),
            "pack_uris": list(self.pack_uris),
            "total_steps": int(self.total_steps or 0),
            "elapsed_ms": self.elapsed_ms,
            "receipt_sha384": self.receipt_sha384,
            "schema_version": self.schema_version,
        }


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _sha384_canonical(payload: Any) -> str:
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


def _normalize_gear_tier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    token = value.strip().lower()
    return _GEAR_TIER_ALIASES.get(token)


def _normalize_tier_counts(raw: Mapping[str, Any] | None) -> dict[str, int]:
    counts: dict[str, int] = dict.fromkeys(_GEAR_TIERS, 0)
    if not isinstance(raw, Mapping):
        return counts
    for key, val in raw.items():
        tier = _normalize_gear_tier(key)
        if tier is None or isinstance(val, bool) or not isinstance(val, (int, float)):
            continue
        counts[tier] = max(0, int(val))
    return counts


def _dominant_gear_tier(tier_counts: Mapping[str, int]) -> str:
    for tier in ("S2", "S1", "S0"):
        if tier_counts.get(tier, 0) > 0:
            return tier
    return "S0"


def _infer_step_gear_tier(step: ChainStepSpec, output: Any) -> str | None:
    explicit = _normalize_gear_tier(step.gear_tier)
    if explicit is not None:
        return explicit
    if not isinstance(output, Mapping):
        return None
    for key in ("gear_tier", "gear", "gear_used", "tier", "provenance"):
        tier = _normalize_gear_tier(output.get(key))
        if tier is not None:
            return tier
    inner_receipts = output.get("step_receipts")
    if isinstance(inner_receipts, Sequence) and not isinstance(inner_receipts, (str, bytes)):
        highest: str | None = None
        rank = {"S0": 0, "S1": 1, "S2": 2}
        for item in inner_receipts:
            if not isinstance(item, Mapping):
                continue
            for key in ("gear_tier", "gear", "gear_used", "tier", "kind", "provenance"):
                tier = _normalize_gear_tier(item.get(key))
                if tier is not None and (highest is None or rank[tier] > rank[highest]):
                    highest = tier
        if highest is not None:
            return highest
    return None


def _resolve_step_pack_uri(step: ChainStepSpec, output: Any) -> str:
    if step.pack_uri.strip():
        return step.pack_uri.strip()
    if isinstance(output, Mapping):
        pack_id = output.get("pack_id")
        if isinstance(pack_id, str) and pack_id.strip():
            return pack_id.strip()
    return ""


def _normalize_for_json(value: Any) -> Any:
    """Convert arbitrary values into a deterministic JSON-compatible structure."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {str(k): _normalize_for_json(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    return repr(value)


def _compute_step_provenance(
    *,
    step_id: str,
    status: str,
    input_sha384: str,
    output_sha384: str,
    prev_provenance_sha384: str,
    dep_provenance_sha384s: dict[str, str],
) -> str:
    return _sha384_canonical(
        {
            "step_id": step_id,
            "status": status,
            "input_sha384": input_sha384,
            "output_sha384": output_sha384,
            "prev_provenance_sha384": prev_provenance_sha384,
            "dep_provenance_sha384s": dict(sorted(dep_provenance_sha384s.items())),
        }
    )


def _compute_chain_provenance(
    *,
    chain_id: str,
    status: str,
    step_receipts: Sequence[StepExecutionReceipt],
    rollback_receipts: Sequence[RollbackReceipt],
    pin_rolled_back: bool,
    stage_rolled_back: bool,
) -> str:
    return _sha384_canonical(
        {
            "chain_id": chain_id,
            "status": status,
            "step_provenances": [r.step_provenance_sha384 for r in step_receipts],
            "rollback_summary": {
                "steps": [{"step_id": r.step_id, "status": r.status} for r in rollback_receipts],
                "pin_rolled_back": pin_rolled_back,
                "stage_rolled_back": stage_rolled_back,
            },
        }
    )


def _validate_step_declarations(steps: Sequence[ChainStepSpec]) -> dict[str, ChainStepSpec]:
    by_id: dict[str, ChainStepSpec] = {}
    for step in steps:
        if not isinstance(step.step_id, str) or not step.step_id.strip():
            raise ChainValidationError("step_id must be a non-empty string", code="EMPTY_STEP_ID")
        if step.step_id in by_id:
            raise ChainValidationError(
                f"duplicate step_id: {step.step_id}",
                code="DUPLICATE_STEP_ID",
            )
        by_id[step.step_id] = step

    for step in steps:
        dep_set = set(step.depends_on)
        if step.step_id in dep_set:
            raise ChainValidationError(
                f"step '{step.step_id}' cannot depend on itself",
                code="SELF_DEPENDENCY",
            )
        for dep_id in step.depends_on:
            if dep_id not in by_id:
                raise ChainValidationError(
                    f"step '{step.step_id}' references missing dependency '{dep_id}'",
                    code="MISSING_DEPENDENCY",
                )
        if step.input_map:
            for target_key, ref in step.input_map.items():
                if not isinstance(ref, str) or not ref.strip():
                    raise ChainValidationError(
                        f"step '{step.step_id}' input_map['{target_key}'] must be a non-empty string",
                        code="INVALID_INPUT_MAP_REF",
                    )
                dep_id = ref.split(".", 1)[0]
                if dep_id not in dep_set:
                    raise ChainValidationError(
                        f"step '{step.step_id}' input_map['{target_key}'] references undeclared dependency '{dep_id}'",
                        code="UNDECLARED_INPUT_DEPENDENCY",
                    )
    return by_id


def topological_sort_steps(steps: Sequence[ChainStepSpec]) -> list[ChainStepSpec]:
    """Validate DAG invariants and return steps in deterministic Kahn + min-heap order."""
    by_id = _validate_step_declarations(steps)
    in_degree: dict[str, int] = {}
    dependents: dict[str, list[str]] = {sid: [] for sid in by_id}

    for step in steps:
        unique_deps = set(step.depends_on)
        in_degree[step.step_id] = len(unique_deps)
        for dep_id in unique_deps:
            dependents[dep_id].append(step.step_id)

    heap: list[str] = [sid for sid, deg in in_degree.items() if deg == 0]
    heapq.heapify(heap)

    ordered: list[ChainStepSpec] = []
    while heap:
        current = heapq.heappop(heap)
        ordered.append(by_id[current])
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(heap, nxt)

    if len(ordered) != len(by_id):
        remaining = sorted(set(by_id) - {s.step_id for s in ordered})
        raise ChainValidationError(
            f"cycle detected in chain DAG involving steps: {', '.join(remaining)}",
            code="CYCLE_DETECTED",
        )
    return ordered


def _resolve_dot_path(ref: str, step_outputs: Mapping[str, Any]) -> Any:
    parts = ref.split(".")
    dep_id = parts[0]
    if dep_id not in step_outputs:
        raise KeyError(f"dependency output not found for '{dep_id}'")
    current = step_outputs[dep_id]
    for segment in parts[1:]:
        if isinstance(current, Mapping) and segment in current:
            current = current[segment]
        else:
            raise KeyError(f"cannot resolve '{segment}' in reference '{ref}'")
    return copy.deepcopy(current)


def _build_step_input(
    step: ChainStepSpec,
    step_outputs: Mapping[str, Any],
    initial_inputs: Mapping[str, Any] | None,
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if initial_inputs:
        merged.update(copy.deepcopy(dict(initial_inputs)))
    if step.static_inputs:
        merged.update(copy.deepcopy(dict(step.static_inputs)))
    if step.input_map:
        for target_key, ref in sorted(step.input_map.items()):
            merged[target_key] = _resolve_dot_path(ref, step_outputs)
    return merged


def _detect_error_output(output: Any) -> tuple[bool, str]:
    if not isinstance(output, Mapping):
        return False, ""
    if output.get("ok") is False:
        reason = output.get("error") or output.get("message") or "step returned ok=False"
        return True, str(reason)
    if output.get("status") == "error":
        reason = output.get("error") or output.get("message") or "step returned status='error'"
        return True, str(reason)
    return False, ""


def _validate_step_guards(
    step: ChainStepSpec,
    composer: SmartScriptComposer | None,
) -> None:
    if step.opaque_leaf_meta is not None:
        if composer is not None:
            composer.validate_chain_step(
                {"kind": "opaque_s0_leaf", **step.opaque_leaf_meta},
                source_text=step.safety_source,
            )
            return
        validate_opaque_s0_leaf(step.opaque_leaf_meta)
    if composer is not None and step.safety_source:
        composer.validate_chain_step(
            {"step_id": step.step_id, "static_inputs": step.static_inputs},
            source_text=step.safety_source,
        )


def _execute_lifo_rollbacks(
    completed: Sequence[tuple[ChainStepSpec, dict[str, Any], Any]],
) -> list[RollbackReceipt]:
    receipts: list[RollbackReceipt] = []
    for step, step_input, step_output in reversed(completed):
        if step.on_rollback is None:
            continue
        try:
            step.on_rollback(copy.deepcopy(step_input), copy.deepcopy(step_output))
        except Exception as exc:  # noqa: BLE001
            receipts.append(
                RollbackReceipt(
                    step_id=step.step_id,
                    status="rollback_error",
                    timestamp_utc=_utc_now_iso(),
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
        else:
            receipts.append(
                RollbackReceipt(
                    step_id=step.step_id,
                    status="rolled_back",
                    timestamp_utc=_utc_now_iso(),
                )
            )
    return receipts


def _step_receipt_from_dict(raw: Mapping[str, Any]) -> StepExecutionReceipt:
    return StepExecutionReceipt(
        step_id=str(raw["step_id"]),
        status=str(raw["status"]),
        started_utc=str(raw["started_utc"]),
        completed_utc=str(raw["completed_utc"]),
        input_sha384=str(raw["input_sha384"]),
        output_sha384=str(raw["output_sha384"]),
        prev_provenance_sha384=str(raw["prev_provenance_sha384"]),
        dep_provenance_sha384s={str(k): str(v) for k, v in dict(raw["dep_provenance_sha384s"]).items()},
        step_provenance_sha384=str(raw["step_provenance_sha384"]),
        error=raw.get("error"),
        output_preview=copy.deepcopy(raw.get("output_preview")),
        gear_tier=raw.get("gear_tier"),
        pack_uri=str(raw.get("pack_uri", "")),
        elapsed_ms=float(raw.get("elapsed_ms", 0.0)),
    )


def run_pack_chain(
    steps: Sequence[ChainStepSpec],
    *,
    chain_id: str = "chain",
    initial_inputs: Mapping[str, Any] | None = None,
    composer: SmartScriptComposer | None = None,
    pin_store: ActiveDoPinStore | None = None,
    stage_controller: StageController | None = None,
    checkpoint_path: str | Path | None = None,
    resume_from: str | Path | None = None,
) -> ChainExecutionReceipt:
    """Execute a validated pack chain DAG with deterministic passing, rollback, and SHA-384 provenance."""
    ordered = topological_sort_steps(steps)
    execution_order = [s.step_id for s in ordered]

    for step in ordered:
        _validate_step_guards(step, composer)

    loaded_checkpoint: ChainCheckpoint | None = None
    if resume_from is not None:
        loaded_checkpoint = load_chain_checkpoint(resume_from)
        validate_checkpoint_for_chain(
            loaded_checkpoint,
            chain_id=chain_id,
            execution_order=execution_order,
        )

    pin_snapshot = pin_store.snapshot_pin() if pin_store is not None else None
    stage_snapshot = stage_controller.snapshot_state() if stage_controller is not None else None

    started_utc = _utc_now_iso()
    chain_t0 = time.perf_counter()
    step_outputs: dict[str, Any] = {}
    step_provenances: dict[str, str] = {}
    step_receipts: list[StepExecutionReceipt] = []
    tier_counts: dict[str, int] = dict.fromkeys(_GEAR_TIERS, 0)
    pack_uris: list[str] = []
    completed: list[tuple[ChainStepSpec, dict[str, Any], Any]] = []
    completed_step_ids: list[str] = []
    skipped_step_ids: set[str] = set()
    prev_prov = ""
    failed_step_id: str | None = None
    failure_error: str | None = None

    if loaded_checkpoint is not None:
        step_outputs = copy.deepcopy(loaded_checkpoint.step_outputs)
        step_provenances = dict(loaded_checkpoint.step_provenances)
        step_receipts = [_step_receipt_from_dict(r) for r in loaded_checkpoint.step_receipts]
        tier_counts = _normalize_tier_counts(loaded_checkpoint.tier_counts)
        pack_uris = [str(uri) for uri in loaded_checkpoint.pack_uris if str(uri).strip()]
        completed_step_ids = list(loaded_checkpoint.completed_step_ids)
        skipped_step_ids = set(completed_step_ids)
        prev_prov = loaded_checkpoint.prev_provenance_sha384

    for step in ordered:
        if step.step_id in skipped_step_ids:
            continue
        step_started = _utc_now_iso()
        step_t0 = time.perf_counter()
        explicit_tier = _normalize_gear_tier(step.gear_tier)
        step_pack_uri = step.pack_uri.strip()
        if step_pack_uri and step_pack_uri not in pack_uris:
            pack_uris.append(step_pack_uri)
        dep_provs = {dep_id: step_provenances[dep_id] for dep_id in sorted(set(step.depends_on))}
        try:
            step_input = _build_step_input(step, step_outputs, initial_inputs)
            input_sha = _sha384_canonical(_normalize_for_json(step_input))
        except Exception as exc:  # noqa: BLE001
            err_msg = f"{type(exc).__name__}: {exc}"
            input_sha = _sha384_canonical({"step_id": step.step_id, "input_error": err_msg})
            out_payload = {"error": err_msg, "status": "error"}
            out_sha = _sha384_canonical(out_payload)
            prov = _compute_step_provenance(
                step_id=step.step_id,
                status="failed",
                input_sha384=input_sha,
                output_sha384=out_sha,
                prev_provenance_sha384=prev_prov,
                dep_provenance_sha384s=dep_provs,
            )
            if explicit_tier is not None:
                tier_counts[explicit_tier] += 1
            step_receipts.append(
                StepExecutionReceipt(
                    step_id=step.step_id,
                    status="failed",
                    started_utc=step_started,
                    completed_utc=_utc_now_iso(),
                    input_sha384=input_sha,
                    output_sha384=out_sha,
                    prev_provenance_sha384=prev_prov,
                    dep_provenance_sha384s=dep_provs,
                    step_provenance_sha384=prov,
                    error=err_msg,
                    output_preview=out_payload,
                    gear_tier=explicit_tier,
                    pack_uri=step_pack_uri,
                    elapsed_ms=round((time.perf_counter() - step_t0) * 1000.0, 3),
                )
            )
            failed_step_id = step.step_id
            failure_error = err_msg
            break

        try:
            output = step.runner(copy.deepcopy(step_input))
        except Exception as exc:  # noqa: BLE001
            err_msg = f"{type(exc).__name__}: {exc}"
            out_payload = {"error": err_msg, "status": "error"}
            out_sha = _sha384_canonical(out_payload)
            prov = _compute_step_provenance(
                step_id=step.step_id,
                status="failed",
                input_sha384=input_sha,
                output_sha384=out_sha,
                prev_provenance_sha384=prev_prov,
                dep_provenance_sha384s=dep_provs,
            )
            if explicit_tier is not None:
                tier_counts[explicit_tier] += 1
            step_receipts.append(
                StepExecutionReceipt(
                    step_id=step.step_id,
                    status="failed",
                    started_utc=step_started,
                    completed_utc=_utc_now_iso(),
                    input_sha384=input_sha,
                    output_sha384=out_sha,
                    prev_provenance_sha384=prev_prov,
                    dep_provenance_sha384s=dep_provs,
                    step_provenance_sha384=prov,
                    error=err_msg,
                    output_preview=out_payload,
                    gear_tier=explicit_tier,
                    pack_uri=step_pack_uri,
                    elapsed_ms=round((time.perf_counter() - step_t0) * 1000.0, 3),
                )
            )
            failed_step_id = step.step_id
            failure_error = err_msg
            break

        is_err, err_reason = _detect_error_output(output)
        normalized_out = _normalize_for_json(output)
        out_sha = _sha384_canonical(normalized_out)
        status = "failed" if is_err else "succeeded"
        prov = _compute_step_provenance(
            step_id=step.step_id,
            status=status,
            input_sha384=input_sha,
            output_sha384=out_sha,
            prev_provenance_sha384=prev_prov,
            dep_provenance_sha384s=dep_provs,
        )
        inferred_tier = _infer_step_gear_tier(step, output)
        if inferred_tier is not None:
            tier_counts[inferred_tier] += 1
        resolved_uri = _resolve_step_pack_uri(step, output)
        if resolved_uri and resolved_uri not in pack_uris:
            pack_uris.append(resolved_uri)
        step_receipts.append(
            StepExecutionReceipt(
                step_id=step.step_id,
                status=status,
                started_utc=step_started,
                completed_utc=_utc_now_iso(),
                input_sha384=input_sha,
                output_sha384=out_sha,
                prev_provenance_sha384=prev_prov,
                dep_provenance_sha384s=dep_provs,
                step_provenance_sha384=prov,
                error=err_reason if is_err else None,
                output_preview=normalized_out,
                gear_tier=inferred_tier,
                pack_uri=resolved_uri,
                elapsed_ms=round((time.perf_counter() - step_t0) * 1000.0, 3),
            )
        )
        if is_err:
            failed_step_id = step.step_id
            failure_error = err_reason
            break

        step_outputs[step.step_id] = output
        step_provenances[step.step_id] = prov
        prev_prov = prov
        completed.append((step, step_input, output))
        completed_step_ids.append(step.step_id)
        if checkpoint_path is not None:
            ckpt = build_chain_checkpoint(
                chain_id=chain_id,
                execution_order=execution_order,
                completed_step_ids=completed_step_ids,
                step_outputs=step_outputs,
                step_receipts=step_receipts,
                step_provenances=step_provenances,
                prev_provenance_sha384=prev_prov,
                tier_counts=tier_counts,
                pack_uris=pack_uris,
            )
            save_chain_checkpoint(checkpoint_path, ckpt)

    rollback_receipts: list[RollbackReceipt] = []
    pin_rolled_back = False
    stage_rolled_back = False
    chain_status = "succeeded"

    if failed_step_id is not None:
        chain_status = "failed"
        rollback_receipts = _execute_lifo_rollbacks(completed)
        if pin_store is not None and pin_snapshot is not None:
            pin_rolled_back = pin_store.restore_pin(pin_snapshot)
        if stage_controller is not None and stage_snapshot is not None:
            stage_rolled_back = stage_controller.restore_state(stage_snapshot)

    chain_prov = _compute_chain_provenance(
        chain_id=chain_id,
        status=chain_status,
        step_receipts=step_receipts,
        rollback_receipts=rollback_receipts,
        pin_rolled_back=pin_rolled_back,
        stage_rolled_back=stage_rolled_back,
    )
    elapsed_ms = round((time.perf_counter() - chain_t0) * 1000.0, 3)
    return ChainExecutionReceipt(
        chain_id=chain_id,
        status=chain_status,
        execution_order=execution_order,
        started_utc=started_utc,
        completed_utc=_utc_now_iso(),
        failed_step_id=failed_step_id,
        error=failure_error,
        step_receipts=step_receipts,
        rollback_receipts=rollback_receipts,
        pin_rolled_back=pin_rolled_back,
        stage_rolled_back=stage_rolled_back,
        chain_provenance_sha384=chain_prov,
        step_outputs=step_outputs,
        tier_counts=tier_counts,
        pack_uris=pack_uris,
        total_steps=len(step_receipts),
        elapsed_ms=elapsed_ms,
    )


class PackChainRunner:
    """Reusable facade binding optional composer, pin store, and stage controller."""

    def __init__(
        self,
        *,
        composer: SmartScriptComposer | None = None,
        pin_store: ActiveDoPinStore | None = None,
        stage_controller: StageController | None = None,
    ) -> None:
        self.composer = composer
        self.pin_store = pin_store
        self.stage_controller = stage_controller

    def run(
        self,
        steps: Sequence[ChainStepSpec],
        *,
        chain_id: str = "chain",
        initial_inputs: Mapping[str, Any] | None = None,
        checkpoint_path: str | Path | None = None,
        resume_from: str | Path | None = None,
    ) -> ChainExecutionReceipt:
        return run_pack_chain(
            steps,
            chain_id=chain_id,
            initial_inputs=initial_inputs,
            composer=self.composer,
            pin_store=self.pin_store,
            stage_controller=self.stage_controller,
            checkpoint_path=checkpoint_path,
            resume_from=resume_from,
        )


__all__ = [
    "ADOPTION_RECEIPT_SCHEMA_VERSION",
    "CHECKPOINT_SCHEMA_VERSION",
    "ChainCheckpoint",
    "ChainExecutionReceipt",
    "ChainStepError",
    "ChainStepSpec",
    "ChainValidationError",
    "PackChainRunner",
    "PackChainStep",
    "ReplayParityResult",
    "RollbackReceipt",
    "StepExecutionReceipt",
    "build_chain_checkpoint",
    "compare_chain_replay",
    "compute_checkpoint_sha384",
    "load_chain_checkpoint",
    "run_pack_chain",
    "save_chain_checkpoint",
    "topological_sort_steps",
    "validate_checkpoint_for_chain",
]
