"""Standalone Live Multi-Pack Composition Studio CLI.

Pure Python 3.11+ stdlib CLI implementing a 4-stage multi-pack composition
pipeline:
1. Goal Discovery & Matching (PackRegistry airlock + catalog/index + semantic similarity)
2. Fail-Closed Policy Evaluation (DENY > AUDIT > ALLOW, effect checker, static AST scan)
3. Dry-Run Plan Preview (--dry-run with DAG step counts, PQC trust, SHA-384 plan digest)
4. Live Multi-Pack Chained Execution (PackChainRunner + DagExecutor + LIFO rollback)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.plan_cli import evaluate_pack_trust
from smartscript_depot.bridge.trust_cli import TrustStoreError
from smartscript_depot.constitution.kernel import canonical_json_bytes
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
)
from smartscript_depot.explain import build_dry_run_plan
from smartscript_depot.feed.index_manifest import (
    PackSearchResult,
    discover_pack_catalog,
    search_index_packs,
)
from smartscript_depot.meta.chain_runner import (
    ChainExecutionReceipt,
    ChainStepSpec,
    PackChainRunner,
)
from smartscript_depot.meta.composer import (
    default_semantic_similarity,
    static_ast_safety_scan,
)
from smartscript_depot.security.capability_policy_engine import (
    CapabilityFinding,
    CapabilityPolicy,
    CapabilityPolicyRule,
    PolicyAction,
    PolicyLoadError,
    evaluate_manifest_permissions,
    load_capability_policy,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)
from smartscript_depot.verification.effect_checker import check_manifest_effects

COMPOSE_SCHEMA_VERSION = "depot.bridge.compose.v1"
PRECEDENCE_RULE = "DENY > AUDIT > ALLOW"

DEFAULT_READ_ONLY_POLICY = CapabilityPolicy(
    policy_id="compose-default-read-only",
    rules=(
        CapabilityPolicyRule(
            rule_id="allow-read-only",
            action=PolicyAction.ALLOW,
            capabilities=("read_only",),
            reason="Default composition policy allows read_only effects only.",
        ),
    ),
    default_action=PolicyAction.DENY,
)

__all__ = [
    "COMPOSE_SCHEMA_VERSION",
    "DEFAULT_READ_ONLY_POLICY",
    "PRECEDENCE_RULE",
    "compose_packs",
    "format_compose_plain",
    "main",
]


@dataclass(frozen=True)
class _SelectedPack:
    stage_index: int
    uri: str
    source_path: Path
    manifest: DagManifest
    raw_manifest: dict[str, Any]
    raw_text: str
    match_score: float
    match_source: str


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: UP017


def _sha384_canonical(payload: Any) -> str:
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


def _parse_registry_root(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = spec.split("=", 1)
    ns = namespace.strip().strip("/")
    root_dir = raw_dir.strip()
    if not ns or not root_dir:
        msg = f"Invalid --registry-root value {spec!r}; expected namespace=dir"
        raise ValueError(msg)
    return ns, Path(root_dir)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        msg = f"--limit must be a positive integer, got {raw!r}"
        raise ValueError(msg) from exc
    if value <= 0:
        msg = f"--limit must be a positive integer, got {value}"
        raise ValueError(msg)
    return value


def _parse_inputs(
    kv_inputs: Sequence[str] | None,
    inputs_json: str | None,
) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    if inputs_json:
        try:
            loaded = json.loads(inputs_json)
        except json.JSONDecodeError as exc:
            msg = f"Invalid --inputs-json payload: {exc}"
            raise ValueError(msg) from exc
        if not isinstance(loaded, dict):
            msg = "--inputs-json must decode to a JSON object"
            raise ValueError(msg)
        parsed.update(loaded)

    for item in kv_inputs or ():
        if "=" not in item:
            msg = f"Invalid --input value {item!r}; expected key=value"
            raise ValueError(msg)
        key, raw_val = item.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            msg = f"Invalid --input value {item!r}; key must be non-empty"
            raise ValueError(msg)
        try:
            parsed[clean_key] = json.loads(raw_val)
        except json.JSONDecodeError:
            parsed[clean_key] = raw_val
    return parsed


def _build_registry(
    packs_dirs: Sequence[str] | None = None,
    registry_roots: Sequence[str] | None = None,
) -> tuple[PackRegistry, list[tuple[str, Path]]]:
    reg_roots: list[tuple[str, Path]] = []
    for spec in registry_roots or ():
        reg_roots.append(_parse_registry_root(spec))

    for pdir_raw in packs_dirs or ():
        pdir = Path(pdir_raw)
        if not pdir.is_dir():
            msg = f"Packs directory not found: {pdir}"
            raise ValueError(msg)
        if any(pdir.glob("*.json")):
            reg_roots.append((pdir.name, pdir))
            reg_roots.append(("local", pdir))
        for subdir in sorted(pdir.iterdir()):
            if subdir.is_dir() and not subdir.name.startswith(("_", ".")):
                reg_roots.append((subdir.name, subdir))

    registry = PackRegistry(
        include_defaults=True,
        discover_plugins=False,
        pqc_strict=False,
    )
    for ns, root_dir in reg_roots:
        registry.register_root(ns, root_dir)
    return registry, reg_roots


def _airlock_and_resolve(target: str, registry: PackRegistry) -> Path:
    registry._airlock_uri_input(target)
    if not target.startswith("depot://"):
        validate_entry_point_path(target)
    resolved = registry.resolve_uri(target)
    registry._airlock_resolved_path(target, resolved)
    return resolved


def _load_resolved_pack(
    target: str,
    registry: PackRegistry,
    *,
    stage_index: int,
    match_score: float,
    match_source: str,
) -> _SelectedPack:
    pack_path = _airlock_and_resolve(target, registry)
    raw_text = pack_path.read_text(encoding="utf-8-sig")
    try:
        raw_obj = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        msg = f"Invalid JSON in pack {target!r}: {exc}"
        raise DagValidationError(msg) from exc
    if not isinstance(raw_obj, dict):
        msg = f"Pack manifest must be a JSON object: {target!r}"
        raise DagValidationError(msg)

    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            parent_path = _airlock_and_resolve(ref, registry)
            parent_manifest = load_manifest_from_file(parent_path)
            registry._airlock_manifest_refs(parent_manifest, pack_root=parent_path.parent)
            return parent_manifest

        manifest = resolve_manifest_inheritance(manifest, _load_parent)

    uri = str(
        raw_obj.get("uri")
        or (target.split("#", 1)[0] if target.startswith("depot://") else "")
        or manifest.id
        or manifest.name
        or pack_path.stem
    )
    return _SelectedPack(
        stage_index=stage_index,
        uri=uri,
        source_path=pack_path,
        manifest=manifest,
        raw_manifest=raw_obj,
        raw_text=raw_text,
        match_score=round(float(match_score), 6),
        match_source=match_source,
    )


def _score_candidate(goal: str, item: PackSearchResult) -> float:
    candidate_text = " ".join(
        part
        for part in (
            item.uri,
            item.name,
            item.description,
            " ".join(item.tags),
            " ".join(item.capabilities),
        )
        if part
    )
    sim = default_semantic_similarity(goal, candidate_text)
    return round(float(item.score) + sim, 6)


def _discover_matching_packs(
    goal: str,
    *,
    registry: PackRegistry,
    packs_dirs: Sequence[str] | None,
    reg_roots: Sequence[tuple[str, Path]],
    index_path: str | None,
    limit: int | None,
) -> list[_SelectedPack]:
    if not goal.strip():
        msg = "A non-empty goal is required when --pack is not specified."
        raise ValueError(msg)

    primary_packs_dir = packs_dirs[0] if packs_dirs else None
    include_defaults = index_path is None and primary_packs_dir is None and not reg_roots
    catalog = discover_pack_catalog(
        packs_dir=primary_packs_dir,
        registry_roots=reg_roots or None,
        index_path=index_path,
        include_defaults=include_defaults,
    )
    initial_matches = search_index_packs(goal, packs=catalog)
    ranked_targets: list[tuple[float, str, str]] = []
    if not initial_matches:
        for entry in catalog:
            uri = str(entry.get("uri") or "")
            name = str(entry.get("name") or "")
            description = str(entry.get("description") or "")
            tags = tuple(str(t) for t in (entry.get("tags") or ()))
            capabilities = tuple(str(c) for c in (entry.get("capabilities") or ()))
            cand_text = " ".join(
                part
                for part in (
                    uri,
                    name,
                    description,
                    " ".join(tags),
                    " ".join(capabilities),
                )
                if part
            )
            sim = default_semantic_similarity(goal, cand_text)
            if sim > 0.0:
                target = str(entry.get("source_path") or entry.get("path") or uri)
                ranked_targets.append((round(sim, 6), uri, target))
        ranked_targets.sort(key=lambda row: (-row[0], row[1]))
    else:
        for item in initial_matches:
            score = _score_candidate(goal, item)
            target = str(getattr(item, "source_path", "") or item.uri)
            ranked_targets.append((score, item.uri, target))
        ranked_targets.sort(key=lambda row: (-row[0], row[1]))

    if limit is not None:
        ranked_targets = ranked_targets[:limit]

    if not ranked_targets:
        msg = f"No packs matched goal {goal!r}."
        raise PackNotFoundError(msg)

    selected: list[_SelectedPack] = []
    for idx, (score, _uri, target) in enumerate(ranked_targets, start=1):
        selected.append(
            _load_resolved_pack(
                target,
                registry,
                stage_index=idx,
                match_score=score,
                match_source="catalog_search",
            )
        )
    return selected


def _extract_effect_findings(manifest: DagManifest) -> list[CapabilityFinding]:
    effect_result = check_manifest_effects(manifest)
    findings: list[CapabilityFinding] = []
    for eff in effect_result.inferred_effects:
        token = str(eff).strip()
        if token:
            findings.append(
                CapabilityFinding(
                    capability=token,
                    source="effect_checker_inferred",
                    node_path="manifest",
                    message="Inferred by static effect checker",
                )
            )
    for violation in effect_result.violations:
        for esc in getattr(violation, "escalated_effects", ()):
            token = str(esc).strip()
            if token:
                findings.append(
                    CapabilityFinding(
                        capability=token,
                        source="effect_checker_violation",
                        node_path=str(getattr(violation, "node_path", "manifest")),
                        message=str(getattr(violation, "message", "")),
                    )
                )
    return findings


def _evaluate_pack_policy_gate(
    pack: _SelectedPack,
    policy: CapabilityPolicy,
) -> dict[str, Any]:
    extra_findings = _extract_effect_findings(pack.manifest)
    ast_findings = static_ast_safety_scan(pack.raw_text)
    for reason in ast_findings:
        extra_findings.append(
            CapabilityFinding(
                capability=f"ast_safety:{reason}",
                source="static_ast_safety_scan",
                node_path="manifest",
                message=f"Static AST safety violation: {reason}",
            )
        )

    risk_level = str(pack.raw_manifest.get("risk_level") or "*")
    verdict = evaluate_manifest_permissions(
        pack.raw_manifest,
        policy,
        pack_id=pack.uri,
        org_scope="*",
        risk_level=risk_level,
        extra_findings=extra_findings,
    )
    allowed = verdict.verdict == PolicyAction.ALLOW and not ast_findings
    denied_reasons = list(verdict.denied_reasons)
    for reason in ast_findings:
        denied_reasons.append(f"static_ast_safety_scan:{reason}")

    return {
        "pack_id": pack.uri,
        "policy_id": policy.policy_id,
        "policy_digest": verdict.policy_digest,
        "precedence": PRECEDENCE_RULE,
        "verdict": PolicyAction.DENY.value if ast_findings else verdict.verdict.value,
        "allowed": allowed,
        "ast_safety_findings": ast_findings,
        "denied_reasons": denied_reasons,
        "decisions": [d.to_dict() for d in verdict.decisions],
    }


def _build_plan_stage(
    pack: _SelectedPack,
    policy_report: Mapping[str, Any],
    registry: PackRegistry,
) -> dict[str, Any]:
    ordered_steps = topological_sort_steps(pack.manifest.steps)
    dry_plan = build_dry_run_plan(
        pack.raw_manifest,
        [step.to_dict() for step in ordered_steps],
    )
    trust = evaluate_pack_trust(pack.source_path, registry=registry)
    return {
        "stage": pack.stage_index,
        "pack_id": pack.uri,
        "name": pack.manifest.name,
        "source_path": str(pack.source_path),
        "match_score": pack.match_score,
        "match_source": pack.match_source,
        "step_count": len(ordered_steps),
        "step_ids": [step.id for step in ordered_steps],
        "required_inputs": list(dry_plan.get("required_inputs", ())),
        "optional_inputs": list(dry_plan.get("optional_inputs", ())),
        "policy_verdict": policy_report["verdict"],
        "policy_allowed": bool(policy_report["allowed"]),
        "pqc_trust_status": trust["status"],
        "pqc_trust": trust,
    }


def _execute_pack_chain(
    selected_packs: Sequence[_SelectedPack],
    *,
    registry: PackRegistry,
    initial_inputs: Mapping[str, Any],
    offline: bool,
) -> ChainExecutionReceipt:
    executor = DagExecutor(registry=registry, offline=offline, pqc_strict=False)
    chain_steps: list[ChainStepSpec] = []
    prev_step_id: str | None = None

    for pack in selected_packs:
        step_id = f"stage_{pack.stage_index}_{pack.manifest.name or pack.stage_index}"

        def _make_runner(
            target_manifest: DagManifest,
            target_uri: str,
            prior_id: str | None,
        ) -> Any:
            def _run(step_inputs: dict[str, Any]) -> dict[str, Any]:
                ctx = dict(step_inputs)
                prior_out = ctx.pop("_prior_stage_output", None)
                if isinstance(prior_out, Mapping):
                    ctx["previous_pack_output"] = dict(prior_out)
                    prior_outputs = prior_out.get("outputs")
                    if isinstance(prior_outputs, Mapping):
                        for k, v in prior_outputs.items():
                            ctx.setdefault(str(k), v)
                receipt = executor.execute(target_manifest, context=ctx, offline=offline)
                is_failed = receipt.status in {"error", "failed", "halted"}
                return {
                    "ok": not is_failed,
                    "status": "error" if is_failed else receipt.status,
                    "pack_id": target_uri,
                    "script_id": receipt.script_id,
                    "run_id": receipt.run_id,
                    "provenance": receipt.provenance,
                    "outputs": dict(receipt.outputs),
                    "step_receipts": list(receipt.step_receipts),
                    "error": None if not is_failed else f"Pack {target_uri} finished with status={receipt.status}",
                }

            return _run

        def _make_rollback(target_uri: str) -> Any:
            def _rollback(_inp: dict[str, Any], _out: Any) -> dict[str, Any]:
                return {"rolled_back_pack": target_uri}

            return _rollback

        depends_on = (prev_step_id,) if prev_step_id is not None else ()
        input_map = {"_prior_stage_output": prev_step_id} if prev_step_id is not None else None
        chain_steps.append(
            ChainStepSpec(
                step_id=step_id,
                runner=_make_runner(pack.manifest, pack.uri, prev_step_id),
                depends_on=depends_on,
                input_map=input_map,
                on_rollback=_make_rollback(pack.uri),
            )
        )
        prev_step_id = step_id

    runner = PackChainRunner()
    return runner.run(
        chain_steps,
        chain_id="compose-studio-chain",
        initial_inputs=initial_inputs,
    )


def compose_packs(
    goal: str,
    *,
    packs: Sequence[str] | None = None,
    packs_dirs: Sequence[str] | None = None,
    registry_roots: Sequence[str] | None = None,
    index_path: str | None = None,
    limit: int | None = None,
    policy_path: str | None = None,
    dry_run: bool = False,
    initial_inputs: Mapping[str, Any] | None = None,
    offline: bool = False,
) -> tuple[dict[str, Any], int]:
    """Run the 4-stage multi-pack composition pipeline and return (report, exit_code)."""
    t0 = time.perf_counter()
    registry, reg_roots = _build_registry(packs_dirs=packs_dirs, registry_roots=registry_roots)

    if packs:
        selected = [
            _load_resolved_pack(
                target,
                registry,
                stage_index=idx,
                match_score=1.0,
                match_source="explicit_pack",
            )
            for idx, target in enumerate(packs, start=1)
        ]
    else:
        selected = _discover_matching_packs(
            goal,
            registry=registry,
            packs_dirs=packs_dirs,
            reg_roots=reg_roots,
            index_path=index_path,
            limit=limit,
        )

    policy = (
        load_capability_policy(policy_path)
        if policy_path is not None
        else DEFAULT_READ_ONLY_POLICY
    )
    policy_reports = [_evaluate_pack_policy_gate(pack, policy) for pack in selected]
    violations = [rep for rep in policy_reports if not rep["allowed"]]

    plan_stages = [
        _build_plan_stage(pack, rep, registry)
        for pack, rep in zip(selected, policy_reports, strict=True)
    ]
    plan_payload = {
        "goal": goal,
        "policy_id": policy.policy_id,
        "stages": plan_stages,
    }
    plan_digest = _sha384_canonical(plan_payload)
    executed_at_utc = _utc_now_iso()

    if violations:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        report: dict[str, Any] = {
            "schema_version": COMPOSE_SCHEMA_VERSION,
            "ok": False,
            "mode": "dry_run" if dry_run else "live",
            "goal": goal,
            "executed_at_utc": executed_at_utc,
            "elapsed_ms": elapsed_ms,
            "policy_gate": {
                "passed": False,
                "policy_id": policy.policy_id,
                "policy_source": str(policy_path) if policy_path else "builtin:compose-default-read-only",
                "precedence": PRECEDENCE_RULE,
                "pack_verdicts": policy_reports,
                "violations": violations,
            },
            "plan": {
                "plan_digest_sha384": plan_digest,
                "stage_count": len(plan_stages),
                "stages": plan_stages,
            },
            "execution": None,
            "receipt_digest_sha384": _sha384_canonical(
                {"ok": False, "plan_digest_sha384": plan_digest, "violations": violations}
            ),
        }
        return report, 1

    if dry_run:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        report = {
            "schema_version": COMPOSE_SCHEMA_VERSION,
            "ok": True,
            "mode": "dry_run",
            "goal": goal,
            "executed_at_utc": executed_at_utc,
            "elapsed_ms": elapsed_ms,
            "policy_gate": {
                "passed": True,
                "policy_id": policy.policy_id,
                "policy_source": str(policy_path) if policy_path else "builtin:compose-default-read-only",
                "precedence": PRECEDENCE_RULE,
                "pack_verdicts": policy_reports,
                "violations": [],
            },
            "plan": {
                "plan_digest_sha384": plan_digest,
                "stage_count": len(plan_stages),
                "stages": plan_stages,
            },
            "execution": None,
            "receipt_digest_sha384": _sha384_canonical(
                {"ok": True, "mode": "dry_run", "plan_digest_sha384": plan_digest}
            ),
        }
        return report, 0

    chain_receipt = _execute_pack_chain(
        selected,
        registry=registry,
        initial_inputs=initial_inputs or {},
        offline=offline,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    exec_ok = chain_receipt.status == "succeeded"
    exec_dict = chain_receipt.to_dict()
    receipt_digest = _sha384_canonical(
        {
            "ok": exec_ok,
            "plan_digest_sha384": plan_digest,
            "chain_provenance_sha384": chain_receipt.chain_provenance_sha384,
            "status": chain_receipt.status,
        }
    )
    report = {
        "schema_version": COMPOSE_SCHEMA_VERSION,
        "ok": exec_ok,
        "mode": "live",
        "goal": goal,
        "executed_at_utc": executed_at_utc,
        "elapsed_ms": elapsed_ms,
        "policy_gate": {
            "passed": True,
            "policy_id": policy.policy_id,
            "policy_source": str(policy_path) if policy_path else "builtin:compose-default-read-only",
            "precedence": PRECEDENCE_RULE,
            "pack_verdicts": policy_reports,
            "violations": [],
        },
        "plan": {
            "plan_digest_sha384": plan_digest,
            "stage_count": len(plan_stages),
            "stages": plan_stages,
        },
        "execution": exec_dict,
        "receipt_digest_sha384": receipt_digest,
    }
    return report, (0 if exec_ok else 1)


def format_compose_plain(report: Mapping[str, Any]) -> str:
    """Format a plain-English summary of the 4-stage composition report."""
    lines = [
        f"Smartscript-Depot Composition Studio ({report['schema_version']})",
        f"Goal:            {report['goal'] or '(explicit packs)'}",
        f"Mode:            {report['mode']}",
        f"Executed (UTC):  {report['executed_at_utc']}",
        f"Elapsed (ms):    {report['elapsed_ms']}",
        "",
        "Selected Packs:",
    ]
    for stage in report["plan"]["stages"]:
        lines.append(
            f"  {stage['stage']}. {stage['pack_id']} "
            f"(steps={stage['step_count']}, policy={stage['policy_verdict']}, "
            f"pqc={stage['pqc_trust_status']})"
        )

    gate = report["policy_gate"]
    gate_label = "PASSED" if gate["passed"] else "DENIED (FAIL-CLOSED)"
    lines.extend(
        [
            "",
            f"Policy Gate:     {gate_label} [{gate['policy_id']} | {gate['precedence']}]",
        ]
    )
    if gate["violations"]:
        for violation in gate["violations"]:
            reasons = ", ".join(violation.get("denied_reasons") or ("denied by policy",))
            lines.append(f"  - {violation['pack_id']}: {violation['verdict']} ({reasons})")

    lines.append(f"Plan SHA-384:    {report['plan']['plan_digest_sha384']}")
    execution = report.get("execution")
    if execution is None:
        if gate["passed"]:
            lines.append("Execution:       Skipped (--dry-run preview only)")
        else:
            lines.append("Execution:       Aborted (0 packs executed due to policy gate)")
    else:
        lines.append(
            f"Execution:       {execution['status']} "
            f"(stages={len(execution['step_receipts'])}, "
            f"rollbacks={len(execution['rollback_receipts'])})"
        )
        if execution.get("failed_step_id"):
            lines.append(
                f"Failed Stage:    {execution['failed_step_id']} ({execution.get('error', '')})"
            )
    lines.append(f"Receipt SHA-384: {report['receipt_digest_sha384']}")
    return "\n".join(lines)


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {
            "schema_version": COMPOSE_SCHEMA_VERSION,
            "ok": False,
            "error_code": error_code,
            "error": message,
        }
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-compose",
        description="Live Multi-Pack Composition Studio CLI (discover, policy-gate, plan, chain).",
    )
    parser.add_argument(
        "goal",
        nargs="*",
        help="Goal description used to discover and rank matching packs.",
    )
    parser.add_argument(
        "--pack",
        action="append",
        default=None,
        help="Explicit pack URI or path to include in the chain (repeatable).",
    )
    parser.add_argument(
        "--packs-dir",
        action="append",
        default=None,
        help="Local pack directory to include (repeatable).",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Additional PackRegistry root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--index",
        default=None,
        help="Path to a depot index manifest JSON file.",
    )
    parser.add_argument(
        "--limit",
        default=None,
        help="Optional positive integer limit on matched packs.",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Path to a CapabilityPolicy JSON file (defaults to read-only default-deny).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview the multi-pack composition plan without executing any steps.",
    )
    parser.add_argument(
        "--input",
        dest="inputs",
        action="append",
        default=None,
        help="Initial input as key=value (repeatable).",
    )
    parser.add_argument(
        "--inputs-json",
        default=None,
        help="JSON object string of initial inputs.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Execute packs in offline mode without external model routers.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the Live Multi-Pack Composition Studio CLI."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "compose":
        raw_argv = raw_argv[1:]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    as_json = bool(args.json)

    try:
        limit = _positive_int(args.limit) if args.limit is not None else None
        initial_inputs = _parse_inputs(args.inputs, args.inputs_json)
        goal_text = " ".join(args.goal).strip()
        report, exit_code = compose_packs(
            goal_text,
            packs=args.pack,
            packs_dirs=args.packs_dir,
            registry_roots=args.registry_root,
            index_path=args.index,
            limit=limit,
            policy_path=args.policy,
            dry_run=bool(args.dry_run),
            initial_inputs=initial_inputs,
            offline=bool(args.offline),
        )
    except (
        ValueError,
        TypeError,
        OSError,
        PackNotFoundError,
        PackTrustError,
        EntryPointAirlockError,
        DagValidationError,
        PolicyLoadError,
        TrustStoreError,
        TransparencyLogError,
        CheckpointIntegrityError,
    ) as exc:
        return _emit_error("compose_error", str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True))
    else:
        print(format_compose_plain(report))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
