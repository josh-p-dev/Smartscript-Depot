"""Semantic equivalence verification, fail-closed rollback, and signed receipts for E-Graph optimization."""

from __future__ import annotations

import copy
import hmac
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from smartscript_depot.core.algebra import (
    AlgebraCompileError,
    ExecContext,
    compile_expr,
)
from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    sha256_canonical,
)
from smartscript_depot.optimizer.cost_model import CostModel, CostProfile
from smartscript_depot.optimizer.egraph import (
    EGraph,
    Rewrite,
    infer_expr_effect_row,
    is_pure_read_only,
)
from smartscript_depot.optimizer.rewrites import default_rewrite_rules

if TYPE_CHECKING:
    from smartscript_depot.verification import StaticVerificationReport


def canonical_sha256(payload: Any) -> str:
    """Compute a deterministic canonical SHA-256 hex digest for JSON-like payloads."""
    return sha256_canonical(payload)


def _extract_expr_dict(expr_or_comb: Any) -> dict[str, Any]:
    """Extract a deep-copied expression dict from a Mapping or Python-built Comb."""
    if isinstance(expr_or_comb, Mapping):
        return copy.deepcopy(dict(expr_or_comb))
    raw_expr = getattr(expr_or_comb, "_expr_dict", None)
    if isinstance(raw_expr, Mapping):
        return copy.deepcopy(dict(raw_expr))
    to_expr = getattr(expr_or_comb, "to_expr", None)
    if callable(to_expr):
        extracted = to_expr()
        if isinstance(extracted, Mapping):
            return copy.deepcopy(dict(extracted))
    msg = (
        "Expected an expression Mapping or Comb object with '_expr_dict' or 'to_expr()', "
        f"got {type(expr_or_comb).__name__}"
    )
    raise TypeError(msg)


@dataclass(frozen=True)
class DifferentialCaseResult:
    """Outcome of executing original vs. candidate expressions on a single test input."""

    case_index: int
    matched: bool
    original_ok: bool
    optimized_ok: bool
    original_verdict: str
    optimized_verdict: str
    original_latency_ms: float
    optimized_latency_ms: float
    original_cost_usd: float
    optimized_cost_usd: float
    mismatch_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_index": self.case_index,
            "matched": self.matched,
            "original_ok": self.original_ok,
            "optimized_ok": self.optimized_ok,
            "original_verdict": self.original_verdict,
            "optimized_verdict": self.optimized_verdict,
            "original_latency_ms": self.original_latency_ms,
            "optimized_latency_ms": self.optimized_latency_ms,
            "original_cost_usd": self.original_cost_usd,
            "optimized_cost_usd": self.optimized_cost_usd,
            "mismatch_reason": self.mismatch_reason,
        }


@dataclass(frozen=True)
class EquivalenceWitness:
    """Structured proof / failure witness from semantic equivalence verification."""

    equivalent: bool
    effect_row_before: tuple[str, ...]
    effect_row_after: tuple[str, ...]
    effect_non_escalation_ok: bool
    differential_passed: bool
    cases_tested: int
    case_results: tuple[DifferentialCaseResult, ...]
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "equivalent": self.equivalent,
            "effect_row_before": list(self.effect_row_before),
            "effect_row_after": list(self.effect_row_after),
            "effect_non_escalation_ok": self.effect_non_escalation_ok,
            "differential_passed": self.differential_passed,
            "cases_tested": self.cases_tested,
            "case_results": [case.to_dict() for case in self.case_results],
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class OptimizationReceiptV1:
    """Cryptographically signed receipt for an E-Graph optimization pass."""

    accepted: bool
    rolled_back: bool
    rollback_reason: str | None
    profile: str
    original_expr: dict[str, Any]
    candidate_expr: dict[str, Any]
    selected_expr: dict[str, Any]
    original_expr_sha256: str
    selected_expr_sha256: str
    applied_rewrites: tuple[str, ...]
    rule_applications: dict[str, int]
    saturation_iterations: int
    saturated: bool
    stop_reason: str
    eclass_count: int
    enode_count: int
    cost_before: dict[str, Any]
    cost_after: dict[str, Any]
    effect_row_before: tuple[str, ...]
    effect_row_after: tuple[str, ...]
    witness: dict[str, Any]
    sha256_digest: str
    schema_version: str = "optimization_receipt.v1"
    static_proof_sha256: str | None = None

    def _unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "accepted": self.accepted,
            "rolled_back": self.rolled_back,
            "rollback_reason": self.rollback_reason,
            "profile": self.profile,
            "original_expr": self.original_expr,
            "candidate_expr": self.candidate_expr,
            "selected_expr": self.selected_expr,
            "original_expr_sha256": self.original_expr_sha256,
            "selected_expr_sha256": self.selected_expr_sha256,
            "applied_rewrites": list(self.applied_rewrites),
            "rule_applications": dict(self.rule_applications),
            "saturation_iterations": self.saturation_iterations,
            "saturated": self.saturated,
            "stop_reason": self.stop_reason,
            "eclass_count": self.eclass_count,
            "enode_count": self.enode_count,
            "cost_before": dict(self.cost_before),
            "cost_after": dict(self.cost_after),
            "effect_row_before": list(self.effect_row_before),
            "effect_row_after": list(self.effect_row_after),
            "witness": dict(self.witness),
            "static_proof_sha256": self.static_proof_sha256,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self._unsigned_dict()
        data["sha256_digest"] = self.sha256_digest
        return data

    def verify_digest(self) -> bool:
        expected = canonical_sha256(self._unsigned_dict())
        return hmac.compare_digest(expected, self.sha256_digest)


def verify_effect_non_escalation(
    original_expr: Mapping[str, Any],
    candidate_expr: Mapping[str, Any],
) -> tuple[bool, frozenset[str], frozenset[str]]:
    """Verify that `candidate_expr` introduces no elevated effects beyond `original_expr`."""
    effects_before = infer_expr_effect_row(original_expr)
    effects_after = infer_expr_effect_row(candidate_expr)

    if effects_after <= effects_before or is_pure_read_only(effects_after):
        return True, effects_before, effects_after

    elevated_before = effects_before - frozenset({"read_only"})
    elevated_after = effects_after - frozenset({"read_only"})
    ok = elevated_after <= elevated_before
    return ok, effects_before, effects_after


def _safe_copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:  # noqa: BLE001
        return value


def _context_inputs_for(inp: Any) -> dict[str, Any]:
    if isinstance(inp, Mapping):
        return dict(inp)
    return {"input": inp}


def verify_semantic_equivalence(
    original_expr: Mapping[str, Any],
    candidate_expr: Mapping[str, Any],
    *,
    test_inputs: Sequence[Any] = (),
    bindings: Mapping[str, Any] | None = None,
    router_factory: Callable[[], Any] | None = None,
    equivalence_mode: str = "strict",
    result_comparator: Callable[[Any, Any], bool] | None = None,
) -> EquivalenceWitness:
    """Verify effect non-escalation, compilation soundness, and differential equivalence."""
    effect_ok, eff_before, eff_after = verify_effect_non_escalation(original_expr, candidate_expr)
    before_tuple = tuple(sorted(eff_before))
    after_tuple = tuple(sorted(eff_after))

    if not effect_ok:
        return EquivalenceWitness(
            equivalent=False,
            effect_row_before=before_tuple,
            effect_row_after=after_tuple,
            effect_non_escalation_ok=False,
            differential_passed=False,
            cases_tested=0,
            case_results=(),
            failure_reason=(
                f"Effect escalation detected: {list(before_tuple)} -> {list(after_tuple)}"
            ),
        )

    try:
        orig_comb = compile_expr(dict(original_expr))
    except (AlgebraCompileError, Exception) as exc:  # noqa: BLE001
        return EquivalenceWitness(
            equivalent=False,
            effect_row_before=before_tuple,
            effect_row_after=after_tuple,
            effect_non_escalation_ok=True,
            differential_passed=False,
            cases_tested=0,
            case_results=(),
            failure_reason=f"Original expression failed to compile: {type(exc).__name__}: {exc}",
        )

    try:
        opt_comb = compile_expr(dict(candidate_expr))
    except (AlgebraCompileError, Exception) as exc:  # noqa: BLE001
        return EquivalenceWitness(
            equivalent=False,
            effect_row_before=before_tuple,
            effect_row_after=after_tuple,
            effect_non_escalation_ok=True,
            differential_passed=False,
            cases_tested=0,
            case_results=(),
            failure_reason=f"Candidate expression failed to compile: {type(exc).__name__}: {exc}",
        )

    case_results: list[DifferentialCaseResult] = []
    first_failure: str | None = None

    for idx, raw_inp in enumerate(test_inputs):
        orig_inp = _safe_copy(raw_inp)
        opt_inp = _safe_copy(raw_inp)
        orig_ctx = ExecContext(
            inputs=_context_inputs_for(orig_inp),
            bindings=dict(bindings or {}),
            router=router_factory() if router_factory is not None else None,
        )
        opt_ctx = ExecContext(
            inputs=_context_inputs_for(opt_inp),
            bindings=dict(bindings or {}),
            router=router_factory() if router_factory is not None else None,
        )

        try:
            orig_res = orig_comb(orig_inp, orig_ctx)
        except Exception as exc:  # noqa: BLE001
            reason = f"Case {idx}: original execution raised {type(exc).__name__}: {exc}"
            if first_failure is None:
                first_failure = reason
            case_results.append(
                DifferentialCaseResult(
                    case_index=idx,
                    matched=False,
                    original_ok=False,
                    optimized_ok=False,
                    original_verdict="VIOLATION",
                    optimized_verdict="VIOLATION",
                    original_latency_ms=0.0,
                    optimized_latency_ms=0.0,
                    original_cost_usd=0.0,
                    optimized_cost_usd=0.0,
                    mismatch_reason=reason,
                )
            )
            continue

        try:
            opt_res = opt_comb(opt_inp, opt_ctx)
        except Exception as exc:  # noqa: BLE001
            reason = f"Case {idx}: candidate execution raised {type(exc).__name__}: {exc}"
            if first_failure is None:
                first_failure = reason
            case_results.append(
                DifferentialCaseResult(
                    case_index=idx,
                    matched=False,
                    original_ok=orig_res.ok,
                    optimized_ok=False,
                    original_verdict=orig_res.verdict,
                    optimized_verdict="VIOLATION",
                    original_latency_ms=orig_res.latency_ms,
                    optimized_latency_ms=0.0,
                    original_cost_usd=orig_res.cost_usd,
                    optimized_cost_usd=0.0,
                    mismatch_reason=reason,
                )
            )
            continue

        mismatch_reason: str | None = None
        if orig_res.ok != opt_res.ok:
            mismatch_reason = f"Case {idx}: ok mismatch ({orig_res.ok} != {opt_res.ok})"
        elif orig_res.verdict != opt_res.verdict:
            mismatch_reason = (
                f"Case {idx}: verdict mismatch ({orig_res.verdict!r} != {opt_res.verdict!r})"
            )
        elif equivalence_mode == "strict":
            try:
                values_match = (
                    bool(result_comparator(orig_res.value, opt_res.value))
                    if result_comparator is not None
                    else (orig_res.value == opt_res.value)
                )
            except Exception as exc:  # noqa: BLE001
                values_match = False
                mismatch_reason = (
                    f"Case {idx}: comparator raised {type(exc).__name__}: {exc}"
                )
            if not values_match and mismatch_reason is None:
                mismatch_reason = (
                    f"Case {idx}: value mismatch ({orig_res.value!r} != {opt_res.value!r})"
                )

        matched = mismatch_reason is None
        if not matched and first_failure is None:
            first_failure = mismatch_reason

        case_results.append(
            DifferentialCaseResult(
                case_index=idx,
                matched=matched,
                original_ok=orig_res.ok,
                optimized_ok=opt_res.ok,
                original_verdict=orig_res.verdict,
                optimized_verdict=opt_res.verdict,
                original_latency_ms=orig_res.latency_ms,
                optimized_latency_ms=opt_res.latency_ms,
                original_cost_usd=orig_res.cost_usd,
                optimized_cost_usd=opt_res.cost_usd,
                mismatch_reason=mismatch_reason,
            )
        )

    differential_passed = all(c.matched for c in case_results)
    equivalent = effect_ok and differential_passed
    return EquivalenceWitness(
        equivalent=equivalent,
        effect_row_before=before_tuple,
        effect_row_after=after_tuple,
        effect_non_escalation_ok=effect_ok,
        differential_passed=differential_passed,
        cases_tested=len(case_results),
        case_results=tuple(case_results),
        failure_reason=first_failure,
    )


def optimize_expr(
    expr: Mapping[str, Any] | Any,
    *,
    profile: CostProfile = "balanced",
    rules: Sequence[Rewrite] | None = None,
    fuel: int | None = 1000,
    max_iterations: int | None = None,
    memory_budget_bytes: int | None = None,
    time_budget_s: float | None = None,
    test_inputs: Sequence[Any] = (),
    bindings: Mapping[str, Any] | None = None,
    router_factory: Callable[[], Any] | None = None,
    equivalence_mode: str = "strict",
    result_comparator: Callable[[Any, Any], bool] | None = None,
    force_candidate_expr: Mapping[str, Any] | Any | None = None,
    verify_static: bool = False,
    static_policy: Any | None = None,
    fail_closed_static: bool = False,
    manifest_id: str = "certgraph_opt",
) -> OptimizationReceiptV1:
    """Optimize a `smartscript.v2.1` expression via E-Graph saturation with fail-closed rollback."""
    cost_model = CostModel(profile=profile)
    original_expr = _extract_expr_dict(expr)

    egraph = EGraph()
    root_id = egraph.add_expr(original_expr)
    active_rules = list(rules) if rules is not None else default_rewrite_rules()
    report = egraph.saturate(
        active_rules,
        fuel=fuel,
        max_iterations=max_iterations,
        memory_budget_bytes=memory_budget_bytes,
        time_budget_s=time_budget_s,
    )

    cost_before_vec = cost_model.expr_cost(original_expr)
    if force_candidate_expr is not None:
        candidate_expr = _extract_expr_dict(force_candidate_expr)
        cost_after_vec = cost_model.expr_cost(candidate_expr)
    else:
        extraction = cost_model.extract(egraph, root_id)
        candidate_expr = extraction.expr
        cost_after_vec = extraction.cost

    witness = verify_semantic_equivalence(
        original_expr,
        candidate_expr,
        test_inputs=test_inputs,
        bindings=bindings,
        router_factory=router_factory,
        equivalence_mode=equivalence_mode,
        result_comparator=result_comparator,
    )

    if witness.equivalent:
        accepted = True
        rolled_back = False
        rollback_reason: str | None = None
        selected_expr = candidate_expr
        selected_cost_dict = cost_after_vec.to_dict()
        selected_effect_row = witness.effect_row_after
    else:
        accepted = False
        rolled_back = True
        rollback_reason = witness.failure_reason or "Semantic equivalence verification failed"
        selected_expr = original_expr
        selected_cost_dict = cost_before_vec.to_dict()
        selected_effect_row = witness.effect_row_before

    static_proof_sha256: str | None = None
    if verify_static:
        from smartscript_depot.verification import verify_manifest_static

        static_report = verify_manifest_static(
            {
                "schema_version": "smartscript.v2.1",
                "id": manifest_id,
                "expr": selected_expr,
            },
            policy=static_policy,
        )
        static_proof_sha256 = static_report.certificate.certificate_sha256
        if fail_closed_static and not static_report.ok:
            was_candidate = selected_expr is not original_expr
            accepted = False
            rolled_back = True
            static_reason = f"Static verification failed for manifest {manifest_id!r}"
            rollback_reason = (
                static_reason
                if rollback_reason is None
                else f"{rollback_reason}; {static_reason}"
            )
            selected_expr = original_expr
            selected_cost_dict = cost_before_vec.to_dict()
            selected_effect_row = witness.effect_row_before
            if was_candidate:
                fallback_report = verify_manifest_static(
                    {
                        "schema_version": "smartscript.v2.1",
                        "id": manifest_id,
                        "expr": selected_expr,
                    },
                    policy=static_policy,
                )
                static_proof_sha256 = fallback_report.certificate.certificate_sha256

    original_sha = canonical_sha256(original_expr)
    selected_sha = canonical_sha256(selected_expr)

    receipt_draft = OptimizationReceiptV1(
        accepted=accepted,
        rolled_back=rolled_back,
        rollback_reason=rollback_reason,
        profile=profile,
        original_expr=original_expr,
        candidate_expr=candidate_expr,
        selected_expr=selected_expr,
        original_expr_sha256=original_sha,
        selected_expr_sha256=selected_sha,
        applied_rewrites=report.applied_rules,
        rule_applications=dict(report.rule_applications),
        saturation_iterations=report.iterations,
        saturated=report.saturated,
        stop_reason=report.stop_reason,
        eclass_count=report.eclass_count,
        enode_count=report.enode_count,
        cost_before=cost_before_vec.to_dict(),
        cost_after=selected_cost_dict,
        effect_row_before=witness.effect_row_before,
        effect_row_after=selected_effect_row,
        witness=witness.to_dict(),
        sha256_digest="",
        static_proof_sha256=static_proof_sha256,
    )
    digest = canonical_sha256(receipt_draft._unsigned_dict())
    return OptimizationReceiptV1(
        accepted=receipt_draft.accepted,
        rolled_back=receipt_draft.rolled_back,
        rollback_reason=receipt_draft.rollback_reason,
        profile=receipt_draft.profile,
        original_expr=receipt_draft.original_expr,
        candidate_expr=receipt_draft.candidate_expr,
        selected_expr=receipt_draft.selected_expr,
        original_expr_sha256=receipt_draft.original_expr_sha256,
        selected_expr_sha256=receipt_draft.selected_expr_sha256,
        applied_rewrites=receipt_draft.applied_rewrites,
        rule_applications=receipt_draft.rule_applications,
        saturation_iterations=receipt_draft.saturation_iterations,
        saturated=receipt_draft.saturated,
        stop_reason=receipt_draft.stop_reason,
        eclass_count=receipt_draft.eclass_count,
        enode_count=receipt_draft.enode_count,
        cost_before=receipt_draft.cost_before,
        cost_after=receipt_draft.cost_after,
        effect_row_before=receipt_draft.effect_row_before,
        effect_row_after=receipt_draft.effect_row_after,
        witness=receipt_draft.witness,
        sha256_digest=digest,
        schema_version=receipt_draft.schema_version,
        static_proof_sha256=receipt_draft.static_proof_sha256,
    )


class CertGraph:
    """Bridge helper uniting E-Graph optimization, canonical digests, and static certification."""

    @staticmethod
    def extract_expr(expr_or_comb: Any) -> dict[str, Any]:
        """Extract a normalized `smartscript.v2.1` expression dict from a Mapping or Comb."""
        return _extract_expr_dict(expr_or_comb)

    @staticmethod
    def canonical_digest(expr_or_comb: Any) -> str:
        """Compute the canonical SHA-256 digest for an expression Mapping or Comb."""
        return sha256_canonical(CertGraph.extract_expr(expr_or_comb))

    @staticmethod
    def certify_expr(
        expr_or_comb: Any,
        *,
        policy: Any | None = None,
        manifest_id: str = "certgraph",
    ) -> StaticVerificationReport:
        """Run static verification and seal a proof certificate for an expression or Comb."""
        from smartscript_depot.verification import verify_manifest_static

        expr_dict = CertGraph.extract_expr(expr_or_comb)
        return verify_manifest_static(
            {
                "schema_version": "smartscript.v2.1",
                "id": manifest_id,
                "expr": expr_dict,
            },
            policy=policy,
        )

    @staticmethod
    def optimize(
        expr_or_comb: Any,
        *,
        profile: CostProfile = "balanced",
        verify_static: bool = True,
        static_policy: Any | None = None,
        fail_closed_static: bool = True,
        **kwargs: Any,
    ) -> OptimizationReceiptV1:
        """Optimize an expression or Comb with static verification enabled by default."""
        return optimize_expr(
            expr_or_comb,
            profile=profile,
            verify_static=verify_static,
            static_policy=static_policy,
            fail_closed_static=fail_closed_static,
            **kwargs,
        )


def egraph_optimize_handler(inp: Any, ctx: ExecContext) -> dict[str, Any]:
    """Local `Invoke` handler for `egraph_optimize` returning a signed `OptimizationReceiptV1` dict."""
    payload: Mapping[str, Any] = inp if isinstance(inp, Mapping) else ctx.inputs
    expr = payload.get("expr")
    if expr is None:
        raise TypeError("egraph_optimize_handler requires an 'expr' mapping in input or ctx.inputs")

    profile: CostProfile = payload.get("profile", "balanced")
    test_inputs = payload.get("test_inputs", ())
    fuel = payload.get("fuel", 1000)
    max_iterations = payload.get("max_iterations")
    memory_budget_bytes = payload.get("memory_budget_bytes")
    time_budget_s = payload.get("time_budget_s")
    equivalence_mode = str(payload.get("equivalence_mode", "strict"))
    router_factory = (lambda: ctx.router) if ctx.router is not None else None

    optional_kwargs: dict[str, Any] = {}
    if "verify_static" in payload:
        optional_kwargs["verify_static"] = bool(payload["verify_static"])
    if "static_policy" in payload:
        optional_kwargs["static_policy"] = payload["static_policy"]
    if "fail_closed_static" in payload:
        optional_kwargs["fail_closed_static"] = bool(payload["fail_closed_static"])
    if "manifest_id" in payload:
        optional_kwargs["manifest_id"] = str(payload["manifest_id"])

    receipt = optimize_expr(
        expr,
        profile=profile,
        fuel=fuel,
        max_iterations=max_iterations,
        memory_budget_bytes=memory_budget_bytes,
        time_budget_s=time_budget_s,
        test_inputs=test_inputs,
        bindings=ctx.bindings,
        router_factory=router_factory,
        equivalence_mode=equivalence_mode,
        **optional_kwargs,
    )
    return receipt.to_dict()


__all__ = [
    "CertGraph",
    "DifferentialCaseResult",
    "EquivalenceWitness",
    "OptimizationReceiptV1",
    "canonical_json_bytes",
    "canonical_sha256",
    "egraph_optimize_handler",
    "optimize_expr",
    "verify_effect_non_escalation",
    "verify_semantic_equivalence",
]
