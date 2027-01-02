"""Meta `/do` router (`depot://meta/do`) — strictly <250 LOC, zero hardcoded verbs."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.config.providers import JevS1Client
from smartscript_depot.constitution.kernel import check_airlock
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.meta._do_executor import execute_routed_pack
from smartscript_depot.meta._do_stack import do_frame_scope
from smartscript_depot.meta.composer import SmartScriptComposer
from smartscript_depot.meta.stage_controller import ActiveDoPinStore, StageController
from smartscript_depot.meta.verify_slice import build_signed_do_receipt, verify_slice

DO_STACK_ENV_VAR = "FRACTALPUS_DO_STACK"
MAX_DO_DEPTH = 4
S1_ROUTE_SCHEMA = "do.s1_router.v1"
S1_META_QUESTIONS: tuple[str, ...] = (
    "route_action", "existing_fit_confidence", "composition_tractable",
    "authority_fence_clear", "non_convergence_risk", "friction_fuel_worth_harvesting",
)
_ROUTE_ACTIONS: tuple[str, ...] = ("ROUTE_TO_EXISTING", "AUTO_COMPOSE_NOW", "PASS_THROUGH", "HOLD")
_FENCE_MIDPOINT = 0.5
_PACKS_ROOT = Path(__file__).resolve().parent.parent / "packs"


class DoRouterError(RuntimeError):
    code: str = "DO_ROUTER_ERROR"

    def __init__(self, message: str = "", *, code: str | None = None) -> None:
        if code:
            self.code = code
        super().__init__(message or self.code)


class DoCycleError(DoRouterError):
    code = "DO_CYCLE_DETECTED"


class DoDepthError(DoRouterError):
    code = "DO_DEPTH_EXCEEDED"


class DoBudgetError(DoRouterError):
    code = "DO_BUDGET_EXCEEDED"


@dataclass
class DoCostLedger:
    """Shared cost and S2-call budget ledger for a `/do` trace tree (GEN3-FM-04)."""

    root_trace_id: str
    max_cost_usd: float | None = None
    max_s2_calls: int | None = None
    spent_usd: float = 0.0
    s2_calls: int = 0

    def charge(self, cost_usd: float = 0.0, s2_calls: int = 0) -> None:
        next_cost = self.spent_usd + float(cost_usd)
        next_s2 = self.s2_calls + int(s2_calls)
        cost_over = self.max_cost_usd is not None and next_cost > self.max_cost_usd + 1e-12
        s2_over = self.max_s2_calls is not None and next_s2 > self.max_s2_calls
        if cost_over or s2_over:
            c_cap = f"{self.max_cost_usd:.4f}" if self.max_cost_usd is not None else "unbounded"
            s_cap = str(self.max_s2_calls) if self.max_s2_calls is not None else "unbounded"
            raise DoBudgetError(f"DO_BUDGET_EXCEEDED: trace={self.root_trace_id} cost={next_cost:.4f}/{c_cap} s2={next_s2}/{s_cap}")
        self.spent_usd, self.s2_calls = next_cost, next_s2


def _s1_result(
    intent: str, route: str, count: int, provenance: str, *, jev_call_id: Any = None,
    fit: float = 0.0, tractable: float = 0.0, auth: float = 1.0, non_conv: float = 0.0, harvest: float = 0.0, **extra: Any,
) -> dict[str, Any]:
    return {
        "schema": S1_ROUTE_SCHEMA, "intent": intent, "route": route, "candidate_count": count,
        "provenance": provenance, "jev_call_id": jev_call_id, **extra,
        "questions": {
            "route_action": route, "existing_fit_confidence": fit, "composition_tractable": tractable,
            "authority_fence_clear": auth, "non_convergence_risk": non_conv, "friction_fuel_worth_harvesting": harvest,
        },
    }


class DoRouter:
    """Thin `<250` LOC meta-router with dynamic pack/cell discovery and S0 bypass."""

    def __init__(
        self, *, registry: PackRegistry | None = None, stage_controller: StageController | None = None,
        pin_store: ActiveDoPinStore | None = None, composer: SmartScriptComposer | None = None,
        cells_dir: Path | str | None = None, jev_client: JevS1Client | None = None, enable_live_s1: bool = True,
        executor: DagExecutor | None = None,
    ) -> None:
        self.registry = registry or PackRegistry()
        for ns in ("meta", "verify"):
            if (_PACKS_ROOT / ns).is_dir():
                self.registry.register_root(ns, _PACKS_ROOT / ns)
        self.stage_controller = stage_controller or StageController()
        self.pin_store, self.composer = pin_store, composer or SmartScriptComposer()
        self.jev_client, self.enable_live_s1, self.executor = jev_client, enable_live_s1, executor
        self._cells: dict[str, tuple[Callable[..., Any], bool]] = {}
        self.register_cell("verify/slice", verify_slice, read_only=True)
        if cells_dir is not None:
            self.discover_cells(cells_dir)

    def register_cell(self, name: str, fn: Callable[..., Any], *, read_only: bool = False) -> None:
        self._cells[name.strip().lower()] = (fn, bool(read_only))

    def discover_cells(self, cells_dir: Path | str) -> list[str]:
        loaded: list[str] = []
        root = Path(cells_dir)
        if not root.is_dir():
            return loaded
        for path in sorted(root.glob("*.py")):
            if path.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(f"do_cell_{path.stem}", path)
            if not (spec and spec.loader):
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, "run", None)
            if callable(fn):
                self.register_cell(path.stem, fn, read_only=bool(getattr(mod, "READ_ONLY", False)))
                loaded.append(path.stem)
        return loaded

    @contextmanager
    def enter_do_frame(self, verb_id: str, args_digest: str) -> Iterator[list[str]]:
        with do_frame_scope(
            verb_id, args_digest, max_depth=MAX_DO_DEPTH,
            cycle_exc_cls=DoCycleError, depth_exc_cls=DoDepthError,
        ) as next_stack:
            yield next_stack

    def _evaluate_live_s1(self, intent: str, candidates: list[dict[str, Any]], default_route: str) -> dict[str, Any]:
        client = self.jev_client if self.jev_client is not None else JevS1Client()
        summary = ", ".join(
            str(c.get("uri") or c.get("id") or c.get("name") or c.get("ability") or "pack") for c in candidates[:12]
        ) or "none"
        try:
            res = client.evaluate("choice", f"Choose the route action for intent: {intent}", options=list(_ROUTE_ACTIONS), context=summary)
        except (RuntimeError, ValueError, OSError, TypeError) as exc:
            res = {"status": "INTELLIGENCE_UNAVAILABLE", "reason": str(exc)}
        if res.get("status") == "ok":
            dec = str(res.get("decision", "")).strip().upper()
            route = dec if dec in _ROUTE_ACTIONS else default_route
            return _s1_result(
                intent, route, len(candidates), "s1_jev_live",
                jev_call_id=res.get("jev_call_id"), probability=float(res.get("probability") or 0.0),
            )
        reason = res.get("reason") or res.get("status") or "jev_unavailable"
        return _s1_result(intent, default_route, len(candidates), "intelligence_unavailable", reason=str(reason))

    def evaluate_s1_router(
        self, intent: str, candidates: list[dict[str, Any]], *, s1_scores: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        default_route = "PASS_THROUGH" if self.stage_controller.stage < 2 else "HOLD"
        if s1_scores is None:
            if self.enable_live_s1:
                return self._evaluate_live_s1(intent, candidates, default_route)
            return _s1_result(intent, default_route, len(candidates), "intelligence_unavailable")
        action = str(s1_scores.get("route_action", "")).strip().upper()
        fit, tractable = float(s1_scores.get("existing_fit_confidence", 0.0)), float(s1_scores.get("composition_tractable", 0.0))
        auth, non_conv = float(s1_scores.get("authority_fence_clear", 1.0)), float(s1_scores.get("non_convergence_risk", 0.0))
        harvest = float(s1_scores.get("friction_fuel_worth_harvesting", 0.0))
        if auth < _FENCE_MIDPOINT or non_conv >= _FENCE_MIDPOINT:
            route = "HOLD"
        elif action in _ROUTE_ACTIONS:
            route = action
        elif fit > 0.0 and fit >= tractable:
            route = "ROUTE_TO_EXISTING"
        elif tractable > fit:
            route = "AUTO_COMPOSE_NOW"
        else:
            route = default_route
        return _s1_result(intent, route, len(candidates), "s1_caller_scores", fit=fit, tractable=tractable, auth=auth, non_conv=non_conv, harvest=harvest)

    def _record_pin(self, success: bool) -> str | None:
        if self.pin_store is None or not self.pin_store.pin_path.exists():
            return None
        res = self.pin_store.record_outcome(success)
        return str(res.get("active_sha256", "")) if res.get("rolled_back") else None

    def dispatch(
        self, intent: str, *, context: Mapping[str, Any] | None = None, read_only_leaf: bool = False,
        s1_scores: Mapping[str, Any] | None = None, ledger: DoCostLedger | None = None, secret_key: str | None = None,
    ) -> dict[str, Any]:
        t0, ctx = time.perf_counter(), dict(context or {})
        check_airlock(intent)
        digest = hashlib.sha256(f"{intent}|{json.dumps(ctx, sort_keys=True, default=str)}".encode()).hexdigest()
        key = intent.strip().lower()
        cell_entry = self._cells.get(key)
        with self.enter_do_frame(key or "meta/do", digest):
            if ledger is not None:
                ledger.charge(0.0, 0)
            if read_only_leaf or (cell_entry is not None and cell_entry[1]):
                s0_ms = (time.perf_counter() - t0) * 1000.0
                out: dict[str, Any] = {"intent": intent, "bypass": "s0_precision_leaf", "s1_calls": 0, "s2_calls": 0}
                if cell_entry is not None:
                    out["cell_result"] = cell_entry[0](**ctx) if ctx else cell_entry[0]()
                self.stage_controller.record_execution(succeeded=True)
                return build_signed_do_receipt(
                    status="ok", route="S0_PRECISION_LEAF", pack_uri="depot://meta/do", pack_version="0.2.0",
                    capability_stage=self.stage_controller.stage,
                    latency_ms={"s0": s0_ms, "s1": 0.0, "s2_compose": 0.0, "execute": 0.0},
                    outputs=out, n_minus_1_rollback_ref=self._record_pin(True), secret_key=secret_key,
                )
            t_s1 = time.perf_counter()
            decision = self.evaluate_s1_router(intent, self.registry.list_packs(), s1_scores=s1_scores)
            s1_ms, route, t_s2 = (time.perf_counter() - t_s1) * 1000.0, decision["route"], time.perf_counter()
            outputs: dict[str, Any] = {"decision": decision}
            status = "ok"
            if route == "HOLD":
                status = "held"
                if self.stage_controller.stage >= 2:
                    outputs["escape_lease"] = self.stage_controller.mint_escape_lease("read_only", "s1_hold").to_dict()
            elif route == "AUTO_COMPOSE_NOW":
                if ledger is not None:
                    ledger.charge(0.01, 1)
                outputs["composed"] = self.composer.compose(intent, parameters=ctx)
            elif route == "PASS_THROUGH":
                status = "fallback"
            s2_ms, execute_ms = (time.perf_counter() - t_s2) * 1000.0, 0.0
            if route in {"ROUTE_TO_EXISTING", "AUTO_COMPOSE_NOW"}:
                exec_out, execute_ms, exec_err = execute_routed_pack(
                    route=route, intent=intent, context=ctx, decision=decision,
                    registry=self.registry, executor=self.executor, composed=outputs.get("composed"),
                )
                if exec_out is not None:
                    outputs["execution"] = exec_out
                if exec_err is not None:
                    status = exec_err
            self.stage_controller.record_execution(succeeded=(status != "error"), escaped=(route == "PASS_THROUGH"))
            return build_signed_do_receipt(
                status=status, route=route, pack_uri="depot://meta/do", pack_version="0.2.0",
                capability_stage=self.stage_controller.stage,
                latency_ms={"s0": 0.0, "s1": s1_ms, "s2_compose": s2_ms, "execute": execute_ms},
                outputs=outputs, n_minus_1_rollback_ref=self._record_pin(status != "error"), secret_key=secret_key,
            )
