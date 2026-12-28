"""Meta `/do` router (`depot://meta/do`) — strictly <250 LOC, zero hardcoded verbs."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import check_airlock
from smartscript_depot.core.registry import PackRegistry
from smartscript_depot.meta.composer import SmartScriptComposer
from smartscript_depot.meta.stage_controller import ActiveDoPinStore, StageController
from smartscript_depot.meta.verify_slice import build_signed_do_receipt, verify_slice

DO_STACK_ENV_VAR = "FRACTALPUS_DO_STACK"
MAX_DO_DEPTH = 4
S1_ROUTE_SCHEMA = "do.s1_router.v1"
S1_META_QUESTIONS: tuple[str, ...] = (
    "route_action",
    "existing_fit_confidence",
    "composition_tractable",
    "authority_fence_clear",
    "non_convergence_risk",
    "friction_fuel_worth_harvesting",
)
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
    max_cost_usd: float = 1.0
    max_s2_calls: int = 8
    spent_usd: float = 0.0
    s2_calls: int = 0

    def charge(self, cost_usd: float = 0.0, s2_calls: int = 0) -> None:
        next_cost = self.spent_usd + float(cost_usd)
        next_s2 = self.s2_calls + int(s2_calls)
        if next_cost > self.max_cost_usd + 1e-12 or next_s2 > self.max_s2_calls:
            raise DoBudgetError(
                f"DO_BUDGET_EXCEEDED: trace={self.root_trace_id} "
                f"cost={next_cost:.4f}/{self.max_cost_usd:.4f} s2={next_s2}/{self.max_s2_calls}"
            )
        self.spent_usd, self.s2_calls = next_cost, next_s2


class DoRouter:
    """Thin `<250` LOC meta-router with dynamic pack/cell discovery and S0 bypass."""

    def __init__(
        self,
        *,
        registry: PackRegistry | None = None,
        stage_controller: StageController | None = None,
        pin_store: ActiveDoPinStore | None = None,
        composer: SmartScriptComposer | None = None,
        cells_dir: Path | str | None = None,
    ) -> None:
        self.registry = registry or PackRegistry()
        for ns in ("meta", "verify"):
            ns_dir = _PACKS_ROOT / ns
            if ns_dir.is_dir():
                self.registry.register_root(ns, ns_dir)
        self.stage_controller = stage_controller or StageController()
        self.pin_store = pin_store
        self.composer = composer or SmartScriptComposer()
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
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                fn = getattr(mod, "run", None)
                if callable(fn):
                    self.register_cell(path.stem, fn, read_only=bool(getattr(mod, "READ_ONLY", False)))
                    loaded.append(path.stem)
        return loaded

    @contextmanager
    def enter_do_frame(self, verb_id: str, args_digest: str) -> Iterator[list[str]]:
        raw = os.environ.get(DO_STACK_ENV_VAR, "").strip()
        stack = [item for item in raw.split(",") if item] if raw else []
        frame_key = f"{verb_id}:{args_digest[:16]}"
        if frame_key in stack:
            raise DoCycleError(f"DO_CYCLE_DETECTED: {frame_key} already in stack")
        if len(stack) >= MAX_DO_DEPTH:
            raise DoDepthError(f"DO_DEPTH_EXCEEDED: depth {len(stack) + 1} > {MAX_DO_DEPTH}")
        next_stack = [*stack, frame_key]
        os.environ[DO_STACK_ENV_VAR] = ",".join(next_stack)
        try:
            yield next_stack
        finally:
            if stack:
                os.environ[DO_STACK_ENV_VAR] = ",".join(stack)
            else:
                os.environ.pop(DO_STACK_ENV_VAR, None)

    def evaluate_s1_router(
        self,
        intent: str,
        candidates: list[dict[str, Any]],
        *,
        s1_scores: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        sc = dict(s1_scores or {})
        action = str(sc.get("route_action", "")).upper()
        fit = float(sc.get("existing_fit_confidence", 0.0))
        tractable = float(sc.get("composition_tractable", 0.0))
        auth = float(sc.get("authority_fence_clear", 1.0))
        non_conv = float(sc.get("non_convergence_risk", 0.0))
        harvest = float(sc.get("friction_fuel_worth_harvesting", 0.0))
        if auth < 0.50 or non_conv >= 0.80:
            route = "HOLD"
        elif action == "ROUTE_TO_EXISTING" and fit >= 0.82 and auth >= 0.85 and non_conv < 0.70:
            route = "ROUTE_TO_EXISTING"
        elif action == "AUTO_COMPOSE_NOW" or (0.45 <= fit < 0.82 and tractable >= 0.65):
            route = "AUTO_COMPOSE_NOW"
        else:
            route = "PASS_THROUGH" if self.stage_controller.stage < 2 else "HOLD"
        return {
            "schema": S1_ROUTE_SCHEMA,
            "intent": intent,
            "route": route,
            "candidate_count": len(candidates),
            "questions": {
                "route_action": route,
                "existing_fit_confidence": fit,
                "composition_tractable": tractable,
                "authority_fence_clear": auth,
                "non_convergence_risk": non_conv,
                "friction_fuel_worth_harvesting": harvest,
            },
        }

    def _record_pin(self, success: bool) -> str | None:
        if self.pin_store is None or not self.pin_store.pin_path.exists():
            return None
        res = self.pin_store.record_outcome(success)
        return str(res.get("active_sha256", "")) if res.get("rolled_back") else None

    def dispatch(
        self,
        intent: str,
        *,
        context: Mapping[str, Any] | None = None,
        read_only_leaf: bool = False,
        s1_scores: Mapping[str, Any] | None = None,
        ledger: DoCostLedger | None = None,
        secret_key: str | None = None,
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
            s2_ms = (time.perf_counter() - t_s2) * 1000.0
            self.stage_controller.record_execution(succeeded=(status != "error"), escaped=(route == "PASS_THROUGH"))
            return build_signed_do_receipt(
                status=status, route=route, pack_uri="depot://meta/do", pack_version="0.2.0",
                capability_stage=self.stage_controller.stage,
                latency_ms={"s0": 0.0, "s1": s1_ms, "s2_compose": s2_ms, "execute": 0.0},
                outputs=outputs, n_minus_1_rollback_ref=self._record_pin(True), secret_key=secret_key,
            )
