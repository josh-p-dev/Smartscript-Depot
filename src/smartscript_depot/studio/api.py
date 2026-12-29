"""Studio API backend for SmartScript Depot Cognitive Studio (v0.4.0)."""

from __future__ import annotations

import importlib
import inspect
import json
import logging
import re
import time
import uuid
from collections import deque
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from smartscript_depot import __version__
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry
from smartscript_depot.core.verdicts import SmartScriptRunReceipt
from smartscript_depot.explain import explain_dict, infer_effects
from smartscript_depot.frontier.visualize import (
    _graph_to_payload,
    _parse_manifest,
    render_ascii_tree,
    render_mermaid,
)

logger = logging.getLogger(__name__)

__all__ = [
    "CAPABILITY_MODULES",
    "StudioAPI",
    "build_studio_registry",
    "probe_capabilities",
]

CAPABILITY_MODULES: dict[str, str] = {
    "visualize": "smartscript_depot.frontier.visualize",
    "optimizer": "smartscript_depot.optimizer",
    "verification": "smartscript_depot.verification",
    "calibration": "smartscript_depot.calibration",
    "ledger": "smartscript_depot.ledger",
    "runtime_async": "smartscript_depot.runtime_async",
    "causal": "smartscript_depot.causal",
    "evolution": "smartscript_depot.evolution",
}

_VALID_MODES: frozenset[str] = frozenset({"dry_run", "s0", "live"})
_GEAR_ORDER: dict[str, int] = {"S0": 0, "S1": 1, "S2": 2, "S3": 3}
_EFFECT_ORDER: dict[str, int] = {"read_only": 0, "fs_write": 1, "net": 2, "process": 3}

_NODE_WIDTH = 190
_NODE_HEIGHT = 64
_LAYER_GAP_X = 250
_ROW_GAP_Y = 96
_CANVAS_PAD_X = 40
_CANVAS_PAD_Y = 40

# Cost/latency heuristics per gear for static baseline profiling
_GEAR_COST_USD: dict[str, float] = {"S0": 0.0, "S1": 0.0002, "S2": 0.0045, "S3": 0.015}
_GEAR_LATENCY_MS: dict[str, float] = {"S0": 5.0, "S1": 120.0, "S2": 1400.0, "S3": 4500.0}

_FALLBACK_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9_-])sk-or-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])or-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])jev_[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])gho_[A-Za-z0-9]{12,}"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])xoxb-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])xoxp-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._-]{16,}"),
    re.compile(r"""(?i)\b(?:api_key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9._-]{8,}["']?"""),
)

_FALLBACK_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?i)[A-Za-z]:[\\/]+[^\s"'<>|]+"""),
    re.compile(r"""(?:/Users|/home|/root|/tmp|/var)/[^\s"'<>|]+"""),
)


def _fallback_scrub_text(text: str) -> str:
    result = text
    for pattern in _FALLBACK_SECRET_PATTERNS:
        result = pattern.sub("[REDACTED_SECRET]", result)
    for pattern in _FALLBACK_PATH_PATTERNS:
        result = pattern.sub("[REDACTED_PATH]", result)
    return result


def _fallback_scrub_payload(obj: Any) -> Any:
    if isinstance(obj, str):
        return _fallback_scrub_text(obj)
    if isinstance(obj, Mapping):
        return {
            (_fallback_scrub_text(k) if isinstance(k, str) else k): _fallback_scrub_payload(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_fallback_scrub_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_fallback_scrub_payload(item) for item in obj)
    return obj


try:
    from smartscript_depot.studio.server import scrub_payload as _server_scrub_payload
except ImportError:
    _server_scrub_payload = None


def scrub_payload(obj: Any) -> Any:
    """Scrub secrets and host paths from arbitrary JSON-like payloads."""
    if _server_scrub_payload is not None:
        return _fallback_scrub_payload(_server_scrub_payload(obj))
    return _fallback_scrub_payload(obj)


def build_studio_registry() -> PackRegistry:
    """Create a PackRegistry discovering all subdirectories under smartscript_depot/packs."""
    registry = PackRegistry(include_defaults=True)
    packs_dir = Path(__file__).resolve().parent.parent / "packs"
    if packs_dir.is_dir():
        for entry in sorted(packs_dir.iterdir()):
            if entry.is_dir() and not entry.name.startswith((".", "_")):
                registry.register_root(entry.name, entry)
    return registry


def probe_capabilities() -> dict[str, dict[str, Any]]:
    """Dynamically probe optional frontier capability modules without crashing."""
    results: dict[str, dict[str, Any]] = {}
    for name, mod_path in CAPABILITY_MODULES.items():
        try:
            mod = importlib.import_module(mod_path)
        except ImportError:
            results[name] = {
                "available": False,
                "module": mod_path,
                "exports": [],
            }
            continue

        raw_all = getattr(mod, "__all__", None)
        exports: list[str] = []
        if isinstance(raw_all, Iterable) and not isinstance(raw_all, (str, bytes)):
            exports = [str(item) for item in raw_all if isinstance(item, str) and not item.startswith("_")]
        else:
            for attr_name, attr_val in vars(mod).items():
                if attr_name.startswith("_"):
                    continue
                if callable(attr_val) or inspect.isclass(attr_val):
                    exports.append(attr_name)

        results[name] = {
            "available": True,
            "module": mod_path,
            "exports": sorted(set(exports))[:20],
        }
    return results


class _DryRunRouter:
    """Deterministic zero-network router for dry_run and s0 execution modes."""

    def gate_s1(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        del context, step_outputs
        return {
            "ok": True,
            "verdict": "ALIGNED",
            "escalate": False,
            "provenance": "s1_studio_dry_run",
            "step_id": getattr(step, "id", "unknown"),
        }

    def reason_s2(
        self,
        *,
        step: Any,
        context: dict[str, Any],
        step_outputs: dict[str, Any],
    ) -> dict[str, Any]:
        del context, step_outputs
        step_id = getattr(step, "id", "unknown")
        kind = getattr(step, "kind", "s2")
        return {
            "ok": True,
            "kind": kind,
            "step_id": step_id,
            "summary": f"Dry-run simulated {kind} step '{step_id}'",
            "provenance": "s2_studio_dry_run",
        }


def _normalize_gear_token(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    low = value.strip().lower()
    if low in {"det", "s0"} or low.startswith("s0"):
        return "S0"
    if low in {"jev_s1", "s1"} or low.startswith("s1"):
        return "S1"
    if low in {"embedded_s2", "escalate_s2", "agentic_explore", "s2"} or low.startswith("s2"):
        return "S2"
    if low == "s3" or low.startswith("s3"):
        return "S3"
    return None


def _collect_gears_from_expr(node: Any, gears: set[str]) -> None:
    if isinstance(node, Mapping):
        for key in ("kind", "op", "type", "stage", "gear"):
            g = _normalize_gear_token(node.get(key))
            if g:
                gears.add(g)
        for val in node.values():
            _collect_gears_from_expr(val, gears)
    elif isinstance(node, list):
        for item in node:
            _collect_gears_from_expr(item, gears)


def _detect_gears(raw_manifest: Mapping[str, Any]) -> list[str]:
    gears: set[str] = set()

    steps = raw_manifest.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, Mapping):
                g = _normalize_gear_token(step.get("kind"))
                if g:
                    gears.add(g)

    expr = raw_manifest.get("expr")
    if expr is not None:
        _collect_gears_from_expr(expr, gears)

    gears_dict = raw_manifest.get("gears")
    if isinstance(gears_dict, Mapping):
        for key in gears_dict:
            g = _normalize_gear_token(key)
            if g:
                gears.add(g)

    maturity = raw_manifest.get("maturity")
    if isinstance(maturity, Mapping):
        g = _normalize_gear_token(maturity.get("stage"))
        if g:
            gears.add(g)
    elif isinstance(maturity, str):
        g = _normalize_gear_token(maturity)
        if g:
            gears.add(g)

    if not gears:
        gears.add("S0")

    return sorted(gears, key=lambda item: (_GEAR_ORDER.get(item, 99), item))


def _collect_effects(raw_manifest: Mapping[str, Any]) -> list[str]:
    collected: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            for eff in infer_effects(dict(node)):
                collected.add(eff)
            for key in ("expr", "steps", "branches", "children", "nodes", "body", "left", "right"):
                if key in node and node[key] is not None:
                    _walk(node[key])
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(raw_manifest)
    side_effects = {eff for eff in collected if eff != "read_only"}
    pool = side_effects if side_effects else {"read_only"}
    return sorted(pool, key=lambda eff: (_EFFECT_ORDER.get(eff, 99), eff))


def _extract_maturity_stage(raw_manifest: Mapping[str, Any]) -> str:
    maturity = raw_manifest.get("maturity")
    if isinstance(maturity, Mapping):
        stage = maturity.get("stage")
        if isinstance(stage, str):
            return stage.strip().upper()
    elif isinstance(maturity, str):
        return maturity.strip().upper()
    return ""


def _compute_dag_layout(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Assign deterministic layered (x, y, width, height, layer, row) coordinates via BFS."""
    if not nodes:
        return [], {"width": _CANVAS_PAD_X * 2, "height": _CANVAS_PAD_Y * 2}

    node_ids = [str(n["id"]) for n in nodes]
    id_set = set(node_ids)
    adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
    indegree: dict[str, int] = {nid: 0 for nid in node_ids}

    for edge in edges:
        src = str(edge.get("src", ""))
        dst = str(edge.get("dst", ""))
        if src in id_set and dst in id_set and src != dst:
            adj[src].append(dst)
            indegree[dst] += 1

    layer_map: dict[str, int] = {}
    queue: deque[str] = deque(nid for nid in node_ids if indegree[nid] == 0)
    if not queue:
        queue.append(node_ids[0])

    for nid in queue:
        layer_map[nid] = 0

    visit_budget = max(len(node_ids) * (len(edges) + 2), 32)
    visits = 0
    while queue and visits < visit_budget:
        curr = queue.popleft()
        curr_layer = layer_map.get(curr, 0)
        for nxt in adj.get(curr, []):
            visits += 1
            candidate_layer = curr_layer + 1
            if (nxt not in layer_map or candidate_layer > layer_map[nxt]) and candidate_layer < len(node_ids):
                layer_map[nxt] = candidate_layer
                queue.append(nxt)

    # Ensure any disconnected or cyclic nodes get a deterministic layer
    for nid in node_ids:
        layer_map.setdefault(nid, 0)

    by_layer: dict[int, list[dict[str, Any]]] = {}
    for node in nodes:
        nid = str(node["id"])
        layer = layer_map[nid]
        by_layer.setdefault(layer, []).append(node)

    positioned: list[dict[str, Any]] = []
    max_x = _CANVAS_PAD_X
    max_y = _CANVAS_PAD_Y

    for layer in sorted(by_layer):
        for row, node in enumerate(by_layer[layer]):
            x = _CANVAS_PAD_X + layer * _LAYER_GAP_X
            y = _CANVAS_PAD_Y + row * _ROW_GAP_Y
            enriched = dict(node)
            enriched["x"] = x
            enriched["y"] = y
            enriched["width"] = _NODE_WIDTH
            enriched["height"] = _NODE_HEIGHT
            enriched["layer"] = layer
            enriched["row"] = row
            positioned.append(enriched)
            max_x = max(max_x, x + _NODE_WIDTH + _CANVAS_PAD_X)
            max_y = max(max_y, y + _NODE_HEIGHT + _CANVAS_PAD_Y)

    return positioned, {"width": max_x, "height": max_y}


def _build_graph_layout(raw_manifest: Mapping[str, Any], ascii_tree: str) -> dict[str, Any]:
    gears = _detect_gears(raw_manifest)
    effect_row = _collect_effects(raw_manifest)

    try:
        viz_graph = _parse_manifest(raw_manifest)
        payload = _graph_to_payload(viz_graph, ascii_tree)
        raw_nodes = list(payload.get("nodes", []))
        raw_edges = list(payload.get("edges", []))
        mode = str(payload.get("mode", "dag"))
    except Exception:  # noqa: BLE001
        raw_nodes = []
        raw_edges = []
        mode = "dag"
        steps = raw_manifest.get("steps")
        if isinstance(steps, list) and steps:
            for idx, step in enumerate(steps):
                if isinstance(step, Mapping):
                    sid = str(step.get("id") or f"step_{idx}")
                    raw_nodes.append(
                        {
                            "id": sid,
                            "label": str(step.get("name") or sid),
                            "kind": str(step.get("kind") or "det"),
                            "ref": str(step.get("ref") or ""),
                            "stage": _normalize_gear_token(step.get("kind")) or "S0",
                            "effect_row": list(infer_effects(dict(step))),
                        }
                    )
                    deps = step.get("depends_on") or []
                    if isinstance(deps, list):
                        for dep in deps:
                            raw_edges.append({"src": str(dep), "dst": sid, "kind": "flow"})
        elif raw_manifest.get("expr") is not None:
            mode = "tree"
            raw_nodes.append(
                {
                    "id": "expr_root",
                    "label": str(raw_manifest.get("name") or raw_manifest.get("id") or "expr"),
                    "kind": "expr",
                    "ref": "",
                    "stage": gears[0] if gears else "S0",
                    "effect_row": effect_row,
                }
            )

    positioned_nodes, bounds = _compute_dag_layout(raw_nodes, raw_edges)
    return {
        "nodes": positioned_nodes,
        "edges": raw_edges,
        "bounds": bounds,
        "gears": gears,
        "effect_row": effect_row,
        "mode": mode,
    }


def _compute_static_baseline(raw_manifest: Mapping[str, Any]) -> dict[str, Any]:
    gear_breakdown: dict[str, int] = {"S0": 0, "S1": 0, "S2": 0}
    steps = raw_manifest.get("steps")
    step_count = 0
    if isinstance(steps, list) and steps:
        step_count = len(steps)
        for step in steps:
            if isinstance(step, Mapping):
                gear = _normalize_gear_token(step.get("kind")) or "S0"
                gear_breakdown[gear] = gear_breakdown.get(gear, 0) + 1
    else:
        detected = _detect_gears(raw_manifest)
        step_count = max(len(detected), 1)
        for gear in detected:
            gear_breakdown[gear] = gear_breakdown.get(gear, 0) + 1

    est_cost = sum(count * _GEAR_COST_USD.get(g, 0.0) for g, count in gear_breakdown.items())
    est_latency = sum(count * _GEAR_LATENCY_MS.get(g, 5.0) for g, count in gear_breakdown.items())
    return {
        "step_count": step_count,
        "gear_breakdown": gear_breakdown,
        "estimated_cost_usd": round(est_cost, 6),
        "estimated_latency_ms": round(est_latency, 2),
    }


class StudioAPI:
    """Backend service powering SmartScript Depot Cognitive Studio endpoints."""

    def __init__(
        self,
        *,
        registry: PackRegistry | None = None,
        executor: DagExecutor | None = None,
        broker: Any | None = None,
    ) -> None:
        self.registry = registry if registry is not None else build_studio_registry()
        self.executor = executor
        self.broker = broker

    def _emit_event(self, event_type: str, data: dict[str, Any]) -> int:
        if self.broker is None:
            return 0
        publish = getattr(self.broker, "publish", None)
        if callable(publish):
            publish(event_type, scrub_payload(data))
            return 1
        return 0

    def _resolve_pack_entry(self, pack_id: str) -> tuple[Path, str]:
        raw = str(pack_id).strip()
        if not raw:
            raise PackNotFoundError(f"Pack not found: {pack_id!r}")

        if raw.startswith("depot://"):
            path = self.registry.resolve_uri(raw)
            return path, raw

        try:
            uri = f"depot://{raw}"
            path = self.registry.resolve_uri(uri)
            return path, uri
        except PackNotFoundError:
            pass

        for entry in self.registry.list_packs():
            entry_uri = str(entry.get("uri", ""))
            entry_id = str(entry.get("id", ""))
            stripped = entry_uri.removeprefix("depot://")
            basename = entry_uri.rsplit("/", 1)[-1]
            if raw in {entry_id, stripped, basename}:
                return Path(entry["path"]), entry_uri

        raise PackNotFoundError(f"Pack not found: {pack_id!r}")

    def _resolve_payload_manifest(
        self,
        payload: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str, str | None]:
        raw_manifest = payload.get("manifest")
        if isinstance(raw_manifest, Mapping):
            data = dict(raw_manifest)
            manifest_id = str(data.get("id") or data.get("name") or "adhoc")
            return data, manifest_id, None

        pack_ref = payload.get("pack_uri") or payload.get("pack_id")
        if not isinstance(pack_ref, str) or not pack_ref.strip():
            raise ValueError("Must provide 'pack_uri', 'pack_id', or 'manifest'")

        path, uri = self._resolve_pack_entry(pack_ref)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError(f"Pack manifest is not a JSON object: {pack_ref!r}")
        manifest_id = str(data.get("id") or uri.removeprefix("depot://"))
        return data, manifest_id, uri

    def _verify_manifest_dict(
        self,
        raw_manifest: Mapping[str, Any],
        *,
        pack_id: str,
    ) -> dict[str, Any]:
        gears = _detect_gears(raw_manifest)
        effect_row = _collect_effects(raw_manifest)
        raw_steps = raw_manifest.get("steps")
        step_count = len(raw_steps) if isinstance(raw_steps, list) else 0

        # Dynamically probe smartscript_depot.verification
        try:
            ver_mod = importlib.import_module("smartscript_depot.verification")
        except ImportError:
            ver_mod = None

        if ver_mod is not None:
            for fn_name in ("verify_manifest", "verify"):
                fn = getattr(ver_mod, fn_name, None)
                if callable(fn):
                    try:
                        res = fn(dict(raw_manifest))
                        if isinstance(res, Mapping):
                            return {
                                "available": True,
                                "engine": f"smartscript_depot.verification.{fn_name}",
                                "pack_id": pack_id,
                                "valid": bool(res.get("valid", res.get("ok", True))),
                                "issues": [str(x) for x in res.get("issues", [])],
                                "effect_row": list(res.get("effect_row", effect_row)),
                                "gears": list(res.get("gears", gears)),
                                "step_count": int(res.get("step_count", step_count)),
                            }
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Optional verification probe fallback: %s", exc)
            verifier_cls = getattr(ver_mod, "StaticVerifier", None)
            if inspect.isclass(verifier_cls):
                try:
                    verifier = verifier_cls()
                    if hasattr(verifier, "verify") and callable(verifier.verify):
                        res = verifier.verify(dict(raw_manifest))
                        if isinstance(res, Mapping):
                            return {
                                "available": True,
                                "engine": "smartscript_depot.verification.StaticVerifier",
                                "pack_id": pack_id,
                                "valid": bool(res.get("valid", res.get("ok", True))),
                                "issues": [str(x) for x in res.get("issues", [])],
                                "effect_row": list(res.get("effect_row", effect_row)),
                                "gears": list(res.get("gears", gears)),
                                "step_count": int(res.get("step_count", step_count)),
                            }
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Optional StaticVerifier probe fallback: %s", exc)

        # Built-in S0 structural verification fallback
        issues: list[str] = []
        try:
            manifest_obj = DagManifest.from_dict(dict(raw_manifest))
            step_count = len(manifest_obj.steps)
            if manifest_obj.steps:
                topological_sort_steps(manifest_obj.steps)
        except (DagValidationError, ValueError, TypeError) as exc:
            issues.append(str(exc))

        return {
            "available": False,
            "engine": "s0_structural_fallback",
            "pack_id": pack_id,
            "valid": len(issues) == 0,
            "issues": issues,
            "effect_row": effect_row,
            "gears": gears,
            "step_count": step_count,
        }

    def get_health(self) -> dict[str, Any]:
        """Return studio health, pack count, and active optional capabilities."""
        capabilities = probe_capabilities()
        packs = self.registry.list_packs()
        return {
            "status": "ok",
            "service": "smartscript-depot-studio",
            "version": __version__,
            "studio_version": "0.4.0",
            "pack_count": len(packs),
            "capabilities": capabilities,
            "active_capabilities": [k for k, v in capabilities.items() if v["available"]],
            "sse_subscribers": (
                int(getattr(self.broker, "subscriber_count", 0)) if self.broker is not None else 0
            ),
        }

    def list_packs(self) -> dict[str, Any]:
        """List all discoverable packs without exposing host filesystem paths."""
        items: list[dict[str, Any]] = []
        for entry in self.registry.list_packs():
            path = Path(entry["path"])
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raw = {}
            except (OSError, json.JSONDecodeError):
                raw = {}

            steps = raw.get("steps")
            step_count = len(steps) if isinstance(steps, list) else 0
            items.append(
                {
                    "id": str(raw.get("id") or entry["id"]),
                    "uri": str(entry["uri"]),
                    "namespace": str(entry["namespace"]),
                    "name": str(raw.get("name") or raw.get("id") or entry["id"]),
                    "version": str(raw.get("version") or entry["version"]),
                    "schema_version": str(raw.get("schema_version") or "smartscript.v2"),
                    "ability": str(raw.get("ability") or entry["ability"]),
                    "gears": _detect_gears(raw),
                    "effect_row": _collect_effects(raw),
                    "step_count": step_count,
                    "has_expr": raw.get("expr") is not None,
                    "maturity_stage": _extract_maturity_stage(raw),
                }
            )
        return {"count": len(items), "packs": items}

    def get_pack_detail(self, pack_id: str) -> dict[str, Any]:
        """Return full manifest metadata, visualizers, DAG layout, and verification for a pack."""
        path, uri = self._resolve_pack_entry(pack_id)
        raw_manifest = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw_manifest, dict):
            raise TypeError(f"Pack manifest is not a JSON object: {pack_id!r}")

        manifest_id = str(raw_manifest.get("id") or uri.removeprefix("depot://"))
        name = str(raw_manifest.get("name") or manifest_id)
        version = str(raw_manifest.get("version") or "0.1.0")
        schema_version = str(raw_manifest.get("schema_version") or "smartscript.v2")
        ability = str(raw_manifest.get("ability") or "")
        gears = _detect_gears(raw_manifest)
        effect_row = _collect_effects(raw_manifest)

        ascii_tree = render_ascii_tree(raw_manifest)
        mermaid = render_mermaid(raw_manifest)
        explain_text = explain_dict(raw_manifest)
        graph_layout = _build_graph_layout(raw_manifest, ascii_tree)
        verification = self._verify_manifest_dict(raw_manifest, pack_id=manifest_id)

        return {
            "id": manifest_id,
            "uri": uri,
            "name": name,
            "version": version,
            "schema_version": schema_version,
            "ability": ability,
            "gears": gears,
            "effect_row": effect_row,
            "manifest": scrub_payload(raw_manifest),
            "ascii_tree": ascii_tree,
            "mermaid": mermaid,
            "explain_text": explain_text,
            "graph": graph_layout,
            "verification": verification,
        }

    def execute_pack(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Execute a pack or ad-hoc manifest with airlock scrubbing, SSE events, and signed receipt."""
        mode = str(payload.get("mode") or "dry_run").strip().lower()
        if mode not in _VALID_MODES:
            raise ValueError(f"Invalid execution mode {mode!r}; expected one of {sorted(_VALID_MODES)}")

        raw_context = payload.get("context")
        if raw_context is None:
            context_dict: dict[str, Any] = {}
        elif isinstance(raw_context, Mapping):
            context_dict = dict(raw_context)
        else:
            raise ValueError("'context' must be a JSON object")

        scrubbed_ctx: dict[str, Any] = scrub_payload(context_dict)

        raw_manifest = payload.get("manifest")
        if isinstance(raw_manifest, Mapping):
            manifest_obj = DagManifest.from_dict(dict(raw_manifest))
            if manifest_obj.extends:
                manifest_obj = resolve_manifest_inheritance(
                    manifest_obj,
                    lambda ref: self.registry.load_manifest(ref, resolve_inheritance=False),
                )
        else:
            pack_ref = payload.get("pack_uri") or payload.get("pack_id")
            if not isinstance(pack_ref, str) or not pack_ref.strip():
                raise ValueError("Must provide 'pack_uri', 'pack_id', or 'manifest'")
            _, uri = self._resolve_pack_entry(pack_ref)
            manifest_obj = self.registry.load_manifest(uri, resolve_inheritance=True)

        script_id = manifest_obj.id or manifest_obj.name or "unnamed"
        run_id = str(scrubbed_ctx.get("run_id") or uuid.uuid4().hex)
        scrubbed_ctx["run_id"] = run_id

        events_emitted = 0
        events_emitted += self._emit_event(
            "step_start",
            {
                "run_id": run_id,
                "script_id": script_id,
                "step": "__run__",
                "kind": "run",
                "mode": mode,
            },
        )

        if manifest_obj.expr is not None:
            events_emitted += self._emit_event(
                "step_start",
                {
                    "run_id": run_id,
                    "script_id": script_id,
                    "step": "expr",
                    "kind": "expr",
                    "mode": mode,
                },
            )
        else:
            for step in topological_sort_steps(manifest_obj.steps):
                events_emitted += self._emit_event(
                    "step_start",
                    {
                        "run_id": run_id,
                        "script_id": script_id,
                        "step": step.id,
                        "kind": step.kind,
                        "mode": mode,
                    },
                )

        router = _DryRunRouter() if mode in {"dry_run", "s0"} else None
        active_executor = DagExecutor(registry=self.registry, router=router)

        t0 = time.perf_counter()
        receipt = active_executor.execute(manifest_obj, context=scrubbed_ctx)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        for sr in receipt.step_receipts:
            if isinstance(sr, Mapping):
                events_emitted += self._emit_event(
                    "step_done",
                    {
                        "run_id": receipt.run_id,
                        "script_id": receipt.script_id,
                        "step": sr.get("step"),
                        "kind": sr.get("kind"),
                        "status": sr.get("status"),
                    },
                )

        verdict_val = receipt.verdict.verdict if receipt.verdict is not None else "ALIGNED"
        g8_action = receipt.verdict.g8_action if receipt.verdict is not None else "proceed"
        events_emitted += self._emit_event(
            "verdict",
            {
                "run_id": receipt.run_id,
                "script_id": receipt.script_id,
                "verdict": verdict_val,
                "g8_action": g8_action,
                "provenance": receipt.provenance,
            },
        )

        original_dict = receipt.to_dict()
        scrubbed_dict = scrub_payload(original_dict)
        if scrubbed_dict != original_dict:
            receipt = SmartScriptRunReceipt.from_dict(scrubbed_dict)
            receipt.sign()

        sig_valid = receipt.verify_signature()
        events_emitted += self._emit_event(
            "receipt_signed",
            {
                "run_id": receipt.run_id,
                "script_id": receipt.script_id,
                "status": receipt.status,
                "hmac_signature": receipt.hmac_signature,
                "verified": sig_valid,
            },
        )

        return {
            "ok": receipt.status == "ok",
            "mode": mode,
            "elapsed_ms": round(elapsed_ms, 4),
            "receipt": receipt.to_dict(),
            "signature_valid": sig_valid,
            "events_emitted": events_emitted,
        }

    def optimize_pack(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Optimize a pack via smartscript_depot.optimizer when installed, else return baseline profile."""
        raw_manifest, manifest_id, _ = self._resolve_payload_manifest(payload)
        baseline = _compute_static_baseline(raw_manifest)

        try:
            opt_mod = importlib.import_module("smartscript_depot.optimizer")
        except ImportError:
            opt_mod = None

        if opt_mod is not None:
            optimized_manifest: dict[str, Any] | None = None
            for fn_name in ("optimize_manifest", "optimize_expr", "optimize"):
                fn = getattr(opt_mod, fn_name, None)
                if callable(fn):
                    try:
                        res = fn(dict(raw_manifest))
                        if isinstance(res, Mapping):
                            optimized_manifest = dict(res)
                            break
                        if hasattr(res, "to_dict") and callable(res.to_dict):
                            optimized_manifest = dict(res.to_dict())
                            break
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Optional optimizer probe fallback: %s", exc)
                        continue

            if optimized_manifest is None:
                opt_cls = getattr(opt_mod, "EGraphOptimizer", None)
                if inspect.isclass(opt_cls):
                    try:
                        instance = opt_cls()
                        for method_name in ("optimize_manifest", "optimize"):
                            method = getattr(instance, method_name, None)
                            if callable(method):
                                res = method(dict(raw_manifest))
                                if isinstance(res, Mapping):
                                    optimized_manifest = dict(res)
                                    break
                                if hasattr(res, "to_dict") and callable(res.to_dict):
                                    optimized_manifest = dict(res.to_dict())
                                    break
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Optional EGraphOptimizer probe fallback: %s", exc)

            if optimized_manifest is not None:
                optimized = _compute_static_baseline(optimized_manifest)
                cost_saved = round(baseline["estimated_cost_usd"] - optimized["estimated_cost_usd"], 6)
                latency_saved = round(
                    baseline["estimated_latency_ms"] - optimized["estimated_latency_ms"], 2
                )
                base_cost = baseline["estimated_cost_usd"]
                cost_reduction_pct = round((cost_saved / base_cost) * 100.0, 2) if base_cost > 0 else 0.0
                return {
                    "available": True,
                    "status": "optimized",
                    "capability": "optimizer",
                    "pack_id": manifest_id,
                    "baseline": baseline,
                    "optimized": optimized,
                    "delta": {
                        "cost_saved_usd": cost_saved,
                        "latency_saved_ms": latency_saved,
                        "cost_reduction_pct": cost_reduction_pct,
                    },
                    "optimized_manifest": scrub_payload(optimized_manifest),
                }

        return {
            "available": False,
            "status": "capability_unavailable",
            "capability": "optimizer",
            "pack_id": manifest_id,
            "hint": (
                "E-Graph Optimizer (smartscript_depot.optimizer) is not installed yet; "
                "displaying baseline static cost/latency estimate."
            ),
            "baseline": baseline,
            "optimized": None,
            "delta": None,
        }

    def verify_pack(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Verify a pack or ad-hoc manifest using smartscript_depot.verification or S0 fallback."""
        raw_manifest, manifest_id, _ = self._resolve_payload_manifest(payload)
        return self._verify_manifest_dict(raw_manifest, pack_id=manifest_id)
