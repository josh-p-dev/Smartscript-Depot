"""Layered step-reference resolver for SmartScript-Depot algebraic expressions."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
)
from smartscript_depot.core.algebra import AlgebraicResult, Comb, ExecContext, compile_expr
from smartscript_depot.core.dag import DagManifest, DagNode, NestedUseCycleError
from smartscript_depot.core.dependency_resolver import (
    PackSpec,
    ResolutionResult,
    pack_spec_from_manifest,
    resolve_dependencies,
)
from smartscript_depot.core.registry import PackNotFoundError
from smartscript_depot.native.blood_bridge import BloodS0Accelerator
from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedPackNotFoundError,
    ResolvedPack,
    parse_depot_uri,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PYTEST_NODEID_RE = re.compile(r"\bFAILED\s+([^\s]+\.py::[^\s]+)")
_ERROR_MARKERS: tuple[str, ...] = (
    "FAILED",
    "ERROR",
    "Traceback",
    "AssertionError",
    "Exception",
    "E   ",
    "exit code",
)
_BLOOD_S0_ACTIONS: frozenset[str] = frozenset(
    {"json_codec", "hash_check", "hash", "extract", "echo"}
)
_S0_KINDS: frozenset[str] = frozenset({"det", "s0"})
_S1_KINDS: frozenset[str] = frozenset({"jev_s1", "s1"})
_S2_KINDS: frozenset[str] = frozenset({"embedded_s2", "agentic_explore", "escalate_s2", "s2"})
_S2_5_KINDS: frozenset[str] = frozenset({"harness_s2_5", "s2_5", "s2_5_harness"})
_S1_HINT_SUFFIXES: frozenset[str] = frozenset({"classify_failure", "triage_gate_s1"})


def _extract_suffix(ref: str) -> str:
    if ":" in ref:
        return ref.rsplit(":", 1)[-1]
    if "." in ref:
        return ref.rsplit(".", 1)[-1]
    return ref


def _extract_text(inp: Any) -> str:
    if isinstance(inp, str):
        return inp
    if isinstance(inp, Mapping):
        for key in ("log_text", "normalized_log", "text", "input", "content", "prompt"):
            val = inp.get(key)
            if isinstance(val, str):
                return val
        return json.dumps(dict(inp), sort_keys=True, default=str)
    if inp is None:
        return ""
    return str(inp)


def _normalize_log_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw_text = _extract_text(inp)
    normalized = _ANSI_RE.sub("", raw_text)
    lines = normalized.splitlines()
    out: dict[str, Any] = dict(inp) if isinstance(inp, Mapping) else {}
    out.update(
        {
            "normalized_log": normalized,
            "lines": lines,
            "line_count": len(lines),
            "ansi_stripped": normalized != raw_text,
            "provenance": "s0_deterministic",
        }
    )
    return out


def _extract_signatures(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    if isinstance(inp, Mapping) and isinstance(inp.get("lines"), list):
        lines = [str(line) for line in inp["lines"]]
    else:
        lines = _ANSI_RE.sub("", _extract_text(inp)).splitlines()

    error_lines = [line for line in lines if any(marker in line for marker in _ERROR_MARKERS)]
    sig_source = "\n".join(error_lines) if error_lines else "\n".join(lines)
    sig_sha = hashlib.sha256(sig_source.encode("utf-8")).hexdigest()

    reproducer = ""
    for line in error_lines:
        match = _PYTEST_NODEID_RE.search(line)
        if match:
            reproducer = f"pytest {match.group(1)}"
            break

    return {
        "error_lines": error_lines,
        "signature_sha256": sig_sha,
        "reproducer_command": reproducer,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _run_security_checks(inp: Any, ref: str, *, defensive_only: bool) -> Any:
    text = _extract_text(inp)
    try:
        check_airlock(text)
    except AirlockViolationError as exc:
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "reason": str(exc)},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=str(exc),
        )

    injections = detect_prompt_injection(text)
    if injections:
        err = f"Prompt injection detected: {', '.join(injections)}"
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "injections": injections},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=err,
        )

    result: dict[str, Any] = {
        "ok": True,
        "checked": ref,
        "provenance": "s0_deterministic",
    }
    if defensive_only:
        result["defensive_only"] = True
    return result


def _validate_contracts_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return _run_security_checks(inp, "validate_contracts_s0", defensive_only=True)


def _airlock_check_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return _run_security_checks(inp, "airlock_check", defensive_only=False)


def _json_codec_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    encoded = json.dumps(inp, sort_keys=True, default=str)
    return {
        "ok": True,
        "encoded": encoded,
        "provenance": "s0_deterministic",
    }


def _hash_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw = json.dumps(inp, sort_keys=True, default=str).encode("utf-8")
    return {
        "ok": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "verified": True,
        "provenance": "s0_deterministic",
    }


def _extract_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "keys": sorted(inp.keys()) if isinstance(inp, Mapping) else [],
        "provenance": "s0_deterministic",
    }


def _echo_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "echo": inp,
        "provenance": "s0_deterministic",
    }


BUILTIN_S0_PRIMITIVES: dict[str, Callable[..., Any]] = {
    "normalize_log_s0": _normalize_log_s0,
    "strip_ansi": _normalize_log_s0,
    "extract_signatures": _extract_signatures,
    "validate_contracts_s0": _validate_contracts_s0,
    "check_defensive_invariants_s0": _validate_contracts_s0,
    "airlock_check": _airlock_check_s0,
    "security_fence": _airlock_check_s0,
    "json_codec": _json_codec_s0,
    "hash_check": _hash_s0,
    "hash": _hash_s0,
    "extract": _extract_s0,
    "echo": _echo_s0,
}


def _load_raw_manifest_json(manifest: Any, registry: Any = None) -> dict[str, Any]:
    source_path = getattr(manifest, "_source_path", "")
    path: Path | None = Path(str(source_path)) if source_path else None
    if (path is None or not path.is_file()) and registry is not None:
        manifest_id = str(getattr(manifest, "id", "") or "").strip()
        if manifest_id and hasattr(registry, "resolve_uri"):
            try:
                uri = manifest_id if manifest_id.startswith("depot://") else f"depot://{manifest_id}"
                path = Path(registry.resolve_uri(uri))
            except Exception:  # noqa: BLE001
                path = None
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _is_unavailable_response(out: Any) -> bool:
    if not isinstance(out, Mapping):
        return True
    return (
        out.get("ok") is False
        or str(out.get("status", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
        or str(out.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
    )


def _extract_jev_call_id(out: Mapping[str, Any]) -> str:
    call_id = out.get("jev_call_id")
    if isinstance(call_id, str) and call_id:
        return call_id
    raw = out.get("raw")
    if isinstance(raw, Mapping):
        nested = raw.get("jev_call_id")
        if isinstance(nested, str) and nested:
            return nested
    return ""


def _extract_s1_options(step: DagNode | None, raw_json: Mapping[str, Any]) -> Any:
    if step is not None and "options" in step.params:
        return step.params["options"]
    schema = raw_json.get("output_schema")
    if isinstance(schema, Mapping):
        props = schema.get("properties")
        if isinstance(props, Mapping):
            cat = props.get("category")
            if isinstance(cat, Mapping) and isinstance(cat.get("enum"), list):
                return list(cat["enum"])
    return None


def _pack_declares_gear(raw_json: Mapping[str, Any], gear_names: set[str]) -> bool:
    gears = raw_json.get("gears")
    if isinstance(gears, Mapping):
        return any(str(k).lower() in gear_names for k in gears)
    if isinstance(gears, list):
        return any(str(item).lower() in gear_names for item in gears)
    return False


def _manifest_has_step_kind(manifest: Any, kinds: frozenset[str]) -> bool:
    steps = getattr(manifest, "steps", None) or ()
    return any(str(getattr(step, "kind", "")).lower() in kinds for step in steps)


def _match_manifest_step(manifest: Any, ref: str, suffix: str) -> DagNode | None:
    steps = getattr(manifest, "steps", None)
    if not steps:
        return None
    for step in steps:
        step_id = getattr(step, "id", "")
        step_ref = getattr(step, "ref", "")
        if ref in (step_id, step_ref) or step_id == suffix:
            return step
    return None


def _is_self_manifest_uri(base_uri: str, manifest: Any) -> bool:
    normalized = base_uri.strip().rstrip("/")
    if not normalized:
        return False
    candidates: set[str] = set()
    manifest_uri = getattr(manifest, "uri", None)
    if isinstance(manifest_uri, str) and manifest_uri.strip():
        candidates.add(manifest_uri.strip().rstrip("/"))
    manifest_id = getattr(manifest, "id", None)
    if isinstance(manifest_id, str) and manifest_id.strip():
        clean_id = manifest_id.strip().rstrip("/")
        candidates.add(clean_id if clean_id.startswith("depot://") else f"depot://{clean_id}")
    return normalized in candidates


def _wrap_receipt_as_result(receipt: Any, ref: str) -> AlgebraicResult[Any]:
    if isinstance(receipt, AlgebraicResult):
        return receipt
    verdict_obj = getattr(receipt, "final_verdict", None)
    if isinstance(verdict_obj, Mapping):
        verdict = str(verdict_obj.get("verdict") or "ALIGNED")
    else:
        verdict = str(getattr(verdict_obj, "verdict", None) or "ALIGNED")
    status = str(getattr(receipt, "status", "ok")).lower()
    ok = status == "ok" and verdict not in ("VIOLATION", "INTELLIGENCE_UNAVAILABLE")
    provenance = str(getattr(receipt, "provenance", "s0_deterministic"))
    error = getattr(receipt, "error", None)
    return AlgebraicResult(
        value=getattr(receipt, "outputs", receipt),
        ok=ok,
        provenance=provenance,  # type: ignore[arg-type]
        verdict=verdict,
        evidence_refs=(f"depot:{ref}",),
        error=str(error) if error else None,
    )


class StepRefResolver:
    """Layered resolver for step references in SmartScript algebraic expressions."""

    def __init__(
        self,
        *,
        registry: Any = None,
        router: Any = None,
        blood_accelerator: Any = None,
        manifest: Any = None,
        bindings: Mapping[str, Any] | None = None,
        execute_manifest_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        federated_resolver: Any = None,
    ) -> None:
        self.registry = registry
        self.router = router
        self.blood_accelerator = blood_accelerator
        self.manifest = manifest
        self.bindings: dict[str, Any] = dict(bindings) if bindings is not None else {}
        self.execute_manifest_fn = execute_manifest_fn
        self.federated_resolver = federated_resolver

    def resolve_federated_uri(
        self,
        uri: str,
        *,
        extra_constraints: Sequence[str] = (),
        allow_external_override: bool = False,
    ) -> ResolvedPack | None:
        """Resolve a federated ``depot://`` URI if a federated resolver is attached."""
        if self.federated_resolver is None:
            return None
        return self.federated_resolver.resolve(
            uri,
            extra_constraints=extra_constraints,
            allow_external_override=allow_external_override,
        )

    def get(self, ref: str, default: Any = None) -> Any:
        """Resolve *ref* without execution context, returning *default* if unresolved."""
        resolved = self.resolve(ref)
        return default if resolved is None else resolved

    def resolve_dependencies(
        self,
        packs: Sequence[PackSpec | DagManifest],
        *,
        roots: Mapping[str, str] | Sequence[str] | None = None,
    ) -> ResolutionResult:
        """Resolve SemVer pack dependencies deterministically, failing closed on cycles/conflicts."""
        specs = [
            pack if isinstance(pack, PackSpec) else pack_spec_from_manifest(pack)
            for pack in packs
        ]
        return resolve_dependencies(specs, roots=roots)

    def resolve(
        self,
        ref: str,
        *,
        ctx: ExecContext | None = None,
        stage: str | None = None,
        label: str | None = None,
        fallback_ref: str | None = None,
    ) -> Any | None:
        """Resolve *ref* strictly through bindings -> S0 -> pack gears -> depot:// -> None."""
        del label, fallback_ref
        if not isinstance(ref, str) or not ref:
            return None

        bound = self._resolve_bindings(ref, ctx)
        if bound is not None:
            return bound

        s0_fn = self._resolve_builtin_s0(ref)
        if s0_fn is not None:
            return s0_fn

        pack_fn = self._resolve_pack_step_or_gear(ref, ctx=ctx, stage=stage)
        if pack_fn is not None:
            return pack_fn

        if ref.startswith("depot://"):
            return self._resolve_depot_uri(ref, ctx=ctx)

        return None

    def index_bindings(self, entries: Mapping[str, Any]) -> int:
        """Index *entries* into ``self.bindings`` and return the count indexed."""
        self.bindings.update(entries)
        return len(entries)

    def resolve_batch(
        self,
        refs: Sequence[str],
        *,
        ctx: ExecContext | None = None,
    ) -> dict[str, Any | None]:
        """Resolve each reference in *refs* through :meth:`resolve` in order."""
        return {ref: self.resolve(ref, ctx=ctx) for ref in refs}

    def _resolve_bindings(self, ref: str, ctx: ExecContext | None) -> Any | None:
        if ctx is not None and isinstance(ctx.bindings, Mapping) and ref in ctx.bindings:
            return ctx.bindings[ref]
        if ref in self.bindings:
            return self.bindings[ref]
        return None

    def _get_blood_accelerator(self) -> Any:
        if self.blood_accelerator is None:
            self.blood_accelerator = BloodS0Accelerator()
        return self.blood_accelerator

    def _resolve_builtin_s0(self, ref: str) -> Callable[..., Any] | None:
        suffix = _extract_suffix(ref)
        key = ref if ref in BUILTIN_S0_PRIMITIVES else (suffix if suffix in BUILTIN_S0_PRIMITIVES else "")
        if not key:
            return None

        if key in ("validate_contracts_s0", "check_defensive_invariants_s0"):
            return lambda inp, _ctx=None: _run_security_checks(inp, ref, defensive_only=True)
        if key in ("airlock_check", "security_fence"):
            return lambda inp, _ctx=None: _run_security_checks(inp, ref, defensive_only=False)
        if key in _BLOOD_S0_ACTIONS:
            return self._make_blood_s0_adapter(key)
        return BUILTIN_S0_PRIMITIVES[key]

    def _make_blood_s0_adapter(self, action: str) -> Callable[..., Any]:
        fallback_fn = BUILTIN_S0_PRIMITIVES[action]

        def _run(inp: Any, ctx: ExecContext | None = None) -> Any:
            accel = self._get_blood_accelerator()
            payload = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
            try:
                res = accel.run_s0(action, payload)
            except Exception:  # noqa: BLE001
                return fallback_fn(inp, ctx)
            if isinstance(res, Mapping) and res.get("ok") is True:
                out = dict(res)
                out.setdefault("provenance", "s0_deterministic")
                return out
            return fallback_fn(inp, ctx)

        return _run

    def _resolve_pack_step_or_gear(
        self,
        ref: str,
        *,
        ctx: ExecContext | None,
        stage: str | None,
    ) -> Callable[..., Any] | None:
        manifest = getattr(ctx, "manifest", None) or self.manifest
        if manifest is None:
            return None

        suffix = _extract_suffix(ref)
        step = _match_manifest_step(manifest, ref, suffix)
        if self.federated_resolver is not None:
            parsed = parse_depot_uri(ref)
            if parsed.is_federated or parsed.constraint is not None:
                try:
                    resolved = self.federated_resolver.resolve(ref)
                except FederatedPackNotFoundError:
                    return None
                if resolved.target is not None:
                    return resolved.target
                return resolved

        active_registry = getattr(ctx, "registry", None) or self.registry
        raw_json = _load_raw_manifest_json(manifest, registry=active_registry)
        step_kind = str(getattr(step, "kind", "")).lower() if step is not None else ""
        stage_norm = (stage or "").upper()

        if step is not None and step_kind in _S0_KINDS:
            return self._resolve_declared_s0_step(step)

        if self._is_s1_target(manifest, step_kind, stage_norm, suffix, raw_json):
            return self._make_s1_adapter(ref, step, raw_json)

        if self._is_s2_target(manifest, step_kind, stage_norm, raw_json):
            return self._make_s2_adapter(ref, step)

        if self._is_s2_5_target(manifest, step_kind, stage_norm, raw_json):
            return self._make_s2_5_adapter(ref, step)

        return None

    def _resolve_declared_s0_step(self, step: DagNode) -> Callable[..., Any] | None:
        for candidate in (step.ref, step.params.get("action"), step.id):
            if isinstance(candidate, str) and candidate:
                builtin = self._resolve_builtin_s0(candidate)
                if builtin is not None:
                    return builtin
        return None

    def _is_s1_target(
        self,
        manifest: Any,
        step_kind: str,
        stage_norm: str,
        suffix: str,
        raw_json: Mapping[str, Any],
    ) -> bool:
        if step_kind in _S1_KINDS:
            return True
        has_s1 = _pack_declares_gear(raw_json, {"s1", "s1_gate", "jev_s1"}) or (
            _manifest_has_step_kind(manifest, _S1_KINDS)
        )
        if not has_s1:
            return False
        return (
            stage_norm == "S1"
            or suffix.endswith("_s1")
            or suffix in _S1_HINT_SUFFIXES
        )

    def _is_s2_target(
        self,
        manifest: Any,
        step_kind: str,
        stage_norm: str,
        raw_json: Mapping[str, Any],
    ) -> bool:
        if step_kind in _S2_KINDS:
            return True
        has_s2 = _pack_declares_gear(
            raw_json, {"s2", "s2_router", "embedded_s2", "escalate_s2"}
        ) or _manifest_has_step_kind(manifest, _S2_KINDS)
        return stage_norm == "S2" and has_s2

    def _is_s2_5_target(
        self,
        manifest: Any,
        step_kind: str,
        stage_norm: str,
        raw_json: Mapping[str, Any],
    ) -> bool:
        if step_kind in _S2_5_KINDS:
            return True
        has_s2_5 = _pack_declares_gear(
            raw_json, {"s2_5", "s2.5", "harness_s2_5", "s2_5_harness"}
        ) or _manifest_has_step_kind(manifest, _S2_5_KINDS)
        return stage_norm in ("S2.5", "S2_5") and has_s2_5

    def _make_s1_adapter(
        self,
        ref: str,
        step: DagNode | None,
        raw_json: Mapping[str, Any],
    ) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        options = _extract_s1_options(step, raw_json)

        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            active_router = getattr(ctx, "router", None) or self.router
            if active_router is None:
                return AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error="No intelligence router attached for S1 step",
                )
            out, err = self._dispatch_s1(active_router, ref, step, inp, ctx, options)
            if err is not None:
                return AlgebraicResult(
                    value=out,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=err,
                )
            if _is_unavailable_response(out):
                msg = (
                    str(out.get("error") or out.get("reason") or "S1 intelligence unavailable")
                    if isinstance(out, Mapping)
                    else f"Invalid S1 response type: {type(out).__name__}"
                )
                return AlgebraicResult(
                    value=out,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=msg,
                )
            return self._format_s1_success(ref, out)

        return _run

    def _dispatch_s1(
        self,
        router: Any,
        ref: str,
        step: DagNode | None,
        inp: Any,
        ctx: ExecContext,
        options: Any,
    ) -> tuple[Any, str | None]:
        node = step if step is not None else DagNode(id=ref, kind="jev_s1", ref=ref)
        prompt = str(node.params.get("prompt") or _extract_text(inp))
        try:
            if options is not None and hasattr(router, "invoke_s1"):
                return router.invoke_s1("choice", prompt, options=options), None
            if hasattr(router, "gate_s1"):
                step_outputs = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
                return router.gate_s1(step=node, context=ctx.inputs, step_outputs=step_outputs), None
            if hasattr(router, "invoke_s1"):
                primitive = str(node.params.get("primitive") or node.params.get("action") or "choice")
                return router.invoke_s1(primitive, prompt, options=options), None
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        return None, "Router does not implement invoke_s1 or gate_s1"

    def _format_s1_success(self, ref: str, out: Mapping[str, Any]) -> AlgebraicResult[Any]:
        jev_call_id = _extract_jev_call_id(out)
        cost_usd = float(out.get("cost_usd", 0.0) or 0.0)
        latency_ms = float(out.get("latency_ms", 0.0) or 0.0)
        verdict = str(out.get("verdict") or "ALIGNED")
        payload = dict(out)
        payload["gear_used"] = "s1_gate"
        if jev_call_id:
            payload["jev_call_id"] = jev_call_id
        provenance = "s1_jev_live" if jev_call_id else "s1_gate"
        evidence = (f"jev:{jev_call_id}",) if jev_call_id else (f"s1:{ref}",)
        return AlgebraicResult(
            value=payload,
            ok=True,
            provenance=provenance,  # type: ignore[arg-type]
            verdict=verdict,
            evidence_refs=evidence,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )

    def _make_s2_adapter(
        self,
        ref: str,
        step: DagNode | None,
    ) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            active_router = getattr(ctx, "router", None) or self.router
            if active_router is None:
                return AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error="No intelligence router attached for S2 step",
                )
            out, err = self._dispatch_s2(active_router, ref, step, inp, ctx)
            if err is not None or _is_unavailable_response(out):
                msg = err or (
                    str(out.get("error") or out.get("reason") or "S2 intelligence unavailable")
                    if isinstance(out, Mapping)
                    else f"Invalid S2 response type: {type(out).__name__}"
                )
                return AlgebraicResult(
                    value=out,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=msg,
                )
            payload = dict(out)
            model = payload.get("model")
            cost_usd = float(payload.get("cost_usd", 0.0) or 0.0)
            latency_ms = float(payload.get("latency_ms", 0.0) or 0.0)
            verdict = str(payload.get("verdict") or "ALIGNED")
            provenance = "s2_openrouter_live" if model else "s2_router"
            return AlgebraicResult(
                value=payload,
                ok=True,
                provenance=provenance,  # type: ignore[arg-type]
                verdict=verdict,
                evidence_refs=(f"s2:{ref}",),
                cost_usd=cost_usd,
                latency_ms=latency_ms,
            )

        return _run

    def _dispatch_s2(
        self,
        router: Any,
        ref: str,
        step: DagNode | None,
        inp: Any,
        ctx: ExecContext,
    ) -> tuple[Any, str | None]:
        node = step if step is not None else DagNode(id=ref, kind="embedded_s2", ref=ref)
        try:
            if hasattr(router, "reason_s2"):
                step_outputs = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
                return router.reason_s2(step=node, context=ctx.inputs, step_outputs=step_outputs), None
            if hasattr(router, "invoke_s2"):
                raw_messages = node.params.get("messages")
                if isinstance(raw_messages, list):
                    messages = raw_messages
                else:
                    prompt = str(node.params.get("prompt") or _extract_text(inp) or ref)
                    messages = [{"role": "user", "content": prompt}]
                need = str(node.params.get("need") or "reasoning")
                return router.invoke_s2(messages, need=need), None
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        return None, "Router does not implement reason_s2 or invoke_s2"

    def _make_s2_5_adapter(
        self,
        ref: str,
        step: DagNode | None,
    ) -> Callable[[Any, ExecContext], AlgebraicResult[Any]]:
        def _run(inp: Any, ctx: ExecContext) -> AlgebraicResult[Any]:
            active_router = getattr(ctx, "router", None) or self.router
            if active_router is None:
                return AlgebraicResult(
                    value=None,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error="No intelligence router attached for S2.5 step",
                )
            out, err = self._dispatch_s2_5(active_router, ref, step, inp, ctx)
            if err is not None or _is_unavailable_response(out):
                msg = err or (
                    str(out.get("error") or out.get("reason") or "S2.5 harness unavailable")
                    if isinstance(out, Mapping)
                    else f"Invalid S2.5 response type: {type(out).__name__}"
                )
                return AlgebraicResult(
                    value=out,
                    ok=False,
                    provenance="intelligence_unavailable",
                    verdict="INTELLIGENCE_UNAVAILABLE",
                    error=msg,
                )
            payload = dict(out)
            cost_usd = float(payload.get("cost_usd", 0.0) or 0.0)
            latency_ms = float(payload.get("latency_ms", 0.0) or 0.0)
            verdict = str(payload.get("verdict") or "ALIGNED")
            return AlgebraicResult(
                value=payload,
                ok=True,
                provenance="s2_5_harness_live",  # type: ignore[arg-type]
                verdict=verdict,
                evidence_refs=(f"s2_5:{ref}",),
                cost_usd=cost_usd,
                latency_ms=latency_ms,
            )

        return _run

    def _dispatch_s2_5(
        self,
        router: Any,
        ref: str,
        step: DagNode | None,
        inp: Any,
        ctx: ExecContext,
    ) -> tuple[Any, str | None]:
        node = step if step is not None else DagNode(id=ref, kind="harness_s2_5", ref=ref)
        payload = dict(inp) if isinstance(inp, Mapping) else {"input": inp}
        try:
            if hasattr(router, "invoke_harness"):
                return router.invoke_harness(step=node, payload=payload, ctx=ctx), None
            if hasattr(router, "invoke_process"):
                return router.invoke_process(step=node, payload=payload, ctx=ctx), None
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}"
        return None, "Router does not implement invoke_harness or invoke_process"

    def _resolve_depot_uri(self, ref: str, *, ctx: ExecContext | None) -> Any | None:
        if "#" in ref:
            base_uri, fragment = ref.split("#", 1)
            active_manifest = getattr(ctx, "manifest", None) or self.manifest
            if active_manifest is not None and _is_self_manifest_uri(base_uri, active_manifest):
                if fragment:
                    builtin = self._resolve_builtin_s0(fragment)
                    if builtin is not None:
                        return builtin
                    pack_fn = self._resolve_pack_step_or_gear(fragment, ctx=ctx, stage=None)
                    if pack_fn is not None:
                        return pack_fn
                return None

        if self.federated_resolver is not None:
            parsed = parse_depot_uri(ref)
            if parsed.is_federated or parsed.constraint is not None:
                try:
                    resolved = self.federated_resolver.resolve(ref)
                except FederatedPackNotFoundError:
                    return None
                if resolved.target is not None:
                    return resolved.target
                return resolved

        active_registry = getattr(ctx, "registry", None) or self.registry
        if active_registry is None:
            return None

        if self.execute_manifest_fn is not None:
            exec_fn = self.execute_manifest_fn

            def _run_via_executor(inp: Any, call_ctx: ExecContext) -> AlgebraicResult[Any]:
                child_ctx = dict(call_ctx.inputs)
                if isinstance(inp, Mapping):
                    child_ctx.update(inp)
                try:
                    receipt = exec_fn(ref, child_ctx)
                except NestedUseCycleError as exc:
                    return AlgebraicResult(
                        value=None,
                        ok=False,
                        provenance="s0_deterministic",
                        verdict="VIOLATION",
                        error=f"Compose cycle detected: {exc}",
                        evidence_refs=(f"compose:cycle:{ref}",),
                    )
                return _wrap_receipt_as_result(receipt, ref)

            return _run_via_executor

        try:
            sub_manifest = active_registry.load_manifest(ref, resolve_inheritance=True)
        except PackNotFoundError:
            return None

        if getattr(sub_manifest, "expr", None) is None:
            return None

        compiled = compile_expr(sub_manifest.expr)

        def _run_sub_manifest(inp: Any, call_ctx: ExecContext) -> AlgebraicResult[Any]:
            child_bindings = dict(getattr(sub_manifest, "params", {}) or {})
            if "_compose_stack" in call_ctx.bindings:
                child_bindings["_compose_stack"] = call_ctx.bindings["_compose_stack"]
            child_inputs = dict(call_ctx.inputs)
            if isinstance(inp, Mapping):
                child_inputs.update(inp)
            child_ctx = ExecContext(
                inputs=child_inputs,
                bindings=child_bindings,
                budget_remaining_usd=call_ctx.budget_remaining_usd,
                privacy=call_ctx.privacy,
                depth=call_ctx.depth + 1,
                max_depth=call_ctx.max_depth,
                router=getattr(call_ctx, "router", None) or self.router,
                registry=active_registry,
                store=call_ctx.store,
                merkle_state=call_ctx.merkle_state,
            )
            child_resolver = StepRefResolver(
                registry=active_registry,
                router=child_ctx.router,
                blood_accelerator=self.blood_accelerator,
                manifest=sub_manifest,
                bindings=self.bindings,
                execute_manifest_fn=self.execute_manifest_fn,
            )
            child_ctx.resolver = child_resolver  # type: ignore[attr-defined]
            child_ctx.manifest = sub_manifest  # type: ignore[attr-defined]
            return compiled(inp, child_ctx)

        return Comb(_run_sub_manifest, op=f"depot:{ref}")
