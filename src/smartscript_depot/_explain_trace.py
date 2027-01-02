"""Runtime trace flattening and dry-run plan formatting for SmartScript packs.

Extracted from ``smartscript_depot.explain`` as part of the Strangler-Fig split
and re-exported there for 100% backward compatibility.
"""

from __future__ import annotations

import json
import re
from typing import Any

_EFFECT_RISK_DESCRIPTIONS: dict[str, str] = {
    "read_only": "Read-only inspection; no filesystem, network, process, or secret mutations.",
    "fs_write": "May write, modify, or create files on the local filesystem.",
    "net": "May make outbound network or remote API/LLM calls.",
    "process": "May spawn local subprocesses or shell commands.",
    "secret_access": "May read secrets, credentials, tokens, or keychain entries.",
}

_TEMPLATE_REF_RE = re.compile(r"(?:\{\{|\$\{)\s*(?:input\.|params\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\}\}|\})")

_GEAR_TIER_ALIASES: dict[str, str] = {
    "s0": "S0",
    "s0_local": "S0",
    "s0_deterministic": "S0",
    "det": "S0",
    "deterministic": "S0",
    "local": "S0",
    "blood": "S0",
    "blood_s0": "S0",
    "s1": "S1",
    "s1_gate": "S1",
    "s1_calibrated": "S1",
    "s1_jev": "S1",
    "jev": "S1",
    "jev_s1": "S1",
    "s2": "S2",
    "s2_fast": "S2",
    "s2_remediation": "S2",
    "embedded_s2": "S2",
    "agentic_explore": "S2",
    "escalate_s2": "S2",
    "escalate_to_curious_s2": "S2",
    "escalate_to_s2b": "S2",
    "harness_s2_5": "S2",
    "s2_5": "S2",
    "s2_5_harness": "S2",
    "llm": "S2",
}


def _normalize_gear_tier(*candidates: Any) -> str | None:
    """Normalize a gear tier across explicit tier, provenance, or kind tokens."""
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        token = candidate.strip().lower()
        if not token:
            continue
        alias = _GEAR_TIER_ALIASES.get(token)
        if alias is not None:
            return alias
        for prefix, tier in (("s0_", "S0"), ("s1_", "S1"), ("s2_", "S2")):
            if token.startswith(prefix):
                return tier
    return None


def _structure_step(raw_step: Any) -> dict[str, Any]:
    """Normalize a raw manifest step into a structured dictionary."""
    from smartscript_depot import explain as _explain

    if not isinstance(raw_step, dict):
        return {
            "id": _format_value(raw_step),
            "kind": "step",
            "ref": None,
            "depends_on": [],
            "effects": ["read_only"],
        }
    deps = raw_step.get("depends_on") or []
    if isinstance(deps, (list, tuple)):
        depends_on = [str(d) for d in deps]
    elif deps:
        depends_on = [str(deps)]
    else:
        depends_on = []
    ref = raw_step.get("ref") or raw_step.get("uri")
    return {
        "id": str(raw_step.get("id") or "unnamed"),
        "kind": str(raw_step.get("kind") or raw_step.get("op") or raw_step.get("type") or "step"),
        "ref": str(ref) if ref is not None else None,
        "depends_on": depends_on,
        "effects": list(_explain.infer_effects(raw_step)),
    }


def _format_effects(effects: tuple[str, ...]) -> str:
    """Format an effect tuple as a bracketed annotation row."""
    return f"[effects: {', '.join(effects)}]"


def _format_value(value: Any) -> str:
    """Render a compact single-line representation for node metadata values."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return json.dumps(value, sort_keys=True)


def _normalize_receipt_dict(receipt: dict[str, Any] | Any) -> dict[str, Any]:
    """Convert a receipt object with ``to_dict()`` or a mapping into a plain dict."""
    if hasattr(receipt, "to_dict") and callable(receipt.to_dict):
        raw = receipt.to_dict()
        return raw if isinstance(raw, dict) else {}
    return receipt if isinstance(receipt, dict) else {}


def _extract_float(value: Any) -> float | None:
    """Return *value* as a float when it is a non-boolean numeric value."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _extract_verdict_text(raw_verdict: Any) -> str | None:
    """Extract a concise verdict string from a verdict dict or scalar."""
    if isinstance(raw_verdict, dict):
        text = raw_verdict.get("verdict")
        return str(text) if text else None
    if raw_verdict:
        return str(raw_verdict)
    return None


def _summarize_trace_step(
    step: str,
    kind: str,
    status: str,
    ref: str | None,
    verdict: str | None,
    error: str | None,
) -> str:
    """Build a crisp plain-English one-line summary for a traced step."""
    parts = [f"{step} ({kind}): {status}"]
    if ref:
        parts.append(f"ref={ref}")
    if verdict:
        parts.append(f"verdict={verdict}")
    if error:
        parts.append(f"error={error}")
    return ", ".join(parts)


def _extract_first_float(*values: Any) -> float | None:
    """Return the first non-boolean numeric value as float, or ``None``."""
    for value in values:
        parsed = _extract_float(value)
        if parsed is not None:
            return parsed
    return None


def _flatten_expr_trace(
    trace_items: list[Any],
    depth: int,
    entries: list[dict[str, Any]],
) -> None:
    """Flatten inner expression trace entries at *depth*."""
    for t_item in trace_items:
        if isinstance(t_item, dict):
            step = str(
                t_item.get("step")
                or t_item.get("step_id")
                or t_item.get("id")
                or t_item.get("node")
                or t_item.get("op")
                or t_item.get("label")
                or "expr_node"
            )
            kind = str(t_item.get("kind") or t_item.get("op") or "expr")
            status = str(t_item.get("status") or ("error" if t_item.get("error") else "ok"))
            ref_raw = t_item.get("ref") or t_item.get("uri")
            ref = str(ref_raw) if ref_raw else None
            prov_raw = t_item.get("provenance")
            provenance = str(prov_raw) if prov_raw else None
            gear_tier = _normalize_gear_tier(
                t_item.get("gear_tier"),
                t_item.get("gear"),
                t_item.get("gear_used"),
                t_item.get("tier"),
                provenance,
                kind,
            )
            verdict = _extract_verdict_text(t_item.get("verdict"))
            error = str(t_item["error"]) if t_item.get("error") else None
            latency_ms = _extract_first_float(t_item.get("latency_ms"), t_item.get("elapsed_ms"))
            cost_usd = _extract_float(t_item.get("cost_usd"))
        else:
            step = str(t_item)
            kind = "expr"
            status = "ok"
            ref = None
            provenance = None
            gear_tier = None
            verdict = None
            error = None
            latency_ms = None
            cost_usd = None

        entries.append(
            {
                "index": len(entries) + 1,
                "depth": depth,
                "step": step,
                "kind": kind,
                "status": status,
                "ref": ref,
                "provenance": provenance,
                "gear_tier": gear_tier,
                "verdict": verdict,
                "error": error,
                "summary": _summarize_trace_step(step, kind, status, ref, verdict, error),
                "latency_ms": latency_ms,
                "cost_usd": cost_usd,
            }
        )


def _flatten_step_receipts(
    step_receipts: list[Any],
    depth: int,
    entries: list[dict[str, Any]],
) -> None:
    """Recursively flatten DAG step receipts, nested sub-receipts, and expr traces."""
    for item in step_receipts:
        if not isinstance(item, dict):
            step = _format_value(item)
            entries.append(
                {
                    "index": len(entries) + 1,
                    "depth": depth,
                    "step": step,
                    "kind": "step",
                    "status": "unknown",
                    "ref": None,
                    "provenance": None,
                    "gear_tier": None,
                    "verdict": None,
                    "error": None,
                    "summary": _summarize_trace_step(step, "step", "unknown", None, None, None),
                    "latency_ms": None,
                    "cost_usd": None,
                }
            )
            continue

        output = item.get("output") if isinstance(item.get("output"), dict) else {}
        step = str(item.get("step") or item.get("step_id") or item.get("id") or "unnamed")
        kind = str(item.get("kind") or item.get("op") or "step")
        status = str(item.get("status") or "unknown")
        ref_raw = item.get("ref") or item.get("uri")
        ref = str(ref_raw) if ref_raw else None
        prov_raw = item.get("provenance") or output.get("provenance") or output.get("backend")
        provenance = str(prov_raw) if prov_raw else None
        gear_tier = _normalize_gear_tier(
            item.get("gear_tier"),
            item.get("gear"),
            item.get("gear_used"),
            item.get("tier"),
            output.get("gear_tier"),
            output.get("gear"),
            output.get("gear_used"),
            output.get("tier"),
            provenance,
            kind,
        )
        raw_verdict = item.get("verdict") if item.get("verdict") is not None else output.get("verdict")
        verdict = _extract_verdict_text(raw_verdict)
        raw_error = item.get("error") if item.get("error") is not None else output.get("error")
        error = str(raw_error) if raw_error else None
        latency_ms = _extract_first_float(
            item.get("latency_ms"),
            item.get("elapsed_ms"),
            output.get("latency_ms"),
            output.get("elapsed_ms"),
        )
        raw_cost = item.get("cost_usd") if item.get("cost_usd") is not None else output.get("cost_usd")

        entries.append(
            {
                "index": len(entries) + 1,
                "depth": depth,
                "step": step,
                "kind": kind,
                "status": status,
                "ref": ref,
                "provenance": provenance,
                "gear_tier": gear_tier,
                "verdict": verdict,
                "error": error,
                "summary": _summarize_trace_step(step, kind, status, ref, verdict, error),
                "latency_ms": latency_ms,
                "cost_usd": _extract_float(raw_cost),
            }
        )

        sub_receipt = item.get("sub_receipt")
        if isinstance(sub_receipt, dict):
            sub_steps = sub_receipt.get("step_receipts")
            if isinstance(sub_steps, list):
                _flatten_step_receipts(sub_steps, depth + 1, entries)

        expr_trace = item.get("trace")
        if isinstance(expr_trace, list):
            _flatten_expr_trace(expr_trace, depth + 1, entries)


def trace_to_dict(receipt: dict[str, Any] | Any) -> list[dict[str, Any]]:
    """Flatten a run receipt (dict or object with ``to_dict()``) into structured trace entries."""
    data = _normalize_receipt_dict(receipt)
    step_receipts = data.get("step_receipts")
    if not isinstance(step_receipts, list):
        return []
    entries: list[dict[str, Any]] = []
    _flatten_step_receipts(step_receipts, 0, entries)
    return entries


def format_execution_trace(receipt: dict[str, Any] | Any) -> str:
    """Render a plain-English execution timeline from a SmartScript run receipt."""
    data = _normalize_receipt_dict(receipt)
    script_id = str(data.get("script_id") or "unknown")
    status = str(data.get("status") or "unknown")
    entries = trace_to_dict(data)

    lines = [f"Execution Trace ({script_id}, status={status}):"]
    if not entries:
        lines.append("  (no steps executed)")
    else:
        for entry in entries:
            indent = "  " * entry["depth"]
            lines.append(f"{indent}{entry['index']}. {entry['summary']}")
    lines.append(f"Summary: {len(entries)} step(s) traced, final status={status}")
    return "\n".join(lines)


def format_dry_run_plan(
    manifest_dict: dict[str, Any],
    ordered_steps: list[dict[str, Any]],
) -> str:
    """Render a plain-English dry-run execution plan for a manifest and ordered steps."""
    from smartscript_depot import explain as _explain

    pack_id = str(manifest_dict.get("id") or "unknown")
    uri = str(manifest_dict.get("uri") or f"depot://{pack_id}")

    lines: list[str] = [
        f"Dry Run Plan: {uri} (id={pack_id})",
        "Dry Run: 0 steps executed",
    ]

    uses = manifest_dict.get("uses")
    if isinstance(uses, (list, tuple)) and uses:
        lines.append(f"Uses: {', '.join(str(u) for u in uses)}")
    elif isinstance(uses, str) and uses:
        lines.append(f"Uses: {uses}")

    has_expr = "expr" in manifest_dict and manifest_dict["expr"] is not None
    if has_expr:
        lines.append("Expression: present")

    all_effects: list[tuple[str, ...]] = []
    root_effects = (
        manifest_dict.get("effect_row")
        if manifest_dict.get("effect_row") is not None
        else manifest_dict.get("effects")
    )
    if root_effects is not None:
        all_effects.append(_explain.infer_effects({"effect_row": root_effects}))
    if has_expr:
        _explain._render_expr_node(manifest_dict["expr"], 1, [], all_effects)

    lines.append("Steps:")
    if not ordered_steps:
        lines.append("  (none)")
    else:
        for idx, raw_step in enumerate(ordered_steps, start=1):
            if not isinstance(raw_step, dict):
                eff = ("read_only",)
                all_effects.append(eff)
                lines.append(f"  {idx}. {_format_value(raw_step)} {_format_effects(eff)}")
                continue
            step_id = str(raw_step.get("id") or "unnamed")
            kind = str(raw_step.get("kind") or raw_step.get("op") or raw_step.get("type") or "step")
            ref = raw_step.get("ref") or raw_step.get("uri")
            deps = raw_step.get("depends_on") or []
            eff = _explain.infer_effects(raw_step)
            all_effects.append(eff)

            parts = [f"{step_id} [{kind}]"]
            if ref:
                parts.append(f"ref={ref}")
            if deps:
                dep_str = (
                    ", ".join(str(d) for d in deps)
                    if isinstance(deps, (list, tuple))
                    else str(deps)
                )
                parts.append(f"depends_on=[{dep_str}]")
            lines.append(f"  {idx}. {' '.join(parts)} {_format_effects(eff)}")

    aggregate = _explain._merge_effects(all_effects)
    lines.append(f"Aggregate Effects: {', '.join(aggregate)}")
    return "\n".join(lines)


def _collect_template_params(value: Any, found: list[str]) -> None:
    """Recursively collect referenced input parameter names from template placeholders."""
    if isinstance(value, str):
        for match in _TEMPLATE_REF_RE.finditer(value):
            name = match.group(1)
            if name not in found:
                found.append(name)
        return
    if isinstance(value, dict):
        for item in value.values():
            _collect_template_params(item, found)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _collect_template_params(item, found)


def _normalize_schema_property(name: str, spec: Any, *, required: bool) -> dict[str, Any]:
    """Normalize a single JSON-Schema property entry for dry-run plan output."""
    if not isinstance(spec, dict):
        return {
            "name": name,
            "type": "any",
            "required": required,
            "enum": None,
            "default": None,
            "description": None,
        }
    raw_type = spec.get("type")
    if isinstance(raw_type, list):
        prop_type = "|".join(str(item) for item in raw_type)
    elif raw_type is not None:
        prop_type = str(raw_type)
    else:
        prop_type = "any"
    raw_enum = spec.get("enum")
    enum_vals = list(raw_enum) if isinstance(raw_enum, (list, tuple)) else None
    desc = str(spec["description"]) if spec.get("description") is not None else None
    return {
        "name": name,
        "type": prop_type,
        "required": required,
        "enum": enum_vals,
        "default": spec.get("default"),
        "description": desc,
    }


def extract_input_requirements(manifest_dict: dict[str, Any]) -> dict[str, Any]:
    """Extract required and optional input specifications from a pack manifest.

    Uses ``input_schema`` when present. Otherwise infers referenced input parameters
    from manifest ``params`` and template placeholders inside ``steps`` and ``expr``.
    """
    schema = manifest_dict.get("input_schema")
    if isinstance(schema, dict):
        raw_required = schema.get("required") or []
        required_names: list[str] = []
        if isinstance(raw_required, (list, tuple)):
            for item in raw_required:
                name = str(item).strip()
                if name and name not in required_names:
                    required_names.append(name)

        properties = schema.get("properties")
        prop_map = properties if isinstance(properties, dict) else {}

        required_inputs: list[dict[str, Any]] = []
        optional_inputs: list[dict[str, Any]] = []
        seen: set[str] = set()

        for name in required_names:
            seen.add(name)
            required_inputs.append(_normalize_schema_property(name, prop_map.get(name), required=True))

        for name, spec in prop_map.items():
            key = str(name)
            if key in seen:
                continue
            seen.add(key)
            is_req = isinstance(spec, dict) and spec.get("required") is True
            entry = _normalize_schema_property(key, spec, required=is_req)
            if is_req:
                required_inputs.append(entry)
            else:
                optional_inputs.append(entry)

        return {
            "source": "input_schema",
            "required": required_inputs,
            "optional": optional_inputs,
            "all": [*required_inputs, *optional_inputs],
        }

    inferred_required: list[dict[str, Any]] = []
    inferred_optional: list[dict[str, Any]] = []
    seen_inferred: set[str] = set()

    params = manifest_dict.get("params")
    if isinstance(params, dict):
        for key, value in params.items():
            name = str(key).strip()
            if not name or name in seen_inferred:
                continue
            seen_inferred.add(name)
            inferred_optional.append(
                {
                    "name": name,
                    "type": type(value).__name__ if value is not None else "any",
                    "required": False,
                    "enum": None,
                    "default": value,
                    "description": None,
                }
            )

    template_names: list[str] = []
    if "steps" in manifest_dict:
        _collect_template_params(manifest_dict["steps"], template_names)
    if "expr" in manifest_dict:
        _collect_template_params(manifest_dict["expr"], template_names)

    for name in template_names:
        if name in seen_inferred:
            continue
        seen_inferred.add(name)
        inferred_required.append(
            {
                "name": name,
                "type": "any",
                "required": True,
                "enum": None,
                "default": None,
                "description": "Inferred from manifest template reference.",
            }
        )

    source = "inferred" if (inferred_required or inferred_optional) else "none"
    return {
        "source": source,
        "required": inferred_required,
        "optional": inferred_optional,
        "all": [*inferred_required, *inferred_optional],
    }


def _extract_abilities(manifest_dict: dict[str, Any]) -> list[str]:
    """Extract declared pack ability identifiers as a deduplicated list."""
    raw = manifest_dict.get("abilities")
    abilities: list[str] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            token = str(item).strip()
            if token and token not in abilities:
                abilities.append(token)
    elif isinstance(raw, str) and raw.strip():
        abilities.append(raw.strip())
    single = manifest_dict.get("ability")
    if isinstance(single, str) and single.strip() and single.strip() not in abilities:
        abilities.append(single.strip())
    return abilities


def _normalize_uses(raw_uses: Any) -> list[str]:
    if isinstance(raw_uses, (list, tuple)):
        return [str(item) for item in raw_uses if str(item).strip()]
    if isinstance(raw_uses, str) and raw_uses.strip():
        return [raw_uses.strip()]
    return []


def build_dry_run_plan(
    manifest_dict: dict[str, Any],
    ordered_steps: list[dict[str, Any]],
    *,
    trust_summary: dict[str, Any] | None = None,
    source_path: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic structured dry-run execution plan dictionary."""
    from smartscript_depot import explain as _explain

    pack_id = str(manifest_dict.get("id") or "unknown")
    uri = str(manifest_dict.get("uri") or f"depot://{pack_id}")
    name = str(manifest_dict.get("name") or pack_id)
    version = str(manifest_dict.get("version") or "0.0.0")
    schema_version = str(manifest_dict.get("schema_version") or "unknown")
    description = (
        str(manifest_dict["description"])
        if manifest_dict.get("description") is not None
        else None
    )
    extends = manifest_dict.get("extends")

    all_effects: list[tuple[str, ...]] = []
    root_effects_raw = (
        manifest_dict.get("effect_row")
        if manifest_dict.get("effect_row") is not None
        else manifest_dict.get("effects")
    )
    declared_effect_row: list[str] = []
    if root_effects_raw is not None:
        declared = _explain.infer_effects({"effect_row": root_effects_raw})
        declared_effect_row = list(declared)
        all_effects.append(declared)

    has_expr = "expr" in manifest_dict and manifest_dict["expr"] is not None
    expr_lines: list[str] = []
    if has_expr:
        _explain._render_expr_node(manifest_dict["expr"], 1, expr_lines, all_effects)

    structured_steps: list[dict[str, Any]] = []
    for idx, raw_step in enumerate(ordered_steps, start=1):
        step_info = _structure_step(raw_step)
        all_effects.append(tuple(step_info["effects"]))
        structured_steps.append({"index": idx, **step_info})

    aggregate = _explain._merge_effects(all_effects)
    risk_descriptions = [
        {
            "effect": eff,
            "description": _EFFECT_RISK_DESCRIPTIONS.get(
                eff,
                f"Declares or infers effect '{eff}'.",
            ),
        }
        for eff in aggregate
    ]

    default_trust: dict[str, Any] = {
        "status": "unsigned",
        "algorithm": None,
        "key_id": None,
        "payload_sha384": None,
        "source_path": source_path,
        "envelope_path": None,
        "revoked": False,
        "reason": "No signature or trust envelope evaluated.",
    }
    trust_block = dict(default_trust)
    if isinstance(trust_summary, dict):
        trust_block.update(trust_summary)

    return {
        "schema_version": "depot.plan.v1",
        "dry_run": True,
        "steps_executed": 0,
        "pack": {
            "id": pack_id,
            "uri": uri,
            "name": name,
            "version": version,
            "schema_version": schema_version,
            "description": description,
            "source_path": source_path,
            "extends": extends,
        },
        "uses": _normalize_uses(manifest_dict.get("uses")),
        "inputs": extract_input_requirements(manifest_dict),
        "capabilities": {
            "abilities": _extract_abilities(manifest_dict),
            "declared_effect_row": declared_effect_row,
            "aggregate_effects": list(aggregate),
            "risk_descriptions": risk_descriptions,
        },
        "trust": trust_block,
        "has_expr": has_expr,
        "expr_summary": expr_lines,
        "steps": structured_steps,
    }


def _format_input_entry(entry: dict[str, Any]) -> str:
    """Format a single input specification line for plain-English plan output."""
    parts = [f"{entry.get('name', 'unknown')} ({entry.get('type', 'any')})"]
    enum_vals = entry.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        parts.append(f"enum={enum_vals}")
    if entry.get("default") is not None:
        parts.append(f"default={_format_value(entry['default'])}")
    if entry.get("description"):
        parts.append(f"- {entry['description']}")
    return " ".join(parts)


def format_rich_dry_run_plan(plan: dict[str, Any]) -> str:
    """Render a structured dry-run plan dictionary as plain-English text."""
    pack = plan.get("pack") if isinstance(plan.get("pack"), dict) else {}
    uri = str(pack.get("uri") or "depot://unknown")
    pack_id = str(pack.get("id") or "unknown")
    version = str(pack.get("version") or "0.0.0")

    lines: list[str] = [
        f"Dry Run Plan: {uri} (id={pack_id}, version={version})",
        "Dry Run: 0 steps executed",
    ]
    if pack.get("source_path"):
        lines.append(f"Source: {pack['source_path']}")
    if pack.get("extends"):
        ext = pack["extends"]
        ext_text = ", ".join(str(item) for item in ext) if isinstance(ext, list) else str(ext)
        lines.append(f"Extends: {ext_text}")
    uses = plan.get("uses") or []
    if uses:
        lines.append(f"Uses: {', '.join(str(item) for item in uses)}")

    trust = plan.get("trust") if isinstance(plan.get("trust"), dict) else {}
    lines.append("Trust:")
    lines.append(f"  status: {trust.get('status', 'unsigned')}")
    if trust.get("algorithm"):
        lines.append(f"  algorithm: {trust['algorithm']}")
    if trust.get("key_id"):
        lines.append(f"  key_id: {trust['key_id']}")
    if trust.get("payload_sha384"):
        lines.append(f"  payload_sha384: {trust['payload_sha384']}")
    lines.append(f"  revoked: {bool(trust.get('revoked', False))}")
    if trust.get("reason"):
        lines.append(f"  reason: {trust['reason']}")

    inputs = plan.get("inputs") if isinstance(plan.get("inputs"), dict) else {}
    req_inputs = inputs.get("required") or []
    opt_inputs = inputs.get("optional") or []
    lines.append(f"Inputs (source={inputs.get('source', 'none')}):")
    if not req_inputs and not opt_inputs:
        lines.append("  (none)")
    else:
        for entry in req_inputs:
            lines.append(f"  - [required] {_format_input_entry(entry)}")
        for entry in opt_inputs:
            lines.append(f"  - [optional] {_format_input_entry(entry)}")

    caps = plan.get("capabilities") if isinstance(plan.get("capabilities"), dict) else {}
    abilities = caps.get("abilities") or []
    agg_effects = caps.get("aggregate_effects") or ["read_only"]
    lines.append("Capabilities & Permissions:")
    lines.append(f"  abilities: {', '.join(abilities) if abilities else '(none)'}")
    lines.append(f"  aggregate_effects: {', '.join(agg_effects)}")
    for risk in caps.get("risk_descriptions") or []:
        if isinstance(risk, dict):
            lines.append(f"  - {risk.get('effect', 'unknown')}: {risk.get('description', '')}")

    expr_summary = plan.get("expr_summary") or []
    if expr_summary:
        lines.append("Expression:")
        lines.extend(expr_summary)

    steps = plan.get("steps") or []
    lines.append("Steps:")
    if not steps:
        lines.append("  (none)")
    else:
        for step in steps:
            if not isinstance(step, dict):
                continue
            idx = step.get("index", "?")
            step_id = str(step.get("id") or "unnamed")
            kind = str(step.get("kind") or "step")
            parts = [f"{step_id} [{kind}]"]
            if step.get("ref"):
                parts.append(f"ref={step['ref']}")
            deps = step.get("depends_on") or []
            if deps:
                parts.append(f"depends_on=[{', '.join(str(d) for d in deps)}]")
            eff = tuple(step.get("effects") or ("read_only",))
            lines.append(f"  {idx}. {' '.join(parts)} {_format_effects(eff)}")

    lines.append(f"Aggregate Effects: {', '.join(agg_effects)}")
    return "\n".join(lines)
