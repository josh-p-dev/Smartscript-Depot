"""Trace-to-Smartscript deterministic distillation compiler.

Mines repeated successful multi-step execution motifs from ``TraceEventV1``
records, lifts varying arguments into typed parameters, enforces fail-closed
airlock/injection/shell/secret security gates, performs optional semantic
deduplication against existing packs, and compiles approved motifs into
declarative ``smartscript.v2.1`` IR manifests.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    canonical_json_bytes,
    check_airlock,
    detect_prompt_injection,
)

try:
    from smartscript_depot.core.algebra import MaturityMeta as _AlgebraMaturityMeta
except ImportError:
    _AlgebraMaturityMeta = None  # type: ignore[assignment,misc]

try:
    from smartscript_depot.core.canonical import (
        sha256_canonical as _core_sha256_canonical,
    )
except ImportError:
    _core_sha256_canonical = None  # type: ignore[assignment]

SCHEMA_VERSION = "smartscript.v2.1"

_SHELL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rm_rf", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\b", re.IGNORECASE)),
    ("curl_pipe_shell", re.compile(r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("bash_exec_flag", re.compile(r"\b(?:bash|sh|zsh)\s+-c\b", re.IGNORECASE)),
    ("powershell_exec", re.compile(r"\bpowershell(?:\.exe)?\b", re.IGNORECASE)),
    ("cmd_exec", re.compile(r"\bcmd(?:\.exe)?\s+/c\b", re.IGNORECASE)),
    ("subshell_substitution", re.compile(r"\$\([^)]+\)")),
    ("backtick_substitution", re.compile(r"`[^`]+`")),
    ("chained_destructive", re.compile(r"(?:;|&&|\|\|)\s*(?:rm|del|rmdir|mkfs|dd)\b", re.IGNORECASE)),
)

_SECRET_LEAKAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY-----")),
    ("bearer_token", re.compile(r"\bbearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
    ("api_key_literal", re.compile(r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)\s*[:=]\s*['\"]?[A-Za-z0-9\-._~+/=]{6,}", re.IGNORECASE)),
    ("openai_sk_prefix", re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}")),
    ("github_pat_prefix", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{10,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_PARAM_SANITIZE_RE = re.compile(r"[^a-z0-9_]+")


def _parse_iso_utc(raw: str | datetime | None) -> datetime:
    if raw is None:
        return datetime.now(UTC)
    if isinstance(raw, datetime):
        return (raw if raw.tzinfo else raw.replace(tzinfo=UTC)).astimezone(UTC)
    text = str(raw).strip()
    if not text:
        return datetime.now(UTC)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _canonical_value_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _json_schema_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "string"


def _infer_parameter_type(values: Sequence[Any]) -> str:
    observed_types = {_json_schema_type(v) for v in values if v is not None}
    if not observed_types:
        return "string"
    if len(observed_types) == 1:
        return next(iter(observed_types))
    if observed_types <= {"integer", "number"}:
        return "number"
    return "string"


def _sanitize_param_name(raw_name: str) -> str:
    cleaned = _PARAM_SANITIZE_RE.sub("_", str(raw_name).strip().lower()).strip("_")
    return cleaned or "arg"


def _sha256_hex(payload: Any) -> str:
    if _core_sha256_canonical is not None:
        return str(_core_sha256_canonical(payload))
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _build_maturity_meta(created_dt: datetime, expiry_days: int) -> dict[str, Any]:
    created_utc = _format_iso_utc(created_dt)
    expiry_utc = _format_iso_utc(created_dt + timedelta(days=int(expiry_days)))
    meta = DistilledMaturityMeta(
        stage=0,
        provenance="s0_deterministic",
        created_utc=created_utc,
        expiry_utc=expiry_utc,
        gc_policy="expire_if_unpromoted",
    )
    fallback_dict = meta.to_dict()
    if _AlgebraMaturityMeta is not None:
        try:
            alg_meta = _AlgebraMaturityMeta(
                stage=meta.stage,
                provenance=meta.provenance,
                created_utc=meta.created_utc,
                expiry=meta.expiry_utc,
                expiry_utc=meta.expiry_utc,
                gc_policy=meta.gc_policy,
            )
        except TypeError:
            try:
                alg_meta = _AlgebraMaturityMeta(
                    stage=meta.stage,
                    provenance=meta.provenance,
                    expiry=meta.expiry_utc,
                )
            except TypeError:
                alg_meta = None
        if alg_meta is not None and hasattr(alg_meta, "to_dict"):
            merged = dict(fallback_dict)
            merged.update(dict(alg_meta.to_dict()))
            for key in ("created_utc", "expiry_utc", "gc_policy"):
                if not merged.get(key):
                    merged[key] = fallback_dict[key]
            return merged
    return fallback_dict


@dataclass(frozen=True)
class TraceEventV1:
    """Immutable single execution trace event emitted by a runtime session."""

    session_id: str
    step_op: str
    args_template: dict[str, Any]
    effect_row: tuple[str, ...] | list[str]
    latency_ms: float
    cost_usd: float
    ok: bool
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize event into a JSON-compatible dictionary."""
        return {
            "session_id": str(self.session_id),
            "step_op": str(self.step_op),
            "args_template": dict(self.args_template),
            "effect_row": list(self.effect_row),
            "latency_ms": float(self.latency_ms),
            "cost_usd": float(self.cost_usd),
            "ok": bool(self.ok),
            "timestamp_utc": str(self.timestamp_utc),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TraceEventV1:
        """Construct a ``TraceEventV1`` from a mapping."""
        raw_args = data.get("args_template", {})
        if not isinstance(raw_args, Mapping):
            raw_args = {}
        raw_effects = data.get("effect_row", ())
        effects = tuple(str(e) for e in raw_effects) if isinstance(raw_effects, (list, tuple, set)) else ()
        return cls(
            session_id=str(data["session_id"]),
            step_op=str(data["step_op"]),
            args_template=dict(raw_args),
            effect_row=effects,
            latency_ms=float(data.get("latency_ms", 0.0)),
            cost_usd=float(data.get("cost_usd", 0.0)),
            ok=bool(data.get("ok", False)),
            timestamp_utc=str(data.get("timestamp_utc", "")),
        )


@dataclass
class DistilledMaturityMeta:
    """Lifecycle metadata attached to newly distilled S0 motifs and manifests."""

    stage: int = 0
    provenance: str = "s0_deterministic"
    created_utc: str = ""
    expiry_utc: str = ""
    gc_policy: str = "expire_if_unpromoted"

    def to_dict(self) -> dict[str, Any]:
        """Serialize maturity metadata to a plain dictionary."""
        return {
            "stage": int(self.stage),
            "provenance": str(self.provenance),
            "created_utc": str(self.created_utc),
            "expiry_utc": str(self.expiry_utc),
            "gc_policy": str(self.gc_policy),
        }


@dataclass
class DistilledMotif:
    """Repeated multi-step motif lifted from execution traces."""

    motif_id: str
    steps: list[dict[str, Any]]
    parameters: dict[str, dict[str, Any]]
    occurrences: int
    session_ids: list[str]
    effect_row: list[str]
    avg_latency_ms: float
    avg_cost_usd: float
    projected_latency_saved_ms: float
    projected_cost_saved_usd: float
    maturity_meta: dict[str, Any]
    description: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize motif to a JSON-compatible dictionary."""
        return {
            "motif_id": self.motif_id,
            "steps": list(self.steps),
            "parameters": dict(self.parameters),
            "occurrences": int(self.occurrences),
            "session_ids": list(self.session_ids),
            "effect_row": list(self.effect_row),
            "avg_latency_ms": float(self.avg_latency_ms),
            "avg_cost_usd": float(self.avg_cost_usd),
            "projected_latency_saved_ms": float(self.projected_latency_saved_ms),
            "projected_cost_saved_usd": float(self.projected_cost_saved_usd),
            "maturity_meta": dict(self.maturity_meta),
            "description": self.description,
        }


@dataclass
class DistillCompileResult:
    """Outcome of compiling a distilled motif into a Smartscript manifest."""

    action: str
    manifest: dict[str, Any] | None
    matched_pack: str | None
    similarity: float
    parameter_patch: dict[str, Any] | None
    security_reasons: list[str] = field(default_factory=list)
    sha256_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize compile result to a JSON-compatible dictionary."""
        return {
            "action": self.action,
            "manifest": self.manifest,
            "matched_pack": self.matched_pack,
            "similarity": float(self.similarity),
            "parameter_patch": self.parameter_patch,
            "security_reasons": list(self.security_reasons),
            "sha256_digest": self.sha256_digest,
        }


def _coerce_event(item: TraceEventV1 | Mapping[str, Any]) -> TraceEventV1:
    if isinstance(item, TraceEventV1):
        return item
    if isinstance(item, Mapping):
        return TraceEventV1.from_dict(item)
    raise TypeError(f"Expected TraceEventV1 or mapping, got {type(item).__name__}")


def _is_subsumed(
    candidate_spans: Sequence[tuple[str, int, int]],
    kept_spans_by_session: Mapping[str, list[tuple[int, int]]],
) -> bool:
    for session_id, start, end in candidate_spans:
        covering = kept_spans_by_session.get(session_id, ())
        if not any(k_start <= start and end <= k_end for k_start, k_end in covering):
            return False
    return True


def _lift_steps_and_parameters(
    op_seq: tuple[str, ...],
    occurrences: Sequence[list[TraceEventV1]],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    steps: list[dict[str, Any]] = []
    parameters: dict[str, dict[str, Any]] = {}
    used_names: dict[str, int] = {}

    for step_idx, step_op in enumerate(op_seq):
        step_events = [occ[step_idx] for occ in occurrences]
        all_keys: list[str] = sorted(
            {k for ev in step_events for k in ev.args_template}
        )
        effect_union = sorted(
            {str(eff) for ev in step_events for eff in ev.effect_row}
        )
        lifted_args: dict[str, Any] = {}

        for key in all_keys:
            present_count = sum(1 for ev in step_events if key in ev.args_template)
            raw_values = [ev.args_template[key] for ev in step_events if key in ev.args_template]
            canonical_values = {_canonical_value_key(v) for v in raw_values}

            if present_count == len(step_events) and len(canonical_values) == 1:
                lifted_args[key] = raw_values[0]
            else:
                base_name = _sanitize_param_name(key)
                if base_name in used_names:
                    param_name = f"step{step_idx}_{base_name}"
                    suffix = 2
                    while param_name in parameters:
                        param_name = f"step{step_idx}_{base_name}_{suffix}"
                        suffix += 1
                else:
                    param_name = base_name
                used_names[base_name] = step_idx

                default_val = next((v for v in raw_values if v is not None), None)
                param_type = _infer_parameter_type(raw_values)
                lifted_args[key] = f"$param_{param_name}"
                parameters[param_name] = {
                    "name": param_name,
                    "step_index": step_idx,
                    "step_op": step_op,
                    "arg_key": key,
                    "type": param_type,
                    "required": present_count == len(step_events),
                    "default": default_val,
                    "description": f"Lifted parameter '{key}' for step {step_idx} ({step_op}).",
                }

        steps.append(
            {
                "step_op": step_op,
                "args_template": lifted_args,
                "effect_row": effect_union,
            }
        )

    return steps, parameters


def mine_repeated_motifs(
    events: Sequence[TraceEventV1 | Mapping[str, Any]],
    *,
    min_occurrences: int = 3,
    min_sessions: int = 2,
    min_ngram: int = 2,
    max_ngram: int = 6,
    expiry_days: int = 7,
    now_utc: str | datetime | None = None,
) -> list[DistilledMotif]:
    """Mine repeated successful contiguous step motifs across execution sessions."""
    if min_ngram < 1:
        raise ValueError("min_ngram must be >= 1")
    if max_ngram < min_ngram:
        raise ValueError("max_ngram must be >= min_ngram")

    grouped: dict[str, list[TraceEventV1]] = {}
    for raw in events:
        ev = _coerce_event(raw)
        if not ev.ok:
            continue
        grouped.setdefault(ev.session_id, []).append(ev)

    for session_events in grouped.values():
        session_events.sort(key=lambda e: (e.timestamp_utc, e.step_op))

    # Extract candidate contiguous n-grams.
    candidates: dict[tuple[str, ...], list[tuple[str, int, int]]] = {}
    for session_id in sorted(grouped):
        session_events = grouped[session_id]
        total = len(session_events)
        if total < min_ngram:
            continue
        upper = min(max_ngram, total)
        for n in range(min_ngram, upper + 1):
            for start in range(total - n + 1):
                end = start + n
                op_seq = tuple(ev.step_op for ev in session_events[start:end])
                candidates.setdefault(op_seq, []).append((session_id, start, end))

    # Filter by occurrence and distinct session thresholds.
    qualified: list[tuple[tuple[str, ...], list[tuple[str, int, int]], list[str]]] = []
    for op_seq, spans in candidates.items():
        session_ids = sorted({s_id for s_id, _, _ in spans})
        if len(spans) >= min_occurrences and len(session_ids) >= min_sessions:
            qualified.append((op_seq, spans, session_ids))

    # Prefer maximal motifs (longer first, then higher frequency, then deterministic op order).
    qualified.sort(key=lambda item: (-len(item[0]), -len(item[1]), -len(item[2]), item[0]))

    kept_spans_by_session: dict[str, list[tuple[int, int]]] = {}
    selected: list[tuple[tuple[str, ...], list[tuple[str, int, int]], list[str]]] = []
    for op_seq, spans, session_ids in qualified:
        if _is_subsumed(spans, kept_spans_by_session):
            continue
        selected.append((op_seq, spans, session_ids))
        for session_id, start, end in spans:
            kept_spans_by_session.setdefault(session_id, []).append((start, end))

    created_dt = _parse_iso_utc(now_utc)
    maturity_meta = _build_maturity_meta(created_dt, expiry_days)

    motifs: list[DistilledMotif] = []
    for op_seq, spans, session_ids in selected:
        occ_slices = [grouped[s_id][start:end] for s_id, start, end in spans]
        steps, parameters = _lift_steps_and_parameters(op_seq, occ_slices)
        effect_union = sorted({eff for step in steps for eff in step["effect_row"]})

        occ_count = len(occ_slices)
        total_latency = sum(sum(ev.latency_ms for ev in sl) for sl in occ_slices)
        total_cost = sum(sum(ev.cost_usd for ev in sl) for sl in occ_slices)
        avg_latency = round(total_latency / occ_count, 6)
        avg_cost = round(total_cost / occ_count, 6)
        projected_latency_saved = round(avg_latency * max(0, occ_count - 1), 6)
        projected_cost_saved = round(avg_cost * max(0, occ_count - 1), 6)

        motif_id = "motif_" + _sha256_hex(
            {"ops": list(op_seq), "steps": steps, "parameters": parameters}
        )[:16]
        description = f"Distilled workflow motif executing {' -> '.join(op_seq)}"

        motifs.append(
            DistilledMotif(
                motif_id=motif_id,
                steps=steps,
                parameters=parameters,
                occurrences=occ_count,
                session_ids=session_ids,
                effect_row=effect_union,
                avg_latency_ms=avg_latency,
                avg_cost_usd=avg_cost,
                projected_latency_saved_ms=projected_latency_saved,
                projected_cost_saved_usd=projected_cost_saved,
                maturity_meta=dict(maturity_meta),
                description=description,
            )
        )

    return motifs


def _collect_strings(value: Any, prefix: str) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(value, str):
        items.append((prefix, value))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            key_str = str(k)
            items.append((f"{prefix}.{key_str}.key", key_str))
            items.extend(_collect_strings(v, f"{prefix}.{key_str}"))
    elif isinstance(value, (list, tuple)):
        for idx, elem in enumerate(value):
            items.extend(_collect_strings(elem, f"{prefix}[{idx}]"))
    return items


def _scan_text_security(field_name: str, text: str) -> list[str]:
    reasons: list[str] = []
    try:
        check_airlock(text)
    except AirlockViolationError as exc:
        reasons.append(f"airlock:{field_name}:{exc.message}")

    for rule in detect_prompt_injection(text):
        reasons.append(f"prompt_injection:{field_name}:{rule}")

    for rule_name, pattern in _SHELL_INJECTION_PATTERNS:
        if pattern.search(text):
            reasons.append(f"shell_injection:{field_name}:{rule_name}")

    for rule_name, pattern in _SECRET_LEAKAGE_PATTERNS:
        if pattern.search(text):
            reasons.append(f"secret_leakage:{field_name}:{rule_name}")

    return reasons


def _run_security_gate(motif: DistilledMotif, pack_id: str) -> list[str]:
    strings_to_check: list[tuple[str, str]] = [
        ("pack_id", pack_id),
        ("description", motif.description),
    ]
    for idx, step in enumerate(motif.steps):
        strings_to_check.append((f"steps[{idx}].step_op", str(step.get("step_op", ""))))
        strings_to_check.extend(_collect_strings(step.get("args_template", {}), f"steps[{idx}].args_template"))
        strings_to_check.extend(_collect_strings(step.get("effect_row", ()), f"steps[{idx}].effect_row"))
    strings_to_check.extend(_collect_strings(motif.effect_row, "effect_row"))
    strings_to_check.extend(_collect_strings(motif.parameters, "parameters"))
    serialized = json.dumps(motif.to_dict(), sort_keys=True, ensure_ascii=True)
    strings_to_check.append(("serialized_motif", serialized))

    reasons: list[str] = []
    seen: set[str] = set()
    for field_name, text in strings_to_check:
        for reason in _scan_text_security(field_name, text):
            if reason not in seen:
                seen.add(reason)
                reasons.append(reason)
    return reasons


def _normalize_existing_descriptions(
    existing_descriptions: Mapping[str, str] | Sequence[tuple[str, str]] | Sequence[str] | None,
) -> list[tuple[str, str]]:
    if existing_descriptions is None:
        return []
    if isinstance(existing_descriptions, Mapping):
        return [(str(k), str(v)) for k, v in existing_descriptions.items()]
    entries: list[tuple[str, str]] = []
    for idx, item in enumerate(existing_descriptions):
        if isinstance(item, (tuple, list)) and len(item) == 2:
            entries.append((str(item[0]), str(item[1])))
        else:
            entries.append((f"existing_{idx}", str(item)))
    return entries


def _token_cosine_similarity(text_a: str, text_b: str) -> float:
    tokens_a = Counter(_TOKEN_RE.findall(text_a.lower()))
    tokens_b = Counter(_TOKEN_RE.findall(text_b.lower()))
    if not tokens_a or not tokens_b:
        return 0.0
    common = set(tokens_a) & set(tokens_b)
    dot = sum(tokens_a[t] * tokens_b[t] for t in common)
    norm_a = math.sqrt(sum(c * c for c in tokens_a.values()))
    norm_b = math.sqrt(sum(c * c for c in tokens_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _build_io_schema(motif: DistilledMotif) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    required: list[str] = []
    for param_name in sorted(motif.parameters):
        spec = motif.parameters[param_name]
        prop: dict[str, Any] = {
            "type": str(spec.get("type", "string")),
            "description": str(spec.get("description", f"Parameter {param_name}")),
        }
        if spec.get("default") is not None:
            prop["default"] = spec["default"]
        properties[param_name] = prop
        if spec.get("required", False):
            required.append(param_name)

    return {
        "input": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
        "output": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "motif_id": {"type": "string"},
                "pack_id": {"type": "string"},
                "receipt_sha256": {"type": "string"},
            },
            "required": ["status", "motif_id", "pack_id", "receipt_sha256"],
        },
    }


def compile_motif_to_manifest(
    motif: DistilledMotif,
    *,
    pack_id: str,
    existing_descriptions: Mapping[str, str] | Sequence[tuple[str, str]] | Sequence[str] | None = None,
    dedup_fn: Callable[[str, str], float] | None = None,
    similarity_threshold: float = 0.88,
) -> DistillCompileResult:
    """Validate, deduplicate, and compile a ``DistilledMotif`` to ``smartscript.v2.1`` IR."""
    security_reasons = _run_security_gate(motif, pack_id)
    if security_reasons:
        digest = _sha256_hex(
            {
                "action": "SECURITY_DISTILL_DENIED",
                "pack_id": pack_id,
                "motif_id": motif.motif_id,
                "security_reasons": security_reasons,
            }
        )
        return DistillCompileResult(
            action="SECURITY_DISTILL_DENIED",
            manifest=None,
            matched_pack=None,
            similarity=0.0,
            parameter_patch=None,
            security_reasons=security_reasons,
            sha256_digest=digest,
        )

    existing_entries = _normalize_existing_descriptions(existing_descriptions)
    scorer = dedup_fn if dedup_fn is not None else _token_cosine_similarity
    best_pack: str | None = None
    best_similarity = 0.0
    for candidate_pack, candidate_desc in existing_entries:
        score = float(scorer(motif.description, candidate_desc))
        if score > best_similarity:
            best_similarity = score
            best_pack = candidate_pack

    if best_pack is not None and best_similarity >= similarity_threshold:
        parameter_patch = {
            "matched_pack": best_pack,
            "motif_id": motif.motif_id,
            "parameters": dict(motif.parameters),
            "step_mapping": [
                {
                    "step_index": idx,
                    "step_op": step.get("step_op"),
                    "args_template": dict(step.get("args_template", {})),
                }
                for idx, step in enumerate(motif.steps)
            ],
            "effect_row": sorted(set(motif.effect_row)),
        }
        digest = _sha256_hex(
            {
                "action": "PARAMETERIZE_EXISTING",
                "pack_id": pack_id,
                "matched_pack": best_pack,
                "similarity": round(best_similarity, 6),
                "parameter_patch": parameter_patch,
            }
        )
        return DistillCompileResult(
            action="PARAMETERIZE_EXISTING",
            manifest=None,
            matched_pack=best_pack,
            similarity=round(best_similarity, 6),
            parameter_patch=parameter_patch,
            security_reasons=[],
            sha256_digest=digest,
        )

    step_nodes: list[dict[str, Any]] = []
    for step in motif.steps:
        step_op = str(step["step_op"])
        args_template = dict(step.get("args_template", {}))
        effect_row = sorted(set(step.get("effect_row", ())))
        if step_op.startswith("depot://"):
            step_nodes.append(
                {
                    "op": "compose",
                    "variant": "call",
                    "ref": step_op,
                    "args_template": args_template,
                    "effect_row": effect_row,
                }
            )
        else:
            step_nodes.append(
                {
                    "op": "invoke",
                    "kind": "local",
                    "target": step_op,
                    "args_template": args_template,
                    "effect_row": effect_row,
                }
            )
    maturity_meta = (
        dict(motif.maturity_meta)
        if motif.maturity_meta
        else DistilledMaturityMeta().to_dict()
    )
    unsigned_manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "id": pack_id,
        "description": motif.description,
        "motif_id": motif.motif_id,
        "expr": {
            "op": "pipe",
            "steps": [
                {"op": "fence", "variant": "airlock"},
                {"op": "pipe", "steps": step_nodes},
                {"op": "store", "store_op": "receipt", "target": "receipt"},
            ],
        },
        "effect_row": sorted(set(motif.effect_row)),
        "io_schema": _build_io_schema(motif),
        "maturity": maturity_meta,
        "maturity_meta": maturity_meta,
    }
    digest = _sha256_hex(unsigned_manifest)
    manifest = {**unsigned_manifest, "sha256_digest": digest}

    return DistillCompileResult(
        action="EMIT_NEW",
        manifest=manifest,
        matched_pack=None,
        similarity=round(best_similarity, 6),
        parameter_patch=None,
        security_reasons=[],
        sha256_digest=digest,
    )


__all__ = [
    "SCHEMA_VERSION",
    "DistillCompileResult",
    "DistilledMaturityMeta",
    "DistilledMotif",
    "TraceEventV1",
    "compile_motif_to_manifest",
    "mine_repeated_motifs",
]
