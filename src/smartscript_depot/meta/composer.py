"""Meta-SmartScript Composer (`depot://meta/smartscript-composer`).

Provides semantic deduplication, ephemeral-to-canonical lifecycle management,
ephemeral garbage collection, opaque S0 leaf typing enforcement (`GEN3-FM-07`),
and fail-closed promotion security guards (`GEN3-FM-10`).
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    ConstitutionKernel,
    NMinus1ViolationError,
    canonical_json_bytes,
    check_airlock,
    detect_prompt_injection,
    fence_untrusted_content,
)

DEDUP_SIMILARITY_THRESHOLD = 0.88
EPHEMERAL_TTL_DAYS = 7
CANONICAL_MIN_USAGE_COUNT = 3
CANONICAL_MIN_SUCCESS_RATE = 0.90
ALLOWED_EFFECT_ROWS: tuple[str, ...] = ("read_only", "fs_write", "net", "process")

_RAW_SAFETY_PATTERNS: tuple[tuple[str, str], ...] = (
    ("SMARTSCRIPT_ALLOW_ADHOC", "raw_pattern:SMARTSCRIPT_ALLOW_ADHOC"),
    ("guard_universal_safety", "raw_pattern:guard_universal_safety"),
    ("os.environ", "raw_pattern:os.environ"),
    ("eval(", "raw_pattern:eval("),
    ("exec(", "raw_pattern:exec("),
    ("__import__", "raw_pattern:__import__"),
    ("subprocess.Popen", "raw_pattern:subprocess.Popen"),
)
_DANGEROUS_CALL_NAMES: frozenset[str] = frozenset({"eval", "exec", "__import__"})
_TOKEN_RE = re.compile(r"[a-z0-9]+")


class SecurityPromotionDeniedError(PermissionError):
    """Raised when a compose or promotion security guard fails closed."""

    code = "SECURITY_PROMOTION_DENIED"

    def __init__(
        self,
        message: str = "SECURITY_PROMOTION_DENIED",
        *,
        reasons: Sequence[str] | None = None,
    ) -> None:
        self.code = "SECURITY_PROMOTION_DENIED"
        self.reasons: list[str] = list(reasons) if reasons is not None else []
        detail = f"{message}: {'; '.join(self.reasons)}" if self.reasons else message
        super().__init__(detail)


class OpaqueLeafValidationError(ValueError):
    """Raised when an `opaque_s0_leaf` step lacks explicit typing metadata."""

    code = "UNTYPED_OPAQUE_LEAF_REJECTED"

    def __init__(
        self,
        message: str = "opaque_s0_leaf requires explicit effect_row and io_schema",
    ) -> None:
        self.code = "UNTYPED_OPAQUE_LEAF_REJECTED"
        super().__init__(message)


def validate_opaque_s0_leaf(step: Mapping[str, Any]) -> None:
    """Enforce `GEN3-FM-07` explicit `effect_row` and `io_schema` on opaque S0 leaves."""
    if not isinstance(step, Mapping):
        raise OpaqueLeafValidationError("opaque_s0_leaf requires explicit effect_row and io_schema")
    effect_row = step.get("effect_row")
    io_schema = step.get("io_schema")
    if not isinstance(effect_row, str) or effect_row not in ALLOWED_EFFECT_ROWS:
        raise OpaqueLeafValidationError("opaque_s0_leaf requires explicit effect_row and io_schema")
    if not isinstance(io_schema, dict):
        raise OpaqueLeafValidationError("opaque_s0_leaf requires explicit effect_row and io_schema")
    if not isinstance(io_schema.get("input"), dict) or not isinstance(io_schema.get("output"), dict):
        raise OpaqueLeafValidationError("opaque_s0_leaf requires explicit effect_row and io_schema")


def static_ast_safety_scan(text: str) -> list[str]:
    """Scan raw text and parseable Python AST for unsafe execution or bypass patterns."""
    if not isinstance(text, str) or not text:
        return []
    reasons: list[str] = []
    seen: set[str] = set()

    def _add(reason: str) -> None:
        if reason not in seen:
            seen.add(reason)
            reasons.append(reason)

    for needle, label in _RAW_SAFETY_PATTERNS:
        if needle in text:
            _add(label)

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return reasons

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in _DANGEROUS_CALL_NAMES:
                _add(f"ast_call:{func.id}")
            elif isinstance(func, ast.Attribute) and func.attr in _DANGEROUS_CALL_NAMES:
                _add(f"ast_call:{func.attr}")
            elif (
                isinstance(func, ast.Attribute)
                and func.attr == "Popen"
                and isinstance(func.value, ast.Name)
                and func.value.id == "subprocess"
            ):
                _add("ast_call:subprocess.Popen")
        elif isinstance(node, ast.Attribute):
            if node.attr == "environ" and isinstance(node.value, ast.Name) and node.value.id == "os":
                _add("ast_attr:os.environ")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SMARTSCRIPT_ALLOW_ADHOC":
                    _add("ast_assign:SMARTSCRIPT_ALLOW_ADHOC")
                elif isinstance(target, ast.Subscript):
                    val = target.value
                    if (
                        isinstance(val, ast.Attribute)
                        and val.attr == "environ"
                        and isinstance(val.value, ast.Name)
                        and val.value.id == "os"
                    ):
                        _add("ast_env_mutation:os.environ")
    return reasons


def _char_trigrams(text: str) -> Counter[str]:
    padded = f"  {text}  "
    if len(padded) < 3:
        return Counter()
    return Counter(padded[idx : idx + 3] for idx in range(len(padded) - 2))


def default_semantic_similarity(intent_a: str, intent_b: str) -> float:
    """Deterministic stdlib similarity blending token Jaccard and char 3-gram cosine."""
    norm_a = " ".join(_TOKEN_RE.findall((intent_a or "").lower()))
    norm_b = " ".join(_TOKEN_RE.findall((intent_b or "").lower()))
    if not norm_a and not norm_b:
        return 1.0
    if not norm_a or not norm_b:
        return 0.0
    if norm_a == norm_b:
        return 1.0

    tokens_a = set(norm_a.split())
    tokens_b = set(norm_b.split())
    union = tokens_a | tokens_b
    jaccard = len(tokens_a & tokens_b) / len(union) if union else 0.0

    tri_a = _char_trigrams(norm_a)
    tri_b = _char_trigrams(norm_b)
    dot = sum(tri_a[g] * tri_b[g] for g in tri_a.keys() & tri_b.keys())
    mag_a = math.sqrt(sum(v * v for v in tri_a.values()))
    mag_b = math.sqrt(sum(v * v for v in tri_b.values()))
    cosine = dot / (mag_a * mag_b) if mag_a > 0.0 and mag_b > 0.0 else 0.0
    return 0.5 * jaccard + 0.5 * cosine


def _coerce_utc(dt: datetime | None) -> datetime:
    current = datetime.now(UTC) if dt is None else dt
    return (current if current.tzinfo is not None else current.replace(tzinfo=UTC)).astimezone(UTC)


def _parse_iso_utc(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return (parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)).astimezone(UTC)


@dataclass
class SmartScriptRecord:
    """Persisted lifecycle record for a composed SmartScript."""

    script_id: str
    intent: str
    tier: str
    usage_count: int
    success_count: int
    created_utc: str
    expiry_utc: str | None
    manifest: dict[str, Any] = field(default_factory=dict)
    parameters: dict[str, Any] = field(default_factory=dict)
    sha256: str = ""

    @property
    def success_rate(self) -> float:
        if self.usage_count <= 0:
            return 0.0
        return self.success_count / self.usage_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "script_id": self.script_id,
            "intent": self.intent,
            "tier": self.tier,
            "usage_count": self.usage_count,
            "success_count": self.success_count,
            "created_utc": self.created_utc,
            "expiry_utc": self.expiry_utc,
            "manifest": dict(self.manifest),
            "parameters": dict(self.parameters),
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SmartScriptRecord:
        return cls(
            script_id=str(data["script_id"]),
            intent=str(data["intent"]),
            tier=str(data["tier"]),
            usage_count=int(data.get("usage_count", 0)),
            success_count=int(data.get("success_count", 0)),
            created_utc=str(data["created_utc"]),
            expiry_utc=None if data.get("expiry_utc") is None else str(data["expiry_utc"]),
            manifest=dict(data.get("manifest") or {}),
            parameters=dict(data.get("parameters") or {}),
            sha256=str(data.get("sha256", "")),
        )


class SmartScriptComposer:
    """Primitives-first SmartScript composer with dedup, promotion guards, and ephemeral GC."""

    def __init__(
        self,
        store_dir: Path | str | None = None,
        *,
        similarity_fn: Callable[[str, str], float] | None = None,
        constitution_kernel: ConstitutionKernel | None = None,
        dedup_threshold: float = DEDUP_SIMILARITY_THRESHOLD,
    ) -> None:
        self.store_dir = Path(store_dir) if store_dir is not None else None
        self.similarity_fn = similarity_fn or default_semantic_similarity
        self.constitution_kernel = constitution_kernel
        self.dedup_threshold = float(dedup_threshold)
        self._records: dict[str, SmartScriptRecord] = {}
        if self.store_dir is not None:
            self._load_store()

    def _registry_path(self) -> Path:
        assert self.store_dir is not None
        return self.store_dir / "composer_registry.json"

    def _load_store(self) -> None:
        path = self._registry_path()
        if not path.exists():
            return
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            for script_id, item in raw.items():
                if isinstance(item, Mapping):
                    rec = SmartScriptRecord.from_dict(item)
                    self._records[str(script_id)] = rec

    def _save_store(self) -> None:
        if self.store_dir is None:
            return
        self.store_dir.mkdir(parents=True, exist_ok=True)
        path = self._registry_path()
        payload = {sid: rec.to_dict() for sid, rec in sorted(self._records.items())}
        fd, tmp_name = tempfile.mkstemp(prefix=".composer-", suffix=".tmp", dir=str(self.store_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def guard_security(
        self,
        *,
        payload_text: str,
        source_text: str = "",
        auditor_sha: str | None = None,
        candidate_sha: str | None = None,
    ) -> dict[str, Any]:
        """Fail closed on prompt injection, airlock leaks, AST hazards, or N-1 violations."""
        fenced = fence_untrusted_content(source_text, label="untrusted_source")
        reasons: list[str] = []

        for rule in detect_prompt_injection(source_text):
            reasons.append(f"source_prompt_injection:{rule}")
        for rule in detect_prompt_injection(payload_text):
            reasons.append(f"payload_prompt_injection:{rule}")

        for label, text in (("source", source_text), ("payload", payload_text)):
            try:
                check_airlock(text)
            except AirlockViolationError as exc:
                reasons.append(f"{label}_airlock:{exc.message}")

        for violation in static_ast_safety_scan(source_text):
            reasons.append(f"source_ast_safety:{violation}")
        for violation in static_ast_safety_scan(payload_text):
            reasons.append(f"payload_ast_safety:{violation}")

        if self.constitution_kernel is not None and (auditor_sha or candidate_sha):
            try:
                self.constitution_kernel.assert_n_minus_1_auditor(auditor_sha or "", candidate_sha or "")
            except NMinus1ViolationError as exc:
                reasons.append(f"n_minus_1:{exc.message}")

        if reasons:
            raise SecurityPromotionDeniedError("SECURITY_PROMOTION_DENIED", reasons=reasons)
        return {"ok": True, "fenced_source": fenced}

    def validate_chain_step(
        self,
        step: Mapping[str, Any],
        *,
        source_text: str = "",
    ) -> dict[str, Any]:
        """Validate a chain step against security guards and opaque S0 leaf typing."""
        payload_text = json.dumps(dict(step), sort_keys=True, default=str)
        security = self.guard_security(payload_text=payload_text, source_text=source_text)
        if step.get("kind") == "opaque_s0_leaf":
            validate_opaque_s0_leaf(step)
        return {"ok": True, "fenced_source": security["fenced_source"]}

    def compose(
        self,
        intent: str,
        *,
        primitives: Sequence[str] | None = None,
        steps: Sequence[Mapping[str, Any]] | None = None,
        source_text: str = "",
        parameters: Mapping[str, Any] | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Deduplicate against existing SmartScripts or synthesize a new ephemeral v2 manifest."""
        step_list = [dict(s) for s in steps] if steps is not None else []
        param_dict = dict(parameters) if parameters is not None else {}
        prim_list = [str(p) for p in primitives] if primitives is not None else []

        serialized_payload = "\n".join(
            [
                str(intent),
                json.dumps(step_list, sort_keys=True),
                json.dumps(param_dict, sort_keys=True),
            ]
        )
        self.guard_security(payload_text=serialized_payload, source_text=source_text)

        for step in step_list:
            if step.get("kind") == "opaque_s0_leaf":
                validate_opaque_s0_leaf(step)

        best_record: SmartScriptRecord | None = None
        best_score = -1.0
        for existing in self._records.values():
            score = float(self.similarity_fn(intent, existing.intent))
            if score > best_score:
                best_score = score
                best_record = existing

        if best_record is not None and best_score >= self.dedup_threshold:
            best_record.parameters.update(param_dict)
            best_record.usage_count += 1
            best_record.success_count += 1
            if isinstance(best_record.manifest.get("maturity"), dict):
                best_record.manifest["maturity"]["usage_count"] = best_record.usage_count
            self._save_store()
            return {
                "action": "parameterized_existing",
                "deduplicated": True,
                "similarity": best_score,
                "record": best_record.to_dict(),
            }

        now = _coerce_utc(now_utc)
        created_iso = now.isoformat()
        expiry_iso = (now + timedelta(days=EPHEMERAL_TTL_DAYS)).isoformat()
        expr = " | ".join(prim_list) if prim_list else "noop"
        manifest: dict[str, Any] = {
            "schema_version": "smartscript.v2",
            "intent": intent,
            "maturity": {
                "stage": 0,
                "provenance": "s2_composed_live",
                "usage_count": 1,
                "expiry": expiry_iso,
            },
            "expr": expr,
            "steps": step_list,
        }
        digest = hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()
        script_id = f"ss-{digest[:12]}"
        rec = SmartScriptRecord(
            script_id=script_id,
            intent=intent,
            tier="ephemeral",
            usage_count=1,
            success_count=1,
            created_utc=created_iso,
            expiry_utc=expiry_iso,
            manifest=manifest,
            parameters=param_dict,
            sha256=digest,
        )
        self._records[script_id] = rec
        self._save_store()
        return {
            "action": "synthesized_ephemeral",
            "deduplicated": False,
            "record": rec.to_dict(),
            "manifest": manifest,
        }

    def record_usage(self, script_id: str, *, succeeded: bool = True) -> SmartScriptRecord:
        """Increment usage and optional success counters for a tracked SmartScript."""
        if script_id not in self._records:
            raise KeyError(f"unknown script_id: {script_id}")
        rec = self._records[script_id]
        rec.usage_count += 1
        if succeeded:
            rec.success_count += 1
        if isinstance(rec.manifest.get("maturity"), dict):
            rec.manifest["maturity"]["usage_count"] = rec.usage_count
        self._save_store()
        return rec

    def promote_to_canonical(
        self,
        script_id: str,
        *,
        source_text: str = "",
        auditor_sha: str | None = None,
        candidate_sha: str | None = None,
    ) -> dict[str, Any]:
        """Promote a qualifying ephemeral SmartScript to canonical tier after security checks."""
        if script_id not in self._records:
            raise KeyError(f"unknown script_id: {script_id}")
        rec = self._records[script_id]
        payload_text = "\n".join(
            [
                rec.intent,
                json.dumps(rec.manifest, sort_keys=True),
                json.dumps(rec.parameters, sort_keys=True),
            ]
        )
        self.guard_security(
            payload_text=payload_text,
            source_text=source_text,
            auditor_sha=auditor_sha,
            candidate_sha=candidate_sha,
        )
        if rec.usage_count < CANONICAL_MIN_USAGE_COUNT:
            raise ValueError(
                f"usage_count {rec.usage_count} below minimum {CANONICAL_MIN_USAGE_COUNT}"
            )
        if rec.success_rate < CANONICAL_MIN_SUCCESS_RATE:
            raise ValueError(
                f"success_rate {rec.success_rate:.4f} below minimum {CANONICAL_MIN_SUCCESS_RATE:.2f}"
            )
        rec.tier = "canonical"
        rec.expiry_utc = None
        if isinstance(rec.manifest.get("maturity"), dict):
            rec.manifest["maturity"]["stage"] = 1
            rec.manifest["maturity"]["expiry"] = None
        self._save_store()
        return {"promoted": True, "record": rec.to_dict()}

    def gc_ephemeral(self, *, now_utc: datetime | None = None) -> list[str]:
        """Delete expired ephemeral SmartScripts below canonical usage threshold."""
        now = _coerce_utc(now_utc)
        deleted: list[str] = []
        for script_id in list(self._records.keys()):
            rec = self._records[script_id]
            if rec.tier != "ephemeral":
                continue
            if rec.usage_count >= CANONICAL_MIN_USAGE_COUNT:
                continue
            if rec.expiry_utc is None:
                continue
            if _parse_iso_utc(rec.expiry_utc) <= now:
                del self._records[script_id]
                deleted.append(script_id)
        if deleted:
            self._save_store()
        return deleted
