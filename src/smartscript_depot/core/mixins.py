from __future__ import annotations

import hashlib
import re
from typing import Any

from smartscript_depot.core.verdicts import (
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    canonical_json_dumps,
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:AIza)[0-9A-Za-z_\-]{30,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password)\s*[=:]\s*['\"]?)([^\s'\",;]+)"), r"\1[REDACTED]"),
    (re.compile(r"[A-Za-z]:\\Users\\[^\\/\s\"']+"), r"<HOME>"),
    (re.compile(r"/(?:Users|home)/[^/\s\"']+"), r"<HOME>"),
)


class DoctrineGroundedMixin:
    """Cooperative mixin injecting doctrine references and provenance notes."""

    doctrine_refs: tuple[str, ...] = ()

    def before_run(self, context: dict[str, Any]) -> None:
        refs = list(context.get("doctrine_refs") or [])
        for ref in self.doctrine_refs:
            if ref not in refs:
                refs.append(ref)
        context["doctrine_refs"] = refs
        context.setdefault("provenance_notes", []).append(
            f"doctrine_grounded:{len(refs)}"
        )
        parent = getattr(super(), "before_run", None)
        if callable(parent):
            parent(context)


class AirgapSafeMixin:
    """Cooperative mixin providing standalone secret and local-path redaction."""

    airgap_safe: bool = True

    @staticmethod
    def redact_text(text: str) -> str:
        """Redact common secrets, bearer tokens, and user-home paths."""
        redacted = text
        for pattern, replacement in _SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted

    @classmethod
    def redact_value(cls, value: Any) -> Any:
        """Recursively redact strings inside dicts, lists, and tuples."""
        if isinstance(value, str):
            return cls.redact_text(value)
        if isinstance(value, dict):
            return {k: cls.redact_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [cls.redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(cls.redact_value(item) for item in value)
        return value

    def s0_extract(self, context: dict[str, Any]) -> dict[str, Any]:
        parent = getattr(super(), "s0_extract", None)
        result = parent(context) if callable(parent) else {"ok": True}
        if isinstance(result, dict):
            return self.redact_value(result)
        return result


class CuriousS2Mixin:
    """Cooperative mixin enabling curious S2 escalation for uncertain S1 outcomes."""

    curiosity_enabled: bool = True
    curiosity_threshold: float = 0.65

    def escalate_if_needed(
        self,
        s1_out: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return escalation decision based on S1 confidence/verdict."""
        if not self.curiosity_enabled:
            return {"escalate": False, "stage": "none", "reason": "curiosity_disabled"}

        verdict = str(s1_out.get("verdict", ""))
        confidence = s1_out.get("confidence")
        if verdict == AlignmentVerdict.ESCALATE_TO_CURIOUS_S2.value:
            return {"escalate": True, "stage": "curious_s2", "reason": "s1_requested_curious_s2"}
        if verdict == AlignmentVerdict.ESCALATE_TO_S2B.value:
            return {"escalate": True, "stage": "s2b", "reason": "s1_requested_s2b"}
        if isinstance(confidence, (int, float)) and confidence < self.curiosity_threshold:
            return {
                "escalate": True,
                "stage": "curious_s2",
                "reason": f"low_confidence:{confidence:.3f}",
            }
        return {"escalate": False, "stage": "none", "reason": "confident"}


class ConstitutionalMixin:
    """Cooperative mixin adding structured ConstitutionalVerdictV1 evaluation."""

    constitution_text: str = ""

    def check_constitutional_verdict(
        self,
        target: Any,
        *,
        constitution: str | None = None,
        flattening_modes: list[str] | None = None,
        evidence_refs: list[str] | None = None,
        provenance: str = "s0_deterministic",
    ) -> ConstitutionalVerdictV1:
        """Compute a deterministic ConstitutionalVerdictV1 over *target*."""
        active_constitution = constitution if constitution is not None else self.constitution_text
        constitution_sha = hashlib.sha256(active_constitution.encode("utf-8")).hexdigest()
        target_text = target if isinstance(target, str) else canonical_json_dumps(target)
        target_sha = hashlib.sha256(target_text.encode("utf-8")).hexdigest()
        modes = list(flattening_modes or [])

        if modes:
            return ConstitutionalVerdictV1(
                verdict=AlignmentVerdict.VIOLATION.value,
                g8_action="halt",
                constitution_sha256=constitution_sha,
                target_sha256=target_sha,
                provenance=provenance,
                evidence_refs=list(evidence_refs or []),
                flattening_modes_detected=modes,
                escalation_stage="s2b",
            )

        return ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.ALIGNED.value,
            g8_action="proceed",
            constitution_sha256=constitution_sha,
            target_sha256=target_sha,
            provenance=provenance,
            evidence_refs=list(evidence_refs or []),
            flattening_modes_detected=[],
            escalation_stage="none",
        )
