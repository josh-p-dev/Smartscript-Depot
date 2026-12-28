from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeVar

from smartscript_depot.agentic.safety import wrap_untrusted_nonce
from smartscript_depot.constitution.kernel import check_airlock
from smartscript_depot.core.verdicts import (
    AlignmentVerdict,
    ConstitutionalVerdictV1,
    SmartScriptRunReceipt,
    canonical_json_dumps,
    compute_hmac_signature,
    verify_hmac_signature,
)

_T = TypeVar("_T")
_VALID_MATURITY_STAGES: tuple[int, ...] = (0, 1, 2, 3)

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


class PrivacyMixin:
    """Cooperative mixin unifying secret/path redaction, airlock checks, and nonce fencing."""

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

    @staticmethod
    def check_airlock_text(text: str) -> None:
        """Fail closed if *text* contains disallowed secret prefixes or host paths."""
        check_airlock(text)

    @staticmethod
    def fence_text(text: str, label: str = "untrusted") -> tuple[str, str]:
        """Wrap untrusted text in randomized nonce XML fence tags."""
        return wrap_untrusted_nonce(text, label=label)


class AirgapSafeMixin(PrivacyMixin):
    """Cooperative mixin providing standalone secret and local-path redaction."""

    airgap_safe: bool = True

    def s0_extract(self, context: dict[str, Any]) -> dict[str, Any]:
        parent = getattr(super(), "s0_extract", None)
        result = parent(context) if callable(parent) else {"ok": True}
        if isinstance(result, dict):
            return self.redact_value(result)
        return result


class ReceiptingMixin:
    """Cooperative mixin providing canonical SHA-256 and HMAC-SHA256 receipt helpers."""

    @staticmethod
    def payload_sha256(payload: Any) -> str:
        """Return hex SHA-256 digest over canonical JSON serialization of *payload*."""
        raw = payload if isinstance(payload, bytes) else canonical_json_dumps(payload).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def sign_receipt_payload(payload: Any, key: str | bytes | None = None) -> str:
        """Sign *payload* with HMAC-SHA256 over canonical JSON."""
        return compute_hmac_signature(payload, key=key)

    @staticmethod
    def verify_receipt_payload(
        payload: Any,
        signature: str,
        key: str | bytes | None = None,
    ) -> bool:
        """Verify HMAC-SHA256 *signature* over canonical JSON of *payload*."""
        return verify_hmac_signature(payload, signature, key=key)

    def execute(
        self,
        context: dict[str, Any] | None = None,
        router: Any = None,
    ) -> Any:
        """Run ``super().execute(...)`` and ensure returned receipt is signed."""
        result = super().execute(context=context, router=router)  # type: ignore[misc]
        if isinstance(result, SmartScriptRunReceipt) and not result.hmac_signature:
            result.sign()
        return result


class RetryMixin:
    """Cooperative mixin providing idempotency-aware retry with cause-fingerprint dedup."""

    retry_max_attempts: int = 3
    retry_backoff_s: float = 0.05

    def run_with_retry(
        self,
        fn: Callable[[], _T],
        *,
        idempotent: bool = True,
        max_attempts: int | None = None,
        backoff_s: float | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> _T:
        """Execute *fn* with exponential backoff and duplicate-cause early stop.

        Non-idempotent operations (``idempotent=False``) execute at most once.
        """
        attempts = self.retry_max_attempts if max_attempts is None else max_attempts
        if attempts < 1:
            raise ValueError(f"max_attempts must be >= 1, got {attempts!r}")
        if not idempotent:
            return fn()

        base_backoff = self.retry_backoff_s if backoff_s is None else backoff_s
        sleeper = time.sleep if sleep_fn is None else sleep_fn
        last_fingerprint: tuple[str, str] | None = None

        for attempt in range(attempts):
            try:
                return fn()
            except Exception as exc:
                fingerprint = (type(exc).__name__, str(exc))
                if last_fingerprint is not None and fingerprint == last_fingerprint:
                    raise
                last_fingerprint = fingerprint
                if attempt + 1 >= attempts:
                    raise
                if base_backoff > 0:
                    sleeper(base_backoff * (2 ** attempt))

        raise RuntimeError("Retry loop exited unexpectedly")  # pragma: no cover


class BudgetMixin:
    """Cooperative mixin enforcing fail-closed USD budget guards and usage accounting."""

    max_budget_usd: float | None = None

    def before_run(self, context: dict[str, Any]) -> None:
        remaining = context.get("budget_remaining_usd")
        if remaining is not None and float(remaining) <= 0:
            raise ValueError("Budget exceeded")

        cost_usd = float(context.get("cost_usd", 0.0) or 0.0)
        if self.max_budget_usd is not None and cost_usd > float(self.max_budget_usd):
            raise ValueError("Budget exceeded")

        parent = getattr(super(), "before_run", None)
        if callable(parent):
            parent(context)

    def record_usage(
        self,
        context: dict[str, Any],
        *,
        cost_usd: float = 0.0,
        tokens: int = 0,
    ) -> dict[str, Any]:
        """Update cumulative cost/tokens on *context* and decrement remaining budget."""
        new_cost = float(context.get("cost_usd", 0.0) or 0.0) + float(cost_usd)
        new_tokens = int(context.get("tokens", 0) or 0) + int(tokens)
        context["cost_usd"] = new_cost
        context["tokens"] = new_tokens
        if "budget_remaining_usd" in context and context["budget_remaining_usd"] is not None:
            context["budget_remaining_usd"] = float(context["budget_remaining_usd"]) - float(cost_usd)
        return {
            "cost_usd": new_cost,
            "tokens": new_tokens,
            "budget_remaining_usd": context.get("budget_remaining_usd"),
        }


class StageRatchetMixin:
    """Cooperative mixin validating maturity stage, ISO-8601 expiry, and usage count."""

    maturity_meta: Any = None

    @staticmethod
    def _validate_stage(stage: Any) -> int:
        if isinstance(stage, bool) or not isinstance(stage, int) or stage not in _VALID_MATURITY_STAGES:
            raise ValueError(
                f"Invalid maturity stage {stage!r}; expected one of {_VALID_MATURITY_STAGES}"
            )
        return stage

    @staticmethod
    def _parse_iso_expiry(raw: str) -> datetime:
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)

    def _extract_maturity_dict(self) -> dict[str, Any] | None:
        meta = self.maturity_meta
        if meta is None:
            return None
        if isinstance(meta, dict):
            return dict(meta)
        to_dict = getattr(meta, "to_dict", None)
        if callable(to_dict):
            return dict(to_dict())
        return {
            "stage": getattr(meta, "stage", 0),
            "expiry": getattr(meta, "expiry", None),
            "fallback_ref": getattr(meta, "fallback_ref", None),
            "usage_count": getattr(meta, "usage_count", 0),
            "reason": getattr(meta, "reason", ""),
        }

    def before_run(self, context: dict[str, Any]) -> None:
        self._stage_usage_count = int(getattr(self, "_stage_usage_count", 0)) + 1
        context["usage_count"] = int(context.get("usage_count", 0) or 0) + 1

        meta = self._extract_maturity_dict()
        if meta is not None:
            stage = self._validate_stage(meta.get("stage", 0))
            context.setdefault("maturity_stage", stage)
            expiry = meta.get("expiry")
            if expiry:
                expiry_dt = self._parse_iso_expiry(str(expiry))
                if datetime.now(UTC) > expiry_dt:
                    fallback_ref = meta.get("fallback_ref")
                    if fallback_ref:
                        context["stage_expired"] = True
                        context["fallback_ref"] = fallback_ref
                    else:
                        raise ValueError(
                            f"Maturity stage {stage} expired at {expiry} with no fallback_ref"
                        )

        parent = getattr(super(), "before_run", None)
        if callable(parent):
            parent(context)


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
