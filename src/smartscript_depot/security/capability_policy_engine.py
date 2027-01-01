"""Zero-trust default-deny capability policy engine for SmartScript packs.

Pure Python 3.11+ stdlib implementation providing deterministic, fail-closed
policy evaluation (`DENY > AUDIT > ALLOW`) over static AST sandbox findings,
effect-checker results, and raw capability identifiers.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from smartscript_depot.security.trust_decay_quarantine import (
    QuarantineVerdict,
    TrustSignalRecord,
    evaluate_trust_decay_quarantine,
)

__all__ = [
    "AuditEntry",
    "CapabilityFinding",
    "CapabilityPolicy",
    "CapabilityPolicyEngine",
    "CapabilityPolicyRule",
    "CapabilityPolicyVerdict",
    "FindingDecision",
    "PolicyAction",
    "evaluate_capability_policy",
]


class PolicyAction(str, Enum):
    """Policy verdict action with deterministic precedence: DENY > AUDIT > ALLOW."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    AUDIT = "AUDIT"


_ACTION_PRECEDENCE: dict[PolicyAction, int] = {
    PolicyAction.ALLOW: 0,
    PolicyAction.AUDIT: 1,
    PolicyAction.DENY: 2,
}


def _coerce_action(value: PolicyAction | str) -> PolicyAction:
    if isinstance(value, PolicyAction):
        return value
    if isinstance(value, str):
        norm = value.strip().upper()
        try:
            return PolicyAction(norm)
        except ValueError as exc:
            raise ValueError(f"Invalid PolicyAction: {value!r}") from exc
    raise TypeError(f"Expected PolicyAction or str, got {type(value).__name__}")


def _coerce_pattern_tuple(raw: Iterable[str] | str | None, *, default: tuple[str, ...]) -> tuple[str, ...]:
    if raw is None:
        return default
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else default
    items = tuple(item.strip() for item in raw if isinstance(item, str) and item.strip())
    return items if items else default


def _matches_any(value: str, patterns: tuple[str, ...], *, case_insensitive: bool = False) -> bool:
    candidate = value.strip().lower() if case_insensitive else value.strip()
    for pattern in patterns:
        pat = pattern.strip().lower() if case_insensitive else pattern.strip()
        if pat == "*":
            return True
        if fnmatch.fnmatchcase(candidate, pat):
            return True
    return False


@dataclass(frozen=True)
class CapabilityPolicyRule:
    """Single declarative capability policy rule with wildcard/scope matching."""

    rule_id: str
    action: PolicyAction
    capabilities: tuple[str, ...]
    pack_patterns: tuple[str, ...] = ("*",)
    org_scopes: tuple[str, ...] = ("*",)
    risk_levels: tuple[str, ...] = ("*",)
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "action", _coerce_action(self.action))
        object.__setattr__(
            self,
            "capabilities",
            _coerce_pattern_tuple(self.capabilities, default=()),
        )
        object.__setattr__(
            self,
            "pack_patterns",
            _coerce_pattern_tuple(self.pack_patterns, default=("*",)),
        )
        object.__setattr__(
            self,
            "org_scopes",
            _coerce_pattern_tuple(self.org_scopes, default=("*",)),
        )
        object.__setattr__(
            self,
            "risk_levels",
            _coerce_pattern_tuple(self.risk_levels, default=("*",)),
        )

    def matches(
        self,
        *,
        capability: str,
        pack_id: str,
        org_scope: str,
        risk_level: str,
    ) -> bool:
        """Return True iff this rule matches the capability and all scope dimensions."""
        if not capability or not self.capabilities:
            return False
        return (
            _matches_any(capability, self.capabilities, case_insensitive=True)
            and _matches_any(pack_id, self.pack_patterns, case_insensitive=False)
            and _matches_any(org_scope, self.org_scopes, case_insensitive=True)
            and _matches_any(risk_level, self.risk_levels, case_insensitive=True)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "action": self.action.value,
            "capabilities": list(self.capabilities),
            "pack_patterns": list(self.pack_patterns),
            "org_scopes": list(self.org_scopes),
            "risk_levels": list(self.risk_levels),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapabilityPolicyRule:
        return cls(
            rule_id=str(data["rule_id"]),
            action=_coerce_action(data["action"]),
            capabilities=_coerce_pattern_tuple(data.get("capabilities"), default=()),
            pack_patterns=_coerce_pattern_tuple(data.get("pack_patterns"), default=("*",)),
            org_scopes=_coerce_pattern_tuple(data.get("org_scopes"), default=("*",)),
            risk_levels=_coerce_pattern_tuple(data.get("risk_levels"), default=("*",)),
            reason=str(data.get("reason", "")),
        )


@dataclass(frozen=True)
class CapabilityPolicy:
    """Zero-trust capability policy with fail-closed default-deny semantics."""

    policy_id: str
    rules: tuple[CapabilityPolicyRule, ...] = ()
    default_action: PolicyAction = PolicyAction.DENY

    def __post_init__(self) -> None:
        object.__setattr__(self, "rules", tuple(self.rules))
        object.__setattr__(self, "default_action", _coerce_action(self.default_action))

    @property
    def digest(self) -> str:
        """Deterministic SHA-256 hex digest over canonical JSON representation."""
        canonical = json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "default_action": self.default_action.value,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapabilityPolicy:
        raw_rules = data.get("rules", ())
        rules = tuple(
            rule if isinstance(rule, CapabilityPolicyRule) else CapabilityPolicyRule.from_dict(rule)
            for rule in raw_rules
        )
        default_raw = data.get("default_action", PolicyAction.DENY.value)
        return cls(
            policy_id=str(data["policy_id"]),
            rules=rules,
            default_action=_coerce_action(default_raw),
        )


@dataclass(frozen=True)
class CapabilityFinding:
    """Normalized capability finding extracted from AST analysis, effect checks, or raw input."""

    capability: str
    source: str = ""
    symbol: str = ""
    node_path: str = ""
    lineno: int = 0
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "source": self.source,
            "symbol": self.symbol,
            "node_path": self.node_path,
            "lineno": self.lineno,
            "message": self.message,
        }


@dataclass(frozen=True)
class FindingDecision:
    """Policy decision for a single capability finding."""

    capability: str
    action: PolicyAction
    matched_rule_ids: tuple[str, ...]
    reason: str
    finding: CapabilityFinding

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "action": self.action.value,
            "matched_rule_ids": list(self.matched_rule_ids),
            "reason": self.reason,
            "finding": self.finding.to_dict(),
        }


@dataclass(frozen=True)
class AuditEntry:
    """Structured audit record emitted when an AUDIT rule matches a capability."""

    capability: str
    rule_ids: tuple[str, ...]
    pack_id: str
    org_scope: str
    risk_level: str
    reason: str
    node_path: str = ""
    symbol: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "rule_ids": list(self.rule_ids),
            "pack_id": self.pack_id,
            "org_scope": self.org_scope,
            "risk_level": self.risk_level,
            "reason": self.reason,
            "node_path": self.node_path,
            "symbol": self.symbol,
        }


@dataclass(frozen=True)
class CapabilityPolicyVerdict:
    """Aggregate verdict returned by CapabilityPolicyEngine.evaluate()."""

    verdict: PolicyAction
    allowed: bool
    decisions: tuple[FindingDecision, ...]
    audit_trail: tuple[AuditEntry, ...]
    denied_reasons: tuple[str, ...]
    policy_digest: str
    pack_id: str
    quarantine_verdict: QuarantineVerdict | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "decisions": [d.to_dict() for d in self.decisions],
            "audit_trail": [a.to_dict() for a in self.audit_trail],
            "denied_reasons": list(self.denied_reasons),
            "policy_digest": self.policy_digest,
            "pack_id": self.pack_id,
        }
        if self.quarantine_verdict is not None:
            payload["quarantine_verdict"] = self.quarantine_verdict.to_dict()
        return payload


def _extract_findings(target: Any) -> list[CapabilityFinding]:
    """Normalize SandboxCapabilityResult, EffectCheckResult, or raw capability inputs."""
    if target is None:
        return []
    if isinstance(target, CapabilityFinding):
        return [target]
    if isinstance(target, str):
        cap = target.strip()
        return [CapabilityFinding(capability=cap, source="raw")] if cap else []

    # SandboxCapabilityResult duck-typing (avoids circular imports)
    if hasattr(target, "detected_capabilities") and hasattr(target, "violations"):
        findings: list[CapabilityFinding] = []
        seen_caps: set[str] = set()
        for v in target.violations:
            cap = str(getattr(v, "capability", "")).strip()
            if cap:
                seen_caps.add(cap)
                findings.append(
                    CapabilityFinding(
                        capability=cap,
                        source="sandbox_violation",
                        symbol=str(getattr(v, "symbol", "")),
                        node_path=str(getattr(v, "node_path", "")),
                        lineno=int(getattr(v, "lineno", 0)),
                        message=str(getattr(v, "message", "")),
                    )
                )
        for cap_raw in target.detected_capabilities:
            cap = str(cap_raw).strip()
            if cap and cap not in seen_caps:
                seen_caps.add(cap)
                findings.append(
                    CapabilityFinding(
                        capability=cap,
                        source="sandbox_detected",
                    )
                )
        return findings

    # EffectCheckResult duck-typing (avoids circular imports)
    if hasattr(target, "inferred_effects") and hasattr(target, "violations"):
        findings = []
        seen_caps = set()
        for eff_raw in target.inferred_effects:
            eff = str(eff_raw).strip()
            if eff and eff not in seen_caps:
                seen_caps.add(eff)
                findings.append(
                    CapabilityFinding(
                        capability=eff,
                        source="effect_inferred",
                        node_path="manifest",
                    )
                )
        for v in target.violations:
            for esc_raw in getattr(v, "escalated_effects", ()):
                esc = str(esc_raw).strip()
                if esc and esc not in seen_caps:
                    seen_caps.add(esc)
                    findings.append(
                        CapabilityFinding(
                            capability=esc,
                            source="effect_violation",
                            node_path=str(getattr(v, "node_path", "")),
                            message=str(getattr(v, "message", "")),
                        )
                    )
        return findings

    if isinstance(target, Iterable):
        findings = []
        for item in target:
            findings.extend(_extract_findings(item))
        return findings

    raise TypeError(f"Unsupported capability policy evaluation target: {type(target).__name__}")


def _highest_precedence(actions: Iterable[PolicyAction]) -> PolicyAction:
    best = PolicyAction.ALLOW
    for action in actions:
        if _ACTION_PRECEDENCE[action] > _ACTION_PRECEDENCE[best]:
            best = action
    return best


class CapabilityPolicyEngine:
    """Deterministic zero-trust capability policy evaluator."""

    def __init__(self, policy: CapabilityPolicy) -> None:
        self._policy = policy

    @property
    def policy(self) -> CapabilityPolicy:
        return self._policy

    def evaluate(
        self,
        target: Any,
        *,
        pack_id: str = "",
        org_scope: str = "*",
        risk_level: str = "*",
        trust_signal: TrustSignalRecord | None = None,
        trust_quarantine_verdict: QuarantineVerdict | None = None,
        trust_now: datetime | str | None = None,
        trust_half_life_days: float = 30.0,
        trust_quarantine_threshold: float = 0.5,
    ) -> CapabilityPolicyVerdict:
        """Evaluate capability findings against the policy with DENY > AUDIT > ALLOW precedence."""
        quarantine_verdict = _resolve_quarantine_verdict(
            pack_id=pack_id,
            org_scope=org_scope,
            trust_signal=trust_signal,
            trust_quarantine_verdict=trust_quarantine_verdict,
            trust_now=trust_now,
            trust_half_life_days=trust_half_life_days,
            trust_quarantine_threshold=trust_quarantine_threshold,
        )

        findings = _extract_findings(target)
        decisions: list[FindingDecision] = []
        audit_trail: list[AuditEntry] = []
        denied_reasons: list[str] = []

        for finding in findings:
            cap = finding.capability.strip()
            if not cap:
                # Fail closed on empty/malformed capability
                reason = "Empty or malformed capability denied by fail-closed default"
                decisions.append(
                    FindingDecision(
                        capability=cap,
                        action=PolicyAction.DENY,
                        matched_rule_ids=(),
                        reason=reason,
                        finding=finding,
                    )
                )
                denied_reasons.append(reason)
                continue

            matched = [
                rule
                for rule in self._policy.rules
                if rule.matches(
                    capability=cap,
                    pack_id=pack_id,
                    org_scope=org_scope,
                    risk_level=risk_level,
                )
            ]

            if not matched:
                action = self._policy.default_action
                reason = (
                    f"Capability '{cap}' matched no policy rule; "
                    f"default action '{action.value}' applied"
                )
                matched_ids: tuple[str, ...] = ()
            else:
                action = _highest_precedence(rule.action for rule in matched)
                winning_rules = [rule for rule in matched if rule.action == action]
                matched_ids = tuple(rule.rule_id for rule in winning_rules)
                reasons = [rule.reason for rule in winning_rules if rule.reason]
                if reasons:
                    reason = "; ".join(reasons)
                else:
                    reason = (
                        f"Capability '{cap}' evaluated to '{action.value}' "
                        f"via rule(s) {', '.join(matched_ids)}"
                    )

            decisions.append(
                FindingDecision(
                    capability=cap,
                    action=action,
                    matched_rule_ids=matched_ids,
                    reason=reason,
                    finding=finding,
                )
            )

            if action == PolicyAction.AUDIT:
                audit_trail.append(
                    AuditEntry(
                        capability=cap,
                        rule_ids=matched_ids,
                        pack_id=pack_id,
                        org_scope=org_scope,
                        risk_level=risk_level,
                        reason=reason,
                        node_path=finding.node_path,
                        symbol=finding.symbol,
                    )
                )
            elif action == PolicyAction.DENY:
                denied_reasons.append(reason)

        overall_verdict = (
            _highest_precedence(d.action for d in decisions)
            if decisions
            else PolicyAction.ALLOW
        )
        if quarantine_verdict is not None and quarantine_verdict.quarantined:
            overall_verdict = PolicyAction.DENY
            denied_reasons.append(quarantine_verdict.reason)
        allowed = overall_verdict != PolicyAction.DENY

        return CapabilityPolicyVerdict(
            verdict=overall_verdict,
            allowed=allowed,
            decisions=tuple(decisions),
            audit_trail=tuple(audit_trail),
            denied_reasons=tuple(denied_reasons),
            policy_digest=self._policy.digest,
            pack_id=pack_id,
            quarantine_verdict=quarantine_verdict,
        )


def _resolve_quarantine_verdict(
    *,
    pack_id: str,
    org_scope: str,
    trust_signal: TrustSignalRecord | None,
    trust_quarantine_verdict: QuarantineVerdict | None,
    trust_now: datetime | str | None,
    trust_half_life_days: float,
    trust_quarantine_threshold: float,
) -> QuarantineVerdict | None:
    verdict = trust_quarantine_verdict
    if trust_signal is not None:
        try:
            verdict = evaluate_trust_decay_quarantine(
                trust_signal,
                now=trust_now,
                half_life_days=trust_half_life_days,
                quarantine_threshold=trust_quarantine_threshold,
            )
        except Exception as exc:  # noqa: BLE001
            return QuarantineVerdict(
                pack_id=pack_id,
                org_id=org_scope,
                quarantined=True,
                status="quarantined",
                decayed_score=0.0,
                threshold=float(trust_quarantine_threshold),
                reason=f"Trust decay evaluation failed closed: {exc}",
            )

    if verdict is None:
        return None

    if pack_id and verdict.pack_id and verdict.pack_id != pack_id:
        return QuarantineVerdict(
            pack_id=pack_id,
            org_id=org_scope,
            quarantined=True,
            status="quarantined",
            decayed_score=0.0,
            threshold=verdict.threshold,
            reason=(
                f"Quarantine verdict pack mismatch: expected '{pack_id}', "
                f"got '{verdict.pack_id}'"
            ),
        )

    if (
        org_scope != "*"
        and verdict.org_id
        and verdict.org_id.lower() != org_scope.strip().lower()
    ):
        return QuarantineVerdict(
            pack_id=pack_id or verdict.pack_id,
            org_id=org_scope,
            quarantined=True,
            status="quarantined",
            decayed_score=0.0,
            threshold=verdict.threshold,
            reason=(
                f"Quarantine verdict org mismatch: expected '{org_scope}', "
                f"got '{verdict.org_id}'"
            ),
        )

    return verdict


def evaluate_capability_policy(
    target: Any,
    policy: CapabilityPolicy,
    *,
    pack_id: str = "",
    org_scope: str = "*",
    risk_level: str = "*",
    trust_signal: TrustSignalRecord | None = None,
    trust_quarantine_verdict: QuarantineVerdict | None = None,
    trust_now: datetime | str | None = None,
    trust_half_life_days: float = 30.0,
    trust_quarantine_threshold: float = 0.5,
) -> CapabilityPolicyVerdict:
    """Convenience wrapper to evaluate *target* against *policy*."""
    return CapabilityPolicyEngine(policy).evaluate(
        target,
        pack_id=pack_id,
        org_scope=org_scope,
        risk_level=risk_level,
        trust_signal=trust_signal,
        trust_quarantine_verdict=trust_quarantine_verdict,
        trust_now=trust_now,
        trust_half_life_days=trust_half_life_days,
        trust_quarantine_threshold=trust_quarantine_threshold,
    )
