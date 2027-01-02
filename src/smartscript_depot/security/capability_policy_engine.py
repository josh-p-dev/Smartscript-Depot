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
from pathlib import Path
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
    "PolicyLoadError",
    "evaluate_capability_policy",
    "evaluate_manifest_permissions",
    "extract_manifest_permission_findings",
    "load_capability_policy",
    "load_capability_policy_from_dict",
]


class PolicyLoadError(ValueError):
    """Raised when a capability policy file or payload is missing or invalid."""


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


def _validate_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyLoadError(f"Policy field '{field_name}' must be a non-empty string.")
    return value.strip()


def _validate_pattern_list(
    raw: Any,
    *,
    field_name: str,
    required: bool,
    default: tuple[str, ...],
) -> tuple[str, ...]:
    if raw is None:
        if required:
            raise PolicyLoadError(f"Policy field '{field_name}' is required and cannot be empty.")
        return default
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            raise PolicyLoadError(f"Policy field '{field_name}' cannot be blank.")
        return (cleaned,)
    if not isinstance(raw, (list, tuple)):
        raise PolicyLoadError(
            f"Policy field '{field_name}' must be a string or list of strings."
        )
    cleaned_items: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise PolicyLoadError(
                f"Policy field '{field_name}' must contain only non-empty strings."
            )
        cleaned_items.append(item.strip())
    if not cleaned_items:
        if required:
            raise PolicyLoadError(f"Policy field '{field_name}' must contain at least one entry.")
        return default
    return tuple(cleaned_items)


def load_capability_policy_from_dict(data: Mapping[str, Any]) -> CapabilityPolicy:
    """Parse and strictly validate a JSON-compatible policy mapping (fail-closed)."""
    if not isinstance(data, Mapping):
        raise PolicyLoadError("Policy payload must be a JSON object.")

    policy_id = _validate_non_empty_str(data.get("policy_id"), field_name="policy_id")

    default_raw = data.get("default_action", PolicyAction.DENY.value)
    try:
        default_action = _coerce_action(default_raw)
    except (TypeError, ValueError) as exc:
        raise PolicyLoadError(f"Invalid policy default_action: {exc}") from exc

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, (list, tuple)):
        raise PolicyLoadError("Policy field 'rules' must be a list of rule objects.")

    rules: list[CapabilityPolicyRule] = []
    for idx, raw_rule in enumerate(raw_rules):
        if not isinstance(raw_rule, Mapping):
            raise PolicyLoadError(f"Policy rule at index {idx} must be a JSON object.")
        rule_id = _validate_non_empty_str(
            raw_rule.get("rule_id"),
            field_name=f"rules[{idx}].rule_id",
        )
        try:
            action = _coerce_action(raw_rule.get("action"))
        except (TypeError, ValueError) as exc:
            raise PolicyLoadError(
                f"Invalid action in policy rule '{rule_id}': {exc}"
            ) from exc

        capabilities = _validate_pattern_list(
            raw_rule.get("capabilities"),
            field_name=f"rules[{idx}].capabilities",
            required=True,
            default=(),
        )
        pack_patterns = _validate_pattern_list(
            raw_rule.get("pack_patterns"),
            field_name=f"rules[{idx}].pack_patterns",
            required=False,
            default=("*",),
        )
        org_scopes = _validate_pattern_list(
            raw_rule.get("org_scopes"),
            field_name=f"rules[{idx}].org_scopes",
            required=False,
            default=("*",),
        )
        risk_levels = _validate_pattern_list(
            raw_rule.get("risk_levels"),
            field_name=f"rules[{idx}].risk_levels",
            required=False,
            default=("*",),
        )
        reason_raw = raw_rule.get("reason", "")
        if not isinstance(reason_raw, str):
            raise PolicyLoadError(f"Policy field 'rules[{idx}].reason' must be a string.")

        rules.append(
            CapabilityPolicyRule(
                rule_id=rule_id,
                action=action,
                capabilities=capabilities,
                pack_patterns=pack_patterns,
                org_scopes=org_scopes,
                risk_levels=risk_levels,
                reason=reason_raw,
            )
        )

    return CapabilityPolicy(
        policy_id=policy_id,
        rules=tuple(rules),
        default_action=default_action,
    )


def load_capability_policy(path: str | Path) -> CapabilityPolicy:
    """Load and validate a JSON capability policy file from disk (fail-closed)."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyLoadError(f"Policy file not found: {policy_path}")
    try:
        raw_text = policy_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyLoadError(f"Failed to read policy file {policy_path}: {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PolicyLoadError(f"Malformed JSON in policy file {policy_path}: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise PolicyLoadError(f"Policy file {policy_path} must contain a JSON object.")
    return load_capability_policy_from_dict(parsed)


_PERMISSION_CATEGORY_PREFIXES: dict[str, str] = {
    "fs": "fs",
    "filesystem": "fs",
    "net": "net",
    "network": "net",
    "subprocess": "process",
    "process": "process",
    "shell": "process",
    "exec": "process",
    "secret": "secret",
    "secrets": "secret",
}

_STEP_KIND_CAPABILITIES: dict[str, str] = {
    "http": "net",
    "net": "net",
    "jev_s1": "net",
    "s1": "net",
    "embedded_s2": "net",
    "s2": "net",
    "s2_fast": "net",
    "s2_deep": "net",
    "process": "process",
    "subprocess": "process",
    "shell": "process",
    "exec": "process",
    "fs_write": "fs_write",
    "write_file": "fs_write",
    "fs_read": "read_only",
    "read_file": "read_only",
}

_REMOTE_STEP_TIERS: frozenset[str] = frozenset({"s1_gate", "s2_deep", "s2_fast", "remote", "cloud"})
_PROCESS_PARAM_KEYS: frozenset[str] = frozenset({"command", "cmd", "shell", "argv", "subprocess"})
_NET_PARAM_KEYS: frozenset[str] = frozenset({"url", "endpoint", "uri", "webhook", "host"})
_FS_WRITE_PARAM_KEYS: frozenset[str] = frozenset(
    {"write_path", "output_path", "dest_path", "target_path"}
)
_FS_READ_PARAM_KEYS: frozenset[str] = frozenset({"read_path", "input_path", "source_path"})


def _iter_declared_caps(raw: Any, *, category_prefix: str = "") -> list[str]:
    caps: list[str] = []
    if isinstance(raw, str):
        token = raw.strip()
        if token:
            caps.append(f"{category_prefix}:{token}" if category_prefix and ":" not in token else token)
        return caps
    if isinstance(raw, bool):
        if raw and category_prefix:
            caps.append(category_prefix)
        return caps
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            key_norm = str(key).strip().lower()
            prefix = _PERMISSION_CATEGORY_PREFIXES.get(key_norm, key_norm)
            caps.extend(_iter_declared_caps(value, category_prefix=prefix))
        return caps
    if isinstance(raw, Iterable):
        for item in raw:
            caps.extend(_iter_declared_caps(item, category_prefix=category_prefix))
    return caps


def extract_manifest_permission_findings(
    manifest: Mapping[str, Any],
) -> tuple[CapabilityFinding, ...]:
    """Extract declared and inferred fs, network, subprocess, and capability findings."""
    findings: list[CapabilityFinding] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(
        capability: str,
        *,
        source: str,
        node_path: str = "manifest",
        symbol: str = "",
        message: str = "",
    ) -> None:
        cap = capability.strip()
        if not cap:
            return
        key = (cap.lower(), source, node_path)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            CapabilityFinding(
                capability=cap,
                source=source,
                symbol=symbol,
                node_path=node_path,
                message=message,
            )
        )

    for field in ("capabilities", "permissions", "effect_row", "effects", "abilities"):
        if field in manifest and manifest[field] is not None:
            for cap in _iter_declared_caps(manifest[field]):
                _add(
                    cap,
                    source=f"manifest_{field}",
                    node_path=f"manifest.{field}",
                    message=f"Declared in manifest.{field}",
                )

    steps = manifest.get("steps")
    if isinstance(steps, list):
        for idx, step in enumerate(steps):
            if not isinstance(step, Mapping):
                continue
            step_id = str(step.get("id") or step.get("name") or f"step_{idx}")
            node_path = f"steps[{idx}]:{step_id}"

            for field in ("capabilities", "permissions", "effect_row", "effects"):
                if field in step and step[field] is not None:
                    for cap in _iter_declared_caps(step[field]):
                        _add(
                            cap,
                            source=f"step_{field}",
                            node_path=node_path,
                            symbol=step_id,
                            message=f"Declared on step '{step_id}' ({field})",
                        )

            kind = str(step.get("kind") or step.get("type") or "").strip().lower()
            if kind in _STEP_KIND_CAPABILITIES:
                _add(
                    _STEP_KIND_CAPABILITIES[kind],
                    source="step_kind_inferred",
                    node_path=node_path,
                    symbol=kind,
                    message=f"Inferred from step kind '{kind}'",
                )

            tier = str(step.get("tier") or "").strip().lower()
            if tier in _REMOTE_STEP_TIERS:
                _add(
                    "net",
                    source="step_tier_inferred",
                    node_path=node_path,
                    symbol=tier,
                    message=f"Inferred network access from remote tier '{tier}'",
                )

            params = step.get("params")
            if isinstance(params, Mapping):
                for pkey, pval in params.items():
                    if pval is None or pval == "" or pval is False:
                        continue
                    pkey_norm = str(pkey).strip().lower()
                    if pkey_norm in _PROCESS_PARAM_KEYS:
                        _add(
                            "process",
                            source="step_params_inferred",
                            node_path=node_path,
                            symbol=pkey_norm,
                            message=f"Inferred subprocess execution from param '{pkey_norm}'",
                        )
                    elif pkey_norm in _NET_PARAM_KEYS:
                        _add(
                            "net",
                            source="step_params_inferred",
                            node_path=node_path,
                            symbol=pkey_norm,
                            message=f"Inferred network access from param '{pkey_norm}'",
                        )
                    elif pkey_norm in _FS_WRITE_PARAM_KEYS:
                        _add(
                            "fs_write",
                            source="step_params_inferred",
                            node_path=node_path,
                            symbol=pkey_norm,
                            message=f"Inferred filesystem write from param '{pkey_norm}'",
                        )
                    elif pkey_norm in _FS_READ_PARAM_KEYS:
                        _add(
                            "read_only",
                            source="step_params_inferred",
                            node_path=node_path,
                            symbol=pkey_norm,
                            message=f"Inferred filesystem read from param '{pkey_norm}'",
                        )

    return tuple(findings)


def evaluate_manifest_permissions(
    manifest: Mapping[str, Any],
    policy: CapabilityPolicy,
    *,
    pack_id: str = "",
    org_scope: str = "*",
    risk_level: str = "*",
    extra_findings: Iterable[CapabilityFinding] = (),
) -> CapabilityPolicyVerdict:
    """Extract manifest permission findings and evaluate them against *policy*."""
    extracted = list(extract_manifest_permission_findings(manifest))
    seen = {(f.capability.lower(), f.source, f.node_path) for f in extracted}
    for finding in extra_findings:
        key = (finding.capability.lower(), finding.source, finding.node_path)
        if key not in seen:
            seen.add(key)
            extracted.append(finding)

    resolved_pack_id = pack_id or str(manifest.get("uri") or manifest.get("name") or "")
    return CapabilityPolicyEngine(policy).evaluate(
        extracted,
        pack_id=resolved_pack_id,
        org_scope=org_scope,
        risk_level=risk_level,
    )
