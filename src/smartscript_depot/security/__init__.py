"""Security primitives for SmartScript-Depot."""

from smartscript_depot.security.capability_policy_engine import (
    AuditEntry,
    CapabilityFinding,
    CapabilityPolicy,
    CapabilityPolicyEngine,
    CapabilityPolicyRule,
    CapabilityPolicyVerdict,
    FindingDecision,
    PolicyAction,
    evaluate_capability_policy,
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
