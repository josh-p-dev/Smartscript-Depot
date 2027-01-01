"""Organization admission controller for SmartScript packs.

Pure Python 3.11+ stdlib implementation providing default-deny, fail-closed
admission control over org namespaces, post-quantum cryptographic (PQC)
signature quorums, capability risk ceilings, and SBOM completeness.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from smartscript_depot.security.capability_policy_engine import (
    CapabilityFinding,
    CapabilityPolicy,
    PolicyAction,
    evaluate_capability_policy,
)
from smartscript_depot.security.federated_trust_bridge import (
    CrossSignatureReceipt,
    TrustBridgePolicy,
    verify_federated_trust_bridge,
)

__all__ = [
    "CAPABILITY_RISK_RANK",
    "DEFAULT_ALLOWED_PQC_ALGORITHMS",
    "OrgAdmissionController",
    "OrgAdmissionDecision",
    "OrgAdmissionPolicy",
    "PackAdmissionRequest",
    "PqcSignatureRecord",
    "SbomMetadata",
    "evaluate_org_admission",
]

DEFAULT_ALLOWED_PQC_ALGORITHMS: tuple[str, ...] = (
    "ML-DSA-87",
    "ML-DSA-65",
    "SLH-DSA-SHA2-256F",
    "SLH-DSA-SHAKE-256F",
    "SLH-DSA",
)

CAPABILITY_RISK_RANK: dict[str, int] = {
    "read_only": 0,
    "fs_write": 1,
    "net": 2,
    "process": 3,
    "secret_access": 4,
}


def _coerce_str_tuple(raw: Iterable[str] | str | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        cleaned = raw.strip()
        return (cleaned,) if cleaned else ()
    return tuple(item.strip() for item in raw if isinstance(item, str) and item.strip())


def _add_rule(failed_rules: list[str], code: str) -> None:
    if code not in failed_rules:
        failed_rules.append(code)


@dataclass(frozen=True)
class PqcSignatureRecord:
    """Single post-quantum cryptographic signature attestation for a pack."""

    signer_id: str
    algorithm: str
    verified: bool = False
    signature_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "signer_id": self.signer_id,
            "algorithm": self.algorithm,
            "verified": self.verified,
            "signature_digest": self.signature_digest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PqcSignatureRecord:
        return cls(
            signer_id=str(data.get("signer_id", "")),
            algorithm=str(data.get("algorithm", "")),
            verified=bool(data.get("verified", False)),
            signature_digest=str(data.get("signature_digest", "")),
        )


@dataclass(frozen=True)
class SbomMetadata:
    """Software Bill of Materials metadata attached to a pack admission request."""

    bom_format: str
    spec_version: str
    components: tuple[str, ...] = ()
    digest_sha384: str = ""
    serial_number: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "components", _coerce_str_tuple(self.components))

    def to_dict(self) -> dict[str, Any]:
        return {
            "bom_format": self.bom_format,
            "spec_version": self.spec_version,
            "components": list(self.components),
            "digest_sha384": self.digest_sha384,
            "serial_number": self.serial_number,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SbomMetadata:
        return cls(
            bom_format=str(data.get("bom_format", "")),
            spec_version=str(data.get("spec_version", "")),
            components=_coerce_str_tuple(data.get("components")),
            digest_sha384=str(data.get("digest_sha384", "")),
            serial_number=str(data.get("serial_number", "")),
        )


@dataclass(frozen=True)
class OrgAdmissionPolicy:
    """Declarative default-deny admission policy for an organization."""

    policy_id: str
    allowed_org_namespaces: tuple[str, ...] = ()
    min_pqc_quorum: int = 1
    allowed_pqc_algorithms: tuple[str, ...] = DEFAULT_ALLOWED_PQC_ALGORITHMS
    max_capability_risk: str = "read_only"
    forbidden_capabilities: tuple[str, ...] = ()
    capability_policy: CapabilityPolicy | None = None
    require_sbom: bool = True
    required_sbom_format: str = "CycloneDX"
    min_sbom_components: int = 1
    require_sbom_digest: bool = True
    trust_bridge_policies: tuple[TrustBridgePolicy, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allowed_org_namespaces",
            _coerce_str_tuple(self.allowed_org_namespaces),
        )
        object.__setattr__(
            self,
            "allowed_pqc_algorithms",
            _coerce_str_tuple(self.allowed_pqc_algorithms),
        )
        object.__setattr__(
            self,
            "forbidden_capabilities",
            _coerce_str_tuple(self.forbidden_capabilities),
        )
        object.__setattr__(
            self,
            "trust_bridge_policies",
            tuple(self.trust_bridge_policies),
        )

    @property
    def policy_digest_sha384(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return hashlib.sha384(canonical).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "policy_id": self.policy_id,
            "allowed_org_namespaces": list(self.allowed_org_namespaces),
            "min_pqc_quorum": self.min_pqc_quorum,
            "allowed_pqc_algorithms": list(self.allowed_pqc_algorithms),
            "max_capability_risk": self.max_capability_risk,
            "forbidden_capabilities": list(self.forbidden_capabilities),
            "capability_policy": (
                self.capability_policy.to_dict() if self.capability_policy is not None else None
            ),
            "require_sbom": self.require_sbom,
            "required_sbom_format": self.required_sbom_format,
            "min_sbom_components": self.min_sbom_components,
            "require_sbom_digest": self.require_sbom_digest,
        }
        if self.trust_bridge_policies:
            payload["trust_bridge_policies"] = [
                bridge.to_dict() for bridge in self.trust_bridge_policies
            ]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OrgAdmissionPolicy:
        raw_cap_policy = data.get("capability_policy")
        cap_policy: CapabilityPolicy | None = None
        if isinstance(raw_cap_policy, CapabilityPolicy):
            cap_policy = raw_cap_policy
        elif isinstance(raw_cap_policy, Mapping):
            cap_policy = CapabilityPolicy.from_dict(raw_cap_policy)

        raw_algs = data.get("allowed_pqc_algorithms")
        algs = (
            DEFAULT_ALLOWED_PQC_ALGORITHMS
            if raw_algs is None
            else _coerce_str_tuple(raw_algs)
        )
        raw_bridges = data.get("trust_bridge_policies") or ()
        bridges: list[TrustBridgePolicy] = []
        for item in raw_bridges:
            if isinstance(item, TrustBridgePolicy):
                bridges.append(item)
            elif isinstance(item, Mapping):
                bridges.append(TrustBridgePolicy.from_dict(item))
        return cls(
            policy_id=str(data.get("policy_id", "")),
            allowed_org_namespaces=_coerce_str_tuple(data.get("allowed_org_namespaces")),
            min_pqc_quorum=int(data.get("min_pqc_quorum", 1)),
            allowed_pqc_algorithms=algs,
            max_capability_risk=str(data.get("max_capability_risk", "read_only")),
            forbidden_capabilities=_coerce_str_tuple(data.get("forbidden_capabilities")),
            capability_policy=cap_policy,
            require_sbom=bool(data.get("require_sbom", True)),
            required_sbom_format=str(data.get("required_sbom_format", "CycloneDX")),
            min_sbom_components=int(data.get("min_sbom_components", 1)),
            require_sbom_digest=bool(data.get("require_sbom_digest", True)),
            trust_bridge_policies=tuple(bridges),
        )


@dataclass(frozen=True)
class PackAdmissionRequest:
    """Admission request payload for a single SmartScript pack."""

    pack_id: str
    org_namespace: str
    pqc_signatures: tuple[PqcSignatureRecord, ...] = ()
    capabilities: tuple[str, ...] = ()
    sbom: SbomMetadata | None = None
    risk_level: str = "*"
    cross_signature_receipt: CrossSignatureReceipt | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "pqc_signatures", tuple(self.pqc_signatures))
        object.__setattr__(self, "capabilities", _coerce_str_tuple(self.capabilities))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "pack_id": self.pack_id,
            "org_namespace": self.org_namespace,
            "pqc_signatures": [sig.to_dict() for sig in self.pqc_signatures],
            "capabilities": list(self.capabilities),
            "sbom": self.sbom.to_dict() if self.sbom is not None else None,
            "risk_level": self.risk_level,
        }
        if self.cross_signature_receipt is not None:
            payload["cross_signature_receipt"] = self.cross_signature_receipt.to_dict()
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackAdmissionRequest:
        raw_sigs = data.get("pqc_signatures") or ()
        sigs: list[PqcSignatureRecord] = []
        for item in raw_sigs:
            if isinstance(item, PqcSignatureRecord):
                sigs.append(item)
            elif isinstance(item, Mapping):
                sigs.append(PqcSignatureRecord.from_dict(item))

        raw_sbom = data.get("sbom")
        sbom: SbomMetadata | None = None
        if isinstance(raw_sbom, SbomMetadata):
            sbom = raw_sbom
        elif isinstance(raw_sbom, Mapping):
            sbom = SbomMetadata.from_dict(raw_sbom)

        raw_receipt = data.get("cross_signature_receipt")
        receipt: CrossSignatureReceipt | None = None
        if isinstance(raw_receipt, CrossSignatureReceipt):
            receipt = raw_receipt
        elif isinstance(raw_receipt, Mapping):
            receipt = CrossSignatureReceipt.from_dict(raw_receipt)

        return cls(
            pack_id=str(data.get("pack_id", "")),
            org_namespace=str(data.get("org_namespace", "")),
            pqc_signatures=tuple(sigs),
            capabilities=_coerce_str_tuple(data.get("capabilities")),
            sbom=sbom,
            risk_level=str(data.get("risk_level", "*")),
            cross_signature_receipt=receipt,
        )


@dataclass(frozen=True)
class OrgAdmissionDecision:
    """Deterministic admission decision returned by OrgAdmissionController."""

    decision: str
    admitted: bool
    failed_rules: tuple[str, ...]
    evaluated_at_utc: str
    policy_digest_sha384: str
    pack_id: str = ""
    org_namespace: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "admitted": self.admitted,
            "failed_rules": list(self.failed_rules),
            "evaluated_at_utc": self.evaluated_at_utc,
            "policy_digest_sha384": self.policy_digest_sha384,
            "pack_id": self.pack_id,
            "org_namespace": self.org_namespace,
        }


def _validate_policy(policy: OrgAdmissionPolicy, failed_rules: list[str]) -> None:
    if not policy.policy_id.strip():
        _add_rule(failed_rules, "POLICY_INVALID")
    if not any(ns.strip() for ns in policy.allowed_org_namespaces):
        _add_rule(failed_rules, "POLICY_INVALID")
    if policy.min_pqc_quorum < 1:
        _add_rule(failed_rules, "POLICY_INVALID")
    if not any(alg.strip() for alg in policy.allowed_pqc_algorithms):
        _add_rule(failed_rules, "POLICY_INVALID")
    if policy.max_capability_risk.strip().lower() not in CAPABILITY_RISK_RANK:
        _add_rule(failed_rules, "POLICY_INVALID")


def _find_trust_bridge_policy(
    policy: OrgAdmissionPolicy,
    bridge_id: str,
) -> TrustBridgePolicy | None:
    target = bridge_id.strip()
    if not target:
        return None
    for bridge in policy.trust_bridge_policies:
        if bridge.bridge_id.strip() == target:
            return bridge
    return None


def _check_org_namespace(
    request: PackAdmissionRequest,
    policy: OrgAdmissionPolicy,
    failed_rules: list[str],
) -> None:
    ns = request.org_namespace.strip().lower()
    if not ns:
        _add_rule(failed_rules, "ORG_NAMESPACE_DENIED")
        return
    matched = any(
        fnmatch.fnmatchcase(ns, pattern.strip().lower())
        for pattern in policy.allowed_org_namespaces
        if pattern.strip()
    )
    receipt = request.cross_signature_receipt
    if matched:
        if receipt is not None:
            bridge_policy = _find_trust_bridge_policy(policy, receipt.bridge_id)
            if bridge_policy is not None:
                result = verify_federated_trust_bridge(receipt, bridge_policy)
                if not result.trusted:
                    _add_rule(failed_rules, "FEDERATED_TRUST_BRIDGE_DENIED")
                    for code in result.denial_codes:
                        _add_rule(failed_rules, code)
        return

    if receipt is None:
        _add_rule(failed_rules, "ORG_NAMESPACE_DENIED")
        return

    bridge_policy = _find_trust_bridge_policy(policy, receipt.bridge_id)
    if bridge_policy is None:
        _add_rule(failed_rules, "ORG_NAMESPACE_DENIED")
        _add_rule(failed_rules, "FEDERATED_TRUST_BRIDGE_DENIED")
        return

    result = verify_federated_trust_bridge(receipt, bridge_policy)
    request_mismatch = (
        receipt.pack_id != request.pack_id
        or receipt.org_namespace.strip().lower() != ns
    )
    if request_mismatch:
        _add_rule(failed_rules, "ORG_NAMESPACE_DENIED")
        _add_rule(failed_rules, "FEDERATED_TRUST_BRIDGE_DENIED")
        _add_rule(failed_rules, "BRIDGE_RECEIPT_REQUEST_MISMATCH")
    if not result.trusted:
        _add_rule(failed_rules, "ORG_NAMESPACE_DENIED")
        _add_rule(failed_rules, "FEDERATED_TRUST_BRIDGE_DENIED")
        for code in result.denial_codes:
            _add_rule(failed_rules, code)


def _check_pqc_quorum(
    request: PackAdmissionRequest,
    policy: OrgAdmissionPolicy,
    failed_rules: list[str],
) -> None:
    allowed_algs = {alg.strip().upper() for alg in policy.allowed_pqc_algorithms if alg.strip()}
    valid_signers: set[str] = set()

    for sig in request.pqc_signatures:
        sig_valid = True
        if not sig.verified:
            _add_rule(failed_rules, "PQC_SIGNATURE_UNVERIFIED")
            sig_valid = False
        alg_upper = sig.algorithm.strip().upper()
        if not alg_upper or alg_upper not in allowed_algs:
            _add_rule(failed_rules, "PQC_ALGORITHM_UNAPPROVED")
            sig_valid = False
        signer_norm = sig.signer_id.strip().lower()
        if sig_valid and signer_norm:
            valid_signers.add(signer_norm)

    if policy.min_pqc_quorum >= 1 and len(valid_signers) < policy.min_pqc_quorum:
        _add_rule(failed_rules, "PQC_QUORUM_INSUFFICIENT")


def _check_capabilities(
    request: PackAdmissionRequest,
    policy: OrgAdmissionPolicy,
    failed_rules: list[str],
) -> None:
    forbidden_patterns = [
        pat.strip().lower() for pat in policy.forbidden_capabilities if pat.strip()
    ]
    max_rank = CAPABILITY_RISK_RANK.get(policy.max_capability_risk.strip().lower())

    for cap in request.capabilities:
        cap_norm = cap.strip().lower()
        if not cap_norm:
            continue
        if any(fnmatch.fnmatchcase(cap_norm, pat) for pat in forbidden_patterns):
            _add_rule(failed_rules, "CAPABILITY_FORBIDDEN")
        if max_rank is not None:
            cap_rank = CAPABILITY_RISK_RANK.get(cap_norm)
            if cap_rank is not None and cap_rank > max_rank:
                _add_rule(failed_rules, "CAPABILITY_RISK_EXCEEDED")

    if policy.capability_policy is not None:
        findings = [
            CapabilityFinding(
                capability=cap,
                source="org_admission",
                node_path="manifest",
            )
            for cap in request.capabilities
            if cap.strip()
        ]
        verdict = evaluate_capability_policy(
            findings,
            policy.capability_policy,
            pack_id=request.pack_id,
            org_scope=request.org_namespace or "*",
            risk_level=request.risk_level or "*",
        )
        if verdict.verdict == PolicyAction.DENY:
            _add_rule(failed_rules, "CAPABILITY_POLICY_DENIED")


def _check_sbom(
    request: PackAdmissionRequest,
    policy: OrgAdmissionPolicy,
    failed_rules: list[str],
) -> None:
    if not policy.require_sbom:
        return
    sbom = request.sbom
    if sbom is None:
        _add_rule(failed_rules, "SBOM_MISSING")
        return
    req_fmt = policy.required_sbom_format.strip().lower()
    if req_fmt and sbom.bom_format.strip().lower() != req_fmt:
        _add_rule(failed_rules, "SBOM_FORMAT_INVALID")
    if not sbom.spec_version.strip():
        _add_rule(failed_rules, "SBOM_SPEC_VERSION_MISSING")
    non_empty_components = [comp for comp in sbom.components if comp.strip()]
    if len(non_empty_components) < policy.min_sbom_components:
        _add_rule(failed_rules, "SBOM_COMPONENTS_INCOMPLETE")
    if policy.require_sbom_digest and not sbom.digest_sha384.strip():
        _add_rule(failed_rules, "SBOM_DIGEST_MISSING")


class OrgAdmissionController:
    """Default-deny, fail-closed organization admission controller."""

    def __init__(self, policy: OrgAdmissionPolicy) -> None:
        self._policy = policy

    @property
    def policy(self) -> OrgAdmissionPolicy:
        return self._policy

    def evaluate(self, request: PackAdmissionRequest) -> OrgAdmissionDecision:
        failed_rules: list[str] = []
        _validate_policy(self._policy, failed_rules)
        _check_org_namespace(request, self._policy, failed_rules)
        _check_pqc_quorum(request, self._policy, failed_rules)
        _check_capabilities(request, self._policy, failed_rules)
        _check_sbom(request, self._policy, failed_rules)

        admitted = len(failed_rules) == 0
        return OrgAdmissionDecision(
            decision="ADMIT" if admitted else "REJECT",
            admitted=admitted,
            failed_rules=tuple(failed_rules),
            evaluated_at_utc=datetime.now(timezone.utc).isoformat(),  # noqa: UP017
            policy_digest_sha384=self._policy.policy_digest_sha384,
            pack_id=request.pack_id,
            org_namespace=request.org_namespace,
        )


def evaluate_org_admission(
    request: PackAdmissionRequest,
    policy: OrgAdmissionPolicy,
) -> OrgAdmissionDecision:
    """Convenience function to evaluate a pack admission request against a policy."""
    return OrgAdmissionController(policy).evaluate(request)
