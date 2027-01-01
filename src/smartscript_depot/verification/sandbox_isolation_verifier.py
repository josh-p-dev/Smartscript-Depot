"""Deterministic sandbox capability isolation and least-privilege verifier.

Pure Python 3.11+ stdlib verifier that evaluates a ``SandboxIsolationProfile``
fail-closed across canonical capabilities, workspace confinement, host-escape
path scopes, privilege boundaries, toxic capability pairs, read-only vs write
boundaries, and network egress rules, emitting a SHA-384 receipt.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
from dataclasses import dataclass
from typing import Any

from smartscript_depot.core.effects import CANONICAL_EFFECTS

__all__ = [
    "IsolationVerificationReceipt",
    "IsolationViolation",
    "SandboxIsolationProfile",
    "verify_sandbox_isolation",
]

_CHECKED_RULES: tuple[str, ...] = (
    "capabilities_canonical",
    "workspace_confinement",
    "path_scopes",
    "privilege_boundaries",
    "toxic_capability_pairs",
    "read_only_write_boundary",
    "network_egress_boundary",
)

_FORBIDDEN_SYSTEM_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/var",
    "/usr",
    "/root",
    "/bin",
    "/sbin",
    "/dev",
    "/boot",
)

_UNSPECIFIED_IPV4 = str(ipaddress.IPv4Address(0))
_WILDCARD_EGRESS_HOSTS: frozenset[str] = frozenset(
    {"*", _UNSPECIFIED_IPV4, "::", f"{_UNSPECIFIED_IPV4}/0", "::/0"}
)


@dataclass(frozen=True)
class SandboxIsolationProfile:
    """Declared sandbox capability and confinement profile."""

    declared_effects: tuple[str, ...] = ("read_only",)
    allowed_read_paths: tuple[str, ...] = ()
    allowed_write_paths: tuple[str, ...] = ()
    allow_network_egress: bool = False
    allowed_egress_hosts: tuple[str, ...] = ()
    allow_privilege_escalation: bool = False
    allow_dynamic_escape: bool = False
    workspace_root: str = ""
    read_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "declared_effects": list(self.declared_effects),
            "allowed_read_paths": list(self.allowed_read_paths),
            "allowed_write_paths": list(self.allowed_write_paths),
            "allow_network_egress": self.allow_network_egress,
            "allowed_egress_hosts": list(self.allowed_egress_hosts),
            "allow_privilege_escalation": self.allow_privilege_escalation,
            "allow_dynamic_escape": self.allow_dynamic_escape,
            "workspace_root": self.workspace_root,
            "read_only": self.read_only,
        }


@dataclass(frozen=True)
class IsolationViolation:
    """Single deterministic sandbox isolation violation."""

    code: str
    rule: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "rule": self.rule,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class IsolationVerificationReceipt:
    """Deterministic SHA-384 receipt emitted by ``verify_sandbox_isolation``."""

    isolated: bool
    violations: tuple[IsolationViolation, ...]
    checked_rules: tuple[str, ...]
    digest: str
    verified_at_utc: str

    @property
    def violation_codes(self) -> tuple[str, ...]:
        return tuple(v.code for v in self.violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "isolated": self.isolated,
            "violations": [v.to_dict() for v in self.violations],
            "violation_codes": list(self.violation_codes),
            "checked_rules": list(self.checked_rules),
            "digest": self.digest,
            "verified_at_utc": self.verified_at_utc,
        }


def _normalize_posix(raw_path: str) -> str:
    """Normalize slashes and strip trailing slash (preserving root '/')."""
    normalized = raw_path.strip().replace("\\", "/")
    while "//" in normalized and not normalized.startswith("//"):
        normalized = normalized.replace("//", "/")
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    return normalized


def _has_traversal_segment(raw_path: str) -> bool:
    parts = raw_path.replace("\\", "/").split("/")
    return ".." in parts


def _has_drive_prefix(normalized: str) -> bool:
    return len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":"


def _is_host_or_system_root(raw_path: str) -> bool:
    stripped = raw_path.strip()
    if stripped.startswith(("\\\\", "//")):
        return True
    normalized = _normalize_posix(stripped)
    if normalized == "/" or _has_drive_prefix(normalized):
        return True
    lower = normalized.lower()
    return any(
        lower == prefix or lower.startswith(f"{prefix}/")
        for prefix in _FORBIDDEN_SYSTEM_PREFIXES
    )


def _check_capabilities(
    profile: SandboxIsolationProfile,
    violations: list[IsolationViolation],
) -> set[str]:
    effects: set[str] = set()
    if not profile.declared_effects:
        violations.append(
            IsolationViolation(
                code="MALFORMED_CAPABILITY",
                rule="capabilities_canonical",
                detail="declared_effects must not be empty",
            )
        )
        return effects

    for item in profile.declared_effects:
        if not isinstance(item, str) or not item.strip():
            violations.append(
                IsolationViolation(
                    code="MALFORMED_CAPABILITY",
                    rule="capabilities_canonical",
                    detail=f"Malformed capability entry: {item!r}",
                )
            )
            continue
        canonical = item.strip().lower()
        if canonical not in CANONICAL_EFFECTS:
            violations.append(
                IsolationViolation(
                    code="UNKNOWN_CAPABILITY",
                    rule="capabilities_canonical",
                    detail=f"Unknown capability '{item}' is not in canonical effect set",
                )
            )
            continue
        effects.add(canonical)
    return effects


def _check_workspace_root(
    profile: SandboxIsolationProfile,
    violations: list[IsolationViolation],
) -> str | None:
    raw = profile.workspace_root
    if not isinstance(raw, str) or not raw.strip():
        violations.append(
            IsolationViolation(
                code="MISSING_WORKSPACE_CONFINEMENT",
                rule="workspace_confinement",
                detail="workspace_root must be a non-empty confined directory path",
            )
        )
        return None

    if _has_traversal_segment(raw) or _is_host_or_system_root(raw):
        violations.append(
            IsolationViolation(
                code="INVALID_WORKSPACE_ROOT",
                rule="workspace_confinement",
                detail=f"workspace_root '{raw}' is not a valid confined workspace root",
            )
        )
        return None

    return _normalize_posix(raw)


def _check_single_path(
    raw_path: str,
    *,
    scope_name: str,
    workspace_root: str | None,
    violations: list[IsolationViolation],
) -> None:
    if not isinstance(raw_path, str) or not raw_path.strip():
        violations.append(
            IsolationViolation(
                code="PATH_OUTSIDE_WORKSPACE",
                rule="path_scopes",
                detail=f"Empty or non-string path in {scope_name}",
            )
        )
        return

    if _has_traversal_segment(raw_path):
        violations.append(
            IsolationViolation(
                code="PATH_TRAVERSAL_ESCAPE",
                rule="path_scopes",
                detail=f"Path traversal '..' forbidden in {scope_name}: '{raw_path}'",
            )
        )
        return

    if _is_host_or_system_root(raw_path):
        violations.append(
            IsolationViolation(
                code="HOST_ROOT_PATH_ESCAPE",
                rule="path_scopes",
                detail=f"Host/system root path forbidden in {scope_name}: '{raw_path}'",
            )
        )
        return

    if workspace_root is None:
        return

    normalized = _normalize_posix(raw_path)
    if normalized.startswith("/"):
        inside = normalized == workspace_root or normalized.startswith(f"{workspace_root}/")
        if not inside:
            violations.append(
                IsolationViolation(
                    code="PATH_OUTSIDE_WORKSPACE",
                    rule="path_scopes",
                    detail=(
                        f"Path '{raw_path}' in {scope_name} escapes workspace_root "
                        f"'{workspace_root}'"
                    ),
                )
            )


def _check_path_scopes(
    profile: SandboxIsolationProfile,
    workspace_root: str | None,
    violations: list[IsolationViolation],
) -> None:
    for path in profile.allowed_read_paths:
        _check_single_path(
            path,
            scope_name="allowed_read_paths",
            workspace_root=workspace_root,
            violations=violations,
        )
    for path in profile.allowed_write_paths:
        _check_single_path(
            path,
            scope_name="allowed_write_paths",
            workspace_root=workspace_root,
            violations=violations,
        )


def _check_privilege_boundaries(
    profile: SandboxIsolationProfile,
    violations: list[IsolationViolation],
) -> None:
    if profile.allow_privilege_escalation:
        violations.append(
            IsolationViolation(
                code="PRIVILEGE_ESCALATION_FORBIDDEN",
                rule="privilege_boundaries",
                detail="allow_privilege_escalation=True is forbidden in isolated sandboxes",
            )
        )
    if profile.allow_dynamic_escape:
        violations.append(
            IsolationViolation(
                code="DYNAMIC_ESCAPE_FORBIDDEN",
                rule="privilege_boundaries",
                detail="allow_dynamic_escape=True is forbidden in isolated sandboxes",
            )
        )


def _check_toxic_pairs(
    profile: SandboxIsolationProfile,
    effects: set[str],
    violations: list[IsolationViolation],
) -> None:
    has_net = "net" in effects or profile.allow_network_egress
    if "fs_write" in effects and has_net:
        violations.append(
            IsolationViolation(
                code="TOXIC_PAIR_FS_WRITE_NET",
                rule="toxic_capability_pairs",
                detail="Combining 'fs_write' with network egress ('net') is forbidden",
            )
        )
    if "secret_access" in effects and has_net:
        violations.append(
            IsolationViolation(
                code="TOXIC_PAIR_SECRET_NET",
                rule="toxic_capability_pairs",
                detail="Combining 'secret_access' with network egress ('net') is forbidden",
            )
        )
    if "process" in effects and "secret_access" in effects:
        violations.append(
            IsolationViolation(
                code="TOXIC_PAIR_PROCESS_SECRET",
                rule="toxic_capability_pairs",
                detail="Combining 'process' with 'secret_access' is forbidden",
            )
        )


def _check_read_only_write_boundary(
    profile: SandboxIsolationProfile,
    effects: set[str],
    violations: list[IsolationViolation],
) -> None:
    is_ro = profile.read_only or "read_only" in effects
    has_write_intent = "fs_write" in effects or bool(profile.allowed_write_paths)
    if is_ro and has_write_intent:
        violations.append(
            IsolationViolation(
                code="READ_ONLY_WRITE_BOUNDARY_VIOLATION",
                rule="read_only_write_boundary",
                detail="Read-only profile must not declare 'fs_write' or allowed_write_paths",
            )
        )
    if "fs_write" in effects and not profile.allowed_write_paths:
        violations.append(
            IsolationViolation(
                code="UNSCOPED_FS_WRITE",
                rule="read_only_write_boundary",
                detail="Declared 'fs_write' requires explicit workspace-scoped allowed_write_paths",
            )
        )
    if profile.allowed_write_paths and "fs_write" not in effects:
        violations.append(
            IsolationViolation(
                code="UNDECLARED_FS_WRITE",
                rule="read_only_write_boundary",
                detail="Non-empty allowed_write_paths requires 'fs_write' in declared_effects",
            )
        )


def _check_network_egress_boundary(
    profile: SandboxIsolationProfile,
    effects: set[str],
    violations: list[IsolationViolation],
) -> None:
    if profile.allow_network_egress and "net" not in effects:
        violations.append(
            IsolationViolation(
                code="UNDECLARED_NETWORK_EGRESS",
                rule="network_egress_boundary",
                detail="allow_network_egress=True requires 'net' in declared_effects",
            )
        )
    if "net" in effects or profile.allow_network_egress:
        if not profile.allowed_egress_hosts:
            violations.append(
                IsolationViolation(
                    code="UNRESTRICTED_NETWORK_EGRESS",
                    rule="network_egress_boundary",
                    detail="Network egress requires explicit non-wildcard allowed_egress_hosts",
                )
            )
            return
        for host in profile.allowed_egress_hosts:
            stripped = host.strip() if isinstance(host, str) else ""
            if not stripped or stripped in _WILDCARD_EGRESS_HOSTS or "*" in stripped:
                violations.append(
                    IsolationViolation(
                        code="UNRESTRICTED_NETWORK_EGRESS",
                        rule="network_egress_boundary",
                        detail=f"Wildcard or blank egress host '{host}' is forbidden",
                    )
                )
                return


def _compute_receipt_digest(
    profile: SandboxIsolationProfile,
    isolated: bool,
    violations: tuple[IsolationViolation, ...],
    checked_rules: tuple[str, ...],
) -> str:
    payload = {
        "profile": profile.to_dict(),
        "isolated": isolated,
        "violations": [v.to_dict() for v in violations],
        "checked_rules": list(checked_rules),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def verify_sandbox_isolation(
    profile: SandboxIsolationProfile,
) -> IsolationVerificationReceipt:
    """Verify sandbox capability isolation fail-closed and return a SHA-384 receipt."""
    violations: list[IsolationViolation] = []

    effects = _check_capabilities(profile, violations)
    workspace_root = _check_workspace_root(profile, violations)
    _check_path_scopes(profile, workspace_root, violations)
    _check_privilege_boundaries(profile, violations)
    _check_toxic_pairs(profile, effects, violations)
    _check_read_only_write_boundary(profile, effects, violations)
    _check_network_egress_boundary(profile, effects, violations)

    frozen_violations = tuple(violations)
    isolated = len(frozen_violations) == 0
    digest = _compute_receipt_digest(profile, isolated, frozen_violations, _CHECKED_RULES)
    verified_at_utc = datetime.datetime.now(datetime.UTC).isoformat()

    return IsolationVerificationReceipt(
        isolated=isolated,
        violations=frozen_violations,
        checked_rules=_CHECKED_RULES,
        digest=digest,
        verified_at_utc=verified_at_utc,
    )
