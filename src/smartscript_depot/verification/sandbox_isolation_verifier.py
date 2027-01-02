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
from urllib.parse import urlsplit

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

_BACKSLASH = chr(92)
_DRIVE_PREFIX_LEN = 2
_SLASH_CHARS: tuple[str, str] = (_BACKSLASH, "/")

_FORBIDDEN_WINDOWS_SYSTEM_DIRS: tuple[str, ...] = (
    "windows",
    "winnt",
    "system32",
    "syswow64",
    "sysnative",
    "programdata",
    "program files",
    "program files (x86)",
    "perflogs",
    "recovery",
)

_UNSPECIFIED_IPV4 = str(ipaddress.IPv4Address(0))
_WILDCARD_EGRESS_HOSTS: frozenset[str] = frozenset(
    {"*", _UNSPECIFIED_IPV4, "::", f"{_UNSPECIFIED_IPV4}/0", "::/0"}
)
_UNSPECIFIED_IPV4_NET = ipaddress.IPv4Network(f"{_UNSPECIFIED_IPV4}/32")
_UNSPECIFIED_IPV6_NET = ipaddress.IPv6Network("::/128")
_MAPPED_UNSPECIFIED_IPV6_NET = ipaddress.IPv6Network(f"::ffff:{_UNSPECIFIED_IPV4}/128")
_METADATA_IPV4_ADDRESSES: frozenset[ipaddress.IPv4Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("100.100.100.200"),
    }
)
_METADATA_IPV6_ADDRESSES: frozenset[ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
)
_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.ec2.internal",
    }
)
_FORBIDDEN_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.100.100.200/32"),
)
_FORBIDDEN_IPV6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fd00:ec2::254/128"),
    ipaddress.IPv6Network("::ffff:169.254.0.0/112"),
    ipaddress.IPv6Network("::ffff:100.100.100.200/128"),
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
    normalized = raw_path.strip().replace(_BACKSLASH, "/")
    while "//" in normalized and not normalized.startswith("//"):
        normalized = normalized.replace("//", "/")
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    return normalized


def _has_traversal_segment(raw_path: str) -> bool:
    parts = raw_path.replace(_BACKSLASH, "/").split("/")
    return ".." in parts


def _has_drive_prefix(normalized: str) -> bool:
    return (
        len(normalized) >= _DRIVE_PREFIX_LEN
        and normalized[0].isalpha()
        and normalized[1] == ":"
    )


def _has_double_leading_slash(stripped: str) -> bool:
    return (
        len(stripped) >= _DRIVE_PREFIX_LEN
        and stripped[0] in _SLASH_CHARS
        and stripped[1] in _SLASH_CHARS
    )


def _is_windows_device_path(raw_path: str) -> bool:
    stripped = raw_path.strip()
    if not stripped:
        return False
    lower = stripped.replace(_BACKSLASH, "/").lower()
    if lower.startswith(("//?/", "//./", "/??/")) or lower in ("//?", "//.", "/??"):
        return True
    return lower == "/device" or lower.startswith("/device/")


def _is_unc_path(raw_path: str) -> bool:
    stripped = raw_path.strip()
    return _has_double_leading_slash(stripped) and not _is_windows_device_path(stripped)


def _is_windows_system_dir(raw_path: str) -> bool:
    normalized = _normalize_posix(raw_path).lower()
    if _has_drive_prefix(normalized):
        normalized = normalized[_DRIVE_PREFIX_LEN:]
    normalized = normalized.lstrip("/")
    if not normalized:
        return False
    first_segment = normalized.split("/", 1)[0].rstrip(". ")
    return first_segment in _FORBIDDEN_WINDOWS_SYSTEM_DIRS


def _classify_host_path_escape(raw_path: str) -> tuple[str, str] | None:
    stripped = raw_path.strip()
    if _is_windows_device_path(stripped):
        return (
            "DEVICE_PATH_ESCAPE",
            f"Windows device/extended path prefix forbidden: '{raw_path}'",
        )
    if _is_unc_path(stripped):
        return (
            "UNC_PATH_ESCAPE",
            f"UNC network share path forbidden: '{raw_path}'",
        )
    normalized = _normalize_posix(stripped)
    if _is_windows_system_dir(normalized):
        return (
            "HOST_ROOT_PATH_ESCAPE",
            f"Windows system directory path forbidden: '{raw_path}'",
        )
    if normalized == "/" or _has_drive_prefix(normalized):
        return (
            "HOST_ROOT_PATH_ESCAPE",
            f"Host/system root path forbidden: '{raw_path}'",
        )
    lower = normalized.lower()
    if any(
        lower == prefix or lower.startswith(f"{prefix}/")
        for prefix in _FORBIDDEN_SYSTEM_PREFIXES
    ):
        return (
            "HOST_ROOT_PATH_ESCAPE",
            f"Host/system root path forbidden: '{raw_path}'",
        )
    return None


def _is_host_or_system_root(raw_path: str) -> bool:
    return _classify_host_path_escape(raw_path) is not None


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

    path_escape = _classify_host_path_escape(raw_path)
    if path_escape is not None:
        code, detail = path_escape
        violations.append(
            IsolationViolation(
                code=code,
                rule="path_scopes",
                detail=f"{detail} in {scope_name}",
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


def _extract_egress_target(raw_host: str) -> str:
    """Extract normalized host or CIDR token from an egress allowlist entry."""
    token = raw_host.strip().lower()
    if "://" in token:
        parsed = urlsplit(token)
        token = (parsed.hostname or "").strip().lower()
    if token.startswith("["):
        closing = token.find("]")
        if closing != -1:
            inner = token[1:closing]
            remainder = token[closing + 1 :]
            if not remainder or remainder.startswith((":", "/")):
                token = inner
    elif "/" not in token and token.count(":") == 1:
        host_part, port_part = token.rsplit(":", 1)
        if port_part.isdigit():
            token = host_part
    if "%" in token:
        token = token.split("%", 1)[0]
    return token.rstrip(".")


def _check_ipv4_address(addr: ipaddress.IPv4Address, raw_host: str) -> tuple[str, str] | None:
    if addr.is_unspecified:
        return (
            "UNRESTRICTED_NETWORK_EGRESS",
            f"Unspecified egress address '{raw_host}' is forbidden",
        )
    if addr.is_link_local or addr in _METADATA_IPV4_ADDRESSES:
        return (
            "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
            f"Link-local or cloud-metadata egress address '{raw_host}' is forbidden",
        )
    return None


def _check_egress_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    raw_host: str,
) -> tuple[str, str] | None:
    if isinstance(addr, ipaddress.IPv4Address):
        return _check_ipv4_address(addr, raw_host)
    if addr.is_unspecified:
        return (
            "UNRESTRICTED_NETWORK_EGRESS",
            f"Unspecified egress address '{raw_host}' is forbidden",
        )
    if addr.is_link_local or addr in _METADATA_IPV6_ADDRESSES:
        return (
            "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
            f"Link-local or cloud-metadata egress address '{raw_host}' is forbidden",
        )
    mapped = addr.ipv4_mapped
    if mapped is not None:
        return _check_ipv4_address(mapped, raw_host)
    sixtofour = addr.sixtofour
    if sixtofour is not None:
        return _check_ipv4_address(sixtofour, raw_host)
    return None


def _check_egress_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    raw_host: str,
) -> list[tuple[str, str]]:
    issues: list[tuple[str, str]] = []
    if isinstance(network, ipaddress.IPv4Network):
        if network.overlaps(_UNSPECIFIED_IPV4_NET):
            issues.append(
                (
                    "UNRESTRICTED_NETWORK_EGRESS",
                    f"Egress CIDR '{raw_host}' overlaps unspecified address range",
                )
            )
        if any(network.overlaps(blocked) for blocked in _FORBIDDEN_IPV4_NETS):
            issues.append(
                (
                    "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
                    f"Egress CIDR '{raw_host}' overlaps link-local or cloud-metadata range",
                )
            )
        return issues
    if network.overlaps(_UNSPECIFIED_IPV6_NET) or network.overlaps(_MAPPED_UNSPECIFIED_IPV6_NET):
        issues.append(
            (
                "UNRESTRICTED_NETWORK_EGRESS",
                f"Egress CIDR '{raw_host}' overlaps unspecified address range",
            )
        )
    if any(network.overlaps(blocked) for blocked in _FORBIDDEN_IPV6_NETS):
        issues.append(
            (
                "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
                f"Egress CIDR '{raw_host}' overlaps link-local or cloud-metadata range",
            )
        )
    return issues


def _classify_egress_host(raw_host: str) -> list[tuple[str, str]]:
    token = _extract_egress_target(raw_host)
    if not token:
        return [
            (
                "UNRESTRICTED_NETWORK_EGRESS",
                f"Wildcard or blank egress host '{raw_host}' is forbidden",
            )
        ]
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            token = _extract_egress_target(token.split("/", 1)[0])
        else:
            return _check_egress_network(network, raw_host)
    if token in _METADATA_HOSTNAMES or any(
        token.endswith(f".{name}") for name in _METADATA_HOSTNAMES
    ):
        return [
            (
                "METADATA_OR_LINK_LOCAL_EGRESS_FORBIDDEN",
                f"Cloud-metadata egress hostname '{raw_host}' is forbidden",
            )
        ]
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        return []
    issue = _check_egress_address(addr, raw_host)
    return [issue] if issue is not None else []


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
                continue
            for code, detail in _classify_egress_host(stripped):
                violations.append(
                    IsolationViolation(
                        code=code,
                        rule="network_egress_boundary",
                        detail=detail,
                    )
                )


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
